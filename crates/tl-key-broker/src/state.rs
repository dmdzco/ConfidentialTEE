//! The broker's state machine: challenge, park, release, cancel. Tokens are verified and grants are
//! opened outside the lock. What must be one step runs inside it: `release` checks that a VM and a
//! grant are still unused, signs the receipt and the envelope, seals the envelope and marks both
//! used, all under the lock, so no failure can use one up without an answer. Challenges,
//! acknowledgements and cancels are signed or checked under it too. All times are Unix seconds and never go backwards: the state keeps the latest time it
//! was given, and every check uses that one.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};

use ring::signature::Ed25519KeyPair;
use tl_tee_core::attest::{
    verify_cs_pki_jwt, AttestationExpectation, AttestationRole, BrokerEvidence, TimeCheck,
    BROKER_TOKEN_MAX_AGE_SECS,
};
use tl_tee_core::crypto::{
    ed25519_generate, ed25519_sign, ed25519_verify, hpke_seal, random_bytes, sha256, sha256_hex,
    HpkeKey,
};
use tl_tee_core::trust::{RootsV1, VerifiedWorkerPolicy};
use tl_tee_core::wire::{
    broker_boot_eat_nonces, cancel_signing_input, encode_aad, encode_message, lists_weights,
    signing_input, BrokerChallengeV4, Codec, Document, Fields, ParkGrantV4, ParkRequest, Release,
    ReleaseEnvelopeV4, ReleaseReceiptV4, ReleaseRequest, CANCEL_ACK_V4, GRANT_TTL_SECS,
    HPKE_INFO_PARK_V4, HPKE_INFO_RELEASE_V4, PARK_ACK_V4,
};
use tl_tee_core::{hex_encode, CoreError, CoreResult};

use crate::http1::{check, refuse, Refusal};

/// How often the boot token is replaced. Verifiers refuse one older than
/// [`BROKER_TOKEN_MAX_AGE_SECS`], so half of that is left for retries, and `/health` turns bad
/// while clients can still use the old token.
pub const BOOT_JWT_REFRESH_SECS: i64 = 900;
const BOOT_JWT_HEALTH_TTL_SECS: i64 = 1500;
const _: () = assert!(
    BOOT_JWT_REFRESH_SECS < BOOT_JWT_HEALTH_TTL_SECS
        && BOOT_JWT_HEALTH_TTL_SECS < BROKER_TOKEN_MAX_AGE_SECS
);
const WORKER_TOKEN_MAX_AGE_SECS: i64 = 900;

const MAX_GRANT_TTL_SECS: i64 = GRANT_TTL_SECS.end().cast_signed();
const CHALLENGE_TTL_SECS: i64 = 300;
const PARK_ACK_TTL_SECS: i64 = 3600;
const MAX_GRANTS: usize = 2048;
const MAX_CACHED_REPLIES: usize = 8192;

/// The limits that tests make smaller.
pub struct BrokerConfig {
    pub max_challenges: usize,
    /// Live and retired jobs together, so that parking and cancelling in a loop is limited too.
    pub max_grants_per_tenant: usize,
    /// Live and retired jobs together.
    pub max_jobs: usize,
    /// VMs that got keys since this boot. None is ever forgotten: once the list is full, no other VM
    /// gets keys until the broker starts again, with a new identity and no grants.
    pub max_burned_instances: usize,
    pub max_release_cache_bytes: usize,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            max_challenges: 16_384,
            max_grants_per_tenant: 8,
            max_jobs: 65_536,
            max_burned_instances: 65_536,
            max_release_cache_bytes: 64 * 1024 * 1024,
        }
    }
}

impl From<CoreError> for Refusal {
    fn from(e: CoreError) -> Self {
        let unproven = matches!(e.code, "attest" | "sig");
        refuse(if unproven { 401 } else { 400 }, e.detail)
    }
}

/// The body of a successful answer.
pub type Reply = Result<Vec<u8>, Refusal>;

/// The body of `/cancel`. The tenant signs [`cancel_signing_input`] for the grant it parked.
#[derive(Clone, Default)]
pub struct CancelRequest {
    pub job_id: String,
    pub tenant_sig: Vec<u8>,
}

impl Fields for CancelRequest {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.job_id.fields(c)?;
        self.tenant_sig.fields(c)
    }
}

struct Challenge {
    key: HpkeKey,
    /// Hash of the whole signed challenge; a worker's token binds to it.
    nonce: [u8; 32],
    expires: i64,
}

struct ParkedGrant {
    grant: ParkGrantV4,
    digest: String,
    releases_used: u64,
}

/// What a cancel is checked against and answered with, while its job is parked and afterwards.
#[derive(Clone)]
struct GrantRecord {
    tenant_pub: [u8; 32],
    tenant_id: String,
    grant_id: String,
    digest: String,
    releases_used: u64,
    max_instances: u64,
}

impl ParkedGrant {
    fn record(&self) -> GrantRecord {
        let (grant, binding) = (&self.grant, &self.grant.binding);
        GrantRecord {
            tenant_pub: grant.tenant_pub,
            tenant_id: binding.tenant_id.clone(),
            grant_id: binding.grant_id.clone(),
            digest: self.digest.clone(),
            releases_used: self.releases_used,
            max_instances: grant.max_instances,
        }
    }
}

/// A finished, cancelled or expired job. It keeps the id from being used again and lets the tenant
/// cancel after the last release, or repeat a cancel and get the same answer.
struct Retired {
    record: GrantRecord,
    expires: i64,
}

struct ParkAck {
    reply: Vec<u8>,
    request_digest: String,
    expires: i64,
}

struct CachedRelease {
    reply: Vec<u8>,
    expires: i64,
}

/// Job, VM instance and the worker's X25519 key.
type ReleaseKey = (String, String, [u8; 32]);

#[derive(Default)]
struct Inner {
    now: i64,
    boot_jwt: String,
    boot_jwt_at: i64,
    challenges: HashMap<String, Challenge>,
    grants: HashMap<String, ParkedGrant>,
    retired: HashMap<String, Retired>,
    burned_instances: HashSet<String>,
    park_acks: HashMap<String, ParkAck>,
    releases: HashMap<ReleaseKey, CachedRelease>,
}

pub struct BrokerState {
    cfg: BrokerConfig,
    roots: RootsV1,
    policy: VerifiedWorkerPolicy,
    boot_id: String,
    sign_pub: [u8; 32],
    signing_key: Ed25519KeyPair,
    inner: Mutex<Inner>,
}

impl BrokerState {
    /// Starts with a fresh identity and no boot token, so it issues no challenge until
    /// [`BrokerState::refresh_boot_token`] provides one.
    pub fn new(
        cfg: BrokerConfig,
        roots: RootsV1,
        policy: VerifiedWorkerPolicy,
    ) -> Result<Self, Refusal> {
        let (signing_key, sign_pub) = ed25519_generate()?;
        Ok(Self {
            cfg,
            roots,
            policy,
            boot_id: hex_encode(&random_bytes::<32>()?),
            sign_pub,
            signing_key,
            inner: Mutex::default(),
        })
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    fn policy_sha256(&self) -> &str {
        &self.policy.workload.sha256_hex
    }

    /// The nonces the boot token must attest to.
    pub fn boot_nonces(&self) -> CoreResult<[String; 2]> {
        broker_boot_eat_nonces(&self.boot_id, &self.sign_pub, self.policy_sha256())
    }

    pub fn refresh_boot_token(&self, jwt: String, now: i64) {
        let mut g = self.lock(now);
        g.boot_jwt = jwt;
        g.boot_jwt_at = g.now;
    }

    /// Answers `/health` in JSON, for probes. Anyone may ask, so this never sweeps the tables.
    pub fn health(&self, now: i64) -> Vec<u8> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = now.max(g.now);
        let status = if g.boot_jwt.is_empty() {
            "unattested"
        } else if now > g.boot_jwt_at + BOOT_JWT_HEALTH_TTL_SECS {
            "token_expired"
        } else if now >= self.policy.workload.expires_at {
            "policy_expired"
        } else {
            "ok"
        };
        let (boot, policy, grants) = (&self.boot_id, self.policy_sha256(), g.grants.len());
        format!(
            r#"{{"boot_id":"{boot}","parked_grants":{grants},"policy_sha256":"{policy}","status":"{status}"}}"#
        )
        .into_bytes()
    }

    /// Answers `/attest`: the boot token, and a signed challenge with its own X25519 key. A client
    /// parks one grant to that key; a worker binds its token to the challenge.
    pub fn issue_challenge(&self, client_nonce: [u8; 32], now: i64) -> Reply {
        let key = HpkeKey::generate()?;
        let challenge_id = hex_encode(&random_bytes::<16>()?);
        let mut g = self.lock_serving(now)?;
        check(!g.boot_jwt.is_empty(), 503, "broker_unattested")?;
        let room = g.challenges.len() < self.cfg.max_challenges;
        check(room, 503, "challenge_table_full")?;
        let expires = g.now + CHALLENGE_TTL_SECS;
        let challenge = BrokerChallengeV4 {
            challenge_id: challenge_id.clone(),
            client_nonce,
            eph_x25519_pub: key.public(),
            broker_boot_id: self.boot_id.clone(),
            sign_pub: self.sign_pub,
            policy_sha256: self.policy_sha256().into(),
            policy_version: self.policy.workload.version,
            max_grant_ttl_seconds: *GRANT_TTL_SECS.end(),
            issued_at: g.now,
            expires_at: expires,
        };
        let evidence = BrokerEvidence {
            jwt: g.boot_jwt.clone(),
            challenge: challenge.sign_and_encode(&self.signing_key)?.to_vec(),
        };
        let nonce = sha256(&evidence.challenge);
        let entry = Challenge {
            key,
            nonce,
            expires,
        };
        g.challenges.insert(challenge_id, entry);
        Ok(encode_message(&evidence)?.to_vec())
    }

    pub fn park(&self, req: ParkRequest, now: i64) -> Reply {
        let digest = sha256_hex(&encode_message(&req)?);
        let (key, now) = {
            let mut g = self.lock_serving(now)?;
            if let Some(ack) = g.park_acks.get(&req.grant_id) {
                return ack.answer(&digest);
            }
            let challenge = g.challenges.remove(&req.challenge_id);
            let challenge = challenge.ok_or(refuse(409, "challenge_unknown_or_used"))?;
            (challenge.key, g.now)
        };
        let (grant, grant_digest) = self.open_grant(key, &req, now)?;

        let mut g = self.lock_serving(now)?;
        if let Some(ack) = g.park_acks.get(&req.grant_id) {
            return ack.answer(&digest);
        }
        let b = &grant.binding;
        let used = g.retired.contains_key(&b.job_id) || g.grants.contains_key(&b.job_id);
        check(!used, 409, "job_already_exists")?;
        // Every live grant holds a place in the table of retired jobs, so it can always be retired.
        let room = g.grants.len() < MAX_GRANTS
            && g.grants.len() + g.retired.len() < self.cfg.max_jobs
            && g.park_acks.len() < MAX_CACHED_REPLIES;
        check(room, 503, "grant_table_full")?;
        let live = g.grants.values().map(|p| &p.grant.binding.tenant_id);
        let retired = g.retired.values().map(|r| &r.record.tenant_id);
        let held = live.chain(retired).filter(|t| **t == b.tenant_id).count();
        let quota_ok = held < self.cfg.max_grants_per_tenant;
        check(quota_ok, 429, "tenant_grant_cap_exceeded")?;

        let not_after = grant.not_after.to_string();
        let parts = [&b.grant_id, &b.job_id, &grant_digest, &not_after];
        let reply = self.acknowledge(PARK_ACK_V4, parts.map(String::as_str))?;
        let entry = ParkAck {
            reply: reply.clone(),
            request_digest: digest,
            expires: g.now + PARK_ACK_TTL_SECS,
        };
        g.park_acks.insert(req.grant_id, entry);
        let parked = ParkedGrant {
            digest: grant_digest,
            releases_used: 0,
            grant,
        };
        g.grants.insert(parked.grant.binding.job_id.clone(), parked);
        Ok(reply)
    }

    /// Opens a sealed grant and checks that it is for this boot, this challenge and this policy.
    /// The tenant's own signature inside it proves the tenant id.
    fn open_grant(
        &self,
        key: HpkeKey,
        req: &ParkRequest,
        now: i64,
    ) -> Result<(ParkGrantV4, String), Refusal> {
        let aad = req.aad(&self.boot_id, self.policy_sha256())?;
        let raw = key.open(&req.sealed_grant, HPKE_INFO_PARK_V4, &aad)?;
        let grant = ParkGrantV4::open_self_signed(&raw, |g| &g.tenant_pub)?;
        let bound = grant.binding.grant_id == req.grant_id
            && grant.binding.broker_boot_id == self.boot_id
            && grant.challenge_id == req.challenge_id
            && grant.approved_worker_policy_sha256 == self.policy_sha256();
        check(bound, 400, "grant_binding_mismatch")?;
        let time_ok = grant.not_after > now && grant.not_after <= now + MAX_GRANT_TTL_SECS;
        check(time_ok, 400, "grant_not_after_invalid")?;
        let in_policy = self.policy.covers(
            &grant.allowed_worker_image_digests,
            &grant.allowed_worker_weights_hashes,
        );
        check(in_policy, 400, "grant_exceeds_policy")?;
        Ok((grant, sha256_hex(&raw)))
    }

    /// Releases a job's keys to an attested worker VM. The worker's token is verified before any
    /// answer, including one repeated from the cache because the first one got lost.
    pub fn release(&self, req: &ReleaseRequest, now: i64) -> Reply {
        let (broker_nonce, now) = {
            let g = self.lock_serving(now)?;
            let answered =
                |(job, _, key): &ReleaseKey| *job == req.job_id && *key == req.worker.x25519_pub;
            let known = g.grants.contains_key(&req.job_id) || g.releases.keys().any(answered);
            check(known, 409, "grant_not_found_or_consumed")?;
            let challenge = g.challenges.get(&req.challenge_id);
            let challenge = challenge.ok_or(refuse(409, "challenge_unknown_or_used"))?;
            (challenge.nonce, g.now)
        };
        let nonces = req
            .worker
            .eat_nonces(&broker_nonce, &self.boot_id, &req.job_id)?;
        let exp = AttestationExpectation {
            role: AttestationRole::Worker,
            workload: &self.policy.workload,
            eat_nonces: &nonces,
            time_check: TimeCheck::Live {
                now,
                max_age: WORKER_TOKEN_MAX_AGE_SECS,
            },
        };
        let att = verify_cs_pki_jwt(&req.worker_jwt, &self.roots.cs_anchors, &exp)?;

        let mut g = self.lock_serving(now)?;
        let instance = &att.instance_id;
        let cache_key = (req.job_id.clone(), instance.clone(), req.worker.x25519_pub);
        if let Some(cached) = g.releases.get(&cache_key) {
            return Ok(cached.reply.clone());
        }
        let burned = g.burned_instances.contains(instance);
        check(!burned, 409, "instance_id_already_burned")?;
        let room = g.burned_instances.len() < self.cfg.max_burned_instances;
        check(room, 503, "burned_table_full")?;
        let now = g.now;
        let parked = g.grants.get_mut(&req.job_id);
        let parked = parked.ok_or(refuse(409, "grant_not_found_or_consumed"))?;
        let grant = &parked.grant;
        let (images, weights) = (
            &grant.allowed_worker_image_digests,
            &grant.allowed_worker_weights_hashes,
        );
        let image_ok = images.contains(&att.image_digest);
        check(image_ok, 401, "worker_image_rejected_by_grant")?;
        let weights_ok = lists_weights(weights, &req.worker.weights_hash);
        check(weights_ok, 401, "worker_weights_rejected_by_grant")?;

        let envelope = ReleaseEnvelopeV4 {
            binding: grant.binding.clone(),
            keys: grant.keys.clone(),
        };
        let receipt = ReleaseReceiptV4 {
            binding: grant.binding.clone(),
            grant_digest: parked.digest.clone(),
            instance_id: instance.clone(),
            worker_image_digest: att.image_digest,
            worker: req.worker.clone(),
            worker_jwt_sha256: att.jwt_sha256_hex,
            broker_nonce,
            verified_at_unix: now,
        };
        let release = Release {
            receipt: receipt.sign_and_encode(&self.signing_key)?.to_vec(),
            sealed_envelope: hpke_seal(
                &req.worker.x25519_pub,
                HPKE_INFO_RELEASE_V4,
                &receipt.envelope_aad()?,
                &envelope.sign_and_encode(&self.signing_key)?,
            )?,
        };
        let reply = encode_message(&release)?.to_vec();

        parked.releases_used += 1;
        let exhausted = parked.releases_used >= parked.grant.max_instances;
        // For as long as this broker runs: it serves until its policy expires, and a VM can be kept
        // alive as long as that.
        g.burned_instances.insert(att.instance_id);
        if exhausted {
            g.retire(&req.job_id);
        }
        // A retry needs the same live challenge, so the answer is of no use for longer than that.
        let expires = now + CHALLENGE_TTL_SECS;
        let max_bytes = self.cfg.max_release_cache_bytes;
        if make_room(&mut g.releases, reply.len(), MAX_CACHED_REPLIES, max_bytes) {
            let reply = reply.clone();
            g.releases
                .insert(cache_key, CachedRelease { reply, expires });
        }
        Ok(reply)
    }

    /// Cancels a job for the tenant who parked it, before or after its last release. The signature
    /// must name this very grant: one for an earlier grant under the same job id is refused. The
    /// signed answer says how many VMs already got the keys, of how many that could. It holds no
    /// time, so a retry repeats it.
    pub fn cancel(&self, req: &CancelRequest, now: i64) -> Reply {
        let mut g = self.lock(now);
        let job = &req.job_id;
        let parked = g.grants.get(job).map(ParkedGrant::record);
        let retired = || g.retired.get(job).map(|r| r.record.clone());
        let known = parked.or_else(retired);
        let known = known.ok_or(refuse(409, "grant_not_found"))?;
        let signed = cancel_signing_input(job, &known.tenant_id, self.boot_id(), &known.digest)?;
        ed25519_verify(&known.tenant_pub, &signed, &req.tenant_sig)?;

        g.releases.retain(|(j, _, _), _| j != job);
        g.park_acks.remove(&known.grant_id);
        g.retire(job);
        let (used, max) = (known.releases_used, known.max_instances);
        let (used, max) = (used.to_string(), max.to_string());
        let parts = [&known.grant_id, job, &known.digest, &used, &max];
        self.acknowledge(CANCEL_ACK_V4, parts.map(String::as_str))
    }

    /// Drops whatever has expired. Every request does this too; a timer calls it when idle.
    pub fn sweep(&self, now: i64) {
        drop(self.lock(now));
    }

    /// A signed answer: what happened, at which broker boot, to what. It ends in the signature.
    fn acknowledge<const N: usize>(&self, what: &str, parts: [&str; N]) -> Reply {
        let body = encode_aad(what, &[&[self.boot_id()][..], &parts].concat())?;
        let sig = ed25519_sign(&self.signing_key, &signing_input(what, &body));
        Ok([&body[..], &sig].concat())
    }

    /// Locks the state for a request that needs a current worker policy.
    fn lock_serving(&self, now: i64) -> Result<MutexGuard<'_, Inner>, Refusal> {
        let g = self.lock(now);
        let current = g.now < self.policy.workload.expires_at;
        check(current, 503, "worker_policy_expired")?;
        Ok(g)
    }

    /// Locks the state, moves its clock forward and drops what has expired.
    fn lock(&self, now: i64) -> MutexGuard<'_, Inner> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = now.max(g.now);
        g.now = now;
        g.challenges.retain(|_, c| now < c.expires);
        g.park_acks.retain(|_, a| now < a.expires);
        g.releases.retain(|_, r| now < r.expires);
        let expired = |(_, p): &(&String, &ParkedGrant)| now >= p.grant.not_after;
        let expired = g.grants.iter().filter(expired).map(|(job, _)| job.clone());
        for job in expired.collect::<Vec<_>>() {
            g.retire(&job);
        }
        g.retired.retain(|_, r| now < r.expires);
        g
    }
}

impl Inner {
    /// Ends a grant, which wipes its keys. If a VM got them, the job id stays taken for one more grant
    /// lifetime. If none did, there is nothing to report later: the entry stays only for as long as
    /// a cancel may be repeated, and no longer than the grant would have lived.
    fn retire(&mut self, job_id: &str) {
        let Some(parked) = self.grants.remove(job_id) else {
            return;
        };
        let not_after = parked.grant.not_after;
        let expires = if parked.releases_used == 0 {
            not_after.min(self.now.saturating_add(PARK_ACK_TTL_SECS))
        } else {
            not_after.max(self.now) + MAX_GRANT_TTL_SECS
        };
        let retired = Retired {
            record: parked.record(),
            expires,
        };
        self.retired.insert(job_id.into(), retired);
    }
}

impl ParkAck {
    /// Repeats the first answer to an identical request; the grant id is taken for any other.
    fn answer(&self, request_digest: &str) -> Reply {
        let same = self.request_digest == request_digest;
        check(same, 409, "grant_id_conflict")?;
        Ok(self.reply.clone())
    }
}

/// Evicts the oldest answers until one of `incoming` bytes fits both limits. Returns `false`, and
/// evicts nothing, if it could never fit.
fn make_room<K: Hash + Eq + Clone>(
    cache: &mut HashMap<K, CachedRelease>,
    incoming: usize,
    max_entries: usize,
    max_bytes: usize,
) -> bool {
    if incoming > max_bytes || max_entries == 0 {
        return false;
    }
    let mut held: usize = cache.values().map(|c| c.reply.len()).sum();
    while cache.len() >= max_entries || held + incoming > max_bytes {
        let oldest = cache.iter().min_by_key(|(_, c)| c.expires);
        let Some(oldest) = oldest.map(|(k, _)| k.clone()) else {
            return false;
        };
        held -= cache.remove(&oldest).map_or(0, |c| c.reply.len());
    }
    true
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) use super::BrokerConfig;
    pub(crate) use crate::testkit::World;

    use super::*;
    use crate::testkit::{claims, grant, other_worker_image, set, tenant, weights, NOW};
    use tl_tee_core::json::{JsonValue, Obj};
    use tl_tee_core::wire::{decode_message, WorkerClaim, MAX_GRANT_INSTANCES};

    const RUNTIME: [u8; 32] = [0x5a; 32];

    pub(crate) fn broker(world: &World, cfg: BrokerConfig) -> BrokerState {
        let trust = world.verify();
        let broker = BrokerState::new(cfg, trust.roots, trust.worker_policy).unwrap();
        let nonces = broker.boot_nonces().unwrap();
        broker.refresh_boot_token(world.broker_jwt(NOW, &nonces), NOW);
        broker
    }

    fn setup(cfg: BrokerConfig) -> (World, BrokerState) {
        let world = World::new();
        let broker = broker(&world, cfg);
        (world, broker)
    }

    fn challenge(b: &BrokerState, now: i64) -> (BrokerChallengeV4, [u8; 32]) {
        let raw = b.issue_challenge([0xab; 32], now).unwrap();
        let signed = decode_message::<BrokerEvidence>(&raw).unwrap().challenge;
        let challenge = BrokerChallengeV4::decode_and_verify(&signed, &b.sign_pub).unwrap();
        (challenge, sha256(&signed))
    }

    fn seal(ch: &BrokerChallengeV4, g: &ParkGrantV4) -> ParkRequest {
        let raw = g.sign_and_encode(&tenant().0).unwrap();
        seal_raw(ch, g, &raw)
    }

    fn seal_raw(ch: &BrokerChallengeV4, g: &ParkGrantV4, raw: &[u8]) -> ParkRequest {
        let mut req = ParkRequest {
            challenge_id: ch.challenge_id.clone(),
            grant_id: g.binding.grant_id.clone(),
            sealed_grant: vec![],
        };
        let aad = req.aad(&ch.broker_boot_id, &ch.policy_sha256).unwrap();
        req.sealed_grant = hpke_seal(&ch.eph_x25519_pub, HPKE_INFO_PARK_V4, &aad, raw).unwrap();
        req
    }

    /// Checks the broker's signature under an acknowledgement and returns its texts.
    fn acknowledged(b: &BrokerState, what: &str, reply: &[u8]) -> Vec<String> {
        let (body, sig) = reply.split_last_chunk::<64>().unwrap();
        ed25519_verify(&b.sign_pub, &signing_input(what, body), sig).unwrap();
        decode_message(body).unwrap()
    }

    /// Parks a job that `edit` may change, and returns the broker's answer.
    fn park(b: &BrokerState, job: &str, now: i64, edit: impl Fn(&mut ParkGrantV4)) -> Reply {
        let (ch, _) = challenge(b, now);
        let mut g = grant(&ch, job, [9; 32]);
        edit(&mut g);
        b.park(seal(&ch, &g), now)
    }

    /// A worker VM that asks for `job` with a token the test CA really signed.
    struct Vm<'a> {
        world: &'a World,
        broker: &'a BrokerState,
        instance: &'a str,
        secret: [u8; 32],
    }

    impl Vm<'_> {
        fn key(&self) -> HpkeKey {
            HpkeKey::from_secret(&self.secret)
        }

        fn new<'a>(world: &'a World, broker: &'a BrokerState, instance: &'a str) -> Vm<'a> {
            let secret = random_bytes().unwrap();
            Vm {
                world,
                broker,
                instance,
                secret,
            }
        }

        fn request(&self, job: &str, now: i64, edit: impl Fn(&mut Obj)) -> ReleaseRequest {
            let (ch, nonce) = challenge(self.broker, now);
            let worker = WorkerClaim {
                x25519_pub: self.key().public(),
                ed25519_pub: [4; 32],
                weights_hash: weights(),
                runtime_manifest_hash: hex_encode(&RUNTIME),
            };
            let nonces = worker.eat_nonces(&nonce, self.broker.boot_id(), job);
            let role = AttestationRole::Worker;
            let mut claims = claims(role, self.instance, now, &nonces.unwrap());
            edit(&mut claims);
            ReleaseRequest {
                job_id: job.into(),
                challenge_id: ch.challenge_id,
                worker,
                worker_jwt: self.world.jwt(&claims),
            }
        }

        fn release(&self, job: &str, now: i64) -> Reply {
            self.broker.release(&self.request(job, now, |_| ()), now)
        }
    }

    /// The digest of the grant that is, or was, parked for `job`.
    fn digest_of(b: &BrokerState, job: &str) -> String {
        let g = held(b);
        let parked = g.grants.get(job).map(|p| p.digest.clone());
        let digest = parked.or_else(|| g.retired.get(job).map(|r| r.record.digest.clone()));
        digest.unwrap_or("00".repeat(32))
    }

    /// The tenant's signature that cancels the grant `digest` of `job` at the broker boot `boot`.
    fn cancel_request(job: &str, boot: &str, digest: &str) -> CancelRequest {
        let (kp, tenant_pub) = tenant();
        let msg = cancel_signing_input(job, &sha256_hex(&tenant_pub), boot, digest).unwrap();
        CancelRequest {
            job_id: job.into(),
            tenant_sig: ed25519_sign(&kp, &msg).into(),
        }
    }

    fn cancel(b: &BrokerState, job: &str, now: i64) -> Reply {
        b.cancel(&cancel_request(job, b.boot_id(), &digest_of(b, job)), now)
    }

    fn code(reply: Reply) -> (u16, &'static str) {
        let e = reply.expect_err("a refusal");
        (e.status, e.code)
    }

    fn held(b: &BrokerState) -> MutexGuard<'_, Inner> {
        b.inner.lock().unwrap()
    }

    #[test]
    fn a_job_goes_to_one_attested_vm_and_can_be_cancelled_afterwards() {
        let (world, b) = setup(BrokerConfig::default());
        let (ch, _) = challenge(&b, NOW);
        let g = grant(&ch, "job-1", [9; 32]);
        let req = || seal(&ch, &g);
        let first = req();
        let again = first.clone();
        let ack = b.park(first, NOW).unwrap();
        assert_eq!(b.park(again, NOW + 1).unwrap(), ack, "a retry is answered");
        // The same grant sealed again is a different request.
        assert_eq!(code(b.park(req(), NOW + 1)), (409, "grant_id_conflict"));
        let raw = g.sign_and_encode(&tenant().0).unwrap();
        let (kind, digest) = ("tl.park-ack/v4", sha256_hex(&raw));
        let not_after = g.not_after.to_string();
        assert_eq!(
            acknowledged(&b, kind, &ack),
            [
                kind,
                b.boot_id(),
                "grant-job-1",
                "job-1",
                &digest,
                &not_after
            ]
        );

        let vm = Vm::new(&world, &b, "111");
        let ask = vm.request("job-1", NOW + 2, |_| ());
        let reply = b.release(&ask, NOW + 2).unwrap();
        let answer: Release = decode_message(&reply).unwrap();
        let receipt = ReleaseReceiptV4::decode_and_verify(&answer.receipt, &b.sign_pub).unwrap();
        assert_eq!(receipt.instance_id, "111");
        assert_eq!(receipt.worker, ask.worker);
        let aad = receipt.envelope_aad().unwrap();
        let sealed = &answer.sealed_envelope;
        let raw = vm.key().open(sealed, HPKE_INFO_RELEASE_V4, &aad).unwrap();
        let envelope = ReleaseEnvelopeV4::decode_and_verify(&raw, &b.sign_pub).unwrap();
        assert!(envelope.binding == g.binding);
        assert_eq!(envelope.keys.bundle_keys, g.keys.bundle_keys);

        // The lost answer is repeated, but only after the token is verified again.
        assert_eq!(b.release(&ask, NOW + 3).unwrap(), reply);
        let forged = ReleaseRequest {
            worker_jwt: ask.worker_jwt.replace('.', ".A"),
            ..ask
        };
        assert_eq!(b.release(&forged, NOW + 3).unwrap_err().status, 401);
        let late = Vm::new(&world, &b, "222").release("job-1", NOW + 3);
        assert_eq!(code(late), (409, "grant_not_found_or_consumed"));

        let cancelled = cancel(&b, "job-1", NOW + 4).unwrap();
        let kind = "tl.cancel-ack/v4";
        assert_eq!(
            acknowledged(&b, kind, &cancelled),
            [kind, b.boot_id(), "grant-job-1", "job-1", &digest, "1", "1"]
        );
        assert_eq!(cancel(&b, "job-1", NOW + 9).unwrap(), cancelled);
        assert!(held(&b).releases.is_empty() && held(&b).park_acks.is_empty());
        let reused = park(&b, "job-1", NOW + 10, |_| ());
        assert_eq!(code(reused), (409, "job_already_exists"));

        // The VM that got a job's keys never gets another job's.
        park(&b, "job-2", NOW + 10, |_| ()).unwrap();
        let second = vm.release("job-2", NOW + 11);
        assert_eq!(code(second), (409, "instance_id_already_burned"));
    }

    #[test]
    fn a_cancelled_job_is_never_released_and_only_its_tenant_can_cancel() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let digest = digest_of(&b, "job-1");
        let mut other_job = cancel_request("job-2", b.boot_id(), &digest);
        other_job.job_id = "job-1".into();
        let mut other_tenant = cancel_request("job-1", b.boot_id(), &digest);
        let msg = cancel_signing_input("job-1", &sha256_hex(&tenant().1), b.boot_id(), &digest);
        let stranger = ed25519_generate().unwrap().0;
        other_tenant.tenant_sig = ed25519_sign(&stranger, &msg.unwrap()).into();
        for forged in [
            other_job,
            other_tenant,
            cancel_request("job-1", &"0a".repeat(32), &digest),
            cancel_request("job-1", b.boot_id(), &"0a".repeat(32)),
        ] {
            assert_eq!(b.cancel(&forged, NOW).unwrap_err().status, 401);
        }
        cancel(&b, "job-1", NOW + 1).unwrap();
        let late = Vm::new(&world, &b, "111").release("job-1", NOW + 2);
        assert_eq!(code(late), (409, "grant_not_found_or_consumed"));
        assert_eq!(code(cancel(&b, "job-9", NOW)), (409, "grant_not_found"));
    }

    /// A job id is free again once its retired entry expires. Whoever kept the old signature must not
    /// be able to cancel the job that is parked under it next.
    #[test]
    fn a_cancel_does_not_work_on_a_later_grant_with_the_same_job_id() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let first = cancel_request("job-1", b.boot_id(), &digest_of(&b, "job-1"));
        let ack = b.cancel(&first, NOW).unwrap();
        assert_eq!(b.cancel(&first, NOW + 1).unwrap(), ack, "the same grant");

        let later = NOW + PARK_ACK_TTL_SECS;
        assert_eq!(b.cancel(&first, later - 1).unwrap(), ack);
        assert_eq!(code(b.cancel(&first, later)), (409, "grant_not_found"));
        park(&b, "job-1", later, |_| ()).unwrap();
        let second = cancel_request("job-1", b.boot_id(), &digest_of(&b, "job-1"));
        assert_eq!(b.cancel(&first, later).unwrap_err().status, 401);
        // The replay changed nothing: the new grant is still there, and then retired as itself.
        Vm::new(&world, &b, "111").release("job-1", later).unwrap();
        assert_eq!(b.cancel(&first, later).unwrap_err().status, 401);
        assert_ne!(b.cancel(&second, later).unwrap(), ack);
    }

    #[test]
    fn grants_outside_the_policy_or_under_another_tenant_are_refused() {
        let (_, b) = setup(BrokerConfig::default());
        let mismatch = (400, "grant_binding_mismatch");
        type Edit = fn(&mut ParkGrantV4);
        let cases: [(Edit, (u16, &str)); 6] = [
            (|g| g.binding.broker_boot_id = "00".repeat(32), mismatch),
            (
                |g| g.approved_worker_policy_sha256 = "00".repeat(32),
                mismatch,
            ),
            (
                |g| g.allowed_worker_image_digests = vec![crate::testkit::digest("ee")],
                (400, "grant_exceeds_policy"),
            ),
            (
                |g| g.allowed_worker_weights_hashes = vec![crate::testkit::digest("ee")],
                (400, "grant_exceeds_policy"),
            ),
            (|g| g.not_after = NOW, (400, "grant_not_after_invalid")),
            (
                |g| g.not_after = NOW + 86_401,
                (400, "grant_not_after_invalid"),
            ),
        ];
        for (edit, want) in cases {
            assert_eq!(code(park(&b, "job-1", NOW, edit)), want);
        }

        // A grant signed with one key but naming another tenant does not open.
        let (ch, _) = challenge(&b, NOW);
        let g = grant(&ch, "job-1", [9; 32]);
        let raw = g.sign_and_encode(&tenant().0).unwrap();
        let resign = |body: &[u8]| {
            let sig = ed25519_sign(&tenant().0, &signing_input(ParkGrantV4::SCHEMA, body));
            [body, &sig].concat()
        };
        let own = g.binding.tenant_id.as_bytes();
        let at = raw.windows(64).position(|w| w == own).unwrap();
        let mut body = raw[..raw.len() - 64].to_vec();
        body[at..at + 64].fill(b'0');
        let refused = b.park(seal_raw(&ch, &g, &resign(&body)), NOW);
        assert_eq!(code(refused), (400, "tenant_id"));

        // The document itself caps the number of VMs: a client cannot even write a larger one.
        let (many, _) = challenge(&b, NOW);
        let mut g4 = grant(&many, "job-1", [9; 32]);
        g4.max_instances = MAX_GRANT_INSTANCES + 1;
        assert!(g4.sign_and_encode(&tenant().0).is_err());
        g4.max_instances = MAX_GRANT_INSTANCES;
        let raw = g4.sign_and_encode(&tenant().0).unwrap();
        // The count is the number just before the tenant's key, the last field.
        let mut body = raw[..raw.len() - 64].to_vec();
        let count = body.len() - 33;
        body[count] += 1;
        let refused = b.park(seal_raw(&many, &g4, &resign(&body)), NOW);
        assert_eq!(code(refused), (400, "grant bounds"));
        assert!(held(&b).grants.is_empty());
        // The challenge is spent either way.
        let retry = b.park(seal(&ch, &g), NOW);
        assert_eq!(code(retry), (409, "challenge_unknown_or_used"));
    }

    #[test]
    fn a_worker_must_attest_what_it_claims_and_match_the_grant() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let vm = Vm::new(&world, &b, "111");
        type Change = fn(&mut ReleaseRequest);
        let changes: [Change; 5] = [
            |r| r.worker.weights_hash = crate::testkit::digest("ee"),
            |r| r.worker.runtime_manifest_hash = "00".repeat(32),
            |r| r.worker.x25519_pub = [1; 32],
            |r| r.worker.ed25519_pub = [1; 32],
            |r| r.worker_jwt = r.worker_jwt.replacen('.', ".A", 2),
        ];
        for change in changes {
            let mut req = vm.request("job-1", NOW, |_| ());
            change(&mut req);
            let refused = b.release(&req, NOW).unwrap_err();
            assert!(matches!(refused.status, 400 | 401), "{refused:?}");
        }
        let stale = vm.request("job-1", NOW, |_| ());
        assert_eq!(
            code(b.release(&stale, NOW + 300)),
            (409, "challenge_unknown_or_used")
        );
        for (path, value, want) in [
            ("submods.container.restart_policy", "Always", "restart"),
            ("submods.gce.instance_id", "", "instance"),
        ] {
            let req = vm.request("job-1", NOW + 300, |c| set(c, path, JsonValue::str(value)));
            let refused = b.release(&req, NOW + 300).unwrap_err();
            assert!(refused.code.contains(want), "{refused:?}");
        }
        // In the policy, but not in this grant.
        let image = other_worker_image();
        let path = "submods.container.image_digest";
        let req = vm.request("job-1", NOW + 300, |c| set(c, path, JsonValue::str(&image)));
        let refused = b.release(&req, NOW + 300);
        assert_eq!(code(refused), (401, "worker_image_rejected_by_grant"));
        // None of that used the VM or the grant up.
        vm.release("job-1", NOW + 300).unwrap();
    }

    #[test]
    fn a_grant_is_parked_only_if_there_is_room_to_retire_it() {
        let cfg = BrokerConfig {
            max_jobs: 2,
            ..BrokerConfig::default()
        };
        let (world, b) = setup(cfg);
        park(&b, "job-1", NOW, |_| ()).unwrap();
        Vm::new(&world, &b, "111").release("job-1", NOW).unwrap();
        park(&b, "job-2", NOW, |g| g.max_instances = 2).unwrap();
        Vm::new(&world, &b, "112").release("job-2", NOW).unwrap();
        // One retired and one live (partially released) job fill the table.
        let full = park(&b, "job-3", NOW, |_| ());
        assert_eq!(code(full), (503, "grant_table_full"));
        // So a live job that expires always finds its place: its keys are gone, its id stays taken.
        b.sweep(NOW + 3600);
        assert!(held(&b).grants.is_empty() && held(&b).retired.contains_key("job-2"));
        let late = Vm::new(&world, &b, "222").release("job-2", NOW + 3601);
        assert_eq!(code(late), (409, "grant_not_found_or_consumed"));
        b.sweep(NOW + 3600 + MAX_GRANT_TTL_SECS);
        assert!(held(&b).retired.is_empty());
        park(&b, "job-3", NOW, |_| ()).unwrap();
    }

    /// S8: a clock that was set back must not make an old grant or an old token fresh again.
    #[test]
    fn a_clock_set_back_does_not_revive_old_grants_or_tokens() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let later = NOW + WORKER_TOKEN_MAX_AGE_SECS + 100;
        b.sweep(later);
        let over = park(&b, "job-2", NOW, |g| g.not_after = later);
        assert_eq!(code(over), (400, "grant_not_after_invalid"));
        let vm = Vm::new(&world, &b, "111");
        let old_token = vm.request("job-1", NOW, |_| ());
        let refused = b.release(&old_token, NOW).unwrap_err();
        assert_eq!(refused.status, 401, "{refused:?}");
        vm.release("job-1", later).unwrap();
    }

    #[test]
    fn limits_free_up_when_what_they_count_expires() {
        let cfg = BrokerConfig {
            max_challenges: 3,
            max_grants_per_tenant: 1,
            ..BrokerConfig::default()
        };
        let (world, b) = setup(cfg);
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let over = park(&b, "job-2", NOW, |_| ());
        assert_eq!(code(over), (429, "tenant_grant_cap_exceeded"));
        // A finished job still counts, for as long as its entry is kept.
        Vm::new(&world, &b, "111").release("job-1", NOW).unwrap();
        let over = park(&b, "job-2", NOW, |_| ());
        assert_eq!(code(over), (429, "tenant_grant_cap_exceeded"));
        for _ in 0..2 {
            challenge(&b, NOW);
        }
        let full = b.issue_challenge([0xab; 32], NOW);
        assert_eq!(code(full), (503, "challenge_table_full"));
        challenge(&b, NOW + 300);

        let kept = NOW + 3600 + MAX_GRANT_TTL_SECS;
        let over = park(&b, "job-2", kept - 1, |_| ());
        assert_eq!(code(over), (429, "tenant_grant_cap_exceeded"));
        park(&b, "job-2", kept, |_| ()).unwrap();
        // A clock that goes back does not bring anything back to life.
        b.sweep(NOW);
        assert_eq!(held(&b).now, kept);
    }

    /// CARB-02: a burn used to end after 48 hours, while a broker serves for weeks. A VM kept alive
    /// for that long could then get a second job's keys.
    #[test]
    fn a_vm_that_got_keys_is_refused_for_as_long_as_the_broker_runs() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let vm = Vm::new(&world, &b, "111");
        vm.release("job-1", NOW).unwrap();
        for days in [2, 3, 10, 39] {
            let (later, job) = (NOW + days * 86_400, format!("job-{days}"));
            park(&b, &job, later, |_| ()).unwrap();
            let again = vm.release(&job, later);
            assert_eq!(code(again), (409, "instance_id_already_burned"), "{days}");
            // The job itself is fine: another VM gets it.
            let other = format!("9{days}");
            let other = Vm::new(&world, &b, &other);
            other.release(&job, later).unwrap();
        }
    }

    #[test]
    fn a_full_list_of_burned_vms_refuses_new_ones_and_forgets_none() {
        let cfg = BrokerConfig {
            max_burned_instances: 2,
            ..BrokerConfig::default()
        };
        let (world, b) = setup(cfg);
        for id in ["1", "2", "3"] {
            park(&b, id, NOW, |_| ()).unwrap();
        }
        for id in ["1", "2"] {
            Vm::new(&world, &b, id).release(id, NOW).unwrap();
        }
        let later = NOW + 3599;
        let third = Vm::new(&world, &b, "3").release("3", later);
        assert_eq!(code(third), (503, "burned_table_full"));
        for id in ["1", "2"] {
            let again = Vm::new(&world, &b, id).release("3", later);
            assert_eq!(code(again), (409, "instance_id_already_burned"));
        }
        assert_eq!(held(&b).burned_instances.len(), 2);
        assert!(held(&b).grants.contains_key("3"), "the refusal used it up");
    }

    /// CARB-03: only live grants counted, so one tenant could fill the table of jobs for everybody by
    /// parking and cancelling, and each entry stayed for up to 48 hours.
    #[test]
    fn parking_and_cancelling_in_a_loop_does_not_get_past_the_tenant_cap() {
        let cfg = BrokerConfig {
            max_grants_per_tenant: 3,
            max_jobs: 10,
            ..BrokerConfig::default()
        };
        let (world, b) = setup(cfg);
        let long = |g: &mut ParkGrantV4| g.not_after = g.not_after - 3600 + MAX_GRANT_TTL_SECS;
        let mut parked = 0;
        for i in 0..20 {
            let job = format!("job-{i}");
            match park(&b, &job, NOW, long) {
                Ok(_) => parked += 1,
                Err(e) => assert_eq!((e.status, e.code), (429, "tenant_grant_cap_exceeded")),
            }
            let _ = cancel(&b, &job, NOW);
        }
        assert_eq!((parked, held(&b).retired.len()), (3, 3));

        // Other tenants still have room.
        let (ch, _) = challenge(&b, NOW);
        let (kp, tenant_pub) = ed25519_generate().unwrap();
        let mut g = grant(&ch, "other", [9; 32]);
        (g.tenant_pub, g.binding.tenant_id) = (tenant_pub, sha256_hex(&tenant_pub));
        let raw = g.sign_and_encode(&kp).unwrap();
        b.park(seal_raw(&ch, &g, &raw), NOW).unwrap();

        // A job that no VM got is gone after an hour, however long its grant was. One that was
        // released stays, and so does its answer to a cancel.
        let later = NOW + PARK_ACK_TTL_SECS;
        assert_eq!(code(park(&b, "x", later - 1, |_| ())).0, 429);
        park(&b, "x", later, long).unwrap();
        Vm::new(&world, &b, "111").release("x", later).unwrap();
        let ack = cancel(&b, "x", later).unwrap();
        let end = later + 2 * MAX_GRANT_TTL_SECS;
        assert_eq!(cancel(&b, "x", end - 1).unwrap(), ack);
        assert_eq!(code(cancel(&b, "x", end)), (409, "grant_not_found"));

        // A short grant's entry does not outlive the grant.
        park(&b, "y", end, |g| g.not_after = end + 60).unwrap();
        cancel(&b, "y", end).unwrap();
        cancel(&b, "y", end + 59).unwrap();
        assert_eq!(code(cancel(&b, "y", end + 60)), (409, "grant_not_found"));

        // An unreleased grant that expires on its own is pruned in the same lock acquisition,
        // without needing an extra sweep first.
        let cfg_exp = BrokerConfig {
            max_grants_per_tenant: 2,
            ..BrokerConfig::default()
        };
        let (_, b_exp) = setup(cfg_exp);
        let ttl_end = NOW + 120;
        park(&b_exp, "e1", NOW, |g| g.not_after = ttl_end).unwrap();
        park(&b_exp, "e2", NOW, |g| g.not_after = ttl_end).unwrap();
        assert_eq!(code(park(&b_exp, "e3", NOW, |_| ())).0, 429);
        // No intermediate sweep: first park at `ttl_end` retires e1/e2 and prunes them immediately.
        park(&b_exp, "e3", ttl_end, |_| ()).unwrap();
        assert_eq!(held(&b_exp).retired.len(), 0);
        assert_eq!(
            code(cancel(&b_exp, "e1", ttl_end)),
            (409, "grant_not_found")
        );
    }

    #[test]
    fn repeated_answers_stay_within_the_byte_limit() {
        let mut cache = HashMap::new();
        let entry = |len, expires| CachedRelease {
            reply: vec![0; len],
            expires,
        };
        for (key, len) in [(1, 40), (2, 40), (3, 40)] {
            assert!(make_room(&mut cache, len, 10, 100));
            cache.insert(key, entry(len, key));
        }
        let mut keys: Vec<_> = cache.keys().copied().collect();
        keys.sort_unstable();
        assert_eq!(keys, [2, 3], "the oldest one went");
        assert!(make_room(&mut cache, 1, 2, 100) && cache.len() == 1);
        // What can never fit costs nobody else their answer.
        cache.insert(4, entry(40, 4));
        for (len, entries, bytes) in [(101, 10, 100), (1, 0, 100), (usize::MAX, 10, 100)] {
            assert!(!make_room(&mut cache, len, entries, bytes));
            assert_eq!(cache.len(), 2, "{len} bytes evicted an answer");
        }

        // A broker with no room for even one answer still releases; it just cannot repeat it.
        let cfg = BrokerConfig {
            max_release_cache_bytes: 1,
            ..BrokerConfig::default()
        };
        let (world, b) = setup(cfg);
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let vm = Vm::new(&world, &b, "111");
        let ask = vm.request("job-1", NOW, |_| ());
        b.release(&ask, NOW).unwrap();
        assert!(held(&b).releases.is_empty());
        let lost = b.release(&ask, NOW);
        assert_eq!(code(lost), (409, "grant_not_found_or_consumed"));
    }

    #[test]
    fn health_reports_a_missing_or_old_token_and_an_expired_policy() {
        let world = World::new();
        let trust = world.verify();
        let policy_end = trust.worker_policy.workload.expires_at;
        let cfg = BrokerConfig::default();
        let b = BrokerState::new(cfg, trust.roots, trust.worker_policy).unwrap();
        let status = |now| {
            let mut o = Obj::parse_strict(&b.health(now)).unwrap();
            o.take::<String>("status").unwrap()
        };
        assert_eq!(status(NOW), "unattested");
        let early = b.issue_challenge([0xab; 32], NOW);
        assert_eq!(code(early), (503, "broker_unattested"));
        b.refresh_boot_token("a.b.c".into(), NOW);
        assert_eq!(status(NOW + 1500), "ok");
        assert_eq!(status(NOW + 1501), "token_expired");
        b.refresh_boot_token("a.b.c".into(), policy_end);
        assert_eq!(status(policy_end), "policy_expired");
        let expired = b.issue_challenge([0xab; 32], policy_end);
        assert_eq!(code(expired), (503, "worker_policy_expired"));
    }

    /// S6: anyone may ask for `/health`, so it must not walk every table under the lock.
    #[test]
    fn health_leaves_the_tables_to_the_timer() {
        let (_, b) = setup(BrokerConfig::default());
        challenge(&b, NOW);
        b.health(NOW + 301);
        assert_eq!(held(&b).challenges.len(), 1);
        b.sweep(NOW + 301);
        assert!(held(&b).challenges.is_empty());
    }
}
