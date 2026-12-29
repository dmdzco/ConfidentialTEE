//! The broker's state machine: challenge, park, release, cancel. Tokens are verified and grants are
//! opened outside the lock. What must be one step runs inside it: `release` checks that a VM and a
//! grant are still unused, signs the receipt and the envelope, seals the envelope and marks both
//! used, all under the lock, so no failure can use one up without an answer. Challenges,
//! acknowledgements and cancels are signed or checked under it too.
//!
//! All times are Unix seconds and never go backwards: the state keeps the latest time it was given, and
//! every check uses that one. The host sets the wall clock of its VMs, so a server does not pass it on
//! as it is. The broker's clock starts at the time that Google signed in this broker's first token and
//! goes on with the monotonic clock. Only a later token moves it forward. From then on the
//! host's clock is only compared with it, by [`BrokerState::trusted_now`].
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::Ed25519KeyPair;
use tl_tee_core::attest::{
    verify_cs_pki_jwt, verify_token, AttestationExpectation, AttestationRole, BrokerEvidence,
    TimeCheck, BROKER_TOKEN_MAX_AGE_SECS, MAX_CLOCK_SKEW_SECS,
};
use tl_tee_core::crypto::{
    ed25519_generate, ed25519_sign, ed25519_verify, hpke_seal, random_bytes, sha256, sha256_hex,
    HpkeKey,
};
use tl_tee_core::trust::{RootsV1, VerifiedWorkerPolicy};
use tl_tee_core::wire::{
    broker_boot_eat_nonces, cancel_signing_input, encode_aad, encode_message, lists_weights,
    signing_input, BrokerChallengeV4, Codec, Document, Fields, ParkGrantV4, ParkRequest, Release,
    ReleaseEnvelopeV4, ReleaseReceiptV4, ReleaseRequest, BROKER_AUDIENCE_V4, CANCEL_ACK_V4,
    GRANT_TTL_SECS, HPKE_INFO_PARK_V4, HPKE_INFO_RELEASE_V4, PARK_ACK_V4,
};
use tl_tee_core::{hex_encode, CoreError, CoreResult};
use zeroize::Zeroizing;

use crate::http1::{check, refuse, Refusal};

/// How often the boot token is replaced. Verifiers refuse one older than
/// [`BROKER_TOKEN_MAX_AGE_SECS`], and so does this broker, so half of that is left for retries, and
/// `/health` turns bad while clients can still use the old token.
pub const BOOT_JWT_REFRESH_SECS: i64 = 900;
const BOOT_JWT_HEALTH_TTL_SECS: i64 = 1500;
const _: () = assert!(
    BOOT_JWT_REFRESH_SECS < BOOT_JWT_HEALTH_TTL_SECS
        && BOOT_JWT_HEALTH_TTL_SECS < BROKER_TOKEN_MAX_AGE_SECS
);
const WORKER_TOKEN_MAX_AGE_SECS: i64 = 900;
/// How far the host's clock may be from the broker's own before nothing is served.
const MAX_CLOCK_JUMP_SECS: u64 = 120;

const MAX_GRANT_TTL_SECS: i64 = GRANT_TTL_SECS.end().cast_signed();
const CHALLENGE_TTL_SECS: i64 = 300;
/// How long a release is repeated to the worker that got it, counted from the release.
const RELEASE_CACHE_TTL_SECS: i64 = 300;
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
    /// gets keys until the broker starts again, with a new identity and no grants. `/health` says how
    /// full it is. An id is at most 20 digits, so a full list takes well under 100 MB.
    pub max_burned_instances: usize,
    pub max_release_cache_bytes: usize,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            max_challenges: 16_384,
            max_grants_per_tenant: 8,
            max_jobs: 65_536,
            max_burned_instances: 1 << 20,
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
    /// The X25519 key. It has its own place on the heap, where it is made and wiped: a table that grows
    /// moves its entries and frees the old ones as they are.
    key: Box<Zeroizing<[u8; 32]>>,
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
    job_id: String,
    grant_digest: String,
    reply: Vec<u8>,
    request_digest: String,
    expires: i64,
}

struct CachedRelease {
    reply: Vec<u8>,
    /// The challenge it answered. A retry is still checked against it once the challenge itself is gone.
    challenge_id: String,
    broker_nonce: [u8; 32],
    expires: i64,
}

/// Job, VM instance and the worker's X25519 key.
type ReleaseKey = (String, String, [u8; 32]);

/// A wall clock that was set once and goes on with the monotonic clock.
struct Clock {
    wall: i64,
    since: Instant,
}

impl Clock {
    fn starting(wall: i64) -> Self {
        let since = Instant::now();
        Self { wall, since }
    }

    fn now(&self) -> i64 {
        let passed = self.since.elapsed().as_secs().cast_signed();
        self.wall.saturating_add(passed)
    }
}

#[derive(Default)]
struct Inner {
    now: i64,
    /// Starts for good with the first boot token. Before that it is only what the host said.
    clock: Option<Clock>,
    boot_jwt: String,
    /// When Google signed the boot token, as it says itself.
    boot_iat: i64,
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
    #[cfg(test)]
    test_before_park_lock2: tests::TestLock2Hook,
    #[cfg(test)]
    test_before_release_lock2: tests::TestLock2Hook,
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
            #[cfg(test)]
            test_before_park_lock2: Mutex::default(),
            #[cfg(test)]
            test_before_release_lock2: Mutex::default(),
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

    /// Takes a new boot token if Google signed it for this very boot, and returns whether it did. The
    /// time it was signed is one that the host cannot choose, so from then on it is no earlier here. A
    /// token that is broken, too old to serve, or older than the one in use changes nothing.
    ///
    /// The first token sets the broker's clock, whatever the host said before. It names this boot's own
    /// nonces, so it was signed moments ago. A clock started from a fast host would stay fast: clients
    /// would refuse its challenges, and once the host was right again every request would be refused.
    pub fn refresh_boot_token(&self, jwt: String, now: i64) -> bool {
        let verify = |nonces: [String; 2]| {
            verify_token(&jwt, &self.roots.cs_anchors, BROKER_AUDIENCE_V4, &nonces)
        };
        let Ok(iat) = self.boot_nonces().and_then(verify) else {
            return false;
        };
        let mut g = self.held();
        let fresh = now.max(g.now).saturating_sub(iat) <= BROKER_TOKEN_MAX_AGE_SECS;
        if !fresh || iat < g.boot_iat {
            return false;
        }
        let first = g.boot_jwt.is_empty();
        (g.boot_jwt, g.boot_iat) = (jwt, iat);
        g.now = g.now.max(iat);
        if first || g.clock.as_ref().is_none_or(|c| c.now() < iat) {
            g.clock = Some(Clock::starting(iat));
        }
        true
    }

    /// The time at which to serve a request, given what the host's clock says now. It is the broker's
    /// own, which `main` has started from a boot token before it serves anyone. A host whose clock is
    /// behind Google's, is too far from the broker's or has jumped gets no answer until it is right
    /// again. That changes nothing here: a grant must not expire because the host claims that days have
    /// passed.
    pub fn trusted_now(&self, host: i64) -> Result<i64, Refusal> {
        let mut g = self.held();
        let earliest = g.boot_iat;
        let behind = host < earliest.saturating_sub(MAX_CLOCK_SKEW_SECS);
        check(!behind, 503, "clock_behind_attestation")?;
        // Without a token there is only the host to ask. The first token replaces what it said.
        let now = g.clock.get_or_insert_with(|| Clock::starting(host)).now();
        let close = host.abs_diff(now) <= MAX_CLOCK_JUMP_SECS;
        check(close, 503, "clock_jumped").map(|()| now)
    }

    /// The broker's own time, for its own chores. It does not ask the host.
    pub fn own_now(&self) -> i64 {
        let g = self.held();
        g.clock.as_ref().map_or(g.now, Clock::now)
    }

    /// Answers `/health` in JSON, for probes. Anyone may ask, so this never sweeps the tables.
    pub fn health(&self, now: i64) -> Vec<u8> {
        let g = self.held();
        let now = now.max(g.now);
        let status = if g.boot_jwt.is_empty() {
            "unattested"
        } else if now > g.boot_iat + BOOT_JWT_HEALTH_TTL_SECS {
            "token_expired"
        } else if now >= self.policy.workload.expires_at {
            "policy_expired"
        } else {
            "ok"
        };
        let (boot, policy, grants) = (&self.boot_id, self.policy_sha256(), g.grants.len());
        let (burned, most) = (g.burned_instances.len(), self.cfg.max_burned_instances);
        format!(
            r#"{{"boot_id":"{boot}","burned":{burned},"burned_max":{most},"parked_grants":{grants},"policy_sha256":"{policy}","status":"{status}"}}"#
        )
        .into_bytes()
    }

    /// Answers `/attest`: the boot token, and a signed challenge with its own X25519 key. A client
    /// parks one grant to that key; a worker binds its token to the challenge.
    pub fn issue_challenge(&self, client_nonce: [u8; 32], now: i64) -> Reply {
        let mut key = Box::new(Zeroizing::new([0; 32]));
        let made = SystemRandom::new().fill(&mut key[..]);
        made.map_err(|_| refuse(500, "no_randomness"))?;
        let challenge_id = hex_encode(&random_bytes::<16>()?);
        let mut g = self.lock_serving(now)?;
        check(!g.boot_jwt.is_empty(), 503, "broker_unattested")?;
        // Every client would refuse it, after it has done all its work.
        let fresh = g.now - g.boot_iat <= BROKER_TOKEN_MAX_AGE_SECS;
        check(fresh, 503, "boot_token_stale")?;
        let room = g.challenges.len() < self.cfg.max_challenges;
        check(room, 503, "challenge_table_full")?;
        let expires = g.now + CHALLENGE_TTL_SECS;
        let challenge = BrokerChallengeV4 {
            challenge_id: challenge_id.clone(),
            client_nonce,
            eph_x25519_pub: HpkeKey::from_secret(&key).public(),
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

    /// Parks a grant. Its challenge is used up in the same step that parks it, or by a grant that can
    /// never be parked. If the broker only has no room now, the challenge stays: the client can send the
    /// very same request again until the challenge expires. Of two identical requests at once, both get
    /// the one answer.
    pub fn park(&self, req: ParkRequest, now: i64) -> Reply {
        let digest = sha256_hex(&encode_message(&req)?);
        let spent = refuse(409, "challenge_unknown_or_used");
        let (key, now) = {
            let g = self.lock_serving(now)?;
            if let Some(ack) = g.park_acks.get(&req.grant_id) {
                return ack.answer(&digest);
            }
            let challenge = g.challenges.get(&req.challenge_id).ok_or(spent)?;
            (HpkeKey::from_secret(&challenge.key), g.now)
        };
        let opened = self.open_grant(key, &req, now);
        #[cfg(test)]
        if let Some(hook) = self.test_before_park_lock2.lock().unwrap().take() {
            hook(self);
        }

        let mut g = self.lock_serving(now)?;
        if let Some(ack) = g.park_acks.get(&req.grant_id) {
            return ack.answer(&digest);
        }
        // Another request may have used it while this one was opened.
        check(
            g.challenges.contains_key(&req.challenge_id),
            409,
            spent.code,
        )?;
        let new = opened.and_then(|(grant, grant_digest)| {
            check(grant.not_after > g.now, 400, "grant_not_after_invalid")?;
            let job = &grant.binding.job_id;
            let used = g.retired.contains_key(job) || g.grants.contains_key(job);
            check(!used, 409, "job_already_exists").map(|()| (grant, grant_digest))
        });
        if new.is_err() {
            g.challenges.remove(&req.challenge_id);
        }
        let (grant, grant_digest) = new?;
        let b = &grant.binding;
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
            job_id: b.job_id.clone(),
            grant_digest: grant_digest.clone(),
            reply: reply.clone(),
            request_digest: digest,
            expires: g.now + PARK_ACK_TTL_SECS,
        };
        g.challenges.remove(&req.challenge_id);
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
    /// answer, including one repeated from the cache because the first one got lost. An answer is
    /// repeated for [`RELEASE_CACHE_TTL_SECS`], also when the challenge expires before that.
    pub fn release(&self, req: &ReleaseRequest, now: i64) -> Reply {
        let spent = refuse(409, "challenge_unknown_or_used");
        let (broker_nonce, live, now) = {
            let g = self.lock_serving(now)?;
            let answered =
                |(job, _, key): &ReleaseKey| *job == req.job_id && *key == req.worker.x25519_pub;
            let known = g.grants.contains_key(&req.job_id) || g.releases.keys().any(answered);
            check(known, 409, "grant_not_found_or_consumed")?;
            let challenge = g.challenges.get(&req.challenge_id).map(|c| c.nonce);
            let repeated = || {
                let mut releases = g.releases.iter();
                let same = releases
                    .find(|(key, cached)| answered(key) && cached.challenge_id == req.challenge_id);
                same.map(|(_, cached)| cached.broker_nonce)
            };
            let nonce = challenge.or_else(repeated).ok_or(spent)?;
            (nonce, challenge.is_some(), g.now)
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
        #[cfg(test)]
        if let Some(hook) = self.test_before_release_lock2.lock().unwrap().take() {
            hook(self);
        }

        let mut g = self.lock_serving(now)?;
        let now = g.now;
        let att_time_ok = now < att.expires
            && now >= att.iat.saturating_sub(MAX_CLOCK_SKEW_SECS)
            && now.saturating_sub(att.iat) <= WORKER_TOKEN_MAX_AGE_SECS;
        check(att_time_ok, 401, "worker_token_expired")?;
        let instance = &att.instance_id;
        let cache_key = (req.job_id.clone(), instance.clone(), req.worker.x25519_pub);
        if let Some(cached) = g.releases.get(&cache_key) {
            check(cached.challenge_id == req.challenge_id, 409, spent.code)?;
            return Ok(cached.reply.clone());
        }
        // An expired or consumed challenge is good for the answer it already got, and for no new one.
        check(
            live && g.challenges.contains_key(&req.challenge_id),
            409,
            spent.code,
        )?;
        let burned = g.burned_instances.contains(instance);
        check(!burned, 409, "instance_id_already_burned")?;
        let room = g.burned_instances.len() < self.cfg.max_burned_instances;
        check(room, 503, "burned_table_full")?;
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
        g.challenges.remove(&req.challenge_id);
        if exhausted {
            g.retire(&req.job_id);
        }
        let max_bytes = self.cfg.max_release_cache_bytes;
        if make_room(&mut g.releases, reply.len(), MAX_CACHED_REPLIES, max_bytes) {
            let cached = CachedRelease {
                reply: reply.clone(),
                challenge_id: req.challenge_id.clone(),
                broker_nonce,
                expires: now + RELEASE_CACHE_TTL_SECS,
            };
            g.releases.insert(cache_key, cached);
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
        if g.park_acks
            .get(&known.grant_id)
            .is_some_and(|ack| ack.job_id == *job && ack.grant_digest == known.digest)
        {
            g.park_acks.remove(&known.grant_id);
        }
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

    /// Locks the state as it is.
    fn held(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Locks the state, moves its clock forward and drops what has expired.
    fn lock(&self, now: i64) -> MutexGuard<'_, Inner> {
        let mut g = self.held();
        let now = if let Some(clock) = &g.clock {
            clock.now().max(now).max(g.now)
        } else {
            now.max(g.now)
        };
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
            not_after.max(self.now).saturating_add(MAX_GRANT_TTL_SECS)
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
    pub(super) type TestLock2Hook = Mutex<Option<Box<dyn FnOnce(&BrokerState) + Send>>>;

    use super::*;
    use crate::testkit::{claims, grant, other_worker_image, set, tenant, weights, NOW};
    use tl_tee_core::json::{JsonValue, Obj};
    use tl_tee_core::wire::{decode_message, WorkerClaim, MAX_GRANT_INSTANCES};

    const RUNTIME: [u8; 32] = [0x5a; 32];

    pub(crate) fn broker(world: &World, cfg: BrokerConfig) -> BrokerState {
        let trust = world.verify();
        let broker = BrokerState::new(cfg, trust.roots, trust.worker_policy).unwrap();
        assert!(attest(world, &broker, NOW, NOW));
        broker
    }

    fn setup(cfg: BrokerConfig) -> (World, BrokerState) {
        let world = World::new();
        let broker = broker(&world, cfg);
        (world, broker)
    }

    /// Gives the broker a token of its own that was signed at `iat`.
    fn attest(world: &World, b: &BrokerState, iat: i64, now: i64) -> bool {
        let nonces = b.boot_nonces().unwrap();
        b.refresh_boot_token(world.broker_jwt(iat, &nonces), now)
    }

    /// A challenge from a broker that has kept its token fresh up to `now`.
    fn challenge(b: &BrokerState, now: i64) -> (BrokerChallengeV4, [u8; 32]) {
        let attested = held(b).now.max(now);
        held(b).boot_iat = attested;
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
        // The two refused parks kept their challenges; the release consumed its own.
        let third = b.issue_challenge([0xab; 32], NOW);
        assert!(third.is_ok());
        let full = b.issue_challenge([0xcd; 32], NOW);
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
            challenge_id: String::new(),
            broker_nonce: [0; 32],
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
        // The token's age counts from when it was signed, not from when it was fetched.
        assert!(attest(&world, &b, NOW - 100, NOW));
        assert_eq!(status(NOW + 1400), "ok");
        assert_eq!(status(NOW + 1401), "token_expired");
        assert!(attest(&world, &b, policy_end, policy_end));
        assert_eq!(status(policy_end), "policy_expired");
        let expired = b.issue_challenge([0xab; 32], policy_end);
        assert_eq!(code(expired), (503, "worker_policy_expired"));
    }

    /// RT2A-M3: the list fills up without a word, and then nobody gets keys any more.
    #[test]
    fn health_says_how_full_the_list_of_burned_vms_is() {
        assert_eq!(BrokerConfig::default().max_burned_instances, 1_048_576);
        let (world, b) = setup(BrokerConfig::default());
        let burned = || {
            let raw = b.health(NOW);
            let mut o = Obj::parse_strict(&raw).unwrap();
            let counts = ["burned", "burned_max", "parked_grants"].map(|k| o.take::<u64>(k));
            counts.map(Result::unwrap)
        };
        assert_eq!(burned(), [0, 1_048_576, 0]);
        park(&b, "job-1", NOW, |g| g.max_instances = 2).unwrap();
        Vm::new(&world, &b, "111").release("job-1", NOW).unwrap();
        assert_eq!(burned(), [1, 1_048_576, 1]);
    }

    /// RT2A-L4: a token cut short on its way was served for 900 seconds, and every client refused it.
    #[test]
    fn a_token_that_is_not_this_boots_own_or_not_whole_replaces_nothing() {
        let (world, b) = setup(BrokerConfig::default());
        let (_, other) = setup(BrokerConfig::default());
        let nonces = b.boot_nonces().unwrap();
        let good = world.broker_jwt(NOW + 10, &nonces);
        let worker = claims(AttestationRole::Worker, "111", NOW + 10, &nonces);
        let kept = held(&b).boot_jwt.clone();
        for (jwt, why) in [
            (good[..good.len() - 4].into(), "cut short"),
            (good.replacen('.', ".A", 1), "changed"),
            ("a.b.c".into(), "no token"),
            (String::new(), "nothing"),
            (
                world.broker_jwt(NOW + 10, &other.boot_nonces().unwrap()),
                "of another boot",
            ),
            (world.jwt(&worker), "for another audience"),
            (
                world.broker_jwt(NOW - 1, &nonces),
                "older than the one in use",
            ),
        ] {
            assert!(!b.refresh_boot_token(jwt, NOW + 10), "{why}");
            let g = held(&b);
            assert!(
                g.boot_jwt == kept && (g.boot_iat, g.now) == (NOW, NOW),
                "{why}"
            );
        }
        assert!(b.refresh_boot_token(good.clone(), NOW + 10));
        assert!(
            b.refresh_boot_token(good, NOW + 11),
            "the launcher may give the same one twice"
        );
        // One that is already too old to serve is no better than none.
        assert!(!attest(&world, &b, NOW + 20, NOW + 20 + 1801));
        assert!(attest(&world, &b, NOW + 20, NOW + 20 + 1800));
    }

    #[test]
    fn a_token_that_no_client_would_take_is_not_handed_out() {
        let (world, b) = setup(BrokerConfig::default());
        assert!(b.issue_challenge([1; 32], NOW + 1800).is_ok());
        let stale = b.issue_challenge([1; 32], NOW + 1801);
        assert_eq!(code(stale), (503, "boot_token_stale"));
        assert!(attest(&world, &b, NOW + 1801, NOW + 1801));
        assert!(b.issue_challenge([1; 32], NOW + 1801).is_ok());
    }

    /// RT2A-M1: a host that starts the VM with an old clock could use tokens and grants of that time.
    #[test]
    fn the_time_google_signed_is_the_earliest_time_the_broker_believes() {
        let world = World::new();
        let trust = world.verify();
        let cfg = BrokerConfig::default();
        let b = BrokerState::new(cfg, trust.roots, trust.worker_policy).unwrap();
        let day = 86_400;
        assert_eq!(b.trusted_now(NOW - day), Ok(NOW - day));
        assert!(attest(&world, &b, NOW, b.own_now()));
        assert_eq!(held(&b).now, NOW);
        assert!((NOW..NOW + 5).contains(&b.own_now()));

        let behind = Err(refuse(503, "clock_behind_attestation"));
        for (host, ok) in [
            (NOW - day, false),
            (NOW - 61, false),
            (NOW - 60, true),
            (NOW, true),
        ] {
            let now = b.trusted_now(host);
            assert_eq!(now.is_ok(), ok, "{host}");
            assert!(now == behind || now.unwrap() >= NOW, "{host}");
        }
        // The token itself starts the clock, so a host that is slow then cannot start it earlier.
        let (_, b) = setup(BrokerConfig::default());
        assert_eq!(b.trusted_now(NOW - 61), behind);
        assert!((NOW..NOW + 5).contains(&b.own_now()));
        assert!(b.trusted_now(NOW - 60).unwrap() >= NOW);
    }

    /// H2, BU-02: the clock started from the host's, before the first token, and a token could only move
    /// it forward. A host that was fast at boot left it fast for good.
    #[test]
    fn a_host_that_is_fast_at_boot_does_not_set_the_brokers_clock() {
        let jumped = Err(refuse(503, "clock_jumped"));
        // Whether or not the host's clock was asked before the token came.
        for asked_before in [false, true] {
            let world = World::new();
            let trust = world.verify();
            let cfg = BrokerConfig::default();
            let b = BrokerState::new(cfg, trust.roots, trust.worker_policy).unwrap();
            let fast = NOW + 600;
            if asked_before {
                assert_eq!(b.trusted_now(fast), Ok(fast));
            }
            assert!(attest(&world, &b, NOW, b.own_now()));
            assert!((NOW..NOW + 5).contains(&b.own_now()));

            // While the host is wrong nothing is served, and that leaves no trace.
            assert_eq!(b.trusted_now(fast), jumped);
            assert_eq!(b.trusted_now(fast + 1), jumped);
            assert!((NOW..NOW + 5).contains(&b.own_now()));

            // NTP sets the host back: all is well at once, and a challenge has the right time.
            let now = b.trusted_now(NOW).unwrap();
            assert!((NOW..NOW + 5).contains(&now));
            let raw = b.issue_challenge([0xab; 32], now).unwrap();
            let signed = decode_message::<BrokerEvidence>(&raw).unwrap().challenge;
            let ch = BrokerChallengeV4::decode_and_verify(&signed, &b.sign_pub).unwrap();
            assert!((NOW..NOW + 5).contains(&ch.issued_at), "{}", ch.issued_at);

            // A jump while serving is still refused, and ends no grant and no challenge.
            park(&b, "job-1", now, |_| ()).unwrap();
            for host in [NOW + 200, NOW + 86_400] {
                assert_eq!(b.trusted_now(host), jumped, "{host}");
            }
            b.sweep(b.own_now());
            assert!(held(&b).grants.contains_key("job-1"));
            assert_eq!(held(&b).challenges.len(), 1);
            let now = b.trusted_now(NOW + 1).unwrap();
            Vm::new(&world, &b, "111").release("job-1", now).unwrap();
        }
    }

    /// H2: nor does a slow host. It is served as soon as its clock is right, not one token later.
    #[test]
    fn a_host_that_is_slow_at_boot_is_served_once_its_clock_is_right() {
        let world = World::new();
        let trust = world.verify();
        let cfg = BrokerConfig::default();
        let b = BrokerState::new(cfg, trust.roots, trust.worker_policy).unwrap();
        assert!(attest(&world, &b, NOW, b.own_now()));
        let behind = Err(refuse(503, "clock_behind_attestation"));
        for host in [NOW - 86_400, NOW - 600, NOW - 61] {
            assert_eq!(b.trusted_now(host), behind, "{host}");
        }
        // The broker's clock ran on from the token while the host was refused.
        let earlier = Instant::now().checked_sub(std::time::Duration::from_secs(600));
        if let Some(since) = earlier {
            held(&b).clock.as_mut().unwrap().since = since;
            assert!((NOW + 600..NOW + 605).contains(&b.trusted_now(NOW + 600).unwrap()));
        }
    }

    /// H6: a retry had to find the challenge as well, which expires before the answer does.
    #[test]
    fn a_lost_release_is_repeated_after_its_challenge_expired() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let vm = Vm::new(&world, &b, "111");
        let ask = vm.request("job-1", NOW, |_| ());
        let reply = b.release(&ask, NOW + 290).unwrap();

        let late = NOW + 305;
        assert_eq!(b.release(&ask, late).unwrap(), reply);
        assert!(!held(&b).challenges.contains_key(&ask.challenge_id));

        // It is still only for the worker that attested to that very challenge.
        type Change = fn(&mut ReleaseRequest);
        let changes: [(Change, u16); 6] = [
            (|r| r.worker_jwt = r.worker_jwt.replace('.', ".A"), 401),
            (
                |r| r.worker.weights_hash = crate::testkit::digest("ee"),
                401,
            ),
            (|r| r.worker.ed25519_pub = [1; 32], 401),
            (|r| r.worker.x25519_pub = [1; 32], 409),
            (|r| r.challenge_id = "00".repeat(16), 409),
            (|r| r.job_id = "job-2".into(), 409),
        ];
        for (i, (change, status)) in changes.into_iter().enumerate() {
            let mut forged = ask.clone();
            change(&mut forged);
            assert_eq!(b.release(&forged, late).unwrap_err().status, status, "{i}");
        }

        // The answer lives as long after the release as it should, and no longer.
        let end = NOW + 290 + RELEASE_CACHE_TTL_SECS;
        assert_eq!(b.release(&ask, end - 1).unwrap(), reply);
        let over = b.release(&ask, end);
        assert_eq!(code(over), (409, "grant_not_found_or_consumed"));
    }

    /// H6: the expired challenge must not open the way to anything but that one answer.
    #[test]
    fn an_expired_challenge_repeats_an_answer_and_releases_nothing_new() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |g| g.max_instances = 2).unwrap();
        let vm = Vm::new(&world, &b, "111");
        let ask = vm.request("job-1", NOW, |_| ());
        // Another VM attests to the same challenge with the same key.
        let nonce = held(&b).challenges[&ask.challenge_id].nonce;
        let nonces = ask.worker.eat_nonces(&nonce, b.boot_id(), "job-1");
        let mut other = ask.clone();
        other.worker_jwt = world.worker_jwt("222", NOW, &nonces.unwrap());

        let reply = b.release(&ask, NOW + 290).unwrap();
        let refused = b.release(&other, NOW + 305);
        assert_eq!(code(refused), (409, "challenge_unknown_or_used"));
        assert_eq!(held(&b).burned_instances.len(), 1);
        assert_eq!(held(&b).grants["job-1"].releases_used, 1);
        assert_eq!(b.release(&ask, NOW + 305).unwrap(), reply);

        // A cancel ends the repeating too.
        cancel(&b, "job-1", NOW + 306).unwrap();
        let gone = b.release(&ask, NOW + 307);
        assert_eq!(code(gone), (409, "grant_not_found_or_consumed"));
    }

    /// B1-02: a release cache hit must match the exact `challenge_id` that produced the cached
    /// receipt; a live second challenge for the same `(job_id, instance_id, x25519_pub)` must be
    /// refused with 409 rather than silently returning a receipt carrying the earlier challenge's
    /// `broker_nonce`.
    #[test]
    fn a_release_cache_hit_requires_the_same_challenge_id() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let vm = Vm::new(&world, &b, "111");
        let first = vm.request("job-1", NOW, |_| ());
        let reply = b.release(&first, NOW + 1).unwrap();

        // Same VM + same X25519 key attests to a distinct, live second challenge.
        let second = vm.request("job-1", NOW + 2, |_| ());
        assert_ne!(second.challenge_id, first.challenge_id);
        let mismatch = b.release(&second, NOW + 2);
        assert_eq!(code(mismatch), (409, "challenge_unknown_or_used"));

        // Retrying the original challenge still returns the cached release.
        assert_eq!(b.release(&first, NOW + 3).unwrap(), reply);
    }

    /// M2: the challenge was gone after a refusal that only meant "not now", so the client's sealed
    /// request could never be parked.
    #[test]
    fn a_park_refused_for_want_of_room_can_be_sent_again() {
        let tenant_full = BrokerConfig {
            max_grants_per_tenant: 1,
            ..BrokerConfig::default()
        };
        let table_full = BrokerConfig {
            max_jobs: 1,
            ..BrokerConfig::default()
        };
        for (cfg, want) in [
            (tenant_full, (429, "tenant_grant_cap_exceeded")),
            (table_full, (503, "grant_table_full")),
        ] {
            let (_, b) = setup(cfg);
            park(&b, "job-1", NOW, |g| g.not_after = NOW + 60).unwrap();
            let (ch, _) = challenge(&b, NOW);
            let req = seal(&ch, &grant(&ch, "job-2", [9; 32]));
            for now in [NOW, NOW + 59] {
                assert_eq!(code(b.park(req.clone(), now)), want);
            }
            // The first job ends, and the very same request is parked.
            let ack = b.park(req.clone(), NOW + 60).unwrap();
            assert!(held(&b).grants.contains_key("job-2"));
            assert_eq!(b.park(req, NOW + 61).unwrap(), ack);

            // That used the challenge up: no other grant is parked to it.
            assert!(!held(&b).challenges.contains_key(&ch.challenge_id));
            let second = seal(&ch, &grant(&ch, "job-3", [9; 32]));
            let refused = b.park(second, NOW + 61);
            assert_eq!(code(refused), (409, "challenge_unknown_or_used"));
        }
    }

    #[test]
    fn a_park_that_can_never_succeed_uses_the_challenge_up() {
        let (_, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let (ch, _) = challenge(&b, NOW);
        let mut again = grant(&ch, "job-1", [9; 32]);
        again.binding.grant_id = "grant-other".into();
        let req = seal(&ch, &again);
        assert_eq!(code(b.park(req.clone(), NOW)), (409, "job_already_exists"));
        assert_eq!(code(b.park(req, NOW)), (409, "challenge_unknown_or_used"));
    }

    /// M2: the second of two identical requests at once found neither the challenge nor the answer.
    #[test]
    fn identical_parks_at_once_all_get_the_one_answer() {
        let (_, b) = setup(BrokerConfig::default());
        for round in 0..10 {
            let (ch, _) = challenge(&b, NOW);
            let req = seal(&ch, &grant(&ch, &format!("job-{round}"), [9; 32]));
            if round >= 8 {
                // The tenant's cap: a refusal for want of room is the same for all of them too.
                assert_eq!(code(b.park(req, NOW)).0, 429);
                continue;
            }
            let start = std::sync::Barrier::new(8);
            let replies = std::thread::scope(|scope| {
                let park = || {
                    start.wait();
                    b.park(req.clone(), NOW)
                };
                let threads = [(); 8].map(|()| scope.spawn(park));
                threads.map(|t| t.join().unwrap().unwrap())
            });
            assert!(replies.iter().all(|r| *r == replies[0]), "{round}");
        }
    }

    /// BU-08: the end of a released job's entry was added up without a bound, and an overflow panics.
    #[test]
    fn retiring_a_job_at_the_end_of_time_does_not_overflow() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |g| g.max_instances = 2).unwrap();
        Vm::new(&world, &b, "111").release("job-1", NOW).unwrap();
        b.sweep(i64::MAX - 1);
        let g = held(&b);
        assert!(g.grants.is_empty());
        assert_eq!(g.retired["job-1"].expires, i64::MAX);
    }

    /// RT2A-M2: one request while the host's clock was ahead ended every grant and spoiled the time for
    /// good.
    #[test]
    fn a_host_clock_that_jumps_is_refused_and_ends_no_grant() {
        let (world, b) = setup(BrokerConfig::default());
        let ten_days = 10 * 86_400;
        assert!((NOW..NOW + 5).contains(&b.trusted_now(NOW).unwrap()));
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let jumped = Err(refuse(503, "clock_jumped"));
        for host in [NOW + ten_days, NOW + 200, i64::MAX] {
            assert_eq!(b.trusted_now(host), jumped, "{host}");
        }
        b.sweep(b.own_now());
        assert!(held(&b).grants.contains_key("job-1") && held(&b).now < NOW + 5);
        // Within the bound the host's clock is close enough, but it is not the one that counts.
        assert!(b.trusted_now(NOW + 110).unwrap() < NOW + 5);
        let now = b.trusted_now(NOW + 1).unwrap();
        Vm::new(&world, &b, "111").release("job-1", now).unwrap();

        // Behind by more than the bound counts as a jump too, once the clock is past the token.
        held(&b).clock = Some(Clock::starting(NOW + 500));
        assert_eq!(b.trusted_now(NOW + 300), jumped);
        // After a pause of the VM the monotonic clock is behind. The next token brings it up to date.
        let later = NOW + 5000;
        assert_eq!(b.trusted_now(later), jumped);
        assert!(attest(&world, &b, later, b.own_now()));
        assert!((later..later + 5).contains(&b.trusted_now(later).unwrap()));
    }

    #[test]
    fn the_brokers_clock_goes_on_by_itself() {
        let (_, b) = setup(BrokerConfig::default());
        let hour_ago = Instant::now().checked_sub(std::time::Duration::from_secs(3600));
        held(&b).clock = hour_ago.map(|since| Clock { wall: NOW, since });
        if hour_ago.is_some() {
            assert!((NOW + 3600..NOW + 3605).contains(&b.own_now()));
            assert_eq!(b.trusted_now(NOW), Err(refuse(503, "clock_jumped")));
        }
    }

    /// RT2A-L5: the keys lay in the table itself, which leaves them behind each time it grows.
    #[test]
    fn a_challenge_key_never_moves_while_the_table_grows() {
        let (_, b) = setup(BrokerConfig::default());
        let id = challenge(&b, NOW).0.challenge_id;
        let place = |id: &str| held(&b).challenges[id].key.as_ptr();
        let (before, capacity) = (place(&id), held(&b).challenges.capacity());
        for _ in 0..200 {
            challenge(&b, NOW);
        }
        assert!(held(&b).challenges.capacity() > capacity, "the table grew");
        assert_eq!(place(&id), before);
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

    #[test]
    fn release_consumes_its_challenge_while_same_vm_retry_hits_cache() {
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |g| g.max_instances = 2).unwrap();
        let vm1 = Vm::new(&world, &b, "111");
        let first_req = vm1.request("job-1", NOW, |_| ());
        let ch_id = first_req.challenge_id.clone();
        let first = b.release(&first_req, NOW).unwrap();
        assert!(!held(&b).challenges.contains_key(&ch_id));

        // Same VM retrying with the same consumed challenge gets its cached reply.
        assert_eq!(b.release(&first_req, NOW).unwrap(), first);

        // A second VM cannot reuse that challenge even though max_instances == 2.
        let vm2 = Vm::new(&world, &b, "222");
        let mut second_req = vm2.request("job-1", NOW, |_| ());
        second_req.challenge_id = ch_id.clone();
        assert_eq!(
            b.release(&second_req, NOW),
            Err(refuse(409, "challenge_unknown_or_used"))
        );
        // Nor can /park reuse it.
        let (other_ch, _) = challenge(&b, NOW);
        let mut g = grant(&other_ch, "job-2", [9; 32]);
        g.challenge_id = ch_id.clone();
        let mut reused_park = seal(&other_ch, &g);
        reused_park.challenge_id = ch_id;
        assert_eq!(
            b.park(reused_park, NOW),
            Err(refuse(409, "challenge_unknown_or_used"))
        );
    }

    #[test]
    fn park_rejects_grant_that_expired_between_lock_one_and_lock_two() {
        let (_, b) = setup(BrokerConfig::default());
        let (ch, _) = challenge(&b, NOW);
        let mut g = grant(&ch, "job-exp", [9; 32]);
        g.not_after = NOW + 60;
        let req = seal(&ch, &g);
        let ch_id = ch.challenge_id.clone();
        // Advance g.clock past grant.not_after right between Lock 1 and Lock 2.
        *b.test_before_park_lock2.lock().unwrap() = Some(Box::new(|broker| {
            held(broker).clock = Some(Clock::starting(NOW + 60));
        }));
        assert_eq!(
            b.park(req, NOW),
            Err(refuse(400, "grant_not_after_invalid"))
        );
        let inner = held(&b);
        assert!(inner.grants.is_empty());
        assert!(inner.park_acks.is_empty());
        // The challenge expired with the grant (or was consumed on permanent rejection), never parked.
        assert!(!inner.challenges.contains_key(&ch_id));
    }

    #[test]
    fn release_rejects_token_and_challenge_that_expired_between_lock_one_and_lock_two() {
        // Case 1: worker attestation expires between Lock 1 and Lock 2 while challenge is still live.
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-1", NOW, |_| ()).unwrap();
        let vm = Vm::new(&world, &b, "111");
        let req = vm.request("job-1", NOW, |c| {
            set(c, "exp", JsonValue::Int(NOW + 10));
        });
        let ch_id = req.challenge_id.clone();
        *b.test_before_release_lock2.lock().unwrap() = Some(Box::new(|broker| {
            held(broker).clock = Some(Clock::starting(NOW + 10));
        }));
        assert_eq!(
            b.release(&req, NOW),
            Err(refuse(401, "worker_token_expired"))
        );
        {
            let inner = held(&b);
            assert!(inner.challenges.contains_key(&ch_id));
            assert!(inner.burned_instances.is_empty());
            assert_eq!(inner.grants["job-1"].releases_used, 0);
        }

        // Case 2: challenge expires between Lock 1 and Lock 2 while worker attestation is still live.
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-2", NOW, |_| ()).unwrap();
        let vm = Vm::new(&world, &b, "222");
        let req = vm.request("job-2", NOW, |_| ());
        let ch_id = req.challenge_id.clone();
        *b.test_before_release_lock2.lock().unwrap() = Some(Box::new(|broker| {
            held(broker).clock = Some(Clock::starting(NOW + CHALLENGE_TTL_SECS));
        }));
        assert_eq!(
            b.release(&req, NOW),
            Err(refuse(409, "challenge_unknown_or_used"))
        );
        {
            let inner = held(&b);
            assert!(!inner.challenges.contains_key(&ch_id));
            assert!(inner.burned_instances.is_empty());
            assert_eq!(inner.grants["job-2"].releases_used, 0);
        }

        // Case 3: worker token age exceeds WORKER_TOKEN_MAX_AGE_SECS between Lock 1 and Lock 2.
        let (world, b) = setup(BrokerConfig::default());
        park(&b, "job-3", NOW, |g| g.not_after = NOW + 3600).unwrap();
        let vm = Vm::new(&world, &b, "333");
        let req = vm.request("job-3", NOW, |c| {
            set(
                c,
                "iat",
                JsonValue::Int(NOW - WORKER_TOKEN_MAX_AGE_SECS + 5),
            );
            set(
                c,
                "nbf",
                JsonValue::Int(NOW - WORKER_TOKEN_MAX_AGE_SECS + 5),
            );
            set(c, "exp", JsonValue::Int(NOW + 1800));
        });
        let ch_id = req.challenge_id.clone();
        *b.test_before_release_lock2.lock().unwrap() = Some(Box::new(|broker| {
            held(broker).clock = Some(Clock::starting(NOW + 10));
        }));
        assert_eq!(
            b.release(&req, NOW),
            Err(refuse(401, "worker_token_expired"))
        );
        {
            let inner = held(&b);
            assert!(inner.challenges.contains_key(&ch_id));
            assert!(inner.burned_instances.is_empty());
            assert_eq!(inner.grants["job-3"].releases_used, 0);
        }
    }

    #[test]
    fn cancelling_job_a_never_evicts_job_b_park_ack_on_grant_id_reuse() {
        let (_, b) = setup(BrokerConfig::default());
        // Park job-a with grant_id "shared-grant".
        let (ch_a, _) = challenge(&b, NOW);
        let mut ga = grant(&ch_a, "job-a", [9; 32]);
        ga.binding.grant_id = "shared-grant".into();
        let req_a = seal(&ch_a, &ga);
        let _ack_a = b.park(req_a, NOW).unwrap();
        // Simulate grant_id reuse on job-b with the same grant_id (e.g. after ack expiry or table state).
        held(&b).park_acks.remove("shared-grant");
        let (ch_b, _) = challenge(&b, NOW + 1);
        let mut gb = grant(&ch_b, "job-b", [8; 32]);
        gb.binding.grant_id = "shared-grant".into();
        let req_b = seal(&ch_b, &gb);
        let ack_b = b.park(req_b.clone(), NOW + 1).unwrap();
        // Cancel job-a; job-b's live ParkAck must remain untouched.
        cancel(&b, "job-a", NOW + 2).unwrap();
        assert_eq!(b.park(req_b, NOW + 3).unwrap(), ack_b);
        assert!(held(&b).park_acks.contains_key("shared-grant"));
    }
}
