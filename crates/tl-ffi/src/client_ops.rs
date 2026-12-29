//! What a client does with the core: seal a grant to an attested broker, cancel it, check the
//! broker's signed answers, check a finished job's receipt and manifest up to 30 days later against
//! today's revocations, and keep the chain of results from rolling back.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::slice;

use ring::signature::Ed25519KeyPair;
use tl_tee_core::attest::{
    verify_cs_pki_jwt, AttestationExpectation, AttestationRole, TimeCheck, MAX_CLOCK_SKEW_SECS,
};
use tl_tee_core::crypto::{
    ct_eq, ed25519_from_seed, ed25519_sign, ed25519_verify, hpke_seal, sha256_hex, HpkeKey,
};
use tl_tee_core::stream::check_key_commitment;
use tl_tee_core::trust::{VerifiedTrustBundle, VerifiedWorkerPolicy};
use tl_tee_core::wire::{
    cancel_signing_input, decode_message, lists_weights, signing_input, validate_hex64,
    validate_sha256_digest, validate_weights_hash, BrokerChallengeV4, Codec, Document, Fields,
    JobBinding, ParkGrantV4, ParkRequest, ReleaseReceiptV4, ResultManifestV4, CANCEL_ACK_V4,
    HPKE_INFO_PARK_V4, HPKE_INFO_RESULT_V4, MAX_GRANT_INSTANCES, PARK_ACK_V4,
};
use tl_tee_core::{CoreError, CoreResult, Domain};
use zeroize::Zeroizing;

const CLIENT: Domain = Domain("client");
const CHAIN: Domain = Domain("chain");
const ARGUMENT: Domain = Domain("argument");
const TRUST: Domain = Domain("trust");

/// The newest result a client accepted for a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    pub last_seq: u64,
    pub last_manifest_hash: Option<String>,
}

impl ChainState {
    pub fn advance(&mut self, seq: u64, prev: Option<&str>, hash: &str) -> CoreResult<()> {
        validate_hex64(hash)?;
        let last_hash = self.last_manifest_hash.as_deref();
        let state_ok = (self.last_seq == 0) == last_hash.is_none();
        CHAIN.check(state_ok, "inconsistent state")?;
        // Clients keep the number in JSON, where only a signed one is safe to read back.
        let next = self.last_seq.checked_add(1);
        let next = next.filter(|n| *n <= i64::MAX.cast_unsigned());
        let next = next.ok_or(CHAIN.err("seq overflow"))?;
        CHAIN.check(seq == next && last_hash == prev, "seq/prev")?;
        self.last_seq = seq;
        self.last_manifest_hash = Some(hash.into());
        Ok(())
    }
}

/// Seals `grant` to a broker whose `challenge` was just verified, and returns the body of `/park` and
/// the grant's digest. The challenge names the broker and the policy, so the caller cannot. The
/// grant may only narrow what the signed policy and release allow.
pub fn seal_grant(
    trust: &VerifiedTrustBundle,
    challenge: BrokerChallengeV4,
    mut grant: ParkGrantV4,
    tenant_kp: &Ed25519KeyPair,
    now: i64,
) -> CoreResult<(ParkRequest, String)> {
    let max_ttl = trust.broker_release.max_grant_ttl_seconds;
    let ttl = max_ttl.min(challenge.max_grant_ttl_seconds);
    let latest = now.checked_add_unsigned(ttl).ok_or(CLIENT.err("ttl"))?;
    let images = &grant.allowed_worker_image_digests;
    let weights = &grant.allowed_worker_weights_hashes;
    let grant_ok = grant.not_after > now
        && grant.not_after <= latest
        && trust.worker_policy.covers(images, weights);
    CLIENT.check(grant_ok, "grant policy/ttl")?;

    let mut park = ParkRequest {
        challenge_id: challenge.challenge_id.clone(),
        grant_id: grant.binding.grant_id.clone(),
        sealed_grant: vec![],
    };
    let aad = park.aad(&challenge.broker_boot_id, &challenge.policy_sha256)?;
    grant.binding.broker_boot_id = challenge.broker_boot_id;
    grant.challenge_id = challenge.challenge_id;
    grant.approved_worker_policy_sha256 = challenge.policy_sha256;
    let pt = grant.sign_and_encode(tenant_kp)?;
    park.sealed_grant = hpke_seal(&challenge.eph_x25519_pub, HPKE_INFO_PARK_V4, &aad, &pt)?;
    Ok((park, sha256_hex(&pt)))
}

/// Signs the cancel of one grant at one broker boot. The seed must be that of the tenant it names.
pub fn sign_cancel(
    tenant_seed: &[u8; 32],
    job_id: &str,
    tenant_id: &str,
    broker_boot_id: &str,
    grant_digest: &str,
) -> CoreResult<[u8; 64]> {
    let (tenant_kp, tenant_pub) = ed25519_from_seed(tenant_seed)?;
    CLIENT.check(sha256_hex(&tenant_pub) == tenant_id, "tenant key")?;
    let message = cancel_signing_input(job_id, tenant_id, broker_boot_id, grant_digest)?;
    Ok(ed25519_sign(&tenant_kp, &message))
}

/// What a broker signed about one grant.
pub struct BrokerAck {
    pub status: &'static str,
    /// VMs that already had the keys at the cancel, and the most the grant allowed. A park-ack
    /// states neither, and both are 0.
    pub instances_served: u64,
    pub max_instances: u64,
}

/// Checks a broker's signed answer to `/park` or `/cancel` against the grant the client sealed. The
/// grant's digest covers what the answer does not repeat, such as the sequence number.
pub fn verify_ack(
    broker_sign_pub: &[u8; 32],
    schema: &str,
    job: &JobBinding,
    grant_digest: &str,
    grant_not_after: i64,
    ack: &[u8],
) -> CoreResult<BrokerAck> {
    let known = [PARK_ACK_V4, CANCEL_ACK_V4].contains(&schema);
    ARGUMENT.check(known, "acknowledgement kind")?;
    let mismatch = CLIENT.err("acknowledgement");
    let (body, sig) = ack.split_last_chunk::<64>().ok_or(mismatch.clone())?;
    ed25519_verify(broker_sign_pub, &signing_input(schema, body), sig)?;
    let texts: Vec<String> = decode_message(body)?;
    let grant = [
        schema,
        &job.broker_boot_id,
        &job.grant_id,
        &job.job_id,
        grant_digest,
    ];
    let rest = texts.split_first_chunk().filter(|(t, _)| **t == grant);
    match rest.ok_or(mismatch.clone())?.1 {
        [not_after] if schema == PARK_ACK_V4 => {
            CLIENT.check(*not_after == grant_not_after.to_string(), "park lifetime")?;
            Ok(BrokerAck {
                status: "parked",
                instances_served: 0,
                max_instances: 0,
            })
        }
        [served, max] if schema == CANCEL_ACK_V4 => {
            let (instances_served, max_instances) = (count(served)?, count(max)?);
            let counts_ok = (1..=MAX_GRANT_INSTANCES).contains(&max_instances)
                && instances_served <= max_instances;
            CLIENT.check(counts_ok, "cancel counts")?;
            Ok(BrokerAck {
                status: "cancelled",
                instances_served,
                max_instances,
            })
        }
        _ => Err(mismatch),
    }
}

/// A count as the broker writes it: digits only, and no leading zero.
fn count(text: &str) -> CoreResult<u64> {
    let n = text.parse::<u64>().ok();
    let n = n.filter(|n| n.to_string() == text);
    n.ok_or(CLIENT.err("count"))
}

/// Images and weights revoked as of today. No grant is sealed to them, and no result is accepted
/// from them, even one made while they were still allowed.
#[derive(Default)]
pub struct RevocationFloor {
    images: Vec<String>,
    weights: Vec<String>,
}

impl Fields for RevocationFloor {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.images.fields(c)?;
        self.weights.fields(c)?;
        let mut images = self.images.iter();
        images.try_for_each(|i| validate_sha256_digest(i))?;
        let mut weights = self.weights.iter();
        weights.try_for_each(|w| validate_weights_hash(w))
    }
}

impl RevocationFloor {
    pub fn check(&self, images: &[String], weights: &[String]) -> CoreResult<()> {
        let revoked = images.iter().any(|i| self.images.contains(i))
            || weights.iter().any(|w| lists_weights(&self.weights, w));
        (!revoked).then_some(()).ok_or(CoreError::REVOKED)
    }
}

/// What the client recorded when it parked the grant, and the time it collects the result.
#[derive(Default)]
pub struct ParkedJob {
    pub broker_sign_pub: [u8; 32],
    /// The image that the broker's verified token named when the grant was sealed to it.
    pub broker_image_digest: String,
    /// The hash of the worker policy that the grant was sealed under. A result is judged by that one.
    pub approved_worker_policy_sha256: String,
    pub binding: JobBinding,
    pub grant_digest: String,
    pub grant_not_after: i64,
    pub allowed_worker_image_digests: Vec<String>,
    pub allowed_worker_weights_hashes: Vec<String>,
    pub park_time_unix: i64,
    pub collect_time_unix: i64,
}

impl Fields for ParkedJob {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.broker_sign_pub.fields(c)?;
        self.broker_image_digest.fields(c)?;
        validate_sha256_digest(&self.broker_image_digest)?;
        self.approved_worker_policy_sha256.fields(c)?;
        validate_hex64(&self.approved_worker_policy_sha256)?;
        self.binding.fields(c)?;
        self.grant_digest.fields(c)?;
        self.grant_not_after.fields(c)?;
        self.allowed_worker_image_digests.fields(c)?;
        self.allowed_worker_weights_hashes.fields(c)?;
        self.park_time_unix.fields(c)?;
        self.collect_time_unix.fields(c)
    }
}

/// What came back through the relay, all of it untrusted.
#[derive(Default)]
pub struct ResultDocs {
    pub receipt: Vec<u8>,
    pub worker_jwt: String,
    pub manifest: Vec<u8>,
    pub wrapped_keys: Vec<u8>,
}

impl Fields for ResultDocs {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.receipt.fields(c)?;
        self.worker_jwt.fields(c)?;
        self.manifest.fields(c)?;
        self.wrapped_keys.fields(c)
    }
}

pub struct VerifiedResult {
    pub receipt: ReleaseReceiptV4,
    pub manifest: ResultManifestV4,
    pub manifest_sha256_hex: String,
    pub member_keys: BTreeMap<String, Zeroizing<[u8; 32]>>,
}

pub fn verify_result(
    trust: &VerifiedTrustBundle,
    job: &ParkedJob,
    revocations: &RevocationFloor,
    docs: &ResultDocs,
    client_sk: &[u8; 32],
) -> CoreResult<VerifiedResult> {
    // The relay hands the documents over again, and several signed policies can be valid at once. With
    // another one it could loosen what the worker must prove, such as its zone or firmware.
    let policy = &trust.worker_policy.workload.sha256_hex;
    let same_policy = ct_eq(policy, &job.approved_worker_policy_sha256);
    TRUST.check(same_policy, "not the policy of the grant")?;
    let broker_allowed = trust
        .broker_release
        .workload
        .allowed_image_digests
        .contains(&job.broker_image_digest);
    TRUST.check(broker_allowed, "broker image not in release")?;
    let receipt = ReleaseReceiptV4::decode_and_verify(&docs.receipt, &job.broker_sign_pub)?;
    // Whose receipt it is comes first: the relay could swap in another job's revoked one, and the
    // client would report a revocation that never touched this job.
    let bound = receipt.binding == job.binding && receipt.grant_digest == job.grant_digest;
    CLIENT.check(bound, "receipt binding")?;
    // The broker held the job's keys too, so its image counts as much as the worker's.
    let images = [
        receipt.worker_image_digest.clone(),
        job.broker_image_digest.clone(),
    ];
    revocations.check(&images, slice::from_ref(&receipt.worker.weights_hash))?;
    check_allowed(&trust.worker_policy, job, &receipt)?;
    check_worker(trust, job, &receipt, &docs.worker_jwt)?;

    let worker = &receipt.worker;
    let manifest = ResultManifestV4::decode_and_verify(&docs.manifest, &worker.ed25519_pub)?;
    let manifest_sha256_hex = sha256_hex(&docs.manifest);
    let manifest_ok = manifest.binding == receipt.binding
        && manifest.image_digest == receipt.worker_image_digest
        && manifest.weights_hash == worker.weights_hash
        && manifest.runtime_manifest_hash == worker.runtime_manifest_hash;
    CLIENT.check(manifest_ok, "manifest mismatch")?;

    let export_key = HpkeKey::from_secret(client_sk);
    let aad = manifest_sha256_hex.as_bytes();
    let keys = export_key.open(&docs.wrapped_keys, HPKE_INFO_RESULT_V4, aad)?;
    let member_keys: BTreeMap<String, Zeroizing<[u8; 32]>> = decode_message(&keys)?;
    let same_names = member_keys.keys().eq(manifest.members.keys());
    CLIENT.check(same_names, "member keys")?;
    for (key, meta) in member_keys.values().zip(manifest.members.values()) {
        check_key_commitment(key, meta)?;
    }
    Ok(VerifiedResult {
        receipt,
        manifest,
        manifest_sha256_hex,
        member_keys,
    })
}

/// The receipt must name an image and weights that the grant and the policy allowed.
fn check_allowed(
    policy: &VerifiedWorkerPolicy,
    job: &ParkedJob,
    receipt: &ReleaseReceiptV4,
) -> CoreResult<()> {
    let weights = &receipt.worker.weights_hash;
    let images = &job.allowed_worker_image_digests;
    let ok = images.contains(&receipt.worker_image_digest)
        && lists_weights(&job.allowed_worker_weights_hashes, weights)
        && lists_weights(&policy.allowed_weights_hashes, weights);
    CLIENT.check(ok, "receipt image/weights")
}

/// Checks the worker's token against the receipt, without trusting the broker's word for it.
fn check_worker(
    trust: &VerifiedTrustBundle,
    job: &ParkedJob,
    receipt: &ReleaseReceiptV4,
    worker_jwt: &str,
) -> CoreResult<()> {
    let b = &receipt.binding;
    let worker = &receipt.worker;
    let nonces = worker.eat_nonces(&receipt.broker_nonce, &b.broker_boot_id, &b.job_id)?;
    let (from, to) = (job.park_time_unix, job.collect_time_unix);
    let exp = AttestationExpectation {
        role: AttestationRole::Worker,
        workload: &trust.worker_policy.workload,
        eat_nonces: &nonces,
        time_check: TimeCheck::Issued { from, to },
    };
    let att = verify_cs_pki_jwt(worker_jwt, &trust.roots.cs_anchors, &exp)?;
    let (released, skew) = (receipt.verified_at_unix, MAX_CLOCK_SKEW_SECS);
    // This Mac's clock may have been set back a little since the park.
    let latest = to.max(from).min(job.grant_not_after);
    let ok = att.jwt_sha256_hex == receipt.worker_jwt_sha256
        && att.instance_id == receipt.instance_id
        && att.image_digest == receipt.worker_image_digest
        && released >= from.saturating_sub(skew)
        && released <= latest.saturating_add(skew)
        && released >= att.iat.saturating_sub(skew)
        && released < att.expires;
    CLIENT.check(ok, "worker jwt/time")
}
