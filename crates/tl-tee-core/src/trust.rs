//! Pinned root trust anchors (`roots-v1.json`), domain-separated threshold-signed worker policies
//! and broker releases, monotonic rollback floors, and attributed RFC 6962 Rekor inclusion proofs.

use std::collections::{BTreeMap, BTreeSet};

use ring::signature::VerificationAlgorithm;
use ring::signature::{ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ED25519};
use rustls_pki_types::{pem::PemObject, CertificateDer, SubjectPublicKeyInfoDer, TrustAnchor};
use webpki::anchor_from_trusted_cert;

use crate::attest::MAX_CLOCK_SKEW_SECS;
use crate::crypto::{ct_eq, sha256, sha256_hex, sha256_parts, verify_signature};
use crate::json::{Field, JsonValue, Obj};
use crate::wire::{
    lists_weights, signing_input, validate_hex64, validate_list, validate_sha256_digest,
    validate_weights_hash, Codec, Fields, GRANT_TTL_SECS, MAX_ALLOWED_ITEMS,
};
use crate::{b64_decode_fixed, hex_decode_fixed, CoreResult, Domain};

const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const TRUST: Domain = Domain("trust");
const REKOR: Domain = Domain("rekor");

fn not_empty(s: &str) -> CoreResult<()> {
    TRUST.check(!s.is_empty(), "empty")
}

/// Validates a pinned Cloud Run scheduler host (`<service>.run.app`).
pub fn validate_scheduler_host(host: &str) -> CoreResult<()> {
    let service = host.strip_suffix(".run.app");
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(plain)
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let ok = service.is_some_and(|s| s.len() <= 245 && s.split('.').all(label));
    TRUST.check(ok, "bad scheduler host")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519([u8; 32]),
    /// An uncompressed SEC1 point.
    P256([u8; 65]),
}

impl PublicKey {
    fn parse(alg: &str, raw: &[u8]) -> CoreResult<Self> {
        let key = match alg {
            "ed25519" => raw.try_into().map(Self::Ed25519),
            "ecdsa-p256-sha256" if raw.first() == Some(&0x04) => raw.try_into().map(Self::P256),
            _ => return Err(TRUST.err("unsupported key")),
        };
        key.map_err(|_| TRUST.err("key length"))
    }

    /// Verifies `sig`; `p256` picks the signature encoding a P-256 signer uses in this place.
    fn verify(
        &self,
        p256: &'static dyn VerificationAlgorithm,
        msg: &[u8],
        sig: &[u8],
    ) -> CoreResult<()> {
        match self {
            Self::Ed25519(key) => verify_signature(&ED25519, key, msg, sig),
            Self::P256(key) => verify_signature(p256, key, msg, sig),
        }
    }

    /// The key as a DER `SubjectPublicKeyInfo`.
    fn spki(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => [&ED25519_SPKI_PREFIX[..], key].concat(),
            Self::P256(key) => [&P256_SPKI_PREFIX[..], key].concat(),
        }
    }

    /// Rekor hashes the whole SPKI of a P-256 log key; Ed25519 logs here hash the bare key.
    fn log_id_hex(&self) -> String {
        match self {
            Self::Ed25519(key) => sha256_hex(key),
            Self::P256(_) => sha256_hex(&self.spki()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RootsV1 {
    pub min_policy_version: u64,
    pub min_broker_release_version: u64,
    pub signature_threshold: u64,
    pub root_keys: BTreeMap<String, PublicKey>,
    pub rekor_logs: BTreeMap<(String, String), PublicKey>,
    pub cs_anchors: Vec<TrustAnchor<'static>>,
    pub sha256_hex: String,
}

fn parse_root_key(mut e: Obj) -> CoreResult<(String, PublicKey)> {
    let kid = e.take_valid("key_id", not_empty)?;
    let alg: String = e.take_or("algorithm", "ed25519".into())?;
    let field = match alg.as_str() {
        "ed25519" => "ed25519_pubkey_b64",
        _ => "pubkey_b64",
    };
    let key = PublicKey::parse(&alg, &e.take::<Vec<u8>>(field)?)?;
    e.done()?;
    Ok((kid, key))
}

fn parse_rekor_log(mut e: Obj) -> CoreResult<((String, String), PublicKey)> {
    let log_id = e.take::<String>("log_id_hex")?.to_ascii_lowercase();
    validate_hex64(&log_id)?;
    let origin = e.take_valid("origin", not_empty)?;
    let alg: String = e.take("algorithm")?;
    let key = PublicKey::parse(&alg, &e.take::<Vec<u8>>("pubkey_b64")?)?;
    TRUST.check(ct_eq(key.log_id_hex(), &log_id), "log_id mismatch")?;
    e.done()?;
    Ok(((log_id, origin), key))
}

fn parse_anchor(der: &Vec<u8>) -> CoreResult<TrustAnchor<'static>> {
    let der = CertificateDer::from(der.as_slice());
    let anchor = anchor_from_trusted_cert(&der).map_err(|_| TRUST.err("bad cert"))?;
    Ok(anchor.to_owned())
}

impl RootsV1 {
    /// Parses `roots-v1.json` only after its hash matched the pinned one.
    pub fn parse_pinned(raw: &[u8], expected_sha256: &str) -> CoreResult<Self> {
        validate_hex64(expected_sha256)?;
        let sha256_hex = sha256_hex(raw);
        TRUST.check(ct_eq(&sha256_hex, expected_sha256), "roots_sha256 pin")?;

        let mut o = Obj::parse_strict(raw)?;
        TRUST.check(o.take::<u64>("schema_version")? == 1, "bad schema_version")?;
        let mut root_keys = BTreeMap::new();
        for e in o.take::<Vec<Obj>>("root_keys")? {
            let (kid, key) = parse_root_key(e)?;
            let fresh = root_keys.values().all(|k| *k != key);
            let fresh = fresh && root_keys.insert(kid, key).is_none();
            TRUST.check(fresh, "dup root")?;
        }
        let signature_threshold: u64 = o.take("signature_threshold")?;
        let reachable = (1..=root_keys.len() as u64).contains(&signature_threshold);
        TRUST.check(reachable, "bad threshold")?;

        let mut rekor_logs = BTreeMap::new();
        for e in o.take::<Vec<Obj>>("rekor_logs")? {
            let (id, key) = parse_rekor_log(e)?;
            let fresh = rekor_logs.insert(id, key).is_none();
            TRUST.check(fresh, "dup rekor log")?;
        }
        let certs: Vec<Vec<u8>> = o.take_or("cs_root_certs_der_b64", vec![])?;
        let roots = Self {
            min_policy_version: o.take("min_policy_version")?,
            min_broker_release_version: o.take_or("min_broker_release_version", 1)?,
            signature_threshold,
            root_keys,
            rekor_logs,
            cs_anchors: certs.iter().map(parse_anchor).collect::<CoreResult<_>>()?,
            sha256_hex,
        };
        o.done()?;
        Ok(roots)
    }

    /// Verifies a threshold-signed envelope, then returns its canonical payload (with `schema`
    /// checked and consumed) and that payload's bytes.
    fn open_envelope(
        &self,
        raw: &[u8],
        schema: &str,
        sha_field: &str,
    ) -> CoreResult<(Obj, Vec<u8>)> {
        let mut env = Obj::parse_strict(raw)?;
        let payload: Vec<u8> = env.take("canonical_payload_b64")?;
        let named = env.take::<String>(sha_field)?;
        TRUST.check(named == sha256_hex(&payload), "payload sha256")?;
        let msg = signing_input(schema, &payload);
        let sigs = env.take::<Vec<JsonValue>>("signatures")?.into_iter();
        let signers: BTreeSet<_> = sigs.filter_map(|s| self.valid_signer(s, &msg)).collect();
        env.done()?;
        let met = signers.len() as u64 >= self.signature_threshold;
        TRUST.check(met, "threshold not met")?;
        let mut o = Obj::parse_strict(&payload)?;
        TRUST.check(o.take::<String>("schema")? == schema, "schema")?;
        Ok((o, payload))
    }

    /// Returns the pinned key id behind a valid signature over `msg`. Unknown keys and malformed
    /// or bad signatures count for nothing rather than failing the envelope.
    fn valid_signer(&self, item: JsonValue, msg: &[u8]) -> Option<String> {
        let mut s = Obj::from_json(item).ok()?;
        let kid: String = s.take("key_id").ok()?;
        let sig: [u8; 64] = s.take("signature_b64").ok()?;
        let key = self.root_keys.get(&kid)?;
        let verified = key.verify(&ECDSA_P256_SHA256_FIXED, msg, &sig);
        verified.is_ok().then_some(kid)
    }

    /// Verifies a signed worker policy that is current at `now` and no older than `min`.
    pub fn worker_policy(
        &self,
        raw: &[u8],
        now: i64,
        min: u64,
    ) -> CoreResult<VerifiedWorkerPolicy> {
        let (mut o, payload) =
            self.open_envelope(raw, "tl.worker-policy/v3", "policy_sha256_hex")?;
        let version = o.take("policy_version")?;
        let floor = self.min_policy_version.max(min);
        let has_scheduler_hosts = o.0.contains_key("allowed_scheduler_hosts");
        let allowed_scheduler_hosts: Vec<String> = o.take_or("allowed_scheduler_hosts", vec![])?;
        if has_scheduler_hosts {
            TRUST.check(!allowed_scheduler_hosts.is_empty(), "empty scheduler hosts")?;
            TRUST.check(
                allowed_scheduler_hosts.len() <= MAX_ALLOWED_ITEMS,
                "too many scheduler hosts",
            )?;
            validate_list(&allowed_scheduler_hosts, validate_scheduler_host)?;
        }
        let policy = VerifiedWorkerPolicy {
            workload: take_workload(&mut o, payload, version, floor, now)?,
            allowed_weights_hashes: o.take("allowed_weights_hashes")?,
            allowed_scheduler_hosts,
        };
        validate_list(&policy.allowed_weights_hashes, validate_weights_hash)?;
        o.done()?;
        Ok(policy)
    }

    /// Verifies a signed broker release that is current at `now` and no older than `min`.
    pub fn broker_release(
        &self,
        raw: &[u8],
        now: i64,
        min: u64,
    ) -> CoreResult<VerifiedBrokerRelease> {
        let (mut o, payload) =
            self.open_envelope(raw, "tl.broker-release/v1", "release_sha256_hex")?;
        // Broker releases may omit the zone list, which then means US zones only.
        let us_only = || JsonValue::Array(vec![JsonValue::str("us-")]);
        let zones = o.0.entry("allowed_zone_prefixes".into());
        zones.or_insert_with(us_only);
        let version = o.take("release_version")?;
        let floor = self.min_broker_release_version.max(min);
        let release = VerifiedBrokerRelease {
            workload: take_workload(&mut o, payload, version, floor, now)?,
            min_worker_policy_version: o.take("min_worker_policy_version")?,
            max_grant_ttl_seconds: o.take("max_grant_ttl_seconds")?,
        };
        let ttl_ok = GRANT_TTL_SECS.contains(&release.max_grant_ttl_seconds);
        TRUST.check(ttl_ok, "ttl bounds")?;
        o.done()?;
        Ok(release)
    }

    /// Proves that a root key's signature over `payload`, the signed bytes of a release, was logged
    /// in a pinned log; returns the log index. Other fields of the proof are for other tools.
    pub fn logged(&self, proof: &[u8], payload: &[u8]) -> CoreResult<u64> {
        let mut b = Obj::parse_strict(proof)?;
        let log_id = b.take::<String>("log_id_hex")?.to_ascii_lowercase();
        let checkpoint: String = b.take("checkpoint_body")?;
        let sig: Vec<u8> = b.take("checkpoint_signature_b64")?;
        let mut lines = checkpoint.split('\n');
        let origin = lines.next().unwrap_or_default();
        let log = self.rekor_logs.get(&(log_id, origin.into()));
        let log = log.ok_or(REKOR.err("unknown log"))?;
        log.verify(&ECDSA_P256_SHA256_ASN1, checkpoint.as_bytes(), &sig)?;

        // The signed checkpoint reads: origin, tree size, root hash, then anything else.
        let (log_index, tree_size): (u64, u64) = (b.take("log_index")?, b.take("tree_size")?);
        let size_ok = lines.next() == Some(&tree_size.to_string());
        REKOR.check(size_ok, "checkpoint size")?;
        let root: [u8; 32] = b64_decode_fixed(lines.next().unwrap_or_default())?;
        let entry: Vec<u8> = b.take("entry_bytes_b64")?;
        let hashes: Vec<[u8; 32]> = b.take("inclusion_proof_hashes_b64")?;
        let leaf = sha256_parts(&[&[0x00], &entry]);
        let computed = compute_rfc6962_root(&leaf, log_index, tree_size, &hashes)?;
        REKOR.check(ct_eq(computed, root), "merkle root")?;
        self.check_entry(&entry, payload)?;
        Ok(log_index)
    }

    /// Requires a `hashedrekord` of `payload` whose own signature a pinned root key made (M3). Only
    /// P-256 signers count: Rekor stores Ed25519 entries as Ed25519ph, which `ring` cannot verify.
    fn check_entry(&self, entry: &[u8], payload: &[u8]) -> CoreResult<()> {
        let mut entry = Obj::parse_strict(entry)?;
        REKOR.check(entry.take::<String>("kind")? == "hashedrekord", "kind")?;
        let mut spec: Obj = entry.take("spec")?;
        let mut hash: Obj = spec.take::<Obj>("data")?.take("hash")?;
        REKOR.check(hash.take::<String>("algorithm")? == "sha256", "hash alg")?;
        let logged: [u8; 32] = hex_decode_fixed(&hash.take::<String>("value")?, false)?;
        REKOR.check(ct_eq(logged, sha256(payload)), "subject")?;

        let mut signature: Obj = spec.take("signature")?;
        let sig: Vec<u8> = signature.take("content")?;
        let pem: Vec<u8> = signature.take::<Obj>("publicKey")?.take("content")?;
        let signer = SubjectPublicKeyInfoDer::from_pem_slice(&pem);
        let signer = signer.map_err(|_| REKOR.err("bad pem"))?;
        let is_signer = |k: &&PublicKey| k.spki() == signer.as_ref();
        match self.root_keys.values().find(is_signer) {
            Some(PublicKey::P256(key)) => {
                verify_signature(&ECDSA_P256_SHA256_ASN1, key, payload, &sig)
                    .map_err(|_| REKOR.err("entry signature"))
            }
            Some(PublicKey::Ed25519(_)) => Err(REKOR.err("ed25519 entry")),
            None => Err(REKOR.err("unpinned signer")),
        }
    }
}

/// What a signed release says about the workload it approves, whichever kind that is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedWorkload {
    pub version: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub min_swversion: u64,
    pub project_id: String,
    pub service_account: String,
    pub allowed_zone_prefixes: Vec<String>,
    pub allowed_image_digests: Vec<String>,
    pub allow_outofdate_tdx_tcb: bool,
    /// The signed bytes, which the signature in the Rekor entry covers too.
    pub payload: Vec<u8>,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWorkerPolicy {
    pub workload: SignedWorkload,
    pub allowed_weights_hashes: Vec<String>,
    pub allowed_scheduler_hosts: Vec<String>,
}

impl VerifiedWorkerPolicy {
    /// Whether the policy allows every one of these images and weights. A grant may only narrow it.
    pub fn covers(&self, images: &[String], weights: &[String]) -> bool {
        let allowed = &self.workload.allowed_image_digests;
        let listed = |hash: &String| lists_weights(&self.allowed_weights_hashes, hash);
        images.iter().all(|image| allowed.contains(image)) && weights.iter().all(listed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBrokerRelease {
    pub workload: SignedWorkload,
    pub min_worker_policy_version: u64,
    pub max_grant_ttl_seconds: u64,
}

#[derive(Debug, Clone)]
pub struct VerifiedTrustBundle {
    pub roots: RootsV1,
    pub worker_policy: VerifiedWorkerPolicy,
    pub broker_release: VerifiedBrokerRelease,
    pub policy_rekor_index: u64,
    pub broker_rekor_index: u64,
}

/// The roots document, both signed releases and their Rekor proofs, plus the oldest versions the
/// verifier still accepts. Everything here may come from an untrusted host: only the pinned roots
/// hash passed to [`TrustDocs::verify`] makes it trusted.
#[derive(Debug, Clone, Default)]
pub struct TrustDocs {
    pub roots: Vec<u8>,
    pub policy: Vec<u8>,
    pub policy_rekor: Vec<u8>,
    pub broker_release: Vec<u8>,
    pub broker_rekor: Vec<u8>,
    pub min_policy_version: u64,
    pub min_broker_release_version: u64,
}

impl Fields for TrustDocs {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.roots.fields(c)?;
        self.policy.fields(c)?;
        self.policy_rekor.fields(c)?;
        self.broker_release.fields(c)?;
        self.broker_rekor.fields(c)?;
        self.min_policy_version.fields(c)?;
        self.min_broker_release_version.fields(c)
    }
}

impl TrustDocs {
    /// Verifies trust documents using caller-trusted rollback floors (taking `max` with the
    /// pinned roots document's own floors) rather than floors deserialized inside `self`.
    pub fn verify_with_floors(
        &self,
        expected_roots_sha256: &str,
        min_policy_version: u64,
        min_broker_release_version: u64,
        now: i64,
    ) -> CoreResult<VerifiedTrustBundle> {
        let roots = RootsV1::parse_pinned(&self.roots, expected_roots_sha256)?;
        let worker_policy = roots.worker_policy(&self.policy, now, min_policy_version)?;
        let broker_release =
            roots.broker_release(&self.broker_release, now, min_broker_release_version)?;
        let (wp, br) = (&worker_policy.workload, &broker_release.workload);
        let version_ok = wp.version >= broker_release.min_worker_policy_version;
        TRUST.check(version_ok && wp.project_id == br.project_id, "linkage")?;
        Ok(VerifiedTrustBundle {
            policy_rekor_index: roots.logged(&self.policy_rekor, &wp.payload)?,
            broker_rekor_index: roots.logged(&self.broker_rekor, &br.payload)?,
            roots,
            worker_policy,
            broker_release,
        })
    }

    pub fn verify(&self, expected_roots_sha256: &str, now: i64) -> CoreResult<VerifiedTrustBundle> {
        self.verify_with_floors(
            expected_roots_sha256,
            self.min_policy_version,
            self.min_broker_release_version,
            now,
        )
    }
}

/// Consumes the fields shared by worker policies and broker releases, leaving the rest in `o`.
fn take_workload(
    o: &mut Obj,
    payload: Vec<u8>,
    version: u64,
    floor: u64,
    now: i64,
) -> CoreResult<SignedWorkload> {
    let w = SignedWorkload {
        version,
        issued_at: o.take("issued_at")?,
        expires_at: o.take("expires_at")?,
        min_swversion: o.take("min_swversion")?,
        project_id: o.take_valid("project_id", not_empty)?,
        service_account: o.take_valid("service_account", not_empty)?,
        allowed_zone_prefixes: o.take("allowed_zone_prefixes")?,
        allowed_image_digests: o.take("allowed_image_digests")?,
        allow_outofdate_tdx_tcb: o.take_or("allow_outofdate_tdx_tcb", false)?,
        sha256_hex: sha256_hex(&payload),
        payload,
    };
    TRUST.check(version >= floor.max(1), "version rollback")?;
    let issued = w.issued_at > 0 && w.issued_at <= now.saturating_add(MAX_CLOCK_SKEW_SECS);
    TRUST.check(issued, "future issued_at")?;
    TRUST.check(w.expires_at > w.issued_at.max(now), "expired")?;
    validate_list(&w.allowed_zone_prefixes, not_empty)?;
    validate_list(&w.allowed_image_digests, validate_sha256_digest)?;
    Ok(w)
}

fn compute_rfc6962_root(
    leaf: &[u8; 32],
    idx: u64,
    size: u64,
    proof: &[[u8; 32]],
) -> CoreResult<[u8; 32]> {
    REKOR.check(idx < size, "bounds")?;
    let (mut node, mut last, mut hash) = (idx, size - 1, *leaf);
    let mut siblings = proof.iter();
    while last != 0 {
        let sibling = siblings.next().ok_or(REKOR.err("truncated"))?;
        if (node & 1) == 1 || node == last {
            hash = sha256_parts(&[&[0x01], sibling, &hash]);
            while node != 0 && (node & 1) == 0 {
                node >>= 1;
                last >>= 1;
            }
        } else {
            hash = sha256_parts(&[&[0x01], &hash, sibling]);
        }
        node >>= 1;
        last >>= 1;
    }
    REKOR.check(siblings.next().is_none(), "trailing proof")?;
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ed25519_from_seed, ed25519_sign};
    use crate::testkit::{b64_encode, broker_release, pem, rekor_entry, text, worker_policy};
    use crate::testkit::{JsonOut, ObjExt, World, NOW, P256};
    use ring::signature::Ed25519KeyPair;

    fn verify(world: &World) -> CoreResult<VerifiedTrustBundle> {
        world.docs.verify(&world.roots_sha256, NOW)
    }

    #[test]
    fn a_published_policy_and_release_verify_and_any_changed_document_fails() {
        let mut world = World::new();
        let bundle = verify(&world).unwrap();
        assert_eq!(bundle.worker_policy.workload.version, 5);
        assert_eq!(
            bundle.broker_release.workload.allowed_zone_prefixes,
            ["us-"]
        );
        assert_eq!(bundle.roots.cs_anchors.len(), 1);
        let pinned = |sha: &str| world.docs.verify(sha, NOW).map(|_| ());
        assert_eq!(pinned(&"00".repeat(32)), Err(TRUST.err("roots_sha256 pin")));

        world.docs.min_policy_version = 6;
        assert_eq!(verify(&world).err(), Some(TRUST.err("version rollback")));
        world.docs.min_policy_version = 5;
        world.docs.min_broker_release_version = 3;
        assert_eq!(verify(&world).err(), Some(TRUST.err("version rollback")));
        world.docs.min_broker_release_version = 2;

        // A proof only covers the document it was made for.
        let rekor = std::mem::take(&mut world.docs.policy_rekor);
        world.docs.policy_rekor = world.docs.broker_rekor.clone();
        assert_eq!(verify(&world).err(), Some(REKOR.err("subject")));
        world.docs.policy_rekor = rekor;
        assert!(verify(&world).is_ok());
    }

    #[test]
    fn a_logged_entry_counts_only_with_a_pinned_p256_keys_own_signature() {
        let world = World::new();
        let bundle = verify(&world).unwrap();
        let payload = &bundle.worker_policy.workload.payload;
        let logged = |signer_pem: &str, sig: &[u8]| {
            let entry = rekor_entry(payload, signer_pem, sig);
            let result = bundle.roots.logged(&world.log(&entry), payload);
            result.map_err(|e| e.detail)
        };
        // Someone who holds no root key, with a perfectly good signature of their own.
        let rogue = P256::generate();
        let sig = rogue.sign_der(payload);
        assert_eq!(logged(&rogue.pem(), &sig), Err("unpinned signer"));
        // The same person naming the root key, which anybody can: the log checked that signature
        // when the entry was made, and a verifier that skips it trusts the log alone.
        let forged = Err("entry signature");
        assert_eq!(logged(&world.root_pem(), &sig), forged);
        assert_eq!(logged(&world.root_pem(), b"\0\0\0"), forged);
        assert_eq!(logged(&world.root_pem(), b""), forged);
        // Rekor signs Ed25519 entries over a prehash, which cannot be verified here.
        let (ed_root, ed_pub) = ed25519_from_seed(&[1; 32]).unwrap();
        let ed_pem = pem(&[&ED25519_SPKI_PREFIX[..], &ed_pub].concat());
        let sig = ed25519_sign(&ed_root, payload);
        assert_eq!(logged(&ed_pem, &sig), Err("ed25519 entry"));
        assert_eq!(logged("not a key", &sig), Err("bad pem"));
    }

    #[test]
    fn signed_payload_fields_are_exact_and_bounded() {
        let world = World::new();
        let roots = verify(&world).unwrap().roots;
        let policy = |doc: Obj| {
            let raw = world.publish_policy(&doc).envelope;
            roots.worker_policy(&raw, NOW, 1).err()
        };
        let release = |doc: Obj| {
            let raw = world.publish_release(&doc).envelope;
            roots.broker_release(&raw, NOW, 1).err()
        };
        let (p, r) = (|| worker_policy(5), broker_release);
        assert_eq!((policy(p()), release(r())), (None, None));
        let extra = Some(Domain("json").err("extra field"));
        assert_eq!(policy(p().s("unknown_future_restriction", "deny")), extra);
        assert_eq!(release(r().s("unknown_future_restriction", "deny")), extra);
        assert!(policy(p().val("allowed_image_digests", text(&[""; 0]))).is_some());
        assert!(policy(p().val("allowed_image_digests", text(&["latest"]))).is_some());
        assert!(policy(p().val("allowed_weights_hashes", text(&[""; 0]))).is_some());
        assert!(policy(p().val("allowed_zone_prefixes", text(&[""]))).is_some());
        assert_eq!(policy(p().i("expires_at", NOW)), Some(TRUST.err("expired")));
        assert_eq!(
            policy(p().i("issued_at", NOW + 61)),
            Some(TRUST.err("future issued_at"))
        );
        assert_eq!(
            release(r().i("max_grant_ttl_seconds", 59)),
            Some(TRUST.err("ttl bounds"))
        );
        // A policy cannot stand in for a release, although the same keys signed it.
        let swapped = world.publish_policy(&p()).envelope;
        assert!(roots.broker_release(&swapped, NOW, 1).is_err());
    }

    fn root_key(id: &str, key: &[u8; 32]) -> Obj {
        Obj::default()
            .s("key_id", id)
            .b64("ed25519_pubkey_b64", key)
    }

    fn parse_roots(
        threshold: i64,
        keys: Vec<Obj>,
        logs: Vec<Obj>,
        extra: Obj,
    ) -> CoreResult<RootsV1> {
        let doc = extra
            .i("schema_version", 1)
            .i("min_policy_version", 1)
            .i("signature_threshold", threshold)
            .objs("root_keys", keys)
            .objs("rekor_logs", logs);
        let raw = doc.encode();
        RootsV1::parse_pinned(&raw, &sha256_hex(&raw))
    }

    #[test]
    fn roots_refuse_unknown_fields_duplicates_and_unreachable_thresholds() {
        let (a, b) = (root_key("r1", &[1; 32]), root_key("r2", &[2; 32]));
        let none = Obj::default;
        let roots = |t, keys: &[&Obj], extra| {
            let keys = keys.iter().map(|&k| k.clone()).collect();
            parse_roots(t, keys, vec![], extra).map(|_| ())
        };
        assert_eq!(roots(2, &[&a, &b], none()), Ok(()));
        for threshold in [0, 3, -1] {
            assert!(roots(threshold, &[&a, &b], none()).is_err());
        }
        assert!(
            roots(1, &[&a, &root_key("r2", &[1; 32])], none()).is_err(),
            "one key, two ids"
        );
        assert!(
            roots(1, &[&a, &root_key("r1", &[2; 32])], none()).is_err(),
            "one id, two keys"
        );

        let extra = Err(Domain("json").err("extra field"));
        assert_eq!(roots(1, &[&a], none().i("max_policy_age", 1)), extra);
        assert_eq!(roots(1, &[&a.clone().i("revoked", 1)], none()), extra);
        let dual = a.clone().b64("pubkey_b64", &[4; 65]);
        assert_eq!(roots(1, &[&dual], none()), extra);
        let log = Obj::default()
            .s("log_id_hex", &sha256_hex(&[3; 32]))
            .s("origin", "rekor.test - 1")
            .s("algorithm", "ed25519")
            .b64("pubkey_b64", &[3; 32]);
        let with_log = |log: Obj| parse_roots(1, vec![a.clone()], vec![log], none()).map(|_| ());
        assert_eq!(with_log(log.clone()), Ok(()));
        assert_eq!(with_log(log.clone().i("read_only", 1)), extra);
        assert_eq!(
            with_log(log.b64("pubkey_b64", &[5; 32])),
            Err(TRUST.err("log_id mismatch"))
        );
    }

    #[test]
    fn two_of_two_threshold_counts_distinct_pinned_keys_only() {
        let (k1, p1) = ed25519_from_seed(&[1; 32]).unwrap();
        let (k2, p2) = ed25519_from_seed(&[2; 32]).unwrap();
        let (rogue, _) = ed25519_from_seed(&[9; 32]).unwrap();
        let keys = vec![root_key("r1", &p1), root_key("r2", &p2)];
        let roots = parse_roots(2, keys, vec![], Obj::default()).unwrap();

        let payload = worker_policy(5).encode();
        let sig = |id: &str, kp: &Ed25519KeyPair, schema: &str| {
            let sig = ed25519_sign(kp, &signing_input(schema, &payload));
            Obj::default().s("key_id", id).b64("signature_b64", &sig)
        };
        let verify = |signatures: Vec<Obj>| {
            let env = Obj::default()
                .b64("canonical_payload_b64", &payload)
                .s("policy_sha256_hex", &sha256_hex(&payload))
                .objs("signatures", signatures);
            let raw = env.encode();
            roots
                .worker_policy(&raw, NOW, 5)
                .map(|p| p.workload.version)
        };
        let dom = "tl.worker-policy/v3";
        let good = || vec![sig("r1", &k1, dom), sig("r2", &k2, dom)];
        assert_eq!(verify(good()), Ok(5));
        // Junk entries neither help nor block two good signatures.
        let junk = vec![
            Obj::default(),
            sig("r2", &rogue, dom),
            sig("unknown", &rogue, dom),
        ];
        assert_eq!(verify([junk, good()].concat()), Ok(5));

        let other = "tl.broker-release/v1";
        for second in [
            None,
            // One signer counted twice, under its own id or under the other key's id.
            Some(sig("r1", &k1, dom)),
            Some(sig("r2", &k1, dom)),
            // An unpinned key, and a signature made for another document type.
            Some(sig("r3", &rogue, dom)),
            Some(sig("r2", &k2, other)),
        ] {
            let signatures = [sig("r1", &k1, dom)].into_iter().chain(second).collect();
            assert_eq!(verify(signatures), Err(TRUST.err("threshold not met")));
        }
    }

    #[test]
    fn three_leaf_rfc6962_inclusion_proves_every_position_and_nothing_else() {
        let signer = P256::generate();
        let (log_kp, log_pub) = ed25519_from_seed(&[3; 32]).unwrap();
        let origin = "rekor.test - 3";
        let log_id = sha256_hex(&log_pub);
        let log = Obj::default()
            .s("log_id_hex", &log_id)
            .s("origin", origin)
            .s("algorithm", "ed25519")
            .b64("pubkey_b64", &log_pub);
        let root = Obj::default()
            .s("key_id", "r1")
            .s("algorithm", "ecdsa-p256-sha256")
            .b64("pubkey_b64", signer.point());
        let keys = vec![root];
        let roots = parse_roots(1, keys, vec![log], Obj::default()).unwrap();

        let payloads = [b"first", b"other", b"third"];
        let entries = payloads.map(|p| rekor_entry(p, &signer.pem(), &signer.sign_der(p)));
        // Tree of three: root = H(H(l0, l1), l2), so l2 sits one level higher than l0 and l1.
        let leaves = entries.each_ref().map(|e| sha256_parts(&[&[0], e]));
        let node = |l: &[u8; 32], r: &[u8; 32]| sha256_parts(&[&[1], l, r]);
        let left = node(&leaves[0], &leaves[1]);
        let root = node(&left, &leaves[2]);
        let proofs = [
            vec![leaves[1], leaves[2]],
            vec![leaves[0], leaves[2]],
            vec![left],
        ];

        let checkpoint = format!("{origin}\n3\n{}\n", b64_encode(&root));
        let checkpoint_sig = ed25519_sign(&log_kp, checkpoint.as_bytes());
        let verify = |entry: usize, index: usize, size: i64, proof: &[[u8; 32]]| {
            let hashes: Vec<_> = proof.iter().map(|h| b64_encode(h)).collect();
            let raw = Obj::default()
                .s("log_id_hex", &log_id)
                .i("log_index", index as i64)
                .i("tree_size", size)
                .b64("entry_bytes_b64", &entries[entry])
                .val("inclusion_proof_hashes_b64", text(&hashes))
                .s("checkpoint_body", &checkpoint)
                .b64("checkpoint_signature_b64", &checkpoint_sig)
                .encode();
            roots.logged(&raw, payloads[entry])
        };
        for (i, proof) in proofs.iter().enumerate() {
            assert_eq!(verify(i, i, 3, proof), Ok(i as u64));
            // The same proof at any other position, or for any other entry, fails.
            for j in (0..3).filter(|&j| j != i) {
                assert!(verify(i, j, 3, proof).is_err());
                assert!(verify(j, i, 3, proof).is_err());
            }
            // Truncated and padded proofs fail.
            assert!(verify(i, i, 3, &proof[1..]).is_err());
            let long = [&proof[..], &[leaves[0]]].concat();
            assert_eq!(verify(i, i, 3, &long), Err(REKOR.err("trailing proof")));
        }
        let swapped = [leaves[2], leaves[1]];
        assert_eq!(verify(0, 0, 3, &swapped), Err(REKOR.err("merkle root")));
        // Index past the tree, and a size the log never signed.
        assert_eq!(verify(2, 3, 3, &proofs[2]), Err(REKOR.err("bounds")));
        assert_eq!(
            verify(2, 2, 4, &proofs[2]),
            Err(REKOR.err("checkpoint size"))
        );
        // An interior node cannot be passed off as a leaf: leaf hashes are domain-separated.
        let interior = [leaves[0], leaves[1]].concat();
        assert_ne!(sha256_parts(&[&[0], &interior]), left);
    }

    #[test]
    fn allowed_scheduler_hosts_and_verify_with_floors_are_enforced() {
        let mut world = World::new();
        let good = world.verify();
        assert!(good.worker_policy.allowed_scheduler_hosts.is_empty());

        // Caller-supplied trusted floors override lower floors embedded in untrusted TrustDocs.
        world.docs.min_policy_version = 1;
        world.docs.min_broker_release_version = 1;
        assert_eq!(
            world
                .docs
                .verify_with_floors(&world.roots_sha256, 6, 1, NOW)
                .err(),
            Some(TRUST.err("version rollback"))
        );
        assert_eq!(
            world
                .docs
                .verify_with_floors(&world.roots_sha256, 1, 3, NOW)
                .err(),
            Some(TRUST.err("version rollback"))
        );
        assert!(world
            .docs
            .verify_with_floors(&world.roots_sha256, 5, 2, NOW)
            .is_ok());

        let roots = good.roots;
        let check_hosts = |hosts: &[&str]| {
            let doc = worker_policy(5).val("allowed_scheduler_hosts", text(hosts));
            let raw = world.publish_policy(&doc).envelope;
            roots.worker_policy(&raw, NOW, 1)
        };
        let ok = check_hosts(&["teegen-ab12-uc.a.run.app"]).unwrap();
        assert_eq!(ok.allowed_scheduler_hosts, ["teegen-ab12-uc.a.run.app"]);
        assert_eq!(
            check_hosts(&[]).err(),
            Some(TRUST.err("empty scheduler hosts"))
        );
        for bad in [
            "evil.example.com",
            "BAD.run.app",
            "run.app",
            ".run.app",
            "a..run.app",
            "-bad.run.app",
        ] {
            assert_eq!(
                check_hosts(&[bad]).err(),
                Some(TRUST.err("bad scheduler host")),
                "{bad}"
            );
        }
        let many: Vec<String> = (0..=MAX_ALLOWED_ITEMS)
            .map(|i| format!("s{i}.run.app"))
            .collect();
        let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            check_hosts(&many_refs).err(),
            Some(TRUST.err("too many scheduler hosts"))
        );
    }
}
