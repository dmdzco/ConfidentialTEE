//! `tl_tee_core::attest` and `trust`: tokens, certificate chains, the pinned roots, the signed
//! releases and their Rekor proofs. The first byte of a case picks the document, the second a
//! variant, and the rest is the document.
//!
//! Random bytes stop at the first signature. So for most documents the case is what lies behind it,
//! and `run` signs it with the test's own keys, as a peer with a real key could. Whatever is
//! accepted must then hold up against the checks below, which read the document for themselves.

use std::collections::BTreeSet;

use tl_tee_core::attest::{
    verify_cs_pki_jwt, verify_token, AttestationExpectation, AttestationRole, BrokerEvidence,
    TimeCheck, VerifiedAttestation,
};
use tl_tee_core::crypto::{ed25519_from_seed, ed25519_sign, sha256_hex, sha256_parts};
use tl_tee_core::json::{JsonProfile, JsonValue, Obj, PROFILE_STRICT};
use tl_tee_core::trust::{RootsV1, SignedWorkload, TrustDocs};
use tl_tee_core::wire::{
    decode_message, encode_message, signing_input, BrokerChallengeV4, Document, BROKER_AUDIENCE_V4,
    WORKER_AUDIENCE_V4,
};
use tl_tee_core::{b64_decode, CoreResult};

use super::json::at_a_limit;
use crate::engine::{havoc, Rng};
use crate::fixtures::{b64url, Fixtures, LOG_ORIGIN};
use crate::testkit::{b64_encode, NOW};

const TOKEN: u8 = 0;
const CLAIMS: u8 = 1;
const HEADER: u8 = 2;
const CHAIN: u8 = 3;
const ROOTS: u8 = 4;
const POLICY: u8 = 5;
const RELEASE: u8 = 6;
const ENVELOPE: u8 = 7;
const PROOF: u8 = 8;
const ENTRY: u8 = 9;
const MERKLE: u8 = 10;
const CHECKPOINT: u8 = 11;
const BUNDLE: u8 = 12;
const CHALLENGE: u8 = 13;
const MODES: u8 = 14;

pub const REACHES: &[&str] = &[
    "ok",
    // Tokens.
    "bad token",
    "jwt parts",
    "header len",
    "bad b64",
    "b64 len",
    "b64 bits",
    "b64 limit",
    "bad header",
    "alg",
    "x5c len",
    "leaf cert",
    "rs256",
    "x5c chain",
    "timestamps",
    "token time",
    "historical window",
    "iss",
    "aud",
    "hwmodel",
    "swname",
    "dbgstat",
    "secboot",
    "swversion",
    "eat_nonce",
    "service_account",
    "tdx tcb",
    "missing tdx tcb status",
    "image_digest",
    "overrides",
    "attrs",
    "monitoring",
    "bad instance_id",
    "project_id",
    "gce zone",
    "restart_policy",
    "gpu count",
    "cc_mode",
    "cc_feature",
    "broker policy",
    "challenge time",
    "challenge binding",
    // Releases.
    "roots_sha256 pin",
    "bad schema_version",
    "dup root",
    "bad threshold",
    "dup rekor log",
    "log_id mismatch",
    "unsupported key",
    "key length",
    "bad cert",
    "payload sha256",
    "threshold not met",
    "schema",
    "version rollback",
    "future issued_at",
    "expired",
    "ttl bounds",
    "linkage",
    "extra field",
    "missing field",
    // Rekor.
    "unknown log",
    "bad signature",
    "checkpoint size",
    "bounds",
    "truncated",
    "trailing proof",
    "merkle root",
    "kind",
    "hash alg",
    "subject",
    "bad pem",
    "unpinned signer",
    "ed25519 entry",
    "entry signature",
];

const FLOATS: JsonProfile = JsonProfile {
    allow_floats: true,
    ..PROFILE_STRICT
};

fn label<T>(result: &CoreResult<T>) -> &'static str {
    result.as_ref().err().map_or("ok", |e| e.detail)
}

/// Finds a value by its path, without the reader under test.
fn at<'a>(obj: &'a Obj, path: &str) -> Option<&'a JsonValue> {
    let mut names = path.split('.');
    let mut value = obj.0.get(names.next()?)?;
    for name in names {
        let JsonValue::Object(map) = value else {
            return None;
        };
        value = map.get(name)?;
    }
    Some(value)
}

fn text<'a>(obj: &'a Obj, path: &str) -> &'a str {
    match at(obj, path) {
        Some(JsonValue::Str(s)) => s,
        _ => "",
    }
}

fn int(obj: &Obj, path: &str) -> i64 {
    match at(obj, path) {
        Some(JsonValue::Int(n)) => *n,
        _ => i64::MIN,
    }
}

fn list<'a>(obj: &'a Obj, path: &str) -> Vec<&'a str> {
    let Some(JsonValue::Array(items)) = at(obj, path) else {
        return vec![];
    };
    let text = |v: &'a JsonValue| match v {
        JsonValue::Str(s) => s.as_str(),
        _ => "",
    };
    items.iter().map(text).collect()
}

struct Check {
    role: AttestationRole,
    time: TimeCheck,
}

impl Check {
    fn new(variant: u8) -> Self {
        let role = match variant & 1 {
            0 => AttestationRole::Worker,
            _ => AttestationRole::Broker,
        };
        let time = match (variant >> 1) % 8 {
            0..=3 => TimeCheck::Live {
                now: NOW,
                max_age: 900,
            },
            4 => TimeCheck::Issued {
                from: NOW - 100,
                to: NOW + 100,
            },
            // The clock was set back in between, by as much as is allowed.
            5 => TimeCheck::Issued {
                from: NOW,
                to: NOW - 60,
            },
            6 => TimeCheck::Issued {
                from: i64::MIN,
                to: i64::MAX,
            },
            _ => TimeCheck::Live {
                now: i64::MAX,
                max_age: i64::MAX,
            },
        };
        Self { role, time }
    }

    fn verify(&self, token: &str) -> CoreResult<VerifiedAttestation> {
        let f = Fixtures::get();
        let expect = AttestationExpectation {
            role: self.role,
            workload: self.workload(),
            eat_nonces: &f.nonces,
            time_check: self.time,
        };
        let anchors = &f.trust.roots.cs_anchors;
        let result = verify_cs_pki_jwt(token, anchors, &expect);
        assert!(result == verify_cs_pki_jwt(token, anchors, &expect));
        assert_eq!(
            label(&verify_cs_pki_jwt(token, &[], &expect)),
            match label(&result) {
                // What is looked at before the anchors.
                before @ ("bad token" | "historical window") => before,
                _ => "no anchors",
            }
        );
        result
    }

    fn workload(&self) -> &'static SignedWorkload {
        let trust = &Fixtures::get().trust;
        match self.role {
            AttestationRole::Worker => &trust.worker_policy.workload,
            AttestationRole::Broker => &trust.broker_release.workload,
        }
    }

    /// Everything an accepted token has to say, read again from its payload.
    fn audit(&self, payload: &[u8], token: &str, seen: &VerifiedAttestation) {
        let c = Obj::parse(payload, FLOATS).expect("accepted claims");
        let w = self.workload();
        let (iat, nbf, exp) = (int(&c, "iat"), int(&c, "nbf"), int(&c, "exp"));
        let (low, high) = match self.time {
            TimeCheck::Live { now, max_age } => (now - max_age, now),
            TimeCheck::Issued { from, to } => (from, to.max(from)),
        };
        assert!(iat >= low - 60 && iat <= high + 60 && nbf <= high + 60 && exp > iat && exp > nbf);
        if let TimeCheck::Live { now, .. } = self.time {
            assert!(exp > now);
        }
        let worker = self.role == AttestationRole::Worker;
        let audience = if worker {
            WORKER_AUDIENCE_V4
        } else {
            BROKER_AUDIENCE_V4
        };
        // Whoever asks only for the time gets the same one from it.
        if nbf <= iat + 60 {
            let f = Fixtures::get();
            let time = verify_token(token, &f.trust.roots.cs_anchors, audience, &f.nonces);
            assert_eq!(time.ok(), Some(iat));
        }
        let is = |path: &str, want: &str| assert_eq!(text(&c, path), want, "{path}");
        is("iss", "https://confidentialcomputing.googleapis.com");
        is("aud", audience);
        is("hwmodel", "GCP_INTEL_TDX");
        is("swname", "CONFIDENTIAL_SPACE");
        is("dbgstat", "disabled-since-boot");
        is("submods.gce.project_id", &w.project_id);
        is("submods.gce.instance_id", &seen.instance_id);
        is("submods.container.image_digest", &seen.image_digest);
        assert!(at(&c, "secboot") == Some(&JsonValue::Bool(true)));
        assert_eq!(list(&c, "eat_nonce"), Fixtures::get().nonces);
        assert_eq!(list(&c, "google_service_accounts"), [&w.service_account]);
        assert!(w.allowed_image_digests.contains(&seen.image_digest));
        assert!(text(&c, "submods.gce.zone").starts_with("us-"));
        assert!(seen.instance_id.bytes().all(|b| b.is_ascii_digit()));
        let attributes = list(&c, "submods.confidential_space.support_attributes");
        assert!(attributes.contains(&"STABLE"));
        assert!(!attributes
            .iter()
            .any(|a| a.to_lowercase().contains("debug")));
        for path in [
            "submods.container.cmd_override",
            "submods.container.env_override",
        ] {
            let nothing = match at(&c, path) {
                None => true,
                Some(JsonValue::Array(a)) => a.is_empty(),
                Some(JsonValue::Object(o)) => o.is_empty(),
                _ => false,
            };
            assert!(nothing, "{path}");
        }
        let places = ["tdx", "intel_tdx", "submods.tdx", "submods.intel_tdx"];
        let names = ["tcb_status", "gcp_attester_tcb_status"];
        let status = places
            .iter()
            .flat_map(|p| names.map(|n| format!("{p}.{n}")));
        let status: Vec<String> = status.filter(|p| at(&c, p).is_some()).collect();
        assert!(!status.is_empty(), "no TCB status");
        for path in status {
            let status = text(&c, &path)
                .to_ascii_uppercase()
                .replace(['_', '-', ' '], "");
            assert!(
                !status.is_empty() && !status.contains("OUTOFDATE") && !status.contains("REVOKED")
            );
        }
        let memory = at(&c, "submods.confidential_space.monitoring_enabled.memory");
        assert!(memory == Some(&JsonValue::Bool(false)), "memory monitoring");
        if worker {
            let gpus = at(&c, "submods.nvidia_gpu.gpus");
            assert!(matches!(gpus, Some(JsonValue::Array(all)) if all.len() == 1));
            is("submods.container.restart_policy", "Never");
            is("submods.nvidia_gpu.cc_mode", "ON");
            is("submods.nvidia_gpu.cc_feature", "SPT");
        }
        assert_eq!(seen.jwt_sha256_hex, sha256_hex(token.as_bytes()));
        assert_eq!((seen.iat, seen.expires), (iat, exp));
    }
}

fn token(variant: u8, raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let token = String::from_utf8_lossy(raw);
    let check = Check::new(variant);
    let result = check.verify(&token);
    if result.is_ok() {
        let ours = [&f.worker_jwt, &f.broker_jwt];
        assert!(ours.contains(&&token.to_string()), "a token nobody signed");
    }
    label(&result)
}

fn claims(variant: u8, raw: &[u8]) -> &'static str {
    let check = Check::new(variant);
    let token = Fixtures::get().jwt(raw);
    let result = check.verify(&token);
    if let Ok(seen) = &result {
        check.audit(raw, &token, seen);
    }
    label(&result)
}

/// Any header, over good claims and signed by the real leaf.
fn header(variant: u8, raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let check = Check::new(variant & !1);
    let result = check.verify(&f.token(raw, &f.worker_claims));
    if result.is_ok() {
        let h = Obj::parse_strict(raw).expect("an accepted header");
        assert_eq!(text(&h, "alg"), "RS256");
        for name in ["crit", "jku", "x5u", "jwk"] {
            assert!(at(&h, name).is_none(), "{name}");
        }
        let chain = list(&h, "x5c");
        assert!((1..=6).contains(&chain.len()));
        let leaf = b64_decode(chain[0]).unwrap();
        assert!(
            [&f.leaf, &f.long_chain[0]].contains(&&leaf),
            "a leaf nobody issued"
        );
    }
    label(&result)
}

/// Any list of certificates in the place of the chain.
fn chain(variant: u8, raw: &[u8]) -> &'static str {
    let Ok(certs) = decode_message::<Vec<Vec<u8>>>(raw) else {
        return "not a list of certificates";
    };
    let certs: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    header(variant, &Fixtures::get().header(&certs))
}

fn roots(raw: &[u8]) -> &'static str {
    let pin = sha256_hex(raw);
    let mut wrong = pin.clone().into_bytes();
    wrong[raw.len() % 64] ^= 1;
    let wrong = String::from_utf8(wrong).unwrap();
    assert!(
        RootsV1::parse_pinned(raw, &wrong).is_err(),
        "a pin that does not match"
    );
    let result = RootsV1::parse_pinned(raw, &pin);
    if let Ok(roots) = &result {
        let keys: BTreeSet<_> = roots.root_keys.values().map(|k| format!("{k:?}")).collect();
        assert_eq!(keys.len(), roots.root_keys.len(), "one key under two names");
        assert!((1..=keys.len() as u64).contains(&roots.signature_threshold));
        assert_eq!(roots.sha256_hex, pin);
        let doc = Obj::parse_strict(raw).unwrap();
        assert_eq!(int(&doc, "schema_version"), 1);
        assert_eq!(
            roots.signature_threshold as i64,
            int(&doc, "signature_threshold")
        );
    }
    label(&result)
}

fn audit_workload(w: &SignedWorkload, raw: &[u8], version: &str) {
    let doc = Obj::parse_strict(raw).unwrap();
    assert!(w.payload == raw && w.sha256_hex == sha256_hex(raw));
    assert_eq!(w.version as i64, int(&doc, version));
    assert!(w.version >= 1 && w.issued_at > 0 && w.issued_at <= NOW + 60);
    assert!(w.expires_at > NOW && w.expires_at > w.issued_at);
    let digest = |d: &String| {
        let hex = d.strip_prefix("sha256:").unwrap_or_default();
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    assert!(!w.allowed_image_digests.is_empty() && w.allowed_image_digests.iter().all(digest));
    assert!(!w.allowed_zone_prefixes.is_empty());
    assert!(
        !w.allowed_zone_prefixes.contains(&String::new()),
        "a prefix of every zone"
    );
    assert!(!w.project_id.is_empty() && !w.service_account.is_empty());
}

fn policy(raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let envelope = f.policy_envelope(raw);
    assert!(
        f.trust.roots.broker_release(&envelope, NOW, 1).is_err(),
        "as the other kind"
    );
    let result = f.trust.roots.worker_policy(&envelope, NOW, 1);
    if let Ok(policy) = &result {
        audit_workload(&policy.workload, raw, "policy_version");
        assert!(!policy.allowed_weights_hashes.is_empty());
        let version = policy.workload.version;
        let newer = f.trust.roots.worker_policy(&envelope, NOW, version + 1);
        assert_eq!(label(&newer), "version rollback");
    }
    label(&result)
}

fn release(raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let envelope = f.release_envelope(raw);
    assert!(
        f.trust.roots.worker_policy(&envelope, NOW, 1).is_err(),
        "as the other kind"
    );
    let result = f.trust.roots.broker_release(&envelope, NOW, 1);
    if let Ok(release) = &result {
        audit_workload(&release.workload, raw, "release_version");
        assert!((60..=86_400).contains(&release.max_grant_ttl_seconds));
    }
    label(&result)
}

/// A whole envelope with whatever signatures it has: only a payload that two root keys signed.
fn envelope(variant: u8, raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let enough = |schema: &str, payload: &[u8]| {
        let doc = Obj::parse_strict(raw).unwrap();
        let Some(JsonValue::Array(all)) = at(&doc, "signatures") else {
            panic!("no signatures");
        };
        let signers = f.count_signers(all, &signing_input(schema, payload));
        assert!(signers >= 2, "signed by {signers} of the two it takes");
    };
    match variant & 1 {
        0 => {
            let result = f.trust.roots.worker_policy(raw, NOW, 1);
            if let Ok(policy) = &result {
                enough("tl.worker-policy/v3", &policy.workload.payload);
                assert!(
                    policy.workload.payload == f.policy,
                    "a policy nobody signed"
                );
            }
            label(&result)
        }
        _ => {
            let result = f.trust.roots.broker_release(raw, NOW, 1);
            if let Ok(release) = &result {
                enough("tl.broker-release/v1", &release.workload.payload);
                assert!(
                    release.workload.payload == f.release,
                    "a release nobody signed"
                );
            }
            label(&result)
        }
    }
}

fn proof(raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let result = f.trust.roots.logged(raw, &f.policy);
    if let Ok(index) = result {
        let doc = Obj::parse_strict(raw).unwrap();
        let entry = b64_decode(text(&doc, "entry_bytes_b64")).unwrap();
        assert!(
            index == 0 && entry == f.entry(&f.policy),
            "an entry nobody logged"
        );
        assert!(
            f.trust.roots.logged(raw, &f.release).is_err(),
            "for another payload"
        );
    }
    label(&result)
}

/// Any entry, really in the log: the log vouches for the entry, not for what it says.
fn entry(raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let result = f.trust.roots.logged(&f.logged(raw), &f.policy);
    if result.is_ok() {
        let doc = Obj::parse_strict(raw).unwrap();
        assert_eq!(text(&doc, "kind"), "hashedrekord");
        let logged = text(&doc, "spec.data.hash.value").to_ascii_lowercase();
        assert_eq!(logged, sha256_hex(&f.policy));
        let sig = text(&doc, "spec.signature.content");
        let ours = Obj::parse_strict(&f.entry(&f.policy)).unwrap();
        assert_eq!(
            sig,
            text(&ours, "spec.signature.content"),
            "a signature nobody made"
        );
    }
    label(&result)
}

type Hash = [u8; 32];

/// The tree hash of RFC 6962, section 2.1, word for word.
fn tree(leaves: &[Hash]) -> Hash {
    if let [leaf] = leaves {
        return *leaf;
    }
    let (left, right) = leaves.split_at(leaves.len().next_power_of_two() / 2);
    sha256_parts(&[&[1], &tree(left), &tree(right)])
}

/// The audit path of RFC 6962, section 2.1.1.
fn path(at: usize, leaves: &[Hash]) -> Vec<Hash> {
    if leaves.len() == 1 {
        return vec![];
    }
    let half = leaves.len().next_power_of_two() / 2;
    let (left, right) = leaves.split_at(half);
    let (mut below, beside) = match at < half {
        true => (path(at, left), tree(right)),
        false => (path(at - half, right), tree(left)),
    };
    below.push(beside);
    below
}

/// A real proof in a tree of any size must verify, and must fail after any change at all.
fn merkle(raw: &[u8]) -> &'static str {
    let mut bytes = raw.iter().copied().chain(std::iter::repeat(0));
    let mut next = || usize::from(bytes.next().unwrap());
    let f = Fixtures::get();
    let size = 1 + next() % 200;
    let index = next() % size;
    let entry = f.entry(&f.policy);
    let mut leaves: Vec<Hash> = (0..size)
        .map(|i| sha256_parts(&[&[0], &i.to_be_bytes()]))
        .collect();
    leaves[index] = sha256_parts(&[&[0], &entry]);
    let checkpoint = |size: u64| format!("{LOG_ORIGIN}\n{size}\n{}\n", b64_encode(&tree(&leaves)));
    let good = path(index, &leaves);
    let (mut hashes, mut place) = (good.clone(), (index as u64, size as u64));
    let change = next() % 10;
    let which = next() % hashes.len().max(1);
    match change {
        1 if !hashes.is_empty() => hashes[which][next() % 32] ^= 1 << (next() % 8),
        2 if !hashes.is_empty() => drop(hashes.remove(which)),
        3 => hashes.insert(which.min(hashes.len()), [next() as u8; 32]),
        4 if hashes.len() > 1 => hashes.swap(which, (which + 1) % good.len()),
        5 => place.0 = next() as u64,
        6 => place.0 = u64::MAX >> 1,
        7 => place.1 = [0, 1, size as u64 + 1, 1 << 62, (1 << 63) - 1][next() % 5],
        8 => hashes.extend(good.clone()),
        9 => hashes = vec![[0; 32]; next()],
        _ => {}
    }
    // The size in the proof must be the signed one, but a log may have signed any size: try both.
    let signed = if next() % 2 == 0 {
        place.1
    } else {
        size as u64
    };
    let proof = f.proof(&entry, place, &hashes, checkpoint(signed).as_bytes());
    let result = f.trust.roots.logged(&proof, &f.policy);
    let untouched = hashes == good && place == (index as u64, size as u64);
    // A log that signs a wrong size for its own root lies about its tree. A proof under such a
    // checkpoint may hold; what may not is one under a true checkpoint that differs from the path.
    if untouched {
        assert_eq!(result, Ok(index as u64), "a true proof was refused");
    } else if signed == size as u64 {
        assert!(
            result.is_err(),
            "a changed proof was accepted: change {change}"
        );
    }
    label(&result)
}

/// Any text under the log's signature.
fn checkpoint(raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let entry = f.entry(&f.policy);
    let leaf = sha256_parts(&[&[0], &entry]);
    let result = f
        .trust
        .roots
        .logged(&f.proof(&entry, (0, 1), &[], raw), &f.policy);
    if result.is_ok() {
        let text = String::from_utf8_lossy(raw);
        let mut lines = text.split('\n');
        let lines = [(); 3].map(|()| lines.next().unwrap_or_default());
        assert_eq!(lines, [LOG_ORIGIN, "1", &b64_encode(&leaf)]);
    }
    label(&result)
}

/// All documents at once, as they come through the C ABI.
fn bundle(raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let docs = match decode_message::<TrustDocs>(raw) {
        Ok(docs) => docs,
        Err(e) => return e.detail,
    };
    let result = docs.verify(&f.pin, NOW);
    if let Ok(trust) = &result {
        assert!(docs.roots == f.docs.roots);
        assert!(trust.worker_policy.workload.payload == f.policy);
        assert!(trust.broker_release.workload.payload == f.release);
        assert!(trust.worker_policy.workload.version >= docs.min_policy_version);
        assert!(trust.broker_release.workload.version >= docs.min_broker_release_version);
    }
    label(&result)
}

/// A challenge body signed by the broker's key, beside a token that vouches for that key.
fn challenge(variant: u8, raw: &[u8]) -> &'static str {
    let f = Fixtures::get();
    let (key, public) = Fixtures::broker_key();
    let good = f.challenge([1; 32]);
    let sig = ed25519_sign(&key, &signing_input(BrokerChallengeV4::SCHEMA, raw));
    let jwt = if variant.is_multiple_of(8) {
        &f.broker_jwt
    } else {
        &f.vouching_jwt
    };
    let evidence = BrokerEvidence {
        jwt: jwt.clone(),
        challenge: [raw, &sig].concat(),
    };
    let result = evidence.verify(&f.trust, &[1; 32], NOW);
    if let Ok((opened, broker)) = &result {
        assert_eq!((opened.sign_pub, opened.client_nonce), (public, [1; 32]));
        assert_eq!(opened.broker_boot_id, good.broker_boot_id);
        assert_eq!(opened.policy_sha256, good.policy_sha256);
        assert_eq!(opened.policy_version, good.policy_version);
        assert!(opened.expires_at > NOW && opened.issued_at <= NOW + 60);
        let images = &f.trust.broker_release.workload.allowed_image_digests;
        assert!(images.contains(&broker.image_digest));
        assert!(!variant.is_multiple_of(8), "a token for other nonces");
    }
    label(&result)
}

pub fn run(input: &[u8]) -> &'static str {
    let [mode, variant, raw @ ..] = input else {
        return "no mode";
    };
    match mode % MODES {
        TOKEN => token(*variant, raw),
        CLAIMS => claims(*variant, raw),
        HEADER => header(*variant, raw),
        CHAIN => chain(*variant, raw),
        ROOTS => roots(raw),
        POLICY => policy(raw),
        RELEASE => release(raw),
        ENVELOPE => envelope(*variant, raw),
        PROOF => proof(raw),
        ENTRY => entry(raw),
        MERKLE => merkle(raw),
        CHECKPOINT => checkpoint(raw),
        BUNDLE => bundle(raw),
        _ => challenge(*variant, raw),
    }
}

/// Values for any JSON field: near misses of real ones, wrong types and extremes.
const VALUES: &[&str] = &[
    "null",
    "true",
    "false",
    "0",
    "1",
    "2",
    "-1",
    "1.5",
    "[]",
    "{}",
    "[{}]",
    "[[]]",
    "\"\"",
    "[\"\"]",
    "9223372036854775807",
    "-9223372036854775808",
    "1800000000",
    "1799999100",
    "1799999039",
    "1800000060",
    "1800000061",
    "59",
    "60",
    "86400",
    "86401",
    "261099",
    "\"261100\"",
    "[261100]",
    "[\"0261100\"]",
    "\"18446744073709551615\"",
    "[\"261100\",\"261100\"]",
    "\"UpToDate\"",
    "\"Revoked\"",
    "\"OutOfDate\"",
    "\"OUT_OF_DATE\"",
    "\"SWHardeningNeeded\"",
    "\"\\u017fWHardeningNeeded\"",
    "\"Up To-Date\"",
    "\"ON\"",
    "\"DEVTOOLS\"",
    "\"Always\"",
    "[\"STABLE\"]",
    "[\"STABLE\",\"DEBUG\"]",
    "[\"USABLE\"]",
    "{\"memory\":true}",
    "{\"memory\":false}",
    "\"RS256\"",
    "\"none\"",
    "\"HS256\"",
    "\"RS256\\u0000\"",
    "\"us-\"",
    "\"europe-west4-a\"",
    "\"sha256:a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2\"",
    "\"latest\"",
    "[\"latest\"]",
    "\"12a\"",
    "\"../../x\"",
    "\"ed25519\"",
    "\"ecdsa-p256-sha256\"",
    "\"AAAA\"",
    "\"AAA\"",
    "\"AAAB====\"",
    "\"hashedrekord\"",
    "\"intoto\"",
    "\"sha512\"",
    "[1,2,3]",
    "[{\"hwmodel\":\"GCP_NVIDIA_H100\"},{\"hwmodel\":\"GCP_NVIDIA_H100\"}]",
    "\"disabled\"",
];
const NEW_FIELDS: &[&str] = &[
    "\"crit\":[]",
    "\"jku\":\"https://a\"",
    "\"x5u\":\"https://a\"",
    "\"jwk\":{}",
    "\"kid\":\"1\"",
    "\"tdx\":{}",
    "\"intel_tdx\":{\"tcb_status\":\"Revoked\"}",
    "\"cmd_override\":[\"sh\"]",
    "\"cmd_override\":[]",
    "\"env_override\":{\"A\":\"b\"}",
    "\"env_override\":{}",
    "\"unknown\":1",
    "\"gcp_attester_tcb_status\":\"OutOfDate\"",
    "\"allow_outofdate_tdx_tcb\":true",
    "\"allow_outofdate_tdx_tcb\":1",
    "\"algorithm\":\"ed25519\"",
    "\"min_broker_release_version\":0",
];
const DICT: &[&[u8]] = &[
    b".",
    b"..",
    b"=",
    b"AAAA",
    b"\"",
    b"{}",
    b"[]",
    b",",
    b"null",
    b"\n",
    b"\\u0000",
    b"\x30\x82\xff\xff",
    b"\x30\x80",
    b"\x02\x01",
    b"\x06\x03\x55\x1d\x13",
    b"-----BEGIN PUBLIC KEY-----",
    b"\xff\xff\xff\xff",
    b"\"alg\":\"none\"",
    b"18446744073709551615",
    b"-1",
];

/// Where each value of a compact JSON document starts and ends, but for the outermost.
fn values(doc: &[u8]) -> Vec<(usize, usize)> {
    let (mut open, mut found, mut at) = (Vec::new(), Vec::new(), 0);
    while at < doc.len() {
        let start = at;
        match doc[at] {
            b'"' => {
                at += 1;
                while at < doc.len() && doc[at] != b'"' {
                    at += if doc[at] == b'\\' { 2 } else { 1 };
                }
                at += 1;
                if doc.get(at) != Some(&b':') {
                    found.push((start, at.min(doc.len())));
                }
                continue;
            }
            b'{' | b'[' => open.push(at),
            b'}' | b']' => found.extend(open.pop().map(|start| (start, at + 1))),
            b'-' | b'0'..=b'9' | b'a'..=b'z' => {
                while at < doc.len() && !b",]}".contains(&doc[at]) {
                    at += 1;
                }
                found.push((start, at));
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    found
}

/// Swaps values of a JSON document for others, adds and drops fields, or makes a mess of the text.
fn change_json(rng: &mut Rng, doc: &[u8]) -> Vec<u8> {
    let mut doc = doc.to_vec();
    for _ in 0..1 + rng.below(3) * rng.below(2) {
        let spots = values(&doc);
        let Some(&(start, end)) = spots.get(rng.below(spots.len())) else {
            break;
        };
        match rng.below(20) {
            0..=11 => {
                doc.splice(start..end, rng.pick(VALUES).bytes());
            }
            12..=14 => {
                // Behind some opening brace.
                let braces: Vec<usize> = (0..doc.len()).filter(|i| doc[*i] == b'{').collect();
                let at = braces.get(rng.below(braces.len())).map_or(0, |at| at + 1);
                let comma = if doc.get(at) == Some(&b'}') { "" } else { "," };
                let field = format!("{}{comma}", rng.pick(NEW_FIELDS));
                doc.splice(at..at, field.into_bytes());
            }
            15 | 16 => {
                // A value and all up to the next one: a field, or part of a list.
                let more = doc[end..].iter().take_while(|b| **b == b',').count();
                doc.drain(start..end + more);
            }
            17 => {
                // The same value again: another item of a list.
                let item = [&doc[start..end], b","].concat();
                doc.splice(start..start, item);
            }
            _ => havoc(rng, &mut doc, DICT, &[]),
        }
    }
    doc
}

fn some_token(rng: &mut Rng) -> Vec<u8> {
    let f = Fixtures::get();
    let jwt = if rng.one_in(2) {
        &f.worker_jwt
    } else {
        &f.broker_jwt
    };
    let mut parts: Vec<String> = jwt.split('.').map(String::from).collect();
    match rng.below(14) {
        0 => {
            let n = rng.below(6);
            return vec![b'.'; n];
        }
        1 => parts.truncate(rng.below(3)),
        2 => parts.push(rng.pick(&["", "AAAA", "."]).into()),
        3 => parts.swap(rng.below(3), rng.below(3)),
        4 => parts[rng.below(3)].clear(),
        5 => parts[rng.below(3)].push_str(rng.pick(&["=", "A", "+", "/", " ", "\n", "é", "\0"])),
        6 => parts[0] = b64url(br#"{"alg":"none"}"#),
        7 => {
            let of = rng.below(3);
            let len = rng.pick(&[&16_384, &16_385, &65_536, &70_000]);
            parts[of] = "A".repeat(*len);
        }
        8 => {
            // Signed over one header and shown with another.
            let certs: Vec<&[u8]> = f.long_chain.iter().map(Vec::as_slice).collect();
            parts[0] = b64url(&f.header(&certs));
        }
        9 => {
            let of = rng.below(2);
            let part = tl_tee_core::b64url_decode(&parts[of], 65_536).unwrap();
            parts[of] = b64url(&change_json(rng, &part));
        }
        10 => {}
        _ => {
            let mut raw = parts.join(".").into_bytes();
            havoc(rng, &mut raw, DICT, &[]);
            return raw;
        }
    }
    parts.join(".").into_bytes()
}

fn some_chain(rng: &mut Rng) -> Vec<u8> {
    let f = Fixtures::get();
    let all = [
        &f.leaf,
        &f.long_chain[0],
        &f.long_chain[1],
        &f.long_chain[2],
    ];
    let mut certs = match rng.below(6) {
        0 => vec![f.leaf.clone()],
        1 | 2 => f.long_chain.to_vec(),
        3 => f.long_chain[..2].to_vec(),
        // Around the limit of six.
        4 => {
            let more = rng.range(3, 6);
            [&f.long_chain[..2], &vec![f.long_chain[2].clone(); more]].concat()
        }
        _ => {
            let n = rng.below(5);
            (0..n).map(|_| rng.pick(&all).clone()).collect()
        }
    };
    if !certs.is_empty() && !rng.one_in(4) {
        // A bad leaf ends it at once, so mostly harm the others.
        let at = if rng.one_in(3) {
            0
        } else {
            rng.below(certs.len())
        };
        havoc(rng, &mut certs[at], DICT, &[all[3]]);
    }
    encode_message(&certs).unwrap().to_vec()
}

fn some_merkle(rng: &mut Rng) -> Vec<u8> {
    rng.bytes(12)
}

fn some_checkpoint(rng: &mut Rng) -> Vec<u8> {
    let f = Fixtures::get();
    let leaf = b64_encode(&sha256_parts(&[&[0], &f.entry(&f.policy)]));
    let good = format!("{LOG_ORIGIN}\n1\n{leaf}\n");
    let mut raw = match rng.below(8) {
        0 => good.replace("\n1\n", "\n01\n"),
        1 => good.replace("\n1\n", "\n+1\n"),
        2 => good.replace('\n', "\r\n"),
        3 => good.trim_end().into(),
        4 => format!("{good}\n— rekor.test signature\n"),
        5 => good.replacen('\n', "\n\n", 1),
        _ => good,
    }
    .into_bytes();
    if rng.one_in(2) {
        havoc(rng, &mut raw, &[b"\n", b"\r\n", b"1", b"=", b"\0"], &[]);
    }
    raw
}

fn some_entry(rng: &mut Rng) -> Vec<u8> {
    let f = Fixtures::get();
    let good = f.entry(&f.policy);
    let mut pem = f.entry_pem.clone().into_bytes();
    let doc = Obj::parse_strict(&good).unwrap();
    let sig = text(&doc, "spec.signature.content").to_string();
    let with_key = |pem: &[u8]| {
        let old = b64_encode(f.entry_pem.as_bytes());
        String::from_utf8_lossy(&good)
            .replace(&old, &b64_encode(pem))
            .into_bytes()
    };
    match rng.below(10) {
        0..=2 => {
            havoc(
                rng,
                &mut pem,
                &[b"-----", b"\n", b"\r\n", b"=", b"BEGIN CERTIFICATE"],
                &[],
            );
            with_key(&pem)
        }
        3 => {
            // The other kind of root key: the log cannot prove its signature here.
            let (_, public) = ed25519_from_seed(&[1; 32]).unwrap();
            let spki = [
                &b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00"[..],
                &public,
            ]
            .concat();
            with_key(crate::testkit::pem(&spki).as_bytes())
        }
        4 => {
            let mut raw = b64_decode(&sig).unwrap();
            havoc(rng, &mut raw, DICT, &[]);
            String::from_utf8_lossy(&good)
                .replace(&sig, &b64_encode(&raw))
                .into_bytes()
        }
        5 => f.entry(&f.release),
        _ => change_json(rng, &good),
    }
}

pub fn generate(rng: &mut Rng) -> Vec<u8> {
    let f = Fixtures::get();
    // Signing a token costs a hundred times more than most of the others, so it is done less often.
    let mode = match rng.below(40) {
        0..=2 => CLAIMS,
        3 => HEADER,
        4 => CHAIN,
        5 => CHALLENGE,
        6..=9 => TOKEN,
        10..=15 => ROOTS,
        16..=20 => POLICY,
        21..=24 => RELEASE,
        25..=27 => ENVELOPE,
        28..=30 => PROOF,
        31..=33 => ENTRY,
        34..=36 => MERKLE,
        37 | 38 => CHECKPOINT,
        _ => BUNDLE,
    };
    let mut variant = rng.byte();
    let raw = match mode {
        TOKEN => some_token(rng),
        CLAIMS => {
            let good = if variant & 1 == 0 {
                &f.worker_claims
            } else {
                &f.broker_claims
            };
            change_json(rng, good)
        }
        HEADER if rng.one_in(20) => at_a_limit(rng, &PROFILE_STRICT).into_bytes(),
        HEADER => change_json(rng, &f.header(&[&f.leaf])),
        CHAIN => some_chain(rng),
        ROOTS => match rng.below(12) {
            0 => {
                // The same entries twice.
                let doc = String::from_utf8_lossy(&f.docs.roots).into_owned();
                let list = rng.pick(&["\"rekor_logs\":[", "\"root_keys\":["]);
                let start = doc.find(list).unwrap() + list.len();
                let end = start + doc[start..].find('}').unwrap() + 1;
                let item = format!("{},", &doc[start..end]);
                [&doc[..start], &item, &doc[start..]].concat().into_bytes()
            }
            _ => change_json(rng, &f.docs.roots),
        },
        POLICY => match rng.below(30) {
            0 => f.release.clone(),
            1 => at_a_limit(rng, &PROFILE_STRICT).into_bytes(),
            _ => change_json(rng, &f.policy),
        },
        RELEASE => change_json(rng, &f.release),
        ENVELOPE if rng.one_in(4) => {
            let release = variant & 1 == 1;
            let payload = if release { &f.release } else { &f.policy };
            f.oddly_signed(release, payload, rng.below(8))
        }
        ENVELOPE => {
            let of = [&f.docs.policy, &f.docs.broker_release][usize::from(variant & 1)];
            change_json(rng, of)
        }
        PROOF => change_json(rng, &f.docs.policy_rekor),
        ENTRY => some_entry(rng),
        MERKLE => some_merkle(rng),
        CHECKPOINT => some_checkpoint(rng),
        BUNDLE => some_bundle(rng),
        _ => {
            variant |= u8::from(!rng.one_in(6));
            some_challenge(rng)
        }
    };
    [&[mode, variant], &raw[..]].concat()
}

fn some_bundle(rng: &mut Rng) -> Vec<u8> {
    let f = Fixtures::get();
    let mut docs = f.docs.clone();
    match rng.below(9) {
        0 => docs.min_policy_version = rng.number(),
        1 => docs.min_broker_release_version = rng.number(),
        2 => docs.policy_rekor = docs.broker_rekor.clone(),
        3 => docs.policy = docs.broker_release.clone(),
        4 => {
            let release = String::from_utf8_lossy(&f.release);
            let project = release.replace("example-project", "other-project");
            let version = release.replace("version\":5", "version\":6");
            let payload = if rng.one_in(2) { project } else { version };
            docs.broker_release = f.release_envelope(payload.as_bytes());
            docs.broker_rekor = f.logged(&f.entry(payload.as_bytes()));
        }
        5 => docs.policy = change_json(rng, &docs.policy),
        6 => docs.policy_rekor = change_json(rng, &docs.policy_rekor),
        _ => {
            let mut raw = encode_message(&docs).unwrap().to_vec();
            havoc(rng, &mut raw, DICT, &[]);
            return raw;
        }
    }
    encode_message(&docs).unwrap().to_vec()
}

fn some_challenge(rng: &mut Rng) -> Vec<u8> {
    let mut c = Fixtures::get().challenge([1; 32]);
    match rng.below(9) {
        0 => c.client_nonce = rng.array(),
        1 => c.broker_boot_id = "0c".repeat(32),
        2 => c.policy_sha256 = "0c".repeat(32),
        3 => c.policy_version = rng.number().max(1),
        4 => (c.issued_at, c.expires_at) = (NOW - 300, NOW),
        5 => (c.issued_at, c.expires_at) = (NOW + 61, NOW + 300),
        6 => c.sign_pub = rng.array(),
        7 => {}
        _ => {
            let mut raw = encode_message(&c).unwrap().to_vec();
            havoc(rng, &mut raw, DICT, &[]);
            return raw;
        }
    }
    encode_message(&c).unwrap().to_vec()
}
