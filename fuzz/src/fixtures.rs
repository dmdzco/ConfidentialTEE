//! One set of documents that all verify, made from fixed keys, so a case is the same bytes in every
//! process. The test kit's `World` cannot serve here: it makes new P-256 keys each time.
#![allow(dead_code)] // every includer uses its own part

use std::collections::BTreeSet;
use std::ops::Deref;
use std::sync::OnceLock;

use ring::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair, UnparsedPublicKey,
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_SHA256,
};
use tl_tee_core::attest::AttestationRole;
use tl_tee_core::b64_decode;
use tl_tee_core::crypto::{
    ed25519_from_seed, ed25519_sign, sha256, sha256_hex, sha256_parts, HpkeKey,
};
use tl_tee_core::json::{JsonValue, Obj};
use tl_tee_core::trust::{TrustDocs, VerifiedTrustBundle};
use tl_tee_core::wire::{broker_boot_eat_nonces, signing_input, BrokerChallengeV4};

use crate::json_out::JsonOut;
use crate::testkit::{
    self, b64_encode, broker_release, claims, pem, pki, rekor_entry, text, worker_policy, ObjExt,
    INSTANCE, NOW,
};

pub const LOG_ORIGIN: &str = "rekor.test - 1";
/// The byte that the fixed broker's boot id repeats.
pub const BOOT: &str = "0b";
const POLICY: (&str, &str) = ("tl.worker-policy/v3", "policy_sha256_hex");
const RELEASE: (&str, &str) = ("tl.broker-release/v1", "release_sha256_hex");

/// The keys of everyone who signs, and what they can sign.
pub struct Keys {
    /// Two of the three pinned root keys; both must sign.
    signers: [Ed25519KeyPair; 2],
    /// The third, whose signature is the one that the log holds.
    entry_signer: EcdsaKeyPair,
    pub entry_pem: String,
    log: Ed25519KeyPair,
    pub log_id: String,
    rsa: RsaKeyPair,
    pub leaf: Vec<u8>,
}

pub struct Fixtures {
    keys: Keys,
    /// Leaf, intermediate and root.
    pub long_chain: [Vec<u8>; 3],
    pub policy: Vec<u8>,
    pub release: Vec<u8>,
    pub docs: TrustDocs,
    pub pin: String,
    pub trust: VerifiedTrustBundle,
    pub nonces: [String; 2],
    pub worker_claims: Vec<u8>,
    pub broker_claims: Vec<u8>,
    pub worker_jwt: String,
    pub broker_jwt: String,
    /// The token of the broker that signs [`Fixtures::challenge`].
    pub vouching_jwt: String,
}

impl Deref for Fixtures {
    type Target = Keys;

    fn deref(&self) -> &Keys {
        &self.keys
    }
}

pub fn b64url(bytes: &[u8]) -> String {
    let standard = b64_encode(bytes);
    let url = standard.trim_end_matches('=');
    url.replace('+', "-").replace('/', "_")
}

/// The test kit keeps the leaf's key to itself; this reads it there, so there is no second copy.
fn leaf_key() -> RsaKeyPair {
    let kit = include_str!("../../crates/tl-tee-core/tests/testkit/mod.rs");
    let (_, rest) = kit
        .split_once("const LEAF_KEY: &str = \"")
        .expect("a leaf key");
    let (key, _) = rest.split_once('"').unwrap();
    RsaKeyPair::from_pkcs8(&b64_decode(key).unwrap()).unwrap()
}

/// `ring` offers fixed randomness only through its test module. The key is worthless by design.
#[allow(deprecated)]
fn fixed_random() -> impl ring::rand::SecureRandom {
    ring::test::rand::FixedByteRandom { byte: 0x42 }
}

fn p256_key() -> EcdsaKeyPair {
    let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &fixed_random()).unwrap();
    EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &fixed_random()).unwrap()
}

impl Fixtures {
    pub fn get() -> &'static Self {
        static ALL: OnceLock<Fixtures> = OnceLock::new();
        ALL.get_or_init(Self::new)
    }

    fn new() -> Self {
        let pairs = [1, 2, 3].map(|seed| ed25519_from_seed(&[seed; 32]).unwrap());
        let [(first, first_pub), (second, second_pub), (log, log_pub)] = pairs;
        let entry_signer = p256_key();
        let point = entry_signer.public_key().as_ref().to_vec();
        let mut spki = b64_decode("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAA").unwrap();
        spki.pop();
        spki.extend(&point);

        let key = |id: &str| Obj::default().s("key_id", id);
        let keys = vec![
            key("one").b64("ed25519_pubkey_b64", &first_pub),
            key("two").b64("ed25519_pubkey_b64", &second_pub),
            key("three")
                .s("algorithm", "ecdsa-p256-sha256")
                .b64("pubkey_b64", &point),
        ];
        let log_id = sha256_hex(&log_pub);
        let logs = vec![Obj::default()
            .s("log_id_hex", &log_id)
            .s("origin", LOG_ORIGIN)
            .s("algorithm", "ed25519")
            .b64("pubkey_b64", &log_pub)];
        let roots_raw = Obj::default()
            .i("schema_version", 1)
            .i("min_policy_version", 1)
            .i("min_broker_release_version", 1)
            .i("signature_threshold", 2)
            .objs("root_keys", keys)
            .objs("rekor_logs", logs)
            .val(
                "cs_root_certs_der_b64",
                text(&[b64_encode(&pki::root_der())]),
            )
            .encode()
            .to_vec();
        let keys = Keys {
            signers: [first, second],
            entry_signer,
            entry_pem: pem(&spki),
            log,
            log_id,
            rsa: leaf_key(),
            leaf: pki::leaf_der(),
        };
        let policy = worker_policy(5).encode().to_vec();
        let release = broker_release().encode().to_vec();
        let docs = TrustDocs {
            roots: roots_raw,
            policy: keys.policy_envelope(&policy),
            policy_rekor: keys.logged(&keys.entry(&policy)),
            broker_release: keys.release_envelope(&release),
            broker_rekor: keys.logged(&keys.entry(&release)),
            min_policy_version: 1,
            min_broker_release_version: 1,
        };
        let (leaf, inter) = pki::issue_through_intermediate(true, 2030);
        let nonces = ["11".repeat(32), "22".repeat(32)];
        let claims = |role, vm: &str| claims(role, vm, NOW - 5, &nonces).encode().to_vec();
        let worker_claims = claims(AttestationRole::Worker, INSTANCE);
        let broker_claims = claims(AttestationRole::Broker, "5550001");
        let pin = sha256_hex(&docs.roots);
        let policy_sha = sha256_hex(&policy);
        let vouched = broker_boot_eat_nonces(&BOOT.repeat(32), &Self::broker_key().1, &policy_sha);
        let vouched = vouched.unwrap();
        let vouching = testkit::claims(AttestationRole::Broker, "5550001", NOW - 5, &vouched);
        Self {
            long_chain: [leaf, inter, pki::root_der()],
            policy,
            release,
            trust: docs.verify(&pin, NOW).expect("the fixtures verify"),
            docs,
            pin,
            worker_jwt: keys.jwt(&worker_claims),
            broker_jwt: keys.jwt(&broker_claims),
            vouching_jwt: keys.jwt(&vouching.encode()),
            worker_claims,
            broker_claims,
            nonces,
            keys,
        }
    }
}

impl Fixtures {
    pub fn broker_key() -> (Ed25519KeyPair, [u8; 32]) {
        ed25519_from_seed(&[10; 32]).unwrap()
    }

    /// A challenge that passes for the client which sent `client_nonce`.
    pub fn challenge(&self, client_nonce: [u8; 32]) -> BrokerChallengeV4 {
        let policy = &self.trust.worker_policy.workload;
        BrokerChallengeV4 {
            challenge_id: "chal-1".into(),
            client_nonce,
            eph_x25519_pub: HpkeKey::from_secret(&[11; 32]).public(),
            broker_boot_id: BOOT.repeat(32),
            sign_pub: Self::broker_key().1,
            policy_sha256: policy.sha256_hex.clone(),
            policy_version: policy.version,
            max_grant_ttl_seconds: 3600,
            issued_at: NOW,
            expires_at: NOW + 300,
        }
    }
}

impl Keys {
    pub fn policy_envelope(&self, payload: &[u8]) -> Vec<u8> {
        self.envelope(POLICY, payload)
    }

    pub fn release_envelope(&self, payload: &[u8]) -> Vec<u8> {
        self.envelope(RELEASE, payload)
    }

    /// How many different root keys signed `msg`, counted by hand. Entries that are damaged, or
    /// that name another key, count for nothing.
    pub fn count_signers(&self, signatures: &[JsonValue], msg: &[u8]) -> usize {
        let named = |item: &JsonValue| {
            let JsonValue::Object(item) = item else {
                return None;
            };
            let (JsonValue::Str(id), JsonValue::Str(sig)) =
                (item.get("key_id")?, item.get("signature_b64")?)
            else {
                return None;
            };
            let sig = b64_decode(sig).ok()?;
            // Ed25519 signatures are deterministic, so each key makes only one.
            let good = match id.as_str() {
                "one" => sig == ed25519_sign(&self.signers[0], msg),
                "two" => sig == ed25519_sign(&self.signers[1], msg),
                "three" => {
                    let point = self.entry_signer.public_key().as_ref();
                    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
                    key.verify(msg, &sig).is_ok()
                }
                _ => false,
            };
            good.then(|| id.to_string())
        };
        let all: BTreeSet<_> = signatures.iter().filter_map(named).collect();
        all.len()
    }

    /// The policy or release with signatures that do not suffice: one, one twice, or one under
    /// the other's name; or with enough of them, in another order or with one to spare.
    pub fn oddly_signed(&self, release: bool, payload: &[u8], how: usize) -> Vec<u8> {
        let (schema, sha) = if release { RELEASE } else { POLICY };
        let other = if release { POLICY } else { RELEASE };
        let sign = |id: &str, key: usize, schema: &str| {
            let sig = ed25519_sign(&self.signers[key], &signing_input(schema, payload));
            Obj::default().s("key_id", id).b64("signature_b64", &sig)
        };
        let (one, two) = (|| sign("one", 0, schema), || sign("two", 1, schema));
        let signatures = match how % 8 {
            0 => vec![],
            1 => vec![one()],
            2 => vec![one(), one()],
            3 => vec![one(), sign("two", 0, schema)],
            4 => vec![one(), sign("two", 1, other.0)],
            5 => vec![two(), sign("nobody", 0, schema)],
            6 => vec![two(), one()],
            _ => vec![one(), sign("three", 0, schema), two()],
        };
        let envelope = Obj::default()
            .b64("canonical_payload_b64", payload)
            .s(sha, &sha256_hex(payload))
            .objs("signatures", signatures);
        envelope.encode().to_vec()
    }

    fn envelope(&self, (schema, sha): (&str, &str), payload: &[u8]) -> Vec<u8> {
        let msg = signing_input(schema, payload);
        let sign = |(id, key): (&str, &Ed25519KeyPair)| {
            let sig = ed25519_sign(key, &msg);
            Obj::default().s("key_id", id).b64("signature_b64", &sig)
        };
        let signatures = ["one", "two"].into_iter().zip(&self.signers).map(sign);
        let envelope = Obj::default()
            .b64("canonical_payload_b64", payload)
            .s(sha, &sha256_hex(payload))
            .objs("signatures", signatures.collect());
        envelope.encode().to_vec()
    }

    /// What the log holds about `payload`, signed by the third root key.
    pub fn entry(&self, payload: &[u8]) -> Vec<u8> {
        let sig = self.entry_signer.sign(&fixed_random(), payload).unwrap();
        rekor_entry(payload, &self.entry_pem, sig.as_ref())
    }

    /// A proof that `entry` is the first of two leaves.
    pub fn logged(&self, entry: &[u8]) -> Vec<u8> {
        let (leaf, other) = (sha256_parts(&[&[0], entry]), sha256(b"other"));
        let root = sha256_parts(&[&[1], &leaf, &other]);
        let checkpoint = format!("{LOG_ORIGIN}\n2\n{}\n", b64_encode(&root));
        self.proof(entry, (0, 2), &[other], checkpoint.as_bytes())
    }

    /// A proof with whatever is given, under a checkpoint that the log did sign.
    pub fn proof(
        &self,
        entry: &[u8],
        (index, size): (u64, u64),
        hashes: &[[u8; 32]],
        checkpoint: &[u8],
    ) -> Vec<u8> {
        let checkpoint = String::from_utf8_lossy(checkpoint);
        let hashes: Vec<String> = hashes.iter().map(|h| b64_encode(h)).collect();
        let sig = ed25519_sign(&self.log, checkpoint.as_bytes());
        let proof = Obj::default()
            .s("log_id_hex", &self.log_id)
            .i("log_index", index.cast_signed())
            .i("tree_size", size.cast_signed())
            .b64("entry_bytes_b64", entry)
            .val("inclusion_proof_hashes_b64", text(&hashes))
            .s("checkpoint_body", &checkpoint)
            .b64("checkpoint_signature_b64", &sig);
        proof.encode().to_vec()
    }

    pub fn header(&self, chain: &[&[u8]]) -> Vec<u8> {
        let x5c: Vec<String> = chain.iter().map(|der| b64_encode(der)).collect();
        let header = Obj::default().s("alg", "RS256").val("x5c", text(&x5c));
        header.encode().to_vec()
    }

    /// A token over any claims, signed by the leaf that the pinned root vouches for.
    pub fn jwt(&self, claims: &[u8]) -> String {
        self.token(&self.header(&[&self.leaf]), claims)
    }

    pub fn token(&self, header: &[u8], claims: &[u8]) -> String {
        let signed = format!("{}.{}", b64url(header), b64url(claims));
        let mut sig = vec![0; self.rsa.public().modulus_len()];
        let msg = signed.as_bytes();
        let signing = self
            .rsa
            .sign(&RSA_PKCS1_SHA256, &fixed_random(), msg, &mut sig);
        signing.expect("RSA");
        format!("{signed}.{}", b64url(&sig))
    }
}
