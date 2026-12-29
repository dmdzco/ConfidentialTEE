//! The v4 wire format between our own programs: canonical binary documents and messages, domain
//! separators, `eat_nonce` derivations and AEAD AAD builders.
//!
//! Everything starts with the version byte [`WIRE_VERSION`]; no other version is read. Integers are
//! big-endian. Lists, maps, texts and byte strings start with a 32-bit length. A yes/no value and
//! the presence of an optional one are a single byte, 0 or 1. Map keys ascend strictly. So every
//! value has exactly one encoding, and what was signed or hashed needs no second look.
//!
//! Every type lists its fields once, in [`Fields::fields`]. Encoding and decoding both run that
//! list, so order and validation rules cannot drift between the two directions.

use std::collections::BTreeMap;
use std::mem;

use ring::signature::Ed25519KeyPair;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{ed25519_sign, ed25519_verify, sha256_hex, sha256_parts, AEAD_TAG_LEN};
use crate::json::Rule;
use crate::{hex_decode_fixed, hex_encode, CoreError, CoreResult, Domain};

pub const WIRE_VERSION: u8 = 4;

pub const BROKER_AUDIENCE_V4: &str = "https://byblio.ai/threadline/attestation/key-broker/v4";
pub const WORKER_AUDIENCE_V4: &str = "https://byblio.ai/threadline/attestation/tee-gen-worker/v4";

pub const HPKE_INFO_PARK_V4: &[u8] = b"threadline/hpke-park/v4\x00";
pub const HPKE_INFO_RELEASE_V4: &[u8] = b"threadline/hpke-release/v4\x00";
pub const HPKE_INFO_RESULT_V4: &[u8] = b"threadline/hpke-result/v4\x00";

const EAT_BROKER_BOOT: &[u8] = b"threadline/eat-broker-boot/v4\x00";
const EAT_BROKER_POLICY: &[u8] = b"threadline/eat-broker-policy/v4\x00";
const EAT_WORKER_KEYS: &[u8] = b"threadline/eat-worker-keys/v4\x00";

/// The broker's signed answers to `/park` and `/cancel`.
pub const PARK_ACK_V4: &str = "tl.park-ack/v4";
pub const CANCEL_ACK_V4: &str = "tl.cancel-ack/v4";
const CANCEL_V4: &str = "tl.cancel/v4";

/// The most worker VMs one grant may give its keys to: the first and two replacements.
pub const MAX_GRANT_INSTANCES: u64 = 3;
/// The most input bundles one job may have. The kernel gets each one as an open descriptor on a
/// single message, so a larger job must be refused before its keys are parked.
pub const MAX_BUNDLES: usize = 128;
/// The most images, and the most weights hashes, one grant may allow. With [`MAX_BUNDLES`] it bounds
/// the size of every grant.
pub const MAX_ALLOWED_ITEMS: usize = 64;
pub const MAX_CHALLENGE_TTL_SECS: i64 = 900;
pub const GRANT_TTL_SECS: std::ops::RangeInclusive<u64> = 60..=86_400;

const WIRE: Domain = Domain("wire");
const UNSIGNED: CoreError = WIRE.err("unsigned");

/// Reserved protocol filenames that must never appear as an input bundle or output member name.
pub const RESERVED_MEMBER_NAMES: &[&str] = &[
    "manifest",
    "manifest.bin",
    "wrapped_keys.bin",
    "receipt.bin",
    "worker.jwt",
    "job.json",
];

/// Ids become file names, so none may start with a dot: neither `..` nor a hidden file is an id.
pub fn validate_id(s: &str) -> CoreResult<()> {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    let ok = (1..=128).contains(&s.len()) && !s.starts_with('.') && s.bytes().all(allowed);
    WIRE.check(ok, "bad id")
}

/// Validates an input bundle or result member name: valid id and not a reserved protocol filename
/// (checked case-insensitively to prevent collisions on case-insensitive filesystems such as APFS).
pub fn validate_member_name(s: &str) -> CoreResult<()> {
    validate_id(s)?;
    let lower = s.to_ascii_lowercase();
    let reserved = RESERVED_MEMBER_NAMES.iter().any(|r| *r == lower);
    WIRE.check(!reserved, "reserved member name")
}

/// Validates every member/bundle name and enforces ASCII case-insensitive uniqueness.
pub fn validate_member_name_set<'a>(names: impl IntoIterator<Item = &'a str>) -> CoreResult<()> {
    let mut seen_lower = std::collections::BTreeSet::new();
    for name in names {
        validate_member_name(name)?;
        WIRE.check(
            seen_lower.insert(name.to_ascii_lowercase()),
            "duplicate member name",
        )?;
    }
    Ok(())
}

pub fn validate_digits_id(s: &str) -> CoreResult<()> {
    let ok = (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    WIRE.check(ok, "bad instance_id")
}

pub fn validate_hex64(s: &str) -> CoreResult<()> {
    hex_decode_fixed::<32>(s, true).map(|_| ())
}

pub fn validate_sha256_digest(s: &str) -> CoreResult<()> {
    validate_hex64(s.strip_prefix("sha256:").ok_or(WIRE.err("sha256:"))?)
}

pub fn validate_weights_hash(s: &str) -> CoreResult<()> {
    validate_hex64(bare_hash(s))
}

fn bare_hash(s: &str) -> &str {
    s.strip_prefix("sha256:").unwrap_or(s)
}

/// Weights hashes are written with and without the prefix; both mean the same weights.
pub fn lists_weights(list: &[String], weights: &str) -> bool {
    list.iter().any(|w| bare_hash(w) == bare_hash(weights))
}

/// The bytes signed for `body`: its schema name leads, so that a signature over one kind of
/// document never verifies as another (`tl.park-grant/v4` signs as `threadline/park-grant/v4`).
pub fn signing_input(schema: &str, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let kind = schema.strip_prefix("tl.").unwrap_or(schema);
    Zeroizing::new([format!("threadline/{kind}\0").as_bytes(), body].concat())
}

/// Every entry must pass `rule`, and an allowlist must never be empty.
pub fn validate_list(items: &[String], rule: Rule) -> CoreResult<()> {
    WIRE.check(!items.is_empty(), "empty list")?;
    items.iter().try_for_each(|i| rule(i))
}

/// Moves values to or from their bytes, in one direction. `Read` holds the bytes still to come.
pub enum Codec<'a> {
    Read(&'a [u8]),
    Write(&'a mut Zeroizing<Vec<u8>>),
}

impl Codec<'_> {
    /// Moves bytes whose number both sides know.
    fn raw(&mut self, v: &mut [u8]) -> CoreResult<()> {
        match self {
            Self::Read(rest) => {
                let split = rest.split_at_checked(v.len());
                let (head, tail) = split.ok_or(WIRE.err("truncated"))?;
                v.copy_from_slice(head);
                *rest = tail;
            }
            Self::Write(out) => {
                if out.capacity() - out.len() < v.len() {
                    // Grown by hand: a reallocation would leave the old bytes in freed memory.
                    let more = out.capacity() * 2 + v.len();
                    let mut grown = Zeroizing::new(Vec::with_capacity(more));
                    grown.extend_from_slice(out);
                    **out = grown;
                }
                out.extend_from_slice(v);
            }
        }
        Ok(())
    }

    /// Moves a number of bytes or items. Each item has at least one byte, so a number larger than
    /// what is left is refused before any memory is set aside for it.
    fn len(&mut self, len: usize) -> CoreResult<usize> {
        let len = u32::try_from(len).map_err(|_| WIRE.err("too long"))?;
        let mut bytes = len.to_be_bytes();
        self.raw(&mut bytes)?;
        let len = u32::from_be_bytes(bytes) as usize;
        let fits = !matches!(self, Self::Read(rest) if len > rest.len());
        WIRE.check(fits, "truncated").map(|()| len)
    }

    /// Moves a number of bytes or items, checking `max` before any per-item allocation or decode.
    fn len_capped(&mut self, len: usize, max: usize, err: &'static str) -> CoreResult<usize> {
        let len = u32::try_from(len).map_err(|_| WIRE.err("too long"))?;
        let mut bytes = len.to_be_bytes();
        self.raw(&mut bytes)?;
        let len = u32::from_be_bytes(bytes) as usize;
        WIRE.check(len <= max, err)?;
        let fits = !matches!(self, Self::Read(rest) if len > rest.len());
        WIRE.check(fits, "truncated").map(|()| len)
    }

    fn text(&mut self, v: &mut String, rule: Rule) -> CoreResult<()> {
        v.fields(self)?;
        rule(v)
    }

    /// One of a grant's two allowlists.
    fn allowlist(&mut self, v: &mut Vec<String>, rule: Rule) -> CoreResult<()> {
        let len = self.len_capped(v.len(), MAX_ALLOWED_ITEMS, "allowlist too long")?;
        let mut items = mem::take(v).into_iter();
        for _ in 0..len {
            let mut item = items.next().unwrap_or_default();
            item.fields(self)?;
            v.push(item);
        }
        validate_list(v, rule)
    }

    /// A non-empty map with at most `MAX_BUNDLES` entries whose keys are valid non-reserved member
    /// names, distinct even under ASCII case folding (protecting case-insensitive filesystems).
    fn bundles<T: Fields + Default>(&mut self, v: &mut BTreeMap<String, T>) -> CoreResult<()> {
        let len = self.len_capped(v.len(), MAX_BUNDLES, "too many bundles")?;
        WIRE.check(len > 0, "empty map")?;
        let mut items = mem::take(v).into_iter();
        for _ in 0..len {
            let (mut key, mut value) = items.next().unwrap_or_default();
            key.fields(self)?;
            value.fields(self)?;
            let ascends = v.last_key_value().is_none_or(|(last, _)| *last < key);
            WIRE.check(ascends, "map order")?;
            v.insert(key, value);
        }
        validate_member_name_set(v.keys().map(String::as_str))
    }
}

/// A value with exactly one encoding. `fields` moves each part of it and checks it, whichever way
/// it is moving.
pub trait Fields {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()>;
}

impl<const N: usize> Fields for [u8; N] {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        c.raw(self)
    }
}

impl Fields for u64 {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        let mut bytes = self.to_be_bytes();
        c.raw(&mut bytes)?;
        *self = Self::from_be_bytes(bytes);
        Ok(())
    }
}

impl Fields for i64 {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        let mut bits = self.cast_unsigned();
        bits.fields(c)?;
        *self = bits.cast_signed();
        Ok(())
    }
}

impl Fields for bool {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        let mut byte = [u8::from(*self)];
        c.raw(&mut byte)?;
        WIRE.check(byte[0] <= 1, "flag")?;
        *self = byte[0] == 1;
        Ok(())
    }
}

impl Fields for Vec<u8> {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        let len = c.len(self.len())?;
        self.resize(len, 0);
        c.raw(self)
    }
}

impl Fields for String {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        let mut bytes = mem::take(self).into_bytes();
        bytes.fields(c)?;
        *self = Self::from_utf8(bytes).map_err(|_| WIRE.err("utf8"))?;
        Ok(())
    }
}

impl<T: Fields + Zeroize> Fields for Zeroizing<T> {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        T::fields(self, c)
    }
}

impl<A: Fields, B: Fields> Fields for (A, B) {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.0.fields(c)?;
        self.1.fields(c)
    }
}

impl<T: Fields + Default> Fields for Option<T> {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        let mut present = self.is_some();
        present.fields(c)?;
        if !present {
            return Ok(());
        }
        self.get_or_insert_default().fields(c)
    }
}

impl<T: Fields + Default> Fields for Vec<T> {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        let len = c.len(self.len())?;
        let mut items = mem::take(self).into_iter();
        for _ in 0..len {
            let mut item = items.next().unwrap_or_default();
            item.fields(c)?;
            self.push(item);
        }
        Ok(())
    }
}

impl<T: Fields + Default> Fields for BTreeMap<String, T> {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        let len = c.len(self.len())?;
        let mut items = mem::take(self).into_iter();
        for _ in 0..len {
            let (mut key, mut value) = items.next().unwrap_or_default();
            key.fields(c)?;
            value.fields(c)?;
            let ascends = self.last_key_value().is_none_or(|(last, _)| *last < key);
            WIRE.check(ascends, "map order")?;
            self.insert(key, value);
        }
        Ok(())
    }
}

/// The version byte and then the fields of `value`; fails if any of them breaks its rule.
pub fn encode_message(value: &(impl Fields + Clone)) -> CoreResult<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![WIRE_VERSION]);
    value.clone().fields(&mut Codec::Write(&mut out))?;
    Ok(out)
}

/// Reads a whole message: this version, every field, nothing left over.
pub fn decode_message<T: Fields + Default>(raw: &[u8]) -> CoreResult<T> {
    let (version, body) = raw.split_first().ok_or(WIRE.err("empty"))?;
    WIRE.check(*version == WIRE_VERSION, "wire version")?;
    let (mut value, mut codec) = (T::default(), Codec::Read(body));
    value.fields(&mut codec)?;
    let whole = matches!(codec, Codec::Read([]));
    WIRE.check(whole, "trailing bytes").map(|()| value)
}

/// Texts bound to a ciphertext or a token under the name of their purpose.
pub fn encode_aad(purpose: &str, parts: &[&str]) -> CoreResult<Vec<u8>> {
    let texts = [&[purpose], parts].concat();
    let texts: Vec<String> = texts.into_iter().map(String::from).collect();
    encode_message(&texts).map(|raw| raw.to_vec())
}

/// The bytes a tenant signs to cancel one grant at one broker boot. They name the grant itself: a job
/// id can be parked again, and an old signature must not cancel the new grant.
pub fn cancel_signing_input(
    job_id: &str,
    tenant_id: &str,
    broker_boot_id: &str,
    grant_sha256: &str,
) -> CoreResult<Zeroizing<Vec<u8>>> {
    validate_id(job_id)?;
    [tenant_id, broker_boot_id, grant_sha256]
        .into_iter()
        .try_for_each(validate_hex64)?;
    let body = encode_aad(
        CANCEL_V4,
        &[job_id, tenant_id, broker_boot_id, grant_sha256],
    )?;
    Ok(signing_input(CANCEL_V4, &body))
}

/// A message that ends in an Ed25519 signature over all the rest. The signature also covers the
/// name of its kind, so a document never verifies as one of another kind.
pub trait Document: Fields + Clone + Default {
    const SCHEMA: &'static str;

    fn sign_and_encode(&self, kp: &Ed25519KeyPair) -> CoreResult<Zeroizing<Vec<u8>>> {
        let body = encode_message(self)?;
        let sig = ed25519_sign(kp, &signing_input(Self::SCHEMA, &body));
        Ok(Zeroizing::new([&body[..], &sig].concat()))
    }

    /// Checks the signature first: no field of a forged document is looked at.
    fn decode_and_verify(raw: &[u8], pub32: &[u8; 32]) -> CoreResult<Self> {
        let (body, sig) = raw.split_last_chunk::<64>().ok_or(UNSIGNED)?;
        ed25519_verify(pub32, &signing_input(Self::SCHEMA, body), sig)?;
        decode_message(body)
    }

    /// Verifies a document under the key that it names itself. That proves only who wrote it; the
    /// caller must know the key, or something the key is bound to, from elsewhere.
    fn open_self_signed(raw: &[u8], signer: fn(&Self) -> &[u8; 32]) -> CoreResult<Self> {
        let (body, sig) = raw.split_last_chunk::<64>().ok_or(UNSIGNED)?;
        let named = decode_message(body)?;
        ed25519_verify(signer(&named), &signing_input(Self::SCHEMA, body), sig)?;
        Ok(named)
    }
}

pub fn broker_boot_eat_nonces(boot: &str, pk: &[u8; 32], pol: &str) -> CoreResult<[String; 2]> {
    validate_hex64(boot)?;
    validate_hex64(pol)?;
    let (boot, pol) = (boot.as_bytes(), pol.as_bytes());
    Ok([
        hex_encode(&sha256_parts(&[EAT_BROKER_BOOT, boot, pk])),
        hex_encode(&sha256_parts(&[EAT_BROKER_POLICY, boot, pol])),
    ])
}

/// What a worker VM says about itself: its two public keys and what it claims to run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkerClaim {
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
    pub weights_hash: String,
    pub runtime_manifest_hash: String,
}

impl WorkerClaim {
    /// The two nonces the worker asks the launcher to attest. The first binds its keys to one
    /// broker challenge; the second binds the job and what it claims to run. Hashes are one-way, so
    /// a verifier must be given the claim and compute both again.
    pub fn eat_nonces(
        &self,
        challenge: &[u8; 32],
        boot: &str,
        job: &str,
    ) -> CoreResult<[String; 2]> {
        let keys = [
            EAT_WORKER_KEYS,
            challenge,
            &self.x25519_pub,
            &self.ed25519_pub,
        ];
        let runs = [boot, job, &self.runtime_manifest_hash, &self.weights_hash];
        let runs = encode_aad("threadline/eat-worker-bind/v4", &runs)?;
        Ok([hex_encode(&sha256_parts(&keys)), sha256_hex(&runs)])
    }
}

impl Fields for WorkerClaim {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.x25519_pub.fields(c)?;
        self.ed25519_pub.fields(c)?;
        c.text(&mut self.weights_hash, validate_weights_hash)?;
        c.text(&mut self.runtime_manifest_hash, validate_hex64)
    }
}

/// Shared job binding embedded across grant, release envelope, receipt, and result manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobBinding {
    pub job_id: String,
    pub grant_id: String,
    pub tenant_id: String,
    pub seq: u64,
    pub prev_manifest_hash: Option<String>,
    pub input_manifest_sha256: String,
    pub broker_boot_id: String,
}

impl Fields for JobBinding {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        c.text(&mut self.job_id, validate_id)?;
        c.text(&mut self.grant_id, validate_id)?;
        c.text(&mut self.tenant_id, validate_hex64)?;
        self.seq.fields(c)?;
        self.prev_manifest_hash.fields(c)?;
        c.text(&mut self.input_manifest_sha256, validate_hex64)?;
        c.text(&mut self.broker_boot_id, validate_hex64)?;
        let prev = self.prev_manifest_hash.as_deref();
        prev.map_or(Ok(()), validate_hex64)?;
        let first = self.seq == 1;
        WIRE.check(self.seq > 0 && first == prev.is_none(), "seq/prev")
    }
}

/// Secret DEK material carried inside `ParkGrantV4` and `ReleaseEnvelopeV4`. It has no `Debug`,
/// so neither it nor a document that holds it can be printed.
#[derive(Clone, Default)]
pub struct KeyBundle {
    pub bundle_keys: BTreeMap<String, Zeroizing<[u8; 32]>>,
    pub client_export_pubkey: [u8; 32],
}

impl Fields for KeyBundle {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        c.bundles(&mut self.bundle_keys)?;
        self.client_export_pubkey.fields(c)
    }
}

/// A broker's signed answer to one client or worker. It names the key that signed it and the policy
/// the broker runs; the broker's token vouches for both.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrokerChallengeV4 {
    pub challenge_id: String,
    pub client_nonce: [u8; 32],
    pub eph_x25519_pub: [u8; 32],
    pub broker_boot_id: String,
    pub sign_pub: [u8; 32],
    pub policy_sha256: String,
    pub policy_version: u64,
    pub max_grant_ttl_seconds: u64,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl Fields for BrokerChallengeV4 {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        c.text(&mut self.challenge_id, validate_id)?;
        self.client_nonce.fields(c)?;
        self.eph_x25519_pub.fields(c)?;
        c.text(&mut self.broker_boot_id, validate_hex64)?;
        self.sign_pub.fields(c)?;
        c.text(&mut self.policy_sha256, validate_hex64)?;
        self.policy_version.fields(c)?;
        self.max_grant_ttl_seconds.fields(c)?;
        self.issued_at.fields(c)?;
        self.expires_at.fields(c)?;
        let ttl = self.expires_at.checked_sub(self.issued_at).unwrap_or(0);
        let ttl_ok = (1..=MAX_CHALLENGE_TTL_SECS).contains(&ttl);
        WIRE.check(self.issued_at > 0 && ttl_ok, "challenge ttl")?;
        let grants_ok = GRANT_TTL_SECS.contains(&self.max_grant_ttl_seconds);
        WIRE.check(self.policy_version > 0 && grants_ok, "challenge bounds")
    }
}

impl Document for BrokerChallengeV4 {
    const SCHEMA: &'static str = "tl.broker-challenge/v4";
}

/// What a tenant allows for one job, signed with the tenant's own key: `tenant_id` is the hash of
/// that key, so nobody can park a grant under another tenant's id.
#[derive(Clone, Default)]
pub struct ParkGrantV4 {
    pub binding: JobBinding,
    pub keys: KeyBundle,
    pub challenge_id: String,
    pub approved_worker_policy_sha256: String,
    pub allowed_worker_image_digests: Vec<String>,
    pub allowed_worker_weights_hashes: Vec<String>,
    pub not_after: i64,
    pub max_instances: u64,
    pub tenant_pub: [u8; 32],
}

impl Fields for ParkGrantV4 {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        let images = &mut self.allowed_worker_image_digests;
        let weights = &mut self.allowed_worker_weights_hashes;
        self.binding.fields(c)?;
        self.keys.fields(c)?;
        c.text(&mut self.challenge_id, validate_id)?;
        c.text(&mut self.approved_worker_policy_sha256, validate_hex64)?;
        c.allowlist(images, validate_sha256_digest)?;
        c.allowlist(weights, validate_weights_hash)?;
        self.not_after.fields(c)?;
        self.max_instances.fields(c)?;
        self.tenant_pub.fields(c)?;
        let tenant_ok = sha256_hex(&self.tenant_pub) == self.binding.tenant_id;
        WIRE.check(tenant_ok, "tenant_id")?;
        let instances_ok = (1..=MAX_GRANT_INSTANCES).contains(&self.max_instances);
        WIRE.check(self.not_after > 0 && instances_ok, "grant bounds")
    }
}

impl Document for ParkGrantV4 {
    const SCHEMA: &'static str = "tl.park-grant/v4";
}

/// The body of `/park`: a [`ParkGrantV4`] sealed to the challenge's key.
#[derive(Clone, Default)]
pub struct ParkRequest {
    pub challenge_id: String,
    pub grant_id: String,
    pub sealed_grant: Vec<u8>,
}

impl ParkRequest {
    /// What the sealed grant is bound to. The broker knows all of it before it opens anything.
    pub fn aad(&self, boot_id: &str, policy_sha256: &str) -> CoreResult<Vec<u8>> {
        let parts = [boot_id, policy_sha256, &self.challenge_id, &self.grant_id];
        encode_aad("tl.park-aad/v4", &parts)
    }
}

impl Fields for ParkRequest {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        c.text(&mut self.challenge_id, validate_id)?;
        c.text(&mut self.grant_id, validate_id)?;
        self.sealed_grant.fields(c)
    }
}

/// The body of `/release`: what a worker claims, and the token that must attest to all of it.
#[derive(Clone, Default)]
pub struct ReleaseRequest {
    pub job_id: String,
    pub challenge_id: String,
    pub worker: WorkerClaim,
    pub worker_jwt: String,
}

impl Fields for ReleaseRequest {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        c.text(&mut self.job_id, validate_id)?;
        c.text(&mut self.challenge_id, validate_id)?;
        self.worker.fields(c)?;
        self.worker_jwt.fields(c)
    }
}

/// The broker's answer to `/release`: a signed [`ReleaseReceiptV4`], and a [`ReleaseEnvelopeV4`]
/// sealed to the worker.
#[derive(Clone, Default)]
pub struct Release {
    pub receipt: Vec<u8>,
    pub sealed_envelope: Vec<u8>,
}

impl Fields for Release {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.receipt.fields(c)?;
        self.sealed_envelope.fields(c)
    }
}

/// The keys for one worker. The seal does not say who made it, and anyone can seal to a worker's
/// public key, so the broker signs this too.
#[derive(Clone, Default)]
pub struct ReleaseEnvelopeV4 {
    pub binding: JobBinding,
    pub keys: KeyBundle,
}

impl Fields for ReleaseEnvelopeV4 {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.binding.fields(c)?;
        self.keys.fields(c)
    }
}

impl Document for ReleaseEnvelopeV4 {
    const SCHEMA: &'static str = "tl.release-envelope/v4";
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseReceiptV4 {
    pub binding: JobBinding,
    pub grant_digest: String,
    pub instance_id: String,
    pub worker_image_digest: String,
    pub worker: WorkerClaim,
    pub worker_jwt_sha256: String,
    pub broker_nonce: [u8; 32],
    pub verified_at_unix: i64,
}

impl ReleaseReceiptV4 {
    /// What the sealed envelope is bound to: this job, and the VM that the receipt names.
    pub fn envelope_aad(&self) -> CoreResult<Vec<u8>> {
        let b = &self.binding;
        let parts = [&b.job_id, &b.grant_id, &b.broker_boot_id, &self.instance_id];
        encode_aad("tl.release-aad/v4", &parts.map(String::as_str))
    }
}

impl Fields for ReleaseReceiptV4 {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.binding.fields(c)?;
        c.text(&mut self.grant_digest, validate_hex64)?;
        c.text(&mut self.instance_id, validate_digits_id)?;
        c.text(&mut self.worker_image_digest, validate_sha256_digest)?;
        self.worker.fields(c)?;
        c.text(&mut self.worker_jwt_sha256, validate_hex64)?;
        self.broker_nonce.fields(c)?;
        self.verified_at_unix.fields(c)?;
        WIRE.check(self.verified_at_unix > 0, "verified_at")
    }
}

impl Document for ReleaseReceiptV4 {
    const SCHEMA: &'static str = "tl.release-receipt/v4";
}

/// What a finished chunk stream commits to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberCipherMeta {
    pub ciphertext_sha256: String,
    pub key_sha256: String,
    pub chunk_count: u64,
    pub total_ciphertext_bytes: u64,
}

impl Fields for MemberCipherMeta {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        c.text(&mut self.ciphertext_sha256, validate_hex64)?;
        c.text(&mut self.key_sha256, validate_hex64)?;
        self.chunk_count.fields(c)?;
        self.total_ciphertext_bytes.fields(c)?;
        // A count whose tags alone overflow is no count at all, whatever total stands beside it.
        let min_bytes = self.chunk_count.checked_mul(AEAD_TAG_LEN as u64);
        let size_ok = min_bytes.is_some_and(|min| self.total_ciphertext_bytes >= min);
        WIRE.check(self.chunk_count > 0 && size_ok, "member meta")
    }
}

/// The client's encrypted input bundles. Its hash is `JobBinding::input_manifest_sha256`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputManifestV4 {
    pub bundles: BTreeMap<String, MemberCipherMeta>,
}

impl Fields for InputManifestV4 {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        c.bundles(&mut self.bundles)
    }
}

/// What a worker made, signed by the key that its token attests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResultManifestV4 {
    pub binding: JobBinding,
    pub image_digest: String,
    pub weights_hash: String,
    pub runtime_manifest_hash: String,
    pub members: BTreeMap<String, MemberCipherMeta>,
}

impl Fields for ResultManifestV4 {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.binding.fields(c)?;
        c.text(&mut self.image_digest, validate_sha256_digest)?;
        c.text(&mut self.weights_hash, validate_weights_hash)?;
        c.text(&mut self.runtime_manifest_hash, validate_hex64)?;
        c.bundles(&mut self.members)
    }
}

impl Document for ResultManifestV4 {
    const SCHEMA: &'static str = "tl.result-manifest/v4";
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ed25519_from_seed;
    use crate::testkit::{bundle_keys, digest};

    fn key(seed: u8) -> (Ed25519KeyPair, [u8; 32]) {
        ed25519_from_seed(&[seed; 32]).unwrap()
    }

    fn binding() -> JobBinding {
        JobBinding {
            job_id: "job-1".into(),
            grant_id: "grant-1".into(),
            tenant_id: sha256_hex(&key(1).1),
            seq: 2,
            prev_manifest_hash: Some("44".repeat(32)),
            input_manifest_sha256: "33".repeat(32),
            broker_boot_id: "0a".repeat(32),
        }
    }

    fn keys() -> KeyBundle {
        KeyBundle {
            bundle_keys: [("b1".into(), Zeroizing::new([0x42; 32]))].into(),
            client_export_pubkey: [5; 32],
        }
    }

    fn challenge() -> BrokerChallengeV4 {
        BrokerChallengeV4 {
            challenge_id: "chal-1".into(),
            client_nonce: [0x11; 32],
            eph_x25519_pub: [3; 32],
            broker_boot_id: "0a".repeat(32),
            sign_pub: key(1).1,
            policy_sha256: "22".repeat(32),
            policy_version: 5,
            max_grant_ttl_seconds: 3600,
            issued_at: 1000,
            expires_at: 1900,
        }
    }

    fn grant() -> ParkGrantV4 {
        ParkGrantV4 {
            binding: binding(),
            keys: keys(),
            challenge_id: "chal-1".into(),
            approved_worker_policy_sha256: "22".repeat(32),
            allowed_worker_image_digests: vec![digest("aa")],
            allowed_worker_weights_hashes: vec![digest("bb")],
            not_after: 5000,
            max_instances: 2,
            tenant_pub: key(1).1,
        }
    }

    fn claim() -> WorkerClaim {
        WorkerClaim {
            x25519_pub: [6; 32],
            ed25519_pub: [7; 32],
            weights_hash: digest("bb"),
            runtime_manifest_hash: "66".repeat(32),
        }
    }

    fn receipt() -> ReleaseReceiptV4 {
        ReleaseReceiptV4 {
            binding: binding(),
            grant_digest: "55".repeat(32),
            instance_id: "1234567890".into(),
            worker_image_digest: digest("aa"),
            worker: claim(),
            worker_jwt_sha256: "77".repeat(32),
            broker_nonce: [8; 32],
            verified_at_unix: 1234,
        }
    }

    fn meta(chunk_count: u64, total_ciphertext_bytes: u64) -> MemberCipherMeta {
        MemberCipherMeta {
            ciphertext_sha256: "88".repeat(32),
            key_sha256: "99".repeat(32),
            chunk_count,
            total_ciphertext_bytes,
        }
    }

    fn manifest() -> ResultManifestV4 {
        ResultManifestV4 {
            binding: binding(),
            image_digest: digest("aa"),
            weights_hash: digest("bb"),
            runtime_manifest_hash: "66".repeat(32),
            members: [("graph.db".into(), meta(3, 100))].into(),
        }
    }

    /// The hashes come from a second encoder, written in Python from this module's description and
    /// not from its code. A change here breaks every client that already holds a parked grant.
    #[test]
    fn canonical_bytes_match_an_independent_encoder() {
        let (kp, pk) = key(1);
        let (boot, pol) = ("0a".repeat(32), "22".repeat(32));
        let envelope = ReleaseEnvelopeV4 {
            binding: binding(),
            keys: keys(),
        };
        let bundles = [("b1".into(), meta(1, 16))].into();
        let park = ParkRequest {
            challenge_id: "chal-1".into(),
            grant_id: "grant-1".into(),
            sealed_grant: vec![],
        };
        let park = park.aad(&boot, &pol);
        let broker = broker_boot_eat_nonces(&boot, &pk, &pol).unwrap().concat();
        let worker = claim().eat_nonces(&[8; 32], &boot, "job-1").unwrap();
        for (name, bytes, want) in [
            (
                "challenge",
                challenge().sign_and_encode(&kp),
                "1611373338bcb26099f725be8f4c04e0a98d390cfcedf1a25b5438d7650e8e84",
            ),
            (
                "grant",
                grant().sign_and_encode(&kp),
                "f3c5de74696039256eb12e634bd94bd47e51778173d2bfeb0553f3548c837f9d",
            ),
            (
                "envelope",
                envelope.sign_and_encode(&kp),
                "2c778d53044fd99a9238957763a58d82a9b03bb1443c640b033060633c59061f",
            ),
            (
                "receipt",
                receipt().sign_and_encode(&kp),
                "f3ba5550d4f0d0b89ac9efc878f7efd525f11ab1b65e542538754be4ca77d1d2",
            ),
            (
                "result",
                manifest().sign_and_encode(&kp),
                "09b797cabeed3e650f2382ab278e01224e3c66931ecd8c3a84da5304c6156e5b",
            ),
            (
                "input",
                encode_message(&InputManifestV4 { bundles }),
                "b211a6c4bd5bff7111e03c81a968021e63e1ee0bd6ed70e3ae921c6c6c12de1c",
            ),
            (
                "park aad",
                park.map(Zeroizing::new),
                "201fb4d92a7ca22ff490677a9fa31dfdbc9b64996d3d2b56278f08f7eaa9673a",
            ),
            (
                "release aad",
                receipt().envelope_aad().map(Zeroizing::new),
                "e9c5006e1e28aa10bd5e1fcbc28bbf47d0cbf21b74b4dc1179844065f4e8f850",
            ),
            (
                "broker nonces",
                Ok(Zeroizing::new(broker.into())),
                "eec94d8d52d219ccd79c1e9f137ed7905b0f7f915953ae0dbebe6a8d8950571a",
            ),
            (
                "worker nonces",
                Ok(Zeroizing::new(worker.concat().into())),
                "1a4ac9756700492be0b168aaaf7db7fb6525e8ade6aa05154a29dbb829a1a055",
            ),
        ] {
            assert_eq!(sha256_hex(&bytes.unwrap()), want, "{name}");
        }
    }

    #[test]
    fn a_value_has_one_encoding_and_everything_else_is_refused() {
        type Message = ((Vec<String>, Option<u64>), BTreeMap<String, bool>);
        let flags = [("a".into(), true), ("b".into(), false)].into();
        let message: Message = ((vec!["x".into(), "\u{e9}".into()], Some(7)), flags);
        let raw = encode_message(&message).unwrap();
        let want = b"\x04\0\0\0\x02\0\0\0\x01x\0\0\0\x02\xc3\xa9\x01\0\0\0\0\0\0\0\x07\
            \0\0\0\x02\0\0\0\x01a\x01\0\0\0\x01b\0";
        assert_eq!(*raw, want);
        let read = |raw: &[u8]| decode_message::<Message>(raw).map_err(|e| e.detail);
        assert_eq!(read(&raw), Ok(message));

        for end in 0..raw.len() {
            assert!(read(&raw[..end]).is_err(), "cut at {end}");
        }
        assert_eq!(read(&[&raw[..], &[0]].concat()), Err("trailing bytes"));
        let changed = |at: usize, byte: u8| {
            let mut raw = raw.to_vec();
            raw[at] = byte;
            read(&raw).err()
        };
        // Neither the version before nor the one after is read.
        assert_eq!(changed(0, 3), Some("wire version"));
        assert_eq!(changed(0, 5), Some("wire version"));
        assert_eq!(changed(0, b'{'), Some("wire version"));
        assert_eq!(changed(1, 0xff), Some("truncated"), "a list of 4 billion");
        assert_eq!(changed(14, 0xff), Some("utf8"));
        assert_eq!(changed(16, 2), Some("flag"));
        // Out of order, and the same key twice.
        assert_eq!(changed(33, b'c'), Some("map order"));
        assert_eq!(changed(39, b'a'), Some("map order"));
    }

    #[test]
    fn a_buffer_that_grows_keeps_what_was_written() {
        let texts: Vec<String> = (0..500).map(|i| "s".repeat(i)).collect();
        let raw = encode_message(&texts).unwrap();
        assert_eq!(decode_message::<Vec<String>>(&raw), Ok(texts));
    }

    #[test]
    fn signed_documents_round_trip_and_refuse_tampering_other_keys_and_other_types() {
        let ((kp, pk), (_, other)) = (key(1), key(2));
        let raw = receipt().sign_and_encode(&kp).unwrap();
        let open = |raw: &[u8], key| ReleaseReceiptV4::decode_and_verify(raw, key);
        assert_eq!(open(&raw, &pk).unwrap(), receipt());
        let bad = Some(Domain("sig").err("bad signature"));
        assert_eq!(open(&raw, &other).err(), bad);
        for at in [0, 5, 40, raw.len() - 1] {
            let mut moved = raw.to_vec();
            moved[at] ^= 1;
            assert_eq!(open(&moved, &pk).err(), bad, "byte {at}");
        }
        assert_eq!(open(&[&raw[..], b"\0"].concat(), &pk).err(), bad);
        assert_eq!(open(&raw[..63], &pk).err(), Some(WIRE.err("unsigned")));
        // A signed field this version does not know must not be ignored.
        let extra = [&encode_message(&receipt()).unwrap()[..], b"\x01"].concat();
        let sig = ed25519_sign(&kp, &signing_input(ReleaseReceiptV4::SCHEMA, &extra));
        let extra = open(&[&extra[..], &sig].concat(), &pk);
        assert_eq!(extra.err(), Some(WIRE.err("trailing bytes")));
        // The same bytes signed as another kind of document are not this kind.
        let body = encode_message(&receipt()).unwrap();
        let sig = ed25519_sign(&kp, &signing_input(ResultManifestV4::SCHEMA, &body));
        assert_eq!(open(&[&body[..], &sig].concat(), &pk).err(), bad);

        // A challenge opens only under the key that it names.
        let own = |raw: &[u8]| BrokerChallengeV4::open_self_signed(raw, |c| &c.sign_pub);
        assert_eq!(
            own(&challenge().sign_and_encode(&kp).unwrap()),
            Ok(challenge())
        );
        assert_eq!(
            own(&challenge().sign_and_encode(&key(2).0).unwrap()).err(),
            bad
        );
    }

    #[test]
    fn a_domain_loses_its_prefix_once() {
        assert_eq!(*signing_input("tl.a/v1", b"x"), b"threadline/a/v1\0x");
        assert_eq!(*signing_input("tl.tl.a/v1", b"x"), b"threadline/tl.a/v1\0x");
    }

    #[test]
    fn no_id_can_name_a_hidden_file_or_a_folder_above() {
        for good in ["a", "job-1", "graph.db", "a..b", "A_1.", "-"] {
            assert_eq!(validate_id(good), Ok(()), "{good}");
        }
        for bad in ["", ".", "..", ".env", "..a", "a/b", "a b", "\u{e9}", "a\0"] {
            assert!(validate_id(bad).is_err(), "{bad:?}");
        }
        assert!(validate_id(&"a".repeat(129)).is_err());
    }

    #[test]
    fn reserved_and_case_colliding_member_names_are_rejected_and_caps_run_before_decode() {
        for bad in [
            "manifest",
            "Manifest",
            "manifest.bin",
            "Manifest.BIN",
            "wrapped_keys.bin",
            "receipt.bin",
            "worker.jwt",
            "job.json",
            "../x",
        ] {
            assert!(validate_member_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_member_name("graph.db").is_ok());

        let m = meta(1, 16);
        let manifest_with = |names: &[&str]| InputManifestV4 {
            bundles: names.iter().map(|n| ((*n).into(), m.clone())).collect(),
        };
        let key_bundle_with = |names: &[&str]| KeyBundle {
            bundle_keys: names
                .iter()
                .map(|n| ((*n).into(), Zeroizing::new([1; 32])))
                .collect(),
            client_export_pubkey: [5; 32],
        };
        let result_with = |names: &[&str]| ResultManifestV4 {
            binding: binding(),
            image_digest: digest("aa"),
            weights_hash: digest("bb"),
            runtime_manifest_hash: "66".repeat(32),
            members: names.iter().map(|n| ((*n).into(), m.clone())).collect(),
        };
        let invalid_corpus: &[(&[&str], &'static str)] = &[
            (&["manifest"], "reserved member name"),
            (&["manifest.bin"], "reserved member name"),
            (&["Manifest.BIN"], "reserved member name"),
            (&["wrapped_keys.bin"], "reserved member name"),
            (&["receipt.bin"], "reserved member name"),
            (&["worker.jwt"], "reserved member name"),
            (&["job.json"], "reserved member name"),
            (&["../x"], "bad id"),
            (&["Graph.db", "graph.db"], "duplicate member name"),
        ];
        for (names, err) in invalid_corpus {
            let want = Some(WIRE.err(err));
            assert_eq!(validate_member_name_set(names.iter().copied()).err(), want);
            assert_eq!(encode_message(&manifest_with(names)).err(), want);
            assert_eq!(encode_message(&key_bundle_with(names)).err(), want);
            assert_eq!(encode_message(&result_with(names)).err(), want);
        }
        let mut raw = vec![WIRE_VERSION];
        raw.extend_from_slice(&(MAX_BUNDLES as u32 + 1).to_be_bytes());
        assert_eq!(
            decode_message::<InputManifestV4>(&raw).err(),
            Some(WIRE.err("too many bundles"))
        );

        let mut raw_allow = vec![WIRE_VERSION];
        raw_allow.extend_from_slice(&(MAX_ALLOWED_ITEMS as u32 + 1).to_be_bytes());
        let mut c = Codec::Read(&raw_allow[1..]);
        let mut out = Vec::new();
        assert_eq!(
            c.allowlist(&mut out, validate_sha256_digest).err(),
            Some(WIRE.err("allowlist too long"))
        );
    }

    #[test]
    fn a_grant_proves_its_tenant_id_and_refuses_values_out_of_range() {
        let ((kp, _), (thief, thief_pub)) = (key(1), key(2));
        let raw = grant().sign_and_encode(&kp).unwrap();
        let open = |raw: &[u8]| ParkGrantV4::open_self_signed(raw, |g| &g.tenant_pub);
        let opened = open(&raw).unwrap();
        assert_eq!(opened.binding, binding());
        assert_eq!(*opened.keys.bundle_keys["b1"], [0x42; 32]);

        // Someone else's tenant id under one's own key cannot be built, nor opened if forged. The
        // tenant's key is the last field.
        let mut g = grant();
        g.tenant_pub = thief_pub;
        assert_eq!(encode_message(&g).err(), Some(WIRE.err("tenant_id")));
        let body = encode_message(&grant()).unwrap();
        let forged = [&body[..body.len() - 32], &thief_pub].concat();
        let sig = ed25519_sign(&thief, &signing_input(ParkGrantV4::SCHEMA, &forged));
        let forged = open(&[&forged[..], &sig].concat());
        assert_eq!(forged.err(), Some(WIRE.err("tenant_id")));

        let bad = |change: fn(&mut ParkGrantV4)| {
            let mut g = grant();
            change(&mut g);
            assert!(encode_message(&g).is_err());
        };
        bad(|g| g.max_instances = 0);
        bad(|g| g.max_instances = MAX_GRANT_INSTANCES + 1);
        bad(|g| g.not_after = 0);
        bad(|g| g.allowed_worker_image_digests.clear());
        bad(|g| g.allowed_worker_weights_hashes = vec!["latest".into()]);
        bad(|g| g.keys.bundle_keys.clear());
        bad(|g| g.keys.bundle_keys = bundle_keys(&["../b1"]));
        bad(|g| g.binding.seq = 0);
        bad(|g| g.binding.seq = 1);
        bad(|g| g.binding.prev_manifest_hash = None);
        bad(|g| g.binding.job_id = "a b".into());
    }

    #[test]
    fn a_job_has_at_most_128_bundles_whichever_way_its_documents_move() {
        let names = |n: usize| (0..n).map(|i| format!("b{i}"));
        let keys = |n| KeyBundle {
            bundle_keys: names(n).map(|b| (b, Zeroizing::new([1; 32]))).collect(),
            ..keys()
        };
        let bundles = |n| -> BTreeMap<_, _> { names(n).map(|b| (b, meta(1, 16))).collect() };
        // What a peer without the limit would send: the same fields, written without the check.
        #[derive(Clone)]
        struct Unchecked(KeyBundle);
        impl Fields for Unchecked {
            fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
                self.0.bundle_keys.fields(c)?;
                self.0.client_export_pubkey.fields(c)
            }
        }
        let raw_keys = |n| encode_message(&Unchecked(keys(n))).unwrap();
        assert_eq!(MAX_BUNDLES, 128);
        assert_eq!(encode_message(&keys(128)).unwrap(), raw_keys(128));
        assert!(decode_message::<KeyBundle>(&raw_keys(128)).is_ok());
        let manifest = |n| InputManifestV4 {
            bundles: bundles(n),
        };
        let raw = encode_message(&manifest(128)).unwrap();
        assert_eq!(decode_message(&raw), Ok(manifest(128)));

        // FFI-04: the result's own manifest had no limit but the size of a message.
        #[derive(Clone)]
        struct Unlimited(ResultManifestV4);
        impl Fields for Unlimited {
            fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
                let m = &mut self.0;
                m.binding.fields(c)?;
                m.image_digest.fields(c)?;
                m.weights_hash.fields(c)?;
                m.runtime_manifest_hash.fields(c)?;
                m.members.fields(c)
            }
        }
        let result = |n| ResultManifestV4 {
            binding: binding(),
            image_digest: digest("aa"),
            weights_hash: digest("bb"),
            runtime_manifest_hash: "55".repeat(32),
            members: bundles(n),
        };
        let raw_result = |n| encode_message(&Unlimited(result(n))).unwrap();
        assert_eq!(encode_message(&result(128)).unwrap(), raw_result(128));
        assert_eq!(decode_message(&raw_result(128)), Ok(result(128)));

        let refused = Some(WIRE.err("too many bundles"));
        let too_many = decode_message::<ResultManifestV4>(&raw_result(129));
        assert_eq!(too_many.err(), refused);
        assert_eq!(encode_message(&result(129)).err(), refused);
        assert_eq!(encode_message(&keys(129)).err(), refused);
        assert_eq!(decode_message::<KeyBundle>(&raw_keys(129)).err(), refused);
        assert_eq!(encode_message(&manifest(129)).err(), refused);
        let mut g = grant();
        g.keys = keys(129);
        assert_eq!(g.sign_and_encode(&key(1).0).err(), refused);
    }

    /// Found by fuzzing: the smallest size saturated at `u64::MAX`, which a total of `u64::MAX` met.
    #[test]
    fn a_chunk_count_whose_tags_overflow_is_refused_in_both_directions() {
        /// The same fields, written without the check, as an attacker would.
        #[derive(Clone)]
        struct Unchecked(MemberCipherMeta);
        impl Fields for Unchecked {
            fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
                self.0.ciphertext_sha256.fields(c)?;
                self.0.key_sha256.fields(c)?;
                self.0.chunk_count.fields(c)?;
                self.0.total_ciphertext_bytes.fields(c)
            }
        }
        let refused = Some(WIRE.err("member meta"));
        for chunks in [1 << 60, (1 << 60) + 1, u64::MAX] {
            let meta = meta(chunks, u64::MAX);
            assert_eq!(encode_message(&meta).err(), refused, "{chunks}");
            let raw = encode_message(&Unchecked(meta)).unwrap();
            assert_eq!(decode_message::<MemberCipherMeta>(&raw).err(), refused);
        }
        // The largest count whose tags still fit.
        let most = meta((1 << 60) - 1, u64::MAX);
        let raw = encode_message(&most).unwrap();
        assert_eq!(decode_message(&raw), Ok(most));
        assert!(encode_message(&meta((1 << 60) - 1, u64::MAX - 16)).is_err());
    }

    #[test]
    fn a_grant_allows_at_most_64_images_and_64_weights() {
        let list = |n: usize| vec![digest("aa"); n];
        let sign = |images, weights| {
            let mut g = grant();
            g.allowed_worker_image_digests = list(images);
            g.allowed_worker_weights_hashes = list(weights);
            g.sign_and_encode(&key(1).0)
        };
        assert_eq!(MAX_ALLOWED_ITEMS, 64);
        let raw = sign(64, 64).unwrap();
        assert!(ParkGrantV4::decode_and_verify(&raw, &key(1).1).is_ok());
        let refused = Some(WIRE.err("allowlist too long"));
        assert_eq!(sign(65, 1).err(), refused);
        assert_eq!(sign(1, 65).err(), refused);
    }

    #[test]
    fn a_cancel_names_its_job_tenant_boot_and_grant() {
        let hex = |byte: &str| byte.repeat(32);
        let (tenant, boot, grant) = (hex("01"), hex("02"), hex("03"));
        let input = cancel_signing_input("job-1", &tenant, &boot, &grant).unwrap();
        // Written out from the format's description: a list of five texts under its own domain.
        let mut want = b"threadline/cancel/v4\0\x04\0\0\0\x05".to_vec();
        for text in ["tl.cancel/v4", "job-1", &tenant, &boot, &grant] {
            want.extend(u32::try_from(text.len()).unwrap().to_be_bytes());
            want.extend(text.as_bytes());
        }
        assert_eq!(*input, want);
        for (job, tenant, boot, grant) in [
            ("job/1", &tenant, &boot, &grant),
            ("job-1", &String::new(), &boot, &grant),
            ("job-1", &tenant, &hex("0A"), &grant),
            ("job-1", &tenant, &boot, &"03".repeat(31)),
        ] {
            assert!(cancel_signing_input(job, tenant, boot, grant).is_err());
        }
    }

    #[test]
    fn challenges_are_short_lived_and_member_sizes_must_add_up() {
        let mut c = challenge();
        c.expires_at = 1901;
        assert!(encode_message(&c).is_err(), "longer than the maximum");
        let bad = |change: fn(&mut BrokerChallengeV4)| {
            let mut c = challenge();
            change(&mut c);
            assert_eq!(encode_message(&c).err(), Some(WIRE.err("challenge bounds")));
        };
        bad(|c| c.policy_version = 0);
        bad(|c| c.max_grant_ttl_seconds = 59);
        bad(|c| c.max_grant_ttl_seconds = 86_401);

        let ok = |chunks, bytes| encode_message(&meta(chunks, bytes)).is_ok();
        assert!(ok(2, 32));
        assert!(!ok(2, 31) && !ok(0, 32) && !ok(u64::MAX, 32));
        assert!(
            encode_message(&InputManifestV4::default()).is_err(),
            "no bundles"
        );
    }
}
