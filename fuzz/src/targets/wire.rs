//! `tl_tee_core::wire`: every document and message, and the primitives they are made of. The first
//! byte of a case picks the type, the rest is the raw message.
//!
//! What decodes must encode to the very same bytes. And a second decoder, driven by the tables below
//! and written from the format's description, must agree on every message whether it is valid.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use ring::signature::Ed25519KeyPair;
use tl_tee_core::attest::BrokerEvidence;
use tl_tee_core::crypto::{ed25519_from_seed, ed25519_sign, sha256, sha256_hex};
use tl_tee_core::hex_encode;
use tl_tee_core::trust::TrustDocs;
use tl_tee_core::wire::{
    broker_boot_eat_nonces, decode_message, encode_aad, encode_message, signing_input,
    validate_digits_id, validate_hex64, validate_id, validate_sha256_digest, validate_weights_hash,
    BrokerChallengeV4, Codec, Document, Fields, InputManifestV4, JobBinding, KeyBundle,
    MemberCipherMeta, ParkGrantV4, ParkRequest, Release, ReleaseEnvelopeV4, ReleaseReceiptV4,
    ReleaseRequest, ResultManifestV4, WorkerClaim, WIRE_VERSION,
};
use zeroize::Zeroizing;

use crate::engine::{havoc, Rng};

type Primitives = (
    (Vec<String>, Option<u64>),
    (BTreeMap<String, bool>, (i64, Vec<u8>)),
);

/// The shape of a message, for the second decoder and for making hostile messages.
pub enum S {
    Num,
    Flag,
    Raw(usize),
    Text(fn(&str) -> bool),
    Bytes,
    Opt(&'static S),
    /// Items, and how many there may be.
    List(&'static S, usize, usize),
    /// Values under ascending keys that pass the rule, and how many there may be.
    Map(&'static S, fn(&str) -> bool, usize, usize),
    Seq(&'static [S]),
    /// A shape whose parts must also fit together.
    Where(&'static S, fn(&[V]) -> bool),
}

#[derive(Debug)]
pub enum V {
    Num(u64),
    Raw(Vec<u8>),
    Text(String),
    Opt(bool),
    Seq(Vec<V>),
}

impl V {
    fn num(&self) -> u64 {
        match self {
            Self::Num(n) => *n,
            other => panic!("not a number: {other:?}"),
        }
    }

    fn signed(&self) -> i64 {
        self.num() as i64
    }
}

fn any(_: &str) -> bool {
    true
}

fn id(s: &str) -> bool {
    let bytes = s.as_bytes();
    let ok = |b: &u8| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.');
    !bytes.is_empty() && bytes.len() <= 128 && bytes[0] != b'.' && bytes.iter().all(ok)
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_digit())
}

fn hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn digest(s: &str) -> bool {
    s.len() == 71 && s.starts_with("sha256:") && hash(&s[7..])
}

fn weights(s: &str) -> bool {
    hash(s) || digest(s)
}

pub const HASH: S = S::Text(hash);
pub const ID: S = S::Text(id);
pub const KEY: S = S::Raw(32);
pub const BINDING: S = S::Where(
    &S::Seq(&[ID, ID, HASH, S::Num, S::Opt(&HASH), HASH, HASH]),
    |v| match (v[3].num(), &v[4]) {
        (0, _) => false,
        (1, V::Opt(false)) => true,
        (1, _) | (_, V::Opt(false)) => false,
        _ => true,
    },
);
const BUNDLE_KEYS: S = S::Seq(&[S::Map(&KEY, id, 1, 128), KEY]);
const CLAIM: S = S::Seq(&[KEY, KEY, S::Text(weights), HASH]);
const META: S = S::Where(&S::Seq(&[HASH, HASH, S::Num, S::Num]), |v| {
    let (chunks, total) = (v[2].num(), v[3].num());
    chunks > 0 && u128::from(total) >= u128::from(chunks) * 16
});

const CHALLENGE: S = S::Where(
    &S::Seq(&[
        ID,
        KEY,
        KEY,
        HASH,
        KEY,
        HASH,
        S::Num,
        S::Num,
        S::Num,
        S::Num,
    ]),
    |v| {
        let (issued, expires) = (i128::from(v[8].signed()), i128::from(v[9].signed()));
        issued > 0
            && (1..=900).contains(&(expires - issued))
            && v[6].num() > 0
            && (60..=86_400).contains(&v[7].num())
    },
);
const GRANT: S = S::Where(
    &S::Seq(&[
        BINDING,
        BUNDLE_KEYS,
        ID,
        HASH,
        S::List(&S::Text(digest), 1, 64),
        S::List(&S::Text(weights), 1, 64),
        S::Num,
        S::Num,
        KEY,
    ]),
    |v| {
        let (V::Seq(binding), V::Raw(key)) = (&v[0], &v[8]) else {
            return false;
        };
        let V::Text(tenant) = &binding[2] else {
            return false;
        };
        v[6].signed() > 0 && (1..=3).contains(&v[7].num()) && hex_encode(&sha256(key)) == *tenant
    },
);
const RECEIPT: S = S::Where(
    &S::Seq(&[
        BINDING,
        HASH,
        S::Text(digits),
        S::Text(digest),
        CLAIM,
        HASH,
        KEY,
        S::Num,
    ]),
    |v| v[7].signed() > 0,
);
const MANIFEST: S = S::Seq(&[
    BINDING,
    S::Text(digest),
    S::Text(weights),
    HASH,
    S::Map(&META, id, 1, usize::MAX),
]);

pub struct Kind {
    pub name: &'static str,
    pub shape: S,
    /// Decodes and checks the round trip.
    pub read: fn(&[u8]) -> &'static str,
}

macro_rules! kinds {
    ($($name:literal, $type:ty, $shape:expr;)*) => {
        [$(Kind { name: $name, shape: $shape, read: read::<$type> }),*]
    };
}

pub static KINDS: [Kind; 17] = kinds! {
    "job binding", JobBinding, BINDING;
    "key bundle", KeyBundle, BUNDLE_KEYS;
    "worker claim", WorkerClaim, CLAIM;
    "member meta", MemberCipherMeta, META;
    "broker challenge", BrokerChallengeV4, CHALLENGE;
    "park grant", ParkGrantV4, GRANT;
    "park request", ParkRequest, S::Seq(&[ID, ID, S::Bytes]);
    "release request", ReleaseRequest, S::Seq(&[ID, ID, CLAIM, S::Text(any)]);
    "release", Release, S::Seq(&[S::Bytes, S::Bytes]);
    "release envelope", ReleaseEnvelopeV4, S::Seq(&[BINDING, BUNDLE_KEYS]);
    "release receipt", ReleaseReceiptV4, RECEIPT;
    "input manifest", InputManifestV4, S::Map(&META, id, 1, 128);
    "result manifest", ResultManifestV4, MANIFEST;
    "broker evidence", BrokerEvidence, S::Seq(&[S::Text(any), S::Bytes]);
    "trust documents", TrustDocs, S::Seq(&[S::Bytes, S::Bytes, S::Bytes, S::Bytes, S::Bytes, S::Num, S::Num]);
    "member keys", BTreeMap<String, Zeroizing<[u8; 32]>>, S::Map(&KEY, any, 0, usize::MAX);
    "primitives", Primitives, S::Seq(&[
        S::List(&S::Text(any), 0, usize::MAX),
        S::Opt(&S::Num),
        S::Map(&S::Flag, any, 0, usize::MAX),
        S::Num,
        S::Bytes,
    ]);
};

/// Signed raw bytes, a body that is signed here, and texts for the AAD and the id rules.
const SIGNED: usize = KINDS.len();
const SIGN_BODY: usize = SIGNED + 1;
const TEXTS: usize = SIGNED + 2;
const MODES: usize = SIGNED + 3;

pub const REACHES: &[&str] = &[
    "ok",
    "wire version",
    "truncated",
    "trailing bytes",
    "utf8",
    "flag",
    "map order",
    "empty map",
    "empty list",
    "allowlist too long",
    "empty",
    "too many bundles",
    "bad id",
    "bad instance_id",
    "bad hex",
    "hex len",
    "sha256:",
    "seq/prev",
    "tenant_id",
    "grant bounds",
    "challenge ttl",
    "challenge bounds",
    "member meta",
    "verified_at",
    "unsigned",
    "bad signature",
];

/// Decodes `raw` as `T`. A value must encode to the bytes it came from, and only to those.
pub fn read<T: Fields + Default>(raw: &[u8]) -> &'static str {
    let mut value = match decode_message::<T>(raw) {
        Ok(value) => value,
        Err(e) => return e.detail,
    };
    let mut out = Zeroizing::new(vec![WIRE_VERSION]);
    let encoded = value.fields(&mut Codec::Write(&mut out));
    assert!(encoded.is_ok(), "a decoded value does not encode");
    assert!(*out == raw, "a second encoding of one value was read");
    "ok"
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(n)?;
    *rest = tail;
    Some(head)
}

fn count(rest: &mut &[u8]) -> Option<usize> {
    let n = u32::from_be_bytes(take(rest, 4)?.try_into().ok()?);
    usize::try_from(n).ok()
}

fn text(rest: &mut &[u8]) -> Option<String> {
    let n = count(rest)?;
    String::from_utf8(take(rest, n)?.to_vec()).ok()
}

fn parse(shape: &S, rest: &mut &[u8]) -> Option<V> {
    Some(match shape {
        S::Num => V::Num(u64::from_be_bytes(take(rest, 8)?.try_into().ok()?)),
        S::Flag => {
            let flag = take(rest, 1)?[0];
            (flag < 2).then_some(V::Num(flag.into()))?
        }
        S::Raw(n) => V::Raw(take(rest, *n)?.to_vec()),
        S::Text(rule) => V::Text(text(rest).filter(|t| rule(t))?),
        S::Bytes => {
            let n = count(rest)?;
            V::Raw(take(rest, n)?.to_vec())
        }
        S::Opt(inner) => match take(rest, 1)?[0] {
            0 => V::Opt(false),
            1 => parse(inner, rest).map(|_| V::Opt(true))?,
            _ => return None,
        },
        S::List(item, least, most) => {
            let n = count(rest)?;
            // Every item takes at least a byte, so a hostile count ends when the bytes do.
            let items = (0..n)
                .map(|_| parse(item, rest))
                .collect::<Option<Vec<_>>>()?;
            (*least..=*most).contains(&n).then_some(V::Seq(items))?
        }
        S::Map(value, rule, least, most) => {
            let n = count(rest)?;
            let mut last: Option<String> = None;
            for _ in 0..n {
                let key = text(rest).filter(|k| rule(k))?;
                if last.is_some_and(|last| last >= key) {
                    return None;
                }
                last = Some(key);
                parse(value, rest)?;
            }
            (*least..=*most).contains(&n).then_some(V::Opt(true))?
        }
        S::Seq(parts) => V::Seq(
            parts
                .iter()
                .map(|p| parse(p, rest))
                .collect::<Option<_>>()?,
        ),
        S::Where(inner, rule) => match parse(inner, rest)? {
            V::Seq(parts) if rule(&parts) => V::Seq(parts),
            _ => return None,
        },
    })
}

/// Whether the second decoder reads `raw` as a whole message of this shape.
pub fn is_valid(shape: &S, raw: &[u8]) -> bool {
    let Some((4, mut rest)) = raw.split_first() else {
        return false;
    };
    parse(shape, &mut rest).is_some() && rest.is_empty()
}

fn signer() -> &'static (Ed25519KeyPair, [u8; 32]) {
    static KEY: OnceLock<(Ed25519KeyPair, [u8; 32])> = OnceLock::new();
    KEY.get_or_init(|| ed25519_from_seed(&[1; 32]).unwrap())
}

pub fn run(input: &[u8]) -> &'static str {
    let Some((mode, raw)) = input.split_first() else {
        return "no mode";
    };
    match usize::from(*mode) % MODES {
        SIGNED => signed(raw),
        SIGN_BODY => sign_body(raw),
        TEXTS => texts(raw),
        kind => one(&KINDS[kind], raw),
    }
}

/// Both decoders on one message.
pub fn one(kind: &Kind, raw: &[u8]) -> &'static str {
    let outcome = (kind.read)(raw);
    assert_eq!(
        outcome == "ok",
        is_valid(&kind.shape, raw),
        "{}: the two decoders disagree ({outcome})",
        kind.name
    );
    outcome
}

/// Bytes with whatever signature they carry: only the exact document that was signed passes.
fn signed(raw: &[u8]) -> &'static str {
    let key = &signer().1;
    let results = [
        ReleaseReceiptV4::decode_and_verify(raw, key).map(|_| 0),
        ResultManifestV4::decode_and_verify(raw, key).map(|_| 1),
        ReleaseEnvelopeV4::decode_and_verify(raw, key).map(|_| 2),
    ];
    for which in results.iter().flatten() {
        assert!(
            raw == signed_seeds()[*which],
            "a forged document was accepted"
        );
    }
    match &results {
        [Err(e), Err(_), Err(_)] => e.detail,
        _ => "ok",
    }
}

/// A body signed as a real peer would: what is inside is still checked, and only its kind passes.
fn sign_body(raw: &[u8]) -> &'static str {
    fn check<T: Document>(raw: &[u8], signer_of: Option<fn(&T) -> &[u8; 32]>) -> &'static str {
        let (pair, public) = signer();
        let sign = |schema| ed25519_sign(pair, &signing_input(schema, raw));
        let whole = [raw, &sign(T::SCHEMA)].concat();
        let plain = decode_message::<T>(raw).map(|_| ()).map_err(|e| e.detail);
        let opened = T::decode_and_verify(&whole, public);
        assert_eq!(opened.map(|_| ()).map_err(|e| e.detail), plain);
        let other = [raw, &sign("tl.other-kind/v4")].concat();
        assert!(T::decode_and_verify(&other, public).is_err());
        if let Some(signer_of) = signer_of {
            let own = T::open_self_signed(&whole, signer_of).map(|d| *signer_of(&d));
            match (own, plain) {
                (Ok(named), Ok(())) => assert_eq!(named, *public),
                (Err(e), Ok(())) => assert_eq!(e.detail, "bad signature"),
                (Err(e), Err(plain)) => assert_eq!(e.detail, plain),
                (Ok(_), Err(_)) => panic!("opened what does not decode"),
            }
        }
        plain.err().unwrap_or("ok")
    }
    match raw.last().copied().unwrap_or(0) % 5 {
        0 => check::<ReleaseReceiptV4>(raw, None),
        1 => check::<ResultManifestV4>(raw, None),
        2 => check::<ReleaseEnvelopeV4>(raw, None),
        3 => check::<ParkGrantV4>(raw, Some(|g| &g.tenant_pub)),
        _ => check::<BrokerChallengeV4>(raw, Some(|c| &c.sign_pub)),
    }
}

/// The rules for one text, and the AAD of some: different texts never make the same bytes.
fn texts(raw: &[u8]) -> &'static str {
    let all = String::from_utf8_lossy(raw);
    assert_eq!(validate_id(&all).is_ok(), id(&all));
    assert_eq!(validate_digits_id(&all).is_ok(), digits(&all));
    assert_eq!(validate_hex64(&all).is_ok(), hash(&all));
    assert_eq!(validate_sha256_digest(&all).is_ok(), digest(&all));
    assert_eq!(validate_weights_hash(&all).is_ok(), weights(&all));
    let nonces = broker_boot_eat_nonces(&all, &signer().1, &all);
    assert_eq!(nonces.is_ok(), hash(&all));
    let parts: Vec<&str> = all.split('|').collect();
    let aad = encode_aad("purpose", &parts).expect("short texts");
    let read: Vec<String> = decode_message(&aad).expect("an AAD is a list of texts");
    assert!(read[0] == "purpose" && read[1..] == parts);
    validate_id(&all).map_or_else(|e| e.detail, |()| "ok")
}

const NASTY: &[&str] = &[
    "",
    ".",
    "..",
    ".env",
    "../b1",
    "a/b",
    "a\\b",
    "a\0",
    "\0",
    "a b",
    "a\n",
    "é",
    "%2e%2e",
    "~",
    "CON",
    "a:b",
    "sha256:",
    "SHA256:",
    "latest",
    "none",
    "-",
    "a..b",
    "\u{202e}gpj",
    "１",
];

/// Any text: often valid for one of the rules, often nearly so.
fn some_text(rng: &mut Rng) -> String {
    let hex = hex_encode(&rng.array::<32>());
    match rng.below(14) {
        0..=2 => format!("id-{}", rng.below(100)),
        3..=5 => hex,
        6..=8 => format!("sha256:{hex}"),
        9 => hex.to_uppercase(),
        10 => "7".repeat(rng.range(60, 66)),
        11 => "a".repeat(rng.range(126, 130)),
        _ => rng.pick(NASTY).into(),
    }
}

/// Bytes of the given shape, with parts that break its rules.
fn hostile(shape: &S, rng: &mut Rng, out: &mut Vec<u8>) {
    let len = |rng: &mut Rng, n: usize| match rng.one_in(60) {
        true => (rng.number() as u32).to_be_bytes(),
        false => (n as u32).to_be_bytes(),
    };
    let fitting = |rng: &mut Rng, rule: fn(&str) -> bool| {
        let mut text = some_text(rng);
        for _ in 0..if rng.one_in(20) { 0 } else { 40 } {
            if rule(&text) {
                break;
            }
            text = some_text(rng);
        }
        text.into_bytes()
    };
    match shape {
        S::Num => out.extend(rng.number().to_be_bytes()),
        S::Flag => out.push(if rng.one_in(30) {
            rng.byte()
        } else {
            rng.below(2) as u8
        }),
        S::Raw(n) => out.extend(rng.bytes(*n)),
        S::Text(rule) => {
            let text = fitting(rng, *rule);
            out.extend(len(rng, text.len()));
            out.extend(text);
        }
        S::Bytes => {
            let n = rng.below(40);
            out.extend(len(rng, n));
            out.extend(rng.bytes(n));
        }
        S::Opt(inner) => {
            let flag = if rng.one_in(30) {
                rng.byte()
            } else {
                rng.below(2) as u8
            };
            out.push(flag);
            if flag != 0 {
                hostile(inner, rng, out);
            }
        }
        S::List(item, ..) => {
            let n = if rng.one_in(12) {
                rng.range(63, 66)
            } else {
                rng.below(4)
            };
            out.extend(len(rng, n));
            (0..n).for_each(|_| hostile(item, rng, out));
        }
        S::Map(value, rule, ..) => {
            let n = if rng.one_in(12) {
                rng.range(126, 131)
            } else {
                rng.below(5)
            };
            let mut keys: Vec<Vec<u8>> = (0..n).map(|i| format!("b{i}").into_bytes()).collect();
            if n < 5 {
                keys.iter_mut().for_each(|k| *k = fitting(rng, *rule));
            }
            if !rng.one_in(10) {
                keys.sort();
                keys.dedup();
            }
            out.extend(len(rng, keys.len()));
            for key in keys {
                out.extend((key.len() as u32).to_be_bytes());
                out.extend(key);
                hostile(value, rng, out);
            }
        }
        S::Seq(parts) => parts.iter().for_each(|p| hostile(p, rng, out)),
        S::Where(inner, _) => hostile(inner, rng, out),
    }
}

/// Valid messages of every type, with other contents each time.
pub fn valid(kind: usize, rng: &mut Rng) -> Vec<u8> {
    let (_, public) = signer();
    let hex = |rng: &mut Rng| hex_encode(&rng.array::<32>());
    let id = |rng: &mut Rng| {
        let most = if rng.one_in(9) { 128 } else { 12 };
        let len = rng.range(1, most);
        let letters = b"abcXYZ019-_.";
        let mut id: Vec<u8> = (0..len).map(|_| letters[rng.below(12)]).collect();
        id[0] = b'j';
        String::from_utf8(id).unwrap()
    };
    let digest = |rng: &mut Rng| format!("sha256:{}", hex_encode(&rng.array::<32>()));
    let weights = |rng: &mut Rng| match rng.one_in(2) {
        true => digest(rng),
        false => hex(rng),
    };
    let names = |rng: &mut Rng| -> Vec<String> {
        let n = if rng.one_in(20) {
            rng.range(127, 128)
        } else {
            rng.range(1, 4)
        };
        (0..n)
            .map(|i| format!("{}{i}", id(rng).get(..1).unwrap_or("b")))
            .collect()
    };
    let binding = |rng: &mut Rng| {
        let first = rng.one_in(2);
        JobBinding {
            job_id: id(rng),
            grant_id: id(rng),
            tenant_id: sha256_hex(public),
            seq: if first { 1 } else { rng.number().max(2) },
            prev_manifest_hash: (!first).then(|| hex(rng)),
            input_manifest_sha256: hex(rng),
            broker_boot_id: hex(rng),
        }
    };
    let bundle = |rng: &mut Rng| {
        let keys = names(rng)
            .into_iter()
            .map(|n| (n, Zeroizing::new(rng.array())));
        KeyBundle {
            bundle_keys: keys.collect(),
            client_export_pubkey: rng.array(),
        }
    };
    let claim = |rng: &mut Rng| WorkerClaim {
        x25519_pub: rng.array(),
        ed25519_pub: rng.array(),
        weights_hash: weights(rng),
        runtime_manifest_hash: hex(rng),
    };
    let meta = |rng: &mut Rng| {
        let chunk_count = rng.range(1, 5000) as u64;
        MemberCipherMeta {
            ciphertext_sha256: hex(rng),
            key_sha256: hex(rng),
            chunk_count,
            total_ciphertext_bytes: chunk_count * 16 + rng.below(3) as u64,
        }
    };
    let metas = |rng: &mut Rng| -> BTreeMap<String, MemberCipherMeta> {
        names(rng).into_iter().map(|n| (n, meta(rng))).collect()
    };
    let unsigned = |rng: &mut Rng| 1 + (rng.number() >> 2) as i64;
    let some = |rng: &mut Rng| {
        let n = rng.below(60);
        rng.bytes(n)
    };
    let raw = match kind {
        0 => encode_message(&binding(rng)),
        1 => encode_message(&bundle(rng)),
        2 => encode_message(&claim(rng)),
        3 => encode_message(&meta(rng)),
        4 => {
            let issued_at = unsigned(rng);
            encode_message(&BrokerChallengeV4 {
                challenge_id: id(rng),
                client_nonce: rng.array(),
                eph_x25519_pub: rng.array(),
                broker_boot_id: hex(rng),
                sign_pub: if rng.one_in(2) { *public } else { rng.array() },
                policy_sha256: hex(rng),
                policy_version: rng.number().max(1),
                max_grant_ttl_seconds: rng.range(60, 86_400) as u64,
                issued_at,
                expires_at: issued_at + rng.range(1, 900) as i64,
            })
        }
        5 => encode_message(&ParkGrantV4 {
            binding: binding(rng),
            keys: bundle(rng),
            challenge_id: id(rng),
            approved_worker_policy_sha256: hex(rng),
            allowed_worker_image_digests: vec![digest(rng), digest(rng)],
            allowed_worker_weights_hashes: vec![weights(rng)],
            not_after: unsigned(rng),
            max_instances: rng.range(1, 3) as u64,
            tenant_pub: *public,
        }),
        6 => encode_message(&ParkRequest {
            challenge_id: id(rng),
            grant_id: id(rng),
            sealed_grant: some(rng),
        }),
        7 => encode_message(&ReleaseRequest {
            job_id: id(rng),
            challenge_id: id(rng),
            worker: claim(rng),
            worker_jwt: "eyJ0.eyJw.sig".into(),
        }),
        8 => encode_message(&Release {
            receipt: some(rng),
            sealed_envelope: some(rng),
        }),
        9 => encode_message(&ReleaseEnvelopeV4 {
            binding: binding(rng),
            keys: bundle(rng),
        }),
        10 => encode_message(&ReleaseReceiptV4 {
            binding: binding(rng),
            grant_digest: hex(rng),
            instance_id: (rng.u64() >> rng.below(60)).to_string(),
            worker_image_digest: digest(rng),
            worker: claim(rng),
            worker_jwt_sha256: hex(rng),
            broker_nonce: rng.array(),
            verified_at_unix: unsigned(rng),
        }),
        11 => encode_message(&InputManifestV4 {
            bundles: metas(rng),
        }),
        12 => encode_message(&ResultManifestV4 {
            binding: binding(rng),
            image_digest: digest(rng),
            weights_hash: weights(rng),
            runtime_manifest_hash: hex(rng),
            members: metas(rng),
        }),
        13 => encode_message(&BrokerEvidence {
            jwt: "a.b.c".into(),
            challenge: some(rng),
        }),
        14 => encode_message(&TrustDocs {
            roots: some(rng),
            policy: some(rng),
            policy_rekor: some(rng),
            broker_release: some(rng),
            broker_rekor: some(rng),
            min_policy_version: rng.number(),
            min_broker_release_version: rng.number(),
        }),
        15 => encode_message(&bundle(rng).bundle_keys),
        _ => {
            let flags = [(String::new(), true), (id(rng), false)].into();
            let texts = vec![id(rng), "\u{e9}".into(), String::new()];
            let message: Primitives = (
                (texts, rng.one_in(2).then(|| rng.number())),
                (flags, (rng.number() as i64, some(rng))),
            );
            encode_message(&message)
        }
    };
    raw.expect("a valid message").to_vec()
}

fn signed_seeds() -> &'static [Vec<u8>; 3] {
    static SEEDS: OnceLock<[Vec<u8>; 3]> = OnceLock::new();
    SEEDS.get_or_init(|| {
        let sign = |kind: usize, schema: &str| {
            let body = valid(kind, &mut Rng::new(kind as u64));
            let sig = ed25519_sign(&signer().0, &signing_input(schema, &body));
            [&body[..], &sig].concat()
        };
        [
            sign(10, ReleaseReceiptV4::SCHEMA),
            sign(12, ResultManifestV4::SCHEMA),
            sign(9, ReleaseEnvelopeV4::SCHEMA),
        ]
    })
}

pub const DICT: &[&[u8]] = &[
    b"\0\0\0\0",
    b"\0\0\0\x01",
    b"\xff\xff\xff\xff",
    b"\x7f\xff\xff\xff",
    b"\x80\0\0\0",
    b"\xff\xff\xff\xff\xff\xff\xff\xff",
    b"\0\0\0\x81",
    b"\0\0\0\x40",
    b"\0\0\0\x47sha256:",
    b"\0\0\0\x02..",
    b"\0\0\0\x05../b1",
    b"\0\0\0\x01\0",
    b"\0\0\0\x04.env",
    b"\x04",
    b"\x05",
    b"\x02",
    b"\xc3\x28",
    b"|",
    b"sha256:",
];

pub fn generate(rng: &mut Rng) -> Vec<u8> {
    let mode = match rng.below(20) {
        0 => SIGNED + rng.below(2),
        1 => TEXTS,
        _ => rng.below(KINDS.len()),
    };
    // The type inside; for a signed body, the one that `sign_body` will pick by the last byte.
    let mut raw = match mode {
        SIGNED => {
            let mut raw = signed_seeds()[rng.below(3)].clone();
            if rng.one_in(8) {
                raw.truncate(rng.below(70));
            }
            raw
        }
        SIGN_BODY => {
            let which = rng.below(5);
            // The last byte has to name the type, so try some contents until it does.
            let kinds = [10, 12, 9, 5, 4];
            let tries = (0..40).map(|_| valid(kinds[which], rng));
            let mut last = Vec::new();
            for raw in tries {
                last = raw;
                if usize::from(last[last.len() - 1]) % 5 == which {
                    break;
                }
            }
            last
        }
        TEXTS => some_text(rng).into_bytes(),
        kind if rng.one_in(3) => {
            let mut raw = vec![WIRE_VERSION];
            hostile(&KINDS[kind].shape, rng, &mut raw);
            raw
        }
        kind => valid(kind, rng),
    };
    match rng.below(12) {
        0..=2 => {}
        3 => raw.truncate(rng.below(raw.len() + 1)),
        4 => {
            let n = rng.range(1, 9);
            raw.extend(rng.bytes(n));
        }
        5 if !raw.is_empty() => {
            let at = rng.below(raw.len());
            raw[at] ^= 1 << rng.below(8);
        }
        6 if raw.len() > 4 => {
            // A hostile length or number, wherever it lands.
            let at = rng.below(raw.len() - 3);
            raw[at..at + 4].copy_from_slice(&[0xff; 4]);
        }
        _ => {
            let other = valid(rng.below(KINDS.len()), rng);
            havoc(rng, &mut raw, DICT, &[&other]);
        }
    }
    raw.insert(0, mode as u8);
    raw
}
