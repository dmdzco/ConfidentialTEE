//! Core cryptographic primitives on `ring` + audited `x25519-dalek` + `subtle` + `zeroize`.
//!
//! Includes RFC 9180 Base-mode HPKE (`DHKEM(X25519, HKDF-SHA256)` / `HKDF-SHA256` /
//! `ChaCha20Poly1305`). X25519 secrets are held by `x25519-dalek`, which wipes them on drop.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::digest::{Context, SHA256};
use ring::hmac::{self, HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, VerificationAlgorithm, ED25519};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{hex_encode, CoreResult, Domain};

pub const AEAD_TAG_LEN: usize = 16;

const KEM_SUITE_ID: &[u8] = b"KEM\x00\x20";
const HPKE_SUITE_ID: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";
const HPKE_VERSION: &[u8] = b"HPKE-v1";

const CRYPTO: Domain = Domain("crypto");

/// Copies a public value whose length the caller has already fixed at `N`.
fn to_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_parts(&[data])
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    parts.iter().for_each(|p| ctx.update(p));
    to_array(ctx.finish().as_ref())
}

pub fn random_bytes<const N: usize>() -> CoreResult<[u8; N]> {
    let mut buf = [0u8; N];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| CRYPTO.err("CSPRNG"))?;
    Ok(buf)
}

/// Constant-time equality over bytes or strings (length is not secret).
pub fn ct_eq(a: impl AsRef<[u8]>, b: impl AsRef<[u8]>) -> bool {
    a.as_ref().ct_eq(b.as_ref()).into()
}

fn aead_key(key: &[u8; 32]) -> CoreResult<LessSafeKey> {
    let key = UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| CRYPTO.err("key"))?;
    Ok(LessSafeKey::new(key))
}

pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> CoreResult<Vec<u8>> {
    let nonce = Nonce::assume_unique_for_key(*nonce);
    let mut buf = Zeroizing::new(Vec::with_capacity(pt.len() + AEAD_TAG_LEN));
    buf.extend_from_slice(pt);
    aead_key(key)?
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut *buf)
        .map_err(|_| CRYPTO.err("AEAD seal"))?;
    Ok(std::mem::take(&mut *buf))
}

pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> CoreResult<Zeroizing<Vec<u8>>> {
    CRYPTO.check(ct.len() >= AEAD_TAG_LEN, "short ct")?;
    let nonce = Nonce::assume_unique_for_key(*nonce);
    let mut buf = Zeroizing::new(ct.to_vec());
    let len = aead_key(key)?
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| CRYPTO.err("AEAD open"))?
        .len();
    buf.truncate(len);
    Ok(buf)
}

pub fn ed25519_from_seed(seed: &[u8; 32]) -> CoreResult<(Ed25519KeyPair, [u8; 32])> {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| CRYPTO.err("Ed25519"))?;
    let pub32 = to_array(kp.public_key().as_ref());
    Ok((kp, pub32))
}

/// A signing key that exists only in this process.
pub fn ed25519_generate() -> CoreResult<(Ed25519KeyPair, [u8; 32])> {
    ed25519_from_seed(&Zeroizing::new(random_bytes()?))
}

pub fn ed25519_sign(kp: &Ed25519KeyPair, msg: &[u8]) -> [u8; 64] {
    to_array(kp.sign(msg).as_ref())
}

/// Verifies `sig` over `msg`. `ring` itself refuses a key or signature of the wrong shape.
pub fn verify_signature(
    alg: &'static dyn VerificationAlgorithm,
    public: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> CoreResult<()> {
    UnparsedPublicKey::new(alg, public)
        .verify(msg, sig)
        .map_err(|_| Domain("sig").err("bad signature"))
}

pub fn ed25519_verify(pub32: &[u8; 32], msg: &[u8], sig: &[u8]) -> CoreResult<()> {
    verify_signature(&ED25519, pub32, msg, sig)
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let k = hmac::Key::new(HMAC_SHA256, if key.is_empty() { &[0u8; 32] } else { key });
    let mut ctx = hmac::Context::with_key(&k);
    parts.iter().for_each(|p| ctx.update(p));
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    hmac_sha256(salt, &[HPKE_VERSION, suite, label, ikm])
}

fn labeled_expand<const N: usize>(
    suite: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
) -> Zeroizing<[u8; N]> {
    const { assert!(N > 0 && N <= 32) };
    let len_be = (N as u16).to_be_bytes();
    let block = hmac_sha256(prk, &[&len_be, HPKE_VERSION, suite, label, info, &[1u8]]);
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&block[..N]);
    out
}

/// DHKEM: the shared secret between `sk` and `peer`, bound to the encapsulated and receiver keys.
fn dhkem(
    sk: &StaticSecret,
    peer: &[u8; 32],
    enc: &[u8; 32],
    pk_r: &[u8; 32],
) -> CoreResult<Zeroizing<[u8; 32]>> {
    let dh = sk.diffie_hellman(&PublicKey::from(*peer));
    CRYPTO.check(dh.was_contributory(), "zero DH")?;
    let prk = labeled_extract(KEM_SUITE_ID, b"", b"eae_prk", dh.as_bytes());
    let ctx = [*enc, *pk_r].concat();
    Ok(labeled_expand(KEM_SUITE_ID, &prk, b"shared_secret", &ctx))
}

/// RFC 9180 Base-mode key schedule: the single-shot AEAD key and base nonce.
fn hpke_schedule_base(ss: &[u8; 32], info: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>) {
    let psk_h = labeled_extract(HPKE_SUITE_ID, b"", b"psk_id_hash", b"");
    let info_h = labeled_extract(HPKE_SUITE_ID, b"", b"info_hash", info);
    let ctx = [&[0u8][..], &*psk_h, &*info_h].concat();
    let secret = labeled_extract(HPKE_SUITE_ID, ss, b"secret", b"");
    (
        labeled_expand(HPKE_SUITE_ID, &secret, b"key", &ctx),
        labeled_expand(HPKE_SUITE_ID, &secret, b"base_nonce", &ctx),
    )
}

/// An X25519 receiving key. Opening a message consumes it, so a generated key serves one message.
pub struct HpkeKey(StaticSecret);

impl HpkeKey {
    pub fn generate() -> CoreResult<Self> {
        Ok(Self::from_secret(&Zeroizing::new(random_bytes()?)))
    }

    /// A stored key, such as the client's export key.
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        Self(StaticSecret::from(*secret))
    }

    pub fn public(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// Splits `enc || ct`, derives the shared secret from `enc`, and opens the ciphertext.
    pub fn open(self, raw: &[u8], info: &[u8], aad: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
        let parts = raw.split_first_chunk();
        let (enc, ct) = parts.ok_or(CRYPTO.err("HPKE truncated"))?;
        let ss = dhkem(&self.0, enc, enc, &self.public())?;
        let (key, nonce) = hpke_schedule_base(&ss, info);
        aead_open(&key, &nonce, aad, ct)
    }
}

pub fn hpke_seal(pk_r: &[u8; 32], info: &[u8], aad: &[u8], pt: &[u8]) -> CoreResult<Vec<u8>> {
    let eph = HpkeKey::generate()?;
    let enc = eph.public();
    let ss = dhkem(&eph.0, pk_r, &enc, pk_r)?;
    let (key, nonce) = hpke_schedule_base(&ss, info);
    Ok([&enc[..], &aead_seal(&key, &nonce, aad, pt)?].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes().chunks(2);
        let bytes = bytes.map(|pair| std::str::from_utf8(pair).unwrap());
        bytes.map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
    }

    fn derive_keypair(ikm: &[u8]) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
        let prk = labeled_extract(KEM_SUITE_ID, b"", b"dkp_prk", ikm);
        let sk = labeled_expand::<32>(KEM_SUITE_ID, &prk, b"sk", b"");
        let pk = HpkeKey::from_secret(&sk).public();
        (sk, pk)
    }

    fn seq_nonce(base: &[u8; 12], seq: u64) -> [u8; 12] {
        let mut n = *base;
        for (i, b) in seq.to_be_bytes().into_iter().enumerate() {
            n[4 + i] ^= b;
        }
        n
    }

    #[test]
    fn rfc9180_appendix_a2_1_and_low_order_point_rejection() {
        let ikm_e = hex_decode("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
        let ikm_r = hex_decode("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
        let (sk_em, pk_em) = derive_keypair(&ikm_e);
        let (sk_rm, pk_rm) = derive_keypair(&ikm_r);
        assert_eq!(
            hex_encode(&*sk_em),
            "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600"
        );
        assert_eq!(
            hex_encode(&pk_em),
            "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"
        );
        assert_eq!(
            hex_encode(&*sk_rm),
            "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb"
        );
        assert_eq!(
            hex_encode(&pk_rm),
            "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a"
        );

        let ss = dhkem(&StaticSecret::from(*sk_em), &pk_rm, &pk_em, &pk_rm).unwrap();
        assert_eq!(
            hex_encode(&*ss),
            "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7"
        );

        let info = hex_decode("4f6465206f6e2061204772656369616e2055726e");
        let (key, base_nonce) = hpke_schedule_base(&ss, &info);
        assert_eq!(
            hex_encode(&*key),
            "ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91"
        );
        assert_eq!(hex_encode(&*base_nonce), "5c4d98150661b848853b547f");

        let pt = hex_decode("4265617574792069732074727574682c20747275746820626561757479");
        let aad0 = hex_decode("436f756e742d30");
        let ct0 = aead_seal(&key, &seq_nonce(&base_nonce, 0), &aad0, &pt).unwrap();
        assert_eq!(hex_encode(&ct0), "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28");

        let mut env = Vec::new();
        env.extend_from_slice(&pk_em);
        env.extend_from_slice(&ct0);
        assert_eq!(
            &*HpkeKey::from_secret(&sk_rm)
                .open(&env, &info, &aad0)
                .unwrap(),
            &pt
        );

        let aad1 = hex_decode("436f756e742d31");
        let ct1 = aead_seal(&key, &seq_nonce(&base_nonce, 1), &aad1, &pt).unwrap();
        assert_eq!(hex_encode(&ct1), "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c");

        // Low-order X25519 point rejected on both static and ephemeral paths
        let bad_enc = [0u8; 48];
        assert!(HpkeKey::from_secret(&sk_rm)
            .open(&bad_enc, &info, &aad0)
            .is_err());
        assert!(hpke_seal(&[0u8; 32], b"i", b"a", b"p").is_err());

        let eph = HpkeKey::generate().unwrap();
        let sealed = hpke_seal(&eph.public(), b"info-v3", b"aad-v3", b"secret-deks").unwrap();
        assert_eq!(
            &*eph.open(&sealed, b"info-v3", b"aad-v3").unwrap(),
            b"secret-deks"
        );
    }
}
