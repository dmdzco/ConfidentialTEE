#![forbid(unsafe_code)]

//! Trust core shared by the client library, the key broker and the enclave kernel: cryptography,
//! Confidential Space PKI attestation, Rekor transparency, the v4 wire format and chunk streams.
//! Pure computation: no file, network, clock or process access.

pub mod attest;
pub mod crypto;
pub mod json;
pub mod stream;
pub mod trust;
pub mod wire;

/// Lets the test kit, which every crate includes, name this crate the way the others do.
#[cfg(test)]
extern crate self as tl_tee_core;
#[cfg(test)]
#[path = "../../tl-enclave-kernel/src/json_out.rs"]
mod json_out;
#[cfg(test)]
#[path = "../tests/testkit/mod.rs"]
mod testkit;

/// Fixed-text error returned across `tl-tee-core` (never embeds secret bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreError {
    pub code: &'static str,
    pub detail: &'static str,
}

impl CoreError {
    /// An image or weights of this job are on the caller's current revocation list. Kept apart from
    /// every other failure so that a client can explain it.
    pub const REVOKED: Self = Domain("revoked").err("image or weights revoked");
}

pub type CoreResult<T> = Result<T, CoreError>;

/// One error domain (e.g. `"trust"`): every failure raised through it carries that code,
/// which is what the C ABI maps to a status.
#[derive(Debug, Clone, Copy)]
pub struct Domain(pub &'static str);

impl Domain {
    pub const fn err(self, detail: &'static str) -> CoreError {
        let code = self.0;
        CoreError { code, detail }
    }

    pub fn check(self, ok: bool, detail: &'static str) -> CoreResult<()> {
        ok.then_some(()).ok_or(self.err(detail))
    }
}

const ENCODING: Domain = Domain("encoding");
const HEX: &[u8; 16] = b"0123456789abcdef";
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn hex_encode(bytes: &[u8]) -> String {
    let nibbles = bytes.iter().flat_map(|b| [b >> 4, b & 0x0f]);
    nibbles.map(|n| char::from(HEX[usize::from(n)])).collect()
}

pub fn hex_decode_fixed<const N: usize>(s: &str, lower_only: bool) -> CoreResult<[u8; N]> {
    let (pairs, rem) = s.as_bytes().as_chunks::<2>();
    ENCODING.check(rem.is_empty() && pairs.len() == N, "hex len")?;
    let mut out = [0; N];
    for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
        *byte = (hex_nib(high, lower_only)? << 4) | hex_nib(low, lower_only)?;
    }
    Ok(out)
}

fn hex_nib(c: u8, lower_only: bool) -> CoreResult<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' if !lower_only => Ok(c - b'A' + 10),
        _ => Err(ENCODING.err("bad hex")),
    }
}

/// Canonical standard Base64 decoder (exact `=` padding, zero trailing bits).
pub fn b64_decode(s: &str) -> CoreResult<Vec<u8>> {
    let b = s.as_bytes();
    ENCODING.check(b.len().is_multiple_of(4), "b64 len")?;
    let unpadded = b
        .strip_suffix(b"==")
        .or_else(|| b.strip_suffix(b"="))
        .unwrap_or(b);
    b64_dec(unpadded, B64_STD, usize::MAX)
}

/// Canonical unpadded Base64url decoder (rejects `=`, whitespace, non-zero trailing bits).
pub fn b64url_decode(s: &str, max_decoded: usize) -> CoreResult<Vec<u8>> {
    b64_dec(s.as_bytes(), B64_URL, max_decoded)
}

pub fn b64_decode_fixed<const N: usize>(s: &str) -> CoreResult<[u8; N]> {
    b64_decode(s)?
        .try_into()
        .map_err(|_| ENCODING.err("b64 len"))
}

fn b64_dec(b: &[u8], alphabet: &[u8; 64], max_decoded: usize) -> CoreResult<Vec<u8>> {
    let rem = b.len() % 4;
    ENCODING.check(rem != 1, "b64 len")?;
    let len = (b.len() / 4) * 3 + rem.saturating_sub(1);
    ENCODING.check(len <= max_decoded, "b64 limit")?;
    let mut out = Vec::with_capacity(len);
    for q in b.chunks(4) {
        let mut n = 0u32;
        for &c in q {
            n = (n << 6) | u32::from(b64_val(c, alphabet)?);
        }
        let bytes = (n << (6 * (4 - q.len()))).to_be_bytes();
        ENCODING.check(bytes[q.len()..].iter().all(|&x| x == 0), "b64 bits")?;
        out.extend_from_slice(&bytes[1..q.len()]);
    }
    Ok(out)
}

fn b64_val(c: u8, alphabet: &[u8; 64]) -> CoreResult<u8> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        _ if c == alphabet[62] => Ok(62),
        _ if c == alphabet[63] => Ok(63),
        _ => Err(ENCODING.err("bad b64")),
    }
}
