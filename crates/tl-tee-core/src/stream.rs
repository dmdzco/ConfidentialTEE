//! Chunked AEAD streams: `MemberSealer` and `MemberOpener` seal and open one file as a sequence of
//! ChaCha20-Poly1305 chunks bound to what the file is, where each chunk sits and which is last.
//!
//! A sealer always makes its own key and owns the chunk index, so a nonce cannot repeat.

use std::io::{self, Read};

use ring::digest::{Context as Sha256Ctx, SHA256};
use zeroize::Zeroizing;

use crate::crypto::{
    aead_open, aead_seal, ct_eq, random_bytes, sha256_hex, sha256_parts, AEAD_TAG_LEN,
};
use crate::wire::{
    encode_aad, validate_hex64, validate_id, validate_member_name, validate_sha256_digest,
    validate_weights_hash, JobBinding, MemberCipherMeta,
};
use crate::{hex_encode, CoreResult, Domain};

/// Plaintext size of every chunk but the last. Both sides of a stored file split it by this rule;
/// the AEAD itself takes any size.
pub const MEMBER_CHUNK_BYTES: usize = 1024 * 1024;

/// Magic header for bucket-padded result members (`TLPAD\0\x04\0` + big-endian u64 raw length).
pub const RESULT_PAD_MAGIC: [u8; 8] = *b"TLPAD\x00\x04\x00";
pub const RESULT_PAD_HEADER_BYTES: u64 = 16;
pub const RESULT_PAD_MIN_BUCKET: u64 = 64 * 1024;

const CHUNK_NONCE_DOMAIN: &[u8] = b"tl-chunk-nonce-v4\x00";
const STREAM: Domain = Domain("stream");

/// Returns the padded plaintext size for a result member: the next power of two >= 64 KiB that
/// holds the 16-byte header plus `raw_len`.
pub fn padded_result_len(raw_len: u64) -> CoreResult<u64> {
    let need = raw_len
        .checked_add(RESULT_PAD_HEADER_BYTES)
        .ok_or(STREAM.err("overflow"))?;
    let target = need.max(RESULT_PAD_MIN_BUCKET);
    target
        .checked_next_power_of_two()
        .ok_or(STREAM.err("overflow"))
}

/// Wraps a raw result member reader so it emits:
/// `RESULT_PAD_MAGIC || raw_len.to_be_bytes() || <exact raw_len bytes> || <zeros to bucket>`.
pub struct PaddedResultReader<R> {
    inner: R,
    header: [u8; RESULT_PAD_HEADER_BYTES as usize],
    header_pos: usize,
    raw_len: u64,
    body_read: u64,
    eof_checked: bool,
    pad_left: u64,
}

impl<R: Read> PaddedResultReader<R> {
    pub fn new(inner: R, raw_len: u64) -> CoreResult<Self> {
        let total = padded_result_len(raw_len)?;
        let mut header = [0u8; RESULT_PAD_HEADER_BYTES as usize];
        header[..8].copy_from_slice(&RESULT_PAD_MAGIC);
        header[8..16].copy_from_slice(&raw_len.to_be_bytes());
        Ok(Self {
            inner,
            header,
            header_pos: 0,
            raw_len,
            body_read: 0,
            eof_checked: false,
            pad_left: total - RESULT_PAD_HEADER_BYTES - raw_len,
        })
    }
}

impl<R: Read> Read for PaddedResultReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.header_pos < self.header.len() {
            let take = (self.header.len() - self.header_pos).min(buf.len());
            buf[..take].copy_from_slice(&self.header[self.header_pos..self.header_pos + take]);
            self.header_pos += take;
            return Ok(take);
        }
        if self.body_read < self.raw_len {
            let remain = self.raw_len - self.body_read;
            let take = remain.min(buf.len() as u64) as usize;
            let n = self.inner.read(&mut buf[..take])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "result member shorter than expected",
                ));
            }
            self.body_read += n as u64;
            return Ok(n);
        }
        if !self.eof_checked {
            let mut probe = [0u8; 1];
            loop {
                match self.inner.read(&mut probe) {
                    Ok(0) => {
                        self.eof_checked = true;
                        break;
                    }
                    Ok(_) => {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "output_changed"));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        if self.pad_left > 0 {
            let take = self.pad_left.min(buf.len() as u64) as usize;
            buf[..take].fill(0);
            self.pad_left -= take as u64;
            return Ok(take);
        }
        Ok(0)
    }
}

/// Verifies the bucket-padded framing and returns the exact raw payload slice.
pub fn unpad_result_member(padded: &[u8]) -> CoreResult<&[u8]> {
    let total = padded.len() as u64;
    STREAM.check(total >= RESULT_PAD_MIN_BUCKET, "bad pad size")?;
    STREAM.check(padded[..8] == RESULT_PAD_MAGIC, "bad pad magic")?;
    let mut len_bytes = [0u8; 8];
    len_bytes.copy_from_slice(&padded[8..16]);
    let raw_len = u64::from_be_bytes(len_bytes);
    let expected = padded_result_len(raw_len)?;
    STREAM.check(total == expected, "bad pad bucket")?;
    let start = RESULT_PAD_HEADER_BYTES as usize;
    let end = start + usize::try_from(raw_len).map_err(|_| STREAM.err("overflow"))?;
    STREAM.check(padded[end..].iter().all(|&b| b == 0), "nonzero pad")?;
    Ok(&padded[start..end])
}

/// Identifies one encrypted file; every chunk's AAD starts with all of it.
pub struct ChunkScope {
    name: String,
    aad: Vec<u8>,
}

impl ChunkScope {
    /// An output file of the attested image and weights that produced it.
    pub fn result(
        image_digest: &str,
        weights_hash: &str,
        b: &JobBinding,
        member: &str,
    ) -> CoreResult<Self> {
        validate_sha256_digest(image_digest)?;
        validate_weights_hash(weights_hash)?;
        validate_id(&b.job_id)?;
        validate_hex64(&b.tenant_id)?;
        if let Some(prev) = &b.prev_manifest_hash {
            validate_hex64(prev)?;
        }
        validate_member_name(member)?;
        let seq = b.seq.to_string();
        let prev = b.prev_manifest_hash.as_deref().unwrap_or("none");
        let (job, tenant) = (&b.job_id, &b.tenant_id);
        let parts = [image_digest, weights_hash, job, tenant, &seq, prev, member];
        let aad = encode_aad("tl.member-chunk/v4", &parts)?;
        let name = member.into();
        Ok(Self { name, aad })
    }

    /// An input bundle, sealed before the client knows which broker or worker will serve it.
    pub fn input(job_id: &str, tenant_id: &str, bundle_id: &str) -> CoreResult<Self> {
        validate_id(job_id)?;
        validate_hex64(tenant_id)?;
        validate_member_name(bundle_id)?;
        let aad = encode_aad("tl.input-chunk/v4", &[job_id, tenant_id, bundle_id])?;
        let name = bundle_id.into();
        Ok(Self { name, aad })
    }
}

/// State shared by both directions: one key, a strictly increasing chunk index, and the running
/// ciphertext commitment that ends up in, or is checked against, a signed manifest.
struct ChunkStream {
    scope: ChunkScope,
    key: Zeroizing<[u8; 32]>,
    next: u64,
    bytes: u64,
    hasher: Sha256Ctx,
}

impl ChunkStream {
    fn new(scope: ChunkScope, key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            scope,
            key,
            next: 0,
            bytes: 0,
            hasher: Sha256Ctx::new(&SHA256),
        }
    }

    /// Derives the nonce and AAD for the chunk at `next`.
    fn nonce_and_aad(&self, is_final: bool) -> ([u8; 12], Vec<u8>) {
        let (name, index) = (self.scope.name.as_bytes(), self.next.to_be_bytes());
        let digest = sha256_parts(&[CHUNK_NONCE_DOMAIN, &*self.key, name, &[0], &index]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&digest[..12]);
        let aad = [&self.scope.aad[..], &index, &[is_final.into()]].concat();
        (nonce, aad)
    }

    /// Checks capacity before mutating state or sealing.
    fn can_absorb(&self, ct_len: usize) -> CoreResult<(u64, u64)> {
        let bytes = self
            .bytes
            .checked_add(ct_len as u64)
            .ok_or(STREAM.err("overflow"))?;
        let next = self.next.checked_add(1).ok_or(STREAM.err("overflow"))?;
        Ok((bytes, next))
    }

    /// Commits to one processed ciphertext chunk and moves to the next index.
    fn absorb(&mut self, ct: &[u8]) -> CoreResult<()> {
        let (bytes, next) = self.can_absorb(ct.len())?;
        self.bytes = bytes;
        self.next = next;
        self.hasher.update(ct);
        Ok(())
    }

    fn into_key_and_meta(self) -> (Zeroizing<[u8; 32]>, MemberCipherMeta) {
        let meta = MemberCipherMeta {
            ciphertext_sha256: hex_encode(self.hasher.finish().as_ref()),
            key_sha256: sha256_hex(&*self.key),
            chunk_count: self.next,
            total_ciphertext_bytes: self.bytes,
        };
        (self.key, meta)
    }
}

pub struct MemberSealer {
    stream: ChunkStream,
    done: bool,
}

impl MemberSealer {
    pub fn new(scope: ChunkScope) -> CoreResult<Self> {
        let stream = ChunkStream::new(scope, Zeroizing::new(random_bytes()?));
        let done = false;
        Ok(Self { stream, done })
    }

    pub fn seal_chunk(&mut self, pt: &[u8], is_final: bool) -> CoreResult<Vec<u8>> {
        STREAM.check(!self.done, "finalized")?;
        let ct_len = pt
            .len()
            .checked_add(AEAD_TAG_LEN)
            .ok_or(STREAM.err("overflow"))?;
        self.stream.can_absorb(ct_len)?;
        let (nonce, aad) = self.stream.nonce_and_aad(is_final);
        let ct = aead_seal(&self.stream.key, &nonce, &aad, pt)?;
        self.stream.absorb(&ct)?;
        self.done = is_final;
        Ok(ct)
    }

    pub fn finish(self) -> CoreResult<(Zeroizing<[u8; 32]>, MemberCipherMeta)> {
        STREAM.check(self.done, "missing final")?;
        Ok(self.stream.into_key_and_meta())
    }
}

/// Opens a stream against the commitment in a signed manifest.
pub struct MemberOpener {
    stream: ChunkStream,
    expected: MemberCipherMeta,
    failed: bool,
}

impl MemberOpener {
    pub fn new(
        scope: ChunkScope,
        key: Zeroizing<[u8; 32]>,
        expected: MemberCipherMeta,
    ) -> CoreResult<Self> {
        check_key_commitment(&key, &expected)?;
        let min_bytes = expected
            .chunk_count
            .checked_mul(AEAD_TAG_LEN as u64)
            .filter(|_| expected.chunk_count > 0)
            .ok_or(STREAM.err("bad meta"))?;
        STREAM.check(expected.total_ciphertext_bytes >= min_bytes, "bad meta")?;
        let stream = ChunkStream::new(scope, key);
        Ok(Self {
            stream,
            expected,
            failed: false,
        })
    }

    pub fn open_chunk(&mut self, ct: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
        if self.failed {
            return Err(STREAM.err("poisoned"));
        }
        let remaining = self.expected.chunk_count.saturating_sub(self.stream.next);
        if remaining == 0 {
            self.failed = true;
            return Err(STREAM.err("extra chunk"));
        }
        let next_bytes = self.stream.bytes.checked_add(ct.len() as u64);
        if !next_bytes.is_some_and(|n| n <= self.expected.total_ciphertext_bytes) {
            self.failed = true;
            return Err(STREAM.err("extra bytes"));
        }
        let (nonce, aad) = self.stream.nonce_and_aad(remaining == 1);
        let pt = match aead_open(&self.stream.key, &nonce, &aad, ct) {
            Ok(pt) => pt,
            Err(err) => {
                self.failed = true;
                return Err(err);
            }
        };
        if let Err(err) = self.stream.absorb(ct) {
            self.failed = true;
            return Err(err);
        }
        Ok(pt)
    }

    /// Plaintext stays provisional until this confirms the count, length and ciphertext hash.
    pub fn finish(self) -> CoreResult<()> {
        STREAM.check(!self.failed, "poisoned")?;
        let (_, actual) = self.stream.into_key_and_meta();
        STREAM.check(actual == self.expected, "manifest ciphertext mismatch")
    }
}

/// A key must match the signed `key_sha256` before it is ever used.
pub fn check_key_commitment(key: &[u8; 32], meta: &MemberCipherMeta) -> CoreResult<()> {
    let committed = ct_eq(sha256_hex(key), &meta.key_sha256);
    STREAM.check(committed, "key commitment mismatch")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(bundle: &str) -> ChunkScope {
        ChunkScope::input("job-1", &"ab".repeat(32), bundle).unwrap()
    }

    fn sealed(parts: &[&[u8]]) -> (Vec<Vec<u8>>, Zeroizing<[u8; 32]>, MemberCipherMeta) {
        let mut s = MemberSealer::new(scope("b1")).unwrap();
        let last = parts.len() - 1;
        let seal = |(i, p): (usize, &&[u8])| s.seal_chunk(p, i == last).unwrap();
        let chunks = parts.iter().enumerate().map(seal).collect();
        assert_eq!(s.seal_chunk(b"more", true), Err(STREAM.err("finalized")));
        let (key, meta) = s.finish().unwrap();
        (chunks, key, meta)
    }

    #[test]
    fn a_stream_opens_only_whole_in_order_and_under_its_own_name() {
        let (ct, key, meta) = sealed(&[b"part-0-", b"part-1-", b""]);
        let opener = |name: &str, meta: &MemberCipherMeta| {
            MemberOpener::new(scope(name), key.clone(), meta.clone()).unwrap()
        };
        let mut o = opener("b1", &meta);
        let mut out = Vec::new();
        for c in &ct {
            out.extend_from_slice(&o.open_chunk(c).unwrap());
        }
        assert_eq!(o.open_chunk(&ct[0]), Err(STREAM.err("extra chunk")));
        assert_eq!(o.finish().err(), Some(STREAM.err("poisoned")));
        assert_eq!(out, b"part-0-part-1-");

        assert!(opener("b1", &meta).open_chunk(&ct[1]).is_err(), "reordered");
        assert!(
            opener("b2", &meta).open_chunk(&ct[0]).is_err(),
            "other bundle"
        );
        assert!(opener("b1", &meta).finish().is_err(), "nothing opened");
        // A shortened commitment turns a middle chunk into the last one, which its AAD refuses.
        let short = MemberCipherMeta {
            chunk_count: 2,
            ..meta.clone()
        };
        let mut o = opener("b1", &short);
        o.open_chunk(&ct[0]).unwrap();
        assert!(o.open_chunk(&ct[1]).is_err(), "truncated");

        let wrong = Zeroizing::new([9; 32]);
        assert!(MemberOpener::new(scope("b1"), wrong, meta).is_err());
        let mut unfinished = MemberSealer::new(scope("b1")).unwrap();
        unfinished.seal_chunk(b"x", false).unwrap();
        assert_eq!(unfinished.finish().err(), Some(STREAM.err("missing final")));
    }

    /// The hash comes from an independent encoder; see the tests in `wire`.
    #[test]
    fn result_chunk_aad_matches_an_independent_encoder() {
        let (_, tenant) = crate::crypto::ed25519_from_seed(&[1; 32]).unwrap();
        let b = JobBinding {
            job_id: "job-1".into(),
            grant_id: "grant-1".into(),
            tenant_id: sha256_hex(&tenant),
            seq: 2,
            prev_manifest_hash: Some("44".repeat(32)),
            input_manifest_sha256: "33".repeat(32),
            broker_boot_id: "0a".repeat(32),
        };
        let digest = crate::testkit::digest;
        let scope = ChunkScope::result(&digest("aa"), &digest("bb"), &b, "graph.db").unwrap();
        let mut stream = ChunkStream::new(scope, Zeroizing::new([1; 32]));
        stream.next = 7;
        let (_, aad) = stream.nonce_and_aad(true);
        let want = "063ac089997c60b8d5dc20d8d8e6a228d23ace4053a11835bf1af13c1b611b78";
        assert_eq!(sha256_hex(&aad), want);
    }

    #[test]
    fn opener_refuses_zero_chunk_meta_and_extra_or_bad_bytes() {
        let key = Zeroizing::new([3u8; 32]);
        let zero_meta = MemberCipherMeta {
            ciphertext_sha256: sha256_hex(b""),
            key_sha256: sha256_hex(&*key),
            chunk_count: 0,
            total_ciphertext_bytes: 0,
        };
        assert_eq!(
            MemberOpener::new(scope("b1"), key.clone(), zero_meta).err(),
            Some(STREAM.err("bad meta"))
        );
        let (ct, real_key, real_meta) = sealed(&[b"hello"]);
        let mut o = MemberOpener::new(scope("b1"), real_key.clone(), real_meta.clone()).unwrap();
        let mut bad = ct[0].clone();
        bad[0] ^= 1;
        assert!(o.open_chunk(&bad).is_err());
        assert_eq!(o.open_chunk(&ct[0]).err(), Some(STREAM.err("poisoned")));
        assert_eq!(o.finish().err(), Some(STREAM.err("poisoned")));
        let mut o = MemberOpener::new(scope("b1"), real_key, real_meta).unwrap();
        let mut bigger = ct[0].clone();
        bigger.push(0);
        assert_eq!(o.open_chunk(&bigger).err(), Some(STREAM.err("extra bytes")));
        assert_eq!(o.finish().err(), Some(STREAM.err("poisoned")));
    }

    #[test]
    fn result_padding_buckets_and_validates_strictly() {
        assert_eq!(padded_result_len(0).unwrap(), RESULT_PAD_MIN_BUCKET);
        assert_eq!(padded_result_len(41).unwrap(), RESULT_PAD_MIN_BUCKET);
        assert_eq!(
            padded_result_len(RESULT_PAD_MIN_BUCKET - 16).unwrap(),
            RESULT_PAD_MIN_BUCKET
        );
        assert_eq!(
            padded_result_len(RESULT_PAD_MIN_BUCKET - 15).unwrap(),
            RESULT_PAD_MIN_BUCKET * 2
        );
        assert_eq!(padded_result_len(2 * 1024 * 1024).unwrap(), 4 * 1024 * 1024);

        for raw in [
            vec![],
            vec![0x42; 41],
            vec![0x5a; (RESULT_PAD_MIN_BUCKET - 16) as usize],
            vec![0x7c; (RESULT_PAD_MIN_BUCKET - 15) as usize],
            vec![0x11; 2 * 1024 * 1024],
        ] {
            let mut reader = PaddedResultReader::new(raw.as_slice(), raw.len() as u64).unwrap();
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            assert_eq!(
                out.len() as u64,
                padded_result_len(raw.len() as u64).unwrap()
            );
            assert_eq!(unpad_result_member(&out).unwrap(), raw.as_slice());
        }

        let mut short_reader = PaddedResultReader::new(b"hi".as_slice(), 10).unwrap();
        let mut sink = Vec::new();
        assert!(short_reader.read_to_end(&mut sink).is_err());

        // Grown input must fail with InvalidData("output_changed") even at exact bucket boundary.
        for (raw, claimed) in [
            (vec![0x11; 4], 3u64),
            (
                vec![0x22; (RESULT_PAD_MIN_BUCKET - RESULT_PAD_HEADER_BYTES + 1) as usize],
                RESULT_PAD_MIN_BUCKET - RESULT_PAD_HEADER_BYTES,
            ),
        ] {
            let mut grown_reader = PaddedResultReader::new(raw.as_slice(), claimed).unwrap();
            let mut sink = Vec::new();
            let err = grown_reader.read_to_end(&mut sink).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(err.to_string(), "output_changed");
        }

        let mut padded = Vec::new();
        PaddedResultReader::new(b"abc".as_slice(), 3)
            .unwrap()
            .read_to_end(&mut padded)
            .unwrap();
        let mut bad_magic = padded.clone();
        bad_magic[0] ^= 1;
        assert_eq!(
            unpad_result_member(&bad_magic).err(),
            Some(STREAM.err("bad pad magic"))
        );
        let mut nonzero = padded.clone();
        *nonzero.last_mut().unwrap() = 1;
        assert_eq!(
            unpad_result_member(&nonzero).err(),
            Some(STREAM.err("nonzero pad"))
        );
        assert_eq!(
            unpad_result_member(&padded[..padded.len() - 1]).err(),
            Some(STREAM.err("bad pad size"))
        );
        let mut extra = padded.clone();
        extra.push(0);
        assert_eq!(
            unpad_result_member(&extra).err(),
            Some(STREAM.err("bad pad bucket"))
        );
    }
}
