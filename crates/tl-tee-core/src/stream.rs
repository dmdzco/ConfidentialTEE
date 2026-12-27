//! Chunked AEAD streams: `MemberSealer` and `MemberOpener` seal and open one file as a sequence of
//! ChaCha20-Poly1305 chunks bound to what the file is, where each chunk sits and which is last.
//!
//! A sealer always makes its own key and owns the chunk index, so a nonce cannot repeat.

use ring::digest::{Context as Sha256Ctx, SHA256};
use zeroize::Zeroizing;

use crate::crypto::{aead_open, aead_seal, ct_eq, random_bytes, sha256_hex, sha256_parts};
use crate::wire::{encode_aad, validate_hex64, validate_id, JobBinding, MemberCipherMeta};
use crate::{hex_encode, CoreResult, Domain};

/// Plaintext size of every chunk but the last. Both sides of a stored file split it by this rule;
/// the AEAD itself takes any size.
pub const MEMBER_CHUNK_BYTES: usize = 1024 * 1024;

const CHUNK_NONCE_DOMAIN: &[u8] = b"tl-chunk-nonce-v4\x00";
const STREAM: Domain = Domain("stream");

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
        validate_id(member)?;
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
        validate_id(bundle_id)?;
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

    /// Commits to one processed ciphertext chunk and moves to the next index.
    fn absorb(&mut self, ct: &[u8]) -> CoreResult<()> {
        let bytes = self.bytes.checked_add(ct.len() as u64);
        self.bytes = bytes.ok_or(STREAM.err("overflow"))?;
        self.next = self.next.checked_add(1).ok_or(STREAM.err("overflow"))?;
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
}

impl MemberOpener {
    pub fn new(
        scope: ChunkScope,
        key: Zeroizing<[u8; 32]>,
        expected: MemberCipherMeta,
    ) -> CoreResult<Self> {
        check_key_commitment(&key, &expected)?;
        let stream = ChunkStream::new(scope, key);
        Ok(Self { stream, expected })
    }

    pub fn open_chunk(&mut self, ct: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
        let remaining = self.expected.chunk_count.saturating_sub(self.stream.next);
        STREAM.check(remaining > 0, "extra chunk")?;
        let (nonce, aad) = self.stream.nonce_and_aad(remaining == 1);
        let pt = aead_open(&self.stream.key, &nonce, &aad, ct)?;
        self.stream.absorb(ct)?;
        Ok(pt)
    }

    /// Plaintext stays provisional until this confirms the count, length and ciphertext hash.
    pub fn finish(self) -> CoreResult<()> {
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
        o.finish().unwrap();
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
}
