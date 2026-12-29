//! The C ABI over `tl-tee-core`: one call for every control-plane operation, and three for chunk
//! streams. `include/tl_ffi.h` is the contract.
//!
//! - Requests and answers are v4 binary messages. The caller owns every buffer, and no pointer
//!   outlives its call; input, output, and `out_written` must all be valid and mutually disjoint.
//!   An answer buffer that is too small is refused before anything changes.
//! - Rust makes every stream key and counts every chunk, so no AEAD nonce repeats.
//! - Cryptography runs outside the one lock. A stream that is out for a chunk leaves its slot marked
//!   busy, so nothing else can use, finish or bring back what was dropped meanwhile. A panic under
//!   the lock drops all nonces and streams, but their ids keep counting, so a stale one never means
//!   something new.

pub mod client_ops;

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, OnceLock};
use std::{mem, ptr, slice};

use tl_tee_core::attest::{BrokerEvidence, MAX_CLOCK_SKEW_SECS};
use tl_tee_core::crypto::{ed25519_from_seed, random_bytes, sha256_hex, AEAD_TAG_LEN};
use tl_tee_core::stream::{ChunkScope, MemberOpener, MemberSealer, MEMBER_CHUNK_BYTES};
use tl_tee_core::trust::TrustDocs;
use tl_tee_core::wire::{
    decode_message, encode_message, Codec, Fields, InputManifestV4, JobBinding, MemberCipherMeta,
    ParkGrantV4,
};
use tl_tee_core::{CoreError, CoreResult, Domain};
use zeroize::Zeroizing;

use client_ops::{ChainState, ParkedJob, ResultDocs, RevocationFloor};

pub const TL_OK: i32 = 0;
pub const TL_ERR_INVALID_ARG: i32 = -1;
pub const TL_ERR_CRYPTO: i32 = -2;
pub const TL_ERR_BUFFER_TOO_SMALL: i32 = -3;
pub const TL_ERR_HANDLE_NOT_FOUND: i32 = -4;
pub const TL_ERR_PANIC: i32 = -5;
pub const TL_ERR_TRUST: i32 = -6;
pub const TL_ERR_ATTEST: i32 = -7;
pub const TL_ERR_CAPACITY: i32 = -8;
pub const TL_ERR_NONCE: i32 = -9;
pub const TL_ERR_REVOKED: i32 = -10;

pub const TL_OP_NONCE_BEGIN: u32 = 1;
pub const TL_OP_VERIFY_TRUST: u32 = 2;
pub const TL_OP_SEAL_GRANT: u32 = 3;
pub const TL_OP_VERIFY_RESULT: u32 = 4;
pub const TL_OP_ADVANCE_CHAIN: u32 = 5;
pub const TL_OP_INPUT_MANIFEST: u32 = 6;
pub const TL_OP_SEALER_NEW: u32 = 7;
pub const TL_OP_OPENER_NEW: u32 = 8;
pub const TL_OP_SIGN_CANCEL: u32 = 9;
pub const TL_OP_VERIFY_ACK: u32 = 10;
pub const TL_OP_NONCE_DROP: u32 = 11;

pub const TL_CHUNK_SEAL: u32 = 0;
pub const TL_CHUNK_SEAL_LAST: u32 = 1;
pub const TL_CHUNK_OPEN: u32 = 2;

/// Room that every answer buffer must have. A broker takes no larger request either.
pub const TL_MAX_ANSWER_BYTES: usize = 256 * 1024;

const ARGUMENT: Domain = Domain("argument");
const BUFFER: Domain = Domain("buffer");
const HANDLE: Domain = Domain("handle");
const CAPACITY: Domain = Domain("capacity");
const NONCE: Domain = Domain("nonce");

const MAX_PENDING_NONCES: usize = 256;
const MAX_STREAMS: usize = 128;
const NONCE_TTL_SECS: i64 = 900;

type Answer = Zeroizing<Vec<u8>>;

enum Stream {
    Sealer(MemberSealer),
    Opener(MemberOpener),
}

/// Where a stream lives. While a chunk runs outside the lock its slot stays, marked busy. The box
/// keeps the stream's key in one place while the stream moves in and out.
enum Slot {
    Idle(Box<Stream>),
    Busy,
}

#[derive(Default)]
struct FfiState {
    /// The last id given to a nonce or a stream.
    last_id: u64,
    nonces: BTreeMap<u64, ([u8; 32], i64)>,
    streams: BTreeMap<u64, Slot>,
}

impl FfiState {
    fn next_id(&mut self) -> CoreResult<u64> {
        let next = self.last_id.checked_add(1);
        self.last_id = next.ok_or(CAPACITY.err("max"))?;
        Ok(self.last_id)
    }
}

static STATE: OnceLock<Mutex<FfiState>> = OnceLock::new();

fn with_state<T>(f: impl FnOnce(&mut FfiState) -> T) -> T {
    let lock = STATE.get_or_init(Mutex::default);
    let mut guard = lock.lock().unwrap_or_else(|poisoned| {
        lock.clear_poison();
        let mut st = poisoned.into_inner();
        // Drop everything a panic may have left half-updated, and go on counting.
        *st = FfiState {
            last_id: st.last_id,
            ..FfiState::default()
        };
        st
    });
    f(&mut guard)
}

/// Maps an error's domain to its ABI status.
fn status(e: &CoreError) -> i32 {
    match e.code {
        "argument" => TL_ERR_INVALID_ARG,
        "buffer" => TL_ERR_BUFFER_TOO_SMALL,
        "handle" => TL_ERR_HANDLE_NOT_FOUND,
        "trust" | "rekor" | "chain" => TL_ERR_TRUST,
        "attest" => TL_ERR_ATTEST,
        "capacity" => TL_ERR_CAPACITY,
        "nonce" => TL_ERR_NONCE,
        "revoked" => TL_ERR_REVOKED,
        _ => TL_ERR_CRYPTO,
    }
}

/// Runs an entrypoint body, keeping panics from unwinding into C.
fn guard(f: impl FnOnce() -> CoreResult<()>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => TL_OK,
        Ok(Err(e)) => status(&e),
        Err(_) => TL_ERR_PANIC,
    }
}

/// Refuses a buffer of `cap` bytes for `need`, and tells the caller how many there must be.
fn fits(need: usize, cap: usize, written: &mut usize) -> CoreResult<()> {
    *written = if need > cap { need } else { 0 };
    BUFFER.check(need <= cap, "too small")
}

/// Runs `f` on the input and copies its answer into `out[..cap]`. `*written` is the answer's
/// length, 0 after an error, or the length needed if the buffer is too small.
///
/// # Safety
/// `input` must be readable, `out` writable and `written` writable and aligned, each for its whole
/// length, and none may overlap another.
unsafe fn respond(
    input: (*const u8, usize),
    (out, cap): (*mut u8, usize),
    written: *mut usize,
    f: impl FnOnce(&[u8], &mut usize) -> CoreResult<Answer>,
) -> i32 {
    guard(|| {
        let written_ok = !written.is_null() && written.is_aligned();
        ARGUMENT.check(written_ok, "output pointer")?;
        // SAFETY: Non-null, aligned, and writable by contract. Any `usize` may be overwritten.
        let written = unsafe {
            written.write(0);
            &mut *written
        };
        ARGUMENT.check(cap == 0 || !out.is_null(), "output pointer")?;
        let (ptr, len) = input;
        let input_ok = len == 0 || (!ptr.is_null() && isize::try_from(len).is_ok());
        ARGUMENT.check(input_ok, "input pointer")?;
        let input = match len {
            0 => &[],
            // SAFETY: Non-null, `len <= isize::MAX`, and readable by contract.
            _ => unsafe { slice::from_raw_parts(ptr, len) },
        };
        let answer = f(input, written)?;
        fits(answer.len(), cap, written)?;
        if !answer.is_empty() {
            // SAFETY: `0 < len <= cap`, so `out` is writable; `answer` is Rust's own memory.
            unsafe { ptr::copy_nonoverlapping(answer.as_ptr(), out, answer.len()) };
        }
        *written = answer.len();
        Ok(())
    })
}

/// Runs one control-plane operation. The room for its answer is checked before it starts, so an
/// operation that spends a nonce or opens a stream always gets its answer out.
///
/// # Safety
/// `req[..len]` must be readable, `out[..cap]` writable, `written` writable and aligned, and none
/// may overlap another.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tl_call(
    op: u32,
    req: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    let run = |req: &[u8], written: &mut usize| {
        fits(TL_MAX_ANSWER_BYTES, cap, written)?;
        match op {
            TL_OP_NONCE_BEGIN => begin_nonce(decode_message(req)?),
            TL_OP_VERIFY_TRUST => verify_trust(req),
            TL_OP_SEAL_GRANT => seal_grant(decode_message(req)?, cap, written),
            TL_OP_VERIFY_RESULT => verify_result(decode_message(req)?),
            TL_OP_ADVANCE_CHAIN => advance_chain(req),
            TL_OP_INPUT_MANIFEST => input_manifest(decode_message(req)?),
            TL_OP_SEALER_NEW => new_sealer(req),
            TL_OP_OPENER_NEW => new_opener(req),
            TL_OP_SIGN_CANCEL => sign_cancel(req),
            TL_OP_VERIFY_ACK => verify_ack(req),
            TL_OP_NONCE_DROP => {
                drop_nonce(decode_message(req)?);
                Ok(Answer::default())
            }
            _ => Err(ARGUMENT.err("operation")),
        }
    };
    // SAFETY: Forwarded from this function's contract.
    unsafe { respond((req, len), (out, cap), written, run) }
}

/// Makes a nonce. In a full table, those that [`peek_nonce`] would not take now go first: they were made
/// by a clock that ran ahead, and they would fill the table until that far time comes. One it would
/// take stays, though it may expire a little later than this one.
fn begin_nonce(now: i64) -> CoreResult<Answer> {
    let expires = now.checked_add(NONCE_TTL_SECS);
    let expires = expires.ok_or(NONCE.err("overflow"))?;
    let nonce = random_bytes::<32>()?;
    let id = with_state(|st| {
        st.nonces.retain(|_, (_, e)| *e > now);
        if st.nonces.len() >= MAX_PENDING_NONCES {
            let latest = expires.saturating_add(MAX_CLOCK_SKEW_SECS);
            st.nonces.retain(|_, (_, e)| *e <= latest);
        }
        let room = st.nonces.len() < MAX_PENDING_NONCES;
        CAPACITY.check(room, "nonces full")?;
        let id = st.next_id()?;
        st.nonces.insert(id, (nonce, expires));
        Ok::<_, CoreError>(id)
    })?;
    encode_message(&(id, nonce))
}

fn verify_trust(raw: &[u8]) -> CoreResult<Answer> {
    let (now, (pin, docs)): (i64, (String, TrustDocs)) = decode_message(raw)?;
    let trust = docs.verify(&pin, now)?;
    let policy = trust.worker_policy.workload;
    let release = trust.broker_release.workload;
    let policy = (
        (policy.version, policy.sha256_hex),
        trust.policy_rekor_index,
    );
    let release = (
        (release.version, release.sha256_hex),
        trust.broker_rekor_index,
    );
    encode_message(&(policy, release))
}

/// Everything the caller decides about a grant. The rest of `grant` comes from the verified
/// challenge and the tenant's key.
#[derive(Default)]
struct SealRequest {
    now: i64,
    trust: (String, TrustDocs),
    revocations: RevocationFloor,
    nonce_id: u64,
    evidence: BrokerEvidence,
    tenant_seed: Zeroizing<[u8; 32]>,
    grant: ParkGrantV4,
}

impl Fields for SealRequest {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.now.fields(c)?;
        self.trust.fields(c)?;
        self.revocations.fields(c)?;
        self.nonce_id.fields(c)?;
        self.evidence.fields(c)?;
        self.tenant_seed.fields(c)?;
        let grant = &mut self.grant;
        let job = &mut grant.binding;
        job.job_id.fields(c)?;
        job.grant_id.fields(c)?;
        job.tenant_id.fields(c)?;
        job.seq.fields(c)?;
        job.prev_manifest_hash.fields(c)?;
        job.input_manifest_sha256.fields(c)?;
        grant.keys.fields(c)?;
        grant.allowed_worker_image_digests.fields(c)?;
        grant.allowed_worker_weights_hashes.fields(c)?;
        grant.not_after.fields(c)?;
        grant.max_instances.fields(c)
    }
}

/// Looks a live nonce up. It stays until [`spend_nonce`], which only one call can do. One that has
/// longer to live than any nonce gets came from a clock far ahead of `now`, and is not live. The
/// skew lets a clock that was just set back a little go on.
fn peek_nonce(id: u64, now: i64) -> CoreResult<[u8; 32]> {
    let nonce = with_state(|st| st.nonces.get(&id).copied());
    let latest = now.saturating_add(NONCE_TTL_SECS + MAX_CLOCK_SKEW_SECS);
    let nonce = nonce.filter(|(_, expires)| *expires > now && *expires <= latest);
    nonce.map(|(nonce, _)| nonce).ok_or(NONCE.err("bad nonce"))
}

fn spend_nonce(id: u64) -> CoreResult<()> {
    let spent = with_state(|st| st.nonces.remove(&id));
    NONCE.check(spent.is_some(), "bad nonce")
}

/// Forgets a nonce that no broker will answer any more. One that is not there is no error.
fn drop_nonce(id: u64) {
    with_state(|st| st.nonces.remove(&id));
}

/// Nothing that is revoked today gets a grant: not the images and weights it would allow, and not
/// a broker that runs a revoked image.
///
/// The nonce is spent by a broker that does not prove itself, and by a grant that is sealed and fits
/// the caller's buffer. Every other failure leaves it, so the same evidence can be tried again.
fn seal_grant(mut req: SealRequest, cap: usize, written: &mut usize) -> CoreResult<Answer> {
    let (tenant_kp, tenant_pub) = ed25519_from_seed(&req.tenant_seed)?;
    let trust = req.trust.1.verify(&req.trust.0, req.now)?;
    let images = &req.grant.allowed_worker_image_digests;
    let weights = &req.grant.allowed_worker_weights_hashes;
    req.revocations.check(images, weights)?;
    let nonce = peek_nonce(req.nonce_id, req.now)?;
    let (challenge, broker) = match req.evidence.verify(&trust, &nonce, req.now) {
        Ok(proved) => proved,
        Err(unproved) => {
            spend_nonce(req.nonce_id)?;
            return Err(unproved);
        }
    };
    let image = broker.image_digest;
    req.revocations.check(slice::from_ref(&image), &[])?;
    let signer = (challenge.broker_boot_id.clone(), challenge.sign_pub);
    req.grant.tenant_pub = tenant_pub;
    let (park, digest) = client_ops::seal_grant(&trust, challenge, req.grant, &tenant_kp, req.now)?;
    let body = encode_message(&park)?.to_vec();
    let policy = trust.worker_policy.workload.sha256_hex;
    let answer = encode_message(&((body, digest), (signer, (image, policy))))?;
    fits(answer.len(), cap, written)?;
    // Last, and only one call can do it: of two that race with one nonce, one gets no answer.
    spend_nonce(req.nonce_id)?;
    Ok(answer)
}

#[derive(Default)]
struct VerifyRequest {
    trust: (String, TrustDocs),
    revocations: RevocationFloor,
    job: ParkedJob,
    docs: ResultDocs,
    client_export_sk: Zeroizing<[u8; 32]>,
}

impl Fields for VerifyRequest {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.trust.fields(c)?;
        self.revocations.fields(c)?;
        self.job.fields(c)?;
        self.docs.fields(c)?;
        self.client_export_sk.fields(c)
    }
}

fn verify_result(req: VerifyRequest) -> CoreResult<Answer> {
    let trust = req.trust.1.verify_with_floors(
        &req.trust.0,
        req.trust.1.min_policy_version,
        req.trust.1.min_broker_release_version,
        req.job.park_time_unix,
    )?;
    let (docs, secret) = (&req.docs, &req.client_export_sk);
    let done = client_ops::verify_result(&trust, &req.job, &req.revocations, docs, secret)?;
    let manifest = done.manifest;
    let texts = vec![
        done.manifest_sha256_hex,
        manifest.image_digest,
        manifest.weights_hash,
        manifest.runtime_manifest_hash,
        done.receipt.instance_id,
    ];
    let mut metas = manifest.members;
    let members = done.member_keys.into_iter().filter_map(|(name, key)| {
        let meta = metas.remove(&name)?;
        Some((name, (meta, key)))
    });
    encode_message(&(texts, members.collect::<BTreeMap<_, _>>()))
}

fn sign_cancel(raw: &[u8]) -> CoreResult<Answer> {
    type Grant = (String, (String, (String, String)));
    let (seed, grant): (Zeroizing<[u8; 32]>, Grant) = decode_message(raw)?;
    let (job, (tenant, (boot, digest))) = grant;
    encode_message(&client_ops::sign_cancel(
        &seed, &job, &tenant, &boot, &digest,
    )?)
}

fn verify_ack(raw: &[u8]) -> CoreResult<Answer> {
    type Expected = (JobBinding, (String, i64));
    let (signer, (expected, ack)): (([u8; 32], String), (Expected, Vec<u8>)) = decode_message(raw)?;
    let ((sign_pub, schema), (job, (digest, not_after))) = (signer, expected);
    let ack = client_ops::verify_ack(&sign_pub, &schema, &job, &digest, not_after, &ack)?;
    let counts = (ack.instances_served, ack.max_instances);
    encode_message(&(ack.status.to_string(), counts))
}

fn advance_chain(raw: &[u8]) -> CoreResult<Answer> {
    type Link = (u64, Option<String>);
    let (last, (new, hash)): (Link, (Link, String)) = decode_message(raw)?;
    let mut chain = ChainState {
        last_seq: last.0,
        last_manifest_hash: last.1,
    };
    chain.advance(new.0, new.1.as_deref(), &hash)?;
    encode_message(&(chain.last_seq, chain.last_manifest_hash))
}

/// Builds the input manifest from what each sealer returned, in any order, and hashes it: the
/// caller never writes a byte that the grant commits to.
fn input_manifest(entries: Vec<(String, MemberCipherMeta)>) -> CoreResult<Answer> {
    let count = entries.len();
    let bundles = BTreeMap::from_iter(entries);
    ARGUMENT.check(bundles.len() == count, "bundle named twice")?;
    let manifest = encode_message(&InputManifestV4 { bundles })?.to_vec();
    let digest = sha256_hex(&manifest);
    encode_message(&(manifest, digest))
}

fn add_stream(stream: Stream) -> CoreResult<Answer> {
    let id = with_state(|st| {
        CAPACITY.check(st.streams.len() < MAX_STREAMS, "streams full")?;
        let id = st.next_id()?;
        st.streams.insert(id, Slot::Idle(Box::new(stream)));
        Ok::<_, CoreError>(id)
    })?;
    encode_message(&id)
}

fn new_sealer(raw: &[u8]) -> CoreResult<Answer> {
    let (job, (tenant, bundle)): (String, (String, String)) = decode_message(raw)?;
    let scope = ChunkScope::input(&job, &tenant, &bundle)?;
    add_stream(Stream::Sealer(MemberSealer::new(scope)?))
}

fn new_opener(raw: &[u8]) -> CoreResult<Answer> {
    type Member = (String, (MemberCipherMeta, Zeroizing<[u8; 32]>));
    let (job, member): ((JobBinding, (String, String)), Member) = decode_message(raw)?;
    let ((job, (image, weights)), (name, (meta, key))) = (job, member);
    let scope = ChunkScope::result(&image, &weights, &job, &name)?;
    add_stream(Stream::Opener(MemberOpener::new(scope, key, meta)?))
}

/// A stream that is out for one chunk. Unless it is put back, as after a panic that may have left it
/// half-updated, its slot goes with it: sealing on with an uncertain chunk index could repeat an
/// AEAD nonce.
struct Held {
    id: u64,
    stream: Option<Box<Stream>>,
}

impl Held {
    fn take(id: u64) -> CoreResult<Self> {
        let slot = with_state(|st| {
            let slot = st.streams.get_mut(&id)?;
            Some(mem::replace(slot, Slot::Busy))
        });
        match slot {
            Some(Slot::Idle(stream)) => Ok(Self {
                id,
                stream: Some(stream),
            }),
            Some(Slot::Busy) => Err(HANDLE.err("busy")),
            None => Err(HANDLE.err("missing")),
        }
    }

    /// Makes the stream usable again, unless it was dropped meanwhile. Ids are never reused, so a
    /// slot that is still there is this stream's own.
    fn put_back(mut self) {
        let stream = self.stream.take();
        let dropped = with_state(|st| match (st.streams.get_mut(&self.id), stream) {
            (Some(slot), Some(stream)) => {
                *slot = Slot::Idle(stream);
                None
            }
            (_, stream) => stream,
        });
        drop(dropped);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.stream.is_some() {
            with_state(|st| st.streams.remove(&self.id));
        }
    }
}

/// Ends an idle stream's id. One that is out for a chunk stays as it is.
fn end_stream(id: u64) -> CoreResult<Box<Stream>> {
    with_state(|st| match st.streams.remove(&id) {
        Some(Slot::Idle(stream)) => Ok(stream),
        Some(Slot::Busy) => {
            st.streams.insert(id, Slot::Busy);
            Err(HANDLE.err("busy"))
        }
        None => Err(HANDLE.err("missing")),
    })
}

impl Stream {
    /// The exact size of the output, if `mode` is for this kind of stream and the input may be a
    /// chunk. The kernel splits a stored bundle by size, so only the last chunk may be short.
    fn output_len(&self, mode: u32, input: usize) -> CoreResult<usize> {
        match (self, mode) {
            (Self::Sealer(_), TL_CHUNK_SEAL | TL_CHUNK_SEAL_LAST) => {
                let last = mode == TL_CHUNK_SEAL_LAST && input <= MEMBER_CHUNK_BYTES;
                ARGUMENT.check(last || input == MEMBER_CHUNK_BYTES, "chunk size")?;
                Ok(input + AEAD_TAG_LEN)
            }
            (Self::Opener(_), TL_CHUNK_OPEN) => {
                let size_ok = input <= MEMBER_CHUNK_BYTES + AEAD_TAG_LEN;
                ARGUMENT.check(size_ok, "chunk size")?;
                let len = input.checked_sub(AEAD_TAG_LEN);
                len.ok_or(Domain("crypto").err("short ciphertext"))
            }
            _ => Err(HANDLE.err("other kind of stream")),
        }
    }

    fn process(&mut self, mode: u32, input: &[u8]) -> CoreResult<Answer> {
        match self {
            Self::Sealer(s) => {
                let ct = s.seal_chunk(input, mode == TL_CHUNK_SEAL_LAST)?;
                Ok(Zeroizing::new(ct))
            }
            Self::Opener(s) => s.open_chunk(input),
        }
    }
}

/// Runs one chunk through a stream, outside the lock. A refused call leaves the stream as it was.
///
/// # Safety
/// `input[..len]` must be readable, `out[..cap]` writable, `written` writable and aligned, and none
/// may overlap another.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tl_stream_chunk(
    stream: u64,
    mode: u32,
    input: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    let run = |input: &[u8], written: &mut usize| {
        let mut held = Held::take(stream)?;
        let answer = held.stream.as_mut().map(|s| {
            fits(s.output_len(mode, input.len())?, cap, written)?;
            s.process(mode, input)
        });
        held.put_back();
        answer.unwrap_or(Err(HANDLE.err("missing")))
    };
    // SAFETY: Forwarded from this function's contract.
    unsafe { respond((input, len), (out, cap), written, run) }
}

/// Finishes a stream and ends its id. A sealer answers with its key and what it sealed; an opener
/// has no answer, and only success makes its plaintext final.
///
/// # Safety
/// `out[..cap]` must be writable, `written` writable and aligned, and neither may overlap the other.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tl_stream_finish(
    stream: u64,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    let run = |_: &[u8], written: &mut usize| {
        fits(TL_MAX_ANSWER_BYTES, cap, written)?;
        match *end_stream(stream)? {
            Stream::Sealer(s) => encode_message(&s.finish()?),
            Stream::Opener(s) => s.finish().map(|()| Answer::default()),
        }
    };
    // SAFETY: Forwarded from this function's contract; there is no input.
    unsafe { respond((ptr::null(), 0), (out, cap), written, run) }
}

/// Drops a stream. One that is out for a chunk ends when that chunk does.
#[unsafe(no_mangle)]
pub extern "C" fn tl_stream_drop(stream: u64) -> i32 {
    guard(|| {
        let slot = with_state(|st| st.streams.remove(&stream));
        slot.map(drop).ok_or(HANDLE.err("missing"))
    })
}

#[cfg(test)]
#[path = "../../tl-enclave-kernel/src/json_out.rs"]
mod json_out;
#[cfg(test)]
#[path = "../../tl-tee-core/tests/testkit/mod.rs"]
mod testkit;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{broker_image, bundle_keys, digest, other_worker_image, set};
    use crate::testkit::{claims, text, weights, worker_image, worker_policy, World};
    use crate::testkit::{JsonOut, INSTANCE, NOW};
    use ring::signature::Ed25519KeyPair;
    use std::sync::{MutexGuard, PoisonError};
    use tl_tee_core::attest::AttestationRole;
    use tl_tee_core::crypto::{ed25519_sign, hpke_seal, HpkeKey};
    use tl_tee_core::json::JsonValue;
    use tl_tee_core::wire::{
        broker_boot_eat_nonces, cancel_signing_input, encode_aad, signing_input, BrokerChallengeV4,
        Document, KeyBundle, ParkRequest, ReleaseReceiptV4, ResultManifestV4, WorkerClaim,
        CANCEL_ACK_V4, HPKE_INFO_PARK_V4, HPKE_INFO_RESULT_V4, MAX_BUNDLES, PARK_ACK_V4,
    };

    /// The FFI state is process-wide: tests that fill, poison or count it must not overlap.
    fn exclusive_state() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        let guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        with_state(|st| {
            st.nonces.clear();
            st.streams.clear();
        });
        guard
    }

    fn call_raw(op: u32, req: &[u8], cap: usize) -> (i32, usize, Vec<u8>) {
        let (mut out, mut n) = (vec![0; cap], usize::MAX);
        let rc = unsafe { tl_call(op, req.as_ptr(), req.len(), out.as_mut_ptr(), cap, &mut n) };
        (rc, n, out)
    }

    /// Runs an operation and reads its answer, or returns the status and proves that nothing was
    /// reported as written.
    fn call<T: Fields + Default>(op: u32, req: &(impl Fields + Clone)) -> Result<T, i32> {
        let req = encode_message(req).unwrap();
        match call_raw(op, &req, TL_MAX_ANSWER_BYTES) {
            (TL_OK, n, out) => Ok(decode_message(&out[..n]).unwrap()),
            (rc, n, _) => {
                assert_eq!(n, 0);
                Err(rc)
            }
        }
    }

    fn begin(now: i64) -> Result<(u64, [u8; 32]), i32> {
        call(TL_OP_NONCE_BEGIN, &now)
    }

    fn open_sealer() -> Result<u64, i32> {
        let (job, tenant) = ("job-1".to_string(), "ab".repeat(32));
        call(TL_OP_SEALER_NEW, &(job, (tenant, "bundle-1".to_string())))
    }

    /// Runs one chunk with room for `out`.
    fn chunk(h: u64, mode: u32, input: &[u8], out: &mut [u8]) -> (i32, usize) {
        let (mut n, cap) = (99, out.len());
        let dst = match cap {
            0 => ptr::null_mut(),
            _ => out.as_mut_ptr(),
        };
        let rc = unsafe { tl_stream_chunk(h, mode, input.as_ptr(), input.len(), dst, cap, &mut n) };
        (rc, n)
    }

    fn finish(h: u64) -> (i32, Vec<u8>) {
        let (mut out, mut n) = (vec![0; TL_MAX_ANSWER_BYTES], usize::MAX);
        let rc = unsafe { tl_stream_finish(h, out.as_mut_ptr(), out.len(), &mut n) };
        out.truncate(n);
        (rc, out)
    }

    fn poison_state() {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let rc = guard(|| with_state(|_| panic!("poison the FFI state")));
        std::panic::set_hook(hook);
        assert_eq!(rc, TL_ERR_PANIC);
        assert!(STATE.get().unwrap().is_poisoned());
    }

    #[test]
    fn poison_recovery_clears_state_but_never_reuses_an_id() {
        let _serial = exclusive_state();
        let (nonce, _) = begin(NOW).unwrap();
        let stream = open_sealer().unwrap();
        poison_state();

        // Everything created before the panic is gone, and says so rather than misbehaving.
        assert_eq!(tl_stream_drop(stream), TL_ERR_HANDLE_NOT_FOUND);
        assert!(!STATE.get().unwrap().is_poisoned());
        assert!(peek_nonce(nonce, NOW).is_err());

        // New ids continue past every old one, so a stale one cannot mean a new object.
        assert!(begin(NOW).unwrap().0 > stream);
        let newer = open_sealer().unwrap();
        assert!(newer > stream + 1);
        assert_eq!(tl_stream_drop(stream), TL_ERR_HANDLE_NOT_FOUND);
        assert_eq!(tl_stream_drop(newer), TL_OK);
    }

    #[test]
    fn full_tables_refuse_until_there_is_room() {
        let _serial = exclusive_state();
        let (first, _) = begin(NOW).unwrap();
        for _ in 1..MAX_PENDING_NONCES {
            begin(NOW).unwrap();
        }
        assert_eq!(begin(NOW), Err(TL_ERR_CAPACITY));
        assert_eq!(begin(NOW + NONCE_TTL_SECS - 1), Err(TL_ERR_CAPACITY));
        assert!(spend_nonce(first).is_ok() && spend_nonce(first).is_err());
        begin(NOW).unwrap();
        assert_eq!(begin(NOW), Err(TL_ERR_CAPACITY));
        // Expired nonces make room again.
        begin(NOW + NONCE_TTL_SECS).unwrap();
        assert_eq!(with_state(|st| st.nonces.len()), 1);

        let streams = [(); MAX_STREAMS].map(|()| open_sealer().unwrap());
        assert_eq!(open_sealer(), Err(TL_ERR_CAPACITY));
        assert_eq!(tl_stream_drop(streams[0]), TL_OK);
        open_sealer().unwrap();
    }

    /// FFI-03: each `/attest` that failed left its nonce for 15 minutes, and after 256 no job could start.
    #[test]
    fn attempts_that_end_without_a_broker_leave_no_nonce_when_they_drop_it() {
        let _serial = exclusive_state();
        let drop_one = |id: u64| {
            let raw = encode_message(&id).unwrap();
            let (rc, n, _) = call_raw(TL_OP_NONCE_DROP, &raw, TL_MAX_ANSWER_BYTES);
            assert_eq!((rc, n), (TL_OK, 0));
        };
        let (kept, nonce) = begin(NOW).unwrap();
        for _ in 0..=MAX_PENDING_NONCES {
            let (id, _) = begin(NOW).unwrap();
            drop_one(id);
            drop_one(id);
            assert!(peek_nonce(id, NOW).is_err() && spend_nonce(id).is_err());
        }
        // One that never was is no error either, and nothing takes another call's nonce away.
        for id in [0, i64::MAX.unsigned_abs(), kept + 100_000] {
            drop_one(id);
        }
        assert_eq!(peek_nonce(kept, NOW), Ok(nonce));
        assert_eq!(with_state(|st| st.nonces.len()), 1);

        let id = encode_message(&kept).unwrap();
        let longer = [&id[..], b"\0"].concat();
        for raw in [&b""[..], &id[..id.len() - 1], &longer] {
            let (rc, n, _) = call_raw(TL_OP_NONCE_DROP, raw, TL_MAX_ANSWER_BYTES);
            assert_eq!((rc, n), (TL_ERR_CRYPTO, 0));
        }
        assert_eq!(peek_nonce(kept, NOW), Ok(nonce));
    }

    /// Found by fuzzing: a clock that once ran far ahead left 256 nonces that no later call could use
    /// or clear, and no grant could be sealed until the process ended.
    #[test]
    fn nonces_from_a_clock_far_ahead_do_not_block_the_table() {
        let _serial = exclusive_state();
        let ahead = NOW + 10_000_000;
        let far = [(); MAX_PENDING_NONCES].map(|()| begin(ahead).unwrap().0);
        assert_eq!(begin(ahead), Err(TL_ERR_CAPACITY));
        // They are of no use now, though they are not expired either.
        assert!(far.iter().all(|id| peek_nonce(*id, NOW).is_err()));
        assert!(peek_nonce(far[0], ahead).is_ok());

        let (id, nonce) = begin(NOW).unwrap();
        assert_eq!(peek_nonce(id, NOW), Ok(nonce));
        assert_eq!(with_state(|st| st.nonces.len()), 1);
        // The limit itself still holds: 256 live nonces of one time, and no more.
        for _ in 1..MAX_PENDING_NONCES {
            begin(NOW).unwrap();
        }
        assert_eq!(begin(NOW), Err(TL_ERR_CAPACITY));
        assert_eq!(peek_nonce(id, NOW), Ok(nonce), "a refusal evicts nothing");

        // A clock set back by no more than the usual skew keeps its nonces.
        let back = NOW - MAX_CLOCK_SKEW_SECS;
        assert_eq!(peek_nonce(id, back), Ok(nonce));
        assert!(peek_nonce(id, back - 1).is_err());
        assert!(peek_nonce(id, NOW + NONCE_TTL_SECS).is_err());
    }

    /// A1-L5: another thread's clock can be a second ahead, or the clock can be set back a little. That
    /// used to drop every live nonce as soon as the table was full.
    #[test]
    fn a_full_table_drops_no_nonce_that_is_still_live() {
        let exclusive = exclusive_state();
        let live = [(); MAX_PENDING_NONCES].map(|()| begin(NOW).unwrap());
        for back in [1, 2, MAX_CLOCK_SKEW_SECS] {
            assert_eq!(begin(NOW - back), Err(TL_ERR_CAPACITY), "{back} s back");
        }
        for (id, nonce) in live {
            assert_eq!(peek_nonce(id, NOW - 1), Ok(nonce));
        }

        // Past the skew they are of no use now, and make room.
        drop(exclusive);
        let _serial = exclusive_state();
        let ahead = NOW + MAX_CLOCK_SKEW_SECS + 10;
        for _ in 0..MAX_PENDING_NONCES {
            begin(ahead).unwrap();
        }
        let (id, nonce) = begin(NOW).unwrap();
        assert_eq!(peek_nonce(id, NOW), Ok(nonce));
        assert_eq!(with_state(|st| st.nonces.len()), 1);
    }

    /// The answer's real size is checked too, before the nonce goes. `tl_call` asks for so much room
    /// that only a direct call gets there.
    #[test]
    fn a_grant_that_does_not_fit_or_is_refused_spends_no_nonce() {
        let _serial = exclusive_state();
        let (id, nonce) = begin(NOW).unwrap();
        let job = Job::new(nonce);
        let request = || decode_message(&encode_message(&job.seal(id, |_| ())).unwrap()).unwrap();
        let mut need = 0;
        let refused = seal_grant(request(), 100, &mut need);
        assert_eq!(refused.err(), Some(BUFFER.err("too small")));
        assert!(need > 100 && peek_nonce(id, NOW).is_ok());

        // Within the signed policy, but longer than any grant may be.
        for change in [
            (|t| t.images = vec![worker_image(); 65]) as fn(&mut Terms),
            |t| t.weights = vec![weights(); 65],
            |t| t.not_after = NOW + 3601,
            |t| t.job.tenant_id = "0c".repeat(32),
        ] {
            let refused = job.sealed(&job.seal(id, change));
            assert_eq!(refused.err(), Some(TL_ERR_CRYPTO));
            assert!(peek_nonce(id, NOW).is_ok());
        }

        let mut written = 0;
        let answer = seal_grant(request(), need, &mut written).unwrap();
        assert_eq!((answer.len(), written), (need, 0));
        assert_eq!(job.sealed(&job.seal(id, |_| ())).err(), Some(TL_ERR_NONCE));
    }

    /// Cut D: with no answer kept behind a handle, a buffer that cannot take the answer must be
    /// refused before the operation has any effect.
    #[test]
    fn a_short_answer_buffer_is_refused_before_anything_changes() {
        let _serial = exclusive_state();
        let short = TL_MAX_ANSWER_BYTES - 1;
        let refused = (TL_ERR_BUFFER_TOO_SMALL, TL_MAX_ANSWER_BYTES);
        let (id, nonce) = begin(NOW).unwrap();
        let job = Job::new(nonce);
        let stream = open_sealer().unwrap();
        let ids = with_state(|st| st.last_id);

        let seal = job.seal(id, |_| ());
        let raw = encode_message(&seal).unwrap();
        for op in [
            TL_OP_NONCE_BEGIN,
            TL_OP_SEAL_GRANT,
            TL_OP_SEALER_NEW,
            TL_OP_OPENER_NEW,
        ] {
            let (rc, n, _) = call_raw(op, &raw, short);
            assert_eq!((rc, n), refused, "{op}");
        }
        let this = encode_message(&id).unwrap();
        let (rc, n, _) = call_raw(TL_OP_NONCE_DROP, &this, short);
        assert_eq!((rc, n), refused);
        let mut n = 0;
        let mut out = vec![0; short];
        let rc = unsafe { tl_stream_finish(stream, out.as_mut_ptr(), short, &mut n) };
        assert_eq!((rc, n), refused);
        let state = with_state(|st| (st.last_id, st.nonces.len(), st.streams.len()));
        assert_eq!(state, (ids, 1, 1));
        assert!(job.sealed(&seal).is_ok(), "the nonce was still unspent");
    }

    #[test]
    fn pointers_operations_and_versions_are_checked() {
        let _serial = exclusive_state();
        let (mut out, mut n) = (vec![0u8; TL_MAX_ANSWER_BYTES], 7usize);
        let (dst, cap) = (out.as_mut_ptr(), TL_MAX_ANSWER_BYTES);
        let bad = TL_ERR_INVALID_ARG;
        unsafe {
            let op = TL_OP_NONCE_BEGIN;
            assert_eq!(tl_call(op, ptr::null(), 9, dst, cap, &mut n), bad);
            assert_eq!(n, 0);
            assert_eq!(tl_call(op, dst, usize::MAX, dst, cap, &mut n), bad);
            assert_eq!(tl_call(op, dst, 0, ptr::null_mut(), cap, &mut n), bad);
            assert_eq!(tl_call(op, dst, 0, dst, cap, ptr::null_mut()), bad);
            let mut words = [0usize; 2];
            let odd = words.as_mut_ptr().cast::<u8>().add(1).cast::<usize>();
            assert_eq!(tl_call(op, dst, 0, dst, cap, odd), bad);
            assert_eq!(tl_call(op, ptr::null(), 0, dst, cap, &mut n), TL_ERR_CRYPTO);
        }
        assert_eq!(call::<u64>(0, &NOW), Err(bad));
        assert_eq!(call::<u64>(12, &NOW), Err(bad));
        assert_eq!(begin(i64::MAX), Err(TL_ERR_NONCE));
        let mut old = encode_message(&NOW).unwrap();
        old[0] = 3;
        let (rc, n, _) = call_raw(TL_OP_NONCE_BEGIN, &old, cap);
        assert_eq!((rc, n), (TL_ERR_CRYPTO, 0));
    }

    #[test]
    fn chunk_errors_leave_the_stream_usable_and_kinds_separate() {
        let _serial = exclusive_state();
        let h = open_sealer().unwrap();
        let last = TL_CHUNK_SEAL_LAST;
        let mut ct = [0; 5 + AEAD_TAG_LEN];
        // A short buffer reports the size needed and does not consume the chunk index.
        let short = chunk(h, last, b"hello", &mut ct[..20]);
        assert_eq!(short, (TL_ERR_BUFFER_TOO_SMALL, 21));
        // A sealer does not open, there is no fourth mode, and asking does not destroy the stream.
        let missing = (TL_ERR_HANDLE_NOT_FOUND, 0);
        assert_eq!(chunk(h, TL_CHUNK_OPEN, &[0; 21], &mut ct), missing);
        assert_eq!(chunk(h, 3, b"hello", &mut ct), missing);
        assert_eq!(chunk(h, last, b"hello", &mut ct), (TL_OK, 21));
        let after = chunk(h, last, b"hello", &mut ct);
        assert_eq!(after, (TL_ERR_CRYPTO, 0), "after the final chunk");
        assert_eq!(finish(h).0, TL_OK);
        assert_eq!(finish(h).0, TL_ERR_HANDLE_NOT_FOUND);
        assert_eq!(tl_stream_drop(h), TL_ERR_HANDLE_NOT_FOUND);
    }

    /// The slot of a stream that is out for a chunk. Before it was marked, a drop in that moment
    /// found nothing to drop, and the chunk then brought the stream back with its key.
    #[test]
    fn a_stream_dropped_during_a_chunk_does_not_come_back() {
        let _serial = exclusive_state();
        let missing = (TL_ERR_HANDLE_NOT_FOUND, 0);
        let mut ct = [0; 1 + AEAD_TAG_LEN];
        let mut last = |h| chunk(h, TL_CHUNK_SEAL_LAST, b"x", &mut ct);

        // Another chunk and a finish are refused and change nothing.
        let h = open_sealer().unwrap();
        let held = Held::take(h).unwrap();
        assert_eq!(last(h), missing);
        assert_eq!(finish(h), (TL_ERR_HANDLE_NOT_FOUND, vec![]));
        held.put_back();
        assert_eq!(last(h), (TL_OK, 17));
        assert_eq!(finish(h).0, TL_OK);

        // A drop counts at once, and for good.
        let h = open_sealer().unwrap();
        let held = Held::take(h).unwrap();
        assert_eq!(tl_stream_drop(h), TL_OK);
        assert_eq!(tl_stream_drop(h), TL_ERR_HANDLE_NOT_FOUND);
        held.put_back();
        assert_eq!(last(h), missing);
        assert_eq!(finish(h).0, TL_ERR_HANDLE_NOT_FOUND);

        // So does a panic elsewhere that clears the state meanwhile.
        let h = open_sealer().unwrap();
        let held = Held::take(h).unwrap();
        poison_state();
        held.put_back();
        assert_eq!(last(h), missing);

        // A chunk that panics takes its stream along: how far it got is not known.
        let h = open_sealer().unwrap();
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let rc = guard(|| {
            let _held = Held::take(h)?;
            panic!("in the middle of a chunk")
        });
        std::panic::set_hook(hook);
        assert_eq!(rc, TL_ERR_PANIC);
        assert_eq!(last(h), missing);
        assert!(with_state(|st| st.streams.is_empty()));
    }

    #[test]
    fn a_drop_or_finish_that_races_with_chunks_ends_the_stream() {
        let _serial = exclusive_state();
        let data = vec![b'm'; MEMBER_CHUNK_BYTES];
        for round in 0..20 {
            let h = open_sealer().unwrap();
            let started = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    let mut out = vec![0; MEMBER_CHUNK_BYTES + AEAD_TAG_LEN];
                    started.wait();
                    while chunk(h, TL_CHUNK_SEAL, &data, &mut out).0 == TL_OK {}
                });
                started.wait();
                if round % 2 == 0 {
                    assert_eq!(tl_stream_drop(h), TL_OK);
                } else {
                    // Refused while a chunk runs; between two chunks it ends the stream, which is
                    // not whole. Were it never idle for this thread, the drop would end it.
                    let ended = (0..1000).any(|_| finish(h).0 == TL_ERR_CRYPTO);
                    assert!(ended || tl_stream_drop(h) == TL_OK);
                }
            });
            assert_eq!(tl_stream_drop(h), TL_ERR_HANDLE_NOT_FOUND);
            assert!(with_state(|st| st.streams.is_empty()));
        }
    }

    #[test]
    fn only_the_last_chunk_may_be_short_and_none_may_be_long() {
        let _serial = exclusive_state();
        let data = vec![b'm'; MEMBER_CHUNK_BYTES + 1];
        let mut out = vec![0; MEMBER_CHUNK_BYTES + 1 + AEAD_TAG_LEN];
        let full = (TL_OK, MEMBER_CHUNK_BYTES + AEAD_TAG_LEN);
        let refused = (TL_ERR_INVALID_ARG, 0);
        for last in [0, 1, MEMBER_CHUNK_BYTES] {
            let h = open_sealer().unwrap();
            for len in [0, 1, MEMBER_CHUNK_BYTES - 1, MEMBER_CHUNK_BYTES + 1] {
                assert_eq!(chunk(h, TL_CHUNK_SEAL, &data[..len], &mut out), refused);
            }
            assert_eq!(chunk(h, TL_CHUNK_SEAL_LAST, &data, &mut out), refused);
            let first = &data[..MEMBER_CHUNK_BYTES];
            assert_eq!(chunk(h, TL_CHUNK_SEAL, first, &mut out), full);
            let sealed = chunk(h, TL_CHUNK_SEAL_LAST, &data[..last], &mut out);
            assert_eq!(sealed, (TL_OK, last + AEAD_TAG_LEN));
            // The refused chunks took no index: two were sealed.
            let (rc, raw) = finish(h);
            let (_, meta): ([u8; 32], MemberCipherMeta) = decode_message(&raw).unwrap();
            assert_eq!((rc, meta.chunk_count), (TL_OK, 2));
        }
    }

    /// One job from challenge to collected result, with the broker's and worker's sides played
    /// by their real keys.
    struct Job {
        world: World,
        broker: Ed25519KeyPair,
        challenge: BrokerChallengeV4,
        challenge_secret: [u8; 32],
        binding: JobBinding,
        evidence: BrokerEvidence,
    }

    const EXPORT_SECRET: [u8; 32] = [30; 32];
    const TENANT_SEED: [u8; 32] = [20; 32];

    /// What the tests change in a request to seal a grant.
    struct Terms {
        job: JobBinding,
        images: Vec<String>,
        weights: Vec<String>,
        not_after: i64,
        bundles: usize,
        revoked: Revoked,
    }

    type Revoked = (Vec<String>, Vec<String>);
    type Trust = (String, TrustDocs);
    /// The fields of a request, in the order the header gives. Written out here a second time, so a
    /// change to the order in [`SealRequest`] or [`VerifyRequest`] shows.
    type SealFields = (
        ((i64, Trust), (Revoked, u64)),
        ((BrokerEvidence, [u8; 32]), (JobTerms, (KeyBundle, Limits))),
    );
    type JobTerms = ((String, (String, String)), ((u64, Option<String>), String));
    type Limits = (Revoked, (i64, u64));
    type Lists = (Vec<String>, Vec<String>);
    /// Its key, its image and the worker policy it serves.
    type Broker = ([u8; 32], (String, String));
    type ParkedFields = ((Broker, JobBinding), ((String, i64), (Lists, (i64, i64))));
    type DocFields = ((Vec<u8>, String), (Vec<u8>, Vec<u8>));
    type VerifyFields = ((Trust, Revoked), (ParkedFields, (DocFields, [u8; 32])));

    type Sealed = ((Vec<u8>, String), (String, Broker));
    type Collected = (Vec<String>, BTreeMap<String, (MemberCipherMeta, [u8; 32])>);

    impl Job {
        fn new(client_nonce: [u8; 32]) -> Self {
            let world = World::new();
            let policy = world.verify().worker_policy.workload;
            let (broker, sign_pub) = ed25519_from_seed(&[10; 32]).unwrap();
            let (_, tenant_pub) = ed25519_from_seed(&TENANT_SEED).unwrap();
            let (boot, challenge_secret) = ("0b".repeat(32), [11; 32]);
            let challenge = BrokerChallengeV4 {
                challenge_id: "chal-1".into(),
                client_nonce,
                eph_x25519_pub: HpkeKey::from_secret(&challenge_secret).public(),
                broker_boot_id: boot.clone(),
                sign_pub,
                policy_sha256: policy.sha256_hex.clone(),
                policy_version: policy.version,
                max_grant_ttl_seconds: 3600,
                issued_at: NOW,
                expires_at: NOW + 300,
            };
            let nonces = broker_boot_eat_nonces(&boot, &sign_pub, &policy.sha256_hex).unwrap();
            let evidence = BrokerEvidence {
                jwt: world.broker_jwt(NOW - 5, &nonces),
                challenge: challenge.sign_and_encode(&broker).unwrap().to_vec(),
            };
            let binding = JobBinding {
                job_id: "job-1".into(),
                grant_id: "grant-1".into(),
                tenant_id: sha256_hex(&tenant_pub),
                seq: 1,
                prev_manifest_hash: None,
                input_manifest_sha256: "11".repeat(32),
                broker_boot_id: boot,
            };
            Self {
                world,
                broker,
                challenge,
                challenge_secret,
                binding,
                evidence,
            }
        }

        fn trust(&self) -> Trust {
            (self.world.roots_sha256.clone(), self.world.docs.clone())
        }

        fn seal(&self, nonce_id: u64, change: impl Fn(&mut Terms)) -> SealFields {
            let mut t = Terms {
                job: self.binding.clone(),
                images: vec![worker_image()],
                weights: vec![weights()],
                not_after: NOW + 3600,
                bundles: 1,
                revoked: Revoked::default(),
            };
            change(&mut t);
            let names: Vec<String> = (0..t.bundles).map(|i| format!("b{i}")).collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let keys = KeyBundle {
                bundle_keys: bundle_keys(&names),
                client_export_pubkey: HpkeKey::from_secret(&EXPORT_SECRET).public(),
            };
            let terms = (
                (t.job.job_id, (t.job.grant_id, t.job.tenant_id)),
                (
                    (t.job.seq, t.job.prev_manifest_hash),
                    t.job.input_manifest_sha256,
                ),
            );
            let limits = ((t.images, t.weights), (t.not_after, 2));
            (
                ((NOW, self.trust()), (t.revoked, nonce_id)),
                (
                    (self.evidence.clone(), TENANT_SEED),
                    (terms, (keys, limits)),
                ),
            )
        }

        fn sealed(&self, request: &SealFields) -> Result<Sealed, i32> {
            call(TL_OP_SEAL_GRANT, request)
        }

        fn receipt(&self, grant_digest: &str) -> (ReleaseReceiptV4, String) {
            let (_, ed25519_pub) = ed25519_from_seed(&[40; 32]).unwrap();
            let worker = WorkerClaim {
                x25519_pub: HpkeKey::from_secret(&[41; 32]).public(),
                ed25519_pub,
                weights_hash: weights(),
                runtime_manifest_hash: "99".repeat(32),
            };
            let nonces = worker.eat_nonces(&[55; 32], &self.binding.broker_boot_id, "job-1");
            let jwt = self.world.worker_jwt(INSTANCE, NOW + 55, &nonces.unwrap());
            let receipt = ReleaseReceiptV4 {
                binding: self.binding.clone(),
                grant_digest: grant_digest.into(),
                instance_id: INSTANCE.into(),
                worker_image_digest: worker_image(),
                worker,
                worker_jwt_sha256: sha256_hex(jwt.as_bytes()),
                broker_nonce: [55; 32],
                verified_at_unix: NOW + 60,
            };
            (receipt, jwt)
        }

        /// The collection request for a finished job whose members have the keys `keys`.
        fn collect(&self, grant_digest: &str, keys: &[(&str, [u8; 32])]) -> VerifyFields {
            let (receipt, jwt) = self.receipt(grant_digest);
            let member = MemberCipherMeta {
                ciphertext_sha256: "88".repeat(32),
                key_sha256: sha256_hex(&[7; 32]),
                chunk_count: 1,
                total_ciphertext_bytes: 16,
            };
            let manifest = ResultManifestV4 {
                binding: self.binding.clone(),
                image_digest: worker_image(),
                weights_hash: weights(),
                runtime_manifest_hash: receipt.worker.runtime_manifest_hash.clone(),
                members: MEMBERS.map(|m| (m.to_string(), member.clone())).into(),
            };
            let (worker, _) = ed25519_from_seed(&[40; 32]).unwrap();
            let raw = manifest.sign_and_encode(&worker).unwrap().to_vec();
            let export = HpkeKey::from_secret(&EXPORT_SECRET).public();
            let keys = keys.iter().map(|(name, key)| (name.to_string(), *key));
            let keys = encode_message(&keys.collect::<BTreeMap<_, _>>()).unwrap();
            let aad = sha256_hex(&raw);
            let wrapped = hpke_seal(&export, HPKE_INFO_RESULT_V4, aad.as_bytes(), &keys);
            let receipt = receipt.sign_and_encode(&self.broker).unwrap().to_vec();
            let allowed = (vec![worker_image()], vec![weights()]);
            let times = (NOW, NOW + 86_400 * 10);
            let job = (
                (
                    (
                        self.challenge.sign_pub,
                        (broker_image(), self.challenge.policy_sha256.clone()),
                    ),
                    self.binding.clone(),
                ),
                ((grant_digest.into(), NOW + 3600), (allowed, times)),
            );
            let docs = ((receipt, jwt), (raw, wrapped.unwrap()));
            (
                (self.trust(), Revoked::default()),
                (job, (docs, EXPORT_SECRET)),
            )
        }
    }

    /// S4: these names differ only in ways that a JSON key strategy would fold together.
    const MEMBERS: [&str; 3] = ["aB", "a_b", "graph_updates.json"];
    const MEMBER_KEYS: [(&str, [u8; 32]); 3] = [
        (MEMBERS[0], [7; 32]),
        (MEMBERS[1], [7; 32]),
        (MEMBERS[2], [7; 32]),
    ];

    #[test]
    fn trust_and_grants_need_the_pinned_roots_and_a_fresh_nonce() {
        let _serial = exclusive_state();
        let (id, nonce) = begin(NOW).unwrap();
        let job = Job::new(nonce);
        type Release = ((u64, String), u64);
        let verify = |trust| call::<(Release, Release)>(TL_OP_VERIFY_TRUST, &(NOW, trust));
        let verified = job.world.verify();
        let (policy, release) = verify(job.trust()).unwrap();
        let want = verified.worker_policy.workload.sha256_hex;
        assert_eq!(policy, ((5, want.clone()), verified.policy_rekor_index));
        assert_eq!(release.0 .0, 2);
        let wrong_pin = ("00".repeat(32), job.world.docs.clone());
        assert_eq!(verify(wrong_pin).err(), Some(TL_ERR_TRUST));

        // A request that does not parse leaves the nonce unspent; a sealed grant spends it.
        let seal = job.seal(id, |_| ());
        let raw = encode_message(&seal).unwrap();
        let longer = [&raw[..], b"\0"].concat();
        for raw in [&raw[..raw.len() - 1], &longer] {
            let (rc, n, _) = call_raw(TL_OP_SEAL_GRANT, raw, TL_MAX_ANSWER_BYTES);
            assert_eq!((rc, n), (TL_ERR_CRYPTO, 0));
        }
        let ((park, digest), (boot, (sign_pub, (image, policy)))) = job.sealed(&seal).unwrap();
        assert_eq!(job.sealed(&seal).err(), Some(TL_ERR_NONCE));

        // What Swift posts to the broker opens there, and names the broker that was verified (S12).
        let park: ParkRequest = decode_message(&park).unwrap();
        let aad = park.aad(&boot, &job.challenge.policy_sha256).unwrap();
        let key = HpkeKey::from_secret(&job.challenge_secret);
        let raw = key.open(&park.sealed_grant, HPKE_INFO_PARK_V4, &aad);
        let raw = raw.unwrap();
        let grant = ParkGrantV4::open_self_signed(&raw, |g| &g.tenant_pub).unwrap();
        assert_eq!(
            (grant.binding, sha256_hex(&raw)),
            (job.binding.clone(), digest)
        );
        assert_eq!(grant.challenge_id, "chal-1");
        let broker = (&job.binding.broker_boot_id, &job.challenge.sign_pub);
        assert_eq!((&boot, &sign_pub), broker);
        assert_eq!(image, broker_image(), "as its token says");
        assert_eq!(policy, want);
        assert_eq!(policy, grant.approved_worker_policy_sha256);

        // A challenge answered for another nonce is refused, and that spends this one.
        let (other, _) = begin(NOW).unwrap();
        let replay = job.seal(other, |_| ());
        assert_eq!(job.sealed(&replay).err(), Some(TL_ERR_ATTEST));
        assert_eq!(job.sealed(&replay).err(), Some(TL_ERR_NONCE));
        let (rc, late) = (TL_ERR_NONCE, job.seal(u64::MAX, |_| ()));
        assert_eq!(job.sealed(&late).err(), Some(rc));
    }

    #[test]
    fn a_grant_may_not_exceed_the_signed_policy() {
        let _serial = exclusive_state();
        let refuse = |change: fn(&mut Terms)| {
            let (id, nonce) = begin(NOW).unwrap();
            let job = Job::new(nonce);
            job.sealed(&job.seal(id, change)).err()
        };
        assert_eq!(refuse(|_| ()), None);
        assert_eq!(refuse(|t| t.bundles = MAX_BUNDLES), None);
        let changes: [fn(&mut Terms); 8] = [
            |t| t.not_after = NOW + 3601,
            |t| t.not_after = NOW,
            |t| t.images = vec![digest("ee")],
            |t| t.weights = vec![digest("ee")],
            |t| t.images.clear(),
            |t| t.job.tenant_id = "0c".repeat(32),
            |t| t.job.job_id = ".hidden".into(),
            |t| t.job.seq = 2,
        ];
        for change in changes {
            assert_eq!(refuse(change), Some(TL_ERR_CRYPTO));
        }
    }

    /// S1: before this, revocations were only looked at when a result came back, after the keys had
    /// been parked and the inputs decrypted.
    #[test]
    fn nothing_revoked_gets_a_grant_and_refusing_one_spends_no_nonce() {
        let _serial = exclusive_state();
        let (id, nonce) = begin(NOW).unwrap();
        let job = Job::new(nonce);
        let bare = weights().replace("sha256:", "");
        let lists: [(Revoked, &str); 4] = [
            ((vec![broker_image()], vec![]), "the broker's own image"),
            ((vec![digest("ee"), worker_image()], vec![]), "worker image"),
            ((vec![], vec![weights()]), "weights"),
            ((vec![], vec![bare]), "weights without the prefix"),
        ];
        for (revoked, what) in lists {
            let req = job.seal(id, |t| t.revoked = revoked.clone());
            assert_eq!(job.sealed(&req).err(), Some(TL_ERR_REVOKED), "{what}");
            assert!(peek_nonce(id, NOW).is_ok(), "{what} spent the nonce");
        }
        // One revoked image among those allowed is enough.
        let both = job.seal(id, |t| {
            t.images = vec![worker_image(), other_worker_image()];
            t.revoked.0 = vec![other_worker_image()];
        });
        assert_eq!(job.sealed(&both).err(), Some(TL_ERR_REVOKED));

        // A broker that does not prove itself is not a revocation, whatever image it claims.
        let mut forged = job.seal(id, |t| t.revoked.0 = vec![broker_image()]);
        forged.1 .0 .0.jwt.push('A');
        let unrelated = job.seal(id, |t| t.revoked = (vec![digest("ee")], vec![digest("ee")]));
        assert!(job.sealed(&unrelated).is_ok());
        let (id, nonce) = begin(NOW).unwrap();
        forged.0 .1 .1 = id;
        assert!(job
            .sealed(&forged)
            .err()
            .is_some_and(|rc| rc != TL_ERR_REVOKED));
        assert_ne!(nonce, job.challenge.client_nonce);
    }

    #[test]
    fn collection_reports_what_ran_and_applies_todays_revocations() {
        let _serial = exclusive_state();
        let job = Job::new([0x44; 32]);
        let grant = "55".repeat(32);
        let req = job.collect(&grant, &MEMBER_KEYS);
        let verify = |req: &VerifyFields| call::<Collected>(TL_OP_VERIFY_RESULT, req);
        let (texts, members) = verify(&req).unwrap();
        let hash = sha256_hex(&req.1 .1 .0 .1 .0);
        let runtime = "99".repeat(32);
        let want = [&hash, &worker_image(), &weights(), &runtime, INSTANCE];
        assert_eq!(texts, want);
        assert_eq!(members.keys().collect::<Vec<_>>(), MEMBERS);
        assert!(members.values().all(|(_, key)| *key == [7; 32]));

        // N1: the two spellings of a weights hash are the same weights.
        let bare = weights().replace("sha256:", "");
        for revoked in [
            (vec![digest("ee"), worker_image()], vec![]),
            (vec![], vec![digest("ee"), weights()]),
            (vec![], vec![bare]),
        ] {
            let mut req = req.clone();
            req.0 .1 = revoked;
            assert_eq!(verify(&req).err(), Some(TL_ERR_REVOKED));
        }
        let mut other = req.clone();
        other.0 .1 = (vec![digest("ee")], vec![digest("ee")]);
        assert!(verify(&other).is_ok());
        for junk in [
            (vec!["latest".into()], vec![]),
            (vec![], vec!["latest".into()]),
        ] {
            other.0 .1 = junk;
            assert_eq!(verify(&other).err(), Some(TL_ERR_CRYPTO));
        }

        // Keys that are not the committed ones, not all of them, or one too many.
        let mut wrong = MEMBER_KEYS;
        wrong[1].1 = [9; 32];
        let more = [&MEMBER_KEYS[..], &[("extra", [7; 32])]].concat();
        for keys in [&wrong[..], &MEMBER_KEYS[..2], &more] {
            let forged = job.collect(&grant, keys);
            assert_eq!(verify(&forged).err(), Some(TL_ERR_CRYPTO));
        }
        // A receipt for another grant, one made too late, and one collected after a month.
        type Change = fn(&mut VerifyFields);
        let changes: [(Change, i32); 4] = [
            (|r| r.1 .0 .1 .0 .0 = "56".repeat(32), TL_ERR_CRYPTO),
            (|r| r.1 .0 .1 .0 .1 = NOW - 1, TL_ERR_CRYPTO),
            (|r| r.1 .0 .1 .1 .1 .1 = NOW + 86_400 * 31, TL_ERR_ATTEST),
            (|r| r.1 .1 .0 .0 .0[40] ^= 1, TL_ERR_CRYPTO),
        ];
        for (change, want) in changes {
            let mut req = req.clone();
            change(&mut req);
            assert_eq!(verify(&req).err(), Some(want));
        }
    }

    /// FFI-02: a clock that was set back by a second between park and collection made the result look as if
    /// it had been collected before it was parked.
    #[test]
    fn a_clock_set_back_by_no_more_than_the_skew_strands_no_result() {
        let _serial = exclusive_state();
        let job = Job::new([0x44; 32]);
        let req = job.collect(&"55".repeat(32), &MEMBER_KEYS);
        for (back, want) in [
            (0, None),
            (1, None),
            (60, None),
            (61, Some(TL_ERR_ATTEST)),
            (86_400, Some(TL_ERR_ATTEST)),
        ] {
            let mut req = req.clone();
            req.1 .0 .1 .1 .1 .1 = NOW - back;
            let verified = call::<Collected>(TL_OP_VERIFY_RESULT, &req);
            assert_eq!(verified.err(), want, "{back} s back");
        }
    }

    /// The broker held this job's keys. Its image can be revoked after the park, as the worker's can.
    #[test]
    fn a_broker_image_revoked_after_the_park_stops_collection() {
        let _serial = exclusive_state();
        let job = Job::new([0x44; 32]);
        let grant = "55".repeat(32);
        let verify = |req: &VerifyFields| call::<Collected>(TL_OP_VERIFY_RESULT, req).err();
        let mut req = job.collect(&grant, &MEMBER_KEYS);
        assert_eq!(verify(&req), None);
        req.0 .1 = (vec![digest("ee"), broker_image()], vec![]);
        assert_eq!(verify(&req), Some(TL_ERR_REVOKED));
        // Only ever about this job: a receipt for another one is a mismatch first.
        let mut other = req.clone();
        other.1 .0 .1 .0 .0 = "56".repeat(32);
        assert_eq!(verify(&other), Some(TL_ERR_CRYPTO));
        // A record that does not name the image cannot be checked, so it is refused.
        for unknown in ["", "sha256:", "latest"] {
            req.0 .1 = Revoked::default();
            req.1 .0 .0 .0 .1 .0 = unknown.into();
            assert_eq!(verify(&req), Some(TL_ERR_CRYPTO), "{unknown}");
        }
    }

    /// CARB-05: the relay could answer a collection with another policy that the root keys had signed
    /// and that had not expired, and so change what the worker's token is held to.
    #[test]
    fn a_result_is_judged_by_the_policy_of_its_grant() {
        let _serial = exclusive_state();
        let mut job = Job::new([0x44; 32]);
        let grant = "55".repeat(32);
        let verify = |req: &VerifyFields| call::<Collected>(TL_OP_VERIFY_RESULT, req).err();
        let sound = job.collect(&grant, &MEMBER_KEYS);
        assert_eq!(verify(&sound), None);

        let looser =
            |version| worker_policy(version).val("allowed_zone_prefixes", text(&["us-", "eu-"]));
        for policy in [looser(5), looser(6), worker_policy(6)] {
            let published = job.world.publish_policy(&policy);
            job.world.docs.policy = published.envelope;
            job.world.docs.policy_rekor = published.rekor;
            // By itself it is as good as the first: signed by both roots, logged and not expired.
            let other = job.world.verify().worker_policy.workload.sha256_hex;
            assert_ne!(other, job.challenge.policy_sha256);
            let mut req = sound.clone();
            req.0 .0 = job.trust();
            assert_eq!(verify(&req), Some(TL_ERR_TRUST));
            // Nor can the record be of another policy than the documents.
            req.1 .0 .0 .0 .1 .1 = other;
            assert_eq!(verify(&req), None, "it is only the pin that differs");
            req.0 .0 = sound.0 .0.clone();
            assert_eq!(verify(&req), Some(TL_ERR_TRUST));
        }
        // A record without the hash, or with another spelling of it, is refused.
        let pin = &job.challenge.policy_sha256;
        for bad in ["", &pin[1..], &pin.to_uppercase(), &format!("sha256:{pin}")] {
            let mut req = sound.clone();
            req.1 .0 .0 .0 .1 .1 = bad.into();
            assert_eq!(verify(&req), Some(TL_ERR_CRYPTO), "{bad}");
        }
    }

    type AckFields = (([u8; 32], String), ((JobBinding, (String, i64)), Vec<u8>));
    type AckAnswer = (String, (u64, u64));

    #[test]
    fn a_cancel_is_signed_for_one_grant_by_the_tenant_it_belongs_to() {
        let _serial = exclusive_state();
        let (tenant, tenant_pub) = ed25519_from_seed(&TENANT_SEED).unwrap();
        let (id, boot, grant) = (sha256_hex(&tenant_pub), "0b".repeat(32), "55".repeat(32));
        let sign = |seed: [u8; 32], job: &str, tenant: &str, grant: &str| {
            let of = (tenant.to_string(), (boot.clone(), grant.to_string()));
            let req = (seed, (job.to_string(), of));
            call::<([u8; 32], [u8; 32])>(TL_OP_SIGN_CANCEL, &req)
        };
        let sig = sign(TENANT_SEED, "job-1", &id, &grant).unwrap();
        let message = cancel_signing_input("job-1", &id, &boot, &grant).unwrap();
        let want = ed25519_sign(&tenant, &message);
        assert_eq!([sig.0, sig.1].concat(), want);

        let bad = Some(TL_ERR_CRYPTO);
        assert_eq!(sign([21; 32], "job-1", &id, &grant).err(), bad, "key");
        assert_eq!(sign(TENANT_SEED, "../job", &id, &grant).err(), bad);
        assert_eq!(sign(TENANT_SEED, "job-1", &id, "55").err(), bad);
    }

    #[test]
    fn an_acknowledgement_counts_only_for_the_grant_and_boot_it_names() {
        let _serial = exclusive_state();
        let job = Job::new([0x44; 32]);
        let (grant, not_after) = ("55".repeat(32), NOW + 3600);
        let sign_as = |kp: &Ed25519KeyPair, texts: &[&str]| {
            let body = encode_aad(texts[0], &texts[1..]).unwrap();
            let sig = ed25519_sign(kp, &signing_input(texts[0], &body));
            [&body[..], &sig[..]].concat()
        };
        let sign = |texts: &[&str]| sign_as(&job.broker, texts);
        let request = |schema: &str, ack: Vec<u8>| -> AckFields {
            let of = (job.binding.clone(), (grant.clone(), not_after));
            ((job.challenge.sign_pub, schema.into()), (of, ack))
        };
        let verify = |req: &AckFields| call::<AckAnswer>(TL_OP_VERIFY_ACK, req);
        let (boot, until) = (&job.binding.broker_boot_id, not_after.to_string());
        let parked = [PARK_ACK_V4, boot, "grant-1", "job-1", &grant, &until];
        let cancelled = [CANCEL_ACK_V4, boot, "grant-1", "job-1", &grant, "1", "2"];
        let bad = Err(TL_ERR_CRYPTO);

        let answer = verify(&request(PARK_ACK_V4, sign(&parked)));
        assert_eq!(answer, Ok(("parked".into(), (0, 0))));
        let answer = verify(&request(CANCEL_ACK_V4, sign(&cancelled)));
        assert_eq!(answer, Ok(("cancelled".into(), (1, 2))));

        // Every text counts, even in an answer that this very broker signed.
        for (schema, texts) in [(PARK_ACK_V4, &parked[..]), (CANCEL_ACK_V4, &cancelled)] {
            for i in 0..texts.len() {
                let mut changed = texts.to_vec();
                changed[i] = "9";
                assert_eq!(
                    verify(&request(schema, sign(&changed))),
                    bad,
                    "{schema} {i}"
                );
            }
            let longer = [texts, &["1"]].concat();
            for texts in [&texts[..texts.len() - 1], &longer] {
                assert_eq!(verify(&request(schema, sign(texts))), bad);
            }
            // No other key, no changed byte, no cut.
            let (stranger, _) = ed25519_from_seed(&[9; 32]).unwrap();
            let forged = request(schema, sign_as(&stranger, texts));
            assert_eq!(verify(&forged), bad);
            let raw = sign(texts);
            for i in 0..raw.len() {
                let mut raw = raw.clone();
                raw[i] ^= 1;
                assert_eq!(verify(&request(schema, raw)), bad, "{schema} byte {i}");
            }
            for len in [0, 63, 64, raw.len() - 1] {
                assert_eq!(verify(&request(schema, raw[..len].to_vec())), bad);
            }
        }
        // One kind of answer is not the other, and there is no third.
        assert_eq!(verify(&request(CANCEL_ACK_V4, sign(&parked))), bad);
        assert_eq!(verify(&request(PARK_ACK_V4, sign(&cancelled))), bad);
        let other = request("tl.other-ack/v4", sign(&parked));
        assert_eq!(verify(&other), Err(TL_ERR_INVALID_ARG));

        // The counts must make sense, and be written in one way only.
        for (served, max, ok) in [
            ("0", "1", true),
            ("2", "2", true),
            ("3", "2", false),
            ("0", "0", false),
            ("01", "2", false),
            ("+1", "2", false),
            ("", "2", false),
            ("1", "18446744073709551616", false),
        ] {
            let mut texts = cancelled;
            (texts[5], texts[6]) = (served, max);
            let answer = verify(&request(CANCEL_ACK_V4, sign(&texts)));
            assert_eq!(answer.is_ok(), ok, "{served} of {max}");
        }
    }

    #[test]
    fn another_jobs_revoked_receipt_is_a_mismatch_and_not_a_revocation() {
        let _serial = exclusive_state();
        let job = Job::new([0x44; 32]);
        let grant = "55".repeat(32);
        let mut req = job.collect(&grant, &MEMBER_KEYS);
        req.0 .1 .0 = vec![worker_image(), other_worker_image()];
        let verify = |req: &VerifyFields| call::<Collected>(TL_OP_VERIFY_RESULT, req).err();
        assert_eq!(verify(&req), Some(TL_ERR_REVOKED), "this job's own receipt");

        type Change = fn(&mut ReleaseReceiptV4);
        let changes: [Change; 6] = [
            |r| r.binding.job_id = "job-2".into(),
            |r| r.binding.grant_id = "grant-2".into(),
            |r| r.binding.tenant_id = "0c".repeat(32),
            |r| r.binding.input_manifest_sha256 = "0c".repeat(32),
            |r| r.binding.broker_boot_id = "0c".repeat(32),
            |r| r.grant_digest = "56".repeat(32),
        ];
        for change in changes {
            for image in [worker_image(), other_worker_image()] {
                let (mut other, _) = job.receipt(&grant);
                other.worker_image_digest = image;
                change(&mut other);
                // Really signed by the same broker, as a relay that serves both jobs would have it.
                let other = other.sign_and_encode(&job.broker).unwrap();
                req.1 .1 .0 .0 .0 = other.to_vec();
                assert_eq!(verify(&req), Some(TL_ERR_CRYPTO));
            }
        }
    }

    #[test]
    fn a_revoked_broker_image_is_found_in_its_token_not_in_its_words() {
        let _serial = exclusive_state();
        let (id, nonce) = begin(NOW).unwrap();
        let mut job = Job::new(nonce);
        // The release allows one broker image only, so a token for another is not evidence at all.
        let (boot, sign_pub) = (&job.challenge.broker_boot_id, &job.challenge.sign_pub);
        let nonces = broker_boot_eat_nonces(boot, sign_pub, &job.challenge.policy_sha256).unwrap();
        let mut other = claims(AttestationRole::Broker, "5550001", NOW - 5, &nonces);
        let path = "submods.container.image_digest";
        set(&mut other, path, JsonValue::str(&digest("b2")));
        job.evidence.jwt = job.world.jwt(&other);
        let req = job.seal(id, |t| t.revoked.0 = vec![digest("b2")]);
        assert_eq!(job.sealed(&req).err(), Some(TL_ERR_ATTEST));
    }

    /// S5: the bytes that the grant commits to are made here, whatever order the caller has.
    #[test]
    fn the_input_manifest_is_canonical_in_any_order_and_names_each_bundle_once() {
        let _serial = exclusive_state();
        let meta = |byte: &str| MemberCipherMeta {
            ciphertext_sha256: byte.repeat(32),
            key_sha256: "99".repeat(32),
            chunk_count: 1,
            total_ciphertext_bytes: 16,
        };
        let entry = |(name, byte): (&str, &str)| (name.to_string(), meta(byte));
        let make = |entries: Vec<(String, MemberCipherMeta)>| {
            call::<(Vec<u8>, String)>(TL_OP_INPUT_MANIFEST, &entries)
        };
        let sorted = [("aB", "01"), ("a_b", "02"), ("graph_updates.json", "03")];
        let (raw, digest) = make(sorted.map(entry).into()).unwrap();
        let bundles = BTreeMap::from(sorted.map(entry));
        assert_eq!(raw, *encode_message(&InputManifestV4 { bundles }).unwrap());
        assert_eq!(digest, sha256_hex(&raw));
        let mixed = [sorted[2], sorted[0], sorted[1]];
        assert_eq!(make(mixed.map(entry).into()), Ok((raw, digest)));

        let twice = [sorted[0], sorted[0]];
        assert_eq!(make(twice.map(entry).into()), Err(TL_ERR_INVALID_ARG));
        assert_eq!(make(vec![]), Err(TL_ERR_CRYPTO));
        assert_eq!(make(vec![entry(("../b", "01"))]), Err(TL_ERR_CRYPTO));
        let many = (0..=MAX_BUNDLES).map(|i| (format!("b{i}"), meta("01")));
        assert_eq!(make(many.collect()), Err(TL_ERR_CRYPTO));
    }

    #[test]
    fn the_result_chain_only_moves_forward_by_one() {
        let _serial = exclusive_state();
        type Link = (u64, Option<String>);
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let step = |last: (u64, Option<&String>), new: (u64, Option<&String>)| {
            let link = |(seq, hash): (u64, Option<&String>)| (seq, hash.cloned());
            let req = (link(last), (link(new), b.clone()));
            call::<Link>(TL_OP_ADVANCE_CHAIN, &req)
        };
        assert_eq!(step((0, None), (1, None)), Ok((1, Some(b.clone()))));
        let next = step((1, Some(&a)), (2, Some(&a)));
        assert_eq!(next, Ok((2, Some(b.clone()))));
        let max = i64::MAX.cast_unsigned();
        let next = step((max - 1, Some(&a)), (max, Some(&a)));
        assert_eq!(next, Ok((max, Some(b.clone()))));
        for (last, new, what) in [
            ((1, Some(&a)), (1, None), "replayed"),
            ((1, Some(&a)), (3, Some(&a)), "skipped"),
            ((1, Some(&a)), (2, Some(&b)), "forked"),
            ((5, None), (6, None), "inconsistent state"),
            (
                (max, Some(&a)),
                (max + 1, Some(&a)),
                "past what clients store",
            ),
            ((u64::MAX, Some(&a)), (0, Some(&a)), "wrapped"),
        ] {
            assert_eq!(step(last, new), Err(TL_ERR_TRUST), "{what}");
        }
    }

    #[test]
    fn an_opener_reads_what_a_worker_sealed() {
        let _serial = exclusive_state();
        let job = Job::new([0x44; 32]);
        let (image, weights) = (worker_image(), weights());
        let scope = ChunkScope::result(&image, &weights, &job.binding, "graph.db").unwrap();
        let mut sealer = MemberSealer::new(scope).unwrap();
        let body = sealer.seal_chunk(b"part-0", false).unwrap();
        let empty_end = sealer.seal_chunk(b"", true).unwrap();
        let sealed = sealer.finish().unwrap();
        let open_as = |name: &str| {
            let of = (job.binding.clone(), (image.clone(), weights.clone()));
            let member = (name.to_string(), (sealed.1.clone(), sealed.0.clone()));
            call::<u64>(TL_OP_OPENER_NEW, &(of, member)).unwrap()
        };
        let (h, mode) = (open_as("graph.db"), TL_CHUNK_OPEN);
        let mut pt = [0; 6];
        let short = chunk(h, mode, &body, &mut []);
        assert_eq!(short, (TL_ERR_BUFFER_TOO_SMALL, 6));
        assert_eq!(chunk(h, mode, &body[..15], &mut pt), (TL_ERR_CRYPTO, 0));
        let sealing = chunk(h, TL_CHUNK_SEAL_LAST, b"x", &mut [0; 17]);
        assert_eq!(sealing, (TL_ERR_HANDLE_NOT_FOUND, 0));
        assert_eq!(chunk(h, mode, &body, &mut pt), (TL_OK, 6));
        assert_eq!(&pt, b"part-0");
        // N2: a chunk with no plaintext needs no buffer, so asking for its size consumes it.
        assert_eq!(chunk(h, mode, &empty_end, &mut []), (TL_OK, 0));
        assert_eq!(finish(h), (TL_OK, vec![]));

        // A changed chunk does not open, nor does one of another member, and a stream that is not
        // whole does not finish.
        let mut bad = body.clone();
        bad[0] ^= 1;
        for (name, ct) in [("graph.db", &bad), ("graph_db", &body)] {
            let h = open_as(name);
            assert_eq!(chunk(h, mode, ct, &mut pt), (TL_ERR_CRYPTO, 0));
            assert_eq!(finish(h), (TL_ERR_CRYPTO, vec![]));
        }
    }

    #[test]
    fn verify_result_refuses_broker_image_not_in_broker_release() {
        let _serial = exclusive_state();
        let (_, nonce) = begin(NOW).unwrap();
        let job = Job::new(nonce);
        let mut altered = job.collect(&"11".repeat(32), &MEMBER_KEYS);
        // Replace job.broker_image_digest with a valid digest absent from broker_release.
        altered.1 .0 .0 .0 .1 .0 = format!("sha256:{}", "ef".repeat(32));
        assert_eq!(
            call::<Collected>(TL_OP_VERIFY_RESULT, &altered).err(),
            Some(TL_ERR_TRUST)
        );
    }
}
