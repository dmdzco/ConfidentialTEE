//! Every function that `tl-ffi` exports. A case is a little program: each step is one call, with a
//! real, damaged or random request, through sound, short, missing or misaligned pointers, on a live,
//! finished or made-up stream. A model of each stream predicts what every call must answer.
//!
//! What is not done, because it is undefined whatever the library does: lengths that promise more
//! memory than there is, and `out_written` inside another buffer. The header forbids an answer
//! buffer that overlaps the request, too, but the library copies the answer only when it is done
//! with the request; one shape checks that this stays harmless.
//!
//! The library's tables are one per process, so threads share them, as an app's would.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ptr;
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use tl_ffi::client_ops::RevocationFloor;
use tl_ffi::*;
use tl_tee_core::attest::BrokerEvidence;
use tl_tee_core::crypto::{ed25519_from_seed, ed25519_sign, hpke_seal, sha256_hex, HpkeKey};
use tl_tee_core::stream::{ChunkScope, MemberOpener, MemberSealer, MEMBER_CHUNK_BYTES};
use tl_tee_core::trust::TrustDocs;
use tl_tee_core::wire::{
    decode_message, encode_message, Document, Fields, JobBinding, KeyBundle, MemberCipherMeta,
    ParkRequest, ReleaseReceiptV4, ResultManifestV4, WorkerClaim, HPKE_INFO_RESULT_V4,
};
use zeroize::Zeroizing;

use super::wire::{self, is_valid, S};
use crate::arena::Guarded;
use crate::engine::{havoc, Rng};
use crate::fixtures::{Fixtures, BOOT};
use crate::testkit::{broker_image, claims, digest, weights, worker_image, INSTANCE, NOW};

pub const REACHES: &[&str] = &[
    "ok",
    "invalid argument",
    "crypto",
    "buffer too small",
    "handle not found",
    "trust",
    "attest",
    "nonce",
    "revoked",
];

const TAG: usize = 16;
const NONCE_TTL: i64 = 900;
const MAX_NONCES: usize = 256;
const MAX_STREAMS: usize = 128;
/// Beyond this, a nonce would not expire while the tests run.
const FAR: i64 = NOW + 1_000_000;
const MEMBER: &str = "graph.db";
const EXPORT_SECRET: [u8; 32] = [30; 32];
const TENANT_SEED: [u8; 32] = [20; 32];

fn name(rc: i32) -> &'static str {
    match rc {
        TL_OK => "ok",
        TL_ERR_INVALID_ARG => "invalid argument",
        TL_ERR_CRYPTO => "crypto",
        TL_ERR_BUFFER_TOO_SMALL => "buffer too small",
        TL_ERR_HANDLE_NOT_FOUND => "handle not found",
        TL_ERR_TRUST => "trust",
        TL_ERR_ATTEST => "attest",
        TL_ERR_CAPACITY => "capacity",
        TL_ERR_NONCE => "nonce",
        TL_ERR_REVOKED => "revoked",
        other => panic!("status {other}, which is a panic or unknown"),
    }
}

/// Fields one after another, behind one version byte.
struct Message(Vec<u8>);

impl Message {
    fn new() -> Self {
        Self(vec![4])
    }

    fn with(mut self, part: &(impl Fields + Clone)) -> Self {
        self.0
            .extend_from_slice(&encode_message(part).unwrap()[1..]);
        self
    }
}

/// A finished member of a result, as a worker leaves it behind.
struct Member {
    chunks: [Vec<u8>; 3],
    plain: [&'static [u8]; 3],
    key: Zeroizing<[u8; 32]>,
    meta: MemberCipherMeta,
}

struct Requests {
    member: Member,
    open: Vec<u8>,
    collect: Vec<u8>,
    trust: Vec<u8>,
}

fn binding() -> JobBinding {
    JobBinding {
        job_id: "job-1".into(),
        grant_id: "grant-1".into(),
        tenant_id: sha256_hex(&ed25519_from_seed(&TENANT_SEED).unwrap().1),
        seq: 1,
        prev_manifest_hash: None,
        input_manifest_sha256: "11".repeat(32),
        broker_boot_id: BOOT.repeat(32),
    }
}

impl Requests {
    fn get() -> &'static Self {
        static ALL: OnceLock<Requests> = OnceLock::new();
        ALL.get_or_init(|| {
            let f = Fixtures::get();
            let member = Self::seal_member();
            let open = Message::new()
                .with(&binding())
                .with(&worker_image())
                .with(&weights())
                .with(&MEMBER.to_string())
                .with(&member.meta)
                .with(&member.key);
            let trust = Message::new().with(&NOW).with(&f.pin).with(&f.docs);
            Self {
                open: open.0,
                collect: Self::collect(&member),
                trust: trust.0,
                member,
            }
        })
    }

    fn seal_member() -> Member {
        let scope = ChunkScope::result(&worker_image(), &weights(), &binding(), MEMBER);
        let mut sealer = MemberSealer::new(scope.unwrap()).unwrap();
        let plain = [&b"part-0"[..], b"part-1, a longer one", b""];
        let mut seal = |i: usize| sealer.seal_chunk(plain[i], i == 2).unwrap();
        let chunks = [seal(0), seal(1), seal(2)];
        let (key, meta) = sealer.finish().unwrap();
        Member {
            chunks,
            plain,
            key,
            meta,
        }
    }

    /// A finished job that collects without fault.
    fn collect(member: &Member) -> Vec<u8> {
        let f = Fixtures::get();
        let (worker, ed25519_pub) = ed25519_from_seed(&[40; 32]).unwrap();
        let claim = WorkerClaim {
            x25519_pub: HpkeKey::from_secret(&[41; 32]).public(),
            ed25519_pub,
            weights_hash: weights(),
            runtime_manifest_hash: "99".repeat(32),
        };
        let nonces = claim
            .eat_nonces(&[55; 32], &BOOT.repeat(32), "job-1")
            .unwrap();
        let role = tl_tee_core::attest::AttestationRole::Worker;
        let claims = claims(role, INSTANCE, NOW + 55, &nonces);
        let jwt = f.jwt(&crate::json_out::JsonOut::encode(&claims));
        let grant_digest = "55".repeat(32);
        let receipt = ReleaseReceiptV4 {
            binding: binding(),
            grant_digest: grant_digest.clone(),
            instance_id: INSTANCE.into(),
            worker_image_digest: worker_image(),
            worker: claim,
            worker_jwt_sha256: sha256_hex(jwt.as_bytes()),
            broker_nonce: [55; 32],
            verified_at_unix: NOW + 60,
        };
        let manifest = ResultManifestV4 {
            binding: binding(),
            image_digest: worker_image(),
            weights_hash: weights(),
            runtime_manifest_hash: "99".repeat(32),
            members: [(MEMBER.to_string(), member.meta.clone())].into(),
        };
        let manifest = manifest.sign_and_encode(&worker).unwrap().to_vec();
        let keys: BTreeMap<String, Zeroizing<[u8; 32]>> =
            [(MEMBER.to_string(), member.key.clone())].into();
        let export = HpkeKey::from_secret(&EXPORT_SECRET).public();
        let aad = sha256_hex(&manifest);
        let keys = encode_message(&keys).unwrap();
        let wrapped = hpke_seal(&export, HPKE_INFO_RESULT_V4, aad.as_bytes(), &keys).unwrap();
        let (broker, broker_pub) = Fixtures::broker_key();
        let nothing: Vec<String> = vec![];
        let request = Message::new()
            .with(&f.pin)
            .with(&f.docs)
            .with(&nothing)
            .with(&nothing)
            .with(&broker_pub)
            .with(&broker_image())
            .with(&sha256_hex(&f.policy))
            .with(&binding())
            .with(&grant_digest)
            .with(&(NOW + 3600))
            .with(&vec![worker_image()])
            .with(&vec![weights()])
            .with(&NOW)
            .with(&(NOW + 86_400))
            .with(&receipt.sign_and_encode(&broker).unwrap())
            .with(&jwt)
            .with(&manifest)
            .with(&wrapped)
            .with(&EXPORT_SECRET);
        request.0
    }
}

/// The body of `/park` and the grant's digest; the broker's boot id and key, its image and its policy.
type Sealed = ((Vec<u8>, String), ((String, [u8; 32]), (String, String)));
type Members = BTreeMap<String, (MemberCipherMeta, [u8; 32])>;

/// The hash and members of the manifest in a request to collect a result, read without the
/// library's own path: under the one worker key there is, and with the secret in the request.
fn promised(request: &[u8]) -> (String, Members) {
    type Texts = Vec<String>;
    type Job = (JobBinding, (String, (i64, (Texts, (Texts, (i64, i64))))));
    type Docs = (Vec<u8>, (String, (Vec<u8>, (Vec<u8>, [u8; 32]))));
    type Head = (
        String,
        (TrustDocs, (Texts, (Texts, ([u8; 32], (String, String))))),
    );
    let (_, (_, docs)): (Head, (Job, Docs)) = decode_message(request).unwrap();
    let (_, (_, (manifest, (wrapped, secret)))) = docs;
    let hash = sha256_hex(&manifest);
    let worker = ed25519_from_seed(&[40; 32]).unwrap().1;
    let signed = ResultManifestV4::decode_and_verify(&manifest, &worker);
    let signed = signed.expect("a manifest that the worker signed");
    let keys = HpkeKey::from_secret(&secret).open(&wrapped, HPKE_INFO_RESULT_V4, hash.as_bytes());
    let mut keys: BTreeMap<String, [u8; 32]> = decode_message(&keys.unwrap()).unwrap();
    let members = signed.members.into_iter().map(|(name, meta)| {
        let key = keys.remove(&name).expect("a key for each member");
        (name, (meta, key))
    });
    let members = members.collect();
    assert!(keys.is_empty(), "a key for no member");
    (hash, members)
}

/// A request to seal a grant with nonce `id`. It succeeds if `nonce` is that nonce.
fn seal_request(id: u64, nonce: [u8; 32], revoked: &[String]) -> Vec<u8> {
    let f = Fixtures::get();
    let challenge = f
        .challenge(nonce)
        .sign_and_encode(&Fixtures::broker_key().0);
    let evidence = BrokerEvidence {
        jwt: f.vouching_jwt.clone(),
        challenge: challenge.unwrap().to_vec(),
    };
    seal_with(id, &evidence, revoked)
}

fn seal_with(id: u64, evidence: &BrokerEvidence, revoked: &[String]) -> Vec<u8> {
    let f = Fixtures::get();
    let b = binding();
    let nothing: Vec<String> = vec![];
    let keys = KeyBundle {
        bundle_keys: crate::testkit::bundle_keys(&["b0"]),
        client_export_pubkey: HpkeKey::from_secret(&EXPORT_SECRET).public(),
    };
    let request = Message::new()
        .with(&NOW)
        .with(&f.pin)
        .with(&f.docs)
        .with(&revoked.to_vec())
        .with(&nothing)
        .with(&id)
        .with(evidence)
        .with(&TENANT_SEED)
        .with(&b.job_id)
        .with(&b.grant_id)
        .with(&b.tenant_id)
        .with(&b.seq)
        .with(&b.prev_manifest_hash)
        .with(&b.input_manifest_sha256)
        .with(&keys)
        .with(&vec![worker_image()])
        .with(&vec![weights()])
        .with(&(NOW + 3600))
        .with(&2u64);
    request.0
}

/// Gives the whole answer to a request, or `None` if it must be refused.
type Model = fn(&[u8]) -> Option<Vec<u8>>;

/// The whole answer to a request to sign a cancel, or `None` if it must be refused. Worked out from the
/// description in the header.
fn cancel_answer(raw: &[u8]) -> Option<Vec<u8>> {
    static REQUEST: S = S::Seq(&[wire::KEY, wire::ID, wire::HASH, wire::HASH, wire::HASH]);
    type Request = ([u8; 32], (String, (String, (String, String))));
    if !is_valid(&REQUEST, raw) {
        return None;
    }
    let (seed, (job, (tenant, (boot, grant)))): Request = decode_message(raw).unwrap();
    let (pair, public) = ed25519_from_seed(&seed).unwrap();
    let mut message = b"threadline/cancel/v4\0\x04\0\0\0\x05".to_vec();
    for text in ["tl.cancel/v4", &job, &tenant, &boot, &grant] {
        message.extend((text.len() as u32).to_be_bytes());
        message.extend(text.bytes());
    }
    let answer = || [&[4], &ed25519_sign(&pair, &message)[..]].concat();
    (sha256_hex(&public) == tenant).then(answer)
}

/// The same for a request to check a broker's acknowledgement. Few of them can be right for one grant,
/// so this makes each and compares. Only the fixed broker's key signs anything here.
fn ack_answer(raw: &[u8]) -> Option<Vec<u8>> {
    const ANY: S = S::Text(|_| true);
    static REQUEST: S = S::Seq(&[wire::KEY, ANY, wire::BINDING, ANY, S::Num, S::Bytes]);
    type Request = (([u8; 32], String), ((JobBinding, (String, i64)), Vec<u8>));
    if !is_valid(&REQUEST, raw) {
        return None;
    }
    let ((signer, schema), ((job, (grant, ends)), ack)): Request = decode_message(raw).unwrap();
    let about = [&schema, &job.broker_boot_id, &job.grant_id, &job.job_id];
    let about: Vec<String> = about.into_iter().chain([&grant]).cloned().collect();
    let says = |rest: &[String]| {
        signer == Fixtures::broker_key().1 && ack == signed_ack(&schema, &[&about, rest].concat())
    };
    let answer = |status: &str, served: u64, most: u64| {
        let answer = (status.to_string(), (served, most));
        encode_message(&answer).unwrap().to_vec()
    };
    match schema.as_str() {
        "tl.park-ack/v4" => says(&[ends.to_string()]).then(|| answer("parked", 0, 0)),
        "tl.cancel-ack/v4" => (1..=3)
            .flat_map(|most| (0..=most).map(move |served| (served, most)))
            .find(|(served, most)| says(&[served.to_string(), most.to_string()]))
            .map(|(served, most)| answer("cancelled", served, most)),
        _ => None,
    }
}

/// Texts signed by the fixed broker, as it signs an acknowledgement.
fn signed_ack(schema: &str, texts: &[String]) -> Vec<u8> {
    let body = encode_message(&texts.to_vec()).unwrap();
    let domain = schema.replacen("tl.", "threadline/", 1) + "\0";
    let sig = ed25519_sign(
        &Fixtures::broker_key().0,
        &[domain.as_bytes(), &body].concat(),
    );
    [&body[..], &sig].concat()
}

fn cancel_request() -> Vec<u8> {
    let b = binding();
    let message = Message::new().with(&TENANT_SEED).with(&b.job_id);
    let message = message.with(&b.tenant_id).with(&b.broker_boot_id);
    message.with(&"55".repeat(32)).0
}

/// A request to check an acknowledgement. `change` may alter what the broker signs.
fn ack_request(schema: &str, rest: &[&str], change: impl FnOnce(&mut Vec<String>)) -> Vec<u8> {
    let (b, grant) = (binding(), "55".repeat(32));
    let mut texts = vec![schema, &b.broker_boot_id, &b.grant_id, &b.job_id, &grant];
    texts.extend(rest);
    let mut texts: Vec<String> = texts.into_iter().map(String::from).collect();
    change(&mut texts);
    let message = Message::new()
        .with(&Fixtures::broker_key().1)
        .with(&schema.to_string());
    let message = message.with(&b).with(&grant).with(&(NOW + 3600));
    message.with(&signed_ack(schema, &texts)).0
}

struct Buffers {
    input: Guarded,
    output: Guarded,
}

thread_local! {
    static BUFFERS: RefCell<Buffers> = RefCell::new(Buffers {
        input: Guarded::new(MEMBER_CHUNK_BYTES + 64),
        output: Guarded::new(MEMBER_CHUNK_BYTES + 64),
    });
}

/// How a call passes its pointers.
#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Sound,
    /// Room for this many bytes.
    Room(usize),
    /// Room, but no pointer to it.
    NoOutput,
    NoWritten,
    MisalignedWritten,
    /// A length, but no pointer.
    NoInput,
    /// More bytes than an object may have.
    EndlessInput(usize),
    /// The answer goes where the request is.
    InPlace,
}

struct Answer {
    rc: i32,
    written: usize,
    bytes: Vec<u8>,
}

/// Makes one call with buffers that end at guard pages, and checks what holds for every call.
fn call(
    input: &[u8],
    room: usize,
    shape: Shape,
    f: impl FnOnce(*const u8, usize, *mut u8, usize, *mut usize) -> i32,
) -> Answer {
    BUFFERS.with_borrow_mut(|buffers| {
        let cap = if let Shape::Room(cap) = shape {
            cap
        } else {
            room
        };
        let src = buffers.input.tail(input.len());
        let out = buffers.output.tail(cap);
        let sample = cap.min(256);
        // SAFETY: `src` and `out` have room for these, up to their guard pages.
        unsafe {
            ptr::copy_nonoverlapping(input.as_ptr(), src, input.len());
            ptr::write_bytes(out, 0xee, sample);
        }
        let mut words = [0x5555usize; 3];
        let written = &raw mut words[1];
        let (src_len, len) = (src.cast_const(), input.len());
        let rc = match shape {
            Shape::Sound | Shape::Room(_) => {
                // An empty buffer may come without a pointer, and C often does that.
                let out = if cap == 0 { ptr::null_mut() } else { out };
                let src = if len == 0 { ptr::null() } else { src_len };
                f(src, len, out, cap, written)
            }
            Shape::NoOutput => f(src_len, len, ptr::null_mut(), cap, written),
            Shape::NoWritten => f(src_len, len, out, cap, ptr::null_mut()),
            Shape::MisalignedWritten => {
                let odd = written.wrapping_byte_add(1);
                f(src_len, len, out, cap, odd)
            }
            Shape::NoInput => f(ptr::null(), len.max(1), out, cap, written),
            Shape::EndlessInput(len) => f(src_len, len, out, cap, written),
            Shape::InPlace => {
                let len = len.min(cap);
                // SAFETY: `out` has room for `cap` bytes.
                unsafe { ptr::copy_nonoverlapping(input.as_ptr(), out, len) };
                f(out, len, out, cap, written)
            }
        };
        let [before, n, after] = words;
        assert_eq!((before, after), (0x5555, 0x5555), "wrote beside the length");
        assert!(
            buffers.input.intact(input.len()) && buffers.output.intact(cap),
            "wrote in front of a buffer"
        );
        name(rc);
        let refused = matches!(
            shape,
            Shape::NoOutput | Shape::NoInput | Shape::EndlessInput(_)
        );
        if matches!(shape, Shape::NoWritten | Shape::MisalignedWritten) {
            assert_eq!((rc, n), (TL_ERR_INVALID_ARG, 0x5555));
        } else if refused {
            assert_eq!((rc, n), (TL_ERR_INVALID_ARG, 0));
        } else {
            match rc {
                TL_OK => assert!(n <= cap),
                TL_ERR_BUFFER_TOO_SMALL => assert!(n > cap),
                _ => assert_eq!(n, 0, "a length after an error"),
            }
        }
        // SAFETY: `out` holds `cap` bytes, all of them written at some time or zero from the start.
        let out = unsafe { std::slice::from_raw_parts(out, cap) };
        let untouched = out[..sample].iter().all(|b| *b == 0xee);
        assert!(
            rc == TL_OK || shape == Shape::InPlace || untouched,
            "wrote an answer after an error"
        );
        // SAFETY: As above, for the request, which the library may only read.
        let kept = unsafe { std::slice::from_raw_parts(src, input.len()) };
        assert!(kept == input, "changed the request");
        let bytes = if rc == TL_OK {
            out[..n].to_vec()
        } else {
            vec![]
        };
        Answer {
            rc,
            written: n,
            bytes,
        }
    })
}

fn op(op: u32, request: &[u8], shape: Shape) -> Answer {
    let run = |src, len, out, cap, written| {
        // SAFETY: `call` gives sound pointers, or ones that the library promises to refuse.
        unsafe { tl_call(op, src, len, out, cap, written) }
    };
    let answer = call(request, TL_MAX_ANSWER_BYTES, shape, run);
    if let Shape::Room(cap) = shape {
        let short = cap < TL_MAX_ANSWER_BYTES;
        assert_eq!(answer.rc == TL_ERR_BUFFER_TOO_SMALL, short);
        assert!(!short || answer.written == TL_MAX_ANSWER_BYTES);
    }
    answer
}

fn chunk(stream: u64, mode: u32, input: &[u8], cap: usize) -> Answer {
    call(input, 0, Shape::Room(cap), |src, len, out, cap, written| {
        // SAFETY: As for `op`.
        unsafe { tl_stream_chunk(stream, mode, src, len, out, cap, written) }
    })
}

fn finish(stream: u64, shape: Shape) -> Answer {
    call(
        &[],
        TL_MAX_ANSWER_BYTES,
        shape,
        |_, _, out, cap, written| {
            // SAFETY: As for `op`.
            unsafe { tl_stream_finish(stream, out, cap, written) }
        },
    )
}

/// Clears the nonces that nobody waits for. Each call moves the time on, past the last one's nonce.
/// Those of a clock yet further ahead stay, unless the table is full; see [`settle`].
fn expire_nonces() {
    static LATER: AtomicI64 = AtomicI64::new(FAR);
    for _ in 0..2 {
        let now = LATER.fetch_add(NONCE_TTL + 1, Relaxed);
        let answer = op(
            TL_OP_NONCE_BEGIN,
            &Message::new().with(&now).0,
            Shape::Sound,
        );
        assert_eq!(answer.rc, TL_OK, "the table of nonces cannot be cleared");
    }
}

/// Spends a nonce as only a grant attempt can: trusted documents, and a broker that proves nothing.
fn spend(id: u64) -> i32 {
    op(
        TL_OP_SEAL_GRANT,
        &seal_with(id, &BrokerEvidence::default(), &[]),
        Shape::Sound,
    )
    .rc
}

fn drop_nonce(id: u64) {
    let answer = op(TL_OP_NONCE_DROP, &Message::new().with(&id).0, Shape::Sound);
    assert_eq!((answer.rc, answer.written), (TL_OK, 0));
}

fn begin(now: i64) -> Result<(u64, [u8; 32]), i32> {
    let answer = op(
        TL_OP_NONCE_BEGIN,
        &Message::new().with(&now).0,
        Shape::Sound,
    );
    match answer.rc {
        TL_OK => Ok(decode_message(&answer.bytes).unwrap()),
        rc => Err(rc),
    }
}

/// Begins nonces under a right clock until the table is full, and returns how many it took. This also
/// clears every nonce that a clock far ahead made.
fn fill_with_nonces() -> usize {
    let made = (0..=MAX_NONCES).take_while(|_| begin(NOW).is_ok());
    let made = made.count();
    assert_eq!(begin(NOW), Err(TL_ERR_CAPACITY), "a table without an end");
    made
}

/// One stream, and what the library must know about it.
struct Stream {
    id: u64,
    kind: Kind,
}

enum Kind {
    Sealer {
        count: u64,
        bytes: u64,
        done: bool,
    },
    /// Opens the fixed member; `next` of its chunks are open, and `failed` marks it poisoned.
    Opener {
        next: usize,
        failed: bool,
    },
    /// Opened by a damaged request that still passed. Nothing is known but that it exists.
    Unknown,
}

#[derive(Default)]
struct Run {
    live: Vec<Stream>,
    gone: Vec<u64>,
    last: &'static str,
}

impl Run {
    fn note(&mut self, rc: i32) {
        // The most telling outcome of a program is its last success or its last failure.
        self.last = name(rc);
    }

    fn drop_stream(&mut self, at: usize) {
        let id = self.live.swap_remove(at).id;
        assert_eq!(tl_stream_drop(id), TL_OK, "a live stream was gone");
        self.gone.push(id);
    }

    fn opened(&mut self, answer: &Answer, kind: Kind) {
        self.note(answer.rc);
        if answer.rc == TL_OK {
            let id = decode_message(&answer.bytes).expect("a stream id");
            assert!(!self.gone.contains(&id), "an id was used twice");
            // Threads share 128 places, so no program holds more than two.
            if self.live.len() >= 2 {
                self.drop_stream(0);
            }
            self.live.push(Stream { id, kind });
        }
    }

    /// Any operation with any request.
    fn raw(&mut self, op_code: u32, shape: Shape, request: &[u8]) {
        let answer = op(op_code, request, shape);
        if answer.rc == TL_ERR_CAPACITY && op_code == TL_OP_NONCE_BEGIN {
            expire_nonces();
        }
        // What the library read, in case the shape changed it.
        let read = match shape {
            Shape::InPlace => &request[..request.len().min(TL_MAX_ANSWER_BYTES)],
            _ => request,
        };
        let heard = match shape {
            Shape::Sound | Shape::InPlace => true,
            Shape::Room(cap) => cap >= TL_MAX_ANSWER_BYTES,
            _ => false,
        };
        let model: Option<Model> = match op_code {
            TL_OP_SIGN_CANCEL if heard => Some(cancel_answer),
            TL_OP_VERIFY_ACK if heard => Some(ack_answer),
            _ => None,
        };
        if let Some(model) = model {
            let got = (answer.rc == TL_OK).then(|| answer.bytes.clone());
            assert_eq!(got, model(read), "operation {op_code}");
        }
        if answer.rc != TL_OK {
            return self.note(answer.rc);
        }
        let out = &answer.bytes;
        match op_code {
            TL_OP_NONCE_BEGIN => {
                let (id, _): (u64, [u8; 32]) = decode_message(out).unwrap();
                let now: i64 = decode_message(read).unwrap();
                if now >= FAR {
                    // Under a right clock it is no nonce at all. It stays until the table is full.
                    assert_eq!(spend(id), TL_ERR_NONCE);
                }
            }
            TL_OP_NONCE_DROP => {
                // Another thread may get this very id next, so whether it is gone is checked elsewhere.
                assert!(out.is_empty());
                assert!(is_valid(&S::Num, read), "dropped no nonce");
            }
            TL_OP_VERIFY_TRUST => {
                type Release = ((u64, String), u64);
                let f = Fixtures::get();
                let (policy, release): (Release, Release) = decode_message(out).unwrap();
                assert_eq!(policy.0 .1, sha256_hex(&f.policy));
                assert_eq!(release.0 .1, sha256_hex(&f.release));
            }
            TL_OP_SEAL_GRANT => {
                let (_, (_, (image, policy))): Sealed = decode_message(out).unwrap();
                assert_eq!(image, broker_image());
                assert_eq!(policy, sha256_hex(&Fixtures::get().policy));
            }
            // The model above gave the whole answer.
            TL_OP_SIGN_CANCEL | TL_OP_VERIFY_ACK => {}
            TL_OP_VERIFY_RESULT => {
                let (texts, members): (Vec<String>, Members) = decode_message(out).unwrap();
                assert!(texts[1] == worker_image() && texts[4] == INSTANCE);
                let (hash, promised) = promised(read);
                assert_eq!(texts[0], hash);
                assert!(members == promised, "not what the worker signed");
                // The library draws each member's key, so a saved input holds another process's.
                let ours = &Requests::get().member;
                let (meta, key) = &members[MEMBER];
                assert_eq!(*meta == ours.meta, *key == *ours.key);
            }
            TL_OP_ADVANCE_CHAIN => {
                type Link = (u64, Option<String>);
                let (old, (new, hash)): (Link, (Link, String)) = decode_message(read).unwrap();
                let now: Link = decode_message(out).unwrap();
                assert!(
                    new.0 == old.0 + 1 && new.1 == old.1,
                    "a link that does not fit"
                );
                assert_eq!(now, (new.0, Some(hash)));
            }
            TL_OP_INPUT_MANIFEST => {
                let (manifest, hash): (Vec<u8>, String) = decode_message(out).unwrap();
                assert_eq!(hash, sha256_hex(&manifest));
                assert!(wire::one(&wire::KINDS[11], &manifest).starts_with("ok"));
            }
            TL_OP_SEALER_NEW => {
                let kind = Kind::Sealer {
                    count: 0,
                    bytes: 0,
                    done: false,
                };
                return self.opened(&answer, kind);
            }
            TL_OP_OPENER_NEW => {
                let kind = match read == Requests::get().open {
                    true => Kind::Opener {
                        next: 0,
                        failed: false,
                    },
                    false => Kind::Unknown,
                };
                return self.opened(&answer, kind);
            }
            other => panic!("operation {other} does not exist, but succeeded"),
        }
        self.note(answer.rc);
    }

    /// One chunk on a live stream. The model says what must come back.
    fn chunk(&mut self, [which, mode, how, size]: [u8; 4], data: &[u8]) {
        let Some(at) = self
            .live
            .len()
            .checked_sub(1)
            .map(|n| usize::from(which) % (n + 1))
        else {
            return;
        };
        let stream = &mut self.live[at];
        let mode = u32::from(mode % 5);
        let room = |need: usize| match how % 4 {
            0 if need > 0 => need - 1,
            1 => need + 9,
            _ => need,
        };
        let full;
        match &mut stream.kind {
            Kind::Sealer { count, bytes, done } => {
                // A megabyte costs a millisecond, so few chunks are whole.
                let input = match size {
                    0..=3 => {
                        full = vec![size; MEMBER_CHUNK_BYTES - 1 + usize::from(size % 3)];
                        &full[..]
                    }
                    _ => data,
                };
                let sized = match mode {
                    TL_CHUNK_SEAL => input.len() == MEMBER_CHUNK_BYTES,
                    _ => input.len() <= MEMBER_CHUNK_BYTES,
                };
                let need = input.len() + TAG;
                let cap = room(need);
                let want = match () {
                    () if mode >= TL_CHUNK_OPEN => TL_ERR_HANDLE_NOT_FOUND,
                    () if !sized => TL_ERR_INVALID_ARG,
                    () if cap < need => TL_ERR_BUFFER_TOO_SMALL,
                    () if *done => TL_ERR_CRYPTO,
                    () => TL_OK,
                };
                let answer = chunk(stream.id, mode, input, cap);
                assert_eq!(name(answer.rc), name(want), "sealer");
                if want == TL_OK {
                    assert_eq!(answer.written, need);
                    assert!(
                        input.len() < 16 || !answer.bytes.starts_with(&input[..16]),
                        "plaintext in the answer"
                    );
                    (*count, *bytes) = (*count + 1, *bytes + need as u64);
                    *done = mode == TL_CHUNK_SEAL_LAST;
                } else if want == TL_ERR_BUFFER_TOO_SMALL {
                    assert_eq!(answer.written, need);
                }
                self.note(answer.rc);
            }
            Kind::Opener { next, failed } => {
                let member = &Requests::get().member;
                let index = usize::from(size) % 4;
                let mut input = member
                    .chunks
                    .get(index)
                    .map_or(data, Vec::as_slice)
                    .to_vec();
                let harmed = index == 3 || how & 0x30 == 0;
                if index < 3 && harmed {
                    let at = usize::from(how) % input.len();
                    input[at] ^= 1 << (which % 8);
                }
                let need = input.len().checked_sub(TAG);
                let cap = room(need.unwrap_or(4));
                let want = match need {
                    _ if mode != TL_CHUNK_OPEN => TL_ERR_HANDLE_NOT_FOUND,
                    None => TL_ERR_CRYPTO,
                    Some(need) if cap < need => TL_ERR_BUFFER_TOO_SMALL,
                    _ if *failed || harmed || index != *next => TL_ERR_CRYPTO,
                    _ => TL_OK,
                };
                let answer = chunk(stream.id, mode, &input, cap);
                assert_eq!(
                    name(answer.rc),
                    name(want),
                    "opener, chunk {index} after {next} (failed={failed})"
                );
                if want == TL_OK {
                    assert_eq!(answer.bytes, member.plain[index]);
                    *next += 1;
                } else if want == TL_ERR_CRYPTO && need.is_some() {
                    // `output_len` refuses inputs shorter than TAG before entering `open_chunk`.
                    *failed = true;
                }
                self.note(answer.rc);
            }
            Kind::Unknown => {
                let answer = chunk(stream.id, mode, data, data.len() + TAG);
                self.note(answer.rc);
            }
        }
    }

    fn finish(&mut self, which: u8, how: u8) {
        if self.live.is_empty() {
            return;
        }
        let at = usize::from(which) % self.live.len();
        let id = self.live[at].id;
        let refused = match how % 8 {
            0 => Some((
                Shape::Room(TL_MAX_ANSWER_BYTES - 1),
                TL_ERR_BUFFER_TOO_SMALL,
            )),
            1 => Some((Shape::NoOutput, TL_ERR_INVALID_ARG)),
            2 => Some((Shape::NoWritten, TL_ERR_INVALID_ARG)),
            3 => Some((Shape::MisalignedWritten, TL_ERR_INVALID_ARG)),
            _ => None,
        };
        if let Some((shape, want)) = refused {
            // Refused before anything happens: the stream is still there afterwards.
            assert_eq!(finish(id, shape).rc, want);
        }
        let stream = self.live.swap_remove(at);
        let answer = finish(id, Shape::Sound);
        self.gone.push(id);
        self.note(answer.rc);
        match stream.kind {
            Kind::Sealer { count, bytes, done } => {
                assert_eq!(answer.rc, if done { TL_OK } else { TL_ERR_CRYPTO });
                if done {
                    let (key, meta): ([u8; 32], MemberCipherMeta) =
                        decode_message(&answer.bytes).unwrap();
                    assert_eq!(meta.key_sha256, sha256_hex(&key));
                    assert_eq!(
                        (meta.chunk_count, meta.total_ciphertext_bytes),
                        (count, bytes)
                    );
                }
            }
            Kind::Opener { next, failed } => {
                assert_eq!(
                    answer.rc,
                    if !failed && next == 3 {
                        TL_OK
                    } else {
                        TL_ERR_CRYPTO
                    }
                );
                assert!(answer.bytes.is_empty());
            }
            Kind::Unknown => {}
        }
        assert_eq!(
            tl_stream_drop(id),
            TL_ERR_HANDLE_NOT_FOUND,
            "finished, but still there"
        );
    }

    /// Every call on an id that is not, or no longer, a stream.
    fn no_such_stream(&mut self, which: u8, random: u64) {
        let ids = [0, u64::MAX, random | (1 << 60)];
        let id = match usize::from(which) % 6 {
            n @ 0..=2 => ids[n],
            _ if self.gone.is_empty() => 0,
            _ => self.gone[usize::from(which) % self.gone.len()],
        };
        let mode = u32::from(which % 4);
        assert_eq!(chunk(id, mode, b"x", 64).rc, TL_ERR_HANDLE_NOT_FOUND);
        assert_eq!(finish(id, Shape::Sound).rc, TL_ERR_HANDLE_NOT_FOUND);
        assert_eq!(tl_stream_drop(id), TL_ERR_HANDLE_NOT_FOUND);
        self.note(TL_ERR_HANDLE_NOT_FOUND);
    }

    /// A nonce, a grant sealed with it, and the same request again.
    fn grant(&mut self, how: u8) {
        let Ok((id, nonce)) = begin(NOW) else {
            return expire_nonces();
        };
        let revoked = if how.is_multiple_of(4) {
            vec![worker_image()]
        } else {
            vec![]
        };
        let request = seal_request(id, nonce, &revoked);
        let first = op(TL_OP_SEAL_GRANT, &request, Shape::Sound);
        self.note(first.rc);
        // Another thread may clear the nonce in between, so that is allowed here. The tests that have
        // the library to themselves are strict.
        let want = if revoked.is_empty() {
            TL_OK
        } else {
            TL_ERR_REVOKED
        };
        assert!(
            [want, TL_ERR_NONCE].contains(&first.rc),
            "{}",
            name(first.rc)
        );
        if want == TL_OK {
            let again = op(TL_OP_SEAL_GRANT, &request, Shape::Sound);
            assert_eq!(again.rc, TL_ERR_NONCE, "a nonce served twice");
        }
    }
}

const RAW: u8 = 0;
const OPENER: u8 = 1;
const CHUNK: u8 = 2;
const FINISH: u8 = 3;
const DROP: u8 = 4;
const NO_STREAM: u8 = 5;
const SEAL: u8 = 6;
const LISTS: u8 = 7;

pub fn run(input: &[u8]) -> &'static str {
    let mut rest = input;
    let mut run = Run {
        last: "nothing",
        ..Run::default()
    };
    // Each step: what to do, four parameters, and data with a 32-bit length.
    for _ in 0..12 {
        let Some(([what, p @ .., a, b, c, d], tail)) = rest.split_first_chunk::<9>() else {
            break;
        };
        let len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
        let (data, tail) = tail.split_at(len.min(tail.len()));
        rest = tail;
        match what % 8 {
            RAW => {
                let code = match p[0] {
                    n @ 0..=200 => u32::from(n % 13),
                    n => u32::from_be_bytes([n, p[1], p[2], p[3]]),
                };
                let shape = match p[1] {
                    0 => Shape::Room(TL_MAX_ANSWER_BYTES - 1),
                    1 => Shape::Room(0),
                    2 => Shape::NoOutput,
                    3 => Shape::NoWritten,
                    4 => Shape::MisalignedWritten,
                    5 => Shape::NoInput,
                    6 => Shape::EndlessInput(usize::MAX),
                    7 => Shape::EndlessInput(isize::MAX as usize + 1),
                    8..=15 => Shape::InPlace,
                    16 => Shape::Room(TL_MAX_ANSWER_BYTES + 1),
                    _ => Shape::Sound,
                };
                let most = data.len().min(MEMBER_CHUNK_BYTES);
                run.raw(code, shape, &data[..most]);
            }
            OPENER => run.raw(TL_OP_OPENER_NEW, Shape::Sound, &Requests::get().open),
            CHUNK => run.chunk(*p, &data[..data.len().min(MEMBER_CHUNK_BYTES)]),
            FINISH => run.finish(p[0], p[1]),
            DROP if !run.live.is_empty() => run.drop_stream(usize::from(p[0]) % run.live.len()),
            DROP => {}
            NO_STREAM => {
                let random = u64::from_be_bytes([p[1], p[2], p[3], *a, *b, *c, *d, p[0]]);
                run.no_such_stream(p[0], random);
            }
            SEAL => run.grant(p[0]),
            _ => run.last = revocations(data),
        }
    }
    while !run.live.is_empty() {
        run.drop_stream(0);
    }
    run.last
}

/// The caller's revocation lists: read by both decoders, and applied to every spelling of a hash.
fn revocations(raw: &[u8]) -> &'static str {
    const HEX: fn(&str) -> bool =
        |s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    const IMAGE: S = S::Text(|s| s.strip_prefix("sha256:").is_some_and(HEX));
    const WEIGHTS: S = S::Text(|s| HEX(s.strip_prefix("sha256:").unwrap_or(s)));
    static LISTS: S = S::Seq(&[
        S::List(&IMAGE, 0, usize::MAX),
        S::List(&WEIGHTS, 0, usize::MAX),
    ]);
    let outcome = wire::read::<RevocationFloor>(raw);
    assert_eq!(outcome == "ok", is_valid(&LISTS, raw));
    if outcome != "ok" {
        return "crypto";
    }
    let floor: RevocationFloor = decode_message(raw).unwrap();
    let (images, weights): (Vec<String>, Vec<String>) = decode_message(raw).unwrap();
    for image in &images {
        assert!(floor.check(std::slice::from_ref(image), &[]).is_err());
    }
    for hash in &weights {
        let bare = hash.trim_start_matches("sha256:").to_string();
        assert!(floor.check(&[], &[format!("sha256:{bare}")]).is_err());
        assert!(floor.check(&[digest("ee")], &[bare]).is_err());
    }
    assert!(floor.check(&[digest("ee")], &[digest("ef")]).is_ok());
    match images.is_empty() && weights.is_empty() {
        true => "ok",
        false => "revoked",
    }
}

fn some_request(rng: &mut Rng, code: u32) -> Vec<u8> {
    let r = Requests::get();
    let meta = r.member.meta.clone();
    let hex = |rng: &mut Rng| digest(rng.pick(&["aa", "bb"]))[7..].to_string();
    match code {
        TL_OP_NONCE_BEGIN => {
            let now = match rng.below(8) {
                0 => rng.number().cast_signed(),
                1 => i64::MAX - NONCE_TTL + rng.below(3) as i64 - 1,
                _ => NOW + rng.below(5) as i64,
            };
            Message::new().with(&now).0
        }
        // Ids count up from one, so a small one may be a nonce of this or another thread.
        TL_OP_NONCE_DROP => {
            let id = match rng.one_in(4) {
                true => rng.number(),
                false => rng.below(10_000) as u64,
            };
            Message::new().with(&id).0
        }
        TL_OP_VERIFY_TRUST => r.trust.clone(),
        TL_OP_SEAL_GRANT => seal_request(rng.number(), [0; 32], &[]),
        TL_OP_VERIFY_RESULT => r.collect.clone(),
        TL_OP_ADVANCE_CHAIN => {
            let seq = rng.number();
            let prev = (seq != 0).then(|| hex(rng));
            let new = seq.wrapping_add(u64::from(!rng.one_in(8)));
            let message = Message::new().with(&seq).with(&prev).with(&new);
            message.with(&prev).with(&hex(rng)).0
        }
        TL_OP_INPUT_MANIFEST => {
            let n = if rng.one_in(30) {
                rng.range(127, 130)
            } else {
                rng.below(5)
            };
            let name = |i: usize| (format!("b{}", (i * 7) % 131), meta.clone());
            let mut entries: Vec<_> = (0..n).map(name).collect();
            if rng.one_in(5) && n > 1 {
                entries[0].0 = entries[1].0.clone();
            }
            Message::new().with(&entries).0
        }
        TL_OP_SEALER_NEW => {
            let bundle = rng.pick(&["b0", "b0", "b0", "b0", "../b", ".b", "", "a b"]);
            let message = Message::new()
                .with(&"job-1".to_string())
                .with(&"ab".repeat(32));
            message.with(&bundle.to_string()).0
        }
        TL_OP_SIGN_CANCEL => cancel_request(),
        TL_OP_VERIFY_ACK => {
            let ends = (NOW + 3600).to_string();
            let counts = ["0", "1", "2", "3", "4", "01", "+1", ""];
            let (schema, rest) = match rng.one_in(3) {
                true => ("tl.park-ack/v4", vec![&ends[..]]),
                false => (
                    "tl.cancel-ack/v4",
                    vec![rng.pick(&counts), rng.pick(&counts)],
                ),
            };
            ack_request(schema, &rest, |texts| {
                // Now and then the broker did sign it, but not about this grant.
                let at = rng.below(texts.len());
                match rng.below(12) {
                    0 => texts[at] = rng.pick(&["", "job-2", "tl.park-ack/v4"]).into(),
                    1 => texts.truncate(at),
                    2 => texts.push("1".into()),
                    _ => {}
                }
            })
        }
        _ => r.open.clone(),
    }
}

fn step(rng: &mut Rng, out: &mut Vec<u8>) {
    let mut p: [u8; 4] = rng.array();
    let what = match rng.below(40) {
        0..=17 => RAW,
        18..=20 => OPENER,
        21..=30 => CHUNK,
        31..=33 => FINISH,
        34 | 35 => DROP,
        36 => NO_STREAM,
        37 if rng.one_in(4) => SEAL,
        _ => LISTS,
    };
    let mut data = vec![];
    match what {
        RAW => {
            // The ones that check many signatures cost a hundred times more than the others.
            let code = match rng.below(67) {
                0 => TL_OP_VERIFY_TRUST,
                1 => TL_OP_SEAL_GRANT,
                2..=4 => TL_OP_VERIFY_RESULT,
                5 => 0,
                6 => 12,
                7..=16 => TL_OP_NONCE_BEGIN,
                17..=26 => TL_OP_ADVANCE_CHAIN,
                27..=33 => TL_OP_INPUT_MANIFEST,
                34..=50 => TL_OP_SEALER_NEW,
                51..=53 => TL_OP_SIGN_CANCEL,
                54..=56 => TL_OP_VERIFY_ACK,
                57 => TL_OP_NONCE_DROP,
                _ => TL_OP_OPENER_NEW,
            };
            data = some_request(rng, code);
            if rng.one_in(3) {
                havoc(rng, &mut data, wire::DICT, &[&Requests::get().open]);
            }
            let any = rng.one_in(100);
            p[0] = if any {
                rng.range(201, 255) as u8
            } else {
                code as u8
            };
            p[1] = if rng.one_in(3) {
                rng.below(17) as u8
            } else {
                99
            };
        }
        CHUNK => {
            let n = rng.below(48);
            data = rng.bytes(n);
            if !rng.one_in(8) {
                // Mostly the right way for the kind of stream, whichever it is.
                p[1] = rng.range(1, 2) as u8;
            }
            if !rng.one_in(200) {
                p[3] = p[3].max(4);
            }
        }
        LISTS => {
            let list = |rng: &mut Rng, bare: bool| {
                let n = rng.below(3);
                let item = |_| {
                    digest(rng.pick(&["aa", "a2", "c3"]))[if bare { 7 } else { 0 }..].to_string()
                };
                (0..n).map(item).collect::<Vec<String>>()
            };
            let bare = rng.one_in(2);
            data = Message::new()
                .with(&list(rng, false))
                .with(&list(rng, bare))
                .0;
            if rng.one_in(2) {
                havoc(rng, &mut data, wire::DICT, &[]);
            }
        }
        _ => {}
    }
    out.push(what);
    out.extend(p);
    out.extend((data.len() as u32).to_be_bytes());
    out.extend(data);
}

pub fn generate(rng: &mut Rng) -> Vec<u8> {
    let mut program = vec![];
    if rng.one_in(2) {
        // Something for the steps on streams to work on.
        let request = some_request(rng, TL_OP_SEALER_NEW);
        let (what, code) = *rng.pick(&[&(OPENER, 0), &(RAW, TL_OP_SEALER_NEW as u8)]);
        program.extend([what, code, 99, 0, 0]);
        program.extend((request.len() as u32).to_be_bytes());
        program.extend(request);
    }
    for _ in 0..rng.range(1, 6) {
        step(rng, &mut program);
    }
    if rng.one_in(20) {
        havoc(rng, &mut program, wire::DICT, &[]);
    }
    program
}

/// The library's tables are shared, so tests that count what is in them take turns.
pub fn alone() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn new_sealer() -> Result<u64, i32> {
    let request = Message::new()
        .with(&"job-1".to_string())
        .with(&"ab".repeat(32));
    let answer = op(
        TL_OP_SEALER_NEW,
        &request.with(&"b0".to_string()).0,
        Shape::Sound,
    );
    match answer.rc {
        TL_OK => Ok(decode_message(&answer.bytes).unwrap()),
        rc => Err(rc),
    }
}

/// Fills both tables again and again. Each time they must refuse, and then recover in full.
/// The caller holds [`alone`].
pub fn tables_fill_and_recover(rounds: usize) {
    for round in 0..rounds {
        let mut streams: Vec<u64> = std::iter::from_fn(|| new_sealer().ok()).collect();
        assert_eq!(
            streams.len(),
            MAX_STREAMS,
            "round {round}: a place was lost"
        );
        assert_eq!(new_sealer(), Err(TL_ERR_CAPACITY));
        // Every way for a stream to end gives its place back.
        for (i, id) in streams.drain(..).enumerate() {
            match i % 3 {
                0 => assert_eq!(tl_stream_drop(id), TL_OK),
                1 => assert_eq!(finish(id, Shape::Sound).rc, TL_ERR_CRYPTO),
                _ => {
                    assert_eq!(chunk(id, TL_CHUNK_SEAL_LAST, b"x", 17).rc, TL_OK);
                    assert_eq!(finish(id, Shape::Sound).rc, TL_OK);
                }
            }
        }
        expire_nonces();
        // The last call left a nonce of a clock far ahead. It gives way to these.
        assert_eq!(
            fill_with_nonces(),
            MAX_NONCES,
            "round {round}: a place was lost"
        );
        expire_nonces();
    }
}

/// Fills the table under a clock at the end of time, whose nonces no right time ever clears. A right
/// clock must take none of them, and still get every place. Returns whether they block it.
/// The caller holds [`alone`].
pub fn nonces_from_the_far_future() -> bool {
    expire_nonces();
    let far = i64::MAX - NONCE_TTL;
    let made = (0..=MAX_NONCES).map_while(|_| begin(far).ok());
    let made: Vec<u64> = made.map(|(id, _)| id).collect();
    assert_eq!(made.len(), MAX_NONCES);
    for id in made {
        assert_eq!(spend(id), TL_ERR_NONCE, "a nonce from the far future");
    }
    let blocked = begin(NOW).is_err();
    let made = fill_with_nonces() + usize::from(!blocked);
    assert_eq!(made, MAX_NONCES, "a place was lost");
    expire_nonces();
    blocked
}

/// Attempts whose broker never answers, each of which drops its nonce, more of them than the table has
/// places. None may be refused, and afterwards every place is free. The caller holds [`alone`].
pub fn dropped_nonces_take_no_place(attempts: usize) {
    expire_nonces();
    assert!(attempts > MAX_NONCES);
    for attempt in 0..attempts {
        let (id, _) = begin(NOW).unwrap_or_else(|rc| panic!("attempt {attempt}: {}", name(rc)));
        drop_nonce(id);
        drop_nonce(id);
        if attempt == 0 {
            assert_eq!(spend(id), TL_ERR_NONCE, "a dropped nonce served");
        }
    }
    assert_eq!(fill_with_nonces(), MAX_NONCES, "a place was lost");
    expire_nonces();
}

/// Many threads on one stream, which the header forbids. It must stay harmless: each call works on
/// the stream or does not find it, and at the end there is one stream with as many chunks as calls
/// that succeeded. The caller holds [`alone`].
pub fn one_stream_many_threads(calls: usize) {
    let id = new_sealer().unwrap();
    let whole = vec![7; MEMBER_CHUNK_BYTES];
    let sealed = std::thread::scope(|scope| {
        let work = || {
            let seal = |_: &usize| match chunk(id, TL_CHUNK_SEAL, &whole, whole.len() + TAG).rc {
                TL_OK => true,
                rc => {
                    assert_eq!(rc, TL_ERR_HANDLE_NOT_FOUND);
                    false
                }
            };
            (0..calls).filter(seal).count()
        };
        let threads = [(); 8].map(|()| scope.spawn(work));
        threads.map(|t| t.join().unwrap()).iter().sum::<usize>()
    });
    assert_eq!(chunk(id, TL_CHUNK_SEAL_LAST, b"", TAG).rc, TL_OK);
    let answer = finish(id, Shape::Sound);
    let (_, meta): ([u8; 32], MemberCipherMeta) = decode_message(&answer.bytes).unwrap();
    assert_eq!(meta.chunk_count, sealed as u64 + 1);
    assert_eq!(tl_stream_drop(id), TL_ERR_HANDLE_NOT_FOUND);
}

/// Whole jobs through the C ABI, strictly: a nonce serves one grant, what is sealed opens, and what
/// a worker made is collected. The caller holds [`alone`].
pub fn whole_jobs(rounds: usize) {
    for round in 0..rounds {
        let (id, nonce) = begin(NOW).unwrap();
        let revoked = seal_request(id, nonce, &[worker_image()]);
        assert_eq!(
            op(TL_OP_SEAL_GRANT, &revoked, Shape::Sound).rc,
            TL_ERR_REVOKED
        );
        let request = seal_request(id, nonce, &[]);
        let short = op(
            TL_OP_SEAL_GRANT,
            &request,
            Shape::Room(TL_MAX_ANSWER_BYTES - 1),
        );
        assert_eq!(short.rc, TL_ERR_BUFFER_TOO_SMALL);
        let sealed = op(TL_OP_SEAL_GRANT, &request, Shape::InPlace);
        assert_eq!(sealed.rc, TL_OK, "neither refusal spent the nonce");
        let ((park, _), (_, (image, _))): Sealed = decode_message(&sealed.bytes).unwrap();
        assert_eq!(image, broker_image());
        assert_eq!(
            decode_message::<ParkRequest>(&park).unwrap().grant_id,
            "grant-1"
        );
        assert_eq!(
            op(TL_OP_SEAL_GRANT, &request, Shape::Sound).rc,
            TL_ERR_NONCE
        );
        assert_eq!(
            op(TL_OP_VERIFY_RESULT, &Requests::get().collect, Shape::Sound).rc,
            TL_OK
        );

        let ends = (NOW + 3600).to_string();
        for (code, request) in [
            (TL_OP_SIGN_CANCEL, cancel_request()),
            (
                TL_OP_VERIFY_ACK,
                ack_request("tl.park-ack/v4", &[&ends], |_| {}),
            ),
            (
                TL_OP_VERIFY_ACK,
                ack_request("tl.cancel-ack/v4", &["1", "2"], |_| {}),
            ),
        ] {
            let mut run = Run::default();
            run.raw(code, Shape::Sound, &request);
            assert_eq!(run.last, "ok", "operation {code}");
        }
        // Signed by the broker, but with one text that is not this grant's, or impossible counts.
        let refused = |schema: &str, rest: &[&str], change: &dyn Fn(&mut Vec<String>)| {
            let request = ack_request(schema, rest, change);
            let rc = op(TL_OP_VERIFY_ACK, &request, Shape::Sound).rc;
            assert_eq!(rc, TL_ERR_CRYPTO, "{schema} {rest:?}");
        };
        for at in 0..6 {
            refused("tl.park-ack/v4", &[&ends], &|texts| texts[at] = "7".into());
        }
        for at in 0..7 {
            refused("tl.cancel-ack/v4", &["1", "2"], &|texts| {
                texts[at] = "7".into()
            });
        }
        for counts in [["3", "2"], ["0", "4"], ["0", "0"], ["01", "2"]] {
            refused("tl.cancel-ack/v4", &counts, &|_| {});
        }

        let stream = new_sealer().unwrap();
        let mut rng = Rng::new(round as u64);
        let plain = rng.bytes(100);
        let sealed = chunk(stream, TL_CHUNK_SEAL_LAST, &plain, 116);
        let answer = finish(stream, Shape::Sound);
        let (key, meta): (Zeroizing<[u8; 32]>, MemberCipherMeta) =
            decode_message(&answer.bytes).unwrap();
        let scope = ChunkScope::input("job-1", &"ab".repeat(32), "b0").unwrap();
        let mut opener = MemberOpener::new(scope, key, meta).unwrap();
        assert_eq!(*opener.open_chunk(&sealed.bytes).unwrap(), plain);
        opener.finish().unwrap();
    }
    expire_nonces();
}

/// For the leak test: brings the tables to the same state each time. Time alone does not: programs
/// also leave nonces of clocks far ahead, up to 256, which go only once the table is full.
pub fn settle() {
    fill_with_nonces();
    expire_nonces();
}
