//! One job through all four crates, with real keys, tokens, sockets and processes.
//!
//! Real: the client over its C ABI; the broker's routes and state; the kernel's control channel, on
//! which the artifacts, bundles and results travel as descriptors; the launcher's HTTP; vLLM and the
//! box as processes that are parked and then started; the model link and proxy; `box_stub.py`; and in
//! one test `orchestrator.py`, which otherwise a few lines of this file play.
//!
//! Stand-ins: the closed code (`e2e/closed_box_entry.py`), vLLM (`e2e/fake_vllm.py`) and the test
//! authority behind the tokens, whose dates are fixed, so the kernel's clock is too. One local server
//! plays the cloud for the orchestrator: metadata, bucket and broker.
//!
//! Not covered: the broker's TCP server and `main.rs`; the kernel's `main.rs` with its settings and
//! profiles; and all of `sandbox.rs`, so neither program runs under its own user, namespaces, mounts
//! or system-call filter.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tl_enclave_kernel::artifacts::{ArtifactHashes, ArtifactPin, CLOSED_CODE, RUNTIME_MANIFEST};
use tl_enclave_kernel::control::{recv_frame, send_frame, JobReply};
use tl_enclave_kernel::http1::{fetch_launcher_pki_token, read_head};
use tl_enclave_kernel::jail::UID_BOX;
use tl_enclave_kernel::job::{
    AttestRequest, BoxExecutor, EnclaveKernel, KernelConfig, RunRequest, UdsLauncher,
};
use tl_enclave_kernel::json_out;
use tl_enclave_kernel::live::{box_program, vllm_program, LiveBox};
use tl_ffi::*;
use tl_key_broker::http::Server;
use tl_key_broker::http1::{read_head as read_broker_head, ParsedHead};
use tl_key_broker::state::{BrokerConfig, BrokerState};
use tl_tee_core::attest::BrokerEvidence;
use tl_tee_core::crypto::{ed25519_from_seed, sha256, sha256_hex, HpkeKey, AEAD_TAG_LEN};
use tl_tee_core::json::Obj;
use tl_tee_core::stream::MEMBER_CHUNK_BYTES;
use tl_tee_core::trust::TrustDocs;
use tl_tee_core::wire::{
    decode_message, encode_message, BrokerChallengeV4, Document, Fields, JobBinding, KeyBundle,
    MemberCipherMeta, Release, ReleaseReceiptV4, ReleaseRequest, WorkerClaim, BROKER_AUDIENCE_V4,
    CANCEL_ACK_V4, PARK_ACK_V4, WORKER_AUDIENCE_V4,
};
use zeroize::Zeroizing;

#[path = "../../tl-tee-core/tests/testkit/mod.rs"]
mod testkit;
use testkit::{
    broker_image, digest, end_answer, text, worker_image, worker_policy, JsonOut, World, NOW,
};

const TIMEOUT: Duration = Duration::from_secs(20);
const TENANT_SEED: [u8; 32] = [7; 32];
const CLIENT_SECRET: [u8; 32] = [5; 32];
const ANSWER: &str = "from the model";

// ---- The client, through the C ABI only ------------------------------------------------------

/// One operation: the request's fields in, the answer's fields out, or the status.
fn call<T: Fields + Default>(op: u32, request: &(impl Fields + Clone)) -> Result<T, i32> {
    let request = encode_message(request).unwrap();
    let (mut out, mut n) = (vec![0; TL_MAX_ANSWER_BYTES], 0);
    let (req, dst) = (request.as_ptr(), out.as_mut_ptr());
    // SAFETY: the request and the output are separate, live buffers of the lengths passed.
    let rc = unsafe { tl_call(op, req, request.len(), dst, out.len(), &mut n) };
    match rc {
        TL_OK => Ok(decode_message(&out[..n]).unwrap()),
        _ => Err(rc),
    }
}

fn chunk(stream: u64, mode: u32, input: &[u8]) -> Result<Vec<u8>, i32> {
    let (mut out, mut n) = (vec![0; input.len() + AEAD_TAG_LEN], 0);
    let (ptr, cap) = (out.as_mut_ptr(), out.len());
    // SAFETY: input and output are separate, live buffers of the lengths passed.
    let rc =
        unsafe { tl_stream_chunk(stream, mode, input.as_ptr(), input.len(), ptr, cap, &mut n) };
    out.truncate(n);
    (rc == TL_OK).then_some(out).ok_or(rc)
}

fn finish(stream: u64) -> Result<Vec<u8>, i32> {
    let (mut out, mut n) = (vec![0; TL_MAX_ANSWER_BYTES], 0);
    // SAFETY: the output is a live buffer of the length passed.
    let rc = unsafe { tl_stream_finish(stream, out.as_mut_ptr(), out.len(), &mut n) };
    out.truncate(n);
    (rc == TL_OK).then_some(out).ok_or(rc)
}

type Trust = (String, TrustDocs);
type Lists = (Vec<String>, Vec<String>);
/// A broker's public key, the image that its token names, and the worker policy it serves.
type Broker = ([u8; 32], (String, String));
/// `sealed`: the body of `/park`, the grant's digest, the broker's boot id and the broker.
type Sealed = ((Vec<u8>, String), (String, Broker));
/// `collected`: five texts, then every member's metadata and key.
type Collected = (Vec<String>, BTreeMap<String, Member>);
type Member = (MemberCipherMeta, Zeroizing<[u8; 32]>);
type ParkedFields = ((Broker, JobBinding), ((String, i64), (Lists, (i64, i64))));
type DocFields = ((Vec<u8>, String), (Vec<u8>, Vec<u8>));
type CollectRequest = ((Trust, Lists), (ParkedFields, (DocFields, [u8; 32])));

/// What the client remembers about a parked job.
struct Parked {
    binding: JobBinding,
    grant_digest: String,
    broker_pub: [u8; 32],
    broker_image: String,
    policy_sha256: String,
    weights: String,
    input_manifest: Vec<u8>,
    bundle: Vec<u8>,
}

/// Encrypts the bundle `b0`. Returns it with its key and metadata.
fn sealed_bundle(
    job: &str,
    tenant: &str,
    messages: &[u8],
) -> (Vec<u8>, ([u8; 32], MemberCipherMeta)) {
    let request = (job.to_string(), (tenant.to_string(), "b0".to_string()));
    let sealer = call(TL_OP_SEALER_NEW, &request).unwrap();
    // A full chunk is never sent as the last one, so the kernel also opens an empty last chunk.
    let (full, last) = messages.as_chunks::<MEMBER_CHUNK_BYTES>();
    let full = full
        .iter()
        .map(|part| chunk(sealer, TL_CHUNK_SEAL, part).unwrap());
    let mut bundle: Vec<u8> = full.flatten().collect();
    bundle.extend(chunk(sealer, TL_CHUNK_SEAL_LAST, last).unwrap());
    (bundle, decode_message(&finish(sealer).unwrap()).unwrap())
}

/// Checks a broker's signed answer to `/park` or `/cancel`: its status, and how many VMs of how many
/// had the keys.
fn verify_ack(parked: &Parked, schema: &str, ack: &[u8]) -> Result<(String, (u64, u64)), i32> {
    let grant = (parked.grant_digest.clone(), NOW + 3600);
    let expected = (parked.binding.clone(), grant);
    let signer = (parked.broker_pub, schema.to_string());
    call(TL_OP_VERIFY_ACK, &(signer, (expected, ack.to_vec())))
}

impl Rig {
    /// Verifies the trust documents and the broker, then parks a job for it.
    fn park(&self, job: &str, seq: u64, prev: Option<String>) -> Parked {
        type Release = ((u64, String), u64);
        let trust = (NOW, self.trust());
        let verified: (Release, Release) = call(TL_OP_VERIFY_TRUST, &trust).unwrap();
        assert_eq!(verified.0 .0 .0, 5, "the policy's version");

        let (nonce_id, nonce): (u64, [u8; 32]) = call(TL_OP_NONCE_BEGIN, &NOW).unwrap();
        let evidence: BrokerEvidence = decode_message(&self.attest(&nonce)).unwrap();
        let (_, tenant_pub) = ed25519_from_seed(&TENANT_SEED).unwrap();
        let tenant = sha256_hex(&tenant_pub);
        let (bundle, (key, meta)) = sealed_bundle(job, &tenant, &self.messages);
        let entries = vec![("b0".to_string(), meta)];
        let (input_manifest, input_sha256): (Vec<u8>, String) =
            call(TL_OP_INPUT_MANIFEST, &entries).unwrap();
        assert_eq!(input_sha256, sha256_hex(&input_manifest));

        let grant_id = format!("grant-{job}");
        let terms = (
            (job.to_string(), (grant_id.clone(), tenant.clone())),
            ((seq, prev.clone()), input_sha256.clone()),
        );
        let keys = KeyBundle {
            bundle_keys: [("b0".into(), Zeroizing::new(key))].into(),
            client_export_pubkey: HpkeKey::from_secret(&CLIENT_SECRET).public(),
        };
        let limits = (self.allowed(), (NOW + 3600, 1u64));
        let request = (
            (trust, (Lists::default(), nonce_id)),
            ((evidence, TENANT_SEED), (terms, (keys, limits))),
        );
        let ((park, grant_digest), (broker_boot_id, (broker_pub, (broker_image, policy_sha256)))): Sealed =
            call(TL_OP_SEAL_GRANT, &request).unwrap();

        let ack = self.http("POST", "/park", park).unwrap();
        let binding = JobBinding {
            job_id: job.into(),
            grant_id,
            tenant_id: tenant,
            seq,
            prev_manifest_hash: prev,
            input_manifest_sha256: input_sha256,
            broker_boot_id,
        };
        let parked = Parked {
            binding,
            grant_digest,
            broker_pub,
            broker_image,
            policy_sha256,
            weights: self.weights.clone(),
            input_manifest,
            bundle,
        };
        let answer = verify_ack(&parked, PARK_ACK_V4, &ack);
        assert_eq!(answer, Ok(("parked".into(), (0, 0))));
        parked
    }

    fn trust(&self) -> Trust {
        (self.world.roots_sha256.clone(), self.world.docs.clone())
    }

    fn allowed(&self) -> Lists {
        (vec![worker_image()], vec![self.weights.clone()])
    }

    /// The client's check of a collected result.
    fn collect_request(&self, parked: &Parked, vm: &Finished) -> CollectRequest {
        let job = (
            (
                (
                    parked.broker_pub,
                    (parked.broker_image.clone(), parked.policy_sha256.clone()),
                ),
                parked.binding.clone(),
            ),
            (
                (parked.grant_digest.clone(), NOW + 3600),
                (self.allowed(), (NOW, NOW + 86_400)),
            ),
        );
        let docs = (
            (vm.receipt.clone(), vm.worker_jwt.clone()),
            (vm.reply.manifest.clone(), vm.reply.wrapped_keys.clone()),
        );
        (
            (self.trust(), Lists::default()),
            (job, (docs, CLIENT_SECRET)),
        )
    }
}

/// Opens one result file through the C ABI, chunk by chunk.
fn open_member(
    parked: &Parked,
    member: &Member,
    name: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, i32> {
    let made_by = (worker_image(), parked.weights.clone());
    let request = (
        (parked.binding.clone(), made_by),
        (name.to_string(), member.clone()),
    );
    let opener = call(TL_OP_OPENER_NEW, &request)?;
    let mut plain = Vec::new();
    for part in ciphertext.chunks(MEMBER_CHUNK_BYTES + AEAD_TAG_LEN) {
        match chunk(opener, TL_CHUNK_OPEN, part) {
            Ok(part) => plain.extend(part),
            Err(rc) => {
                // Whatever came before a bad chunk must not count as a finished file.
                assert!(finish(opener).is_err());
                return Err(rc);
            }
        }
    }
    finish(opener).map(|_| plain)
}

// ---- The servers around the job --------------------------------------------------------------

/// Everything outside the worker VMs, and a folder that disappears at the end.
struct Rig {
    world: Arc<World>,
    server: Server,
    dir: PathBuf,
    pins: Vec<ArtifactPin>,
    files: BTreeMap<&'static str, Vec<u8>>,
    weights: String,
    messages: Vec<u8>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        for vm in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let open = std::fs::Permissions::from_mode(0o700);
            let _ = std::fs::set_permissions(vm.path().join("artifacts"), open.clone());
            let _ = std::fs::set_permissions(vm.path().join("artifacts/weights"), open.clone());
            let _ = std::fs::set_permissions(vm.path().join("artifacts/weights/base"), open);
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// One file of a plain USTAR archive.
fn tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
    let mut head = [0; 512];
    let size = format!("{:011o}\0", data.len());
    for (at, field) in [
        (0, name.as_bytes()),
        (100, b"0000644\0"),
        (108, b"0000000\0"),
        (116, b"0000000\0"),
        (124, size.as_bytes()),
        (136, b"00000000000\0"),
        (148, b"        "),
        (156, b"0"),
        (257, b"ustar\x0000"),
    ] {
        head[at..at + field.len()].copy_from_slice(field);
    }
    let sum: u32 = head.iter().map(|b| u32::from(*b)).sum();
    head[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut entry = [&head, data].concat();
    entry.resize(entry.len().next_multiple_of(512), 0);
    entry
}

/// Accepts `count` connections and answers each one's request with `reply`.
fn answer(
    socket: &Path,
    count: usize,
    reply: impl Fn(&str, &str, &[u8]) -> String + Send + 'static,
) -> std::thread::JoinHandle<()> {
    let listener = UnixListener::bind(socket).unwrap();
    std::thread::spawn(move || {
        for _ in 0..count {
            let (mut sock, _) = listener.accept().unwrap();
            let mut br = BufReader::new(&sock);
            let head = read_head(&mut br, 16 * 1024, 1024 * 1024).unwrap();
            let mut body = vec![0; head.content_len];
            br.read_exact(&mut body).unwrap();
            let auth = head.headers.get("authorization").map_or("", String::as_str);
            let body = reply(&head.target, auth, &body);
            let head = format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            sock.write_all((head + &body).as_bytes()).unwrap();
            end_answer(sock);
        }
    })
}

/// The Confidential Space launcher of one VM: signs whatever nonces it is asked to.
fn launcher(world: &Arc<World>, socket: &Path, instance: &str) -> std::thread::JoinHandle<()> {
    let (world, instance) = (Arc::clone(world), instance.to_string());
    answer(socket, 1, move |target, _, body| {
        assert_eq!(target, "/v1/token");
        let mut request = Obj::parse_strict(body).unwrap();
        let nonces: Vec<String> = request.take("nonces").unwrap();
        match request.take::<String>("audience").unwrap().as_str() {
            BROKER_AUDIENCE_V4 => world.broker_jwt(NOW, &nonces),
            WORKER_AUDIENCE_V4 => world.worker_jwt(&instance, NOW, &nonces),
            other => panic!("unexpected audience {other}"),
        }
    })
}

impl Rig {
    fn new(name: &str) -> Self {
        // Unix socket paths are short, so this does not use the long temporary folder of macOS.
        let dir = PathBuf::from(format!("/tmp/tl-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let code = [
            tar_entry("closed_box/__init__.py", b""),
            tar_entry(
                "closed_box/entry.py",
                include_bytes!("e2e/closed_box_entry.py"),
            ),
            vec![0; 1024],
        ];
        let (code, weights) = (code.concat(), b"weights".to_vec());
        let closed_pins = format!(
            r#"{{"closed_code":{{"sha256":"{}","size":{}}},"weights":{{"files":[{{"path":"base/model.safetensors","sha256":"{}","size":{}}}]}}}}"#,
            sha256_hex(&code),
            code.len(),
            sha256_hex(&weights),
            weights.len(),
        );
        let files = BTreeMap::from([
            (CLOSED_CODE, code),
            (RUNTIME_MANIFEST, closed_pins.into_bytes()),
            ("weights/base/model.safetensors", weights),
        ]);
        let pins = files.iter().map(|(rel_path, data)| ArtifactPin {
            rel_path,
            size: data.len() as u64,
            sha256: sha256(data),
        });
        let pins: Vec<_> = pins.collect();
        // The policy names the weights that the kernel derives from its pins.
        let weights = ArtifactHashes::of(&pins).unwrap().weights;
        let policy = worker_policy(5).val("allowed_weights_hashes", text(&[&weights]));
        let world = Arc::new(World::with_policy(&policy));

        let trust = world.verify();
        let cfg = BrokerConfig::default();
        let broker = BrokerState::new(cfg, trust.roots, trust.worker_policy).unwrap();
        let socket = dir.join("broker-launcher.sock");
        let signer = launcher(&world, &socket, "");
        let nonces = broker.boot_nonces().unwrap();
        let jwt = fetch_launcher_pki_token(&socket, BROKER_AUDIENCE_V4, &nonces, TIMEOUT);
        broker.refresh_boot_token(jwt.unwrap(), NOW);
        signer.join().unwrap();
        Self {
            server: Server::new(Arc::new(broker), "relay".into()),
            world,
            dir,
            pins,
            files,
            weights,
            // Exactly one full chunk, so that the results, which add to it, need a second one.
            messages: vec![b'm'; MEMBER_CHUNK_BYTES],
        }
    }

    /// Sends a request to the broker and returns its binary answer, or its refusal.
    fn http(&self, method: &str, target: &str, body: Vec<u8>) -> Result<Vec<u8>, (u16, String)> {
        let head = ParsedHead {
            method: method.into(),
            target: target.into(),
            headers: [("x-broker-relay-token".into(), "relay".into())].into(),
            content_len: body.len(),
        };
        let (status, body) = self.server.handle(&head, &body, NOW);
        match status {
            200 => Ok(body),
            _ => {
                let mut refusal = Obj::parse_strict(&body).unwrap();
                Err((status, refusal.take("error").unwrap()))
            }
        }
    }

    fn attest(&self, nonce: &[u8; 32]) -> Vec<u8> {
        let target = format!("/attest?nonce={}", tl_tee_core::hex_encode(nonce));
        self.http("GET", &target, vec![]).unwrap()
    }
}

// ---- A worker VM -----------------------------------------------------------------------------

/// What a finished VM leaves with the orchestrator.
struct Finished {
    reply: JobReply,
    members: BTreeMap<String, Vec<u8>>,
    receipt: Vec<u8>,
    worker_jwt: String,
}

/// The real box, except that it runs as the user who runs the tests, who must then keep its files.
struct SameUserBox(LiveBox);

impl BoxExecutor for SameUserBox {
    fn start_model(&mut self) -> Result<(), &'static str> {
        self.0.start_model()
    }

    fn run_box(&mut self, deadline: Duration) -> Result<(), &'static str> {
        self.0.run_box(deadline)
    }

    fn box_uid(&self) -> Option<u32> {
        None
    }
}

/// The orchestrator's end of the control channel.
struct Orchestrator(UnixStream);

impl Orchestrator {
    /// Sends a request and returns the answer's bytes and files.
    fn ask(&self, request: &(impl Fields + Clone), files: &[File]) -> (Vec<u8>, Vec<File>) {
        send_frame(&self.0, &encode_message(request).unwrap(), files).unwrap();
        let (answer, files) = recv_frame(&self.0).unwrap();
        let (code, body): (String, Vec<u8>) = decode_message(&answer).unwrap();
        assert_eq!(code, "");
        (body, files)
    }
}

fn python() -> String {
    let script = "import sys; assert sys.version_info >= (3, 10); print(sys.executable)";
    let found = Command::new("python3").args(["-I", "-c", script]).output();
    let found = found.expect("python3 3.10 or newer is needed");
    assert!(found.status.success(), "python3 is older than 3.10");
    String::from_utf8(found.stdout).unwrap().trim().into()
}

/// A VM that waits for its orchestrator.
struct Vm {
    dir: PathBuf,
    job_dir: PathBuf,
    channel: UnixStream,
    pid1: std::thread::JoinHandle<Result<(), &'static str>>,
    launcher: std::thread::JoinHandle<()>,
}

fn boot(rig: &Rig, instance: &str, job: &str) -> Vm {
    let dir = rig.dir.join(instance.to_string() + job);
    std::fs::create_dir(&dir).unwrap();
    let (artifacts_dir, job_dir) = (dir.join("artifacts"), dir.join("slot"));
    let e2e = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/e2e");
    let (stub, fake_vllm) = (
        format!("{e2e}/stub_without_seccomp.py"),
        format!("{e2e}/fake_vllm.py"),
    );
    let (python, pins, vllm_uds) = (python(), &rig.pins, dir.join("vllm.sock"));
    let vllm_api_key = Zeroizing::new(format!("key-of-{instance}"));
    let boxed = box_program(
        [&python, &stub],
        &[e2e],
        &artifacts_dir,
        &job_dir,
        pins,
        Box::new(|| Ok(())),
    );
    let path = Path::new(&python).parent().unwrap().display();
    let vllm = vllm_program(
        &fake_vllm,
        &artifacts_dir,
        &vllm_uds,
        &vllm_api_key,
        &[format!("PATH={path}:/usr/bin:/bin")],
        Box::new(|| Ok(())),
    );
    let (link, box_end) = UnixStream::pair().unwrap();
    let nothing = File::open("/dev/null").unwrap();
    let live = LiveBox {
        vllm: vllm.unwrap().park(nothing.into()).unwrap(),
        vllm_uds,
        vllm_api_key,
        cache_salt: "salt".into(),
        boxed: boxed.unwrap().park(box_end.into()).unwrap(),
        link,
    };
    let socket = dir.join("launcher.sock");
    let signer = launcher(&rig.world, &socket, instance);
    let cfg = KernelConfig {
        artifacts_dir,
        job_dir: job_dir.clone(),
        roots_sha256: rig.world.roots_sha256.clone(),
        hashes: ArtifactHashes::of(pins).unwrap(),
        pins: pins.clone(),
        clock: || Ok(NOW),
    };
    // What `main.rs` runs always gives the files away.
    assert_eq!(live.box_uid(), Some(UID_BOX));
    let mut kernel = EnclaveKernel::new(SameUserBox(live), UdsLauncher(socket), cfg).unwrap();
    let (channel, control) = UnixStream::pair().unwrap();
    Vm {
        dir,
        job_dir,
        channel,
        pid1: std::thread::spawn(move || kernel.serve(&control)),
        launcher: signer,
    }
}

/// Boots a VM and drives it over its control channel, as an orchestrator would: it hands over the
/// artifacts, attests for `job`, collects the keys from the broker, and runs the job.
fn run_vm(
    rig: &Rig,
    instance: &str,
    job: &str,
    parked: &Parked,
) -> Result<Finished, (u16, String)> {
    let vm = boot(rig, instance, job);
    let (dir, orch) = (vm.dir, Orchestrator(vm.channel));
    let passed = |content: &[u8]| {
        let path = dir.join("passed");
        std::fs::write(&path, content).unwrap();
        File::open(&path).unwrap()
    };

    let names: Vec<String> = rig.files.keys().map(|name| name.to_string()).collect();
    // One name for each file: a new one is written for every descriptor.
    let files = rig.files.values().map(|data| {
        let file = passed(data);
        std::fs::remove_file(dir.join("passed")).unwrap();
        file
    });
    let files: Vec<_> = files.collect();
    let (nonce, _) = orch.ask(&names, &files);

    let attest = AttestRequest {
        job_id: job.into(),
        docs: rig.world.docs.clone(),
        evidence: rig.attest(&nonce.try_into().unwrap()),
    };
    let (request, _) = orch.ask(&attest, &[]);
    vm.launcher.join().unwrap();
    // The orchestrator needs to understand neither the request nor the answer that it passes on.
    let release = rig.http("POST", "/release", request.clone())?;
    let run = RunRequest {
        batch_id: "batch-1".into(),
        attempt_id: "attempt-1".into(),
        release: release.clone(),
        input_manifest: parked.input_manifest.clone(),
        bundle_names: vec!["b0".into()],
        deadline_secs: 60,
    };
    let (reply, files) = orch.ask(&run, &[passed(&parked.bundle)]);
    let reply: JobReply = decode_message(&reply).unwrap();
    assert_eq!(reply.error_code, "");
    assert!(reply.wiped && reply.slot_done_sig.len() == 64);
    assert!(!vm.job_dir.exists());
    assert_eq!(reply.member_names.len(), files.len());
    let members = reply.member_names.iter().zip(files);
    let members = members.map(|(name, mut file)| {
        let mut ciphertext = Vec::new();
        file.read_to_end(&mut ciphertext).unwrap();
        (name.clone(), ciphertext)
    });
    let members = members.collect();
    drop(orch);
    assert_eq!(vm.pid1.join().unwrap(), Ok(()));
    let (release, request): (Release, ReleaseRequest) = (
        decode_message(&release).unwrap(),
        decode_message(&request).unwrap(),
    );
    Ok(Finished {
        reply,
        members,
        receipt: release.receipt,
        worker_jwt: request.worker_jwt,
    })
}

// ---- The cloud, for the real orchestrator ----------------------------------------------------

/// Objects by name. The bucket's own name is `bucket`.
type Bucket = Mutex<BTreeMap<String, Vec<u8>>>;

/// Answers one request to the metadata server, the bucket or the broker.
fn cloud(rig: &Rig, bucket: &Bucket, job: &str, mut sock: TcpStream) {
    let mut br = BufReader::new(&sock);
    let head = read_broker_head(&mut br, 16 * 1024, 64 * 1024 * 1024).unwrap();
    let mut body = vec![0; head.content_len];
    br.read_exact(&mut body).unwrap();
    let header = |name: &str| head.headers.get(name).map_or("", String::as_str);
    let object = |name: &str| name.replace("%2F", "/");
    let target = head.target.as_str();
    let (status, answer) = if let Some(path) = target.strip_prefix("/computeMetadata/v1/instance/")
    {
        assert_eq!(header("metadata-flavor"), "Google");
        let value = match path {
            "attributes/tl-job" => job,
            "attributes/tl-relay-token" => "relay",
            "service-accounts/default/token" => r#"{"access_token":"cloud-token"}"#,
            other => panic!("unexpected metadata {other}"),
        };
        (200, value.as_bytes().to_vec())
    } else if let Some(name) = target.strip_prefix("/storage/v1/b/bucket/o/") {
        assert_eq!(header("authorization"), "Bearer cloud-token");
        let name = object(name.strip_suffix("?alt=media").unwrap());
        let found = bucket.lock().unwrap().get(&name).cloned();
        found.map_or((404, vec![]), |data| (200, data))
    } else if let Some(name) =
        target.strip_prefix("/upload/storage/v1/b/bucket/o?uploadType=media&name=")
    {
        assert_eq!(header("authorization"), "Bearer cloud-token");
        bucket.lock().unwrap().insert(object(name), body);
        (200, b"{}".to_vec())
    } else {
        rig.server.handle(&head, &body, NOW)
    };
    let head = format!(
        "HTTP/1.1 {status} \r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        answer.len()
    );
    sock.write_all(&[head.as_bytes(), &answer].concat())
        .unwrap();
}

/// Boots a VM with the real orchestrator. Returns whether it reported success, and the bucket.
fn run_orchestrator(rig: &Rig, instance: &str, job: &str, bucket: Bucket) -> (bool, Bucket) {
    let vm = boot(rig, instance, job);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let spec = format!(
        r#"{{"job_id":"{job}","batch_id":"batch-1","attempt_id":"attempt-1","broker_url":"http://{addr}","job_gcs_prefix":"gs://bucket/jobs/{job}","artifacts_gcs_prefix":"gs://bucket/pinned/","bundle_names":["b0"],"deadline_secs":60,"min_policy_version":5,"min_broker_release_version":1}}"#
    );
    let pins = vm.dir.join("closed-pins.json");
    std::fs::write(&pins, &rig.files[RUNTIME_MANIFEST]).unwrap();
    let tcb = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let ok = std::thread::scope(|scope| {
        let (bucket, spec) = (&bucket, &spec);
        scope.spawn(move || loop {
            let (sock, _) = listener.accept().unwrap();
            // An empty connection from below says that the orchestrator has ended.
            if sock.peek(&mut [0]).unwrap() == 0 {
                return;
            }
            scope.spawn(move || cloud(rig, bucket, spec, sock));
        });
        let channel = OwnedFd::from(vm.channel);
        let mut program = Command::new(python());
        program.arg("-I").arg(format!(
            "{tcb}/crates/tl-enclave-kernel/tests/e2e/orchestrator_on_localhost.py"
        ));
        program.arg(format!("{tcb}/orchestrator/orchestrator.py"));
        // The channel is its standard input here.
        program
            .arg(format!("http://{addr}"))
            .arg(&pins)
            .arg("0")
            .stdin(channel);
        let ok = program.status().unwrap().success();
        // `program` still holds this process's copy of the channel, and PID 1 waits for its end.
        drop(program);
        drop(TcpStream::connect(addr).unwrap());
        ok
    });
    // Also when the job failed: that is an answer like any other.
    assert_eq!(vm.pid1.join().unwrap(), Ok(()));
    (ok, bucket)
}

impl Rig {
    /// The bucket as the client leaves it for `job`, with the artifacts beside it.
    fn bucket(&self, job: &str, parked: &Parked) -> Bucket {
        let docs = &self.world.docs;
        let code = &self.files[CLOSED_CODE];
        let weights = &self.files["weights/base/model.safetensors"];
        let objects = [
            (format!("pinned/closed-code/{}.tar", sha256_hex(code)), code),
            (format!("pinned/weights/{}", sha256_hex(weights)), weights),
            (format!("jobs/{job}/trust/roots-v1.json"), &docs.roots),
            (format!("jobs/{job}/trust/worker-policy.json"), &docs.policy),
            (
                format!("jobs/{job}/trust/worker-policy.rekor.json"),
                &docs.policy_rekor,
            ),
            (
                format!("jobs/{job}/trust/broker-release.json"),
                &docs.broker_release,
            ),
            (
                format!("jobs/{job}/trust/broker-release.rekor.json"),
                &docs.broker_rekor,
            ),
            (
                format!("jobs/{job}/inputs/manifest.bin"),
                &parked.input_manifest,
            ),
            (format!("jobs/{job}/inputs/b0.bin"), &parked.bundle),
        ];
        Mutex::new(objects.map(|(name, data)| (name, data.clone())).into())
    }
}

/// The last thing the orchestrator writes.
fn done(outputs: &BTreeMap<String, Vec<u8>>) -> Obj {
    Obj::parse_strict(&outputs["done.json"]).unwrap()
}

/// What the orchestrator wrote for `job`, by its name under `outputs/`.
fn outputs(bucket: Bucket, job: &str) -> BTreeMap<String, Vec<u8>> {
    let prefix = format!("jobs/{job}/outputs/");
    let objects = bucket.into_inner().unwrap().into_iter();
    let ours = objects.filter_map(|(name, data)| Some((name.strip_prefix(&prefix)?.into(), data)));
    ours.collect()
}

// ---- The tests -------------------------------------------------------------------------------

#[test]
fn two_jobs_in_a_row_run_through_all_four_crates() {
    let rig = Rig::new("chain");
    let mut chain: (u64, Option<String>) = (0, None);
    for (seq, instance, job) in [(1, "111", "job-1"), (2, "222", "job-2")] {
        let prev = chain.1.clone();
        let parked = rig.park(job, seq, prev.clone());
        let vm = run_vm(&rig, instance, job, &parked).unwrap();
        let request = rig.collect_request(&parked, &vm);
        let (made, members): Collected = call(TL_OP_VERIFY_RESULT, &request).unwrap();
        let receipt = ReleaseReceiptV4::decode_and_verify(&vm.receipt, &parked.broker_pub);
        let runtime = receipt.unwrap().worker.runtime_manifest_hash;
        assert_eq!(
            made[1..],
            [
                worker_image(),
                rig.weights.clone(),
                runtime,
                instance.into()
            ]
        );
        assert!(vm.members.keys().eq(members.keys()));
        let mut opened = BTreeMap::new();
        for (name, ciphertext) in &vm.members {
            let plain = open_member(&parked, &members[name], name, ciphertext);
            opened.insert(name.as_str(), plain.unwrap());
        }
        let graph = [&rig.messages, ANSWER.as_bytes()].concat();
        assert!(graph.len() > MEMBER_CHUNK_BYTES && opened["graph.db"] == graph);
        let state = format!(r#"{{"answer": "{ANSWER}"}}"#);
        assert_eq!(opened["graph-state.json"], state.as_bytes());
        assert_eq!(opened["box_telemetry.json"], b"{}");
        assert!(opened.contains_key("kernel_telemetry.json") && opened.len() == 4);

        let step = ((seq, prev), made[0].clone());
        chain = call(TL_OP_ADVANCE_CHAIN, &(chain, step.clone())).unwrap();
        assert_eq!(chain, (seq, Some(made[0].clone())));
        // The same result cannot be accepted a second time.
        let replay = call::<(u64, Option<String>)>(TL_OP_ADVANCE_CHAIN, &(chain.clone(), step));
        assert!(replay.is_err());
    }
}

#[test]
fn the_real_orchestrator_takes_a_job_from_the_bucket_and_back() {
    let rig = Rig::new("orch");
    let parked = rig.park("job-o", 1, None);
    let (ok, bucket) = run_orchestrator(&rig, "333", "job-o", rig.bucket("job-o", &parked));
    let mut made = outputs(bucket, "job-o");
    let mut done = done(&made);
    assert_eq!(done.take::<String>("code").unwrap(), "");
    assert!(ok && done.take::<bool>("wiped").unwrap());
    assert_eq!(done.take::<Vec<u8>>("slot_done_sig_b64").unwrap().len(), 64);

    let mut take = |name: &str| made.remove(name).unwrap();
    let vm = Finished {
        receipt: take("receipt.bin"),
        worker_jwt: String::from_utf8(take("worker.jwt")).unwrap(),
        reply: JobReply {
            manifest: take("manifest.bin"),
            wrapped_keys: take("wrapped_keys.bin"),
            ..JobReply::default()
        },
        members: BTreeMap::new(),
    };
    let request = rig.collect_request(&parked, &vm);
    let (_, members): Collected = call(TL_OP_VERIFY_RESULT, &request).unwrap();
    let mut names: Vec<String> = done.take("members").unwrap();
    names.sort();
    assert!(names.iter().eq(members.keys()));
    for (name, member) in &members {
        let sealed = take(&format!("members/{name}"));
        let plain = open_member(&parked, member, name, &sealed).unwrap();
        if name == "graph.db" {
            assert!(plain.ends_with(ANSWER.as_bytes()));
        }
    }
    // Nothing else left the VM.
    assert!(made.keys().eq(["done.json", "status.json"]));
}

#[test]
fn the_real_orchestrator_says_why_a_job_failed_and_uploads_no_result() {
    let rig = Rig::new("orch-bad");
    let parked = rig.park("job-b", 1, None);
    let bucket = rig.bucket("job-b", &parked);
    let mut spoiled = parked.bundle.clone();
    spoiled[0] ^= 1;
    let input = "jobs/job-b/inputs/b0.bin".to_string();
    bucket.lock().unwrap().insert(input, spoiled);
    let (ok, bucket) = run_orchestrator(&rig, "444", "job-b", bucket);
    let made = outputs(bucket, "job-b");
    let mut done = done(&made);
    let code: String = done.take("code").unwrap();
    assert_eq!(code, "job_bundle_decrypt_failed");
    // The failed job still frees its slot.
    assert!(done.take::<bool>("wiped").unwrap());
    assert_eq!(done.take::<Vec<u8>>("slot_done_sig_b64").unwrap().len(), 64);
    assert!(!ok && made.keys().eq(["done.json", "status.json"]));
}

/// The body of `/cancel` for the grant `grant_digest` at the broker that `parked` names.
fn cancel_body(parked: &Parked, grant_digest: &str) -> Vec<u8> {
    let job = &parked.binding;
    let at = (job.broker_boot_id.clone(), grant_digest.to_string());
    let request = (
        TENANT_SEED,
        (job.job_id.clone(), (job.tenant_id.clone(), at)),
    );
    let sig: ([u8; 32], [u8; 32]) = call(TL_OP_SIGN_CANCEL, &request).unwrap();
    let body = (job.job_id.clone(), [sig.0, sig.1].concat());
    encode_message(&body).unwrap().to_vec()
}

#[test]
fn a_real_broker_takes_the_clients_cancel_and_the_client_its_answer() {
    let rig = Rig::new("cancel");
    let cancel = |body: Vec<u8>| rig.http("POST", "/cancel", body);
    let first = rig.park("job-1", 1, None);
    let second = rig.park("job-2", 1, None);

    // A signature for another grant is refused, and the job goes on.
    let wrong = cancel_body(&first, &second.grant_digest);
    assert_eq!(cancel(wrong).unwrap_err().0, 401);
    run_vm(&rig, "111", "job-1", &first).unwrap();

    // One job ran and one did not, and the signed answers say which.
    for (parked, served) in [(&first, 1), (&second, 0)] {
        let body = cancel_body(parked, &parked.grant_digest);
        let ack = cancel(body.clone()).unwrap();
        let answer = verify_ack(parked, CANCEL_ACK_V4, &ack);
        assert_eq!(answer, Ok(("cancelled".into(), (served, 1))));
        assert_eq!(cancel(body).unwrap(), ack, "a retry gets the same answer");

        // The texts end with the two counts, one digit each after its length.
        let mut tampered = ack.clone();
        let served_at = ack.len() - 64 - 1 - 4 - 1;
        assert_eq!(ack[served_at], b'0' + u8::try_from(served).unwrap());
        tampered[served_at] ^= 1;
        let bad = Err(TL_ERR_CRYPTO);
        assert_eq!(verify_ack(parked, CANCEL_ACK_V4, &tampered), bad);
        assert_eq!(verify_ack(parked, PARK_ACK_V4, &ack), bad);
    }
    let refused = refused_release(&rig, "222", "job-2");
    assert_eq!(refused, (409, "grant_not_found_or_consumed".into()));

    // The broker's real answer does not pass for another grant or another boot.
    let ack = cancel(cancel_body(&second, &second.grant_digest)).unwrap();
    let mut other = rig.park("job-3", 1, None);
    other.binding = second.binding.clone();
    let bad = Err(TL_ERR_CRYPTO);
    assert_eq!(verify_ack(&other, CANCEL_ACK_V4, &ack), bad, "digest");
    other.grant_digest.clone_from(&second.grant_digest);
    assert!(verify_ack(&other, CANCEL_ACK_V4, &ack).is_ok());
    other.binding.broker_boot_id = "0b".repeat(32);
    assert_eq!(verify_ack(&other, CANCEL_ACK_V4, &ack), bad, "boot");
}

/// The relay keeps every request it carried. A broker that started again has the job id free.
#[test]
fn an_old_cancel_does_nothing_to_the_same_job_parked_again() {
    let old = Rig::new("cancel-old");
    let replayed = old.park("job-1", 1, None);
    let replayed = cancel_body(&replayed, &replayed.grant_digest);
    let new = Rig::new("cancel-new");
    let parked = new.park("job-1", 1, None);
    let refused = new.http("POST", "/cancel", replayed);
    assert_eq!(refused.unwrap_err().0, 401);
    run_vm(&new, "111", "job-1", &parked).unwrap();
}

#[test]
fn a_vm_that_already_got_keys_gets_no_second_job() {
    let rig = Rig::new("burned");
    let first = rig.park("job-1", 1, None);
    run_vm(&rig, "111", "job-1", &first).unwrap();
    let second = rig.park("job-2", 1, None);
    // The same machine started again: new keys and a new, genuine token, but the same instance.
    let refused = refused_release(&rig, "111", "job-2");
    assert_eq!(refused, (409, "instance_id_already_burned".into()));
    // The grant is untouched, and another machine can still have it.
    run_vm(&rig, "222", "job-2", &second).unwrap();
}

/// Attests a fresh worker key for `job` and returns the broker's refusal.
fn refused_release(rig: &Rig, instance: &str, job: &str) -> (u16, String) {
    let evidence: BrokerEvidence = decode_message(&rig.attest(&[0xab; 32])).unwrap();
    let challenge = BrokerChallengeV4::open_self_signed(&evidence.challenge, |c| &c.sign_pub);
    let challenge = challenge.unwrap();
    let hashes = ArtifactHashes::of(&rig.pins).unwrap();
    let worker = WorkerClaim {
        x25519_pub: HpkeKey::generate().unwrap().public(),
        ed25519_pub: [4; 32],
        weights_hash: hashes.weights,
        runtime_manifest_hash: hashes.runtime_manifest,
    };
    let nonces = worker.eat_nonces(&sha256(&evidence.challenge), &challenge.broker_boot_id, job);
    let request = ReleaseRequest {
        job_id: job.into(),
        challenge_id: challenge.challenge_id,
        worker,
        worker_jwt: rig.world.worker_jwt(instance, NOW, &nonces.unwrap()),
    };
    let request = encode_message(&request).unwrap().to_vec();
    rig.http("POST", "/release", request)
        .expect_err("a refusal")
}

#[test]
fn the_client_refuses_tampered_and_revoked_results() {
    let rig = Rig::new("refuse");
    let parked = rig.park("job-1", 1, None);
    let vm = run_vm(&rig, "111", "job-1", &parked).unwrap();
    let request = rig.collect_request(&parked, &vm);
    let collect = |request: &CollectRequest| call::<Collected>(TL_OP_VERIFY_RESULT, request);
    let (_, members) = collect(&request).unwrap();

    // A changed, shortened, reordered or swapped file never finishes.
    let member = |name: &str| vm.members[name].clone();
    let graph = member("graph.db");
    let split = MEMBER_CHUNK_BYTES + AEAD_TAG_LEN;
    let mut changed = graph.clone();
    *changed.last_mut().unwrap() ^= 1;
    let mut early = graph.clone();
    early[0] ^= 1;
    for bad in [
        changed,
        early,
        graph[..graph.len().min(split) - 1].to_vec(),
        [&graph[1..], &graph[..1]].concat(),
        member("graph-state.json"),
        vec![],
    ] {
        assert!(open_member(&parked, &members["graph.db"], "graph.db", &bad).is_err());
    }

    // One flipped bit in any signed or sealed document.
    let flips: [fn(&mut DocFields); 3] = [
        |docs| docs.0 .0[60] ^= 1,
        |docs| docs.1 .0[60] ^= 1,
        |docs| docs.1 .1[60] ^= 1,
    ];
    for (i, flip) in flips.into_iter().enumerate() {
        let mut request = request.clone();
        flip(&mut request.1 .1 .0);
        assert_eq!(collect(&request).err(), Some(TL_ERR_CRYPTO), "{i}");
    }

    // Another policy that is just as well signed, logged and in time, of the same version or a later one.
    for version in [5, 6] {
        let zones = text(&["us-", "eu-"]);
        let policy = worker_policy(version).val("allowed_zone_prefixes", zones);
        let published = rig.world.publish_policy(&policy);
        let mut request = request.clone();
        let docs = &mut request.0 .0 .1;
        (docs.policy, docs.policy_rekor) = (published.envelope, published.rekor);
        assert!(docs.verify(&rig.world.roots_sha256, NOW).is_ok());
        assert_eq!(collect(&request).err(), Some(TL_ERR_TRUST), "{version}");
    }

    // Revoked since: said apart from every other failure, with or without the prefix.
    let bare = rig.weights.strip_prefix("sha256:").unwrap().to_string();
    let revoked = Some(TL_ERR_REVOKED);
    for (images, weights, want) in [
        (vec![worker_image()], vec![], revoked),
        (vec![], vec![rig.weights.clone()], revoked),
        (vec![], vec![bare], revoked),
        // The broker had the keys as well.
        (vec![broker_image()], vec![], revoked),
        (vec![digest("ee")], vec![digest("ee")], None),
    ] {
        let mut request = request.clone();
        request.0 .1 = (images, weights);
        assert_eq!(collect(&request).err(), want, "{:?}", request.0 .1);
    }
}
