//! What the end-to-end tests share: the client through its C ABI, the servers around a job, and a
//! worker VM, which finds its job by itself. A test brings the closed side as [`Closed`] and the inputs
//! of each job as [`Bundles`].
//! Its root must name `tl_enclave_kernel::json_out`, which the test kit looks for there.
#![allow(dead_code)] // each test file uses its own part

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use tl_enclave_kernel::artifacts::{ArtifactHashes, ArtifactPin, CLOSED_CODE, RUNTIME_MANIFEST};
use tl_enclave_kernel::drive::{self, Machine};
use tl_enclave_kernel::gcp::Cloud;
use tl_enclave_kernel::http1::{fetch_launcher_pki_token, read_head};
use tl_enclave_kernel::jail::UID_BOX;
use tl_enclave_kernel::job::{BoxExecutor, EnclaveKernel, KernelConfig, UdsLauncher};
use tl_enclave_kernel::live::{box_program, vllm_program, LiveBox};
use tl_ffi::*;
use tl_key_broker::http::Server;
use tl_key_broker::http1::ParsedHead;
use tl_key_broker::state::{BrokerConfig, BrokerState};
use tl_tee_core::attest::BrokerEvidence;
use tl_tee_core::crypto::{ed25519_from_seed, sha256, sha256_hex, HpkeKey, AEAD_TAG_LEN};
use tl_tee_core::json::Obj;
use tl_tee_core::stream::MEMBER_CHUNK_BYTES;
use tl_tee_core::trust::TrustDocs;
use tl_tee_core::wire::{
    decode_message, encode_message, Fields, JobBinding, KeyBundle, MemberCipherMeta,
    BROKER_AUDIENCE_V4, PARK_ACK_V4, WORKER_AUDIENCE_V4,
};
use zeroize::Zeroizing;

pub mod cloud;
use cloud::{Reply, Routes};
#[path = "../../../tl-tee-core/tests/testkit/mod.rs"]
pub mod testkit;
use testkit::{end_answer, text, worker_image, worker_policy, JsonOut, World, NOW};

const TIMEOUT: Duration = Duration::from_secs(20);
/// Every pause is counted in these. No limit on a wait is shorter than in a real VM.
const SECOND: Duration = Duration::from_millis(5);
pub const TENANT_SEED: [u8; 32] = [7; 32];
const CLIENT_SECRET: [u8; 32] = [5; 32];

const RELAY: &str = "relay";

/// The folder of the Python stand-ins.
pub const E2E: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/e2e");

/// A job's inputs by name. The box finds each as `in/<name>.bin`.
pub type Bundles = Vec<(String, Vec<u8>)>;

/// The closed side of a worker VM.
pub struct Closed {
    /// The plain USTAR archive that is pinned as `closed-code.tar`.
    pub code: Vec<u8>,
    /// Where the closed code finds the image's own Python packages.
    pub import_paths: Vec<String>,
    /// The program that stands in for `vllm`.
    pub vllm: String,
}

// ---- The client, through the C ABI only ------------------------------------------------------

/// One operation: the request's fields in, the answer's fields out, or the status.
pub fn call<T: Fields + Default>(op: u32, request: &(impl Fields + Clone)) -> Result<T, i32> {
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
/// Images, then weights.
type Lists = (Vec<String>, Vec<String>);
/// A broker's public key, the image that its token names, and the worker policy it serves.
type Broker = ([u8; 32], (String, String));
/// `sealed`: the body of `/park`, the grant's digest, the broker's boot id and the broker.
type Sealed = ((Vec<u8>, String), (String, Broker));
/// `collected`: five texts, then every member's metadata and key.
pub type Collected = (Vec<String>, BTreeMap<String, Member>);
pub type Member = (MemberCipherMeta, Zeroizing<[u8; 32]>);
type ParkedFields = ((Broker, JobBinding), ((String, i64), (Lists, (i64, i64))));
pub type DocFields = ((Vec<u8>, String), (Vec<u8>, Vec<u8>));
pub type CollectRequest = ((Trust, Lists), (ParkedFields, (DocFields, [u8; 32])));

/// What the client remembers about a parked job.
pub struct Parked {
    pub binding: JobBinding,
    pub grant_digest: String,
    pub broker_pub: [u8; 32],
    broker_image: String,
    policy_sha256: String,
    weights: String,
    pub input_manifest: Vec<u8>,
    /// Encrypted.
    pub bundles: Bundles,
}

/// Encrypts one input. Returns it with its key and metadata.
fn sealed_bundle(
    job: &str,
    tenant: &str,
    name: &str,
    data: &[u8],
) -> (Vec<u8>, ([u8; 32], MemberCipherMeta)) {
    let request = (job.to_string(), (tenant.to_string(), name.to_string()));
    let sealer = call(TL_OP_SEALER_NEW, &request).unwrap();
    // A full chunk is never sent as the last one, so the kernel also opens an empty last chunk.
    let (full, last) = data.as_chunks::<MEMBER_CHUNK_BYTES>();
    let full = full
        .iter()
        .map(|part| chunk(sealer, TL_CHUNK_SEAL, part).unwrap());
    let mut bundle: Vec<u8> = full.flatten().collect();
    bundle.extend(chunk(sealer, TL_CHUNK_SEAL_LAST, last).unwrap());
    (bundle, decode_message(&finish(sealer).unwrap()).unwrap())
}

/// Checks a broker's signed answer to `/park` or `/cancel`: its status, and how many VMs of how many
/// had the keys.
pub fn verify_ack(parked: &Parked, schema: &str, ack: &[u8]) -> Result<(String, (u64, u64)), i32> {
    let grant = (parked.grant_digest.clone(), NOW + 3600);
    let expected = (parked.binding.clone(), grant);
    let signer = (parked.broker_pub, schema.to_string());
    call(TL_OP_VERIFY_ACK, &(signer, (expected, ack.to_vec())))
}

impl Rig {
    /// Verifies the trust documents and the broker, then parks a job for it.
    pub fn park(&self, job: &str, seq: u64, prev: Option<String>, inputs: &Bundles) -> Parked {
        type Release = ((u64, String), u64);
        let trust = (NOW, self.trust());
        let verified: (Release, Release) = call(TL_OP_VERIFY_TRUST, &trust).unwrap();
        assert_eq!(verified.0 .0 .0, 5, "the policy's version");

        let (nonce_id, nonce): (u64, [u8; 32]) = call(TL_OP_NONCE_BEGIN, &NOW).unwrap();
        let evidence: BrokerEvidence = decode_message(&self.attest(&nonce)).unwrap();
        let (_, tenant_pub) = ed25519_from_seed(&TENANT_SEED).unwrap();
        let tenant = sha256_hex(&tenant_pub);
        let (mut entries, mut bundle_keys) = (Vec::new(), BTreeMap::new());
        let mut bundles = Bundles::new();
        for (name, data) in inputs {
            let (bundle, (key, meta)) = sealed_bundle(job, &tenant, name, data);
            entries.push((name.clone(), meta));
            bundle_keys.insert(name.clone(), Zeroizing::new(key));
            bundles.push((name.clone(), bundle));
        }
        let (input_manifest, input_sha256): (Vec<u8>, String) =
            call(TL_OP_INPUT_MANIFEST, &entries).unwrap();
        assert_eq!(input_sha256, sha256_hex(&input_manifest));

        let grant_id = format!("grant-{job}");
        let terms = (
            (job.to_string(), (grant_id.clone(), tenant.clone())),
            ((seq, prev.clone()), input_sha256.clone()),
        );
        let keys = KeyBundle {
            bundle_keys,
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
            bundles,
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
    pub fn collect_request(&self, parked: &Parked, vm: &Finished) -> CollectRequest {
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
            (vm.manifest.clone(), vm.wrapped_keys.clone()),
        );
        (
            (self.trust(), Lists::default()),
            (job, (docs, CLIENT_SECRET)),
        )
    }

    /// Verifies a finished job and opens every result file, as the client does. Returns the five texts
    /// of [`Collected`] and the files.
    pub fn collect(
        &self,
        parked: &Parked,
        vm: &Finished,
    ) -> (Vec<String>, BTreeMap<String, Vec<u8>>) {
        let request = self.collect_request(parked, vm);
        let (made, members): Collected = call(TL_OP_VERIFY_RESULT, &request).unwrap();
        assert!(vm.members.keys().eq(members.keys()));
        let open = |(name, sealed): (&String, &Vec<u8>)| {
            let plain = open_member(parked, &members[name], name, sealed).unwrap();
            let raw = tl_tee_core::stream::unpad_result_member(&plain).unwrap();
            (name.clone(), raw.to_vec())
        };
        (made, vm.members.iter().map(open).collect())
    }
}

/// The client's record of the last result it accepted: its number and the hash of its manifest.
#[derive(Default)]
pub struct Chain((u64, Option<String>));

impl Chain {
    /// The hash that the next job has to name.
    pub fn prev(&self) -> Option<String> {
        self.0 .1.clone()
    }

    /// Accepts a verified result, and checks that it cannot be accepted a second time.
    pub fn advance(&mut self, seq: u64, manifest_sha256: &str) {
        let step = ((seq, self.prev()), manifest_sha256.to_string());
        self.0 = call(TL_OP_ADVANCE_CHAIN, &(self.0.clone(), step.clone())).unwrap();
        assert_eq!(self.0, (seq, Some(manifest_sha256.into())));
        let replay = call::<(u64, Option<String>)>(TL_OP_ADVANCE_CHAIN, &(self.0.clone(), step));
        assert!(replay.is_err());
    }
}

/// Opens one result file through the C ABI, chunk by chunk.
pub fn open_member(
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

const WEIGHTS: &str = "weights/base/model.safetensors";

/// Everything outside the worker VMs, and a folder that disappears at the end.
pub struct Rig {
    pub world: Arc<World>,
    server: Arc<Server>,
    dir: PathBuf,
    pub pins: Vec<ArtifactPin>,
    files: BTreeMap<&'static str, Vec<u8>>,
    pub weights: String,
    import_paths: Vec<String>,
    vllm: String,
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
    pub fn new(name: &str, closed: Closed) -> Self {
        // Unix socket paths are short, so this does not use the long temporary folder of macOS.
        let dir = PathBuf::from(format!("/tmp/tl-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let (code, weights) = (closed.code, b"weights".to_vec());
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
            (WEIGHTS, weights),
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
            server: Arc::new(Server::new(Arc::new(broker), RELAY.into())),
            world,
            dir,
            pins,
            files,
            weights,
            import_paths: closed.import_paths,
            vllm: closed.vllm,
        }
    }

    /// Sends a request to the broker and returns its binary answer, or its refusal.
    pub fn http(
        &self,
        method: &str,
        target: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, (u16, String)> {
        let head = ParsedHead {
            method: method.into(),
            target: target.into(),
            headers: [("x-broker-relay-token".into(), RELAY.into())].into(),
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

    pub fn attest(&self, nonce: &[u8; 32]) -> Vec<u8> {
        let target = format!("/attest?nonce={}", tl_tee_core::hex_encode(nonce));
        self.http("GET", &target, vec![]).unwrap()
    }
}

// ---- What a worker VM finds in the cloud -----------------------------------------------------

/// The folders of the bucket that the artifacts, and a job of its own, are in.
const PINNED: &str = "bucket/pinned";
const JOB: &str = "bucket/job";

impl Rig {
    /// The broker's own server, as a VM reaches it. A scheduler, which has the relay token, adds it.
    fn broker(&self, relayed: bool) -> Routes {
        let server = Arc::clone(&self.server);
        Box::new(move |asked| {
            let mut head = ParsedHead {
                method: asked.method.clone(),
                target: asked.target.clone(),
                headers: asked.headers.clone(),
                content_len: asked.body.len(),
            };
            if relayed {
                let token = ("x-broker-relay-token".into(), RELAY.into());
                head.headers.extend([token]);
            }
            let (status, body) = server.handle(&head, &asked.body, NOW);
            Reply::new(status, body)
        })
    }

    /// Fills the bucket: the artifacts, and the trust documents in `folder`.
    fn fill(&self, far: &cloud::Cloud, folder: &str) {
        let docs = &self.world.docs;
        for (name, doc) in [
            ("roots-v1.json", &docs.roots),
            ("worker-policy.json", &docs.policy),
            ("worker-policy.rekor.json", &docs.policy_rekor),
            ("broker-release.json", &docs.broker_release),
            ("broker-release.rekor.json", &docs.broker_rekor),
        ] {
            far.put(&format!("{folder}/trust/{name}"), doc.clone());
        }
        let (code, weights) = (&self.files[CLOSED_CODE], &self.files[WEIGHTS]);
        let object = format!("{PINNED}/closed-code/{}.tar", sha256_hex(code));
        far.put(&object, code.clone());
        let object = format!("{PINNED}/weights/{}", sha256_hex(weights));
        far.put(&object, weights.clone());
    }

    /// The cloud of a VM that is made for one job, and the job's broker beside it.
    pub fn single(&self, job: &str, parked: &Parked) -> (cloud::Cloud, cloud::Server) {
        let far = cloud::Cloud::new(Box::new(|_| Reply::new(404, "")));
        let broker = cloud::serve(None, self.broker(false));
        let url = broker.addr;
        let names: Vec<_> = parked
            .bundles
            .iter()
            .map(|(n, _)| format!("{n:?}"))
            .collect();
        let names = names.join(",");
        let spec = format!(
            r#"{{"job_id":"{job}","batch_id":"batch-1","attempt_id":"attempt-1","broker_url":"http://{url}","job_gcs_prefix":"gs://{JOB}","artifacts_gcs_prefix":"gs://{PINNED}/","bundle_names":[{names}],"deadline_secs":60,"min_policy_version":5,"min_broker_release_version":1}}"#
        );
        far.set_attribute("tl-job", &spec);
        far.set_attribute("tl-relay-token", RELAY);
        self.fill(&far, JOB);
        far.put(
            &format!("{JOB}/inputs/manifest.bin"),
            parked.input_manifest.clone(),
        );
        for (name, sealed) in &parked.bundles {
            far.put(&format!("{JOB}/inputs/{name}.bin"), sealed.clone());
        }
        (far, broker)
    }

    /// The cloud of a VM of the scheduler, whose queue has the job `job-1`.
    pub fn scheduled(&self, parked: &Parked) -> (cloud::Cloud, Arc<cloud::Scheduler>) {
        assert_eq!(
            parked.binding.job_id, "job-1",
            "the stand-in knows no other"
        );
        let bundles = parked.bundles.iter().map(|(n, b)| (n.as_str(), &b[..]));
        let bundles: Vec<_> = [("manifest.bin", &parked.input_manifest[..])]
            .into_iter()
            .chain(bundles)
            .collect();
        let names: Vec<_> = bundles[1..].iter().map(|(n, _)| format!("{n:?}")).collect();
        let claim = cloud::claim(&format!("[{}]", names.join(",")));
        let scheduler = cloud::Scheduler::new(&[&claim], &bundles);
        let far = cloud::Cloud::new(scheduler.routes(self.broker(true)));
        far.set_attribute("tl-scheduler-url", cloud::SCHEDULER_URL);
        far.set_attribute("tl-worker-id", "worker-1");
        far.set_attribute("tl-artifacts-gcs-prefix", &format!("gs://{PINNED}"));
        self.fill(&far, PINNED);
        (far, scheduler)
    }
}

/// What a VM for one job wrote, by its name under `outputs/`.
pub fn outputs(far: &cloud::Cloud) -> BTreeMap<String, Vec<u8>> {
    far.objects(&format!("{JOB}/outputs/"))
}

// ---- A worker VM -----------------------------------------------------------------------------

/// What a finished VM leaves for the client.
pub struct Finished {
    pub manifest: Vec<u8>,
    pub wrapped_keys: Vec<u8>,
    /// Encrypted.
    pub members: BTreeMap<String, Vec<u8>>,
    pub receipt: Vec<u8>,
    pub worker_jwt: String,
    /// What the stand-in for vLLM wrote beside its socket about the questions it got, if it does.
    pub asked: Vec<u8>,
}

impl Finished {
    /// From everything that was uploaded: four papers, and nothing else but the members.
    pub fn new(mut files: BTreeMap<String, Vec<u8>>) -> Self {
        let mut take = |name| files.remove(name).unwrap_or_else(|| panic!("no {name}"));
        Self {
            manifest: take("manifest.bin"),
            wrapped_keys: take("wrapped_keys.bin"),
            receipt: take("receipt.bin"),
            worker_jwt: String::from_utf8(take("worker.jwt")).unwrap(),
            members: files,
            asked: vec![],
        }
    }
}

/// The interpreter of the stand-ins.
pub fn python() -> String {
    let script = "import sys; assert sys.version_info >= (3, 10); print(sys.executable)";
    let found = Command::new("python3").args(["-I", "-c", script]).output();
    let found = found.expect("python3 3.10 or newer is needed");
    assert!(found.status.success(), "python3 is older than 3.10");
    String::from_utf8(found.stdout).unwrap().trim().into()
}

/// The real box, except that it runs as the user who runs the tests, who must then keep its files.
struct SameUserBox(LiveBox);

impl BoxExecutor for SameUserBox {
    fn start_model(&mut self) -> Result<(), &'static str> {
        self.0.start_model()
    }

    fn run_box(&mut self, deadline: Duration, cancelled: &AtomicBool) -> Result<(), &'static str> {
        self.0.run_box(deadline, cancelled)
    }

    fn stop_model(&mut self) -> Result<(), &'static str> {
        self.0.stop_model()
    }

    fn box_uid(&self) -> Option<u32> {
        None
    }
}

/// A VM that has started both programs' processes and not yet looked for its job.
pub struct Vm {
    kernel: EnclaveKernel<SameUserBox, UdsLauncher>,
    /// Whose folder is this, with everything that the VM keeps in memory.
    dir: PathBuf,
    /// Where the job's files are while it runs.
    pub job_dir: PathBuf,
    manifest: Vec<u8>,
    /// Of the box and the model server.
    pids: [i32; 2],
    launcher: std::thread::JoinHandle<()>,
}

/// Whether there is a process with this id.
pub fn is_running(pid: i32) -> bool {
    let mut kill = Command::new("/bin/kill");
    let asked = kill.args(["-0", &pid.to_string()]).output();
    asked.unwrap().status.success()
}

impl Vm {
    pub fn boot(rig: &Rig, instance: &str, job: &str) -> Self {
        let dir = rig.dir.join(instance.to_string() + job);
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        let (artifacts_dir, job_dir) = (dir.join("artifacts"), dir.join("slot"));
        let stub = format!("{E2E}/stub_without_seccomp.py");
        let import_paths: Vec<&str> = rig.import_paths.iter().map(String::as_str).collect();
        let (python, pins, vllm_uds) = (python(), &rig.pins, dir.join("vllm.sock"));
        let vllm_api_key = Zeroizing::new(format!("key-of-{instance}"));
        let boxed = box_program(
            [&python, &stub],
            &import_paths,
            &artifacts_dir,
            &job_dir,
            pins,
            Box::new(|| Ok(())),
        );
        let path = Path::new(&python).parent().unwrap().display();
        let vllm = vllm_program(
            &rig.vllm,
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
        let launcher = launcher(&rig.world, &socket, instance);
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
        let pids = [live.boxed.pid(), live.vllm.pid()];
        Self {
            kernel: EnclaveKernel::new(SameUserBox(live), UdsLauncher(socket), cfg).unwrap(),
            dir,
            job_dir,
            manifest: rig.files[RUNTIME_MANIFEST].clone(),
            pids,
            launcher,
        }
    }

    /// Does what PID 1 does after it started: everything until the VM's end. However the job ended,
    /// neither a program nor a file of it may be left.
    pub fn drive(&mut self, far: &cloud::Cloud) -> Result<(), String> {
        let front = SocketAddr::from(far.front.addr);
        let near = Cloud::loopback(far.metadata.addr, front, &[&far.root], SECOND).unwrap();
        let scratch = self.dir.join("scratch");
        let machine = Machine {
            cloud: &near,
            manifest: &self.manifest,
            scratch: &scratch,
            finish_quantum_secs: 0,
            finish_jitter_max_ms: 0,
        };
        let ended = drive::run(&mut self.kernel, &machine);
        assert!(!self.job_dir.exists() && !self.dir.join("vllm.sock").exists());
        assert!(!self.pids.into_iter().any(is_running), "a program survived");
        assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0);
        ended
    }

    /// What the stand-in for vLLM wrote beside its socket.
    fn asked(self) -> Vec<u8> {
        self.launcher.join().unwrap();
        std::fs::read(self.dir.join("vllm.sock.asked")).unwrap_or_default()
    }
}

/// Boots a VM that was made for `job` and lets it run to its end. The error is what it reported.
pub fn run_vm(rig: &Rig, instance: &str, job: &str, parked: &Parked) -> Result<Finished, String> {
    let (far, _broker) = rig.single(job, parked);
    let mut vm = Vm::boot(rig, instance, job);
    vm.drive(&far)?;
    let mut made = outputs(&far);
    let mut done = Obj::parse_strict(&made.remove("done.json").unwrap()).unwrap();
    assert!(made.remove("status.json").is_some());
    assert_eq!(done.take::<String>("code").unwrap(), "");
    assert!(done.take::<bool>("wiped").unwrap());
    let sig: Vec<u8> = done.take("slot_done_sig_b64").unwrap();
    assert_eq!(sig.len(), 64);
    let short = |(name, data): (String, Vec<u8>)| match name.strip_prefix("members/") {
        Some(member) => (member.to_string(), data),
        None => (name, data),
    };
    let mut finished = Finished::new(made.into_iter().map(short).collect());
    let mut members: Vec<String> = done.take("members").unwrap();
    members.sort();
    assert!(finished.members.keys().eq(&members));
    finished.asked = vm.asked();
    Ok(finished)
}
