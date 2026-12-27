//! One job, once: a VM attests to one broker for one job, opens what the broker releases, runs the
//! box, seals its files, wipes, and refuses everything after that.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, Write};
use std::os::unix::fs::{fchown, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ring::signature::Ed25519KeyPair;
use tl_tee_core::attest::{
    verify_cs_pki_jwt, AttestationExpectation, AttestationRole, BrokerEvidence, TimeCheck,
    VerifiedAttestation,
};
use tl_tee_core::crypto::{
    ed25519_generate, ed25519_sign, hpke_seal, random_bytes, sha256, sha256_hex, HpkeKey,
    AEAD_TAG_LEN,
};
use tl_tee_core::json::{JsonValue, Obj};
use tl_tee_core::stream::{ChunkScope, MemberOpener, MemberSealer, MEMBER_CHUNK_BYTES};
use tl_tee_core::trust::TrustDocs;
use tl_tee_core::wire::{
    decode_message, encode_message, lists_weights, validate_id, Codec, Document, Fields,
    InputManifestV4, JobBinding, KeyBundle, MemberCipherMeta, Release, ReleaseEnvelopeV4,
    ReleaseReceiptV4, ReleaseRequest, ResultManifestV4, WorkerClaim, HPKE_INFO_RELEASE_V4,
    HPKE_INFO_RESULT_V4, WORKER_AUDIENCE_V4,
};
use tl_tee_core::CoreResult;
use zeroize::Zeroizing;

use crate::artifacts::{
    finalize_and_snapshot, stage_verified_stream, verify_snapshot_unchanged, ArtifactHashes,
    ArtifactPin, ArtifactSnapshot,
};
use crate::ensure;
use crate::http1::fetch_launcher_pki_token;
use crate::jail::UID_BOX;
use crate::json_out::JsonOut;

const LAUNCHER_TIMEOUT: Duration = Duration::from_secs(30);
const CLAIM_TTL: Duration = Duration::from_secs(900);
const MAX_JOB_SECS: u64 = 86_100;
const SEALED_CHUNK_BYTES: usize = MEMBER_CHUNK_BYTES + AEAD_TAG_LEN;
const MAX_OUTPUT_BYTES: u64 = 256 * 1024 * 1024;
const SLOT_DONE_DOMAIN: &[u8] = b"threadline/worker-slot-done/v1\0";
const WIPE_TRIES: u32 = 40;
const WIPE_PAUSE: Duration = Duration::from_millis(50);

/// The job's folders. The box reads `in`, works in `work` and `uploads`, and leaves files in `out`.
pub const JOB_FOLDERS: [&str; 4] = ["in", "out", "work", "uploads"];
/// Files the box may leave besides `graph.db`, which it must.
const OPTIONAL_OUTPUTS: [&str; 3] = ["graph-state.json", "answers.bin", "box_telemetry.json"];

/// The model server and the closed code, as the kernel uses them. Each runs once.
pub trait BoxExecutor {
    /// Starts the model server and returns once it has answered a request.
    fn start_model(&mut self) -> Result<(), &'static str>;
    /// Runs the closed code on [`JOB_FOLDERS`].
    fn run_box(&mut self, deadline: Duration) -> Result<(), &'static str>;
    /// The user that must own the job's files on Linux. Only tests, whose box runs as the current
    /// user, say `None`.
    fn box_uid(&self) -> Option<u32> {
        Some(UID_BOX)
    }
}

pub trait LauncherClient {
    fn mint_token(&self, audience: &str, nonces: &[String]) -> Result<String, &'static str>;
}

pub struct UdsLauncher(pub PathBuf);

impl LauncherClient for UdsLauncher {
    fn mint_token(&self, audience: &str, nonces: &[String]) -> Result<String, &'static str> {
        fetch_launcher_pki_token(&self.0, audience, nonces, LAUNCHER_TIMEOUT)
    }
}

pub struct KernelConfig {
    pub artifacts_dir: PathBuf,
    pub job_dir: PathBuf,
    /// The trust documents must come from these roots.
    pub roots_sha256: String,
    pub hashes: ArtifactHashes,
    pub pins: Vec<ArtifactPin>,
    /// Seconds since 1970. The VM uses `now_unix_checked`; tests have fixed dates.
    pub clock: fn() -> Result<i64, &'static str>,
}

/// Which job the VM is to take, and what proves the broker. None of it is trusted.
#[derive(Clone, Default)]
pub struct AttestRequest {
    pub job_id: String,
    pub docs: TrustDocs,
    /// The broker's answer to `/attest`, as it came: a [`BrokerEvidence`].
    pub evidence: Vec<u8>,
}

impl Fields for AttestRequest {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.job_id.fields(c)?;
        self.docs.fields(c)?;
        self.evidence.fields(c)
    }
}

/// What the orchestrator brings from the broker and from storage. None of it is trusted.
#[derive(Clone, Default)]
pub struct RunRequest {
    pub batch_id: String,
    pub attempt_id: String,
    /// The broker's answer to `/release`, as it came: a [`Release`].
    pub release: Vec<u8>,
    pub input_manifest: Vec<u8>,
    /// The names of the encrypted bundles that come with the request, in their order.
    pub bundle_names: Vec<String>,
    pub deadline_secs: u64,
}

impl Fields for RunRequest {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.batch_id.fields(c)?;
        self.attempt_id.fields(c)?;
        self.release.fields(c)?;
        self.input_manifest.fields(c)?;
        self.bundle_names.fields(c)?;
        self.deadline_secs.fields(c)
    }
}

/// An encrypted output file: chunks of [`MEMBER_CHUNK_BYTES`], each followed by its tag. The file
/// has no name any more, and stands at its start.
pub struct SealedMember {
    pub name: String,
    pub ciphertext: File,
}

pub struct SealedJobResult {
    /// A signed [`ResultManifestV4`].
    pub manifest: Vec<u8>,
    /// Every member's key, sealed to the client.
    pub wrapped_keys: Vec<u8>,
    pub members: Vec<SealedMember>,
}

pub struct JobOutcome {
    pub result: Result<SealedJobResult, &'static str>,
    /// Tells the scheduler that this slot is done.
    pub slot_done_sig: Option<[u8; 64]>,
    /// The job folder is gone. That is all it says: see [`EnclaveKernel::wipe`].
    pub wiped: bool,
}

/// The VM's right to one job. [`EnclaveKernel::load`] makes the only one, since its artifacts folder
/// must be empty, and each step uses up what the step before gave. So nothing runs or is signed
/// twice, and no step can be skipped.
pub struct Claim {
    nonce: [u8; 32],
    since: Instant,
}

impl Claim {
    /// What the broker must sign, to prove that it is there now.
    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }
}

/// A [`Claim`] that was attested to one broker for one job.
pub struct Attested {
    since: Instant,
    job_id: String,
    key: HpkeKey,
    worker: WorkerClaim,
    broker_pub: [u8; 32],
    broker_boot_id: String,
    broker_nonce: [u8; 32],
    /// This VM's own token, verified as the broker will verify it: the VM's identity and image.
    token: VerifiedAttestation,
}

pub struct EnclaveKernel<B, L> {
    box_exec: B,
    launcher: L,
    pub(crate) cfg: KernelConfig,
    boot_key: Ed25519KeyPair,
    boot_pub: [u8; 32],
    snapshot: ArtifactSnapshot,
}

impl<B: BoxExecutor, L: LauncherClient> EnclaveKernel<B, L> {
    pub fn new(box_exec: B, launcher: L, cfg: KernelConfig) -> CoreResult<Self> {
        let (boot_key, boot_pub) = ed25519_generate()?;
        Ok(Self {
            box_exec,
            launcher,
            cfg,
            boot_key,
            boot_pub,
            snapshot: ArtifactSnapshot::default(),
        })
    }

    /// Copies the pinned files in, checking each one's hash, and starts the model server on them.
    /// The model must answer before there is a claim, so that no job is taken that could not run.
    pub fn load<R: Read>(
        &mut self,
        files: impl IntoIterator<Item = (String, R)>,
    ) -> Result<Claim, &'static str> {
        let (dir, pins) = (&self.cfg.artifacts_dir, &self.cfg.pins);
        fs::create_dir_all(dir).map_err(|_| "artifacts_mkdir")?;
        // From here on only this function writes to the folder, so no link in it can lead elsewhere.
        let empty = fs::read_dir(dir).is_ok_and(|mut found| found.next().is_none());
        ensure(empty, "artifacts_folder_not_empty")?;
        for (name, reader) in files {
            let pin = pins.iter().find(|p| p.rel_path == name);
            stage_verified_stream(dir, pin.ok_or("unknown_artifact_pin")?, reader)?;
        }
        self.snapshot = finalize_and_snapshot(dir, pins)?;
        self.box_exec.start_model()?;
        let nonce = random_bytes().map_err(|_| "rng_failed")?;
        let since = Instant::now();
        Ok(Claim { nonce, since })
    }

    /// Verifies the broker under the pinned roots, then attests to it. Returns the body of the
    /// broker's `/release` request. The claim is used up either way.
    pub fn attest(
        &self,
        claim: Claim,
        request: &AttestRequest,
    ) -> Result<(Vec<u8>, Attested), &'static str> {
        let job_id = &request.job_id;
        validate_id(job_id).map_err(|_| "invalid_job_id")?;
        ensure(claim.since.elapsed() <= CLAIM_TTL, "claim_expired")?;
        let now = (self.cfg.clock)()?;
        let trust = request.docs.verify(&self.cfg.roots_sha256, now);
        let trust = trust.map_err(|_| "broker_not_trusted")?;
        let evidence = decode_message::<BrokerEvidence>(&request.evidence);
        let evidence = evidence.map_err(|_| "broker_not_trusted")?;
        let broker = evidence.verify(&trust, &claim.nonce, now);
        let (challenge, _) = broker.map_err(|_| "broker_not_trusted")?;
        let hashes = &self.cfg.hashes;
        let allowed = &trust.worker_policy.allowed_weights_hashes;
        let ours = lists_weights(allowed, &hashes.weights);
        ensure(ours, "weights_not_in_policy")?;

        let key = HpkeKey::generate().map_err(|_| "worker_key")?;
        let worker = WorkerClaim {
            x25519_pub: key.public(),
            ed25519_pub: self.boot_pub,
            weights_hash: hashes.weights.clone(),
            runtime_manifest_hash: hashes.runtime_manifest.clone(),
        };
        let broker_nonce = sha256(&evidence.challenge);
        let nonces = worker.eat_nonces(&broker_nonce, &challenge.broker_boot_id, job_id);
        let nonces = nonces.map_err(|_| "invalid_claim")?;
        let jwt = self.launcher.mint_token(WORKER_AUDIENCE_V4, &nonces)?;
        let max_age = CLAIM_TTL.as_secs() as i64;
        let expected = AttestationExpectation {
            role: AttestationRole::Worker,
            workload: &trust.worker_policy.workload,
            eat_nonces: &nonces,
            time_check: TimeCheck::Live { now, max_age },
        };
        let token = verify_cs_pki_jwt(&jwt, &trust.roots.cs_anchors, &expected);
        let token = token.map_err(|_| "own_token_refused")?;
        let release = encode_message(&ReleaseRequest {
            job_id: job_id.clone(),
            challenge_id: challenge.challenge_id,
            worker: worker.clone(),
            worker_jwt: jwt,
        });
        let attested = Attested {
            since: claim.since,
            job_id: job_id.clone(),
            key,
            worker,
            broker_pub: challenge.sign_pub,
            broker_boot_id: challenge.broker_boot_id,
            broker_nonce,
            token,
        };
        Ok((release.map_err(|e| e.detail)?.to_vec(), attested))
    }

    /// Runs the job and wipes its folder, whatever happens. `bundles` are the encrypted bundles, each
    /// with its name.
    pub fn run_job<R: Read>(
        &mut self,
        attested: Attested,
        request: &RunRequest,
        bundles: Vec<(String, R)>,
    ) -> JobOutcome {
        let ids_ok = [&request.batch_id, &request.attempt_id].map(|id| validate_id(id).is_ok());
        let ids_ok = ids_ok == [true; 2];
        let slot = [&attested.job_id, &attested.token.instance_id].map(String::clone);
        let result = ensure(ids_ok, "invalid_id");
        let result = result.and_then(|()| self.run_attested(attested, request, bundles));
        let wiped = self.wipe();
        let result = result.and_then(|ok| ensure(wiped, "slot_scrub_failed").map(|()| ok));
        let outcome = result.as_ref().map_or("failed", |_| "completed");
        JobOutcome {
            slot_done_sig: ids_ok.then(|| self.sign_slot_done(slot, request, outcome)),
            result,
            wiped,
        }
    }

    /// Consumes `attested`, so its private key is gone as soon as the release is open.
    fn run_attested<R: Read>(
        &mut self,
        attested: Attested,
        request: &RunRequest,
        bundles: Vec<(String, R)>,
    ) -> Result<SealedJobResult, &'static str> {
        let deadline_ok = (1..=MAX_JOB_SECS).contains(&request.deadline_secs);
        ensure(deadline_ok, "invalid_deadline")?;
        ensure(attested.since.elapsed() <= CLAIM_TTL, "claim_expired")?;
        verify_snapshot_unchanged(&self.cfg.artifacts_dir, &self.snapshot)?;
        let (receipt, keys) = open_release(attested, &request.release)?;
        self.open_inputs(&receipt.binding, &keys, &request.input_manifest, bundles)?;

        let started = Instant::now();
        let deadline = Duration::from_secs(request.deadline_secs);
        self.box_exec.run_box(deadline)?;
        let elapsed = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
        let telemetry = Obj::default()
            .i("box_elapsed_ms", elapsed)
            .val("fresh_vm", JsonValue::Bool(true));
        self.seal_results(receipt, &keys.client_export_pubkey, &telemetry.encode())
    }

    /// Decrypts every input into the job folder. The manifest, whose hash the tenant signed, the
    /// keys and the files must name exactly the same bundles. The files are closed when it returns.
    fn open_inputs<R: Read>(
        &self,
        b: &JobBinding,
        keys: &KeyBundle,
        manifest: &[u8],
        bundles: Vec<(String, R)>,
    ) -> Result<(), &'static str> {
        let signed = sha256_hex(manifest) == b.input_manifest_sha256;
        ensure(signed, "input_manifest_mismatch")?;
        let manifest = decode_message::<InputManifestV4>(manifest);
        let mut manifest = manifest.map_err(|_| "input_manifest_invalid")?;
        let given = bundles.len();
        let files: BTreeMap<String, R> = bundles.into_iter().collect();
        let complete = files.len() == given
            && files.keys().eq(manifest.bundles.keys())
            && files.keys().eq(keys.bundle_keys.keys());
        ensure(complete, "input_bundles_mismatch")?;

        let (job_dir, uid) = (&self.cfg.job_dir, self.box_exec.box_uid());
        for name in JOB_FOLDERS {
            let dir = job_dir.join(name);
            fs::create_dir_all(&dir).map_err(|_| "job_mkdir")?;
            give_to_box(&File::open(&dir).map_err(|_| "job_mkdir")?, uid)?;
        }
        // The box's user must be able to walk in. Its own folders stay closed to others.
        let open = fs::Permissions::from_mode(0o755);
        fs::set_permissions(job_dir, open).map_err(|_| "job_chmod")?;

        // What the closed code must know about the job. No bundle's file can have this name.
        let item = job_item(b);
        let written = create_for_box(&job_dir.join("in/job.json"), uid)?.write_all(&item);
        written.map_err(|_| "job_item_failed")?;

        for (name, mut sealed) in files {
            let key = keys.bundle_keys.get(&name).ok_or("missing_bundle_key")?;
            let meta = manifest.bundles.remove(&name);
            let meta = meta.ok_or("input_bundles_mismatch")?;
            let opener = ChunkScope::input(&b.job_id, &b.tenant_id, &name)
                .and_then(|scope| MemberOpener::new(scope, key.clone(), meta));
            let mut opener = opener.map_err(|_| "bundle_decrypt_failed")?;
            let mut file = create_for_box(&job_dir.join(format!("in/{name}.bin")), uid)?;
            let mut chunk = Vec::with_capacity(SEALED_CHUNK_BYTES);
            loop {
                chunk.clear();
                let mut next = sealed.by_ref().take(SEALED_CHUNK_BYTES as u64);
                let read = next.read_to_end(&mut chunk);
                if read.map_err(|_| "bundle_read_failed")? == 0 {
                    break;
                }
                let plain = opener.open_chunk(&chunk);
                let plain = plain.map_err(|_| "bundle_decrypt_failed")?;
                file.write_all(&plain).map_err(|_| "bundle_write_failed")?;
            }
            opener.finish().map_err(|_| "bundle_decrypt_failed")?;
        }
        Ok(())
    }

    fn seal_results(
        &self,
        receipt: ReleaseReceiptV4,
        client_pub: &[u8; 32],
        telemetry: &[u8],
    ) -> Result<SealedJobResult, &'static str> {
        let mut manifest = ResultManifestV4 {
            binding: receipt.binding,
            image_digest: receipt.worker_image_digest,
            weights_hash: receipt.worker.weights_hash,
            runtime_manifest_hash: receipt.worker.runtime_manifest_hash,
            members: BTreeMap::new(),
        };
        let (mut members, mut keys) = (Vec::new(), BTreeMap::new());
        let mut seal = |name: &str, plain: &mut dyn Read, len: u64| {
            let (image, weights) = (&manifest.image_digest, &manifest.weights_hash);
            let scope = ChunkScope::result(image, weights, &manifest.binding, name);
            let scope = scope.map_err(seal_failed)?;
            let (key, meta, ciphertext) = self.seal_member(scope, plain, len)?;
            let name = name.to_string();
            manifest.members.insert(name.clone(), meta);
            keys.insert(name.clone(), key);
            members.push(SealedMember { name, ciphertext });
            Ok::<(), &'static str>(())
        };
        let out = self.cfg.job_dir.join("out");
        let (mut graph, len) = open_output(&out.join("graph.db"))?;
        seal("graph.db", &mut graph, len)?;
        for name in OPTIONAL_OUTPUTS {
            let path = out.join(name);
            if fs::symlink_metadata(&path).is_ok() {
                let (mut file, len) = open_output(&path)?;
                seal(name, &mut file, len)?;
            }
        }
        let len = telemetry.len() as u64;
        seal("kernel_telemetry.json", &mut { telemetry }, len)?;

        let finish = || -> CoreResult<SealedJobResult> {
            let manifest = manifest.sign_and_encode(&self.boot_key)?.to_vec();
            let (aad, keys) = (sha256_hex(&manifest), encode_message(&keys)?);
            let aad = aad.as_bytes();
            Ok(SealedJobResult {
                wrapped_keys: hpke_seal(client_pub, HPKE_INFO_RESULT_V4, aad, &keys)?,
                manifest,
                members,
            })
        };
        finish().map_err(seal_failed)
    }

    /// Encrypts `len` bytes into a file that has no name, so nothing needs to delete it later.
    fn seal_member(
        &self,
        scope: ChunkScope,
        plain: &mut dyn Read,
        mut len: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, MemberCipherMeta, File), &'static str> {
        let path = self.cfg.job_dir.join("sealed");
        let mut options = OpenOptions::new();
        let sealed = options.read(true).write(true).create_new(true).open(&path);
        let mut sealed = sealed.map_err(seal_failed)?;
        fs::remove_file(&path).map_err(seal_failed)?;
        let mut sealer = MemberSealer::new(scope).map_err(seal_failed)?;
        let mut chunk = Zeroizing::new(vec![0; MEMBER_CHUNK_BYTES]);
        loop {
            let part = &mut chunk[..len.min(MEMBER_CHUNK_BYTES as u64) as usize];
            plain.read_exact(part).map_err(|_| "output_changed")?;
            len -= part.len() as u64;
            let part = sealer.seal_chunk(part, len == 0).map_err(seal_failed)?;
            sealed.write_all(&part).map_err(seal_failed)?;
            if len == 0 {
                break;
            }
        }
        let at_end = plain.read(&mut [0]).is_ok_and(|more| more == 0);
        ensure(at_end, "output_changed")?;
        sealed.rewind().map_err(seal_failed)?;
        let (key, meta) = sealer.finish().map_err(seal_failed)?;
        Ok((key, meta, sealed))
    }

    /// The five fields and the domain that `scheduler/auth.py` checks. The worker's id is the
    /// `instance_id` that this VM's token attests, never a setting. [`open_release`] lets no receipt
    /// with another one pass, and it is known even if the job fails before the receipt.
    fn sign_slot_done(
        &self,
        [job, instance]: [String; 2],
        request: &RunRequest,
        outcome: &str,
    ) -> [u8; 64] {
        let body = Obj::default()
            .s("attempt_id", &request.attempt_id)
            .s("batch_id", &request.batch_id)
            .s("job_id", &job)
            .s("outcome", outcome)
            .s("worker_id", &instance);
        let message = [SLOT_DONE_DOMAIN, &body.encode()].concat();
        ed25519_sign(&self.boot_key, &message)
    }

    /// Deletes the job folder, which holds the opened inputs and the box's results, and returns whether
    /// it is gone. It covers nothing else: what the box or the model server left in `/tmp`,
    /// `/dev/shm`, the GPU's memory or its prefix cache goes when the VM ends, which runs one job only.
    pub fn wipe(&self) -> bool {
        wipe_dir(&self.cfg.job_dir)
    }
}

/// Authenticates the broker's receipt first; only then does the sealed envelope, which anyone could
/// have made for this key, get opened. The broker's signature inside it says who did.
fn open_release(
    claim: Attested,
    release: &[u8],
) -> Result<(ReleaseReceiptV4, KeyBundle), &'static str> {
    let release: Release = decode_message(release).map_err(|_| "release_malformed")?;
    let receipt = ReleaseReceiptV4::decode_and_verify(&release.receipt, &claim.broker_pub);
    let receipt = receipt.map_err(|_| "receipt_not_authentic")?;
    let ours = receipt.binding.job_id == claim.job_id
        && receipt.binding.broker_boot_id == claim.broker_boot_id
        && receipt.broker_nonce == claim.broker_nonce
        && receipt.worker == claim.worker
        && receipt.worker_jwt_sha256 == claim.token.jwt_sha256_hex
        && receipt.instance_id == claim.token.instance_id
        && receipt.worker_image_digest == claim.token.image_digest;
    ensure(ours, "receipt_binding_mismatch")?;
    let sealed = &release.sealed_envelope;
    let opened = receipt
        .envelope_aad()
        .and_then(|aad| claim.key.open(sealed, HPKE_INFO_RELEASE_V4, &aad))
        .and_then(|raw| ReleaseEnvelopeV4::decode_and_verify(&raw, &claim.broker_pub));
    let envelope = opened.map_err(|_| "release_open_failed")?;
    let same = envelope.binding == receipt.binding;
    ensure(same, "release_binding_mismatch")?;
    Ok((receipt, envelope.keys))
}

fn seal_failed<E>(_: E) -> &'static str {
    "seal_failed"
}

/// What `in/job.json` holds.
fn job_item(b: &JobBinding) -> Zeroizing<Vec<u8>> {
    let prev = b.prev_manifest_hash.as_deref();
    let prev = prev.map_or(JsonValue::Null, JsonValue::str);
    let item = Obj::default()
        .s("tenant_id", &b.tenant_id)
        .val("seq", JsonValue::UInt(b.seq));
    item.val("prev_manifest_hash", prev).encode()
}

/// Creates a new file that the box's user owns and nobody else can read.
fn create_for_box(path: &Path, uid: Option<u32>) -> Result<File, &'static str> {
    let mut options = OpenOptions::new();
    let file = options.write(true).create_new(true).mode(0o600).open(path);
    let file = file.map_err(|_| "input_create_failed")?;
    give_to_box(&file, uid).map(|()| file)
}

/// The box runs as its own user, [`BoxExecutor::box_uid`], which must own what it reads and writes.
fn give_to_box(file: &File, uid: Option<u32>) -> Result<(), &'static str> {
    let given = match uid {
        Some(_) if cfg!(target_os = "linux") => fchown(file, uid, uid),
        // Tests and development machines run the box as the current user.
        _ => file.sync_all(),
    };
    given.map_err(|_| "chown_failed")
}

/// Deletes one folder. Tries for two seconds: the last processes of a box that was killed at its deadline need a moment
/// to die, and until then may still add a file to a folder that is being emptied.
fn wipe_dir(dir: &Path) -> bool {
    let gone = || matches!(fs::symlink_metadata(dir), Err(e) if e.kind() == ErrorKind::NotFound);
    for _ in 0..WIPE_TRIES {
        if gone() || (remove_tree(dir).is_ok() && gone()) {
            return true;
        }
        std::thread::sleep(WIPE_PAUSE);
    }
    false
}

/// Deletes `root` and everything in it, however deep the box made it. `fs::remove_dir_all` keeps a
/// folder open for every level, so a chain deeper than the limit on open files would stop it. This
/// moves the folders in each folder up into `root` instead, until none is left: at most two are open
/// at a time, and no path is longer than `root` and two names. No link is followed: only PID 1
/// writes to `root`, so what was a folder there stays one, and deeper down nothing is opened.
fn remove_tree(root: &Path) -> io::Result<()> {
    let mut moved = 0u64;
    loop {
        let mut empty = true;
        for entry in fs::read_dir(root)? {
            empty = false;
            let entry = entry?;
            let path = entry.path();
            if !entry.file_type()?.is_dir() {
                fs::remove_file(&path)?;
                continue;
            }
            for inner in fs::read_dir(&path)? {
                let inner = inner?;
                if !inner.file_type()?.is_dir() {
                    fs::remove_file(inner.path())?;
                    continue;
                }
                let free = loop {
                    let name = root.join(format!("wipe-{moved}"));
                    moved += 1;
                    if fs::symlink_metadata(&name).is_err() {
                        break name;
                    }
                };
                fs::rename(inner.path(), free)?;
            }
            fs::remove_dir(&path)?;
        }
        if empty {
            return fs::remove_dir(root);
        }
    }
}

/// Opens a file the box wrote, which may be anything: no links, no pipes, nothing endless.
fn open_output(path: &Path) -> Result<(File, u64), &'static str> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let file = file.map_err(|_| "output_open_failed")?;
    let meta = file.metadata().map_err(|_| "output_open_failed")?;
    let ok = meta.is_file() && meta.len() <= MAX_OUTPUT_BYTES;
    ensure(ok, "output_not_a_small_file")?;
    Ok((file, meta.len()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::artifacts::RUNTIME_MANIFEST;
    use crate::testkit::{grant, tenant, weights, World, INSTANCE, NOW};
    use std::sync::Arc;
    use tl_key_broker::state::{BrokerConfig, BrokerState};
    use tl_tee_core::wire::{BrokerChallengeV4, ParkGrantV4, ParkRequest, HPKE_INFO_PARK_V4};

    const CLIENT_SECRET: [u8; 32] = [5; 32];

    /// A real broker, a certificate authority that signs worker tokens, and a folder.
    pub(crate) struct Rig {
        pub world: Arc<World>,
        broker: BrokerState,
        root: PathBuf,
    }

    impl Rig {
        pub(crate) fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("tl-job-{name}-{}", std::process::id()));
            remove(&root);
            let world = Arc::new(World::new());
            let trust = world.verify();
            let cfg = BrokerConfig::default();
            let broker = BrokerState::new(cfg, trust.roots, trust.worker_policy).unwrap();
            let jwt = world.broker_jwt(NOW, &broker.boot_nonces().unwrap());
            broker.refresh_boot_token(jwt, NOW);
            fs::create_dir_all(&root).unwrap();
            Self {
                world,
                broker,
                root,
            }
        }

        /// An open file with this content and no name.
        pub(crate) fn file(&self, content: &[u8]) -> File {
            let path = self.root.join("passed");
            fs::write(&path, content).unwrap();
            let file = File::open(&path).unwrap();
            fs::remove_file(&path).unwrap();
            file
        }

        /// The broker's answer to `/attest`.
        pub(crate) fn evidence(&self, nonce: &[u8; 32]) -> Vec<u8> {
            self.broker.issue_challenge(*nonce, NOW).unwrap()
        }

        /// The broker's answer to `/release`.
        pub(crate) fn release(&self, request: &[u8]) -> Vec<u8> {
            let request = decode_message(request).unwrap();
            self.broker.release(&request, NOW).unwrap()
        }

        /// Parks a job of one encrypted bundle, as a client would.
        pub(crate) fn park(&self) -> Parked {
            let evidence: BrokerEvidence = decode_message(&self.evidence(&[1; 32])).unwrap();
            let challenge =
                BrokerChallengeV4::open_self_signed(&evidence.challenge, |c| &c.sign_pub).unwrap();
            let client_pub = HpkeKey::from_secret(&CLIENT_SECRET).public();
            let mut g = grant(&challenge, "job-1", client_pub);
            let (bundle, manifest, key) = sealed_input(&g);
            g.keys.bundle_keys.insert("b0".into(), key);
            g.binding.input_manifest_sha256 = sha256_hex(&manifest);
            let mut park = ParkRequest {
                challenge_id: challenge.challenge_id.clone(),
                grant_id: g.binding.grant_id.clone(),
                sealed_grant: vec![],
            };
            let aad = park.aad(&challenge.broker_boot_id, &challenge.policy_sha256);
            let raw = g.sign_and_encode(&tenant().0).unwrap();
            let broker_key = &challenge.eph_x25519_pub;
            let sealed = hpke_seal(broker_key, HPKE_INFO_PARK_V4, &aad.unwrap(), &raw);
            park.sealed_grant = sealed.unwrap();
            self.broker.park(park, NOW).unwrap();
            Parked { manifest, bundle }
        }

        /// Opens a finished job's `graph.db` with the client's key.
        pub(crate) fn open_graph(&self, manifest: &[u8], wrapped: &[u8], sealed: &[u8]) -> Vec<u8> {
            let (client, aad) = (HpkeKey::from_secret(&CLIENT_SECRET), sha256_hex(manifest));
            let keys = client.open(wrapped, HPKE_INFO_RESULT_V4, aad.as_bytes());
            let mut keys: BTreeMap<String, Zeroizing<[u8; 32]>> =
                decode_message(&keys.unwrap()).unwrap();
            let body = &manifest[..manifest.len() - 64];
            let mut manifest: ResultManifestV4 = decode_message(body).unwrap();
            let meta = manifest.members.remove("graph.db").unwrap();
            let (image, weights) = (&manifest.image_digest, &manifest.weights_hash);
            let scope = ChunkScope::result(image, weights, &manifest.binding, "graph.db");
            let key = keys.remove("graph.db").unwrap();
            let mut opener = MemberOpener::new(scope.unwrap(), key, meta).unwrap();
            let plain = opener.open_chunk(sealed).unwrap();
            opener.finish().unwrap();
            plain.to_vec()
        }
    }

    pub(crate) struct Parked {
        pub manifest: Vec<u8>,
        pub bundle: Vec<u8>,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            remove(&self.root);
        }
    }

    /// The kernel locks its artifact folder, so it is opened again first.
    fn remove(root: &Path) {
        let _ = fs::set_permissions(root.join("art"), fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(root);
    }

    /// Signs tokens issued at the given time.
    pub(crate) struct Launcher(Arc<World>, i64);

    impl LauncherClient for Launcher {
        fn mint_token(&self, audience: &str, nonces: &[String]) -> Result<String, &'static str> {
            assert_eq!(audience, WORKER_AUDIENCE_V4);
            Ok(self.0.worker_jwt(INSTANCE, self.1, nonces))
        }
    }

    /// Stands in for the box: runs a function on the job folder. The last field is its `box_uid`.
    pub(crate) struct FnBox(fn(&Path) -> Result<(), &'static str>, PathBuf, Option<u32>);

    impl BoxExecutor for FnBox {
        fn start_model(&mut self) -> Result<(), &'static str> {
            Ok(())
        }

        fn run_box(&mut self, _: Duration) -> Result<(), &'static str> {
            (self.0)(&self.1)
        }

        fn box_uid(&self) -> Option<u32> {
            self.2
        }
    }

    pub(crate) type TestKernel = EnclaveKernel<FnBox, Launcher>;

    /// A kernel whose box checks its input and leaves a graph. The one file it pins is
    /// [`RUNTIME_MANIFEST`], with the content `{}`.
    pub(crate) fn good_kernel(rig: &Rig) -> TestKernel {
        kernel(rig, |job| {
            assert_eq!(fs::read(job.join("in/b0.bin")).unwrap(), b"messages");
            let item = fs::read(job.join("in/job.json")).unwrap();
            let tenant = sha256_hex(&tenant().1);
            let want = format!(r#"{{"prev_manifest_hash":null,"seq":1,"tenant_id":"{tenant}"}}"#);
            assert_eq!(String::from_utf8(item).unwrap(), want);
            fs::write(job.join("out/graph.db"), b"graph").unwrap();
            Ok(())
        })
    }

    fn kernel(rig: &Rig, run: fn(&Path) -> Result<(), &'static str>) -> TestKernel {
        let manifest = b"{}";
        let pins = vec![ArtifactPin {
            rel_path: RUNTIME_MANIFEST,
            size: 2,
            sha256: sha256(manifest),
        }];
        let job_dir = rig.root.join("job");
        let cfg = KernelConfig {
            artifacts_dir: rig.root.join("art"),
            job_dir: job_dir.clone(),
            roots_sha256: rig.world.roots_sha256.clone(),
            hashes: ArtifactHashes {
                weights: weights(),
                runtime_manifest: sha256_hex(manifest),
            },
            pins,
            clock: || Ok(NOW),
        };
        let launcher = Launcher(Arc::clone(&rig.world), NOW);
        // The function runs as the current user, who must then keep the job's files.
        EnclaveKernel::new(FnBox(run, job_dir, None), launcher, cfg).unwrap()
    }

    fn load(kernel: &mut TestKernel) -> Claim {
        let manifest = (RUNTIME_MANIFEST.to_string(), &b"{}"[..]);
        kernel.load([manifest]).unwrap()
    }

    fn attest_request(rig: &Rig, claim: &Claim) -> AttestRequest {
        AttestRequest {
            job_id: "job-1".into(),
            docs: rig.world.docs.clone(),
            evidence: rig.evidence(claim.nonce()),
        }
    }

    /// One encrypted bundle and the manifest that commits to it.
    fn sealed_input(g: &ParkGrantV4) -> (Vec<u8>, Vec<u8>, Zeroizing<[u8; 32]>) {
        let (job, tenant) = (&g.binding.job_id, &g.binding.tenant_id);
        let mut sealer = MemberSealer::new(ChunkScope::input(job, tenant, "b0").unwrap()).unwrap();
        let bundle = sealer.seal_chunk(b"messages", true).unwrap();
        let (key, meta) = sealer.finish().unwrap();
        let bundles = [("b0".into(), meta)].into();
        let manifest = encode_message(&InputManifestV4 { bundles }).unwrap();
        (bundle, manifest.to_vec(), key)
    }

    /// Everything an honest orchestrator would hand to `run_job`.
    struct Delivery {
        attested: Attested,
        release: Release,
        manifest: Vec<u8>,
        bundle: Vec<u8>,
    }

    impl Delivery {
        fn run(self, kernel: &mut TestKernel, names: &[&str]) -> JobOutcome {
            let request = RunRequest {
                batch_id: "batch-1".into(),
                attempt_id: "attempt-1".into(),
                release: encode_message(&self.release).unwrap().to_vec(),
                input_manifest: self.manifest,
                bundle_names: vec![],
                deadline_secs: 60,
            };
            let bundles = names.iter().map(|n| (n.to_string(), &self.bundle[..]));
            kernel.run_job(self.attested, &request, bundles.collect())
        }
    }

    /// Parks a job, attests the kernel for it and gets the release from the broker.
    fn deliver(rig: &Rig, kernel: &mut TestKernel) -> Delivery {
        let Parked { manifest, bundle } = rig.park();
        let claim = load(kernel);
        let request = attest_request(rig, &claim);
        let (release, attested) = kernel.attest(claim, &request).unwrap();
        Delivery {
            attested,
            release: decode_message(&rig.release(&release)).unwrap(),
            manifest,
            bundle,
        }
    }

    fn check_slot_done(kernel: &TestKernel, sig: Option<[u8; 64]>, outcome: &str) {
        let body = format!(
            r#"{{"attempt_id":"attempt-1","batch_id":"batch-1","job_id":"job-1","outcome":"{outcome}","worker_id":"{INSTANCE}"}}"#
        );
        let message = [SLOT_DONE_DOMAIN, body.as_bytes()].concat();
        let pub32 = &kernel.boot_pub;
        tl_tee_core::crypto::ed25519_verify(pub32, &message, &sig.unwrap()).unwrap();
    }

    #[test]
    fn a_vm_runs_one_job_signs_its_end_and_leaves_nothing() {
        let rig = Rig::new("once");
        let mut kernel = good_kernel(&rig);
        let delivery = deliver(&rig, &mut kernel);
        let bundle = delivery.bundle.clone();
        let done = delivery.run(&mut kernel, &["b0"]);
        let sealed = done.result.unwrap();
        assert!(done.wiped && !rig.root.join("job").exists());
        let names: Vec<_> = sealed.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["graph.db", "kernel_telemetry.json"]);
        assert_ne!(bundle, b"messages");
        let boot_pub = &kernel.boot_pub;
        let manifest = ResultManifestV4::decode_and_verify(&sealed.manifest, boot_pub).unwrap();
        assert_eq!(manifest.binding.job_id, "job-1");
        check_slot_done(&kernel, done.slot_done_sig, "completed");

        // The first claim is used up, and there is never another one.
        let manifest = (RUNTIME_MANIFEST.to_string(), &b"{}"[..]);
        let again = kernel.load([manifest]);
        assert_eq!(again.err(), Some("artifacts_folder_not_empty"));
    }

    #[test]
    fn a_delivery_that_differs_from_what_was_signed_is_refused_and_leaves_nothing() {
        type Case = (fn(&mut Delivery), &'static [&'static str], &'static str);
        let cases: [Case; 9] = [
            (
                |d| d.release.receipt[40] ^= 1,
                &["b0"],
                "receipt_not_authentic",
            ),
            (
                |d| d.release.sealed_envelope[40] ^= 1,
                &["b0"],
                "release_open_failed",
            ),
            (|d| d.manifest.push(0), &["b0"], "input_manifest_mismatch"),
            (|d| d.bundle[0] ^= 1, &["b0"], "bundle_decrypt_failed"),
            (|d| d.bundle.truncate(10), &["b0"], "bundle_decrypt_failed"),
            (|_| (), &[], "input_bundles_mismatch"),
            (|_| (), &["b0", "b0"], "input_bundles_mismatch"),
            (|_| (), &["../b0"], "input_bundles_mismatch"),
            (|_| (), &["b0", "b1"], "input_bundles_mismatch"),
        ];
        for (tamper, names, want) in cases {
            let rig = Rig::new("tamper");
            let mut kernel = kernel(&rig, |_| panic!("the box must not run"));
            let mut delivery = deliver(&rig, &mut kernel);
            tamper(&mut delivery);
            let done = delivery.run(&mut kernel, names);
            assert_eq!(done.result.err(), Some(want));
            assert!(done.wiped);
            // Even with no valid receipt, the VM signs under the instance its token attests.
            check_slot_done(&kernel, done.slot_done_sig, "failed");
        }
    }

    /// Anyone who knows a worker's public key can seal to it. A relay that kept the broker's genuine
    /// receipt could so swap in its own keys and have the results sealed to itself.
    #[test]
    fn an_envelope_that_the_broker_did_not_sign_is_refused() {
        for signer in [&ed25519_generate().unwrap().0, &tenant().0] {
            let rig = Rig::new("envelope");
            let mut kernel = kernel(&rig, |_| panic!("the box must not run"));
            let mut delivery = deliver(&rig, &mut kernel);
            let broker_pub = &delivery.attested.broker_pub;
            let receipt = &delivery.release.receipt;
            let receipt = ReleaseReceiptV4::decode_and_verify(receipt, broker_pub).unwrap();
            let forged = ReleaseEnvelopeV4 {
                binding: receipt.binding.clone(),
                keys: KeyBundle {
                    bundle_keys: [("b0".into(), Zeroizing::new([6; 32]))].into(),
                    client_export_pubkey: [6; 32],
                },
            };
            let (forged, aad) = (forged.sign_and_encode(signer), receipt.envelope_aad());
            let key = &receipt.worker.x25519_pub;
            let sealed = hpke_seal(key, HPKE_INFO_RELEASE_V4, &aad.unwrap(), &forged.unwrap());
            delivery.release.sealed_envelope = sealed.unwrap();
            let done = delivery.run(&mut kernel, &["b0"]);
            assert_eq!(done.result.err(), Some("release_open_failed"));
        }
    }

    #[test]
    fn a_receipt_for_another_vm_is_refused() {
        let (rig, other) = (Rig::new("other-vm"), Rig::new("other-vm-2"));
        let (mut first, mut second) = (good_kernel(&rig), good_kernel(&other));
        let theirs = deliver(&rig, &mut first);
        let mut delivery = deliver(&other, &mut second);
        delivery.release = theirs.release;
        let done = delivery.run(&mut second, &["b0"]);
        assert_eq!(done.result.err(), Some("receipt_not_authentic"));

        type Change = fn(&mut Attested);
        let changes: [Change; 4] = [
            |a| a.token.instance_id = "999".into(),
            |a| a.worker.weights_hash = crate::testkit::digest("ee"),
            |a| a.broker_nonce[0] ^= 1,
            |a| a.job_id = "job-2".into(),
        ];
        for change in changes {
            let rig = Rig::new("other-instance");
            let mut kernel = kernel(&rig, |_| panic!("the box must not run"));
            let mut delivery = deliver(&rig, &mut kernel);
            change(&mut delivery.attested);
            let done = delivery.run(&mut kernel, &["b0"]);
            assert_eq!(done.result.err(), Some("receipt_binding_mismatch"));
        }
    }

    #[test]
    fn only_a_genuine_broker_and_an_acceptable_token_of_its_own_are_attested() {
        type Change = fn(&mut AttestRequest);
        let other_roots: Change = |r| r.docs = World::new().docs;
        let cases: [(Change, Option<&str>); 6] = [
            (|_| (), None),
            (|r| r.job_id = "../job".into(), Some("invalid_job_id")),
            (|r| r.evidence.push(0), Some("broker_not_trusted")),
            (
                |r| *r.evidence.last_mut().unwrap() ^= 1,
                Some("broker_not_trusted"),
            ),
            (|r| r.evidence[40] ^= 1, Some("broker_not_trusted")),
            // Another set of roots, complete and consistent in itself.
            (other_roots, Some("broker_not_trusted")),
        ];
        for (change, want) in cases {
            let rig = Rig::new("claim");
            let mut kernel = good_kernel(&rig);
            let claim = load(&mut kernel);
            let mut request = attest_request(&rig, &claim);
            change(&mut request);
            assert_eq!(kernel.attest(claim, &request).err(), want);
        }
        // The VM's own token is checked before anybody else sees it.
        let rig = Rig::new("own-token");
        let mut kernel = good_kernel(&rig);
        kernel.launcher.1 = NOW - 3600;
        let claim = load(&mut kernel);
        let request = attest_request(&rig, &claim);
        let refused = kernel.attest(claim, &request);
        assert_eq!(refused.err(), Some("own_token_refused"));
    }

    /// With the user that every real box has, a kernel that may not give files away must fail.
    #[test]
    fn a_job_fails_if_its_files_cannot_be_given_to_the_boxs_user() {
        let rig = Rig::new("give");
        let mut kernel = kernel(&rig, |_| Ok(()));
        kernel.box_exec.2 = Some(UID_BOX);
        let done = deliver(&rig, &mut kernel).run(&mut kernel, &["b0"]);
        // Elsewhere nothing is given away, so this box runs, and leaves no graph.
        let want = if cfg!(target_os = "linux") {
            "chown_failed"
        } else {
            "output_open_failed"
        };
        let error = done.result.err();
        assert_eq!(error, Some(want), "run tests as a normal user");
        assert!(done.wiped);
    }

    /// S14: a box that is stopped at its deadline can still hold on to its folder for a moment.
    #[test]
    fn wiping_tries_again_while_the_box_is_still_ending() {
        let rig = Rig::new("wipe");
        let mut kernel = kernel(&rig, |job| {
            let out = job.join("out");
            fs::write(out.join("late"), b"x").unwrap();
            let mode = |mode| fs::set_permissions(&out, fs::Permissions::from_mode(mode));
            mode(0o500).unwrap();
            assert!(
                fs::remove_dir_all(job).is_err(),
                "run tests as a normal user"
            );
            let out = out.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                fs::set_permissions(&out, fs::Permissions::from_mode(0o700)).unwrap();
            });
            Err("program_deadline_exceeded")
        });
        let done = deliver(&rig, &mut kernel).run(&mut kernel, &["b0"]);
        assert_eq!(done.result.err(), Some("program_deadline_exceeded"));
        assert!(done.wiped && !rig.root.join("job").exists());
    }

    /// Makes a chain of `levels` folders at `top`, from the inside out, so that no path gets long.
    /// Each holds a file and a link to `outside`.
    fn chain(top: &Path, levels: usize, name: &str, outside: &Path) {
        let next = top.with_extension("next");
        fs::create_dir(top).unwrap();
        for _ in 1..levels {
            fs::create_dir(&next).unwrap();
            fs::write(next.join("file"), b"x").unwrap();
            std::os::unix::fs::symlink(outside, next.join("link")).unwrap();
            fs::rename(top, next.join(name)).unwrap();
            fs::rename(&next, top).unwrap();
        }
    }

    /// B-L3: a box could make a chain so deep that deleting it ran out of open files or stack, and
    /// the opened inputs stayed until the VM ended.
    #[test]
    fn a_folder_is_wiped_however_deep_the_box_made_it() {
        let root = std::env::temp_dir().join(format!("tl-deep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (job, outside) = (root.join("job"), root.join("outside"));
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("kept"), b"kept").unwrap();
        // The second chain's path is longer than any system takes, and it has more levels than a
        // process may usually have files open.
        for (levels, name) in [(200, "d".to_string()), (1500, "n".repeat(200))] {
            for folder in JOB_FOLDERS {
                fs::create_dir_all(job.join(folder)).unwrap();
            }
            chain(&job.join("out/deep"), levels, &name, &outside);
            // Names that the wipe would choose itself, one of them not empty.
            fs::create_dir_all(job.join("wipe-0/wipe-1")).unwrap();
            fs::write(job.join("wipe-1"), b"x").unwrap();
            remove_tree(&job).unwrap();
            assert!(!job.exists(), "{levels} levels");
        }
        // The links were removed, not what they lead to.
        assert_eq!(fs::read(outside.join("kept")).unwrap(), b"kept");
        assert!(wipe_dir(&job), "what is gone already is wiped");
        fs::remove_dir_all(&root).unwrap();
    }

    /// B-03: the number is a `u64` everywhere else, so no value of it may fail the job here.
    #[test]
    fn the_box_is_told_every_possible_sequence_number() {
        for (seq, want) in [
            (1, "1"),
            (i64::MAX as u64, "9223372036854775807"),
            (i64::MAX as u64 + 1, "9223372036854775808"),
            (u64::MAX, "18446744073709551615"),
        ] {
            let binding = JobBinding {
                job_id: "job-1".into(),
                grant_id: "grant-1".into(),
                tenant_id: "ab".repeat(32),
                seq,
                prev_manifest_hash: Some("cd".repeat(32)),
                input_manifest_sha256: "11".repeat(32),
                broker_boot_id: "0b".repeat(32),
            };
            let (prev, tenant) = ("cd".repeat(32), "ab".repeat(32));
            let want =
                format!(r#"{{"prev_manifest_hash":"{prev}","seq":{want},"tenant_id":"{tenant}"}}"#);
            assert_eq!(std::str::from_utf8(&job_item(&binding)).unwrap(), want);
        }
    }

    #[test]
    fn a_box_cannot_pass_off_links_pipes_or_missing_files_as_results() {
        type Case = (fn(&Path) -> Result<(), &'static str>, &'static str);
        let cases: [Case; 5] = [
            (|_| Ok(()), "output_open_failed"),
            (
                |_| Err("program_deadline_exceeded"),
                "program_deadline_exceeded",
            ),
            (
                |job| {
                    let link = std::os::unix::fs::symlink;
                    link("/etc/hosts", job.join("out/graph.db")).map_err(|_| "link")
                },
                "output_open_failed",
            ),
            (
                |job| fs::create_dir(job.join("out/graph.db")).map_err(|_| "mkdir"),
                "output_not_a_small_file",
            ),
            (
                |job| {
                    let mut mkfifo = std::process::Command::new("mkfifo");
                    let made = mkfifo.arg(job.join("out/graph.db")).status();
                    made.map(drop).map_err(|_| "mkfifo")
                },
                "output_not_a_small_file",
            ),
        ];
        for (run, want) in cases {
            let rig = Rig::new("outputs");
            let mut kernel = kernel(&rig, run);
            let done = deliver(&rig, &mut kernel).run(&mut kernel, &["b0"]);
            assert_eq!(done.result.err(), Some(want));
            assert!(done.wiped);
        }
    }
}
