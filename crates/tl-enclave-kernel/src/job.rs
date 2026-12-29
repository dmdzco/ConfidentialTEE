//! One job, once: a VM attests to one broker for one job, opens what the broker releases, runs the
//! box, seals its files, wipes, and refuses everything after that.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, Write};
use std::os::unix::fs::{fchown, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ring::signature::Ed25519KeyPair;
use tl_tee_core::attest::{
    verify_cs_pki_jwt, AttestationExpectation, AttestationRole, BrokerEvidence, TimeCheck,
    VerifiedAttestation, MAX_CLOCK_SKEW_SECS, MAX_HISTORICAL_WINDOW_SECS,
};
use tl_tee_core::crypto::{
    ed25519_generate, ed25519_sign, hpke_seal, random_bytes, sha256, sha256_hex, HpkeKey,
    AEAD_TAG_LEN,
};
use tl_tee_core::json::{JsonValue, Obj};
use tl_tee_core::stream::{
    padded_result_len, ChunkScope, MemberOpener, MemberSealer, PaddedResultReader,
    MEMBER_CHUNK_BYTES, RESULT_PAD_HEADER_BYTES,
};
use tl_tee_core::trust::TrustDocs;
use tl_tee_core::wire::{
    decode_message, encode_message, lists_weights, validate_id, Document, InputManifestV4,
    JobBinding, KeyBundle, MemberCipherMeta, Release, ReleaseEnvelopeV4, ReleaseReceiptV4,
    ReleaseRequest, ResultManifestV4, WorkerClaim, HPKE_INFO_RELEASE_V4, HPKE_INFO_RESULT_V4,
    WORKER_AUDIENCE_V4,
};
use tl_tee_core::CoreResult;
use zeroize::Zeroizing;

use crate::artifacts::{
    finalize_and_snapshot, stage_verified_stream, verify_snapshot_unchanged, ArtifactHashes,
    ArtifactPin, ArtifactSnapshot,
};
use crate::ensure;
use crate::jail::UID_BOX;
use crate::json_out::JsonOut;
use crate::uds_connect::ask_launcher;

const LAUNCHER_TIMEOUT: Duration = Duration::from_secs(30);
const CLAIM_TTL: Duration = Duration::from_secs(900);
/// What must be left of it when the broker is asked for the keys: as long as one request may take.
const RELEASE_MARGIN: Duration = Duration::from_secs(120);
/// Safety buffer reserved before `CLAIM_TTL` so a `/release` reply arriving right at the deadline
/// still clears `run_attested`'s `elapsed() <= CLAIM_TTL` check without burning a single-use grant.
const RELEASE_DEADLINE_BUFFER: Duration = Duration::from_secs(5);
/// Minimum viable budget required before `release_deadline()` to start or retry a `/release` HTTP
/// call, strictly above `BrokerV4Client`'s 20 s timeout and the broker's 10 s read + 10 s write
/// budget, preventing a doomed attempt from spending a single-use grant at the broker while timing
/// out locally past `CLAIM_TTL`.
pub const MIN_RELEASE_ATTEMPT: Duration = Duration::from_secs(25);
pub const MAX_JOB_SECS: u64 = 86_100;
const SEALED_CHUNK_BYTES: usize = MEMBER_CHUNK_BYTES + AEAD_TAG_LEN;
const MAX_OUTPUT_BYTES: u64 = 256 * 1024 * 1024 - RESULT_PAD_HEADER_BYTES;
/// Aggregate sealed ciphertext cap across all 5 result members (511 MiB), leaving 1 MiB headroom
/// for the 4 protocol papers inside the scheduler's 512 MiB `max_result_bytes`.
const MAX_TOTAL_SEALED_RESULT_BYTES: u64 = 512 * 1024 * 1024 - 1024 * 1024;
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
    /// Runs the closed code on [`JOB_FOLDERS`]. Ends it as soon as `cancelled` is set.
    fn run_box(&mut self, deadline: Duration, cancelled: &AtomicBool) -> Result<(), &'static str>;
    /// Ends both programs, whatever they are doing, and all that they started. Neither can run again.
    /// Fails if a process of theirs is still there.
    fn stop_model(&mut self) -> Result<(), &'static str>;
    /// The user that must own the job's files on Linux. Only tests, whose box runs as the current
    /// user, say `None`.
    fn box_uid(&self) -> Option<u32> {
        Some(UID_BOX)
    }
}

pub trait LauncherClient {
    fn mint_token(&self, audience: &str, nonces: &[String]) -> Result<String, &'static str>;

    fn mint_token_with_timeout(
        &self,
        audience: &str,
        nonces: &[String],
        _timeout: Duration,
    ) -> Result<String, &'static str> {
        self.mint_token(audience, nonces)
    }
}

pub struct UdsLauncher(pub PathBuf);

impl LauncherClient for UdsLauncher {
    fn mint_token(&self, audience: &str, nonces: &[String]) -> Result<String, &'static str> {
        launcher_token(&self.0, audience, nonces, LAUNCHER_TIMEOUT)
    }

    fn mint_token_with_timeout(
        &self,
        audience: &str,
        nonces: &[String],
        timeout: Duration,
    ) -> Result<String, &'static str> {
        launcher_token(&self.0, audience, nonces, LAUNCHER_TIMEOUT.min(timeout))
    }
}

/// Asks the Confidential Space launcher for a PKI token over `nonces`, as the broker does, but here
/// `timeout` also bounds the connect: a launcher that accepts nobody must not hold the job. Neither the
/// audience nor a nonce, which is hex, holds a character that JSON escapes.
fn launcher_token(
    uds: &Path,
    audience: &str,
    nonces: &[String],
    timeout: Duration,
) -> Result<String, &'static str> {
    let nonces = nonces.join(r#"",""#);
    let body = format!(r#"{{"audience":"{audience}","nonces":["{nonces}"],"token_type":"PKI"}}"#);
    let answer = ask_launcher(uds, "/v1/token", body.as_bytes(), timeout)?;
    let token = answer.trim();
    let is_b64url = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let is_part = |part: &str| !part.is_empty() && part.bytes().all(is_b64url);
    let shaped = token.split('.').count() == 3 && token.split('.').all(is_part);
    ensure(shaped, "launcher_malformed_jwt").map(|()| token.into())
}

pub struct KernelConfig {
    pub artifacts_dir: PathBuf,
    pub job_dir: PathBuf,
    /// The trust documents must come from these roots.
    pub roots_sha256: String,
    pub hashes: ArtifactHashes,
    pub pins: Vec<ArtifactPin>,
    /// Seconds since 1970. The VM uses `clock::now_since_build`; tests have fixed dates.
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

/// What comes from the broker, from storage and with the job. None of it is trusted.
#[derive(Clone, Default)]
pub struct RunRequest {
    pub batch_id: String,
    pub attempt_id: String,
    /// The broker's answer to `/release`, as it came: a [`Release`].
    pub release: Vec<u8>,
    pub input_manifest: Vec<u8>,
    pub deadline_secs: u64,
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

/// The pinned files are in place. [`EnclaveKernel::stage`] makes the only one, since its artifacts
/// folder must be empty, and each step from here to the job uses up what the step before gave. So
/// nothing runs or is signed twice, and no step can be skipped.
pub struct Staged(ArtifactSnapshot);

/// The VM's right to one job: the model works on the pinned files.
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
    /// Optional pinned scheduler hosts from the verified worker policy.
    allowed_scheduler_hosts: Vec<String>,
}

impl Attested {
    /// Fails if the job could hardly begin in time any more. The broker gives this VM the keys only once, and
    /// counts it against the grant, so it is not asked for them then.
    pub fn check_time_left(&self) -> Result<(), &'static str> {
        let left = CLAIM_TTL.saturating_sub(self.since.elapsed());
        ensure(left >= RELEASE_MARGIN, "claim_expired")
    }

    /// Absolute deadline by which `/release` (including any identity-token fetch, HTTP I/O, and
    /// retry backoff) must finish so `run_job` does not spend a single-use grant past `CLAIM_TTL`.
    pub fn release_deadline(&self) -> Instant {
        self.since + CLAIM_TTL.saturating_sub(RELEASE_DEADLINE_BUFFER)
    }

    /// Pinned scheduler hostnames from the verified worker policy (empty when unconstrained).
    pub fn allowed_scheduler_hosts(&self) -> &[String] {
        &self.allowed_scheduler_hosts
    }
}

/// When a token must have been issued to be `max_age` old at most by a clock that says `now`. Only a clock
/// that is far behind makes the end of it matter.
fn issue_window(now: i64, max_age: i64) -> TimeCheck {
    let from = now.saturating_sub(max_age);
    let to = from.saturating_add(MAX_HISTORICAL_WINDOW_SECS);
    TimeCheck::Issued { from, to }
}

fn is_clock_behind(now: i64, issued: i64) -> bool {
    now.saturating_add(MAX_CLOCK_SKEW_SECS) < issued
}

pub struct EnclaveKernel<B, L> {
    pub(crate) box_exec: B,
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

    /// Copies the pinned files in, `threads` at a time, and checks each one's hash as it comes. `open`
    /// says where a file comes from. The first failure ends it: no other file is begun. PID 1 must
    /// have forked its children already.
    pub fn stage<R: Read>(
        &self,
        threads: usize,
        open: impl Fn(&ArtifactPin) -> Result<R, &'static str> + Sync,
    ) -> Result<Staged, &'static str> {
        let (dir, pins) = (&self.cfg.artifacts_dir, &self.cfg.pins);
        fs::create_dir_all(dir).map_err(|_| "artifacts_mkdir")?;
        // From here on only this function writes to the folder, so no link in it can lead elsewhere.
        let empty = fs::read_dir(dir).is_ok_and(|mut found| found.next().is_none());
        ensure(empty, "artifacts_folder_not_empty")?;
        // The largest first, so that none of them is left for the end with one thread on it.
        let mut order: Vec<_> = pins.iter().collect();
        order.sort_by_key(|pin| std::cmp::Reverse(pin.size));
        let (next, failed) = (AtomicUsize::new(0), Mutex::new(None));
        let failure = || failed.lock().unwrap_or_else(PoisonError::into_inner);
        let work = || {
            while failure().is_none() {
                let Some(pin) = order.get(next.fetch_add(1, Ordering::Relaxed)) else {
                    return;
                };
                let staged = open(pin).and_then(|file| stage_verified_stream(dir, pin, file));
                if let Err(code) = staged {
                    failure().get_or_insert(code);
                }
            }
        };
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(work);
            }
        });
        let failed = failure().take();
        failed.map_or(Ok(()), Err)?;
        finalize_and_snapshot(dir, pins).map(Staged)
    }

    /// Starts the model server on the staged files. It must answer before there is a claim, so that no
    /// job is taken that could not run.
    pub fn load(&mut self, staged: Staged) -> Result<Claim, &'static str> {
        self.snapshot = staged.0;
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
        let left = CLAIM_TTL.saturating_sub(claim.since.elapsed());
        ensure(!left.is_zero(), "claim_expired")?;
        let jwt = self
            .launcher
            .mint_token_with_timeout(WORKER_AUDIENCE_V4, &nonces, left)?;
        let max_age = CLAIM_TTL.as_secs() as i64;
        let check = |time_check| {
            let expected = AttestationExpectation {
                role: AttestationRole::Worker,
                workload: &trust.worker_policy.workload,
                eat_nonces: &nonces,
                time_check,
            };
            let token = verify_cs_pki_jwt(&jwt, &trust.roots.cs_anchors, &expected);
            token.map_err(|_| "own_token_refused")
        };
        // Google has just signed this token, and with it what time it is. A clock that is behind that
        // would take documents that have expired; one that is a month behind fails here already.
        let issued = check(issue_window(now, max_age))?.iat;
        ensure(!is_clock_behind(now, issued), "clock_behind_attestation")?;
        let now = now.max(issued);
        let token = check(TimeCheck::Live { now, max_age })?;
        let trust = request.docs.verify(&self.cfg.roots_sha256, now);
        let trust = trust.map_err(|_| "broker_not_trusted")?;
        let broker = evidence.verify(&trust, &claim.nonce, now);
        broker.map_err(|_| "broker_not_trusted")?;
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
            allowed_scheduler_hosts: trust.worker_policy.allowed_scheduler_hosts,
        };
        Ok((release.map_err(|e| e.detail)?.to_vec(), attested))
    }

    /// Runs the job and wipes its folder, whatever happens. `bundles` are the encrypted bundles, each
    /// with its name. Once `cancelled` is set the box is killed, and the job has failed.
    pub fn run_job<R: Read>(
        &mut self,
        attested: Attested,
        request: &RunRequest,
        bundles: Vec<(String, R)>,
        cancelled: &AtomicBool,
    ) -> JobOutcome {
        let ids_ok = [&request.batch_id, &request.attempt_id].map(|id| validate_id(id).is_ok());
        let ids_ok = ids_ok == [true; 2];
        let slot = [&attested.job_id, &attested.token.instance_id].map(String::clone);
        let result = ensure(ids_ok, "invalid_id");
        let result = result.and_then(|()| self.run_attested(attested, request, bundles, cancelled));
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
        cancelled: &AtomicBool,
    ) -> Result<SealedJobResult, &'static str> {
        let deadline_ok = (1..=MAX_JOB_SECS).contains(&request.deadline_secs);
        ensure(deadline_ok, "invalid_deadline")?;
        ensure(attested.since.elapsed() <= CLAIM_TTL, "claim_expired")?;
        verify_snapshot_unchanged(&self.cfg.artifacts_dir, &self.snapshot)?;
        let (receipt, keys) = open_release(attested, &request.release)?;
        self.open_inputs(&receipt.binding, &keys, &request.input_manifest, bundles)?;
        // Once plaintext is handed to the untrusted box, collapse non-cancel execution/output
        // failures to `"failed"` so untrusted children cannot leak bits via error codes.
        let post = (|| -> Result<SealedJobResult, &'static str> {
            let started = Instant::now();
            let deadline = Duration::from_secs(request.deadline_secs);
            let ran = self.box_exec.run_box(deadline, cancelled);
            let elapsed = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
            // From here on nobody but PID 1 runs. The model server has read every prompt, and nothing that
            // it still did could be told from the job's own results.
            self.box_exec.stop_model()?;
            ran?;
            // What was opened goes before anything is sealed; only the results are still needed.
            let mut opened = JOB_FOLDERS.into_iter().filter(|name| *name != "out");
            let gone = opened.all(|name| wipe_dir(&self.cfg.job_dir.join(name)));
            ensure(gone, "slot_scrub_failed")?;
            let telemetry = Obj::default()
                .i("box_elapsed_ms", elapsed)
                .val("fresh_vm", JsonValue::Bool(true));
            self.seal_results(receipt, &keys.client_export_pubkey, &telemetry.encode())
        })();
        match post {
            Ok(sealed) => Ok(sealed),
            Err(code @ ("cancelled" | "job_cancelled")) => Err(code),
            Err(_) => Err("failed"),
        }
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
        let mut seal = |name: &str, plain: &mut dyn Read, raw_len: u64| {
            let (image, weights) = (&manifest.image_digest, &manifest.weights_hash);
            let scope = ChunkScope::result(image, weights, &manifest.binding, name);
            let scope = scope.map_err(seal_failed)?;
            let padded_len = padded_result_len(raw_len).map_err(seal_failed)?;
            let mut padded = PaddedResultReader::new(plain, raw_len).map_err(seal_failed)?;
            let (key, meta, ciphertext) = self.seal_member(scope, &mut padded, padded_len)?;
            let name = name.to_string();
            manifest.members.insert(name.clone(), meta);
            keys.insert(name.clone(), key);
            members.push(SealedMember { name, ciphertext });
            Ok::<(), &'static str>(())
        };
        let out = self.cfg.job_dir.join("out");
        let (mut graph, graph_len) = open_output(&out.join("graph.db"))?;
        let mut opt_inputs: Vec<(&str, Option<File>, u64)> =
            Vec::with_capacity(OPTIONAL_OUTPUTS.len());
        for name in OPTIONAL_OUTPUTS {
            let path = out.join(name);
            if fs::symlink_metadata(&path).is_ok() {
                let (file, len) = open_output(&path)?;
                opt_inputs.push((name, Some(file), len));
            } else {
                // Always emit all optional members padded to hide presence and exact sizes.
                opt_inputs.push((name, None, 0));
            }
        }
        let tel_len = telemetry.len() as u64;
        let mut all_lens = Vec::with_capacity(2 + opt_inputs.len());
        all_lens.push(graph_len);
        for (_, _, len) in &opt_inputs {
            all_lens.push(*len);
        }
        all_lens.push(tel_len);
        check_total_sealed_result_bytes(&all_lens)?;

        seal("graph.db", &mut graph, graph_len)?;
        for (name, file, len) in opt_inputs {
            if let Some(mut file) = file {
                seal(name, &mut file, len)?;
            } else {
                seal(name, &mut io::empty(), 0)?;
            }
        }
        seal("kernel_telemetry.json", &mut { telemetry }, tel_len)?;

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

    /// Ends the model server and the box. [`EnclaveKernel::run_job`] has done so before it returns, and
    /// this does it for a job that never came so far.
    pub fn stop_model(&mut self) -> Result<(), &'static str> {
        self.box_exec.stop_model()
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

fn sealed_member_bytes(raw_len: u64) -> CoreResult<u64> {
    let padded = padded_result_len(raw_len)?;
    let chunks = padded.div_ceil(MEMBER_CHUNK_BYTES as u64);
    let tags = chunks
        .checked_mul(AEAD_TAG_LEN as u64)
        .ok_or(tl_tee_core::Domain("seal").err("overflow"))?;
    padded
        .checked_add(tags)
        .ok_or(tl_tee_core::Domain("seal").err("overflow"))
}

fn check_total_sealed_result_bytes(raw_lens: &[u64]) -> Result<u64, &'static str> {
    let mut total = 0u64;
    for &raw_len in raw_lens {
        ensure(raw_len <= MAX_OUTPUT_BYTES, "output_not_a_small_file")?;
        let member = sealed_member_bytes(raw_len).map_err(seal_failed)?;
        total = total.checked_add(member).ok_or("result_too_large")?;
    }
    ensure(total <= MAX_TOTAL_SEALED_RESULT_BYTES, "result_too_large")?;
    Ok(total)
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
pub(crate) fn wipe_dir(dir: &Path) -> bool {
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
        pub root: PathBuf,
        /// How often the broker was asked for the keys.
        pub releases: AtomicUsize,
    }

    impl Rig {
        pub(crate) fn new(name: &str) -> Self {
            Self::of(name, World::new())
        }

        fn of(name: &str, world: World) -> Self {
            let root = std::env::temp_dir().join(format!("tl-job-{name}-{}", std::process::id()));
            remove(&root);
            let world = Arc::new(world);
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
                releases: AtomicUsize::new(0),
            }
        }

        /// The broker's answer to `/attest`.
        pub(crate) fn evidence(&self, nonce: &[u8; 32]) -> Vec<u8> {
            self.broker.issue_challenge(*nonce, NOW).unwrap()
        }

        /// The broker's answer to `/release`.
        pub(crate) fn release(&self, request: &[u8]) -> Vec<u8> {
            self.releases.fetch_add(1, Ordering::SeqCst);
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
            tl_tee_core::stream::unpad_result_member(&plain)
                .unwrap()
                .to_vec()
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

    /// Stands in for the box: runs a function on the job folder. The third field is its `box_uid`, the
    /// fourth says that it was stopped, and the last what stopping it answers.
    pub(crate) struct FnBox(
        BoxFn,
        PathBuf,
        Option<u32>,
        pub bool,
        pub Result<(), &'static str>,
    );
    type BoxFn = fn(&Path, &AtomicBool) -> Result<(), &'static str>;

    impl BoxExecutor for FnBox {
        fn start_model(&mut self) -> Result<(), &'static str> {
            Ok(())
        }

        fn run_box(&mut self, _: Duration, cancelled: &AtomicBool) -> Result<(), &'static str> {
            assert!(!self.3, "it was stopped");
            (self.0)(&self.1, cancelled)
        }

        fn stop_model(&mut self) -> Result<(), &'static str> {
            self.3 = true;
            self.4
        }

        fn box_uid(&self) -> Option<u32> {
            self.2
        }
    }

    pub(crate) type TestKernel = EnclaveKernel<FnBox, Launcher>;

    /// A kernel whose box checks its input and leaves a graph. The one file it pins is
    /// [`RUNTIME_MANIFEST`], with the content `{}`.
    pub(crate) fn good_kernel(rig: &Rig) -> TestKernel {
        kernel(rig, |job, _| {
            assert_eq!(fs::read(job.join("in/b0.bin")).unwrap(), b"messages");
            let item = fs::read(job.join("in/job.json")).unwrap();
            let tenant = sha256_hex(&tenant().1);
            let want = format!(r#"{{"prev_manifest_hash":null,"seq":1,"tenant_id":"{tenant}"}}"#);
            assert_eq!(String::from_utf8(item).unwrap(), want);
            fs::write(job.join("out/graph.db"), b"graph").unwrap();
            Ok(())
        })
    }

    pub(crate) fn kernel(rig: &Rig, run: BoxFn) -> TestKernel {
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
        let boxed = FnBox(run, job_dir, None, false, Ok(()));
        EnclaveKernel::new(boxed, launcher, cfg).unwrap()
    }

    /// Pins one more file.
    pub(crate) fn pin(kernel: &mut TestKernel, rel_path: &'static str, content: &[u8]) {
        kernel.cfg.pins.push(ArtifactPin {
            rel_path,
            size: content.len() as u64,
            sha256: sha256(content),
        });
    }

    fn load(kernel: &mut TestKernel) -> Claim {
        let staged = kernel.stage(1, |_| Ok(&b"{}"[..])).unwrap();
        kernel.load(staged).unwrap()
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

    /// Everything that an honest network would bring for `run_job`.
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
                deadline_secs: 60,
            };
            let bundles = names.iter().map(|n| (n.to_string(), &self.bundle[..]));
            let cancelled = AtomicBool::new(false);
            kernel.run_job(self.attested, &request, bundles.collect(), &cancelled)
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
        assert!(kernel.box_exec.3, "the model was stopped");
        let names: Vec<_> = sealed.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "graph.db",
                "graph-state.json",
                "answers.bin",
                "box_telemetry.json",
                "kernel_telemetry.json"
            ]
        );
        assert_ne!(bundle, b"messages");
        let boot_pub = &kernel.boot_pub;
        let manifest = ResultManifestV4::decode_and_verify(&sealed.manifest, boot_pub).unwrap();
        assert_eq!(manifest.binding.job_id, "job-1");
        check_slot_done(&kernel, done.slot_done_sig, "completed");

        // The first claim is used up, and there is never another one.
        let again = kernel.stage(1, |_| Ok(&b"{}"[..]));
        assert_eq!(again.err(), Some("artifacts_folder_not_empty"));
    }

    /// Files come in through several threads at once, and none is begun after a failure.
    #[test]
    fn staging_takes_every_pinned_file_or_stops_at_the_first_bad_one() {
        let data = |i: usize| vec![i as u8; 1000 + i];
        let names: Vec<&str> = (0..40).map(|i| &*format!("weights/{i}").leak()).collect();
        let index = |pin: &ArtifactPin| names.iter().position(|n| *n == pin.rel_path).unwrap();
        let pins = names.iter().enumerate().map(|(i, rel_path)| ArtifactPin {
            rel_path,
            size: data(i).len() as u64,
            sha256: sha256(&data(i)),
        });
        let pins: Vec<_> = pins.collect();
        for threads in [1, 8] {
            let rig = Rig::new(&format!("stage-{threads}"));
            let mut kernel = good_kernel(&rig);
            kernel.cfg.pins = pins.clone();
            let order = Mutex::new(vec![]);
            let staged = kernel.stage(threads, |pin| {
                order.lock().unwrap().push(index(pin));
                Ok(io::Cursor::new(data(index(pin))))
            });
            assert_eq!(staged.unwrap().0.len(), 40);
            for (i, name) in names.iter().enumerate() {
                assert_eq!(fs::read(rig.root.join("art").join(name)).unwrap(), data(i));
            }
            let mut order = order.into_inner().unwrap();
            assert_eq!(order[0], 39, "the largest first");
            order.sort();
            assert!(order.into_iter().eq(0..40), "each once");
            let _ = fs::set_permissions(
                rig.root.join("art/weights"),
                fs::Permissions::from_mode(0o700),
            );
        }
        for (bad, want) in [(true, "artifact_sha256_mismatch"), (false, "cannot_open")] {
            let rig = Rig::new(&format!("stage-bad-{bad}"));
            let mut kernel = good_kernel(&rig);
            kernel.cfg.pins = pins.clone();
            let opened = AtomicUsize::new(0);
            let staged = kernel.stage(1, |pin| {
                opened.fetch_add(1, Ordering::Relaxed);
                let mut data = data(index(pin));
                if index(pin) == 38 {
                    data[0] ^= 1;
                    ensure(bad, "cannot_open")?;
                }
                Ok(io::Cursor::new(data))
            });
            assert_eq!(staged.err(), Some(want));
            assert_eq!(opened.into_inner(), 2, "nothing is begun after it");
        }
    }

    #[test]
    fn a_cancelled_job_has_failed_and_leaves_nothing() {
        let rig = Rig::new("cancelled");
        let mut kernel = kernel(&rig, |job, cancelled| {
            fs::write(job.join("out/graph.db"), b"graph").unwrap();
            ensure(!cancelled.load(Ordering::Acquire), "job_cancelled")
        });
        let delivery = deliver(&rig, &mut kernel);
        let request = RunRequest {
            batch_id: "batch-1".into(),
            attempt_id: "attempt-1".into(),
            release: encode_message(&delivery.release).unwrap().to_vec(),
            input_manifest: delivery.manifest,
            deadline_secs: 60,
        };
        let bundles = vec![("b0".to_string(), &delivery.bundle[..])];
        let cancelled = AtomicBool::new(true);
        let done = kernel.run_job(delivery.attested, &request, bundles, &cancelled);
        assert_eq!(done.result.err(), Some("job_cancelled"));
        assert!(done.wiped && !rig.root.join("job").exists());
        check_slot_done(&kernel, done.slot_done_sig, "failed");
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
            let mut kernel = kernel(&rig, |_, _| panic!("the box must not run"));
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
            let mut kernel = kernel(&rig, |_, _| panic!("the box must not run"));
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
            let mut kernel = kernel(&rig, |_, _| panic!("the box must not run"));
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

    /// BU-08: release builds check for overflow, and a panic there would end PID 1.
    #[test]
    fn no_clock_makes_the_time_checks_overflow() {
        let window = |now| match issue_window(now, 900) {
            TimeCheck::Issued { from, to } => (from, to),
            _ => panic!("another check"),
        };
        assert_eq!(
            window(NOW),
            (NOW - 900, NOW - 900 + MAX_HISTORICAL_WINDOW_SECS)
        );
        for now in [i64::MIN, i64::MIN + 1, -1, 0, i64::MAX - 1, i64::MAX] {
            let (from, to) = window(now);
            assert!(from <= now && from < to, "{now}");
            assert!(!is_clock_behind(now, now), "{now}");
        }
        assert!(is_clock_behind(i64::MIN, i64::MAX));
        assert!(!is_clock_behind(i64::MAX, i64::MIN));
    }

    /// DC-AUD-03: keys that come too late for the job are spent for nothing.
    #[test]
    fn a_claim_that_is_nearly_over_is_not_worth_a_release() {
        let rig = Rig::new("late");
        let mut kernel = good_kernel(&rig);
        rig.park();
        let claim = load(&mut kernel);
        let request = attest_request(&rig, &claim);
        let (_, mut attested) = kernel.attest(claim, &request).unwrap();
        assert_eq!(attested.check_time_left(), Ok(()));
        let ago = |secs| {
            Instant::now()
                .checked_sub(Duration::from_secs(secs))
                .unwrap()
        };
        for (secs, want) in [
            (700, Ok(())),
            (781, Err("claim_expired")),
            (5000, Err("claim_expired")),
        ] {
            attested.since = ago(secs);
            assert_eq!(attested.check_time_left(), want, "{secs}");
        }
        // `release_deadline()` always sits strictly before `since + CLAIM_TTL`, and
        // `MIN_RELEASE_ATTEMPT` clears the scheduler's 20 s relay timeout within `RELEASE_MARGIN`.
        assert!(MIN_RELEASE_ATTEMPT >= Duration::from_secs(25));
        assert!(MIN_RELEASE_ATTEMPT < RELEASE_MARGIN);
        let now = Instant::now();
        attested.since = now;
        assert_eq!(
            attested.release_deadline(),
            now + CLAIM_TTL - RELEASE_DEADLINE_BUFFER
        );
        attested.since = ago(900);
        assert!(attested.release_deadline() < Instant::now());
    }

    /// H3: the launcher of `http1` waited without a limit for a place in a full queue.
    #[test]
    fn a_launcher_that_does_not_answer_cannot_hold_the_job() {
        use std::os::unix::net::UnixListener;
        const SHORT: Duration = Duration::from_millis(300);
        let dir = std::env::temp_dir().join(format!("tl-launcher-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("up.sock");
        let nonces = ["aa".to_string(), "bb".to_string()];
        let mint = |timeout| launcher_token(&path, "aud", &nonces, timeout);
        let listener = UnixListener::bind(&path).unwrap();
        let started = Instant::now();
        // Its place in the queue is free, but nobody answers.
        assert_eq!(mint(SHORT), Err("uds_read"));
        let queued = crate::uds_connect::fill_queue(&listener, &path);
        assert_eq!(mint(SHORT), Err("uds_connect"));
        assert!(started.elapsed() < Duration::from_secs(5));
        drop((queued, listener));

        for (answer, want) in [
            ("HTTP/1.0 200 OK\r\n\r\naa.b-_.cc\n", Ok("aa.b-_.cc".into())),
            (
                "HTTP/1.0 200 OK\r\n\r\naa.bb",
                Err("launcher_malformed_jwt"),
            ),
            ("HTTP/1.0 200 OK\r\n\r\na..c", Err("launcher_malformed_jwt")),
            (
                "HTTP/1.0 200 OK\r\n\r\na.b.c d",
                Err("launcher_malformed_jwt"),
            ),
            ("HTTP/1.0 500 X\r\n\r\na.b.c", Err("uds_non_200")),
        ] {
            fs::remove_file(&path).unwrap();
            let listener = UnixListener::bind(&path).unwrap();
            let asked = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let (mut asked, mut byte) = (vec![], [0]);
                while !asked.ends_with(b"}") {
                    stream.read_exact(&mut byte).unwrap();
                    asked.push(byte[0]);
                }
                stream.write_all(answer.as_bytes()).unwrap();
                // macOS sets no more limits on a socket whose other end is closed already.
                stream.shutdown(std::net::Shutdown::Write).unwrap();
                let _ = stream.read(&mut byte);
                String::from_utf8(asked).unwrap()
            });
            assert_eq!(mint(Duration::from_secs(20)), want, "{answer}");
            let asked = asked.join().unwrap();
            let (head, body) = asked.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("POST /v1/token HTTP/1.0\r\nHost: localhost\r\n"));
            assert!(!head.contains("Authorization"));
            assert_eq!(
                body,
                r#"{"audience":"aud","nonces":["aa","bb"],"token_type":"PKI"}"#
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// RT1-16: the host sets the VM's clock, but not the time in Google's token.
    #[test]
    fn a_clock_behind_googles_token_keeps_no_expired_document_alive() {
        let run_out = |at: i64| World::with_policy(&policy_until(at));
        let behind = "clock_behind_attestation";
        for (world, issued, want) in [
            // A minute is what two honest clocks may differ by.
            (World::new(), NOW + 60, None),
            (World::new(), NOW + 61, Some(behind)),
            (World::new(), NOW + 86_400, Some(behind)),
            (World::new(), NOW + 31 * 86_400, Some("own_token_refused")),
            (World::new(), NOW - 900, None),
            (World::new(), NOW - 961, Some("own_token_refused")),
            // Good by the VM's clock, and over by Google's.
            (run_out(NOW + 30), NOW, None),
            (run_out(NOW + 30), NOW + 29, None),
            (run_out(NOW + 30), NOW + 30, Some("broker_not_trusted")),
        ] {
            let rig = Rig::of("clock", world);
            let mut kernel = good_kernel(&rig);
            kernel.launcher.1 = issued;
            let claim = load(&mut kernel);
            let request = attest_request(&rig, &claim);
            let attested = kernel.attest(claim, &request);
            assert_eq!(attested.err(), want, "issued at NOW + {}", issued - NOW);
        }
    }

    /// The usual policy, but good only until `at`.
    fn policy_until(at: i64) -> Obj {
        let mut policy = crate::testkit::worker_policy(5);
        policy.0.insert("expires_at".into(), JsonValue::Int(at));
        policy
    }

    /// RT1-04, RT1-11: first every program ends, then the inputs go, and only then is anything sealed.
    /// The box here leaves no graph, so whichever step comes too late cannot give its own code.
    #[test]
    fn nothing_is_sealed_while_a_program_or_an_opened_input_is_left() {
        let rig = Rig::new("survivor");
        let mut kernel = kernel(&rig, |_, _| Ok(()));
        kernel.box_exec.4 = Err("model_process_remained");
        let done = deliver(&rig, &mut kernel).run(&mut kernel, &["b0"]);
        assert_eq!(done.result.err(), Some("failed"));
        assert!(done.wiped);
        check_slot_done(&kernel, done.slot_done_sig, "failed");

        // Side by side, since PID 1 tries for some time to empty such a folder.
        let unwiped = |folder: &str| {
            let rig = Rig::new(&format!("order-{folder}"));
            let mut kernel = good_kernel(&rig);
            let job = rig.root.join("job");
            for name in JOB_FOLDERS {
                fs::create_dir_all(job.join(name)).unwrap();
            }
            // Nobody can empty this one until the test ends.
            fs::write(job.join(folder).join("left"), b"x").unwrap();
            let mode = |mode| {
                let mode = fs::Permissions::from_mode(mode);
                fs::set_permissions(job.join(folder), mode).unwrap();
            };
            let delivery = deliver(&rig, &mut kernel);
            kernel.box_exec.0 = |_, _| Ok(());
            if folder == "in" {
                // PID 1 itself writes there first.
                kernel.box_exec.0 = |job, _| {
                    let closed = fs::Permissions::from_mode(0o500);
                    fs::set_permissions(job.join("in"), closed).map_err(|_| "chmod")
                };
            } else {
                mode(0o500);
            }
            let done = delivery.run(&mut kernel, &["b0"]);
            assert_eq!(done.result.err(), Some("failed"), "{folder}");
            assert!(kernel.box_exec.3 && !done.wiped);
            mode(0o700);
        };
        std::thread::scope(|scope| {
            for folder in ["in", "work", "uploads"] {
                scope.spawn(move || unwiped(folder));
            }
        });
    }

    /// With the user that every real box has, a kernel that may not give files away must fail.
    #[test]
    fn a_job_fails_if_its_files_cannot_be_given_to_the_boxs_user() {
        let rig = Rig::new("give");
        let mut kernel = kernel(&rig, |_, _| Ok(()));
        kernel.box_exec.2 = Some(UID_BOX);
        let done = deliver(&rig, &mut kernel).run(&mut kernel, &["b0"]);
        // Elsewhere nothing is given away, so this box runs, and leaves no graph.
        let want = if cfg!(target_os = "linux") {
            "chown_failed"
        } else {
            "failed"
        };
        let error = done.result.err();
        assert_eq!(error, Some(want), "run tests as a normal user");
        assert!(done.wiped);
    }

    /// S14: a box that is stopped at its deadline can still hold on to its folder for a moment.
    #[test]
    fn wiping_tries_again_while_the_box_is_still_ending() {
        let rig = Rig::new("wipe");
        let mut kernel = kernel(&rig, |job, _| {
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
        assert_eq!(done.result.err(), Some("failed"));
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
        type Case = (BoxFn, &'static str);
        let cases: [Case; 5] = [
            (|_, _| Ok(()), "output_open_failed"),
            (
                |_, _| Err("program_deadline_exceeded"),
                "program_deadline_exceeded",
            ),
            (
                |job, _| {
                    let link = std::os::unix::fs::symlink;
                    link("/etc/hosts", job.join("out/graph.db")).map_err(|_| "link")
                },
                "output_open_failed",
            ),
            (
                |job, _| fs::create_dir(job.join("out/graph.db")).map_err(|_| "mkdir"),
                "output_not_a_small_file",
            ),
            (
                |job, _| {
                    let mut mkfifo = std::process::Command::new("mkfifo");
                    let made = mkfifo.arg(job.join("out/graph.db")).status();
                    made.map(drop).map_err(|_| "mkfifo")
                },
                "output_not_a_small_file",
            ),
        ];
        for (run, _want) in cases {
            let rig = Rig::new("outputs");
            let mut kernel = kernel(&rig, run);
            let done = deliver(&rig, &mut kernel).run(&mut kernel, &["b0"]);
            assert_eq!(done.result.err(), Some("failed"));
            assert!(done.wiped);
        }
    }

    #[test]
    fn aggregate_sealed_result_cap_enforces_headroom_and_telemetry_size() {
        const MIB: u64 = 1024 * 1024;
        // Two 129 MiB members each pad to 256 MiB => 512 MiB + tags > 511 MiB.
        assert_eq!(
            check_total_sealed_result_bytes(&[129 * MIB, 129 * MIB, 0, 0, 0]),
            Err("result_too_large")
        );
        // 256 MiB (padded) + 128 MiB (padded) + 3 * 64 KiB (padded) fits comfortably under 511 MiB.
        let under = check_total_sealed_result_bytes(&[129 * MIB, 65 * MIB, 0, 0, 0]).unwrap();
        assert!(under < MAX_TOTAL_SEALED_RESULT_BYTES);
        // Telemetry (last member) above MAX_OUTPUT_BYTES fails closed.
        assert_eq!(
            check_total_sealed_result_bytes(&[0, 0, 0, 0, MAX_OUTPUT_BYTES + 1]),
            Err("output_not_a_small_file")
        );
        // Exact boundary: 256 MiB + 128 MiB + 64 MiB + 64 MiB = 512 MiB + tags > 511 MiB.
        assert_eq!(
            check_total_sealed_result_bytes(&[129 * MIB, 65 * MIB, 33 * MIB, 33 * MIB, 0]),
            Err("result_too_large")
        );
        // 256 MiB + 128 MiB + 64 MiB + 32 MiB + 16 MiB = 496 MiB (+ 496 * 16 = 7,936 B tags) <= 511 MiB.
        let near =
            check_total_sealed_result_bytes(&[129 * MIB, 65 * MIB, 33 * MIB, 17 * MIB, 9 * MIB])
                .unwrap();
        assert!(near <= MAX_TOTAL_SEALED_RESULT_BYTES);
    }
}
