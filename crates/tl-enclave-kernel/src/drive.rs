//! Takes PID 1 through its one job: brings the pinned files, finds the job, carries messages between
//! the broker and the kernel, and uploads the sealed results. No other program of the VM has any part
//! in this, or a network.
//!
//! What to do is in the VM's metadata, never in `tee-env-*`: attestation refuses a VM whose environment
//! was overridden. There are two kinds of VM:
//!
//! - One made for one job has the attributes `tl-job` ([`JobSpec`]) and `tl-relay-token`. It reads
//!   `trust/*` and `inputs/*` in the job's folder of a bucket and writes `outputs/*`.
//!   `outputs/status.json` says what it is doing, and `outputs/done.json` is always its last write,
//!   also when the job failed. Nothing else leaves such a VM, so these two are how to learn why.
//! - One of the scheduler (`tee/scheduler`) has no `tl-job`. `tl-scheduler-url` and `tl-worker-id` say
//!   whom to ask for a job and as which worker, and `tl-artifacts-gcs-prefix` where the pinned files
//!   and, in `trust/`, the trust documents are. The job's own files pass through the scheduler.
//!
//! None of these places is trusted. The kernel checks every file, document and answer itself, and
//! whatever is sent is sealed, signed or one of the fixed codes, counts and names in this file.
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tl_tee_core::crypto::random_bytes;
use tl_tee_core::hex_encode;
use tl_tee_core::json::{JsonValue, Obj};
use tl_tee_core::trust::TrustDocs;
use tl_tee_core::wire::{decode_message, Release, ReleaseRequest};
use zeroize::Zeroizing;

use crate::artifacts::{ArtifactPin, CLOSED_CODE, RUNTIME_MANIFEST};
use crate::ensure;
use crate::gcp::{Cloud, DirectBrokerClient, GcsClient, JobSpec, SchedulerClient, PART_BYTES};
use crate::http_client::{Body, HttpError, Resuming};
use crate::job::{
    AttestRequest, BoxExecutor, Claim, EnclaveKernel, LauncherClient, RunRequest,
    MIN_RELEASE_ATTEMPT,
};
use crate::json_out::JsonOut;

const DOWNLOADS_AT_ONCE: usize = 8;
/// For all the pinned files together, 60 GB of them.
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(3600);
/// The next three are in seconds, or in what a test calls a second.
const HEARTBEAT: u32 = 30;
/// The kernel lets no job begin later than 900 s after the model was loaded (`CLAIM_TTL` in `job`).
const CLAIM_PATIENCE: u32 = 600;
const DEFAULT_POLL: u64 = 5;
/// How long after its deadline a job may still be bringing its files or ending. No heartbeat is sent
/// after that, so the scheduler deletes a VM whose main thread hangs.
const HEARTBEAT_MARGIN: Duration = Duration::from_secs(3600);
const CANCELLED: &str = "job_cancelled";

/// What the VM brings to the job besides the kernel.
pub struct Machine<'a> {
    pub cloud: &'a Cloud,
    /// The runtime manifest, which is compiled in and so needs no download.
    pub manifest: &'a [u8],
    /// A folder in memory that only PID 1 can write to. No file keeps a name there.
    pub scratch: &'a Path,
    /// Quantizes post-box completion/upload start to fixed intervals from job start (0 disables).
    pub finish_quantum_secs: u64,
    /// Maximum random CSPRNG jitter added after the quantized finish boundary (ms).
    pub finish_jitter_max_ms: u64,
}

/// Runs the VM's one job. Whatever happens, no program of the VM runs any more when this returns, and
/// the job's folder is gone.
pub fn run<B: BoxExecutor, L: LauncherClient>(
    kernel: &mut EnclaveKernel<B, L>,
    machine: &Machine<'_>,
) -> Result<(), String> {
    let ended = match machine.cloud.metadata().attribute("tl-job") {
        Ok(Some(job)) => run_single(kernel, machine, &job),
        Ok(None) => run_scheduled(kernel, machine),
        // Any other failure says nothing about which kind of VM this is.
        Err(code) => Err(code.into()),
    };
    let clean = clean(kernel);
    ended.and_then(|()| Ok(ensure(clean, "slot_scrub_failed")?))
}

/// Ends every other program and wipes the job's folder. Returns whether no process and no folder is
/// left.
fn clean<B: BoxExecutor, L: LauncherClient>(kernel: &mut EnclaveKernel<B, L>) -> bool {
    let stopped = kernel.stop_model().is_ok();
    kernel.wipe() && stopped
}

/// What is told of a job at its end.
#[derive(Default)]
struct Done {
    /// Why it failed, or empty.
    code: String,
    wiped: bool,
    /// The kernel's word for the scheduler, once it gave it: the outcome, and its signature.
    signed: Option<(&'static str, [u8; 64])>,
    members: Vec<String>,
}

impl Done {
    fn signature(&self) -> String {
        self.signed.map_or(String::new(), |(_, sig)| base64(&sig))
    }

    fn members(&self) -> JsonValue {
        JsonValue::Array(self.members.iter().map(|m| JsonValue::str(m)).collect())
    }

    fn result(self) -> Result<(), String> {
        match self.code.as_str() {
            "" => Ok(()),
            _ => Err(self.code),
        }
    }
}

// ---- The pinned files ------------------------------------------------------------------------

/// The name of a pinned file in the bucket: its hash, so that no two versions can be mixed up.
fn object_of(pin: &ArtifactPin) -> Option<String> {
    let sha256 = hex_encode(&pin.sha256);
    match pin.rel_path {
        CLOSED_CODE => Some(format!("closed-code/{sha256}.tar")),
        path if path.starts_with("weights/") => Some(format!("weights/{sha256}")),
        _ => None,
    }
}

/// Streams every pinned file straight to its place, hashed on the way, and starts the model on them.
fn load<B: BoxExecutor, L: LauncherClient>(
    kernel: &mut EnclaveKernel<B, L>,
    machine: &Machine<'_>,
    artifacts: &GcsClient<'_>,
    stage: impl Fn(&'static str) -> Result<(), String>,
) -> Result<Claim, String> {
    let (cloud, until) = (machine.cloud, Instant::now() + DOWNLOAD_LIMIT);
    let why = Mutex::new(None);
    let gave_up = |error: &HttpError| {
        let mut why = why.lock().unwrap_or_else(PoisonError::into_inner);
        why.get_or_insert_with(|| error.code("download"));
    };
    let open = |pin: &ArtifactPin| -> Result<Box<dyn Read + '_>, &'static str> {
        if pin.rel_path == RUNTIME_MANIFEST {
            return Ok(Box::new(machine.manifest));
        }
        let (object, size) = (object_of(pin).ok_or("unknown_artifact_pin")?, pin.size);
        let open = move |from| artifacts.open(&object, from, size);
        let file = Resuming::new(size, cloud.second(), until, open, gave_up);
        Ok(Box::new(file))
    };
    stage("downloading")?;
    let staged = kernel.stage(DOWNLOADS_AT_ONCE, open);
    let why = why.into_inner().unwrap_or_else(PoisonError::into_inner);
    // The kernel only sees that a stream broke off. The first reason for that says more.
    let staged = staged.map_err(|code| why.unwrap_or(format!("load_{code}")))?;
    stage("loading")?;
    kernel.load(staged).map_err(|code| format!("load_{code}"))
}

// ---- The job ---------------------------------------------------------------------------------

/// Where a job's documents come from and its results go.
trait Carrier {
    /// Says what the VM does now, to whom that is of interest. Fails if the job was cancelled.
    fn stage(&self, name: &'static str) -> Result<(), String>;
    /// One of the documents in `trust/`.
    fn trust(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, String>;
    /// One of the broker's two routes for a worker.
    fn broker(
        &self,
        method: &'static str,
        path: &str,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String>;
    /// Like [`Self::broker`], bounded by an absolute `deadline` across token fetch, HTTP timeout,
    /// and retry backoff, requiring at least `min_attempt` remaining to start or retry an attempt.
    fn broker_until(
        &self,
        method: &'static str,
        path: &str,
        body: &[u8],
        deadline: Instant,
        min_attempt: Duration,
        expired_code: &'static str,
    ) -> Result<Zeroizing<Vec<u8>>, String>;
    fn input_manifest(&self) -> Result<Zeroizing<Vec<u8>>, String>;
    /// An encrypted bundle, in a file without a name.
    fn bundle(&self, name: &str) -> Result<File, String>;
    /// Uploads one of the sealed files that the box made.
    fn member(&self, name: &str, sealed: &File) -> Result<(), String>;
    /// Uploads one of the messages about the result.
    fn paper(&self, name: &str, content: &[u8]) -> Result<(), String>;
}

/// Fails once the job's owner no longer wants it.
fn wanted(cancelled: &AtomicBool) -> Result<(), String> {
    match cancelled.load(Ordering::Acquire) {
        true => Err(CANCELLED.into()),
        false => Ok(()),
    }
}

/// Brings the job's files, attests for it, runs it, and uploads what it made. The broker gives a VM the keys
/// once, and only a few VMs per grant. So everything that the network has to bring is here before it is
/// asked, and nothing that can wait or fail comes between its answer and the job.
fn duration_from_nanos_u128(ns: u128) -> Option<Duration> {
    let secs = u64::try_from(ns / 1_000_000_000).ok()?;
    let subsec = (ns % 1_000_000_000) as u32;
    Some(Duration::new(secs, subsec))
}

/// Sleeps until the next `quantum_secs` boundary anchored directly to `started`, plus uniform
/// CSPRNG jitter in `0..=jitter_max_ms`. Never short-circuits on cancellation so post-box cleanup
/// cannot leak true box completion time.
fn wait_finish_window_with_rng<F>(
    started: Instant,
    second: Duration,
    quantum_secs: u64,
    jitter_max_ms: u64,
    rng: F,
) -> Result<(), &'static str>
where
    F: FnOnce() -> Result<[u8; 8], &'static str>,
{
    if quantum_secs == 0 {
        return Ok(());
    }
    let quantum = second.saturating_mul(u32::try_from(quantum_secs).unwrap_or(u32::MAX));
    let quantum_ns = quantum.as_nanos();
    if quantum_ns == 0 {
        return Ok(());
    }
    let elapsed_ns = started.elapsed().as_nanos();
    let next_boundary_ns = (elapsed_ns / quantum_ns)
        .checked_add(1)
        .and_then(|k| k.checked_mul(quantum_ns))
        .ok_or("finish_window_overflow")?;
    let jitter_ms = if jitter_max_ms > 0 {
        let bytes = rng()?;
        let span = u128::from(jitter_max_ms) + 1;
        (u128::from(u64::from_le_bytes(bytes)) % span) as u64
    } else {
        0
    };
    let jitter_ns = u128::from(jitter_ms).saturating_mul(1_000_000);
    let total_ns = next_boundary_ns
        .checked_add(jitter_ns)
        .ok_or("finish_window_overflow")?;
    let offset = duration_from_nanos_u128(total_ns).ok_or("finish_window_overflow")?;
    let target = started
        .checked_add(offset)
        .ok_or("finish_window_overflow")?;
    loop {
        let left = target.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
    Ok(())
}

fn wait_finish_window(
    started: Instant,
    second: Duration,
    quantum_secs: u64,
    jitter_max_ms: u64,
) -> Result<(), &'static str> {
    wait_finish_window_with_rng(started, second, quantum_secs, jitter_max_ms, || {
        random_bytes::<8>().map_err(|_| "rng_failed")
    })
}

fn work<B: BoxExecutor, L: LauncherClient>(
    kernel: &mut EnclaveKernel<B, L>,
    (spec, claim): (&JobSpec, Claim),
    carrier: &impl Carrier,
    cancelled: &AtomicBool,
    (machine, scheduler_host, job_started): (&Machine<'_>, Option<&str>, Instant),
    done: &mut Done,
) -> Result<(), String> {
    carrier.stage("attesting")?;
    let trust = |name| Ok::<_, String>(carrier.trust(name)?.to_vec());
    let docs = TrustDocs {
        roots: trust("roots-v1.json")?,
        policy: trust("worker-policy.json")?,
        policy_rekor: trust("worker-policy.rekor.json")?,
        broker_release: trust("broker-release.json")?,
        broker_rekor: trust("broker-release.rekor.json")?,
        min_policy_version: spec.min_policy_version,
        min_broker_release_version: spec.min_broker_release_version,
    };
    let mut bundles = vec![];
    for name in &spec.bundle_names {
        wanted(cancelled)?;
        bundles.push((name.clone(), carrier.bundle(name)?));
    }
    let input_manifest = carrier.input_manifest()?.to_vec();
    // Only now, as the broker's challenge is good for minutes.
    let ask = format!("/attest?nonce={}", hex_encode(claim.nonce()));
    let attest = AttestRequest {
        job_id: spec.job_id.clone(),
        docs,
        evidence: carrier.broker("GET", &ask, &[])?.to_vec(),
    };
    let attested = kernel.attest(claim, &attest);
    let (request, attested) = attested.map_err(|code| format!("attest_{code}"))?;
    if let Some(host) = scheduler_host {
        let pinned = attested.allowed_scheduler_hosts();
        if !pinned.is_empty() && !pinned.iter().any(|h| h == host) {
            return Err("scheduler_host_not_allowed".into());
        }
    }
    carrier.stage("running")?;
    let in_time = attested.check_time_left();
    in_time.map_err(|code| format!("attest_{code}"))?;
    wanted(cancelled)?;
    let release = carrier
        .broker_until(
            "POST",
            "/release",
            &request,
            attested.release_deadline(),
            MIN_RELEASE_ATTEMPT,
            "attest_claim_expired",
        )?
        .to_vec();
    let run = RunRequest {
        batch_id: spec.batch_id.clone(),
        attempt_id: spec.attempt_id.clone(),
        release,
        input_manifest,
        deadline_secs: spec.deadline_secs,
    };
    let outcome = kernel.run_job(attested, &run, bundles, cancelled);
    done.wiped = clean(kernel);
    let window = wait_finish_window(
        job_started,
        machine.cloud.second(),
        machine.finish_quantum_secs,
        machine.finish_jitter_max_ms,
    );
    let word = match outcome.result {
        Ok(_) => "completed",
        Err(_) => "failed",
    };
    done.signed = outcome.slot_done_sig.map(|sig| (word, sig));
    window?;
    let sealed = outcome.result.map_err(|code| format!("job_{code}"))?;

    carrier.stage("uploading")?;
    for member in &sealed.members {
        carrier.member(&member.name, &member.ciphertext)?;
    }
    // The client checks the receipt, which the broker signed, and the token that this VM got the keys
    // on. The kernel has read both messages already.
    let release = decode_message::<Release>(&run.release).map_err(|e| e.detail)?;
    let request = decode_message::<ReleaseRequest>(&request).map_err(|e| e.detail)?;
    carrier.paper("receipt.bin", &release.receipt)?;
    carrier.paper("worker.jwt", request.worker_jwt.as_bytes())?;
    carrier.paper("manifest.bin", &sealed.manifest)?;
    carrier.paper("wrapped_keys.bin", &sealed.wrapped_keys)?;
    done.members = sealed.members.into_iter().map(|m| m.name).collect();
    Ok(())
}

// ---- A VM made for one job -------------------------------------------------------------------

struct Single<'a> {
    machine: &'a Machine<'a>,
    folder: &'a GcsClient<'a>,
    broker: DirectBrokerClient<'a>,
    started: Instant,
}

fn seconds(started: Instant, quantum_secs: u64) -> i64 {
    let s = i64::try_from(started.elapsed().as_secs()).unwrap_or(i64::MAX);
    if quantum_secs > 0 {
        let q = i64::try_from(quantum_secs).unwrap_or(i64::MAX).max(1);
        (s / q) * q
    } else {
        s
    }
}

impl Carrier for Single<'_> {
    fn stage(&self, name: &'static str) -> Result<(), String> {
        let status = Obj::default().s("stage", name);
        let status = status
            .i(
                "seconds",
                seconds(self.started, self.machine.finish_quantum_secs),
            )
            .encode();
        self.folder
            .write("outputs/status.json", Body::Bytes(&status))
    }

    fn trust(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        self.folder.read(&format!("trust/{name}"))
    }

    fn broker(
        &self,
        method: &'static str,
        path: &str,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        self.broker.send(method, path, body)
    }

    fn broker_until(
        &self,
        method: &'static str,
        path: &str,
        body: &[u8],
        deadline: Instant,
        min_attempt: Duration,
        expired_code: &'static str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        self.broker
            .send_until(method, path, body, deadline, min_attempt, expired_code)
    }

    fn input_manifest(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        self.folder.read("inputs/manifest.bin")
    }

    fn bundle(&self, name: &str) -> Result<File, String> {
        let name = format!("inputs/{name}.bin");
        self.folder.file(&name, self.machine.scratch)
    }

    fn member(&self, name: &str, sealed: &File) -> Result<(), String> {
        let whole = Body::Part(sealed, 0, length(sealed)?);
        self.folder.write(&format!("outputs/members/{name}"), whole)
    }

    fn paper(&self, name: &str, content: &[u8]) -> Result<(), String> {
        self.folder
            .write(&format!("outputs/{name}"), Body::Bytes(content))
    }
}

fn length(file: &File) -> Result<u64, String> {
    Ok(file.metadata().map_err(|_| "upload_file_unreadable")?.len())
}

fn run_single<B: BoxExecutor, L: LauncherClient>(
    kernel: &mut EnclaveKernel<B, L>,
    machine: &Machine<'_>,
    job: &str,
) -> Result<(), String> {
    let started = Instant::now();
    // Without a job there is no folder to say anything in.
    let spec = JobSpec::parse(job.as_bytes())?;
    let folder = GcsClient::new(machine.cloud, &spec.job_gcs_prefix)?;
    let mut done = Done::default();
    if let Err(code) = single_job(kernel, machine, (&spec, &folder), started, &mut done) {
        done.code = code;
    }
    // Once more, for a job that failed before it began.
    done.wiped = clean(kernel);
    let last = Obj::default()
        .s("job_id", &spec.job_id)
        .s("code", &done.code)
        .val("wiped", JsonValue::Bool(done.wiped))
        .s("slot_done_sig_b64", &done.signature())
        .val("members", done.members())
        .i("seconds", seconds(started, machine.finish_quantum_secs));
    folder.write("outputs/done.json", Body::Bytes(&last.encode()))?;
    done.result()
}

fn single_job<B: BoxExecutor, L: LauncherClient>(
    kernel: &mut EnclaveKernel<B, L>,
    machine: &Machine<'_>,
    (spec, folder): (&JobSpec, &GcsClient<'_>),
    started: Instant,
    done: &mut Done,
) -> Result<(), String> {
    let cloud = machine.cloud;
    let token = cloud.metadata().attribute("tl-relay-token")?;
    let carrier = Single {
        machine,
        folder,
        broker: DirectBrokerClient::new(cloud, &spec.broker_url, token.ok_or("metadata_404")?)?,
        started,
    };
    // Only the job's own folder is written to.
    let artifacts = GcsClient::read_only(cloud, &spec.artifacts_gcs_prefix)?;
    let claim = load(kernel, machine, &artifacts, |name| carrier.stage(name))?;
    let nobody = AtomicBool::new(false);
    work(
        kernel,
        (spec, claim),
        &carrier,
        &nobody,
        (machine, None, started),
        done,
    )
}

// ---- A VM of the scheduler -------------------------------------------------------------------

struct Scheduled<'a> {
    machine: &'a Machine<'a>,
    scheduler: &'a SchedulerClient<'a>,
    artifacts: &'a GcsClient<'a>,
    spec: &'a JobSpec,
    /// Of this job's routes at the scheduler.
    url: &'a str,
    cancelled: &'a AtomicBool,
}

/// Where each part of `len` bytes begins, and its length: [`PART_BYTES`], but for the last one.
fn parts(len: u64) -> impl Iterator<Item = (u64, u64)> {
    let part = move |from| (from, PART_BYTES.min(len - from));
    (0..len).step_by(PART_BYTES as usize).map(part)
}

impl Scheduled<'_> {
    /// Uploads one file of the result in parts, each asked for by `part` with its place and length.
    fn put<'b>(
        &self,
        name: &str,
        len: u64,
        part: impl Fn(u64, u64) -> Body<'b>,
    ) -> Result<(), String> {
        for (index, (from, len)) in parts(len).enumerate() {
            let url = format!("{}/result-parts/{name}/{index}", self.url);
            let content = part(from, len);
            self.scheduler.put(&url, &self.spec.attempt_id, content)?;
        }
        Ok(())
    }
}

impl Carrier for Scheduled<'_> {
    fn stage(&self, _: &'static str) -> Result<(), String> {
        wanted(self.cancelled)
    }

    /// The scheduler is not asked for these: a job brings none of its own.
    fn trust(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        self.artifacts.read(&format!("trust/{name}"))
    }

    /// The scheduler passes these on. It learns so which key this kernel signs with, and checks it with
    /// Google's token.
    fn broker(
        &self,
        method: &'static str,
        path: &str,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let url = format!("{}{path}", self.spec.broker_url);
        self.scheduler.send(method, &url, body)
    }

    fn broker_until(
        &self,
        method: &'static str,
        path: &str,
        body: &[u8],
        deadline: Instant,
        min_attempt: Duration,
        expired_code: &'static str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let url = format!("{}{path}", self.spec.broker_url);
        self.scheduler
            .send_until(method, &url, body, deadline, min_attempt, expired_code)
    }

    fn input_manifest(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let url = format!("{}/bundles/manifest.bin", self.url);
        self.scheduler.send("GET", &url, &[])
    }

    fn bundle(&self, name: &str) -> Result<File, String> {
        let url = format!("{}/bundles/{name}", self.url);
        self.scheduler.file(&url, self.machine.scratch)
    }

    fn member(&self, name: &str, sealed: &File) -> Result<(), String> {
        self.put(name, length(sealed)?, |from, len| {
            Body::Part(sealed, from, len)
        })
    }

    fn paper(&self, name: &str, content: &[u8]) -> Result<(), String> {
        // It is in memory, so its places are of that size too.
        self.put(name, content.len() as u64, |from, len| {
            Body::Bytes(&content[from as usize..][..len as usize])
        })
    }
}

fn run_scheduled<B: BoxExecutor, L: LauncherClient>(
    kernel: &mut EnclaveKernel<B, L>,
    machine: &Machine<'_>,
) -> Result<(), String> {
    let metadata = machine.cloud.metadata();
    let known = |name| metadata.attribute(name)?.ok_or("metadata_404");
    let (url, worker) = (known("tl-scheduler-url")?, known("tl-worker-id")?);
    let scheduler = SchedulerClient::new(machine.cloud, &url, &worker)?;
    let prefix = known("tl-artifacts-gcs-prefix")?;
    let ended = scheduled_job(kernel, machine, &scheduler, &prefix);
    clean(kernel);
    // The scheduler must learn that this VM is of no more use, and with it the disk and the GPU.
    let reason = ended
        .as_ref()
        .err()
        .map_or("clean_exit".into(), |code| identifier(code));
    // If this is lost it misses the heartbeats, and deletes the VM by itself.
    let _ = scheduler.call("shutdown", &Obj::default().s("reason", &reason));
    ended
}

/// The model is loaded first, so that no job waits for a VM that could not run it.
fn scheduled_job<B: BoxExecutor, L: LauncherClient>(
    kernel: &mut EnclaveKernel<B, L>,
    machine: &Machine<'_>,
    scheduler: &SchedulerClient<'_>,
    prefix: &str,
) -> Result<(), String> {
    // Nothing of such a job is written to a bucket, so its token cannot write to one either.
    let artifacts = GcsClient::read_only(machine.cloud, prefix);
    let artifacts = artifacts.map_err(|_| "bad_scheduler_metadata")?;
    let claim = load(kernel, machine, &artifacts, |_| Ok(()))?;
    let patience = Instant::now() + machine.cloud.second() * CLAIM_PATIENCE;
    let nonce: [u8; 16] = random_bytes().map_err(|_| "rng_failed")?;
    let hello = Obj::default()
        .s("protocol_version", "v4")
        .s("boot_nonce", &hex_encode(&nonce))
        .i("capacity_slots", 1);
    scheduler.call("register", &hello)?;
    let answer = wait_for_claim(scheduler, machine.cloud.second(), patience)?;
    let spec = JobSpec::of_claim(answer, scheduler)?;
    let url = scheduler.job_url(&spec.job_id);

    let (cancelled, mut done) = (AtomicBool::new(false), Done::default());
    let carrier = Scheduled {
        machine,
        scheduler,
        artifacts: &artifacts,
        spec: &spec,
        url: &url,
        cancelled: &cancelled,
    };
    let pause = machine.cloud.second() * HEARTBEAT;
    let until = Instant::now() + Duration::from_secs(spec.deadline_secs) + HEARTBEAT_MARGIN;
    let reported = std::thread::scope(|scope| {
        let (over, rx) = channel::<()>();
        let (job, cancelled) = (&spec.job_id, &cancelled);
        scope.spawn(move || beat(scheduler, job, (pause, until), &rx, cancelled));
        if let Err(code) = work(
            kernel,
            (&spec, claim),
            &carrier,
            cancelled,
            (machine, Some(scheduler.host()), Instant::now()),
            &mut done,
        ) {
            done.code = code;
        }
        // A cancel is why the job failed, but not why the result of a whole one could not be uploaded.
        let whole = matches!(done.signed, Some(("completed", _)));
        if cancelled.load(Ordering::Acquire) && !done.code.is_empty() && !whole {
            done.code = CANCELLED.into();
        }
        let reported = report(scheduler, machine, &spec, &done);
        // Only this ends the heartbeats, also if the job panics. The scheduler takes a VM that is silent for
        // some minutes for dead, and an upload can take longer. The scope waits for the last one.
        drop(over);
        reported
    });
    // Why the job failed says more than why nobody could be told.
    done.result().and(reported)
}

/// Passes on the kernel's signed word, if it gave one: only that ends a job at the scheduler. Of the
/// rest it believes only what makes the job look worse.
fn report(
    scheduler: &SchedulerClient<'_>,
    machine: &Machine<'_>,
    spec: &JobSpec,
    done: &Done,
) -> Result<(), String> {
    let Some((outcome, _)) = done.signed else {
        return Ok(());
    };
    let code = Some(identifier(&done.code)).filter(|code| !code.is_empty());
    let word = Obj::default()
        .s("job_id", &spec.job_id)
        .s("batch_id", &spec.batch_id)
        .s("attempt_id", &spec.attempt_id)
        .s("outcome", outcome)
        .s("sig_b64", &done.signature())
        .s("instance_id", &machine.cloud.metadata().instance_id()?)
        .val("wiped", JsonValue::Bool(done.wiped))
        .val(
            "error_code",
            code.map_or(JsonValue::Null, |c| JsonValue::str(&c)),
        )
        .val("members", done.members());
    scheduler.call("slot-done", &word).map(drop)
}

/// Asks for the one job until there is one.
fn wait_for_claim(
    scheduler: &SchedulerClient<'_>,
    second: Duration,
    patience: Instant,
) -> Result<Obj, String> {
    let ask = Obj::default().i("free_slots", 1).i("generation", 0);
    loop {
        let mut answer = scheduler.call("claim", &ask)?;
        match answer.take::<String>("action").as_deref() {
            Ok("run_claim") => return Ok(answer),
            Ok("wait") if Instant::now() < patience => {}
            Ok("wait") => return Err("idle_timeout".into()),
            _ => return Err("drained".into()),
        }
        let pause = answer.take::<i64>("poll_after_seconds");
        let pause = pause.map_or(DEFAULT_POLL as i64, |pause| pause.clamp(1, 30));
        std::thread::sleep(second * pause as u32);
    }
}

/// Tells the scheduler at a fixed pace, in the same words each time, that the job goes on, until `over`
/// closes or `until` comes. Sets `cancelled` if the job's owner no longer wants it, which kills the box
/// at once, and goes on, since the VM still has to wipe and report. The times are fixed at the start, so not even how long an answer took shows in the next
/// one; those that a slow answer has used up are left out.
fn beat(
    scheduler: &SchedulerClient<'_>,
    job_id: &str,
    (pause, until): (Duration, Instant),
    over: &Receiver<()>,
    cancelled: &AtomicBool,
) {
    let word = Obj::default()
        .val(
            "active_job_ids",
            JsonValue::Array(vec![JsonValue::str(job_id)]),
        )
        .i("generation", 0)
        .val("vllm_healthy", JsonValue::Bool(true))
        .s("phase", "running");
    let mut next = Instant::now() + pause;
    while next < until {
        let left = next.saturating_duration_since(Instant::now());
        if over.recv_timeout(left) != Err(RecvTimeoutError::Timeout) {
            return;
        }
        if scheduler.is_cancelled(&word) {
            cancelled.store(true, Ordering::Release);
        }
        while next <= Instant::now() {
            next += pause;
        }
    }
}

/// A code as the scheduler takes one: lower-case letters, digits and underscores, 100 at most.
fn identifier(code: &str) -> String {
    let plain = |c: char| match c.is_ascii_alphanumeric() {
        true => c.to_ascii_lowercase(),
        false => '_',
    };
    code.chars().take(100).map(plain).collect()
}

/// Standard Base64 with padding, in which the scheduler reads the signature.
fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for group in bytes.chunks(3) {
        let at = |i: usize| u32::from(*group.get(i).unwrap_or(&0));
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            out.push(match i <= group.len() {
                true => char::from(DIGITS[(bits >> (18 - 6 * i)) as usize & 63]),
                false => '=',
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::{self, claim, Reply, Routes, Scheduler, Server, SCHEDULER_URL};
    use crate::cloud::{BROKER_ROUTES, JOB_ROUTES, STORAGE};
    use crate::job::tests::{good_kernel, kernel, pin, Parked, Rig, TestKernel};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tl_tee_core::crypto::sha256_hex;

    /// Pauses are shorter here. No limit on a wait is, but for a job that never comes.
    const SECOND: Duration = Duration::from_millis(3);

    /// The broker behind `rig`, as its own server or the scheduler's relay would answer.
    fn broker(rig: &Arc<Rig>) -> Routes {
        let rig = Arc::clone(rig);
        Box::new(move |asked| {
            if let Some(nonce) = asked.target.strip_prefix("/attest?nonce=") {
                let nonce = tl_tee_core::hex_decode_fixed(nonce, true).unwrap();
                return Reply::new(200, rig.evidence(&nonce));
            }
            assert_eq!(
                (asked.method.as_str(), asked.target.as_str()),
                ("POST", "/release")
            );
            Reply::new(200, rig.release(&asked.body))
        })
    }

    fn put_trust(far: &cloud::Cloud, folder: &str, docs: &TrustDocs) {
        for (name, doc) in [
            ("roots-v1.json", &docs.roots),
            ("worker-policy.json", &docs.policy),
            ("worker-policy.rekor.json", &docs.policy_rekor),
            ("broker-release.json", &docs.broker_release),
            ("broker-release.rekor.json", &docs.broker_rekor),
        ] {
            far.put(&format!("{folder}/trust/{name}"), doc.clone());
        }
    }

    fn drive(kernel: &mut TestKernel, far: &cloud::Cloud, rig: &Rig) -> Result<(), String> {
        let (metadata, front) = (far.metadata.addr, far.front.addr.into());
        let near = Cloud::loopback(metadata, front, &[&far.root], SECOND).unwrap();
        let machine = Machine {
            cloud: &near,
            manifest: b"{}",
            scratch: &rig.root,
            finish_quantum_secs: 0,
            finish_jitter_max_ms: 0,
        };
        let ended = run(kernel, &machine);
        assert!(!rig.root.join("job").exists(), "the job's folder is gone");
        let left = std::fs::read_dir(&rig.root).unwrap().flatten();
        let left: Vec<_> = left.map(|entry| entry.file_name()).collect();
        assert!(left == ["art"] || left.is_empty(), "{left:?}");
        ended
    }

    // ---- A VM made for one job ----

    /// A bucket with everything for `job-1`, and its broker.
    fn single(rig: &Arc<Rig>, parked: &Parked) -> (cloud::Cloud, Server) {
        let far = cloud::Cloud::new(Box::new(|_| Reply::new(404, "")));
        let broker = broker(rig);
        let broker = cloud::serve(None, move |asked| {
            match asked.header("x-broker-relay-token") {
                "relay" => broker(asked),
                _ => Reply::new(401, r#"{"error":"unauthorized"}"#),
            }
        });
        let url = broker.addr;
        let spec = format!(
            r#"{{"job_id":"job-1","batch_id":"batch-1","attempt_id":"attempt-1","broker_url":"http://{url}","job_gcs_prefix":"gs://bucket/jobs/1","artifacts_gcs_prefix":"gs://bucket/pinned","bundle_names":["b0"],"deadline_secs":60,"min_policy_version":5,"min_broker_release_version":1}}"#
        );
        far.set_attribute("tl-job", &spec);
        far.set_attribute("tl-relay-token", "relay");
        put_trust(&far, "bucket/jobs/1", &rig.world.docs);
        far.put("bucket/jobs/1/inputs/manifest.bin", parked.manifest.clone());
        far.put("bucket/jobs/1/inputs/b0.bin", parked.bundle.clone());
        (far, broker)
    }

    fn outputs(far: &cloud::Cloud) -> BTreeMap<String, Vec<u8>> {
        far.objects("bucket/jobs/1/outputs/")
    }

    /// Everything that was written, in this order: its name and content.
    fn written(far: &cloud::Cloud) -> Vec<(String, String)> {
        let asked = far
            .asked(STORAGE)
            .into_iter()
            .filter(|a| a.method == "POST");
        let write = |asked: cloud::Asked| {
            let name = asked
                .target
                .rsplit("outputs%2F")
                .next()
                .unwrap()
                .to_string();
            (name, String::from_utf8_lossy(&asked.body).into_owned())
        };
        asked.map(write).collect()
    }

    #[test]
    fn a_vm_for_one_job_reports_each_stage_and_ends_with_done_json() {
        let rig = Arc::new(Rig::new("drive-single"));
        let parked = rig.park();
        let (far, _broker) = single(&rig, &parked);
        let mut kernel = good_kernel(&rig);
        assert_eq!(drive(&mut kernel, &far, &rig), Ok(()));

        let made = outputs(&far);
        let sealed = &made["members/graph.db"];
        let graph = rig.open_graph(&made["manifest.bin"], &made["wrapped_keys.bin"], sealed);
        assert_eq!(graph, b"graph");
        assert!(!made["receipt.bin"].is_empty() && !made["worker.jwt"].is_empty());
        let written = written(&far);
        let stages = written.iter().filter(|(name, _)| name == "status.json");
        let stage = |(_, body): &(String, String)| {
            Obj::parse_strict(body.as_bytes())
                .unwrap()
                .take("stage")
                .unwrap()
        };
        let stages: Vec<String> = stages.map(stage).collect();
        assert_eq!(
            stages,
            [
                "downloading",
                "loading",
                "attesting",
                "running",
                "uploading"
            ]
        );
        assert_eq!(written.last().unwrap().0, "done.json");
        let done = &mut Obj::parse_strict(&made["done.json"]).unwrap();
        assert_eq!(done.take::<String>("job_id").unwrap(), "job-1");
        assert_eq!(done.take::<String>("code").unwrap(), "");
        assert!(done.take::<bool>("wiped").unwrap());
        assert_eq!(done.take::<Vec<u8>>("slot_done_sig_b64").unwrap().len(), 64);
        let members: Vec<String> = done.take("members").unwrap();
        assert_eq!(
            members,
            [
                "graph.db",
                "graph-state.json",
                "answers.bin",
                "box_telemetry.json",
                "kernel_telemetry.json",
            ]
        );
        assert!(done.take::<i64>("seconds").unwrap() >= 0);
        assert_eq!(
            made.len(),
            11,
            "nothing else left the VM: {:?}",
            made.keys()
        );
    }

    /// The files come eight at a time, and one whose connection breaks goes on where it stopped.
    #[test]
    fn the_pinned_files_are_downloaded_side_by_side() {
        let rig = Arc::new(Rig::new("drive-files"));
        let (far, _broker) = single(&rig, &rig.park());
        let mut kernel = good_kernel(&rig);
        for i in 0..12_u8 {
            let content = vec![i; 100_000];
            let name = format!("weights/{i}").leak();
            pin(&mut kernel, name, &content);
            let object = format!("bucket/pinned/weights/{}", sha256_hex(&content));
            far.cut(&object, if i % 2 == 0 { &[] } else { &[70_000, 0, 1] });
            far.put(&object, content);
        }
        pin(&mut kernel, CLOSED_CODE, b"code");
        let object = format!("bucket/pinned/closed-code/{}.tar", sha256_hex(b"code"));
        far.put(&object, "code");
        far.await_crowd("weights%2F", DOWNLOADS_AT_ONCE);
        assert_eq!(drive(&mut kernel, &far, &rig), Ok(()));
        // DC-AUD-06: only the job's own folder is reached with a token that can write.
        for asked in far.asked(STORAGE) {
            let (pinned, token) = match asked.target.contains("pinned%2F") {
                true => (true, cloud::READ_ONLY_TOKEN),
                false => (false, cloud::ACCESS_TOKEN),
            };
            let bearer = format!("Bearer {token}");
            assert_eq!(asked.header("authorization"), bearer, "{}", asked.target);
            assert_ne!(pinned, asked.target.contains("jobs%2F1"));
        }
        for i in 0..12 {
            let staged = std::fs::read(rig.root.join(format!("art/weights/{i}"))).unwrap();
            assert!(staged == vec![i; 100_000]);
        }
        let asked = far.asked(STORAGE).into_iter();
        let ranges = asked.map(|a| a.header("range").to_string());
        let ranges: Vec<_> = ranges
            .filter(|r| !r.is_empty() && r != "bytes=0-")
            .collect();
        let from = |at| ranges.iter().filter(|r| *r == at).count();
        // The second connection brings nothing more, and the third one byte.
        assert_eq!((from("bytes=70000-"), from("bytes=70001-")), (12, 6));
        let _ = std::fs::set_permissions(
            rig.root.join("art/weights"),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        );
    }

    /// The hash decides, not the bucket.
    #[test]
    fn a_pinned_file_with_other_content_ends_the_job_before_it_begins() {
        let rig = Arc::new(Rig::new("drive-other"));
        let (far, _broker) = single(&rig, &rig.park());
        let mut kernel = good_kernel(&rig);
        pin(&mut kernel, CLOSED_CODE, b"code");
        let object = format!("bucket/pinned/closed-code/{}.tar", sha256_hex(b"code"));
        for (content, want) in [
            ("evil", "load_artifact_sha256_mismatch"),
            ("longer", "download_wrong_length"),
        ] {
            far.put(&object, content);
            let ended = drive(&mut kernel, &far, &rig);
            assert_eq!(ended, Err(want.into()));
            let _ = std::fs::remove_dir_all(rig.root.join("art"));
        }
    }

    /// `done.json` is written last and gives the reason, whatever it is. Only a job that the kernel
    /// began has its signature.
    #[test]
    fn a_vm_for_one_job_always_says_why_it_failed() {
        type Break = fn(&cloud::Cloud);
        let cases: [(&str, bool, Break); 7] = [
            ("download_404", false, |far| {
                let spec = far.attribute("tl-job").replace("inputs", "x");
                far.set_attribute("tl-job", &spec.replace(r#""b0""#, r#""b1""#));
            }),
            ("metadata_404", false, |far| {
                far.unset_attribute("tl-relay-token")
            }),
            ("broker_401_unauthorized", false, |far| {
                far.set_attribute("tl-relay-token", "x")
            }),
            ("bad_job_spec", false, |far| {
                let spec = far.attribute("tl-job").replace("http://", "https://");
                far.set_attribute("tl-job", &spec);
            }),
            ("job_bundle_decrypt_failed", true, |far| {
                far.put("bucket/jobs/1/inputs/b0.bin", vec![7; 24]);
            }),
            ("upload_403", true, |far| {
                far.close("bucket/jobs/1/outputs/receipt.bin")
            }),
            ("attest_", false, |far| {
                far.put("bucket/jobs/1/trust/roots-v1.json", "{}")
            }),
        ];
        for (i, (want, signed, spoil)) in cases.into_iter().enumerate() {
            let rig = Arc::new(Rig::new(&format!("drive-single-{i}")));
            let parked = rig.park();
            let (far, _broker) = single(&rig, &parked);
            spoil(&far);
            let code = drive(&mut good_kernel(&rig), &far, &rig).unwrap_err();
            assert!(
                code == want || want == "attest_" && code.starts_with(want),
                "{code}"
            );
            assert_eq!(written(&far).last().unwrap().0, "done.json");
            let made = outputs(&far);
            let done = &mut Obj::parse_strict(&made["done.json"]).unwrap();
            assert_eq!(done.take::<String>("code").unwrap(), code);
            assert!(done.take::<bool>("wiped").unwrap());
            let sig: Vec<u8> = done.take("slot_done_sig_b64").unwrap();
            assert_eq!(sig.len(), if signed { 64 } else { 0 }, "{code}");
            assert_eq!(done.take::<Vec<String>>("members").unwrap(), [""; 0]);
            assert!(!made.contains_key("manifest.bin"), "{code}");
            assert_eq!(releases(&rig), usize::from(signed), "{code}");
        }
    }

    fn releases(rig: &Rig) -> usize {
        rig.releases.load(Ordering::SeqCst)
    }

    /// DC-AUD-03: the keys were asked for first, and a download that then failed had used up the VM's one
    /// release, and one of the grant's few.
    #[test]
    fn no_keys_are_asked_for_before_every_input_is_here() {
        const FOLDER: &str = "bucket/jobs/1/inputs";
        for (i, lost) in ["b0.bin", "manifest.bin"].into_iter().enumerate() {
            for broken in [true, false] {
                let rig = Arc::new(Rig::new(&format!("drive-early-{i}-{broken}")));
                let (far, _broker) = single(&rig, &rig.park());
                let object = format!("{FOLDER}/{lost}");
                let want = if broken {
                    // Every try breaks off in the middle.
                    far.cut(&object, &[3; 20]);
                    "download_"
                } else {
                    far.remove(&object);
                    "download_404"
                };
                let ended = drive(&mut good_kernel(&rig), &far, &rig);
                let code = ended.unwrap_err();
                assert!(code.starts_with(want), "{lost}: {code}");
                assert_eq!(releases(&rig), 0, "{lost}");
            }

            let rig = Arc::new(Rig::new(&format!("drive-early-queue-{i}")));
            let scheduler = queue(&rig.park(), &[&claim(r#"["b0"]"#)]);
            let name = lost.replace("b0.bin", "b0");
            scheduler.bundles.lock().unwrap().remove(&name).unwrap();
            let far = scheduled(&rig, &scheduler);
            let ended = drive(&mut good_kernel(&rig), &far, &rig);
            assert_eq!(ended, Err("scheduler_404".into()), "{lost}");
            assert_eq!(releases(&rig), 0, "{lost}");
            assert!(scheduler.said("slot-done").is_empty());
        }
    }

    #[test]
    fn a_job_that_cannot_be_read_has_no_folder_to_say_so_in() {
        let rig = Arc::new(Rig::new("drive-unread"));
        let parked = rig.park();
        let (far, _broker) = single(&rig, &parked);
        far.set_attribute("tl-job", "{}");
        let mut kernel = good_kernel(&rig);
        assert_eq!(drive(&mut kernel, &far, &rig), Err("bad_job_spec".into()));
        assert!(far.asked(STORAGE).is_empty());
    }

    // ---- A VM of the scheduler ----

    fn scheduled(rig: &Arc<Rig>, scheduler: &Arc<Scheduler>) -> cloud::Cloud {
        let far = cloud::Cloud::new(scheduler.routes(broker(rig)));
        set_up(&far, rig);
        far
    }

    /// What a VM of the scheduler finds in its metadata and in the bucket.
    fn set_up(far: &cloud::Cloud, rig: &Rig) {
        far.set_attribute("tl-scheduler-url", SCHEDULER_URL);
        far.set_attribute("tl-worker-id", "worker-1");
        far.set_attribute("tl-artifacts-gcs-prefix", "gs://bucket/pinned");
        put_trust(far, "bucket/pinned", &rig.world.docs);
    }

    fn queue(parked: &Parked, claims: &[&str]) -> Arc<Scheduler> {
        let bundles = [
            ("manifest.bin", &parked.manifest[..]),
            ("b0", &parked.bundle),
        ];
        Scheduler::new(claims, &bundles)
    }

    /// The same, but holds back every request with one of `parts` in its target until two more heartbeats
    /// have come.
    fn slow(rig: &Arc<Rig>, scheduler: &Arc<Scheduler>, parts: &'static [&str]) -> cloud::Cloud {
        let (routes, words) = (scheduler.routes(broker(rig)), Arc::clone(scheduler));
        let far = cloud::Cloud::new(Box::new(move |asked| {
            let beats = || words.said("heartbeat").len();
            let (started, before) = (Instant::now(), beats());
            while parts.iter().any(|part| asked.target.contains(part)) && beats() < before + 2 {
                assert!(started.elapsed() < Duration::from_secs(15), "no heartbeat");
                std::thread::sleep(Duration::from_millis(1));
            }
            routes(asked)
        }));
        set_up(&far, rig);
        far
    }

    /// H5: the scheduler deletes a VM that is silent for some minutes, and an upload can take longer.
    #[test]
    fn heartbeats_go_on_until_the_scheduler_has_the_result_and_the_last_word() {
        let rig = Arc::new(Rig::new("drive-upload"));
        let scheduler = queue(&rig.park(), &[&claim(r#"["b0"]"#)]);
        let far = slow(&rig, &scheduler, &["/result-parts/graph.db/", "/slot-done"]);
        assert_eq!(drive(&mut good_kernel(&rig), &far, &rig), Ok(()));
        assert_eq!(scheduler.result().len(), 9);
        let words = scheduler.words.lock().unwrap();
        let words: Vec<_> = words.iter().map(|(action, _)| action.as_str()).collect();
        // It was held back before the scheduler noted it, so its own two are before it as well.
        let done = words.iter().position(|word| *word == "slot-done").unwrap();
        let beats = words[..done].iter().filter(|word| **word == "heartbeat");
        assert!(beats.count() >= 4, "{words:?}");
        assert_eq!(words.last(), Some(&"shutdown"), "nothing comes after it");
    }

    /// A cancel that comes while the files do costs no release.
    #[test]
    fn a_job_that_is_cancelled_before_its_keys_came_does_not_ask_for_them() {
        let rig = Arc::new(Rig::new("drive-cancel-early"));
        let scheduler = queue(&rig.park(), &[&claim(r#"["b0"]"#)]);
        scheduler.cancelled.store(true, Ordering::Release);
        let far = slow(&rig, &scheduler, &["/bundles/b0"]);
        let ended = drive(&mut good_kernel(&rig), &far, &rig);
        assert_eq!(ended, Err(CANCELLED.into()));
        assert_eq!(releases(&rig), 0);
        assert!(scheduler.said("slot-done").is_empty());
        assert_eq!(
            scheduler.said("shutdown"),
            [r#"{"reason":"job_cancelled"}"#]
        );
    }

    const WAIT: &str = r#"{"action":"wait","poll_after_seconds":2,"cap":0.5}"#;

    #[test]
    fn a_vm_of_the_scheduler_waits_for_a_job_and_uploads_it() {
        let rig = Arc::new(Rig::new("drive-queue"));
        let parked = rig.park();
        let job = claim(r#"["b0"]"#);
        let scheduler = queue(&parked, &[WAIT, WAIT, &job]);
        let far = scheduled(&rig, &scheduler);
        let mut kernel = good_kernel(&rig);
        assert_eq!(drive(&mut kernel, &far, &rig), Ok(()));

        let actions = scheduler.actions();
        assert_eq!(
            actions,
            [
                "register",
                "claim",
                "claim",
                "claim",
                "slot-done",
                "shutdown"
            ]
        );
        assert_eq!(
            scheduler.said("claim")[0],
            r#"{"free_slots":1,"generation":0}"#
        );
        let hello = &mut Obj::parse_strict(scheduler.said("register")[0].as_bytes()).unwrap();
        assert_eq!(hello.take::<String>("protocol_version").unwrap(), "v4");
        assert_eq!(hello.take::<i64>("capacity_slots").unwrap(), 1);
        assert_eq!(hello.take::<String>("boot_nonce").unwrap().len(), 32);
        assert!(hello.0.is_empty());

        let made = scheduler.result();
        let names: Vec<_> = made.keys().map(String::as_str).collect();
        let papers = [
            "manifest.bin",
            "receipt.bin",
            "worker.jwt",
            "wrapped_keys.bin",
        ];
        let mut want = [
            &[
                "graph.db",
                "graph-state.json",
                "answers.bin",
                "box_telemetry.json",
                "kernel_telemetry.json",
            ][..],
            &papers,
        ]
        .concat();
        want.sort();
        assert_eq!(names, want);
        // DC-4: nothing was asked of the bucket with a token that could write.
        let reader = format!("Bearer {}", cloud::READ_ONLY_TOKEN);
        let asked = far.asked(STORAGE);
        assert!(!asked.is_empty());
        assert!(asked.iter().all(|a| a.header("authorization") == reader));
        let sealed = &made["graph.db"];
        let graph = rig.open_graph(&made["manifest.bin"], &made["wrapped_keys.bin"], sealed);
        assert_eq!(graph, b"graph");

        let done = &mut Obj::parse_strict(scheduler.said("slot-done")[0].as_bytes()).unwrap();
        for (field, want) in [
            ("job_id", "job-1"),
            ("batch_id", "batch-1"),
            ("attempt_id", "attempt-1"),
            ("outcome", "completed"),
            ("instance_id", "4242424242"),
        ] {
            assert_eq!(done.take::<String>(field).unwrap(), want);
        }
        assert_eq!(done.take::<Vec<u8>>("sig_b64").unwrap().len(), 64);
        assert!(done.take::<bool>("wiped").unwrap());
        assert!(matches!(done.0.remove("error_code"), Some(JsonValue::Null)));
        let members: Vec<String> = done.take("members").unwrap();
        assert_eq!(
            members,
            [
                "graph.db",
                "graph-state.json",
                "answers.bin",
                "box_telemetry.json",
                "kernel_telemetry.json",
            ]
        );
        assert!(done.0.is_empty());
        assert_eq!(scheduler.said("shutdown"), [r#"{"reason":"clean_exit"}"#]);
    }

    /// DC-12: how a file is cut depends on its length alone.
    #[test]
    fn a_result_is_always_cut_in_the_same_parts() {
        const MIB: u64 = 1024 * 1024;
        let cut = |len| parts(len).collect::<Vec<_>>();
        assert_eq!(cut(0), []);
        assert_eq!(cut(1), [(0, 1)]);
        assert_eq!(cut(16 * MIB), [(0, 16 * MIB)]);
        assert_eq!(cut(16 * MIB + 1), [(0, 16 * MIB), (16 * MIB, 1)]);
        let want = [(0, 16 * MIB), (16 * MIB, 16 * MIB), (32 * MIB, 5)];
        assert_eq!(cut(32 * MIB + 5), want);
    }

    /// DC-11: a main thread that never ends its job does not keep the VM alive for ever.
    #[test]
    fn heartbeats_keep_their_pace_and_end_by_themselves() {
        let rig = Arc::new(Rig::new("drive-beat"));
        let scheduler = queue(&rig.park(), &[]);
        let far = scheduled(&rig, &scheduler);
        let (metadata, front) = (far.metadata.addr, far.front.addr.into());
        let near = Cloud::loopback(metadata, front, &[&far.root], SECOND).unwrap();
        let client = SchedulerClient::new(&near, SCHEDULER_URL, "worker-1").unwrap();
        let (over, rx) = channel::<()>();
        let cancelled = AtomicBool::new(false);
        let pause = Duration::from_millis(100);
        let started = Instant::now();
        let until = started + pause * 5;
        beat(&client, "job-1", (pause, until), &rx, &cancelled);
        assert!(started.elapsed() < Duration::from_secs(20));
        let beats = scheduler.said("heartbeat");
        assert!((1..=5).contains(&beats.len()), "{}", beats.len());
        assert!(beats.iter().all(|beat| *beat == beats[0]));
        // One whose time is over, and one whose job is, say nothing more.
        beat(&client, "job-1", (pause, Instant::now()), &rx, &cancelled);
        drop(over);
        let until = Instant::now() + pause * 100;
        beat(&client, "job-1", (pause, until), &rx, &cancelled);
        assert_eq!(scheduler.said("heartbeat").len(), beats.len());
        assert!(!cancelled.load(Ordering::Acquire));
    }

    /// RT1-04: a program that is left is told, and nothing of the job leaves.
    #[test]
    fn a_program_that_does_not_end_fails_the_job() {
        let rig = Arc::new(Rig::new("drive-remained"));
        let parked = rig.park();
        let scheduler = queue(&parked, &[&claim(r#"["b0"]"#)]);
        let far = scheduled(&rig, &scheduler);
        let mut kernel = good_kernel(&rig);
        kernel.box_exec.4 = Err("model_process_remained");
        let ended = drive(&mut kernel, &far, &rig);
        assert_eq!(ended, Err("job_failed".into()));
        assert!(scheduler.result().is_empty());
        let done = &scheduler.said("slot-done")[0];
        for part in [r#""outcome":"failed""#, r#""wiped":false"#] {
            assert!(done.contains(part), "{done}");
        }
    }

    /// The job ends in the middle, its slot is freed with the kernel's word, and nothing is uploaded.
    #[test]
    fn a_cancelled_job_ends_at_the_next_heartbeat() {
        let rig = Arc::new(Rig::new("drive-cancel"));
        let parked = rig.park();
        let scheduler = queue(&parked, &[&claim(r#"["b0"]"#)]);
        scheduler.cancelled.store(true, Ordering::Release);
        let far = scheduled(&rig, &scheduler);
        let mut kernel = kernel(&rig, |_, cancelled| {
            let started = Instant::now();
            while !cancelled.load(Ordering::Acquire) {
                assert!(
                    started.elapsed() < Duration::from_secs(20),
                    "nobody cancelled"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            Err("cancelled")
        });
        let ended = drive(&mut kernel, &far, &rig);
        assert_eq!(ended, Err("job_cancelled".into()));
        let beats = scheduler.said("heartbeat");
        let beat =
            r#"{"active_job_ids":["job-1"],"generation":0,"phase":"running","vllm_healthy":true}"#;
        assert!(
            !beats.is_empty() && beats.iter().all(|b| b == beat),
            "{beats:?}"
        );
        assert!(scheduler.result().is_empty());
        let done = &scheduler.said("slot-done")[0];
        for part in [
            r#""outcome":"failed""#,
            r#""error_code":"job_cancelled""#,
            r#""wiped":true"#,
            r#""members":[]"#,
        ] {
            assert!(done.contains(part), "{done}");
        }
        assert_eq!(
            scheduler.said("shutdown"),
            [r#"{"reason":"job_cancelled"}"#]
        );
    }

    /// However a job ends, the scheduler hears of it, and signed only if the kernel had begun it.
    #[test]
    fn the_scheduler_always_hears_that_the_vm_is_of_no_more_use() {
        let good = claim(r#"["b0"]"#);
        let elsewhere =
            |url: &str| good.replace(&format!("{SCHEDULER_URL}{url}"), "https://evil.example");
        let cases: [(&str, bool, Vec<String>); 7] = [
            ("drained", false, vec![]),
            ("idle_timeout", false, vec![WAIT.replace(":2", ":30"); 200]),
            ("bad_job_spec", false, vec![claim("[]")]),
            ("scheduler_404", false, vec![claim(r#"["b9"]"#)]),
            ("foreign_url", false, vec![elsewhere(JOB_ROUTES)]),
            ("foreign_url", false, vec![elsewhere(BROKER_ROUTES)]),
            ("job_failed", true, vec![good.clone()]),
        ];
        for (i, (want, signed, claims)) in cases.into_iter().enumerate() {
            let rig = Arc::new(Rig::new(&format!("drive-queue-{i}")));
            let parked = rig.park();
            let claims: Vec<_> = claims.iter().map(String::as_str).collect();
            let scheduler = queue(&parked, &claims);
            let far = scheduled(&rig, &scheduler);
            let mut kernel = kernel(&rig, |_, _| Err("box_failed"));
            assert_eq!(drive(&mut kernel, &far, &rig), Err(want.into()));
            assert_eq!(
                scheduler.said("slot-done").len(),
                usize::from(signed),
                "{want}"
            );
            let last = format!(r#"{{"reason":"{want}"}}"#);
            assert_eq!(scheduler.said("shutdown"), [last]);
            assert_eq!(scheduler.actions().last().unwrap(), "shutdown");
            assert!(scheduler.result().is_empty());
            assert_eq!(releases(&rig), usize::from(signed), "{want}");
        }
    }

    #[test]
    fn a_vm_without_its_attributes_does_nothing() {
        let rig = Arc::new(Rig::new("drive-nothing"));
        let far = cloud::Cloud::new(Box::new(|_| Reply::new(200, "{}")));
        let mut kernel = good_kernel(&rig);
        assert_eq!(drive(&mut kernel, &far, &rig), Err("metadata_404".into()));
        far.set_attribute("tl-scheduler-url", "http://scheduler.test");
        far.set_attribute("tl-worker-id", "worker-1");
        let refused = Err("bad_scheduler_metadata".into());
        assert_eq!(drive(&mut kernel, &far, &rig), refused);
        assert!(far.asked(cloud::SCHEDULER).is_empty() && far.asked(STORAGE).is_empty());
    }

    // ---- Small things ----

    #[test]
    fn pinned_files_are_objects_named_by_their_hash() {
        let object = |rel_path| {
            object_of(&ArtifactPin {
                rel_path,
                size: 1,
                sha256: [0xab; 32],
            })
        };
        let hash = "ab".repeat(32);
        assert_eq!(object(CLOSED_CODE), Some(format!("closed-code/{hash}.tar")));
        assert_eq!(object("weights/base/x"), Some(format!("weights/{hash}")));
        assert_eq!(object("other"), None);
    }

    #[test]
    fn codes_and_signatures_are_written_as_the_scheduler_reads_them() {
        assert_eq!(identifier("broker_403_Some-Code"), "broker_403_some_code");
        assert_eq!(identifier(&"ü".repeat(200)), "_".repeat(100));
        for (raw, want) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (&[0xfb, 0xff, 0xbf], "+/+/"),
        ] {
            assert_eq!(base64(raw), want);
        }
        let all: Vec<u8> = (0..=255).collect();
        let mut doc = Obj::default().s("x", &base64(&all));
        assert_eq!(
            doc.take::<Vec<u8>>("x").unwrap(),
            all,
            "as the core reads it"
        );
    }

    #[test]
    fn finish_window_quantizes_timing_and_seconds_rounds_down() {
        let started = Instant::now();
        wait_finish_window(started, Duration::from_millis(40), 1, 0).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(40));
        assert_eq!(seconds(started, 0), started.elapsed().as_secs() as i64);
        assert_eq!(seconds(Instant::now(), 60), 0);
        // u64::MAX jitter must not overflow jitter_max_ms + 1; RNG=0 waits only until boundary.
        let t0 = Instant::now();
        wait_finish_window_with_rng(t0, Duration::from_millis(30), 1, u64::MAX, || Ok([0; 8]))
            .unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(30));
        // CSPRNG failure propagates cleanly instead of silently returning 0 jitter.
        let err =
            wait_finish_window_with_rng(Instant::now(), Duration::from_millis(10), 1, 100, || {
                Err("rng_failed")
            });
        assert_eq!(err, Err("rng_failed"));
    }

    #[test]
    fn post_box_cancellation_still_waits_finish_window() {
        let rig = Arc::new(Rig::new("drive-cancel-window"));
        let parked = rig.park();
        let scheduler = queue(&parked, &[&claim(r#"["b0"]"#)]);
        scheduler.cancelled.store(true, Ordering::Release);
        let far = scheduled(&rig, &scheduler);
        let (metadata, front) = (far.metadata.addr, far.front.addr.into());
        let near = Cloud::loopback(metadata, front, &[&far.root], SECOND).unwrap();
        let machine = Machine {
            cloud: &near,
            manifest: b"{}",
            scratch: &rig.root,
            finish_quantum_secs: 60, // 60 * 3ms = 180ms
            finish_jitter_max_ms: 0,
        };
        let mut kernel = kernel(&rig, |_, cancelled| {
            let t0 = Instant::now();
            while !cancelled.load(Ordering::Acquire) {
                assert!(t0.elapsed() < Duration::from_secs(20));
                std::thread::sleep(Duration::from_millis(1));
            }
            Err("cancelled")
        });
        let t0 = Instant::now();
        let ended = run(&mut kernel, &machine);
        assert_eq!(ended, Err("job_cancelled".into()));
        assert!(t0.elapsed() >= Duration::from_millis(170));
    }
}
