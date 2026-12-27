//! The control channel between PID 1 and the orchestrator: a socket pair that PID 1 makes itself and
//! hands only to the orchestrator it starts. It carries one job as a fixed script of three requests,
//! each with one answer. Files, which are far larger than a frame, travel as descriptors.
//!
//! 1. The artifacts' names, with their files → the nonce for the broker's `/attest`. The answer comes
//!    once the model server works, which takes minutes.
//! 2. [`AttestRequest`] → the whole body of the broker's `/release` request.
//! 3. [`RunRequest`], with the bundles' files → [`JobReply`], with the results' files.
//!
//! Every message is v4 binary. An answer is a fixed error code, empty on success, and then the bytes
//! above. The first failure ends the script. The end of the channel ends the VM.
//!
//! How the third request fails says whether the job began:
//! - Before it does, the answer is a bare error code with no bytes, as for the first two requests:
//!   `bad_request` for a message that does not parse, `bundle_not_a_file`, and `fd_count_mismatch`
//!   when names and files do not pair up. Nothing was opened, and no slot-done is signed.
//! - Once it began, the code is empty and the answer is a [`JobReply`], whose own `error_code` says
//!   what failed. It carries the signed slot-done, unless the batch or attempt id is not usable.
//!
//! A frame that is itself broken (too long, cut short, or with other descriptors than its header
//! says) gets no answer at any step: what follows it on the channel has no meaning.
#![forbid(unsafe_code)]

use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use tl_tee_core::wire::{decode_message, encode_message, Codec, Fields};
use tl_tee_core::CoreResult;

use crate::ensure;
use crate::fd_pass::{recv_with_fds, send_with_fds, MAX_FDS};
use crate::job::{
    AttestRequest, BoxExecutor, EnclaveKernel, JobOutcome, LauncherClient, RunRequest,
};

const MAX_BODY: usize = 1024 * 1024;
/// How long PID 1 waits for the orchestrator after the last answer. The orchestrator uploads the
/// results in that time, and tries a slow upload more than once, so this is far longer than a job
/// needs. It only bounds a VM whose orchestrator hangs.
const LAST_ANSWER_PATIENCE: Duration = Duration::from_secs(600);

/// Number of descriptors, length of the body, body. The descriptors come with the first byte.
pub fn send_frame(sock: &UnixStream, body: &[u8], files: &[File]) -> Result<(), &'static str> {
    ensure(body.len() <= MAX_BODY, "frame_too_large")?;
    ensure(files.len() <= MAX_FDS, "too_many_fds")?;
    let count = (files.len() as u16).to_be_bytes();
    let len = (body.len() as u32).to_be_bytes();
    let frame = [&count[..], &len, body].concat();
    let fds: Vec<_> = files.iter().map(AsFd::as_fd).collect();
    send_with_fds(sock, &frame, &fds).map_err(|_| "frame_write")
}

/// Reads one frame. If anything about it is wrong, every descriptor that came with it is closed.
pub fn recv_frame(sock: &UnixStream) -> Result<(Vec<u8>, Vec<File>), &'static str> {
    let mut head = [0; 6];
    let fds = recv_with_fds(sock, &mut head, MAX_FDS).map_err(|_| "frame_read")?;
    let [c0, c1, len @ ..] = head;
    let len = u32::from_be_bytes(len) as usize;
    ensure(len <= MAX_BODY, "frame_too_large")?;
    let count = usize::from(u16::from_be_bytes([c0, c1]));
    ensure(count == fds.len(), "fd_count_mismatch")?;
    let mut body = vec![0; len];
    if len > 0 {
        // A descriptor attached to a later byte has no place in the protocol.
        recv_with_fds(sock, &mut body, 0).map_err(|_| "frame_read")?;
    }
    Ok((body, fds.into_iter().map(file).collect()))
}

fn file(fd: OwnedFd) -> File {
    fd.into()
}

/// The answer to the third request once the job began. A job that failed has one too: it still carries
/// the signature that frees the slot. A request refused before that has none, only its code.
#[derive(Clone, Default)]
pub struct JobReply {
    /// Why the job failed, or empty.
    pub error_code: String,
    /// The job folder is gone. It says nothing of `/tmp`, `/dev/shm` or the GPU's memory, which are
    /// cleared when the VM ends.
    pub wiped: bool,
    /// The 64 raw bytes, or none if the batch or attempt id was not usable.
    pub slot_done_sig: Vec<u8>,
    pub manifest: Vec<u8>,
    pub wrapped_keys: Vec<u8>,
    /// The names of the files that come with this reply, in their order.
    pub member_names: Vec<String>,
}

impl Fields for JobReply {
    fn fields(&mut self, c: &mut Codec<'_>) -> CoreResult<()> {
        self.error_code.fields(c)?;
        self.wiped.fields(c)?;
        self.slot_done_sig.fields(c)?;
        self.manifest.fields(c)?;
        self.wrapped_keys.fields(c)?;
        self.member_names.fields(c)
    }
}

impl JobReply {
    fn new(done: JobOutcome) -> (Self, Vec<File>) {
        let mut reply = Self {
            wiped: done.wiped,
            slot_done_sig: done.slot_done_sig.map_or(vec![], Vec::from),
            ..Self::default()
        };
        let sealed = match done.result {
            Ok(sealed) => sealed,
            Err(code) => {
                reply.error_code = code.into();
                return (reply, vec![]);
            }
        };
        let members = sealed.members.into_iter().map(|m| (m.name, m.ciphertext));
        let (names, files) = members.unzip();
        reply.member_names = names;
        reply.manifest = sealed.manifest;
        reply.wrapped_keys = sealed.wrapped_keys;
        (reply, files)
    }
}

/// What a step gives: the answer's bytes and files, and what the next step needs.
type Step<T> = Result<(Vec<u8>, Vec<File>, T), &'static str>;

/// Reads one request, does it and answers it.
fn step<Q: Fields + Default, T>(
    sock: &UnixStream,
    work: impl FnOnce(Q, Vec<File>) -> Step<T>,
) -> Result<T, &'static str> {
    let (body, files) = recv_frame(sock)?;
    let request = decode_message(&body).map_err(|_| "bad_request");
    let (code, body, files, next) = match request.and_then(|request| work(request, files)) {
        Ok((body, files, next)) => ("", body, files, Ok(next)),
        Err(code) => (code, vec![], vec![], Err(code)),
    };
    let answer = encode_message(&(code.to_string(), body)).map_err(|e| e.detail)?;
    send_frame(sock, &answer, &files)?;
    next
}

impl<B: BoxExecutor, L: LauncherClient> EnclaveKernel<B, L> {
    /// Serves one job. However it ends, the job folder is wiped first, and then this waits for the
    /// orchestrator to be done with the last answer: the end of PID 1 would end it too. It waits for
    /// ten minutes at most.
    pub fn serve(&mut self, sock: &UnixStream) -> Result<(), &'static str> {
        self.serve_within(sock, LAST_ANSWER_PATIENCE)
    }

    fn serve_within(&mut self, sock: &UnixStream, patience: Duration) -> Result<(), &'static str> {
        let done = self.run_script(sock);
        let wiped = self.wipe();
        // The channel's end, or a fourth request, which nobody will read. No wait without a limit.
        if sock.set_read_timeout(Some(patience)).is_ok() {
            let _ = recv_with_fds(sock, &mut [0], 0);
        }
        done.and_then(|()| ensure(wiped, "slot_scrub_failed"))
    }

    fn run_script(&mut self, sock: &UnixStream) -> Result<(), &'static str> {
        // These files may be pipes: they are hashed as they are copied, and no job waits yet.
        let claim = step(sock, |names, files| {
            let claim = self.load(named(names, files)?)?;
            Ok((claim.nonce().to_vec(), vec![], claim))
        })?;
        let attested = step(sock, |request: AttestRequest, files| {
            ensure(files.is_empty(), "unexpected_fds")?;
            let (release, attested) = self.attest(claim, &request)?;
            Ok((release, vec![], attested))
        })?;
        // Up to `run_job` a failure is a bare code; from there on it is in the reply.
        // A pipe could keep opened messages in memory for as long as nobody writes to it.
        step(sock, |request: RunRequest, files| {
            let regular = |f: &File| f.metadata().is_ok_and(|m| m.is_file());
            ensure(files.iter().all(regular), "bundle_not_a_file")?;
            let bundles = named(request.bundle_names.clone(), files)?;
            let (reply, files) = JobReply::new(self.run_job(attested, &request, bundles));
            let reply = encode_message(&reply).map_err(|e| e.detail)?;
            Ok((reply.to_vec(), files, ()))
        })
    }
}

/// Pairs each name with the file at the same place.
fn named(names: Vec<String>, files: Vec<File>) -> Result<Vec<(String, File)>, &'static str> {
    ensure(names.len() == files.len(), "fd_count_mismatch")?;
    Ok(names.into_iter().zip(files).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::RUNTIME_MANIFEST;
    use crate::job::tests::{good_kernel, Parked, Rig};
    use std::io::{Read, Write};
    use std::thread;
    use std::time::Duration;

    fn send(sock: &UnixStream, request: &(impl Fields + Clone), files: &[File]) {
        send_frame(sock, &encode_message(request).unwrap(), files).unwrap();
    }

    /// Reads an answer: its bytes and files, or the refusal's code.
    fn answer(sock: &UnixStream) -> Result<(Vec<u8>, Vec<File>), String> {
        let (body, files) = recv_frame(sock).unwrap();
        let (code, body): (String, Vec<u8>) = decode_message(&body).unwrap();
        match code.as_str() {
            "" => Ok((body, files)),
            _ => {
                assert!(body.is_empty() && files.is_empty());
                Err(code)
            }
        }
    }

    fn pipe(content: &[u8]) -> File {
        let (rx, mut tx) = std::io::pipe().unwrap();
        tx.write_all(content).unwrap();
        OwnedFd::from(rx).into()
    }

    /// The first request that a test spoils.
    #[derive(PartialEq, Clone, Copy)]
    enum Spoil {
        Nothing,
        Artifact,
        ArtifactName,
        ArtifactCount,
        Attest,
        AttestFile,
        RunCount,
        RunPipe,
        RunShape,
        // From here on the job begins, and fails.
        Bundle,
        Release,
        BatchId,
    }

    /// Plays the orchestrator. Returns the last answer, once the kernel has ended the script.
    fn drive(rig: &Rig, sock: &UnixStream, spoil: Spoil) -> Result<(JobReply, Vec<File>), String> {
        let Parked { manifest, bundle } = rig.park();
        let name = match spoil {
            Spoil::ArtifactName => "other",
            _ => RUNTIME_MANIFEST,
        };
        let files = match spoil {
            Spoil::ArtifactCount => vec![],
            Spoil::Artifact => vec![rig.file(b"[]")],
            // A pipe, so that an orchestrator can pass on a download without storing it first.
            _ => vec![pipe(b"{}")],
        };
        send(sock, &vec![name.to_string()], &files);
        let nonce = answer(sock)?.0;

        let mut attest = AttestRequest {
            job_id: "job-1".into(),
            docs: rig.world.docs.clone(),
            evidence: rig.evidence(&nonce.try_into().unwrap()),
        };
        if spoil == Spoil::Attest {
            attest.evidence.clear();
        }
        let stray = [rig.file(b"")];
        let stray = &stray[..usize::from(spoil == Spoil::AttestFile)];
        send(sock, &attest, stray);
        let release = rig.release(&answer(sock)?.0);

        if spoil == Spoil::RunShape {
            send(sock, &"no run request".to_string(), &[rig.file(&bundle)]);
            return Err(answer(sock).unwrap_err());
        }
        let batch_id = match spoil {
            Spoil::BatchId => "../batch",
            _ => "batch-1",
        };
        let release = match spoil {
            Spoil::Release => vec![],
            _ => release,
        };
        let run = RunRequest {
            batch_id: batch_id.into(),
            attempt_id: "attempt-1".into(),
            release,
            input_manifest: manifest,
            bundle_names: vec!["b0".into()],
            deadline_secs: 60,
        };
        let files = match spoil {
            Spoil::RunCount => vec![],
            Spoil::RunPipe => vec![pipe(&bundle)],
            Spoil::Bundle => vec![rig.file(&vec![0; bundle.len()])],
            _ => vec![rig.file(&bundle)],
        };
        send(sock, &run, &files);
        let (reply, files) = answer(sock)?;
        Ok((decode_message(&reply).unwrap(), files))
    }

    #[test]
    fn a_whole_job_crosses_the_channel_and_its_files_travel_as_descriptors() {
        let rig = Rig::new("control");
        let mut kernel = good_kernel(&rig);
        let (orch, ours) = UnixStream::pair().unwrap();
        thread::scope(|s| {
            let served = s.spawn(|| kernel.serve(&ours));
            let (reply, files) = drive(&rig, &orch, Spoil::Nothing).unwrap();
            assert_eq!(reply.error_code, "");
            assert!(reply.wiped && reply.slot_done_sig.len() == 64);
            assert_eq!(reply.member_names, ["graph.db", "kernel_telemetry.json"]);
            // PID 1 must outlive the orchestrator's work on the answer.
            thread::sleep(Duration::from_millis(50));
            assert!(!served.is_finished());
            let files = files.into_iter().map(|mut file| {
                let mut sealed = Vec::new();
                file.read_to_end(&mut sealed).unwrap();
                sealed
            });
            let sealed: Vec<_> = files.collect();
            let graph = rig.open_graph(&reply.manifest, &reply.wrapped_keys, &sealed[0]);
            assert_eq!(graph, b"graph");
            drop(orch);
            assert_eq!(served.join().unwrap(), Ok(()));
        });
    }

    #[test]
    fn the_first_refused_request_is_answered_and_ends_the_script() {
        for (spoil, code) in [
            (Spoil::Artifact, "artifact_sha256_mismatch"),
            (Spoil::ArtifactName, "unknown_artifact_pin"),
            (Spoil::ArtifactCount, "fd_count_mismatch"),
            (Spoil::Attest, "broker_not_trusted"),
            (Spoil::AttestFile, "unexpected_fds"),
            (Spoil::RunCount, "fd_count_mismatch"),
            (Spoil::RunPipe, "bundle_not_a_file"),
            (Spoil::RunShape, "bad_request"),
        ] {
            let rig = Rig::new("refused");
            let mut kernel = good_kernel(&rig);
            let (mut orch, ours) = UnixStream::pair().unwrap();
            thread::scope(|s| {
                let served = s.spawn(move || kernel.serve(&ours));
                assert_eq!(drive(&rig, &orch, spoil).err().as_deref(), Some(code));
                // A second try is not even read.
                orch.write_all(b"\0").unwrap();
                assert_eq!(served.join().unwrap(), Err(code));
            });
        }
    }

    /// The other side of the line: what fails once the job began still frees the slot.
    #[test]
    fn a_job_that_began_and_failed_has_a_signed_reply() {
        for (spoil, code, signature) in [
            (Spoil::Bundle, "bundle_decrypt_failed", 64),
            (Spoil::Release, "release_malformed", 64),
            // There is no batch that the signature could name.
            (Spoil::BatchId, "invalid_id", 0),
        ] {
            let rig = Rig::new("began");
            let mut kernel = good_kernel(&rig);
            let (orch, ours) = UnixStream::pair().unwrap();
            thread::scope(|s| {
                let served = s.spawn(move || kernel.serve(&ours));
                let (reply, files) = drive(&rig, &orch, spoil).unwrap();
                assert_eq!(reply.error_code, code);
                assert_eq!(reply.slot_done_sig.len(), signature, "{code}");
                assert!(reply.wiped && files.is_empty());
                assert!(reply.manifest.is_empty() && reply.wrapped_keys.is_empty());
                drop(orch);
                assert_eq!(served.join().unwrap(), Ok(()), "it was answered in full");
            });
        }
    }

    #[test]
    fn an_orchestrator_that_never_closes_does_not_hold_the_vm() {
        for spoil in [Spoil::Nothing, Spoil::RunCount] {
            let rig = Rig::new("patience");
            let mut kernel = good_kernel(&rig);
            let (orch, ours) = UnixStream::pair().unwrap();
            thread::scope(|s| {
                let patience = Duration::from_millis(200);
                let served = s.spawn(move || {
                    let done = kernel.serve_within(&ours, patience);
                    (done, std::time::Instant::now())
                });
                let started = std::time::Instant::now();
                let refused = drive(&rig, &orch, spoil).err();
                // `orch` stays open and silent.
                let (done, ended) = served.join().unwrap();
                assert_eq!(done.err().map(String::from), refused);
                assert!(ended.duration_since(started) >= patience, "it did wait");
            });
            drop(orch);
        }
    }

    #[test]
    fn a_broken_frame_ends_the_service() {
        for (raw, code) in [
            (&b"\0\x01\0\0\0\0"[..], "fd_count_mismatch"),
            (b"\0\0\xff\0\0\0", "frame_too_large"),
            (b"\0\0\0\0\0\x09\x04", "frame_read"),
            (b"\0\0", "frame_read"),
            (b"", "frame_read"),
            // Whole frames that hold no message of this version.
            (b"\0\0\0\0\0\0", "bad_request"),
            (b"\0\0\0\0\0\x05\x03\0\0\0\0", "bad_request"),
        ] {
            let rig = Rig::new("frame");
            let mut kernel = good_kernel(&rig);
            let (mut orch, ours) = UnixStream::pair().unwrap();
            orch.write_all(raw).unwrap();
            orch.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(kernel.serve(&ours), Err(code), "{raw:?}");
        }
    }

    /// A new channel on which `writes` were sent, the last of them with a descriptor that no header
    /// announced. Returns the kernel's end, and the descriptor's peer, which sees the end of its
    /// stream once every copy of the descriptor is closed.
    fn stray(writes: &[&[u8]]) -> (UnixStream, UnixStream) {
        let (orch, ours) = UnixStream::pair().unwrap();
        let (passed, peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (last, first) = writes.split_last().unwrap();
        for data in first {
            send_with_fds(&orch, data, &[]).unwrap();
        }
        send_with_fds(&orch, last, &[passed.as_fd()]).unwrap();
        (ours, peer)
    }

    #[test]
    fn descriptors_that_were_not_announced_end_the_service_and_are_closed() {
        let with_header: &[&[u8]] = &[b"\0\0\0\0\0\x02{}"];
        // Every channel is new, so the late descriptor meets the read of the body and not a header
        // that starts with what an earlier frame left behind.
        let with_body: &[&[u8]] = &[b"\0\0\0\0\0\x02", b"{}"];
        for (writes, error) in [
            (with_header, "fd_count_mismatch"),
            (with_body, "frame_read"),
        ] {
            let rig = Rig::new("stray-fd");
            let (ours, mut peer) = stray(writes);
            assert_eq!(good_kernel(&rig).serve(&ours), Err(error));
            let end = peer.read(&mut [0; 1]);
            assert_eq!(end.unwrap(), 0, "{error}: a descriptor leaked");
        }
    }
}
