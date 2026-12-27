//! Runs the model server and the box for real: vLLM, the proxy in front of it, the link that hands
//! the box its connections, and the two programs, whose children were parked at boot.
#![forbid(unsafe_code)]

use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use tl_tee_core::hex_encode;
use tl_tee_core::json::{JsonValue, Obj};
use zeroize::Zeroizing;

use crate::artifacts::{ArtifactPin, CLOSED_CODE, RUNTIME_MANIFEST, WEIGHTS_DIR};
use crate::ensure;
use crate::jail::{build_box_filter, encode_bpf_bytes, UID_BOX, UID_VLLM};
use crate::job::BoxExecutor;
use crate::json_out::JsonOut;
use crate::model_link::next_connection;
use crate::proxy::{SingleTenantProxy, MAX_CONCURRENT_REQUESTS, PROFILE_VLLM};
use crate::spawn::{end_every_program, Child, Confine, End, Program, CONFIG_FD, PEER_FD};
use crate::uds_connect::ask_model;

const MODEL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the model may take to load, as in `gen_perimeter/batch_supervisor.py`.
const MODEL_START_LIMIT: Duration = Duration::from_secs(720);
const MODEL_START_POLL: Duration = Duration::from_millis(100);

/// The name that vLLM serves the model under and the closed code asks for.
pub const MODEL: &str = "qwen4-r1-fp8";

/// How the model is served, as `gen_perimeter/serving.py` says. `stub/test_box_stub.py` compares
/// this and [`VLLM_ENV`] with the command and environment that the Python worker builds.
const VLLM_ARGS: &[&str] = &[
    "--served-model-name",
    MODEL,
    "--trust-remote-code",
    "--kv-cache-dtype",
    "fp8",
    "--attention-config.indexer_kv_dtype",
    "fp8",
    "--no-enable-log-requests",
    "--disable-uvicorn-access-log",
    "--structured-outputs-config",
    r#"{"backend":"xgrammar","disable_any_whitespace":false}"#,
    "--max-model-len",
    "65536",
    "--max-num-seqs",
    "128",
    "--max-num-batched-tokens",
    "16384",
    "--enable-chunked-prefill",
    "--gpu-memory-utilization",
    "0.92",
    "--reasoning-parser",
    "qwen4",
    "--language-model-only",
    "--enable-prefix-caching",
    "--prefix-caching-hash-algo",
    "sha256",
    "--speculative-config",
    r#"{"method":"mtp","num_speculative_tokens":2,"index_share_for_mtp_iteration":true}"#,
    "--uds",
];
/// No telemetry, no downloads, no logged answers, and caches only in its own `/tmp`.
const VLLM_ENV: &[&str] = &[
    "VLLM_NO_USAGE_STATS=1",
    "HF_HUB_OFFLINE=1",
    "TRANSFORMERS_OFFLINE=1",
    "DO_NOT_TRACK=1",
    "PYTHONDONTWRITEBYTECODE=1",
    "PYTHONNOUSERSITE=1",
    "PYTHONUNBUFFERED=1",
    "TMPDIR=/tmp",
    "HOME=/tmp",
    "XDG_CACHE_HOME=/tmp/xdg_cache",
    "VLLM_CACHE_ROOT=/tmp/vllm_cache",
    "TORCHINDUCTOR_CACHE_DIR=/tmp/torchinductor",
    "VLLM_USE_RUST_FRONTEND=0",
    "VLLM_DEBUG_LOG_API_SERVER_RESPONSE=false",
    "VLLM_SERVER_DEV_MODE=0",
    "FLASHINFER_AUTOTUNE_TIMER=cuda_event",
];

pub struct LiveBox {
    pub vllm: Child,
    pub vllm_uds: PathBuf,
    pub vllm_api_key: Zeroizing<String>,
    pub cache_salt: String,
    pub boxed: Child,
    /// The other end of the socket that the box asks for connections on.
    pub link: UnixStream,
}

impl BoxExecutor for LiveBox {
    fn start_model(&mut self) -> Result<(), &'static str> {
        self.vllm.start()?;
        let started = Instant::now();
        loop {
            let ended = self.vllm.has_ended();
            match check_model(&self.vllm_uds, &self.vllm_api_key) {
                Ok(()) => return Ok(()),
                Err(_) if ended => return Err(end_code(self.vllm.end())),
                Err(code) if started.elapsed() > MODEL_START_LIMIT => return Err(code),
                Err(_) => std::thread::sleep(MODEL_START_POLL),
            }
        }
    }

    fn run_box(&mut self, deadline: Duration, cancelled: &AtomicBool) -> Result<(), &'static str> {
        let (key, salt) = (self.vllm_api_key.clone(), self.cache_salt.clone());
        let proxy = SingleTenantProxy::new(self.vllm_uds.clone(), key, salt);
        let link = &self.link;
        std::thread::scope(|scope| {
            scope.spawn(|| proxy.serve(|| next_connection(link)));
            let result = self.boxed.run_cancelable(deadline, cancelled);
            // The box is gone. Whatever it still had open to the model ends here. The first call
            // fails only if the box's end is closed already, which ends the link as well.
            let _ = link.shutdown(Shutdown::Both);
            proxy.stop();
            result
        })
    }

    fn stop_model(&mut self) -> Result<(), &'static str> {
        // One that holds on for a while, inside a call to the GPU's driver, gets longer in the next step.
        let _ = (self.boxed.kill_and_reap(), self.vllm.kill_and_reap());
        // vLLM's workers may have left its process group.
        let ended = end_every_program(&[UID_VLLM, UID_BOX]);
        // Its folder is PID 1's, so the name leads nowhere else. It is missing if vLLM never got ready.
        let _ = std::fs::remove_file(&self.vllm_uds);
        ended?;
        // Does nothing if both were reaped above.
        self.boxed.kill_and_reap()?;
        self.vllm.kill_and_reap()
    }
}

/// The model server. `api_key` is only in its environment, which no other user can read: a command
/// line is open to every process. `inherited` holds the image's own `PATH` and GPU library path.
pub fn vllm_program(
    executable: &str,
    artifacts_dir: &Path,
    uds: &Path,
    api_key: &str,
    inherited: &[String],
    confine: Confine,
) -> Result<Program, &'static str> {
    let weights = artifacts_dir.join(WEIGHTS_DIR).join("base");
    let paths = [&weights, uds].map(|p| p.to_str().ok_or("bad_path"));
    let [weights, uds] = paths;
    let mut argv = vec![executable, "serve", weights?];
    argv.extend(VLLM_ARGS);
    argv.push(uds?);
    let key = format!("VLLM_API_KEY={api_key}");
    // Its network has nothing but loopback, so there is no other address to find.
    let mut env = vec![
        &*key,
        "VLLM_HOST_IP=127.0.0.1",
        "VLLM_LOOPBACK_IP=127.0.0.1",
    ];
    env.extend(VLLM_ENV);
    env.extend(inherited.iter().map(String::as_str));
    Program::new(&argv, &env, vec![], confine)
}

/// Resolves the box's Python path (e.g. `/usr/bin/python3` -> `/etc/alternatives/python3` ->
/// `/usr/bin/python3.14`) before `pivot_root`, because `/etc` is intentionally excluded from
/// `box_profile` and an unresolved `/etc/alternatives` symlink fails `execve` with `ENOENT`.
pub fn resolve_box_python(python: &Path, allowed_prefix: &Path) -> Result<String, &'static str> {
    let real = std::fs::canonicalize(python).map_err(|_| "python_not_found")?;
    let prefix = std::fs::canonicalize(allowed_prefix).map_err(|_| "python_outside_usr")?;
    ensure(real.starts_with(&prefix), "python_outside_usr")?;
    real.to_str().map(str::to_owned).ok_or("bad_path")
}

/// The box program: `box_stub.py` in isolated mode. It installs the system-call filter it reads
/// from its config, checks the archive again, and only then runs the closed code, which finds the
/// image's own Python packages in `import_paths`.
pub fn box_program(
    [python, stub]: [&str; 2],
    import_paths: &[&str],
    artifacts_dir: &Path,
    job_dir: &Path,
    pins: &[ArtifactPin],
    confine: Confine,
) -> Result<Program, &'static str> {
    let pin = pins.iter().find(|p| p.rel_path == CLOSED_CODE);
    let pin = pin.ok_or("closed_code_not_pinned")?;
    let job = job_dir.to_str().ok_or("bad_path")?;
    let artifact = |name| artifacts_dir.join(name).to_str().map(String::from);
    let artifact = |name| artifact(name).ok_or("bad_path");
    let work = format!("{job}/work");
    let import_paths = import_paths.iter().map(|path| JsonValue::str(path));
    let size = i64::try_from(pin.size).map_err(|_| "closed_code_too_large")?;
    let config = Obj::default()
        .s("archive_path", &artifact(CLOSED_CODE)?)
        .s("archive_sha256", &hex_encode(&pin.sha256))
        .s("extract_dir", &format!("{work}/code"))
        .s("job_dir", job)
        .i("model_fd", PEER_FD.into())
        .i("per_job_workers", MAX_CONCURRENT_REQUESTS as i64)
        .s("runtime_manifest", &artifact(RUNTIME_MANIFEST)?)
        .s("weights_dir", &artifact(WEIGHTS_DIR)?)
        .i("archive_size", size)
        .val("import_paths", JsonValue::Array(import_paths.collect()));
    // Inside its own process namespace the box is process 1.
    let filter = encode_bpf_bytes(&build_box_filter(1)?);
    let (home, tmp) = (format!("HOME={work}"), format!("TMPDIR={work}"));
    let env = ["LANG=C.UTF-8", "PATH=/usr/bin:/bin", &home, &tmp];
    let argv = [python, "-I", stub, &CONFIG_FD.to_string()];
    let config = [&config.encode(), b"\n".as_slice(), &filter].concat();
    Program::new(&argv, &env, config, confine)
}

/// Why the model server ended, as a fixed code. Nothing that it printed is in it.
fn end_code(end: Option<End>) -> &'static str {
    match end {
        Some(End::Setup(code)) => code,
        Some(End::Exit(1)) => "model_server_exit_1",
        Some(End::Exit(code)) if code != 0 => "model_server_exit_nonzero",
        // Nothing here kills it, so this is the kernel, out of memory.
        Some(End::Signal(libc::SIGKILL)) => "model_server_oom_sigkill",
        Some(End::Signal(libc::SIGSYS)) => "model_server_seccomp_sigsys",
        Some(End::Signal(libc::SIGTERM)) => "model_server_sigterm",
        Some(End::Signal(_)) => "model_server_other_signal",
        Some(End::Exit(_)) | None => "model_server_ended",
    }
}

/// Asks vLLM for its health, then for one short completion.
fn check_model(uds: &Path, api_key: &str) -> Result<(), &'static str> {
    let ask =
        |method, path, body: &[u8]| ask_model(uds, (method, path), api_key, body, MODEL_TIMEOUT);
    ask("GET", "/health", &[])?;
    let message = Obj::default().s("role", "user").s("content", "ok");
    let messages = JsonValue::Array(vec![JsonValue::Object(message.0)]);
    let request = Obj::default()
        .i("max_tokens", 4)
        .val("messages", messages)
        .s("model", MODEL)
        .i("temperature", 0);
    let reply = ask("POST", "/v1/chat/completions", &request.encode())?;
    let reply = Obj::parse(reply.as_bytes(), PROFILE_VLLM).map_err(|_| "model_bad_json")?;
    let answered = matches!(reply.0.get("choices"), Some(JsonValue::Array(c)) if !c.is_empty());
    ensure(answered, "model_gave_no_choices")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::read_head;
    use std::io::{BufReader, Read, Write};
    use std::os::unix::net::UnixListener;

    #[test]
    fn a_model_server_that_ends_gives_a_fixed_reason() {
        let start = |script: &str, confine: Confine| {
            let (link, theirs) = UnixStream::pair().unwrap();
            let program = Program::new(&["/bin/sh", "-c", script], &[], vec![], confine);
            let vllm = program.unwrap().park(theirs.into()).unwrap();
            let idle = Program::new(&["/bin/sh"], &[], vec![], Box::new(|| Ok(())));
            let nothing = std::fs::File::open("/dev/null").unwrap();
            let mut live = LiveBox {
                vllm,
                vllm_uds: "/nonexistent/vllm.sock".into(),
                vllm_api_key: Zeroizing::new("key-1".into()),
                cache_salt: "salt".into(),
                boxed: idle.unwrap().park(nothing.into()).unwrap(),
                link,
            };
            live.start_model()
        };
        for code in ["mount_setattr_failed", "d703_system_path_writable"] {
            assert_eq!(start("exit 0", Box::new(move || Err(code))), Err(code));
        }
        for (script, want) in [
            ("exit 0", "model_server_ended"),
            ("echo private >&2; exit 1", "model_server_exit_1"),
            // It has no descriptor to give a reason of its own on.
            ("echo mount_failed >&6; exit 9", "model_server_exit_nonzero"),
            ("kill -KILL $$", "model_server_oom_sigkill"),
            ("kill -SYS $$", "model_server_seccomp_sigsys"),
            ("kill -TERM $$", "model_server_sigterm"),
            ("kill -ABRT $$", "model_server_other_signal"),
        ] {
            assert_eq!(start(script, Box::new(|| Ok(()))), Err(want), "{script}");
        }
    }

    #[test]
    fn stopping_the_model_ends_both_programs_and_removes_the_socket() {
        let dir = std::env::temp_dir().join(format!("tl-vllm-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let uds = dir.join("vllm.sock");
        let _listener = UnixListener::bind(&uds).unwrap();
        let program = |script| {
            let program =
                Program::new(&["/bin/sh", "-c", script], &[], vec![], Box::new(|| Ok(())));
            let (ours, theirs) = UnixStream::pair().unwrap();
            ours.set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            (program.unwrap().park(theirs.into()).unwrap(), ours)
        };
        let (mut vllm, mut vllm_end) = program("sleep 60 & echo >&3; sleep 60");
        let (boxed, mut box_end) = program("exit 0");
        vllm.start().unwrap();
        vllm_end.read_exact(&mut [0]).unwrap();
        let mut live = LiveBox {
            vllm,
            vllm_uds: uds.clone(),
            vllm_api_key: Zeroizing::default(),
            cache_salt: String::new(),
            boxed,
            link: UnixStream::pair().unwrap().0,
        };
        for _ in 0..2 {
            assert_eq!(live.stop_model(), Ok(()));
            assert!(live.vllm.has_ended() && live.boxed.has_ended() && !uds.exists());
        }
        // Neither they nor anything they started holds its socket any more.
        for end in [&mut vllm_end, &mut box_end] {
            assert_eq!(end.read(&mut [0]).unwrap(), 0);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_model_must_answer_a_real_request() {
        let dir = std::env::temp_dir().join(format!("tl-vllm-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let uds = dir.join("vllm.sock");
        let listener = UnixListener::bind(&uds).unwrap();
        let replies = ["ok", r#"{"choices":[{}]}"#, "ok", r#"{"choices":[]}"#];
        let server = std::thread::spawn(move || {
            for body in replies {
                let (mut s, _) = listener.accept().unwrap();
                let mut br = BufReader::new(&s);
                let head = read_head(&mut br, 4096, 4096).unwrap();
                br.read_exact(&mut vec![0; head.content_len]).unwrap();
                assert_eq!(head.headers["authorization"], "Bearer key-1");
                write!(s, "HTTP/1.0 200 OK\r\n\r\n{body}").unwrap();
                crate::testkit::end_answer(s);
            }
        });
        assert_eq!(check_model(&uds, "key-1"), Ok(()));
        let empty = check_model(&uds, "key-1");
        assert_eq!(empty, Err("model_gave_no_choices"));
        server.join().unwrap();
        // Another test's child process may still hold the listener it was forked with.
        std::fs::remove_file(&uds).unwrap();
        assert_eq!(check_model(&uds, "key-1"), Err("uds_connect"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn box_python_resolves_etc_alternatives_symlink_inside_usr() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("tl-box-py-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let usr_bin = dir.join("usr/bin");
        let etc_alt = dir.join("etc/alternatives");
        let outside = dir.join("opt/evil");
        std::fs::create_dir_all(&usr_bin).unwrap();
        std::fs::create_dir_all(&etc_alt).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let real_py = usr_bin.join("python3.14");
        std::fs::write(&real_py, b"").unwrap();
        let alt_link = etc_alt.join("python3");
        symlink(&real_py, &alt_link).unwrap();
        let usr_link = usr_bin.join("python3");
        symlink(&alt_link, &usr_link).unwrap();

        let got = resolve_box_python(&usr_link, &dir.join("usr")).unwrap();
        assert_eq!(
            got,
            std::fs::canonicalize(&real_py).unwrap().to_str().unwrap()
        );

        let bad_bin = outside.join("python");
        std::fs::write(&bad_bin, b"").unwrap();
        let bad_link = usr_bin.join("bad_python");
        symlink(&bad_bin, &bad_link).unwrap();
        assert_eq!(
            resolve_box_python(&bad_link, &dir.join("usr")),
            Err("python_outside_usr")
        );
        assert_eq!(
            resolve_box_python(&usr_bin.join("missing"), &dir.join("usr")),
            Err("python_not_found")
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
