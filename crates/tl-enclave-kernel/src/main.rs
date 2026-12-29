//! Entry point of the VM's first process, the only one with a network. It hardens itself, forks the
//! processes of the two other programs before it has a second thread, and then takes the VM's one job
//! from beginning to end ([`tl_enclave_kernel::drive`]).

#[cfg(target_os = "linux")]
fn main() {
    // A panicking thread may have left a job half cleaned up, so end the VM instead.
    tl_enclave_kernel::fatal::on_panic(linux::job_dir());
    // Whoever runs the job has been told the reason already. The console is told none.
    if let Err(code) = linux::run() {
        tl_enclave_kernel::fatal::end_with_code(
            linux::job_dir(),
            tl_enclave_kernel::fatal::exit_code_for(&code),
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("tl-enclave-kernel runs only on Linux");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{File, Permissions};
    use std::os::unix::fs::{chown, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use tl_enclave_kernel::artifacts::{
        ArtifactHashes, CLOSED_CODE, COMPILED_MANIFEST, COMPILED_PINS, RUNTIME_MANIFEST,
        WEIGHTS_DIR,
    };
    use tl_enclave_kernel::clock::{now_since_build, COMPILED_MIN_UNIX_TIME};
    use tl_enclave_kernel::drive::{self, Machine};
    use tl_enclave_kernel::ensure;
    use tl_enclave_kernel::gcp::Cloud;
    use tl_enclave_kernel::http1::LAUNCHER_UDS;
    use tl_enclave_kernel::jail::{ProfileKind, RwMount, SandboxProfile};
    use tl_enclave_kernel::job::{EnclaveKernel, KernelConfig, UdsLauncher};
    use tl_enclave_kernel::live::{box_program, resolve_box_python, vllm_program, LiveBox};
    use tl_enclave_kernel::sandbox::{
        assert_single_threaded, enter, harden_pid1, verify_console_silenced, verify_tmpfs_backing,
    };
    use tl_enclave_kernel::spawn::{reap_all_but, Confine, Program};
    use tl_tee_core::crypto::random_bytes;
    use tl_tee_core::hex_encode;
    use zeroize::Zeroizing;

    const RUN_DIR: &str = "/opt/tl-run";
    const JOB_DIR: &str = "/opt/tl-run/slot0";
    const ARTIFACTS_DIR: &str = "/opt/tl-artifacts";
    const PYTHON: &str = "/usr/bin/python3";
    const BOX_STUB: &str = "/opt/tl/box_stub.py";
    const VLLM: &str = "/usr/local/bin/vllm";
    /// Where the worker image keeps the Python that runs vLLM, if not under `/usr`.
    const UV_DIR: &str = "/opt/uv";
    /// The image's own settings that vLLM needs to find its programs, CUDA and the GPU.
    const VLLM_INHERITED: [&str; 8] = [
        "PATH",
        "LD_LIBRARY_PATH",
        "CUDA_HOME",
        "VLLM_ENABLE_CUDA_COMPATIBILITY",
        "VLLM_CUDA_COMPATIBILITY_PATH",
        "TORCH_CUDA_ARCH_LIST",
        "NVIDIA_VISIBLE_DEVICES",
        "NVIDIA_DRIVER_CAPABILITIES",
    ];
    /// The image's open Python packages, which the closed code imports, and the folders with them.
    const IMPORT_PATHS: &[&str] = &[
        "/app/tee_platform/src",
        "/opt/threadline",
        "/opt/threadline/tee",
        "/opt/threadline/perimeter-deps",
        "/opt/threadline/dial_render",
    ];
    const IMPORT_FOLDERS: [&str; 2] = ["/app/tee_platform/src", "/opt/threadline"];

    pub fn job_dir() -> &'static Path {
        Path::new(JOB_DIR)
    }

    fn env(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }

    /// A setting of the image itself. Nothing here may differ between VMs or be secret: the broker
    /// refuses a VM whose environment was overridden at launch.
    fn roots_sha256() -> Result<String, &'static str> {
        env("TL_ROOTS_SHA256").ok_or("no_roots_in_image")
    }

    /// Makes a folder that the sandboxed users can walk through. The umask would close it.
    fn make_dir(path: &Path) -> Result<(), &'static str> {
        let made = std::fs::create_dir_all(path);
        let made =
            made.and_then(|()| std::fs::set_permissions(path, Permissions::from_mode(0o755)));
        made.map_err(|_| "mkdir_failed")
    }

    /// A folder that the profile's own user can write to.
    fn own_dir(profile: &mut SandboxProfile, dir: PathBuf) -> Result<(), &'static str> {
        make_dir(&dir)?;
        chown(&dir, Some(profile.uid()), Some(profile.gid())).map_err(|_| "chown_failed")?;
        profile.rw_mounts.push(RwMount {
            src: dir.clone(),
            dst: dir,
            noexec: true,
        });
        Ok(())
    }

    fn box_profile(job_dir: &Path) -> Result<SandboxProfile, &'static str> {
        let names = ["usr", "bin", "lib", "lib64"];
        let mut profile = SandboxProfile::new(ProfileKind::Box, Path::new("/"), &names)?;
        let read_only = &mut profile.read_only;
        read_only.extend(["/dev/null", BOX_STUB].map(PathBuf::from));
        read_only.extend(IMPORT_FOLDERS.map(PathBuf::from));
        if Path::new(UV_DIR).is_dir() {
            read_only.push(UV_DIR.into());
        }
        // Of the artifacts the box sees only these two; the weights are for the model server.
        let artifacts = COMPILED_PINS.iter().map(|pin| pin.rel_path);
        let artifacts = artifacts.filter(|path| [CLOSED_CODE, RUNTIME_MANIFEST].contains(path));
        read_only.extend(artifacts.map(|path| Path::new(ARTIFACTS_DIR).join(path)));
        read_only.push(job_dir.join("in"));
        profile.rw_mounts = ["out", "work", "uploads"]
            .map(|name| job_dir.join(name))
            .map(|src| RwMount {
                dst: src.clone(),
                src,
                noexec: true,
            })
            .into();
        Ok(profile)
    }

    /// The model server sees its weights, the GPUs, its own private executable tmpfs at `/tmp`
    /// (mounted in `sandbox::add_gpu_server_mounts` so PyTorch/Triton JIT `.so` loads are not
    /// blocked by a `noexec` host `tee-mount`), and the folder that holds only its socket. No job
    /// folder exists for it.
    fn vllm_profile(run_dir: &Path) -> Result<SandboxProfile, &'static str> {
        let names = ["usr", "bin", "sbin", "lib", "lib64", "etc"];
        let mut profile = SandboxProfile::new(ProfileKind::VllmServer, Path::new("/"), &names)?;
        let weights = Path::new(ARTIFACTS_DIR).join(WEIGHTS_DIR);
        profile.read_only.push(weights);
        if Path::new(UV_DIR).is_dir() {
            profile.read_only.push(UV_DIR.into());
        }
        own_dir(&mut profile, run_dir.join("vllm"))?;
        Ok(profile)
    }

    /// Builds the profile in the child, since the job's folders and the weights come later, and
    /// enters it. PID 1 makes the folder that the new root is built on.
    fn confined(
        root: PathBuf,
        profile: impl Fn() -> Result<SandboxProfile, &'static str> + 'static,
    ) -> Result<Confine, &'static str> {
        make_dir(&root)?;
        Ok(Box::new(move || enter(&profile()?, &root)))
    }

    fn closed_box(run_dir: &Path, job_dir: &Path) -> Result<Program, &'static str> {
        let python = resolve_box_python(Path::new(PYTHON), Path::new("/usr"))?;
        let (stub, artifacts, job) = (
            [python.as_str(), BOX_STUB],
            Path::new(ARTIFACTS_DIR),
            job_dir,
        );
        let profile = job_dir.to_path_buf();
        let confine = confined(run_dir.join("root-box"), move || box_profile(&profile))?;
        box_program(stub, IMPORT_PATHS, artifacts, job, COMPILED_PINS, confine)
    }

    fn vllm(run_dir: &'static Path, uds: &Path, api_key: &str) -> Result<Program, &'static str> {
        let inherited = VLLM_INHERITED.map(|name| Some((name, env(name)?)));
        let inherited = inherited.into_iter().flatten();
        let inherited: Vec<_> = inherited.map(|(name, v)| format!("{name}={v}")).collect();
        let confine = confined(run_dir.join("root-vllm"), || vllm_profile(run_dir))?;
        let artifacts = Path::new(ARTIFACTS_DIR);
        vllm_program(VLLM, artifacts, uds, api_key, &inherited, confine)
    }

    pub fn run() -> Result<(), String> {
        harden_pid1()?;
        // Without one the VM's clock would have no floor, and nothing would say so.
        ensure(COMPILED_MIN_UNIX_TIME > 0, "no_build_time_in_image")?;
        let (run_dir, artifacts_dir) = (Path::new(RUN_DIR), PathBuf::from(ARTIFACTS_DIR));
        for dir in [run_dir, &artifacts_dir] {
            make_dir(dir)?;
            verify_tmpfs_backing(dir)?;
        }
        let hashes = ArtifactHashes::of(COMPILED_PINS)?;
        let (job_dir, vllm_uds) = (job_dir().to_path_buf(), run_dir.join("vllm/vllm.sock"));

        // PID 1 makes both ends of the model link, so nobody else can ever hold one.
        let (link, box_end) = UnixStream::pair().map_err(|_| "socket_pair")?;
        // Both programs are forked before there is a connection, a token or a second thread. A fork
        // copies one thread only, and the children run ordinary code before their programs.
        assert_single_threaded()?;
        let boxed = closed_box(run_dir, &job_dir)?.park(box_end.into())?;
        // Made only now: the box's process may not hold the model server's key.
        let secret = || random_bytes::<32>().map(|b| hex_encode(&b));
        let vllm_api_key = Zeroizing::new(secret().map_err(|_| "rng_failed")?);
        // Every program gets a descriptor from PID 1. The model server has no use for one.
        let nothing = File::open("/dev/null").map_err(|_| "devnull_failed")?;
        assert_single_threaded()?;
        let vllm = vllm(run_dir, &vllm_uds, &vllm_api_key)?.park(nothing.into())?;

        // The launcher disables cgroups, and PyTorch leaves processes behind for PID 1 to reap.
        let kept = [boxed.pid(), vllm.pid()];
        std::thread::spawn(move || loop {
            reap_all_but(&kept);
            // F1: fail closed if an x86 kernel oops calls `console_verbose()` and re-enables ttyS0 printk.
            if verify_console_silenced().is_err() {
                tl_enclave_kernel::fatal::end(self::job_dir());
            }
            std::thread::sleep(Duration::from_millis(100));
        });

        let live = LiveBox {
            vllm,
            vllm_uds,
            vllm_api_key,
            cache_salt: secret().map_err(|_| "rng_failed")?,
            boxed,
            link,
        };
        let cfg = KernelConfig {
            artifacts_dir,
            job_dir,
            roots_sha256: roots_sha256()?,
            hashes,
            pins: COMPILED_PINS.to_vec(),
            clock: now_since_build,
        };
        let launcher = UdsLauncher(LAUNCHER_UDS.into());
        let mut kernel = EnclaveKernel::new(live, launcher, cfg).map_err(|e| e.detail)?;
        let cloud = Cloud::production()?;
        let machine = Machine {
            cloud: &cloud,
            manifest: COMPILED_MANIFEST,
            scratch: run_dir,
            finish_quantum_secs: 60,
            finish_jitter_max_ms: 5_000,
        };
        drive::run(&mut kernel, &machine)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn linux_reaper_does_not_call_shadowed_job_dir() {
        let src = include_str!("main.rs");
        assert!(
            !src.contains(concat!("fatal::end(", "job_dir())")),
            "call self::job_dir() inside linux::run so local job_dir PathBuf cannot shadow it"
        );
        assert!(src.contains("fatal::end(self::job_dir())"));
    }
}
