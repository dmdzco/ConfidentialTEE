//! Entry point of the VM's first process. It hardens itself, forks every other program's process
//! before it has a second thread, starts the orchestrator in a sandbox with the only other end of the
//! control channel, and serves that channel until the job is done.

#[cfg(target_os = "linux")]
fn main() {
    // A panicking thread may have left a job half cleaned up, so end the VM instead.
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        std::process::abort();
    }));
    linux::run().unwrap_or_else(|code| panic!("{code}"));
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
        ArtifactHashes, CLOSED_CODE, COMPILED_PINS, RUNTIME_MANIFEST, WEIGHTS_DIR,
    };
    use tl_enclave_kernel::http1::{now_unix_checked, LAUNCHER_UDS};
    use tl_enclave_kernel::jail::{ProfileKind, RwMount, SandboxProfile};
    use tl_enclave_kernel::job::{EnclaveKernel, KernelConfig, UdsLauncher};
    use tl_enclave_kernel::live::{box_program, resolve_box_python, vllm_program, LiveBox};
    use tl_enclave_kernel::sandbox::{
        assert_single_threaded, enter, harden_pid1, verify_tmpfs_backing,
    };
    use tl_enclave_kernel::spawn::{reap_all_but, Confine, Program, PEER_FD};
    use tl_tee_core::crypto::random_bytes;
    use tl_tee_core::hex_encode;
    use zeroize::Zeroizing;

    const RUN_DIR: &str = "/opt/tl-run";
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

    fn env(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }

    /// A setting of the image itself. Nothing here may differ between VMs or be secret: the broker
    /// refuses a VM whose environment was overridden at launch.
    fn required(name: &str) -> String {
        env(name).unwrap_or_else(|| panic!("{name}_required"))
    }

    /// Makes a folder that the sandboxed users can walk through. The umask would close it.
    fn make_dir(path: &Path) -> Result<(), &'static str> {
        let made = std::fs::create_dir_all(path);
        let made =
            made.and_then(|()| std::fs::set_permissions(path, Permissions::from_mode(0o755)));
        made.map_err(|_| "mkdir_failed")
    }

    /// A folder that the profile's own user can write to, and sees at `dst`.
    fn own_dir(
        profile: &mut SandboxProfile,
        src: PathBuf,
        dst: &Path,
        noexec: bool,
    ) -> Result<(), &'static str> {
        make_dir(&src)?;
        chown(&src, Some(profile.uid()), Some(profile.gid())).map_err(|_| "chown_failed")?;
        let dst = dst.into();
        profile.rw_mounts.push(RwMount { src, dst, noexec });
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
        let socket_dir = run_dir.join("vllm");
        own_dir(&mut profile, socket_dir.clone(), &socket_dir, true)?;
        Ok(profile)
    }

    /// The orchestrator keeps the network. It sees its own code, and neither job nor artifacts.
    fn orchestrator_profile(run_dir: &Path, entry: &Path) -> Result<SandboxProfile, &'static str> {
        let names = ["usr", "bin", "lib", "lib64", "etc"];
        let kind = ProfileKind::Orchestrator;
        let mut profile = SandboxProfile::new(kind, Path::new("/"), &names)?;
        let code = entry.parent().ok_or("orchestrator_entry")?;
        profile.read_only.extend(["/dev/null".into(), code.into()]);
        let scratch = run_dir.join("orchestrator");
        own_dir(&mut profile, scratch, Path::new("/tmp"), true)?;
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

    fn orchestrator(run_dir: &'static Path) -> Result<Program, &'static str> {
        let entry = required("TL_ORCHESTRATOR_ENTRY");
        let argv = [entry.as_str(), &PEER_FD.to_string()];
        let env = ["LANG=C.UTF-8", "PATH=/usr/bin:/bin", "HOME=/tmp"];
        let code = PathBuf::from(&entry);
        let root = run_dir.join("root-orchestrator");
        let confine = confined(root, move || orchestrator_profile(run_dir, &code))?;
        Program::new(&argv, &env, vec![], confine)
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

    pub fn run() -> Result<(), &'static str> {
        harden_pid1()?;
        let (run_dir, artifacts_dir) = (Path::new(RUN_DIR), PathBuf::from(ARTIFACTS_DIR));
        for dir in [run_dir, &artifacts_dir] {
            make_dir(dir)?;
            verify_tmpfs_backing(dir)?;
        }
        let hashes = ArtifactHashes::of(COMPILED_PINS)?;
        let (job_dir, vllm_uds) = (run_dir.join("slot0"), run_dir.join("vllm/vllm.sock"));

        // PID 1 makes both ends of each socket, so nobody else can ever hold one.
        let pair = || UnixStream::pair().map_err(|_| "socket_pair");
        let ((control, orchestrator_end), (link, box_end)) = (pair()?, pair()?);
        // A fork copies one thread only, and the children run ordinary code before their programs.
        assert_single_threaded()?;
        orchestrator(run_dir)?
            .park(orchestrator_end.into())?
            .start()?;
        let boxed = closed_box(run_dir, &job_dir)?.park(box_end.into())?;
        // Made only now: neither of the two processes above may hold the model server's key.
        let secret = || random_bytes::<32>().map(|b| hex_encode(&b));
        let vllm_api_key = Zeroizing::new(secret().map_err(|_| "rng_failed")?);
        // Every program gets a descriptor from PID 1. The model server has no use for one.
        let nothing = File::open("/dev/null").map_err(|_| "devnull_failed")?;
        let vllm = vllm(run_dir, &vllm_uds, &vllm_api_key)?.park(nothing.into())?;

        // The launcher disables cgroups, and PyTorch leaves processes behind for PID 1 to reap.
        let kept = [boxed.pid(), vllm.pid()];
        std::thread::spawn(move || loop {
            reap_all_but(&kept);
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
            roots_sha256: required("TL_ROOTS_SHA256"),
            hashes,
            pins: COMPILED_PINS.to_vec(),
            clock: now_unix_checked,
        };
        let launcher = UdsLauncher(LAUNCHER_UDS.into());
        let mut kernel = EnclaveKernel::new(live, launcher, cfg).map_err(|e| e.detail)?;
        kernel.serve(&control)
    }
}
