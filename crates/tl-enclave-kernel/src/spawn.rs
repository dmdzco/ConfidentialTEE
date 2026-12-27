//! Starts every other program of the VM. PID 1 forks all of them at boot, while it still has one
//! thread. Each child then waits, with nothing open but its own descriptors, until PID 1 starts it.
//! A child therefore never sees what PID 1 learns later: the model server's key, the job's keys.

use std::ffi::{c_char, c_int, CString};
use std::io::{PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use crate::ensure;

/// The descriptors a program starts with besides standard input and output.
pub const PEER_FD: RawFd = 3;
pub const CONFIG_FD: RawFd = 4;
/// Where a child waits for the byte that starts it. Closed before anything of the program runs.
const GO_FD: RawFd = 5;
/// Where a child writes why it could not become its program. `execve` closes it, so no program has it.
pub const ERR_FD: RawFd = 6;

/// Fits the pipe's buffer, so writing it never waits for the program.
const MAX_CONFIG_BYTES: usize = 16 * 1024;
const POLL: Duration = Duration::from_millis(10);

/// Every code that a child can end with before its program runs: those of `sandbox`, `jail`, the
/// profiles in `main.rs` and this file. PID 1 passes on a code from here and never the bytes it read.
const SETUP_CODES: &[&str] = &[
    "bad_holder",
    "bad_path",
    "bad_ro",
    "bad_rw_dst",
    "bad_rw_src",
    "bpf_jump",
    "bpf_too_large",
    "capbset_drop_failed",
    "capbset_remained",
    "capget_failed",
    "caps_remained",
    "capset_failed",
    "chdir_tmp_failed",
    "child_setup",
    "chown_failed",
    "close_range_failed",
    "d703_stat_failed",
    "d703_system_path_writable",
    "dev_unreadable",
    "devnull_failed",
    "dir_not_tmpfs",
    "exec_failed",
    "gid_map",
    "groups_verify_failed",
    "lo_sock",
    "lo_up",
    "mkdir_bind",
    "mkdir_bind_par",
    "mkdir_failed",
    "mkdir_shm",
    "mkdir_tmp",
    "mount_device_failed",
    "mount_failed",
    "mount_setattr_failed",
    "never_started",
    "no_new_privs_failed",
    "not_single_threaded",
    "nul_in_path",
    "orchestrator_entry",
    "outer_process_gone",
    "pdeathsig_failed",
    "pidns_fork_failed",
    "pidns_pair",
    "pivot_root_failed",
    "prctl_dumpable_failed",
    "proc_status",
    "proc_swaps_unreadable",
    "proc_threads_missing",
    "restore_undumpable_failed",
    "rlimit_core_failed",
    "sandbox_bad_path",
    "sandbox_missing_or_symlink",
    "sandbox_parent_unreachable",
    "sandbox_ro_rw_overlap",
    "sandbox_rw_not_dir",
    "sandbox_system_path",
    "seccomp_failed",
    "setgroups_failed",
    "setgroups_map",
    "setresuid_gid_failed",
    "statfs_failed",
    "swap_active",
    "system_link",
    "system_link_outside_usr",
    "system_path_unusable",
    "tmp_noexec",
    "tmp_statvfs_failed",
    "uid_map",
    "unshare_failed",
    "usr_link",
    "vsock_allowed",
    "vsock_wrong_errno",
];

/// Runs in the started child before the program: it enters the sandbox, or does nothing in tests.
pub type Confine = Box<dyn Fn() -> Result<(), &'static str>>;

pub struct Program {
    argv: Vec<CString>,
    env: Vec<CString>,
    config: Vec<u8>,
    confine: Confine,
}

impl Program {
    /// `argv[0]` is an absolute path. The program gets exactly `env`, and reads `config` from
    /// [`CONFIG_FD`].
    pub fn new(
        argv: &[&str],
        env: &[&str],
        config: Vec<u8>,
        confine: Confine,
    ) -> Result<Self, &'static str> {
        let strings = |items: &[&str]| {
            let items = items.iter().map(|s| CString::new(*s));
            items.collect::<Result<Vec<_>, _>>()
        };
        let absolute = argv.first().is_some_and(|p| p.starts_with('/'));
        let ok = absolute && config.len() <= MAX_CONFIG_BYTES;
        ensure(ok, "invalid_program")?;
        Ok(Self {
            argv: strings(argv).map_err(|_| "invalid_program")?,
            env: strings(env).map_err(|_| "invalid_program")?,
            config,
            confine,
        })
    }

    /// Forks the child that will become this program, with `peer` as its [`PEER_FD`]. PID 1 must
    /// still have one thread.
    pub fn park(&self, peer: OwnedFd) -> Result<Child, &'static str> {
        let pipe = || std::io::pipe().map_err(|_| "child_pipe");
        let ((config, mut tx), (wait, go), (err, err_w)) = (pipe()?, pipe()?, pipe()?);
        tx.write_all(&self.config).map_err(|_| "child_pipe")?;
        drop(tx);
        let (argv, env) = (pointers(&self.argv), pointers(&self.env));
        let fds = [
            peer.as_raw_fd(),
            config.as_raw_fd(),
            wait.as_raw_fd(),
            err_w.as_raw_fd(),
        ];
        // SAFETY: PID 1 has one thread, so the child may run any code. The child never returns: it
        // either becomes the program or exits.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // Any failure ends in the exit code that shells use for "could not start". Before the
            // descriptors are placed, `ERR_FD` may be anything of PID 1's, so nothing is written.
            if place(fds) {
                if let Err(code) = self.become_program(&argv, &env) {
                    // SAFETY: `code` outlives the call. If this fails, the exit code still tells.
                    unsafe { libc::write(ERR_FD, code.as_ptr().cast(), code.len()) };
                }
            }
            // SAFETY: ends the child without running the parent's exit handlers.
            unsafe { libc::_exit(127) };
        }
        ensure(pid > 1, "fork_failed")?;
        let go = Some(go);
        Ok(Child { pid, go, err })
    }

    /// Runs in the child, once its descriptors are placed. Returns only on failure, which includes
    /// the end of PID 1.
    fn become_program(
        &self,
        argv: &[*const c_char],
        env: &[*const c_char],
    ) -> Result<(), &'static str> {
        // SAFETY: these calls change only this process, and none of its values owns a descriptor that
        // is used again.
        unsafe {
            // Its own process group, so that a deadline also ends whatever it started.
            let grouped = libc::setpgid(0, 0) == 0;
            // Rust ignores SIGPIPE and a new program would inherit that.
            let reset = libc::signal(libc::SIGPIPE, libc::SIG_DFL) != libc::SIG_ERR;
            ensure(grouped && reset, "child_setup")?;
            // A copy of PID 1's end of any channel would hide the end of that channel.
            close_from(ERR_FD + 1)?;
            let mut byte = 0u8;
            let started = libc::read(GO_FD, (&raw mut byte).cast(), 1) == 1;
            ensure(libc::close(GO_FD) == 0 && started, "never_started")?;
        }
        (self.confine)()?;
        // SAFETY: both arrays end in null and point into `self`, which is alive.
        unsafe { libc::execve(argv[0], argv.as_ptr(), env.as_ptr()) };
        Err("exec_failed")
    }
}

/// Runs in the child. Puts `fds` at the numbers from [`PEER_FD`] to [`ERR_FD`], and says if it could.
fn place(fds: [RawFd; 4]) -> bool {
    // SAFETY: these calls change only this process. All descriptors are first copied above the target
    // numbers, so placing one cannot close another.
    unsafe {
        let above = fds.map(|fd| libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, ERR_FD + 1));
        let mut targets = (PEER_FD..=ERR_FD).zip(above);
        targets.all(|(to, fd)| fd > ERR_FD && libc::dup2(fd, to) == to)
            && libc::fcntl(ERR_FD, libc::F_SETFD, libc::FD_CLOEXEC) == 0
    }
}

/// The null-terminated array `execve` expects.
fn pointers(strings: &[CString]) -> Vec<*const c_char> {
    let strings = strings.iter().map(|s| s.as_ptr());
    strings.chain([std::ptr::null()]).collect()
}

/// Closes this process's descriptors from `first` up.
///
/// # Safety
/// Nothing that still runs in this process may own or use one of them.
pub unsafe fn close_from(first: RawFd) -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    {
        // `close_range` (Linux 5.9) always exists here: the sandbox's `mount_setattr` needs 5.12.
        // SAFETY: the caller's promise.
        let closed = unsafe { libc::syscall(libc::SYS_close_range, first, u32::MAX, 0u32) };
        ensure(closed == 0, "close_range_failed")
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: the caller's promise. Most of these numbers are not open, so most calls fail.
        for fd in first..unsafe { libc::getdtablesize() } {
            unsafe { libc::close(fd) };
        }
        Ok(())
    }
}

/// A child that PID 1 started. Nobody else reaps it, so its pid stays its own.
pub struct Child {
    pid: libc::pid_t,
    go: Option<PipeWriter>,
    err: PipeReader,
}

/// How a child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// It never became its program. Holds one of [`SETUP_CODES`].
    Setup(&'static str),
    Exit(c_int),
    Signal(c_int),
}

impl Child {
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// Lets the child become its program. Works once.
    pub fn start(&mut self) -> Result<(), &'static str> {
        let go = self.go.take().ok_or("already_started")?;
        (&go).write_all(&[1]).map_err(|_| "child_is_gone")
    }

    pub fn has_ended(&self) -> bool {
        ended_child(libc::P_PID, self.pid as libc::id_t) != 0
    }

    /// How the child ended, or `None` if it has not, or was reaped. It reads the child's code, so only
    /// the first call can answer [`End::Setup`].
    pub fn end(&self) -> Option<End> {
        let info = look(libc::P_PID, self.pid as libc::id_t)?;
        // SAFETY: a successful waitid sets both.
        let (pid, status) = unsafe { (info.si_pid(), info.si_status()) };
        if pid != self.pid {
            return None;
        }
        // The child is gone and its program never had the other end, so this does not wait. The code
        // was one short write, so it comes in one read.
        let mut code = [0; 64];
        let read = (&self.err).read(&mut code).unwrap_or(0);
        if read > 0 {
            let known = SETUP_CODES.iter().find(|c| c.as_bytes() == &code[..read]);
            return Some(End::Setup(known.copied().unwrap_or("unknown_setup_code")));
        }
        Some(match info.si_code {
            libc::CLD_EXITED => End::Exit(status),
            _ => End::Signal(status),
        })
    }

    /// Starts the program and waits for its clean end. Whatever is left of its process group then,
    /// or when `deadline` passes, is killed.
    pub fn run(&mut self, deadline: Duration) -> Result<(), &'static str> {
        if let Err(code) = self.start() {
            if code == "child_is_gone" {
                let mut raw = 0;
                // SAFETY: `self.pid` was never reaped (`go` was taken once) and died before
                // starting; kill any remaining group members and reap its zombie entry so the
                // PID-1 reaper never sees a permanently unreaped child.
                unsafe {
                    libc::kill(self.pid, libc::SIGKILL);
                    libc::kill(-self.pid, libc::SIGKILL);
                    libc::waitpid(self.pid, &mut raw, 0);
                }
            }
            return Err(code);
        }
        let started = Instant::now();
        while !self.has_ended() && started.elapsed() < deadline {
            std::thread::sleep(POLL);
        }
        let in_time = self.has_ended();
        let end = in_time.then(|| self.end()).flatten();
        let mut raw = 0;
        // SAFETY: the child is not reaped yet, so both ids still belong to it. Killing fails only if
        // nothing is left to kill.
        let reaped = unsafe {
            libc::kill(self.pid, libc::SIGKILL);
            libc::kill(-self.pid, libc::SIGKILL);
            libc::waitpid(self.pid, &mut raw, 0) == self.pid
        };
        ensure(in_time, "program_deadline_exceeded")?;
        let clean = reaped && libc::WIFEXITED(raw) && libc::WEXITSTATUS(raw) == 0;
        if clean {
            return Ok(());
        }
        match end {
            Some(End::Setup(code)) if code != "unknown_setup_code" => Err(code),
            Some(End::Signal(libc::SIGSYS)) => Err("program_sigsys"),
            Some(End::Signal(libc::SIGKILL)) => Err("program_sigkill"),
            _ => Err("program_failed"),
        }
    }
}

/// What `waitid` says of a child that has ended, or `None` if there is no such child. It only looks:
/// the pid cannot be used again before the child is reaped.
fn look(kind: libc::idtype_t, id: libc::id_t) -> Option<libc::siginfo_t> {
    let options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: a zeroed siginfo_t is valid, and waitid fills it in for one of this process's children.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        (libc::waitid(kind, id, &mut info, options) == 0).then_some(info)
    }
}

/// The pid of a child that has ended, 0 while there is none, or -1 if there is no such child.
fn ended_child(kind: libc::idtype_t, id: libc::id_t) -> libc::pid_t {
    // SAFETY: every successful waitid sets `si_pid`, which stays 0 while no such child has ended.
    look(kind, id).map_or(-1, |info| unsafe { info.si_pid() })
}

/// Reaps what has ended, and with it every orphan of the VM. The `kept` children stay, so that
/// [`Child`] can read how they ended. If a `kept` child sits at the head of the kernel's wait
/// queue, falls back to scanning non-kept children so other zombies are still reaped.
pub fn reap_all_but(kept: &[libc::pid_t]) {
    loop {
        let pid = ended_child(libc::P_ALL, 0);
        if pid <= 0 {
            return;
        }
        if kept.contains(&pid) {
            reap_other_children(kept);
            return;
        }
        let mut status: c_int = 0;
        // SAFETY: reaps one child that has already ended.
        unsafe { libc::waitpid(pid, &mut status, 0) };
    }
}

/// Reaps any ended child not in `kept` when `waitid(P_ALL)` surfaced a `kept` zombie first.
fn reap_other_children(kept: &[libc::pid_t]) {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(pid) = name.parse::<libc::pid_t>() else {
                continue;
            };
            if pid <= 0 || kept.contains(&pid) {
                continue;
            }
            let mut status: c_int = 0;
            // SAFETY: non-blocking waitpid on a specific non-kept PID; returns <= 0 if not our ended child.
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        }
    }
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn proc_listchildpids(
                ppid: c_int,
                buffer: *mut libc::c_void,
                buffersize: c_int,
            ) -> c_int;
        }
        // SAFETY: queries this process's direct child PIDs into a stack buffer of `pid_t`.
        let mut pids = [0 as libc::pid_t; 256];
        let bytes = unsafe {
            proc_listchildpids(
                libc::getpid(),
                pids.as_mut_ptr().cast(),
                std::mem::size_of_val(&pids) as c_int,
            )
        };
        let count = usize::try_from(bytes).unwrap_or(0) / std::mem::size_of::<libc::pid_t>();
        for &pid in &pids[..count.min(pids.len())] {
            if pid <= 0 || kept.contains(&pid) {
                continue;
            }
            let mut status: c_int = 0;
            // SAFETY: non-blocking waitpid on a specific non-kept child PID.
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = kept;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};

    const LONG: Duration = Duration::from_secs(20);

    fn sh(script: &str, config: &[u8]) -> Program {
        let confine = Box::new(|| Ok(()));
        let argv = ["/bin/sh", "-c", script];
        Program::new(&argv, &["ONLY=this"], config.to_vec(), confine).unwrap()
    }

    /// Parks the program and returns it with the other end of its socket.
    fn park(program: &Program) -> (Child, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(LONG)).unwrap();
        (program.park(theirs.into()).unwrap(), ours)
    }

    fn read(mut sock: UnixStream) -> String {
        let mut got = String::new();
        sock.read_to_string(&mut got).unwrap();
        got
    }

    #[test]
    fn a_program_gets_only_its_descriptors_config_and_environment() {
        let script = r#"test "$ONLY" = this && test -z "$HOME$USER" && test ! -e /dev/fd/5 &&
            test ! -e /dev/fd/6 && cat <&4 >&3"#;
        let (mut child, ours) = park(&sh(script, b"config"));
        assert_eq!(child.run(LONG), Ok(()));
        assert_eq!(read(ours), "config");
        assert_eq!(child.run(LONG), Err("already_started"));
        let (mut child, _ours) = park(&sh("exit 7", b""));
        assert_eq!(child.run(LONG), Err("program_failed"));
    }

    /// S13: what PID 1 opens or learns later cannot reach a child that was forked before.
    #[test]
    fn a_parked_child_waits_and_keeps_no_descriptor_of_its_parent() {
        let (held, mut other) = UnixStream::pair().unwrap();
        other.set_read_timeout(Some(LONG)).unwrap();
        let (mut child, ours) = park(&sh("echo ran >&3", b""));
        // The parked child was forked with `held` open. The stream ends, so it kept no copy.
        drop(held);
        assert_eq!(other.read(&mut [0]).unwrap(), 0);
        ours.set_nonblocking(true).unwrap();
        let waiting = (&ours).read(&mut [0]).unwrap_err();
        assert_eq!(waiting.kind(), std::io::ErrorKind::WouldBlock);
        assert!(!child.has_ended());
        ours.set_nonblocking(false).unwrap();
        assert_eq!(child.run(LONG), Ok(()));
        assert_eq!(read(ours), "ran\n");
    }

    #[test]
    fn a_child_that_is_never_started_ends_with_its_parent() {
        let (mut child, ours) = park(&sh("echo ran >&3", b""));
        drop(child.go.take());
        assert_eq!(read(ours), "", "it must not run");
        assert_eq!(child.start(), Err("already_started"));
    }

    #[test]
    fn a_deadline_ends_the_whole_process_group() {
        // The background child holds the socket open for as long as it lives.
        for (script, deadline, want) in [
            (
                "sleep 60 & sleep 60",
                Duration::from_millis(200),
                Err("program_deadline_exceeded"),
            ),
            ("sleep 60 & exit 0", LONG, Ok(())),
        ] {
            let started = Instant::now();
            let (mut child, ours) = park(&sh(script, b""));
            assert_eq!(child.run(deadline), want);
            assert_eq!(read(ours), "", "a process survived");
            assert!(started.elapsed() < Duration::from_secs(15));
        }
    }

    #[test]
    fn a_refused_sandbox_never_execs() {
        let refused = Box::new(|| Err("sandbox"));
        let refused = Program::new(&["/bin/sh", "-c", "echo ran >&3"], &[], vec![], refused);
        let (mut child, ours) = park(&refused.unwrap());
        assert_eq!(child.run(LONG), Err("program_failed"));
        assert_eq!(read(ours), "");
    }

    #[test]
    fn a_run_surfaces_known_setup_and_signal_codes() {
        for code in ["mount_setattr_failed", "tmp_noexec"] {
            let program = Program::new(
                &["/bin/sh", "-c", "exit 0"],
                &[],
                vec![],
                Box::new(move || Err(code)),
            );
            let (mut child, _ours) = park(&program.unwrap());
            assert_eq!(child.run(LONG), Err(code));
        }
        let (mut killed, _ours) = park(&sh("kill -KILL $$", b""));
        assert_eq!(killed.run(LONG), Err("program_sigkill"));
        let (mut badsys, _ours) = park(&sh("kill -SYS $$", b""));
        assert_eq!(badsys.run(LONG), Err("program_sigsys"));
    }

    #[test]
    fn a_dead_parked_child_is_reaped_on_run() {
        let (mut child, _ours) = park(&sh("exit 0", b""));
        let pid = child.pid();
        unsafe { libc::kill(pid, libc::SIGKILL) };
        let started = Instant::now();
        while !child.has_ended() {
            assert!(started.elapsed() < LONG, "killed child did not end");
            std::thread::sleep(POLL);
        }
        assert_eq!(child.run(LONG), Err("child_is_gone"));
        assert_eq!(ended_child(libc::P_PID, pid as libc::id_t), -1);
    }

    /// Reaping takes any child of the process, so this runs alone in a process of its own.
    #[test]
    fn the_reaper_skips_an_ended_kept_child_and_reaps_others() {
        const ALONE: &str = "TL_TEST_REAPER_SKIP_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let name = "spawn::tests::the_reaper_skips_an_ended_kept_child_and_reaps_others";
            let mut alone = std::process::Command::new(std::env::current_exe().unwrap());
            let alone = alone.args(["--exact", name]).env(ALONE, "1").output();
            let alone = alone.unwrap();
            assert!(alone.status.success(), "{alone:?}");
            assert!(String::from_utf8_lossy(&alone.stdout).contains("1 passed"));
            return;
        }
        let (mut kept, _ours) = park(&sh("exit 4", b""));
        let (mut other, _ours) = park(&sh("exit 0", b""));
        kept.start().unwrap();
        assert_eq!(wait_for_end(&kept), Some(End::Exit(4)));
        other.start().unwrap();
        let started = Instant::now();
        while !other.has_ended() {
            assert!(started.elapsed() < LONG);
            std::thread::sleep(POLL);
        }
        reap_all_but(&[kept.pid()]);
        assert_eq!(ended_child(libc::P_PID, other.pid() as libc::id_t), -1);
        assert_eq!(kept.end(), Some(End::Exit(4)));
        let mut status = 0;
        unsafe { libc::waitpid(kept.pid(), &mut status, 0) };
    }

    fn wait_for_end(child: &Child) -> Option<End> {
        let started = Instant::now();
        while !child.has_ended() {
            assert!(started.elapsed() < LONG, "the child did not end");
            std::thread::sleep(POLL);
        }
        child.end()
    }

    #[test]
    fn a_child_that_fails_before_its_program_says_why_with_a_fixed_code() {
        let start = |path: &str, confine: Confine| {
            let program = Program::new(&[path, "-c", "exit 0"], &[], vec![], confine);
            let (mut child, _ours) = park(&program.unwrap());
            assert_eq!(child.end(), None, "it still waits");
            child.start().unwrap();
            wait_for_end(&child)
        };
        for code in ["mount_setattr_failed", "d703_system_path_writable"] {
            let end = start("/bin/sh", Box::new(move || Err(code)));
            assert_eq!(end, Some(End::Setup(code)));
        }
        let missing = start("/nonexistent/program", Box::new(|| Ok(())));
        assert_eq!(missing, Some(End::Setup("exec_failed")));
        // Only the known codes are passed on.
        let unknown = start("/bin/sh", Box::new(|| Err("something else")));
        assert_eq!(unknown, Some(End::Setup("unknown_setup_code")));
    }

    #[test]
    fn a_program_has_no_way_to_write_a_setup_code() {
        for (script, want) in [
            ("test ! -e /dev/fd/6 && exit 5", End::Exit(5)),
            ("echo mount_failed >&6; exit 7", End::Exit(7)),
            ("kill -KILL $$", End::Signal(libc::SIGKILL)),
        ] {
            let (mut child, _ours) = park(&sh(script, b""));
            child.start().unwrap();
            assert_eq!(wait_for_end(&child), Some(want), "{script}");
        }
    }

    /// `sandbox.rs` is not compiled on a Mac, so this reads the sources.
    #[test]
    fn every_code_of_the_sandbox_is_a_known_one() {
        for source in [include_str!("sandbox.rs"), include_str!("jail.rs")] {
            let code = source.split("#[cfg(test)]").next().unwrap();
            let quoted = code.lines().flat_map(|l| l.split('"').skip(1).step_by(2));
            let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
            let codes = quoted.filter(|s| s.contains('_') && s.chars().all(plain));
            let mut found = 0;
            for code in codes {
                assert!(SETUP_CODES.contains(&code), "{code} is not in SETUP_CODES");
                found += 1;
            }
            assert!(found > 10);
        }
        assert!(SETUP_CODES.iter().all(|code| code.len() < 64));
    }

    /// Reaping takes any child of the process, so this runs alone in a process of its own.
    #[test]
    fn the_reaper_leaves_the_exit_code_of_the_kept_child() {
        const ALONE: &str = "TL_TEST_REAPER_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let name = "spawn::tests::the_reaper_leaves_the_exit_code_of_the_kept_child";
            let mut alone = std::process::Command::new(std::env::current_exe().unwrap());
            let alone = alone.args(["--exact", name]).env(ALONE, "1").output();
            let alone = alone.unwrap();
            assert!(alone.status.success(), "{alone:?}");
            assert!(String::from_utf8_lossy(&alone.stdout).contains("1 passed"));
            return;
        }
        for _ in 0..20 {
            let (mut other, _ours) = park(&sh("exit 0", b""));
            let (mut kept, _ours) = park(&sh("exit 0", b""));
            let (mut watched, _ours) = park(&sh("exit 3", b""));
            let pids = [kept.pid(), watched.pid()];
            let done = AtomicBool::new(false);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        reap_all_but(&pids);
                    }
                });
                other.start().unwrap();
                assert_eq!(kept.run(LONG), Ok(()));
                let started = Instant::now();
                while ended_child(libc::P_PID, other.pid() as libc::id_t) != -1 {
                    assert!(started.elapsed() < LONG, "an ended child was not reaped");
                }
                watched.start().unwrap();
                assert_eq!(wait_for_end(&watched), Some(End::Exit(3)));
                done.store(true, Ordering::Relaxed);
            });
        }
    }

    #[test]
    fn programs_need_an_absolute_path_and_a_small_config() {
        for (argv, config) in [
            (&["sh"][..], 0),
            (&[], 0),
            (&["/bin/s\0h"], 0),
            (&["/bin/sh"], MAX_CONFIG_BYTES + 1),
        ] {
            let program = Program::new(argv, &[], vec![0; config], Box::new(|| Ok(())));
            assert_eq!(program.err(), Some("invalid_program"));
        }
    }
}
