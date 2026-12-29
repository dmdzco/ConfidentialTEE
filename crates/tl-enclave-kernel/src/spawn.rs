//! Starts every other program of the VM. PID 1 forks all of them at boot, while it still has one
//! thread. Each child then waits, with nothing open but its own descriptors, until PID 1 starts it.
//! A child therefore never sees what PID 1 learns later: the model server's key, the job's keys.

use std::ffi::{c_char, c_int, CString};
use std::io::{PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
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
/// How long PID 1 waits for a program that it has killed. A process inside a call to the GPU's driver
/// ends only when that call does, and the results of a finished job must not wait for it.
const REAP_PATIENCE: Duration = Duration::from_secs(10);
/// How long the last process of a killed program may take to go. Freeing the memory of a GPU is slow.
#[cfg(target_os = "linux")]
const SWEEP_PATIENCE: Duration = Duration::from_secs(60);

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
    "cap_ambient_clear_failed",
    "cap_syslog_drop_failed",
    "cap_syslog_remained",
    "capbset_drop_failed",
    "capbset_read_failed",
    "capbset_remained",
    "capget_failed",
    "caps_remained",
    "capset_failed",
    "chdir_tmp_failed",
    "child_setup",
    "chown_failed",
    "close_range_failed",
    "console_printk_active",
    "core_pattern_piped",
    "core_pattern_unreadable",
    "d703_stat_failed",
    "d703_system_path_writable",
    "dev_unreadable",
    "devnull_failed",
    "dir_not_tmpfs",
    "exec_failed",
    "gid_map",
    "groups_verify_failed",
    "ignore_loglevel_set",
    "ignore_loglevel_unreadable",
    "lo_sock",
    "lo_up",
    "mkdir_bind",
    "mkdir_bind_par",
    "mkdir_failed",
    "mkdir_shm",
    "mkdir_tmp",
    "missing_cap_syslog",
    "mount_device_failed",
    "mount_failed",
    "mount_setattr_failed",
    "never_started",
    "no_new_privs_failed",
    "not_single_threaded",
    "nul_in_path",
    "outer_process_gone",
    "pdeathsig_failed",
    "pidns_fork_failed",
    "pidns_pair",
    "pivot_root_failed",
    "prctl_dumpable_failed",
    "printk_unreadable",
    "proc_status",
    "proc_swaps_unreadable",
    "proc_threads_missing",
    "restore_undumpable_failed",
    "rlimit_core_failed",
    "rlimit_nproc_failed",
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
    "suid_dumpable_enabled",
    "suid_dumpable_unreadable",
    "swap_active",
    "syslog_console_off_failed",
    "sysrq_cmdline_enabled",
    "sysrq_enabled",
    "sysrq_trigger_stat_failed",
    "sysrq_trigger_writable",
    "sysrq_unreadable",
    "system_link",
    "system_link_outside_usr",
    "system_path_unusable",
    "tmp_noexec",
    "tmp_statvfs_failed",
    "uid_map",
    "unexpected_capabilities",
    "unshare_failed",
    "usr_link",
    "vsock_allowed",
    "vsock_socketpair_allowed",
    "vsock_socketpair_wrong_errno",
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
        Ok(Child {
            pid,
            go,
            err,
            reaped: false,
        })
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
    /// Its pid may belong to another process from then on, so nothing may be sent to it.
    reaped: bool,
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
        self.reaped || ended_child(libc::P_PID, self.pid as libc::id_t) != 0
    }

    /// How the child ended, or `None` if it has not, or was reaped. It reads the child's code, so only
    /// the first call can answer [`End::Setup`].
    pub fn end(&self) -> Option<End> {
        if self.reaped {
            return None;
        }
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

    /// Starts the program and waits for its clean end. Whatever is left of its process group then, or
    /// when `deadline` passes, or as soon as `cancelled` is set, is killed.
    pub fn run_cancelable(
        &mut self,
        deadline: Duration,
        cancelled: &AtomicBool,
    ) -> Result<(), &'static str> {
        let stop = || cancelled.load(Ordering::Acquire);
        // Where there is a reason already it says more than a child that cannot be reaped. Whoever ends the
        // job asks again, and hears of it then.
        if stop() {
            let _ = self.kill_and_reap();
            return Err("job_cancelled");
        }
        if let Err(code) = self.start() {
            if code == "child_is_gone" {
                // Nobody else takes the end of a kept child, so it would stay a zombie.
                let _ = self.kill_and_reap();
            }
            return Err(code);
        }
        let started = Instant::now();
        while !self.has_ended() && started.elapsed() < deadline && !stop() {
            std::thread::sleep(POLL);
        }
        // How it ended by itself, looked at before it is killed.
        let end = self.has_ended().then(|| self.end());
        let reaped = self.kill_and_reap();
        ensure(!stop(), "job_cancelled")?;
        match end.ok_or("program_deadline_exceeded")? {
            Some(End::Exit(0)) => reaped,
            Some(End::Setup(code)) if code != "unknown_setup_code" => Err(code),
            Some(End::Signal(libc::SIGSYS)) => Err("program_sigsys"),
            Some(End::Signal(libc::SIGKILL)) => Err("program_sigkill"),
            _ => Err("program_failed"),
        }
    }

    /// Kills the child, started or not, with its whole process group, and takes its end, so that it is
    /// gone when this returns `Ok`. Once that is done, another call does nothing. It gives up waiting after
    /// [`REAP_PATIENCE`] with [`REMAINED`]; the kill still stands then, and another call waits again.
    pub fn kill_and_reap(&mut self) -> Result<(), &'static str> {
        let started = Instant::now();
        while !self.reaped {
            let mut raw = 0;
            // SAFETY: the child is not reaped yet, so both ids still belong to it. Killing fails only
            // if nothing is left to kill, and `raw` outlives the call that fills it in.
            let got = unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                libc::kill(-self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, &mut raw, libc::WNOHANG)
            };
            self.reaped = is_reaped(got, std::io::Error::last_os_error().raw_os_error())?;
            if !self.reaped {
                ensure(started.elapsed() < REAP_PATIENCE, REMAINED)?;
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        Ok(())
    }
}

/// Whether a child is gone, by what `waitpid` with `WNOHANG` returned for it and the `errno` after that.
/// A call that a signal broke off says nothing, and a child that is none any more has been reaped.
fn is_reaped(got: libc::pid_t, errno: Option<c_int>) -> Result<bool, &'static str> {
    match (got, errno) {
        (0, _) | (-1, Some(libc::EINTR)) => Ok(false),
        (1.., _) | (-1, Some(libc::ECHILD)) => Ok(true),
        _ => Err("child_reap_failed"),
    }
}

/// Ends whatever a program left behind and proves that no process of the users `uids` is alive. A
/// process that made a session of its own (`setsid`) has left the group that [`Child`] kills, so PID 1
/// kills every other process of the VM: at the end of a job there is none that should live. Any other
/// process, such as a test, kills nobody here and only looks.
pub fn end_every_program(uids: &[u32]) -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    {
        let started = Instant::now();
        loop {
            kill_every_program();
            if !any_alive(std::path::Path::new("/proc"), uids)? {
                return Ok(());
            }
            ensure(started.elapsed() < SWEEP_PATIENCE, REMAINED)?;
            std::thread::sleep(POLL);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = uids;
        Ok(())
    }
}

/// Kills every other process of the VM, if this is PID 1. Any other process kills nobody.
pub fn kill_every_program() {
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 {
        // SAFETY: from PID 1 this reaches every process of its namespace but itself, and fails only
        // when there is none.
        unsafe { libc::kill(-1, libc::SIGKILL) };
    }
}

/// A process of the box or of the model server is still there.
pub const REMAINED: &str = "model_process_remained";

/// Whether `proc`, a folder like `/proc`, lists a process that runs as one of `uids` under any of its
/// four ids. One that goes while it is read is gone; whatever else cannot be read counts as alive.
#[cfg(any(target_os = "linux", test))]
fn any_alive(proc: &std::path::Path, uids: &[u32]) -> Result<bool, &'static str> {
    use std::io::ErrorKind;
    for entry in std::fs::read_dir(proc).map_err(|_| REMAINED)? {
        let entry = entry.map_err(|_| REMAINED)?;
        let name = entry.file_name();
        let digits = |name: &str| !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit());
        if !name.to_str().is_some_and(digits) {
            continue;
        }
        let status = match std::fs::read(entry.path().join("status")) {
            Ok(status) => status,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => continue,
            Err(_) => return Err(REMAINED),
        };
        if runs_as(&status, uids)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the process whose `/proc/<pid>/status` this is still runs anything as one of `uids`. The state
/// there is only that of its first thread. A process whose first thread has ended is a zombie to look at
/// while its other threads run on, so a zombie runs nothing only if that is its one thread.
#[cfg(any(target_os = "linux", test))]
fn runs_as(status: &[u8], uids: &[u32]) -> Result<bool, &'static str> {
    // The first line is the program's own name for itself, in any bytes but a line's end.
    let status = String::from_utf8_lossy(status);
    let field = |name: &str| status.lines().skip(1).find_map(|l| l.strip_prefix(name));
    let state = field("State:").ok_or(REMAINED)?.trim_start();
    let owners = field("Uid:").ok_or(REMAINED)?.split_ascii_whitespace();
    let owners = owners.map(str::parse).collect::<Result<Vec<u32>, _>>();
    let owners = owners.map_err(|_| REMAINED)?;
    ensure(owners.len() == 4, REMAINED)?;
    let threads = field("Threads:").and_then(|n| n.trim().parse::<u32>().ok());
    // `X` is a process that is being taken off the list, which happens after its last thread.
    let ended = state.starts_with('X') || state.starts_with('Z') && threads == Some(1);
    Ok(!ended && owners.iter().any(|uid| uids.contains(uid)))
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

    const LONG: Duration = Duration::from_secs(20);

    impl Child {
        fn run(&mut self, deadline: Duration) -> Result<(), &'static str> {
            self.run_cancelable(deadline, &AtomicBool::new(false))
        }
    }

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
    fn a_cancel_ends_the_whole_process_group_at_once() {
        let cancelled = AtomicBool::new(false);
        // The background child holds the socket open for as long as it lives.
        let (mut child, ours) = park(&sh("sleep 60 & echo up >&3; sleep 60", b""));
        std::thread::scope(|scope| {
            let running = scope.spawn(|| (child.run_cancelable(LONG, &cancelled), Instant::now()));
            let mut up = [0; 3];
            (&ours).read_exact(&mut up).unwrap();
            let asked = Instant::now();
            cancelled.store(true, Ordering::Release);
            let (result, ended) = running.join().unwrap();
            assert_eq!(result, Err("job_cancelled"));
            assert!(ended.duration_since(asked) < Duration::from_secs(2));
        });
        assert_eq!(read(ours), "", "a process survived");
        assert!(child.reaped);

        // One that was cancelled before never starts.
        let (mut child, ours) = park(&sh("echo ran >&3", b""));
        let refused = child.run_cancelable(LONG, &cancelled);
        assert_eq!(refused, Err("job_cancelled"));
        assert_eq!(read(ours), "");
    }

    /// RT1-04, DC-10: a process that left its program's group is still found by its user.
    #[test]
    fn a_process_of_a_programs_user_is_found_until_it_has_ended() {
        let proc = std::env::temp_dir().join(format!("tl-proc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proc);
        let put = |pid: &str, state: &str, uid: &str| {
            std::fs::create_dir_all(proc.join(pid)).unwrap();
            let status =
                format!("Name:\tx\nUmask:\t0077\nState:\t{state}\nUid:\t{uid}\nThreads:\t1\n");
            std::fs::write(proc.join(pid).join("status"), status).unwrap();
        };
        let look = || any_alive(&proc, &[10002, 10010]);
        put("1", "S (sleeping)", "0\t0\t0\t0");
        put("self", "R (running)", "10002\t10002\t10002\t10002");
        std::fs::create_dir_all(proc.join("77")).unwrap(); // It went after it was listed.
        assert_eq!(look(), Ok(false));
        for (state, uid, want) in [
            ("S (sleeping)", "10002\t10002\t10002\t10002", Ok(true)),
            ("D (disk sleep)", "10010\t10010\t10010\t10010", Ok(true)),
            ("T (stopped)", "0\t10010\t0\t0", Ok(true)),
            ("Z (zombie)", "10002\t10002\t10002\t10002", Ok(false)),
            ("X (dead)", "10010\t10010\t10010\t10010", Ok(false)),
            ("S (sleeping)", "100020\t1\t1\t1", Ok(false)),
            // Nothing that cannot be read passes for an empty VM.
            ("S (sleeping)", "10002", Err(REMAINED)),
            ("S (sleeping)", "x\t0\t0\t0", Err(REMAINED)),
        ] {
            put("42", state, uid);
            assert_eq!(look(), want, "{state} {uid}");
        }
        // A program chooses its own name, and the kernel writes a line's end in it as `\n`.
        let status = "Name:\tState:\tZ\nState:\tR (running)\nUid:\t10010\t0\t0\t0\n";
        std::fs::write(proc.join("42/status"), status).unwrap();
        assert_eq!(look(), Ok(true));
        std::fs::remove_dir_all(&proc).unwrap();
        assert_eq!(look(), Err(REMAINED));
        // The test's own process group is untouched by the real thing.
        assert_eq!(end_every_program(&[10002, 10010]), Ok(()));
    }

    /// BU-01: a first thread that calls `pthread_exit` leaves a zombie to look at, and the rest runs on.
    #[test]
    fn a_zombie_with_another_thread_is_alive() {
        let status = |state: &str, threads: &str| {
            format!("Name:\tx\nState:\t{state}\nUid:\t10010\t10010\t10010\t10010\n{threads}")
        };
        for (state, threads, want) in [
            ("Z (zombie)", "Threads:\t1\n", false),
            ("Z (zombie)", "Threads:\t2\n", true),
            ("Z (zombie)", "Threads:\t0\n", true),
            ("Z (zombie)", "Threads:\t11\n", true),
            ("Z (zombie)", "Threads:\tx\n", true),
            ("Z (zombie)", "Threads:\n", true),
            ("Z (zombie)", "", true),
            ("X (dead)", "Threads:\t0\n", false),
            ("S (sleeping)", "Threads:\t1\n", true),
        ] {
            let status = status(state, threads);
            assert_eq!(runs_as(status.as_bytes(), &[10010]), Ok(want), "{status}");
            assert_eq!(runs_as(status.as_bytes(), &[10002]), Ok(false), "{status}");
        }
        // A name cannot pass for the count.
        let named = "Name:\tThreads:\t1\nState:\tZ (zombie)\nUid:\t10010\t0\t0\t0\n";
        assert_eq!(runs_as(named.as_bytes(), &[10010]), Ok(true));
    }

    #[test]
    fn a_wait_that_was_broken_off_is_repeated_and_any_other_failure_is_told() {
        for (got, errno, want) in [
            (0, None, Ok(false)),
            // `errno` is left over from an earlier call unless this one failed.
            (0, Some(libc::ECHILD), Ok(false)),
            (4242, Some(libc::EINTR), Ok(true)),
            (-1, Some(libc::EINTR), Ok(false)),
            (-1, Some(libc::ECHILD), Ok(true)),
            (-1, Some(libc::EINVAL), Err("child_reap_failed")),
            (-1, None, Err("child_reap_failed")),
        ] {
            assert_eq!(is_reaped(got, errno), want, "{got} {errno:?}");
        }
    }

    #[test]
    fn a_child_is_killed_and_reaped_once_in_any_state() {
        // Parked, running, ended, and after a whole run.
        for (script, start, wait) in [
            ("exit 0", false, false),
            ("sleep 60 & sleep 60", true, false),
            ("exit 0", true, true),
        ] {
            let (mut child, ours) = park(&sh(script, b""));
            if start {
                child.start().unwrap();
            }
            if wait {
                wait_for_end(&child);
            }
            assert_eq!(child.kill_and_reap(), Ok(()));
            assert!(child.reaped && child.has_ended());
            assert_eq!(child.end(), None);
            assert_eq!(ended_child(libc::P_PID, child.pid() as libc::id_t), -1);
            assert_eq!(read(ours), "", "a process survived");
            // Its pid may be another's by now, so this must not even look at it.
            child.pid = 0;
            assert_eq!(child.kill_and_reap(), Ok(()));
        }
        let (mut child, _ours) = park(&sh("exit 0", b""));
        assert_eq!(child.run(LONG), Ok(()));
        assert!(child.reaped);
        assert_eq!(child.run(LONG), Err("already_started"));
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
        // Another test's child, forked in between, may hold the pipe open for a moment. The start then
        // goes through, and the end tells. PID 1 forks its children one after the other.
        let ran = child.run(LONG);
        let gone = [Err("child_is_gone"), Err("program_sigkill")];
        assert!(gone.contains(&ran), "{ran:?}");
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
