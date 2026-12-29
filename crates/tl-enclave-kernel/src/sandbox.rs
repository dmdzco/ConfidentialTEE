//! Puts the calling process into a sandbox on Linux: its own user, mount, process and network
//! namespaces, a new root with only the profile's folders, no capabilities, and a system-call
//! filter. Every step is checked, and the first failure stops the program from starting.

use std::ffi::CString;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use libc::{MOUNT_ATTR_NODEV, MOUNT_ATTR_NOEXEC, MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY};

use crate::ensure;
use crate::jail::{
    build_server_filter, check_optional_knob, check_pid1_caps, is_gpu_device,
    limit_cores_reporting, verify_cap_syslog_dropped, verify_cmdline_no_sysrq_always,
    verify_console_loglevel, verify_core_pattern_not_piped, verify_ignore_loglevel_off,
    verify_suid_dumpable_with_core_pattern, verify_sysrq_knob, ProfileKind, SandboxProfile,
    SockFilter, CAP_SYSLOG, D703_RO_SYSTEM_PATHS,
};
use crate::spawn::{close_from, CONFIG_FD, ERR_FD, PEER_FD};

const RAMFS_MAGIC: i64 = 0x8584_58F6_u32 as i64;
/// Version 3 of the kernel's capability calls: 64 bits, in two halves.
const CAPABILITY_VERSION: u32 = 0x2008_0522;
const VLLM_DEVS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
];

/// Turns the result of a system call that returns 0 on success into `code` on failure.
fn zero(rc: impl Into<i64>, code: &'static str) -> Result<(), &'static str> {
    ensure(rc.into() == 0, code)
}

fn cstr(text: &str) -> Result<CString, &'static str> {
    CString::new(text).map_err(|_| "nul_in_path")
}

fn verify_no_swap() -> Result<(), &'static str> {
    let swaps = std::fs::read_to_string("/proc/swaps").map_err(|_| "proc_swaps_unreadable")?;
    ensure(swaps.lines().count() <= 1, "swap_active")
}

/// Checks that `dir` is in memory: nothing of a job may reach a disk.
pub fn verify_tmpfs_backing(dir: &Path) -> Result<(), &'static str> {
    let path = cstr(dir.to_str().ok_or("bad_path")?)?;
    // SAFETY: `path` ends in null, and a zeroed statfs is valid for the call to fill in.
    let kind = unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        zero(libc::statfs(path.as_ptr(), &mut st), "statfs_failed")?;
        st.f_type as i64
    };
    let in_memory = kind == libc::TMPFS_MAGIC || kind == RAMFS_MAGIC;
    ensure(in_memory, "dir_not_tmpfs")
}

pub fn assert_single_threaded() -> Result<(), &'static str> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|_| "proc_status")?;
    let threads = status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|v| v.trim().parse::<u32>().ok())
        .ok_or("proc_threads_missing")?;
    ensure(threads == 1, "not_single_threaded")
}

fn read_caps_and_bounding() -> Result<([libc::__user_cap_data_struct; 2], u64), &'static str> {
    let header = libc::__user_cap_header_struct {
        version: CAPABILITY_VERSION,
        pid: 0,
    };
    let mut data = [libc::__user_cap_data_struct {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: version 3 `capget` takes this header and two cap_data structs, which outlive it.
    let rc = unsafe { libc::syscall(libc::SYS_capget, &header, data.as_mut_ptr()) };
    zero(rc, "capget_failed")?;
    let mut bounding = 0u64;
    for cap in 0..64u32 {
        // SAFETY: `PR_CAPBSET_READ` inspects only the calling thread's bounding set.
        let present = unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap as libc::c_ulong, 0, 0, 0) };
        if present > 0 {
            bounding |= 1u64 << cap;
        } else if present < 0 {
            // SAFETY: thread-local errno read immediately after failing prctl.
            let err = unsafe { *libc::__errno_location() };
            ensure(err == libc::EINVAL, "capbset_read_failed")?;
        }
    }
    Ok((data, bounding))
}

fn cap_masks(data: &[libc::__user_cap_data_struct; 2]) -> (u64, u64, u64) {
    (
        u64::from(data[0].effective) | (u64::from(data[1].effective) << 32),
        u64::from(data[0].permitted) | (u64::from(data[1].permitted) << 32),
        u64::from(data[0].inheritable) | (u64::from(data[1].inheritable) << 32),
    )
}

/// Verifies that kernel console `printk` remains silenced (`console_loglevel <= 1`),
/// `ignore_loglevel` is disabled (failing closed on any non-`NotFound` read error), and
/// `/proc/sys/kernel/sysrq` is `0`, CS `261100`'s read-only `1`, or a safe `0xb0` mask when present.
/// Called at boot and periodically in the PID-1 reaper loop so an x86 kernel oops calling
/// `console_verbose()` cannot write kernel state to `ttyS0`.
pub fn verify_console_silenced() -> Result<(), &'static str> {
    check_optional_knob(
        Path::new("/sys/module/printk/parameters/ignore_loglevel"),
        verify_ignore_loglevel_off,
        "ignore_loglevel_unreadable",
    )?;
    check_optional_knob(
        Path::new("/proc/sys/kernel/sysrq"),
        verify_sysrq_knob,
        "sysrq_unreadable",
    )?;
    let printk =
        std::fs::read_to_string("/proc/sys/kernel/printk").map_err(|_| "printk_unreadable")?;
    verify_console_loglevel(&printk)
}

/// Verifies `/proc/sys` and `/proc/sysrq-trigger` are mounted read-only in PID 1 as well as in
/// `vLLM`, ensuring CS `261100`'s stock `kernel.sysrq = 1` cannot be triggered or altered via procfs.
fn verify_sysrq_trigger_ro() -> Result<(), &'static str> {
    for path in ["/proc/sys", "/proc/sysrq-trigger"] {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err("sysrq_trigger_stat_failed"),
        }
        let path = cstr(path)?;
        // SAFETY: `path` ends in null, and a zeroed statvfs is valid for the call to fill in.
        let read_only = unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            libc::statvfs(path.as_ptr(), &mut st) == 0 && st.f_flag & libc::ST_RDONLY != 0
        };
        ensure(read_only, "sysrq_trigger_writable")?;
    }
    Ok(())
}

/// RT1-01: Verifies PID 1 received ONLY the expected baseline capabilities plus `CAP_SYSLOG`,
/// silences kernel `printk` output to `ttyS0` (`console_loglevel <= 1`), verifies the new level
/// from `/proc/sys/kernel/printk`, and permanently drops `CAP_SYSLOG` before parking any child.
fn silence_console_printk() -> Result<(), &'static str> {
    const SYSLOG_ACTION_CONSOLE_OFF: libc::c_int = 6;
    const SYSLOG_ACTION_CONSOLE_LEVEL: libc::c_int = 8;

    let (mut data, bounding) = read_caps_and_bounding()?;
    let (eff, perm, inh) = cap_masks(&data);
    check_pid1_caps(eff, perm, inh, bounding)?;

    // Set `console_loglevel = 1` (clearing any noisy `saved_console_loglevel`) and disable console printk.
    // SAFETY: `syslog(2)` actions 8 and 6 ignore the buffer pointer when null.
    let (set_lvl, off) = unsafe {
        (
            libc::syscall(
                libc::SYS_syslog,
                SYSLOG_ACTION_CONSOLE_LEVEL,
                std::ptr::null_mut::<libc::c_char>(),
                1 as libc::c_int,
            ),
            libc::syscall(
                libc::SYS_syslog,
                SYSLOG_ACTION_CONSOLE_OFF,
                std::ptr::null_mut::<libc::c_char>(),
                0 as libc::c_int,
            ),
        )
    };
    zero(set_lvl, "syslog_console_off_failed")?;
    zero(off, "syslog_console_off_failed")?;

    verify_console_silenced()?;

    // Permanently drop CAP_SYSLOG from all five capability sets (ambient, bounding, eff, perm, inh).
    // SAFETY: modifies only the calling thread's ambient and bounding capability sets.
    let (clr_amb, drop_b) = unsafe {
        (
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
                0,
                0,
                0,
            ),
            libc::prctl(libc::PR_CAPBSET_DROP, CAP_SYSLOG as libc::c_ulong, 0, 0, 0),
        )
    };
    zero(clr_amb, "cap_ambient_clear_failed")?;
    zero(drop_b, "cap_syslog_drop_failed")?;

    let clear_syslog = !(1u32 << (CAP_SYSLOG - 32));
    data[1].effective &= clear_syslog;
    data[1].permitted &= clear_syslog;
    data[1].inheritable &= clear_syslog;
    let header = libc::__user_cap_header_struct {
        version: CAPABILITY_VERSION,
        pid: 0,
    };
    // SAFETY: version 3 `capset` takes this header and two cap_data structs, which outlive it.
    let set = unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) };
    zero(set, "cap_syslog_drop_failed")?;

    let (after_data, after_bounding) = read_caps_and_bounding()?;
    let (aeff, aperm, ainh) = cap_masks(&after_data);
    verify_cap_syslog_dropped(aeff, aperm, ainh, after_bounding)?;
    // SAFETY: queries only the calling thread's ambient capability set.
    let amb = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_IS_SET as libc::c_ulong,
            CAP_SYSLOG as libc::c_ulong,
            0,
            0,
        )
    };
    zero(amb, "cap_syslog_remained")
}

pub fn harden_pid1() -> Result<(), &'static str> {
    assert_single_threaded()?;
    verify_no_swap()?;
    silence_console_printk()?;
    verify_sysrq_trigger_ro()?;
    check_optional_knob(
        Path::new("/proc/cmdline"),
        verify_cmdline_no_sysrq_always,
        "sysrq_unreadable",
    )?;
    // Linux ignores `RLIMIT_CORE = 0` when `/proc/sys/kernel/core_pattern` is piped (`|...`),
    // whereas `1` byte is smaller than any ELF core header and stops both file and piped dumps.
    let no_core = limit_cores_reporting(|bytes| {
        let limit = libc::rlimit {
            rlim_cur: bytes,
            rlim_max: bytes,
        };
        // SAFETY: changes a limit of the calling process only, and `limit` outlives the call.
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0 }
    });
    // SAFETY: both calls change settings of the calling process only.
    let undumpable = unsafe {
        libc::umask(0o077);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0)
    };
    // Best-effort zeroing of the coredump VMA filter alongside `PR_SET_DUMPABLE = 0`.
    let _ = std::fs::write("/proc/self/coredump_filter", "0");
    zero(undumpable, "prctl_dumpable_failed")?;
    let _set_one = no_core?;
    let core_pattern = match std::fs::read_to_string("/proc/sys/kernel/core_pattern") {
        Ok(raw) => Some(raw),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("core_pattern_unreadable"),
    };
    if let Some(ref pattern) = core_pattern {
        verify_core_pattern_not_piped(pattern)?;
    }
    check_optional_knob(
        Path::new("/proc/sys/fs/suid_dumpable"),
        |raw| verify_suid_dumpable_with_core_pattern(raw, core_pattern.as_deref()),
        "suid_dumpable_unreadable",
    )?;
    Ok(())
}

fn zero_caps_and_verify() -> Result<(), &'static str> {
    let header = libc::__user_cap_header_struct {
        version: CAPABILITY_VERSION,
        pid: 0,
    };
    let caps = |bits| libc::__user_cap_data_struct {
        effective: bits,
        permitted: bits,
        inheritable: bits,
    };
    let (none, mut left) = ([caps(0); 2], [caps(u32::MAX); 2]);
    // SAFETY: version 3 of both calls takes this header and two such structs, which outlive them.
    let (set, got) = unsafe {
        (
            libc::syscall(libc::SYS_capset, &header, none.as_ptr()),
            libc::syscall(libc::SYS_capget, &header, left.as_mut_ptr()),
        )
    };
    zero(set, "capset_failed")?;
    zero(got, "capget_failed")?;
    let gone = |c: &libc::__user_cap_data_struct| c.effective | c.permitted | c.inheritable == 0;
    ensure(left.iter().all(gone), "caps_remained")
}

/// Needs `CAP_SETPCAP`. A new user namespace fills the bounding set again, so it is emptied
/// both before `unshare` and before the final capability drop.
fn drop_bounding_set_verified() -> Result<(), &'static str> {
    for cap in 0..=63 {
        // SAFETY: prctl and errno act on the calling thread only.
        unsafe {
            let rc = libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
            // The set has 64 bits, and the kernel does not know every number yet.
            let dropped = rc == 0 || *libc::__errno_location() == libc::EINVAL;
            ensure(dropped, "capbset_drop_failed")?;
            let left = libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) > 0;
            ensure(!left, "capbset_remained")?;
        }
    }
    Ok(())
}

fn drop_privileges_verified(uid: u32, gid: u32) -> Result<(), &'static str> {
    drop_bounding_set_verified()?;
    // SAFETY: these calls change only this process, and `got` holds as many ids as is said.
    unsafe {
        zero(libc::setgroups(1, &gid), "setgroups_failed")?;
        let mut got = [0 as libc::gid_t; 16];
        let n = libc::getgroups(got.len() as _, got.as_mut_ptr());
        let only_own = n == 0 || (n == 1 && got[0] == gid);
        ensure(only_own, "groups_verify_failed")?;
        zero(libc::setresgid(gid, gid, gid), "setresuid_gid_failed")?;
        zero(libc::setresuid(uid, uid, uid), "setresuid_gid_failed")?;
    }
    zero_caps_and_verify()?;
    // SAFETY: sets a flag of the calling process only.
    let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    zero(no_new_privs, "no_new_privs_failed")
}

fn unshare_and_map(flags: libc::c_int, uid: u32, gid: u32) -> Result<(), &'static str> {
    // SAFETY: PID 1 checks `assert_single_threaded` before parking children, and the child spawns
    // no threads before `execve`; `unshare(CLONE_NEWUSER)` also rejects multi-threaded callers.
    let unshared = unsafe { libc::unshare(flags | libc::CLONE_NEWUSER) };
    zero(unshared, "unshare_failed")?;
    // SAFETY: sets a flag of the calling process only.
    let dumpable = |on: libc::c_ulong| unsafe { libc::prctl(libc::PR_SET_DUMPABLE, on, 0, 0, 0) };
    // The maps below can only be written while the process is dumpable; if this fails, they do.
    dumpable(1);
    let map = |file: &str, text: &str, code| {
        std::fs::write(format!("/proc/self/{file}"), text).map_err(|_| code)
    };
    let mapped = map("setgroups", "deny", "setgroups_map")
        .and_then(|()| map("uid_map", &format!("{uid} {uid} 1"), "uid_map"))
        .and_then(|()| map("gid_map", &format!("{gid} {gid} 1"), "gid_map"));
    zero(dumpable(0), "restore_undumpable_failed")?;
    mapped
}

fn mount_call(src: Option<&str>, dst: &str, flags: libc::c_ulong) -> Result<(), &'static str> {
    let (src, dst) = (src.map(cstr).transpose()?, cstr(dst)?);
    let (src, none) = (
        src.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
        std::ptr::null(),
    );
    // SAFETY: every pointer is null or a null-terminated string that outlives the call.
    let mounted = unsafe { libc::mount(src, dst.as_ptr(), none, flags, none.cast()) };
    zero(mounted, "mount_failed")
}

fn mount_tmpfs(dst: &str, options: &str) -> Result<(), &'static str> {
    let (dst, options, kind) = (cstr(dst)?, cstr(options)?, c"tmpfs".as_ptr());
    let flags = libc::MS_NOSUID | libc::MS_NODEV;
    // SAFETY: every pointer is a null-terminated string that outlives the call.
    let mounted = unsafe { libc::mount(kind, dst.as_ptr(), kind, flags, options.as_ptr().cast()) };
    zero(mounted, "mount_failed")
}

fn mount_setattr(dst: &str, attrs: u64, recursive: bool) -> Result<(), &'static str> {
    let dst = cstr(dst)?;
    let attr = libc::mount_attr {
        attr_set: attrs,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let flags = if recursive { libc::AT_RECURSIVE } else { 0 };
    // SAFETY: `dst` and `attr` outlive the call, and the size passed is that of `attr`.
    let set = unsafe {
        let (path, size) = (dst.as_ptr(), std::mem::size_of_val(&attr));
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            path,
            flags,
            &attr,
            size,
        )
    };
    zero(set, "mount_setattr_failed")
}

/// Makes `dst`, if needed, as what `src` can be mounted on: a folder or a file.
fn make_mount_point(src: &str, dst: &str) -> Result<(), &'static str> {
    if Path::new(src).is_dir() {
        std::fs::create_dir_all(dst).map_err(|_| "mkdir_bind")?;
    } else if let Some(par) = Path::new(dst).parent() {
        std::fs::create_dir_all(par).map_err(|_| "mkdir_bind_par")?;
        let _ = std::fs::File::create(dst);
    }
    Ok(())
}

/// Shows `src`, a folder or a file, at `dst`, which is made if needed.
fn bind_with_attrs(src: &str, dst: &str, attrs: u64, recursive: bool) -> Result<(), &'static str> {
    make_mount_point(src, dst)?;
    let flags = libc::MS_BIND | if recursive { libc::MS_REC } else { 0 };
    mount_call(Some(src), dst, flags)?;
    mount_setattr(dst, attrs, recursive)
}

fn pivot_into_root(new_root: &str) -> Result<(), &'static str> {
    let attrs = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;
    mount_setattr(new_root, attrs, false)?;
    let (new_root, here) = (cstr(new_root)?, c".".as_ptr());
    // SAFETY: every string ends in null. `pivot_root(".", ".")` stacks the old root on the new one,
    // and the detach takes it away.
    let pivoted = unsafe {
        libc::chdir(new_root.as_ptr()) == 0
            && libc::syscall(libc::SYS_pivot_root, here, here) == 0
            && libc::umount2(here, libc::MNT_DETACH) == 0
            && libc::chdir(c"/".as_ptr()) == 0
    };
    ensure(pivoted, "pivot_root_failed")
}

/// Points standard input and output at `/dev/null` and closes everything but the descriptors that
/// `spawn` placed: the program's two, and [`ERR_FD`], which closes itself when the program starts.
fn sanitize_fds() -> Result<(), &'static str> {
    // SAFETY: changes descriptors of this process only, and nothing here owns the closed ones.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        let placed = null >= 0 && (0..=2).all(|fd| libc::dup2(null, fd) == fd);
        ensure(placed, "devnull_failed")?;
        // `null` itself is one of these: it got the lowest free number.
        for fd in CONFIG_FD + 1..ERR_FD {
            libc::close(fd);
        }
        close_from(ERR_FD + 1)
    }
}

fn install_seccomp(prog: &[SockFilter]) -> Result<(), &'static str> {
    let fprog = libc::sock_fprog {
        len: u16::try_from(prog.len()).map_err(|_| "bpf_too_large")?,
        filter: prog.as_ptr().cast_mut().cast(),
    };
    let (mode, all_threads) = (
        libc::SECCOMP_SET_MODE_FILTER,
        libc::SECCOMP_FILTER_FLAG_TSYNC,
    );
    // SAFETY: `fprog` points at `prog`, whose layout is that of `sock_filter`. Both outlive the
    // call, which only reads them, and the kernel checks the program.
    let installed = unsafe {
        libc::syscall(libc::SYS_seccomp, mode, all_threads as libc::c_uint, &fprog) == 0
            && libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1
            && libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) == 2
    };
    ensure(installed, "seccomp_failed")
}

fn verify_d703_ro_masks() -> Result<(), &'static str> {
    for path in D703_RO_SYSTEM_PATHS {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err("d703_stat_failed"),
        }
        let path = cstr(path)?;
        // SAFETY: `path` ends in null, and a zeroed statvfs is valid for the call to fill in.
        let read_only = unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            libc::statvfs(path.as_ptr(), &mut st) == 0 && st.f_flag & libc::ST_RDONLY != 0
        };
        ensure(read_only, "d703_system_path_writable")?;
    }
    Ok(())
}

/// Triton and PyTorch compile shared objects under `/tmp` and `dlopen` them, so `/tmp` must not
/// carry `noexec` (unlike Confidential Space `tee-mount` tmpfs).
fn verify_tmp_exec() -> Result<(), &'static str> {
    // SAFETY: `"/tmp"` is null-terminated, and a zeroed statvfs is valid for the call to fill in.
    let flags = unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        zero(
            libc::statvfs(c"/tmp".as_ptr(), &mut st),
            "tmp_statvfs_failed",
        )?;
        st.f_flag
    };
    ensure(flags & libc::ST_NOEXEC == 0, "tmp_noexec")
}

/// Proves that the filter is on: neither `socket` nor `socketpair` to the host may succeed.
fn door_check_no_vsock() -> Result<(), &'static str> {
    // SAFETY: a new descriptor, if there is one, is closed at once. errno is this thread's own.
    let (fd, errno) = unsafe {
        *libc::__errno_location() = 0;
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0);
        let errno = *libc::__errno_location();
        if fd >= 0 {
            libc::close(fd);
        }
        (fd, errno)
    };
    ensure(fd < 0, "vsock_allowed")?;
    ensure(errno == libc::EPERM, "vsock_wrong_errno")?;

    // SAFETY: `fds` is a valid 2-element buffer; any opened descriptors are closed immediately.
    let (rc, pair_errno) = unsafe {
        let mut fds: [libc::c_int; 2] = [-1; 2];
        *libc::__errno_location() = 0;
        let rc = libc::socketpair(libc::AF_VSOCK, libc::SOCK_STREAM, 0, fds.as_mut_ptr());
        let errno = *libc::__errno_location();
        if rc == 0 {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        (rc, errno)
    };
    ensure(rc < 0, "vsock_socketpair_allowed")?;
    ensure(pair_errno == libc::EPERM, "vsock_socketpair_wrong_errno")
}

/// Brings up the loopback device of a new network namespace, which starts switched off.
fn raise_loopback() -> Result<(), &'static str> {
    // SAFETY: a zeroed ifreq is valid, holds the short name `lo`, and outlives both calls.
    let raised = unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        ensure(fd >= 0, "lo_sock")?;
        let mut ifr: libc::ifreq = std::mem::zeroed();
        ifr.ifr_name[0] = b'l' as _;
        ifr.ifr_name[1] = b'o' as _;
        let read = libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr);
        ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        let written = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &mut ifr);
        libc::close(fd);
        read == 0 && written == 0
    };
    ensure(raised, "lo_up")
}

/// What vLLM needs beyond its own folders: loopback, shared memory, an executable private `/tmp`
/// (Confidential Space `tee-mount` tmpfs is `noexec`, which blocks Triton/PyTorch JIT `.so` loads),
/// `/proc`, `/sys` and the GPUs.
fn add_gpu_server_mounts(h: &str) -> Result<(), &'static str> {
    raise_loopback()?;
    let tmp = format!("{h}/tmp");
    std::fs::create_dir_all(&tmp).map_err(|_| "mkdir_tmp")?;
    mount_tmpfs(&tmp, "mode=0700")?;
    let shm = format!("{h}/dev/shm");
    std::fs::create_dir_all(&shm).map_err(|_| "mkdir_shm")?;
    mount_tmpfs(&shm, "mode=1777")?;
    // `libcuda` writes under `/proc` while it starts, so only the paths of D-703 are read-only.
    let attrs = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;
    bind_with_attrs("/proc", &format!("{h}/proc"), attrs, true)?;
    bind_with_attrs("/sys", &format!("{h}/sys"), attrs | MOUNT_ATTR_RDONLY, true)?;
    let listed = std::fs::read_dir("/dev").map_err(|_| "dev_unreadable")?;
    let names = listed
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok());
    let gpus = names.filter(|name| is_gpu_device(name));
    let gpus = gpus.map(|name| format!("/dev/{name}"));
    // As in `server_jail.py`: with the mounts below `/dev/nvidia-caps`, and with the attributes that the
    // container gave each device, which a user namespace may not be allowed to change.
    for dev in gpus.chain(VLLM_DEVS.iter().map(|dev| dev.to_string())) {
        let dst = format!("{h}{dev}");
        make_mount_point(&dev, &dst)?;
        let mounted = mount_call(Some(&dev), &dst, libc::MS_BIND | libc::MS_REC);
        mounted.map_err(|_| "mount_device_failed")?;
    }
    Ok(())
}

/// Bounds the threads of the program's user, so that it cannot use up those of the whole VM. Set
/// before the user namespace is made, which then holds the same limit for whatever is inside it.
fn limit_threads(most: u64) -> Result<(), &'static str> {
    let limit = libc::rlimit {
        rlim_cur: most,
        rlim_max: most,
    };
    // SAFETY: changes a limit of the calling process only, and `limit` outlives the call.
    let limited = unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &limit) };
    zero(limited, "rlimit_nproc_failed")
}

/// Enters the sandbox. `root_holder` is an existing folder that the new root is built on.
pub fn enter(profile: &SandboxProfile, root_holder: &Path) -> Result<(), &'static str> {
    profile.validate()?;
    limit_threads(profile.max_threads())?;
    drop_privileges_verified(profile.uid(), profile.gid())?;
    // No program shares PID 1's network: each has one of its own, with nothing but its own loopback.
    let mut ns = libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWNET;
    if profile.needs_new_pidns() {
        ns |= libc::CLONE_NEWPID;
    }
    unshare_and_map(ns, profile.uid(), profile.gid())?;
    mount_call(None, "/", libc::MS_REC | libc::MS_PRIVATE)?;
    let h = root_holder.to_str().ok_or("bad_holder")?;
    mount_tmpfs(h, "size=4m,mode=755")?;

    if profile.kind == ProfileKind::VllmServer {
        add_gpu_server_mounts(h)?;
    }
    for path in &profile.read_only {
        let path = path.to_str().ok_or("bad_ro")?;
        let nodev = if path == "/dev/null" {
            0
        } else {
            MOUNT_ATTR_NODEV
        };
        let attrs = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | nodev;
        bind_with_attrs(path, &format!("{h}{path}"), attrs, true)?;
    }
    for rw in &profile.rw_mounts {
        let src = rw.src.to_str().ok_or("bad_rw_src")?;
        let dst = rw.dst.to_str().ok_or("bad_rw_dst")?;
        let noexec = if rw.noexec { MOUNT_ATTR_NOEXEC } else { 0 };
        let attrs = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | noexec;
        bind_with_attrs(src, &format!("{h}{dst}"), attrs, false)?;
    }
    for name in &profile.usr_links {
        let made = std::os::unix::fs::symlink(format!("usr/{name}"), format!("{h}/{name}"));
        made.map_err(|_| "usr_link")?;
    }
    pivot_into_root(h)?;
    if profile.kind == ProfileKind::VllmServer {
        verify_d703_ro_masks()?;
        verify_tmp_exec()?;
        // vLLM and its libraries write to the folder they start in, and `/` is read-only.
        std::env::set_current_dir("/tmp").map_err(|_| "chdir_tmp_failed")?;
    }
    // All of this comes before the fork below: the process that then waits outside the new PID
    // namespace is as confined as the program itself.
    sanitize_fds()?;
    drop_bounding_set_verified()?;
    zero_caps_and_verify()?;
    // `box_stub.py` installs the box's own filter: the interpreter needs more calls to start.
    if profile.kind == ProfileKind::VllmServer {
        install_seccomp(&build_server_filter()?)?;
        door_check_no_vsock()?;
    }
    if profile.needs_new_pidns() {
        become_first_process()?;
    }
    Ok(())
}

/// Forks into the new PID namespace, whose first process the child becomes. The outer process waits
/// for it and ends with the same exit code or terminating signal.
fn become_first_process() -> Result<(), &'static str> {
    let (mut inner, mut outer) = UnixStream::pair().map_err(|_| "pidns_pair")?;
    let mut byte = [0];
    // SAFETY: PID 1 checks `assert_single_threaded` before parking children, and this child spawns
    // no threads before `execve`.
    let pid = unsafe { libc::fork() };
    ensure(pid >= 0, "pidns_fork_failed")?;
    if pid > 0 {
        drop(inner);
        let answered = outer.read_exact(&mut byte);
        // If either step failed, the inner process has already given up and is only waited for.
        let _ = answered.and_then(|()| outer.write_all(&byte));
        let mut status = 0;
        // SAFETY: only waits for this process's own child from here on, then ends without exit
        // handlers. A copy of the program's descriptors would hide that the program closed them.
        unsafe {
            let _ = close_from(PEER_FD);
            let waited = libc::waitpid(pid, &mut status, 0) == pid;
            if waited && libc::WIFEXITED(status) {
                libc::_exit(libc::WEXITSTATUS(status));
            }
            if waited && libc::WIFSIGNALED(status) {
                let sig = libc::WTERMSIG(status);
                if sig != libc::SIGKILL && sig != libc::SIGSTOP {
                    libc::signal(sig, libc::SIG_DFL);
                    let mut set: libc::sigset_t = std::mem::zeroed();
                    libc::sigemptyset(&mut set);
                    libc::sigaddset(&mut set, sig);
                    libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
                }
                libc::raise(sig);
            }
            libc::_exit(128);
        }
    }
    drop(outer);
    // A deadline kills the outer process, and the namespace must end with it. An answer after the
    // prctl proves that the outer process was still there to be watched.
    // SAFETY: sets a flag of the calling process only.
    let watched = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
    zero(watched, "pdeathsig_failed")?;
    let asked = inner.write_all(&[1]);
    let answered = asked.and_then(|()| inner.read_exact(&mut byte));
    answered.map_err(|_| "outer_process_gone")
}
