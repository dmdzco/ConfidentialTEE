//! What each program's sandbox allows: its system calls, its devices and the folders it sees. The
//! box's filter is that of `jail.py` without two calls, see [`BOX_ALLOWED_SYSCALLS`]. The model
//! server's filter began as that of `server_jail.py` and is stricter, see
//! [`SERVER_REFUSED_SYSCALLS`] and [`SOCKET_FAMILIES`].
//! `sandbox` applies it on Linux.
#![forbid(unsafe_code)]

use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::ensure;

pub const UID_VLLM: u32 = 10002;
pub const UID_BOX: u32 = 10010;
pub const GID_VLLM_SOCK: u32 = 10102;

/// Linux `CAP_SYSLOG` capability number (`<linux/capability.h>`).
pub const CAP_SYSLOG: u32 = 34;
pub const CAP_SYSLOG_BIT: u64 = 1u64 << CAP_SYSLOG;

/// The exact 14 default containerd Linux capabilities plus `CAP_SYSLOG` (34).
/// `Dockerfile.kernel` sets `tee.launch_policy.allow_capabilities="true"` solely so the
/// Confidential Space launcher can pass `CAP_SYSLOG` to silence kernel `printk` on `ttyS0`
/// (`RT1-01`). PID 1 refuses to boot if any capability outside this mask is present, and
/// immediately drops `CAP_SYSLOG` after verifying `/proc/sys/kernel/printk` is silenced.
pub const PID1_ALLOWED_CAPS: u64 = (1 << 0) // CAP_CHOWN
    | (1 << 1) // CAP_DAC_OVERRIDE
    | (1 << 3) // CAP_FOWNER
    | (1 << 4) // CAP_FSETID
    | (1 << 5) // CAP_KILL
    | (1 << 6) // CAP_SETGID
    | (1 << 7) // CAP_SETUID
    | (1 << 8) // CAP_SETPCAP
    | (1 << 10) // CAP_NET_BIND_SERVICE
    | (1 << 13) // CAP_NET_RAW
    | (1 << 18) // CAP_SYS_CHROOT
    | (1 << 27) // CAP_MKNOD
    | (1 << 29) // CAP_AUDIT_WRITE
    | (1 << 31) // CAP_SETFCAP
    | CAP_SYSLOG_BIT;

/// Verifies PID 1's startup capability sets before silencing kernel console `printk`.
/// Refuses any capability outside `PID1_ALLOWED_CAPS` (e.g. `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`,
/// `CAP_SYS_MODULE`, `CAP_NET_ADMIN`, `CAP_BPF`) and requires `CAP_SYSLOG` to be effective.
pub fn check_pid1_caps(
    effective: u64,
    permitted: u64,
    inheritable: u64,
    bounding: u64,
) -> Result<(), &'static str> {
    let any = effective | permitted | inheritable | bounding;
    ensure(any & !PID1_ALLOWED_CAPS == 0, "unexpected_capabilities")?;
    ensure(effective & CAP_SYSLOG_BIT != 0, "missing_cap_syslog")
}

/// Parses `/proc/sys/kernel/printk` and verifies field 0 (`console_loglevel`) is `<= 1`
/// (`KERN_EMERG` only), suppressing `NVRM:` (`KERN_ERR`), OOM (`KERN_ERR`), coredump
/// (`KERN_WARNING`), audit (`KERN_NOTICE`), and `segfault at` (`KERN_INFO`) from `ttyS0`.
pub fn verify_console_loglevel(proc_printk: &str) -> Result<(), &'static str> {
    let level = proc_printk
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or("printk_unreadable")?;
    ensure(level <= 1, "console_printk_active")
}

/// Refuses `/sys/module/printk/parameters/ignore_loglevel` unless explicitly disabled
/// (`N`/`0`/`false`), failing closed on enabled (`Y`/`1`/`true`) or unparseable values that could
/// bypass `console_loglevel <= 1` and force kernel `printk` lines onto `ttyS0`.
pub fn verify_ignore_loglevel_off(raw: &str) -> Result<(), &'static str> {
    let v = raw.trim();
    let enabled = v.eq_ignore_ascii_case("y") || v == "1" || v.eq_ignore_ascii_case("true");
    ensure(!enabled, "ignore_loglevel_set")?;
    let disabled = v.eq_ignore_ascii_case("n") || v == "0" || v.eq_ignore_ascii_case("false");
    ensure(disabled, "ignore_loglevel_unreadable")
}

/// Validates `/proc/sys/kernel/sysrq`. Confidential Space `261100` boots with read-only
/// `/proc/sys/kernel/sysrq = 1` (empirically confirmed via `tcb-probe-f112f5`), and PID 1
/// intentionally lacks `CAP_SYS_ADMIN` to change it. Accepts `0`, stock `1`, and restricted
/// safe bitmasks (`(mask & !0xb0) == 0`, e.g. `176`), while failing closed on unexpected masks
/// or unparseable values. `/proc/sys` and `/proc/sysrq-trigger` are verified `ST_RDONLY` in
/// PID 1 and `vLLM` (and absent in `box`), `console_loglevel <= 1` and `ignore_loglevel = N`
/// stay enforced every 100 ms, and GCE sets `serial-port-enable=FALSE` to disable serial input.
pub fn verify_sysrq_knob(raw: &str) -> Result<(), &'static str> {
    let mask = raw.trim().parse::<u32>().map_err(|_| "sysrq_unreadable")?;
    ensure(
        mask == 0 || mask == 1 || (mask & !0xb0) == 0,
        "sysrq_enabled",
    )
}

/// Validates `/proc/cmdline` does not contain any `sysrq_always_enabled` token regardless of
/// quoting, `-`/`_` normalization, case, suffix, or assigned value.
pub fn verify_cmdline_no_sysrq_always(raw: &str) -> Result<(), &'static str> {
    const FLAG: &str = "SYSRQ_ALWAYS_ENABLED";
    for tok in raw.split_whitespace() {
        let tok = tok.trim_matches('"');
        let key = tok.split_once('=').map_or(tok, |(k, _)| k);
        let norm: String = key
            .bytes()
            .map(|b| {
                char::from(match b {
                    b'-' => b'_',
                    _ => b.to_ascii_uppercase(),
                })
            })
            .collect();
        if norm.starts_with(FLAG) {
            return Err("sysrq_cmdline_enabled");
        }
    }
    Ok(())
}

/// Validates `/proc/sys/kernel/core_pattern` is not piped to a handler. Confidential Space `261100`
/// ships `|/bin/false` (an intentional core-discard pipe), which is allowed; every other pipe fails closed.
pub fn verify_core_pattern_not_piped(raw: &str) -> Result<(), &'static str> {
    let trimmed = raw.trim();
    ensure(
        trimmed == "|/bin/false" || !trimmed.starts_with('|'),
        "core_pattern_piped",
    )
}

/// Validates `/proc/sys/fs/suid_dumpable` is `0`, or CS `261100`'s `2` (`suidsafe`) strictly when
/// `/proc/sys/kernel/core_pattern` is the exact discard pipe `|/bin/false`.
pub fn verify_suid_dumpable_with_core_pattern(
    raw: &str,
    core_pattern: Option<&str>,
) -> Result<(), &'static str> {
    match raw.trim() {
        "0" => Ok(()),
        "2" if core_pattern.map(str::trim) == Some("|/bin/false") => Ok(()),
        _ => Err("suid_dumpable_enabled"),
    }
}

/// Validates `/proc/sys/fs/suid_dumpable` is strictly `0`.
pub fn verify_suid_dumpable_zero(raw: &str) -> Result<(), &'static str> {
    verify_suid_dumpable_with_core_pattern(raw, None)
}

/// Reads an optional sysfs/procfs knob: `NotFound` is permitted when the kernel omits the knob,
/// while any other I/O error fails closed with `unreadable_code`.
pub fn check_optional_knob(
    path: &Path,
    check: impl FnOnce(&str) -> Result<(), &'static str>,
    unreadable_code: &'static str,
) -> Result<(), &'static str> {
    match std::fs::read_to_string(path) {
        Ok(raw) => check(&raw),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(unreadable_code),
    }
}

/// Verifies `CAP_SYSLOG` has been permanently cleared from all four capability sets.
pub fn verify_cap_syslog_dropped(
    effective: u64,
    permitted: u64,
    inheritable: u64,
    bounding: u64,
) -> Result<(), &'static str> {
    let any = effective | permitted | inheritable | bounding;
    ensure(any & CAP_SYSLOG_BIT == 0, "cap_syslog_remained")
}

/// System paths that must be read-only wherever `/proc` or `/sys` is visible (D-703).
pub const D703_RO_SYSTEM_PATHS: &[&str] = &[
    "/sys",
    "/proc/sys",
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sysrq-trigger",
];

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const LD: u16 = 0x20;
const JEQ: u16 = 0x15;
const JSET: u16 = 0x45;
const RET: u16 = 0x06;
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_BIT: u32 = 0x4000_0000;
const RET_KILL: u32 = 0x8000_0000;
const RET_ALLOW: u32 = 0x7FFF_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const LINUX_EPERM: u32 = 1;
const LINUX_ENOTTY: u32 = 25;
const LINUX_ENOSYS: u32 = 38;
const CLONE_THREAD: u32 = 0x0001_0000;
const CLONE_NEW_ANY: u32 = 0x7E02_0000 | 0x0000_0080;

/// The 111 x86-64 calls that the box may make with any argument: `jail.py:ALLOWED` in its order,
/// without `fadvise64`. That call drops a file's pages from memory or loads them, and how long a read
/// of a file takes then tells whoever else can read the file which of the two it was.
pub const BOX_ALLOWED_SYSCALLS: &[u32] = &[
    0, 1, 3, 8, 17, 18, 19, 20, 295, 296, 2, 257, 4, 5, 6, 262, 332, 21, 269, 439, 89, 267, 217,
    79, 80, 95, 83, 258, 84, 87, 263, 82, 264, 316, 76, 77, 285, 74, 75, 91, 326, 40, 32, 33, 292,
    22, 293, 7, 271, 23, 270, 291, 233, 232, 281, 290, 9, 11, 25, 10, 28, 12, 324, 202, 273, 334,
    218, 45, 47, 48, 55, 51, 52, 35, 230, 228, 229, 96, 201, 318, 309, 24, 204, 143, 145, 146, 147,
    39, 110, 186, 102, 107, 104, 108, 115, 111, 118, 120, 63, 97, 98, 100, 13, 14, 15, 131, 219,
    60, 231, 90, 268,
];

/// What `server_jail.py:_REFUSED` holds, plus five kernel-escape and kernel-log calls (`syslog`,
/// `seccomp`, `userfaultfd`, `kcmp`, `process_madvise`). Covert-channel syscalls that break vLLM,
/// Python `multiprocessing`, `filelock` or PyTorch on live H100 (`statfs`/`fstatfs`, `flock`,
/// `sched_setaffinity`, `pidfd_open`, `inotify_*`/`fanotify_*`/`mincore`) are NOT refused on vLLM
/// because Design C has no untrusted network process beside it (vLLM runs in `CLONE_NEWNET` and is
/// killed before sealing/upload); the box's strict allowlist still refuses all of them.
pub const SERVER_REFUSED_SYSCALLS: &[u32] = &[
    272, 308, 165, 166, 155, 161, 442, 428, 429, 430, 431, 432, 433, 101, 310, 311, 438, 321, 298,
    304, 248, 249, 250, 175, 313, 246, 320, 103, 317, 323, 312, 440, 154, 303, 278, 447, 448, 457,
    458, 467,
];
/// `prctl(2)` options refused inside `vLLM` to prevent `comm` injection, re-enabling core dumps,
/// or tampering with seccomp/ptrace policy.
const SERVER_REFUSED_PRCTL: &[u32] = &[
    4,           // PR_SET_DUMPABLE
    15,          // PR_SET_NAME
    22,          // PR_SET_SECCOMP
    0x5961_6D61, // PR_SET_PTRACER
];
/// Calls that answer as if this kernel did not have them (`io_uring_*`, `clone3`), which hide
/// their arguments from a filter and have standard fallbacks.
pub const SERVER_ABSENT_SYSCALLS: &[u32] = &[425, 426, 427, 435];

const FCNTL_ALLOWED: &[u32] = &[0, 1, 2, 3, 4, 5, 6, 7, 1030, 1032];
const IOCTL_ALLOWED: &[u32] = &[0x5401, 0x5413, 0x5421, 0x541B, 0x5450, 0x5451];
/// As in `jail.py`, without `PR_SET_NAME` (15): a thread's name can be read from outside the box.
const PRCTL_ALLOWED: &[u32] = &[3, 16, 21, 23, 39, 0x5356_4D41];
/// Unix, IPv4 and IPv6. Netlink is allowed for routes only, which `getaddrinfo` asks about; its other
/// protocols list every process's sockets, or talk to parts of the kernel that no program here needs.
const SOCKET_FAMILIES: &[u32] = &[1, 2, 10];
const AF_NETLINK: u32 = 16;
const NETLINK_ROUTE: u32 = 0;

fn ins(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
    SockFilter { code, jt, jf, k }
}
fn ret_allow() -> SockFilter {
    ins(RET, 0, 0, RET_ALLOW)
}
fn ret_errno(e: u32) -> SockFilter {
    ins(RET, 0, 0, RET_ERRNO | e)
}
fn one_of(arg: u32, vals: &[u32], refusal: SockFilter) -> Vec<SockFilter> {
    let mut b = vec![ins(LD, 0, 0, 16 + 8 * arg)];
    for &v in vals {
        b.push(ins(JEQ, 0, 1, v));
        b.push(ret_allow());
    }
    b.push(refusal);
    b
}
fn null_ptrs(args: &[u32]) -> Vec<SockFilter> {
    let mut b = Vec::new();
    for &a in args {
        for off in [16 + 8 * a, 20 + 8 * a] {
            b.push(ins(LD, 0, 0, off));
            b.push(ins(JEQ, 1, 0, 0));
            b.push(ret_errno(LINUX_EPERM));
        }
    }
    b
}
fn preamble() -> Vec<SockFilter> {
    vec![
        ins(LD, 0, 0, 4),
        ins(JEQ, 1, 0, AUDIT_ARCH_X86_64),
        ins(RET, 0, 0, RET_KILL),
        ins(LD, 0, 0, 0),
        ins(JSET, 0, 1, X32_BIT),
        ins(RET, 0, 0, RET_KILL),
    ]
}

/// Compiles the box's allowlist: `jail.py:build_filter(own_pid)` but for the two calls named above.
pub fn build_box_filter(own_pid: u32) -> Result<Vec<SockFilter>, &'static str> {
    let eperm = ret_errno(LINUX_EPERM);
    let mut prog = preamble();
    for &nr in BOX_ALLOWED_SYSCALLS {
        prog.push(ins(JEQ, 0, 1, nr));
        prog.push(ret_allow());
    }
    let mut prl = null_ptrs(&[2]);
    prl.extend(one_of(0, &[0, own_pid], eperm));
    let mut snd = null_ptrs(&[4, 5]);
    snd.push(ret_allow());
    let ruled = [
        (
            56,
            vec![
                ins(LD, 0, 0, 16),
                ins(JSET, 0, 1, CLONE_NEW_ANY),
                eperm,
                ins(JSET, 0, 1, CLONE_THREAD),
                ret_allow(),
                eperm,
            ],
        ),
        (435, vec![ret_errno(LINUX_ENOSYS)]),
        (72, one_of(1, FCNTL_ALLOWED, eperm)),
        (16, one_of(1, IOCTL_ALLOWED, ret_errno(LINUX_ENOTTY))),
        (157, one_of(0, PRCTL_ALLOWED, eperm)),
        (302, prl),
        (44, snd),
        (234, one_of(0, &[own_pid], eperm)),
    ];
    finish_filter(prog, ruled, eperm)
}

/// Appends each call's own rules, then what happens to every call that no rule decided.
fn finish_filter<const N: usize>(
    mut prog: Vec<SockFilter>,
    ruled: [(u32, Vec<SockFilter>); N],
    otherwise: SockFilter,
) -> Result<Vec<SockFilter>, &'static str> {
    for (nr, rules) in ruled {
        let skip = u8::try_from(rules.len()).map_err(|_| "bpf_jump")?;
        prog.push(ins(JEQ, 0, skip, nr));
        prog.extend(rules);
    }
    prog.push(otherwise);
    ensure(prog.len() <= 4096, "bpf_too_large").map(|()| prog)
}

/// Compiles the denylist for vLLM.
pub fn build_server_filter() -> Result<Vec<SockFilter>, &'static str> {
    let eperm = ret_errno(LINUX_EPERM);
    let mut prog = preamble();
    for &nr in SERVER_REFUSED_SYSCALLS {
        prog.push(ins(JEQ, 0, 1, nr));
        prog.push(eperm);
    }
    for &nr in SERVER_ABSENT_SYSCALLS {
        prog.push(ins(JEQ, 0, 1, nr));
        prog.push(ret_errno(LINUX_ENOSYS));
    }
    let clone_blk = vec![
        ins(LD, 0, 0, 16),
        ins(JSET, 0, 1, CLONE_NEW_ANY & !0xFF),
        eperm,
        ret_allow(),
    ];
    // For netlink the refusal is skipped, and the protocol decides.
    let mut socket = one_of(0, SOCKET_FAMILIES, ins(JEQ, 1, 0, AF_NETLINK));
    socket.push(eperm);
    socket.extend(one_of(2, &[NETLINK_ROUTE], eperm));
    // Restrict socketpair(2) strictly to AF_UNIX (1), refusing AF_VSOCK / AF_INET / AF_NETLINK.
    let socketpair = one_of(0, &[1], eperm);
    let mut prctl = vec![ins(LD, 0, 0, 16)];
    for &op in SERVER_REFUSED_PRCTL {
        prctl.push(ins(JEQ, 0, 1, op));
        prctl.push(eperm);
    }
    prctl.push(ret_allow());
    let ruled = [
        (56, clone_blk),
        (41, socket),
        (53, socketpair),
        (157, prctl),
    ];
    finish_filter(prog, ruled, ret_allow())
}

pub fn encode_bpf_bytes(prog: &[SockFilter]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prog.len() * 8);
    for f in prog {
        out.extend_from_slice(&f.code.to_le_bytes());
        out.push(f.jt);
        out.push(f.jf);
        out.extend_from_slice(&f.k.to_le_bytes());
    }
    out
}

/// Whether the model server gets `/dev/<name>`: the GPUs themselves, the three devices and the one
/// folder that CUDA opens. Others, such as `nvidia-modeset`, drive displays and are only more kernel
/// code to attack.
pub fn is_gpu_device(name: &str) -> bool {
    let numbered = |rest: &str| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    let known = ["nvidiactl", "nvidia-uvm", "nvidia-uvm-tools", "nvidia-caps"];
    known.contains(&name) || name.strip_prefix("nvidia").is_some_and(numbered)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileKind {
    Box,
    VllmServer,
}

/// A writable folder. The program sees `src` at `dst`.
#[derive(Debug, Clone)]
pub struct RwMount {
    pub src: PathBuf,
    pub dst: PathBuf,
    pub noexec: bool,
}

#[derive(Debug, Clone)]
pub struct SandboxProfile {
    pub kind: ProfileKind,
    pub read_only: Vec<PathBuf>,
    pub rw_mounts: Vec<RwMount>,
    /// Folder names such as `lib64` to recreate as links to the same folder under `/usr`.
    pub usr_links: Vec<String>,
}

impl SandboxProfile {
    /// Starts from the system folders `names` under `root`, which is `/` outside tests. On an image
    /// with a merged `/usr`, folders such as `/lib64` are links; mounting one would follow it, so it
    /// is made again inside the sandbox. Folders the image does not have are left out.
    pub fn new(kind: ProfileKind, root: &Path, names: &[&str]) -> Result<Self, &'static str> {
        let mut profile = Self {
            kind,
            read_only: vec![],
            rw_mounts: vec![],
            usr_links: vec![],
        };
        for name in names {
            let path = root.join(name);
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => profile.read_only.push(path),
                Ok(m) if m.is_symlink() => {
                    let target = std::fs::read_link(&path).map_err(|_| "system_link")?;
                    let merged = Path::new("usr").join(name);
                    let ok = target == merged || target == Path::new("/").join(&merged);
                    ensure(ok, "system_link_outside_usr")?;
                    profile.usr_links.push(name.to_string());
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                _ => return Err("system_path_unusable"),
            }
        }
        Ok(profile)
    }

    pub fn uid(&self) -> u32 {
        match self.kind {
            ProfileKind::Box => UID_BOX,
            ProfileKind::VllmServer => UID_VLLM,
        }
    }

    pub fn gid(&self) -> u32 {
        match self.kind {
            ProfileKind::VllmServer => GID_VLLM_SOCK,
            _ => self.uid(),
        }
    }

    /// How many threads all processes of the program may have together. A build of ten years has three
    /// waves of 96 threads at once.
    pub fn max_threads(&self) -> u64 {
        match self.kind {
            ProfileKind::Box => 1024,
            ProfileKind::VllmServer => 2048,
        }
    }

    pub fn needs_new_pidns(&self) -> bool {
        self.kind != ProfileKind::VllmServer
    }

    /// `_check_spec` of `jail.py`, stricter: every source must exist and be its own real path (no
    /// symlink anywhere on the way), outside the system folders, and no read-only source may
    /// contain a read-write one or the reverse. The mounts happen after the program's user is set,
    /// so that user must be able to walk to every source.
    pub fn validate(&self) -> Result<(), &'static str> {
        let source = |path: &Path| {
            check_path(path)?;
            let real = std::fs::canonicalize(path).is_ok_and(|real| real == path);
            ensure(real, "sandbox_missing_or_symlink")?;
            self.check_reachable(path)
        };
        self.read_only.iter().try_for_each(|p| source(p))?;
        for rw in &self.rw_mounts {
            source(&rw.src)?;
            check_path(&rw.dst)?;
            ensure(rw.src.is_dir(), "sandbox_rw_not_dir")?;
            let overlaps = |r: &PathBuf| rw.src.starts_with(r) || r.starts_with(&rw.src);
            let apart = !self.read_only.iter().any(overlaps);
            ensure(apart, "sandbox_ro_rw_overlap")?;
        }
        Ok(())
    }

    fn check_reachable(&self, path: &Path) -> Result<(), &'static str> {
        let enterable = |dir: &Path| {
            std::fs::metadata(dir).is_ok_and(|m| {
                let own = m.uid() == self.uid() && m.mode() & 0o100 != 0;
                own || m.mode() & 0o001 != 0
            })
        };
        let ok = path.ancestors().skip(1).all(enterable);
        ensure(ok, "sandbox_parent_unreachable")
    }
}

/// Bounds PID 1's core dumps with `set`, which sets the soft and the hard limit to so many bytes and says
/// if it could. One byte is best, see `sandbox::harden_pid1`. A container that starts with a hard limit of
/// 0 may not raise it, and then that is what holds.
/// Sets `RLIMIT_CORE` to 1 byte (preferred: stops piped `core_pattern` dumps too), falling back to
/// 0 when the container hard limit prevents raising it. Returns `true` if 1 byte was set.
pub fn limit_cores_reporting(set: impl Fn(u64) -> bool) -> Result<bool, &'static str> {
    if set(1) {
        return Ok(true);
    }
    ensure(set(0), "rlimit_core_failed").map(|()| false)
}

pub fn limit_cores(set: impl Fn(u64) -> bool) -> Result<(), &'static str> {
    limit_cores_reporting(set).map(drop)
}

fn check_path(p: &Path) -> Result<(), &'static str> {
    let up = p.components().any(|c| matches!(c, Component::ParentDir));
    let plain = p.is_absolute() && p != Path::new("/") && !up;
    ensure(plain, "sandbox_bad_path")?;
    let system = ["/proc", "/sys", "/run", "/dev"];
    let forbidden = system.iter().any(|dir| p.starts_with(dir));
    let ok = !forbidden || p == Path::new("/dev/null");
    ensure(ok, "sandbox_system_path")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tl_tee_core::crypto::sha256_hex;

    #[test]
    fn the_filters_are_the_reviewed_bytes() {
        let box_prog = build_box_filter(4242).unwrap();
        assert_eq!(box_prog.len(), 323);
        assert_eq!(
            sha256_hex(&encode_bpf_bytes(&box_prog)),
            "984cc6bbe11443d0835f55d1618d2fce73ef47a726cd81a5e7bdf49be6212340"
        );
        let srv_prog = build_server_filter().unwrap();
        assert_eq!(srv_prog.len(), 130);
        assert_eq!(
            sha256_hex(&encode_bpf_bytes(&srv_prog)),
            "5ea7bdbd0e6f6435af6e5874d0423c47a8990aec7fa3262220a3a73ed48d3a71"
        );
    }

    /// What a filter decides for one call, worked out as the kernel does.
    fn decide(prog: &[SockFilter], nr: u32, args: [u64; 6]) -> u32 {
        let mut data = [
            &nr.to_le_bytes()[..],
            &AUDIT_ARCH_X86_64.to_le_bytes(),
            &[0; 8],
        ]
        .concat();
        data.extend(args.iter().flat_map(|arg| arg.to_le_bytes()));
        let (mut at, mut loaded) = (0, 0);
        loop {
            let SockFilter { code, jt, jf, k } = prog[at];
            let holds = match code {
                LD => {
                    let word = &data[k as usize..][..4];
                    loaded = u32::from_le_bytes(word.try_into().unwrap());
                    at += 1;
                    continue;
                }
                RET => return k,
                JEQ => loaded == k,
                JSET => loaded & k != 0,
                _ => panic!("instruction {code:#x}"),
            };
            at += 1 + usize::from(if holds { jt } else { jf });
        }
    }

    const EPERM: u32 = RET_ERRNO | LINUX_EPERM;
    const ENOSYS: u32 = RET_ERRNO | LINUX_ENOSYS;

    /// B-L1: with `NETLINK_SOCK_DIAG` a program could list the sockets of all the others.
    #[test]
    fn netlink_is_open_for_routes_only() {
        const SOCKET: u32 = 41;
        let prog = build_server_filter().unwrap();
        for kind in [2, 3, 3 | 0x8_0000] {
            let ask =
                |family, protocol| decide(&prog, SOCKET, [family, kind, protocol, u64::MAX, 0, 0]);
            assert_eq!(ask(16, 0), RET_ALLOW);
            for protocol in (1..=22).chain([u64::from(u32::MAX)]) {
                assert_eq!(ask(16, protocol), EPERM, "netlink {protocol}");
            }
            for family in [1, 2, 10] {
                for protocol in [0, 6, 17] {
                    assert_eq!(ask(family, protocol), RET_ALLOW, "family {family}");
                }
            }
            for family in [0, 3, 4, 9, 11, 15, 17, 38, 40, 44] {
                assert_eq!(ask(family, 0), EPERM, "family {family}");
            }
        }
        let boxed = build_box_filter(1).unwrap();
        assert_eq!(decide(&boxed, SOCKET, [16, 3, 0, 0, 0, 0]), EPERM);
    }

    #[test]
    fn server_socketpair_is_restricted_to_af_unix() {
        const SOCKETPAIR: u32 = 53;
        let server = build_server_filter().unwrap();
        let boxed = build_box_filter(1).unwrap();
        for kind in [1, 2, 1 | 0x8_0000] {
            assert_eq!(
                decide(&server, SOCKETPAIR, [1, kind, 0, 0, 0, 0]),
                RET_ALLOW,
                "AF_UNIX kind {kind}"
            );
            for family in [0, 2, 10, 16, 40, 44, u64::from(u32::MAX)] {
                assert_eq!(
                    decide(&server, SOCKETPAIR, [family, kind, 0, 0, 0, 0]),
                    EPERM,
                    "server socketpair family {family}"
                );
            }
            assert_eq!(
                decide(&boxed, SOCKETPAIR, [40, kind, 0, 0, 0, 0]),
                EPERM,
                "box socketpair AF_VSOCK"
            );
        }
    }

    /// B-L2: the box's strict allowlist refuses every shared-filesystem/memory/affinity inspection
    /// call (`ustat`/`statfs`/`fstatfs`, `inotify_*`, `fanotify_*`, `mincore`, `flock`, `sysinfo`,
    /// `pidfd_open`, `sched_setaffinity`). On vLLM (which has `CLONE_NEWNET` and is killed before
    /// sealing/upload under Design C), live H100 testing (`tcb-e2e-ae6c27`) confirmed vLLM/PyTorch/
    /// multiprocessing/filelock need `statfs`/`flock`/`sched_setaffinity`, so vLLM's filter stays
    /// focused on escape prevention (`SERVER_REFUSED_SYSCALLS`).
    #[test]
    fn the_box_cannot_inspect_shared_files_memory_or_affinity_while_vllm_keeps_runtime_calls() {
        let (server, boxed) = (build_server_filter().unwrap(), build_box_filter(1).unwrap());
        for (nr, name) in [
            (136, "ustat"),
            (137, "statfs"),
            (138, "fstatfs"),
            (253, "inotify_init"),
            (254, "inotify_add_watch"),
            (255, "inotify_rm_watch"),
            (294, "inotify_init1"),
            (300, "fanotify_init"),
            (301, "fanotify_mark"),
            (27, "mincore"),
            (73, "flock"),
            (99, "sysinfo"),
            (434, "pidfd_open"),
            (203, "sched_setaffinity"),
        ] {
            assert_eq!(decide(&boxed, nr, [0; 6]), EPERM, "box {name}");
            assert_eq!(decide(&boxed, nr, [u64::MAX; 6]), EPERM, "box {name}");
        }
        for (nr, name) in [
            (137, "statfs"),
            (138, "fstatfs"),
            (73, "flock"),
            (99, "sysinfo"),
            (203, "sched_setaffinity"),
        ] {
            assert_eq!(decide(&server, nr, [0; 6]), RET_ALLOW, "vllm {name}");
        }
        // `fstat` is allowed for both programs.
        assert_eq!(decide(&boxed, 5, [0; 6]), RET_ALLOW);
        assert_eq!(decide(&server, 5, [0; 6]), RET_ALLOW);
        for nr in SERVER_ABSENT_SYSCALLS {
            assert_eq!(decide(&server, *nr, [0; 6]), ENOSYS, "{nr}");
            assert!(!SERVER_REFUSED_SYSCALLS.contains(nr), "{nr}");
        }
    }

    /// BU-10: a container may hand down a hard limit that nobody in it can raise.
    #[test]
    fn a_core_limit_that_cannot_be_raised_is_kept_at_zero() {
        for (most, want) in [
            (Some(u64::MAX), (Ok(()), vec![1])),
            (Some(0), (Ok(()), vec![1, 0])),
            (None, (Err("rlimit_core_failed"), vec![1, 0])),
        ] {
            let tried = std::cell::RefCell::new(vec![]);
            let limited = limit_cores(|bytes| {
                tried.borrow_mut().push(bytes);
                most.is_some_and(|most| bytes <= most)
            });
            assert_eq!((limited, tried.into_inner()), want);
        }
    }

    /// RT1-02, RT1-03: a name or the state of the page cache is a message to whoever can look.
    #[test]
    fn the_box_cannot_name_a_thread_or_steer_the_page_cache() {
        let prog = build_box_filter(1).unwrap();
        for advice in 0..=5 {
            assert_eq!(decide(&prog, 221, [3, 0, 0, advice, 0, 0]), EPERM);
        }
        let prctl = |option| decide(&prog, 157, [option, 1, 0, 0, 0, 0]);
        assert_eq!(prctl(15), EPERM, "PR_SET_NAME");
        // PR_SET_DUMPABLE, PR_SET_SECCOMP, PR_SET_PTRACER.
        for option in [4, 22, 0x5961_6D61] {
            assert_eq!(prctl(option), EPERM, "{option}");
        }
        for option in PRCTL_ALLOWED {
            assert_eq!(prctl(u64::from(*option)), RET_ALLOW, "{option}");
        }
    }

    /// RT1-10. Escape-prevention and kernel-log calls refused for both programs.
    #[test]
    fn no_program_can_reach_the_kernels_log_or_another_process() {
        for prog in [build_box_filter(1), build_server_filter()].map(Result::unwrap) {
            for (nr, name) in [
                (103, "syslog"),
                (317, "seccomp"),
                (323, "userfaultfd"),
                (312, "kcmp"),
                (440, "process_madvise"),
            ] {
                assert_eq!(decide(&prog, nr, [0; 6]), EPERM, "{name}");
                assert_eq!(decide(&prog, nr, [u64::MAX; 6]), EPERM, "{name}");
            }
            // `sched_getaffinity`, which tells how many processors there are.
            assert_eq!(decide(&prog, 204, [0; 6]), RET_ALLOW);
        }
    }

    /// RT1-01: fail-closed PID-1 capability guard, `/proc/sys/kernel/printk` console-level check,
    /// and post-silence `CAP_SYSLOG` drop verification.
    #[test]
    fn pid1_caps_and_console_printk_guard_fail_closed() {
        let base = PID1_ALLOWED_CAPS & !CAP_SYSLOG_BIT;
        assert_eq!(
            check_pid1_caps(PID1_ALLOWED_CAPS, PID1_ALLOWED_CAPS, 0, PID1_ALLOWED_CAPS),
            Ok(())
        );
        assert_eq!(
            check_pid1_caps(CAP_SYSLOG_BIT, CAP_SYSLOG_BIT, 0, CAP_SYSLOG_BIT),
            Ok(())
        );
        // Missing CAP_SYSLOG must fail closed.
        assert_eq!(
            check_pid1_caps(base, base, 0, base),
            Err("missing_cap_syslog")
        );
        assert_eq!(
            check_pid1_caps(base, PID1_ALLOWED_CAPS, 0, PID1_ALLOWED_CAPS),
            Err("missing_cap_syslog")
        );
        // Any privileged capability outside the allowlist in ANY set must fail closed.
        for bad_cap in [2u32, 12, 14, 16, 17, 19, 21, 24, 38, 39, 40] {
            let bit = 1u64 << bad_cap;
            assert_eq!(
                check_pid1_caps(
                    PID1_ALLOWED_CAPS | bit,
                    PID1_ALLOWED_CAPS,
                    0,
                    PID1_ALLOWED_CAPS
                ),
                Err("unexpected_capabilities"),
                "eff {bad_cap}"
            );
            assert_eq!(
                check_pid1_caps(
                    PID1_ALLOWED_CAPS,
                    PID1_ALLOWED_CAPS | bit,
                    0,
                    PID1_ALLOWED_CAPS
                ),
                Err("unexpected_capabilities"),
                "perm {bad_cap}"
            );
            assert_eq!(
                check_pid1_caps(PID1_ALLOWED_CAPS, PID1_ALLOWED_CAPS, bit, PID1_ALLOWED_CAPS),
                Err("unexpected_capabilities"),
                "inh {bad_cap}"
            );
            assert_eq!(
                check_pid1_caps(
                    PID1_ALLOWED_CAPS,
                    PID1_ALLOWED_CAPS,
                    0,
                    PID1_ALLOWED_CAPS | bit
                ),
                Err("unexpected_capabilities"),
                "bnd {bad_cap}"
            );
        }
        // Console loglevel verification.
        assert_eq!(verify_console_loglevel("1\t4\t1\t7\n"), Ok(()));
        assert_eq!(verify_console_loglevel("0 4 1 7\n"), Ok(()));
        for noisy in ["2\t4\t1\t7\n", "4\t4\t1\t7\n", "7 4 1 7\n"] {
            assert_eq!(
                verify_console_loglevel(noisy),
                Err("console_printk_active"),
                "{noisy:?}"
            );
        }
        for bad in ["", "   \n", "-1 4 1 7", "abc 4 1 7"] {
            assert_eq!(
                verify_console_loglevel(bad),
                Err("printk_unreadable"),
                "{bad:?}"
            );
        }
        // CAP_SYSLOG drop verification across all 4 sets.
        assert_eq!(verify_cap_syslog_dropped(base, base, 0, base), Ok(()));
        assert_eq!(
            verify_cap_syslog_dropped(PID1_ALLOWED_CAPS, base, 0, base),
            Err("cap_syslog_remained")
        );
        assert_eq!(
            verify_cap_syslog_dropped(base, PID1_ALLOWED_CAPS, 0, base),
            Err("cap_syslog_remained")
        );
        assert_eq!(
            verify_cap_syslog_dropped(base, base, CAP_SYSLOG_BIT, base),
            Err("cap_syslog_remained")
        );
        assert_eq!(
            verify_cap_syslog_dropped(base, base, 0, PID1_ALLOWED_CAPS),
            Err("cap_syslog_remained")
        );
        // ignore_loglevel parameter guard.
        for ok in ["N\n", "n", "0\n", "false"] {
            assert_eq!(verify_ignore_loglevel_off(ok), Ok(()), "{ok:?}");
        }
        for bad in ["Y\n", "y", "1\n", "1", "true", "TRUE\n"] {
            assert_eq!(
                verify_ignore_loglevel_off(bad),
                Err("ignore_loglevel_set"),
                "{bad:?}"
            );
        }
        for bogus in ["", "   \n", "maybe"] {
            assert_eq!(
                verify_ignore_loglevel_off(bogus),
                Err("ignore_loglevel_unreadable"),
                "{bogus:?}"
            );
        }
        // sysrq parameter guard (CS 261100 ships read-only 1; 0 and safe 0xb0 masks allowed).
        for ok in ["0\n", "0", "  0  \n", "1\n", "176\n"] {
            assert_eq!(verify_sysrq_knob(ok), Ok(()), "{ok:?}");
        }
        for enabled in ["2\n", "8", "255"] {
            assert_eq!(
                verify_sysrq_knob(enabled),
                Err("sysrq_enabled"),
                "{enabled:?}"
            );
        }
        for bogus in ["", "   \n", "-1", "abc"] {
            assert_eq!(
                verify_sysrq_knob(bogus),
                Err("sysrq_unreadable"),
                "{bogus:?}"
            );
        }
    }

    #[test]
    fn optional_console_knobs_allow_not_found_and_fail_closed_on_other_io_errors() {
        let dir = std::env::temp_dir().join(format!("tl-knob-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Missing path (NotFound) is allowed when the kernel omits the knob.
        let missing = dir.join("missing");
        assert_eq!(
            check_optional_knob(
                &missing,
                verify_ignore_loglevel_off,
                "ignore_loglevel_unreadable"
            ),
            Ok(())
        );
        assert_eq!(
            check_optional_knob(&missing, verify_sysrq_knob, "sysrq_unreadable"),
            Ok(())
        );

        // Non-NotFound read error (e.g. EISDIR on a directory, works identically even as root)
        // must fail closed rather than silently skipping the check.
        assert_eq!(
            check_optional_knob(
                &dir,
                verify_ignore_loglevel_off,
                "ignore_loglevel_unreadable"
            ),
            Err("ignore_loglevel_unreadable")
        );
        assert_eq!(
            check_optional_knob(&dir, verify_sysrq_knob, "sysrq_unreadable"),
            Err("sysrq_unreadable")
        );

        // Present files enforce their respective values.
        let ig = dir.join("ignore_loglevel");
        std::fs::write(&ig, "N\n").unwrap();
        assert_eq!(
            check_optional_knob(
                &ig,
                verify_ignore_loglevel_off,
                "ignore_loglevel_unreadable"
            ),
            Ok(())
        );
        std::fs::write(&ig, "Y\n").unwrap();
        assert_eq!(
            check_optional_knob(
                &ig,
                verify_ignore_loglevel_off,
                "ignore_loglevel_unreadable"
            ),
            Err("ignore_loglevel_set")
        );

        let sysrq = dir.join("sysrq");
        std::fs::write(&sysrq, "1\n").unwrap();
        assert_eq!(
            check_optional_knob(&sysrq, verify_sysrq_knob, "sysrq_unreadable"),
            Ok(())
        );
        std::fs::write(&sysrq, "255\n").unwrap();
        assert_eq!(
            check_optional_knob(&sysrq, verify_sysrq_knob, "sysrq_unreadable"),
            Err("sysrq_enabled")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// RT1-14.
    #[test]
    fn the_model_server_gets_only_the_devices_that_cuda_opens() {
        for name in ["nvidia0", "nvidia7", "nvidia12"] {
            assert!(is_gpu_device(name), "{name}");
        }
        for name in ["nvidiactl", "nvidia-uvm", "nvidia-uvm-tools", "nvidia-caps"] {
            assert!(is_gpu_device(name), "{name}");
        }
        for name in [
            "nvidia",
            "nvidia-modeset",
            "nvidia-nvswitchctl",
            "nvidia-fs0",
            "nvidia0p1",
            "nvidia-1",
            "nvidia\u{661}",
            "nvidia-caps-imex-channels",
            "xnvidia0",
            "mem",
            "",
        ] {
            assert!(!is_gpu_device(name), "{name}");
        }
    }

    #[test]
    fn sandbox_validate_accepts_only_real_separate_paths() {
        // The usual temporary folder on macOS is closed to other users, which `validate` refuses.
        let tmp = Path::new("/tmp").canonicalize().unwrap();
        let root = tmp.join(format!("tl-jail-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (code, job, link) = (root.join("code"), root.join("job"), root.join("link"));
        std::fs::create_dir_all(code.join("sub")).unwrap();
        std::fs::create_dir_all(job.join("in")).unwrap();
        std::fs::write(root.join("file"), b"").unwrap();
        std::os::unix::fs::symlink(&code, &link).unwrap();
        let profile = |ro: &Path, rw: &Path| SandboxProfile {
            kind: ProfileKind::VllmServer,
            read_only: vec![PathBuf::from("/dev/null"), ro.to_path_buf()],
            rw_mounts: vec![RwMount {
                src: rw.to_path_buf(),
                dst: PathBuf::from("/tmp"),
                noexec: true,
            }],
            usr_links: vec![],
        };
        for (ro, rw, want) in [
            (code.as_path(), job.as_path(), None),
            (&root.join("code/../code"), &job, Some("sandbox_bad_path")),
            (Path::new("code"), &job, Some("sandbox_bad_path")),
            (Path::new("/"), &job, Some("sandbox_bad_path")),
            (Path::new("/dev/zero"), &job, Some("sandbox_system_path")),
            (&code, Path::new("/proc"), Some("sandbox_system_path")),
            (&link, &job, Some("sandbox_missing_or_symlink")),
            (&link.join("sub"), &job, Some("sandbox_missing_or_symlink")),
            (&code, &link, Some("sandbox_missing_or_symlink")),
            (
                &code,
                &root.join("absent"),
                Some("sandbox_missing_or_symlink"),
            ),
            (&code, &root.join("file"), Some("sandbox_rw_not_dir")),
            (&root, &job, Some("sandbox_ro_rw_overlap")),
            (&job.join("in"), &job, Some("sandbox_ro_rw_overlap")),
        ] {
            assert_eq!(profile(ro, rw).validate().err(), want, "{ro:?} {rw:?}");
        }
        let good = profile(&code, &job);
        assert!(!good.needs_new_pidns());
        assert_eq!(good.max_threads(), 2048);
        let boxed = SandboxProfile::new(ProfileKind::Box, &root, &[]).unwrap();
        assert_eq!(boxed.max_threads(), 1024);
        assert_eq!(good.gid(), GID_VLLM_SOCK);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn server_filter_refuses_dangerous_prctl_and_extra_syscalls() {
        let srv = build_server_filter().unwrap();
        let eperm = RET_ERRNO | LINUX_EPERM;
        for op in SERVER_REFUSED_PRCTL {
            assert_eq!(decide(&srv, 157, [u64::from(*op), 0, 0, 0, 0, 0]), eperm);
        }
        assert_eq!(decide(&srv, 157, [16, 0, 0, 0, 0, 0]), RET_ALLOW); // PR_GET_NAME
        assert_eq!(decide(&srv, 135, [0, 0, 0, 0, 0, 0]), RET_ALLOW); // personality
        for nr in [154, 303, 278, 447, 448, 457, 458, 467] {
            assert_eq!(decide(&srv, nr, [0; 6]), eperm, "syscall {nr}");
        }
    }

    #[test]
    fn boot_hardening_validators_fail_closed() {
        for ok in ["", "console=ttyS0 quiet", "sysrq=1"] {
            assert_eq!(verify_cmdline_no_sysrq_always(ok), Ok(()), "{ok:?}");
        }
        for bad in [
            "sysrq_always_enabled",
            "sysrq_always_enabled=0",
            "sysrq_always_enabled=false",
            "sysrq-always-enabled",
            "sysrq-always-enabled=0",
            "\"sysrq_always_enabled=0\"",
            "\"SYSRQ-ALWAYS-ENABLED\"",
            "sysrq_always_enabledx",
            "console=ttyS0 sysrq_always_enabled=1",
            "sysrq_always_enabled=true",
            "sysrq_always_enabled=ON",
        ] {
            assert_eq!(
                verify_cmdline_no_sysrq_always(bad),
                Err("sysrq_cmdline_enabled"),
                "{bad:?}"
            );
        }
        assert_eq!(verify_core_pattern_not_piped("core"), Ok(()));
        assert_eq!(verify_core_pattern_not_piped("|/bin/false\n"), Ok(()));
        assert_eq!(
            verify_core_pattern_not_piped("|/bin/false --extra"),
            Err("core_pattern_piped")
        );
        assert_eq!(
            verify_core_pattern_not_piped("| /bin/false"),
            Err("core_pattern_piped")
        );
        assert_eq!(
            verify_core_pattern_not_piped(" |/usr/lib/systemd/systemd-coredump"),
            Err("core_pattern_piped")
        );
        assert_eq!(verify_suid_dumpable_with_core_pattern("0\n", None), Ok(()));
        assert_eq!(
            verify_suid_dumpable_with_core_pattern("2\n", Some("|/bin/false\n")),
            Ok(())
        );
        assert_eq!(
            verify_suid_dumpable_with_core_pattern("2\n", Some("core")),
            Err("suid_dumpable_enabled")
        );
        assert_eq!(
            verify_suid_dumpable_with_core_pattern("2\n", None),
            Err("suid_dumpable_enabled")
        );
        assert_eq!(
            verify_suid_dumpable_with_core_pattern("1\n", Some("|/bin/false")),
            Err("suid_dumpable_enabled")
        );
        assert_eq!(verify_suid_dumpable_zero("0\n"), Ok(()));
        assert_eq!(
            verify_suid_dumpable_zero("1\n"),
            Err("suid_dumpable_enabled")
        );
        assert_eq!(
            verify_suid_dumpable_zero("2\n"),
            Err("suid_dumpable_enabled")
        );
        assert_eq!(limit_cores_reporting(|n| n == 1), Ok(true));
        assert_eq!(limit_cores_reporting(|n| n == 0), Ok(false));
        assert_eq!(limit_cores_reporting(|_| false), Err("rlimit_core_failed"));
    }

    #[test]
    fn a_source_behind_a_closed_folder_is_refused_before_any_mount() {
        let tmp = Path::new("/tmp").canonicalize().unwrap();
        let root = tmp.join(format!("tl-jail-reach-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("run/in")).unwrap();
        let mut profile = SandboxProfile::new(ProfileKind::Box, &root, &[]).unwrap();
        profile.read_only.push(root.join("run/in"));
        let set = |mode| {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
            std::fs::set_permissions(root.join("run"), mode).unwrap();
        };
        set(0o711);
        assert_eq!(profile.validate(), Ok(()));
        set(0o700);
        assert_eq!(profile.validate(), Err("sandbox_parent_unreachable"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_merged_usr_image_gets_its_links_back() {
        let root = std::env::temp_dir().join(format!("tl-jail-usr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("usr/lib64")).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let link = |target: &str, name: &str| {
            std::os::unix::fs::symlink(target, root.join(name)).unwrap();
        };
        link("usr/lib64", "lib64");
        link("/usr/lib", "lib");
        link("/etc", "sbin");
        let new = |names: &[&str]| SandboxProfile::new(ProfileKind::Box, &root, names);
        let profile = new(&["usr", "bin", "lib", "lib64", "lib32"]).unwrap();
        assert_eq!(profile.read_only, [root.join("usr"), root.join("bin")]);
        assert_eq!(profile.usr_links, ["lib", "lib64"]);
        assert_eq!(new(&["sbin"]).err(), Some("system_link_outside_usr"));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
