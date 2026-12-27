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

/// What `server_jail.py:_REFUSED` holds, then calls that tell one program what another does, so that
/// one could write in a pattern that the other reads. The box may call none of them either.
/// `ustat`, `statfs` and `fstatfs` tell how full a shared file system is. `inotify_*` and `fanotify_*`
/// tell when somebody opens a file that both can see, and `mincore` whether a page of it was read
/// lately. `sysinfo` is not here: glibc asks it for the memory's size and takes no refusal well.
/// The last seven, in order: `syslog` reads the kernel's log. `seccomp` would load another filter.
/// `userfaultfd` holds the kernel in the middle of a copy for as long as a program likes, which is
/// what most attacks on it need. `kcmp`, `process_madvise` and `pidfd_open` look at or act on another
/// process, and `sched_setaffinity` picks the processor that a program shares with another.
pub const SERVER_REFUSED_SYSCALLS: &[u32] = &[
    272, 308, 165, 166, 155, 161, 442, 428, 429, 430, 431, 432, 433, 101, 310, 311, 438, 321, 298,
    304, 248, 249, 250, 175, 313, 246, 320, 136, 137, 138, 253, 254, 255, 294, 300, 301, 27, 103,
    317, 323, 312, 440, 434, 203,
];
/// Calls that answer as if this kernel did not have them, for which programs have another way. The first
/// four hide their arguments from a filter. The last is `flock`, which tells whether somebody has locked
/// a file: a refusal makes Python's `filelock` fail or ask for ever, and this answer does not.
pub const SERVER_ABSENT_SYSCALLS: &[u32] = &[425, 426, 427, 435, 73];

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
    let ruled = [(56, clone_blk), (41, socket)];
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
pub fn limit_cores(set: impl Fn(u64) -> bool) -> Result<(), &'static str> {
    ensure(set(1) || set(0), "rlimit_core_failed")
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
        assert_eq!(srv_prog.len(), 124);
        assert_eq!(
            sha256_hex(&encode_bpf_bytes(&srv_prog)),
            "9071c48166e1ee293803eb7d1098a8007082be394dddf445fdd552656966bb3f"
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

    /// B-L2: whatever tells one program what another does to a file system or to memory that both
    /// use is a channel between them.
    #[test]
    fn no_program_can_ask_what_another_does_to_shared_files_or_memory() {
        for prog in [build_box_filter(1), build_server_filter()].map(Result::unwrap) {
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
            ] {
                assert_eq!(decide(&prog, nr, [0; 6]), EPERM, "{name}");
                assert_eq!(decide(&prog, nr, [u64::MAX; 6]), EPERM, "{name}");
            }
            // Its neighbour is untouched: `fstat` is what every program needs.
            assert_eq!(decide(&prog, 5, [0; 6]), RET_ALLOW);
        }
    }

    /// DC-AUD-02: `EPERM` made `filelock` fail or spin in vLLM's libraries, and glibc misread `sysinfo`.
    /// The box, which needs neither, is still refused both.
    #[test]
    fn the_model_server_may_ask_for_memory_and_does_without_file_locks() {
        let (server, boxed) = (build_server_filter().unwrap(), build_box_filter(1).unwrap());
        for args in [[0; 6], [3, 2, 0, 0, 0, 0], [u64::MAX; 6]] {
            assert_eq!(decide(&server, 73, args), ENOSYS, "flock");
            assert_eq!(decide(&server, 99, args), RET_ALLOW, "sysinfo");
            for nr in [73, 99] {
                assert_eq!(decide(&boxed, nr, args), EPERM, "{nr}");
            }
        }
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

    /// RT1-10. The box may make none of these calls either.
    #[test]
    fn no_program_can_reach_the_kernels_log_or_another_process() {
        for prog in [build_box_filter(1), build_server_filter()].map(Result::unwrap) {
            for (nr, name) in [
                (103, "syslog"),
                (317, "seccomp"),
                (323, "userfaultfd"),
                (312, "kcmp"),
                (440, "process_madvise"),
                (434, "pidfd_open"),
                (203, "sched_setaffinity"),
            ] {
                assert_eq!(decide(&prog, nr, [0; 6]), EPERM, "{name}");
                assert_eq!(decide(&prog, nr, [u64::MAX; 6]), EPERM, "{name}");
            }
            // `sched_getaffinity`, which tells how many processors there are.
            assert_eq!(decide(&prog, 204, [0; 6]), RET_ALLOW);
        }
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
