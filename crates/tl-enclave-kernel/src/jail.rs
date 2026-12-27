//! What each program's sandbox allows: its system calls and the folders it sees. The box's filter is
//! the exact bytes that `jail.py` produces. The servers' filter began as that of `server_jail.py` and
//! is stricter: it also refuses `statfs` and every netlink protocol but the one for routes. `sandbox` applies it on Linux.
#![forbid(unsafe_code)]

use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::ensure;

pub const UID_ORCHESTRATOR: u32 = 10000;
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

/// Exact 112 allowed x86-64 syscalls matching `jail.py:ALLOWED` in identical order.
pub const BOX_ALLOWED_SYSCALLS: &[u32] = &[
    0, 1, 3, 8, 17, 18, 19, 20, 295, 296, 2, 257, 4, 5, 6, 262, 332, 21, 269, 439, 89, 267, 217,
    79, 80, 95, 83, 258, 84, 87, 263, 82, 264, 316, 76, 77, 285, 74, 75, 221, 91, 326, 40, 32, 33,
    292, 22, 293, 7, 271, 23, 270, 291, 233, 232, 281, 290, 9, 11, 25, 10, 28, 12, 324, 202, 273,
    334, 218, 45, 47, 48, 55, 51, 52, 35, 230, 228, 229, 96, 201, 318, 309, 24, 204, 143, 145, 146,
    147, 39, 110, 186, 102, 107, 104, 108, 115, 111, 118, 120, 63, 97, 98, 100, 13, 14, 15, 131,
    219, 60, 231, 90, 268,
];

/// What `server_jail.py:_REFUSED` holds, then `ustat`, `statfs` and `fstatfs`. Those three tell how
/// full a file system is, and the programs share the one under `/tmp`: one could write in a pattern
/// that another reads off the free space. The box may not call them either.
pub const SERVER_REFUSED_SYSCALLS: &[u32] = &[
    272, 308, 165, 166, 155, 161, 442, 428, 429, 430, 431, 432, 433, 101, 310, 311, 438, 321, 298,
    304, 248, 249, 250, 175, 313, 246, 320, 136, 137, 138,
];
pub const SERVER_ABSENT_SYSCALLS: &[u32] = &[425, 426, 427, 435];
pub const ORCHESTRATOR_EXTRA_REFUSED: &[u32] = &[323];

const FCNTL_ALLOWED: &[u32] = &[0, 1, 2, 3, 4, 5, 6, 7, 1030, 1032];
const IOCTL_ALLOWED: &[u32] = &[0x5401, 0x5413, 0x5421, 0x541B, 0x5450, 0x5451];
const PRCTL_ALLOWED: &[u32] = &[3, 15, 16, 21, 23, 39, 0x5356_4D41];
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

/// Compile the box seccomp allowlist matching `jail.py:build_filter(own_pid)` byte-for-byte.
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

/// Compiles the denylist for vLLM and, with [`ORCHESTRATOR_EXTRA_REFUSED`], for the orchestrator.
pub fn build_server_filter(extra_refused: &[u32]) -> Result<Vec<SockFilter>, &'static str> {
    let eperm = ret_errno(LINUX_EPERM);
    let mut prog = preamble();
    for &nr in SERVER_REFUSED_SYSCALLS.iter().chain(extra_refused.iter()) {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileKind {
    Orchestrator,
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
            ProfileKind::Orchestrator => UID_ORCHESTRATOR,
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
        assert_eq!(box_prog.len(), 327);
        assert_eq!(
            sha256_hex(&encode_bpf_bytes(&box_prog)),
            "bf4cc17edfa4b740960dc883da969638d07c9c0fd2b7e053d5d34202be1d8a4e"
        );
        let srv_prog = build_server_filter(&[]).unwrap();
        assert_eq!(srv_prog.len(), 94);
        assert_eq!(
            sha256_hex(&encode_bpf_bytes(&srv_prog)),
            "0a4acf9e20eb93bbc657627bec15aec0df4ad9ea8f2ebc8e7cd0baa8db49b235"
        );
        let orch_prog = build_server_filter(ORCHESTRATOR_EXTRA_REFUSED).unwrap();
        assert_eq!(orch_prog.len(), 96);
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

    /// B-L1: with `NETLINK_SOCK_DIAG` a program could list the sockets of all the others.
    #[test]
    fn netlink_is_open_for_routes_only() {
        const SOCKET: u32 = 41;
        for extra in [&[][..], ORCHESTRATOR_EXTRA_REFUSED] {
            let prog = build_server_filter(extra).unwrap();
            for kind in [2, 3, 3 | 0x8_0000] {
                let ask = |family, protocol| {
                    decide(&prog, SOCKET, [family, kind, protocol, u64::MAX, 0, 0])
                };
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
        }
        let boxed = build_box_filter(1).unwrap();
        assert_eq!(decide(&boxed, SOCKET, [16, 3, 0, 0, 0, 0]), EPERM);
    }

    /// B-L2: the free space of a file system that programs share is a channel between them.
    #[test]
    fn no_program_can_ask_how_full_a_file_system_is() {
        let filters = [
            build_box_filter(1),
            build_server_filter(&[]),
            build_server_filter(ORCHESTRATOR_EXTRA_REFUSED),
        ];
        for prog in filters.map(Result::unwrap) {
            for (nr, name) in [(136, "ustat"), (137, "statfs"), (138, "fstatfs")] {
                assert_eq!(decide(&prog, nr, [0; 6]), EPERM, "{name}");
            }
            // Its neighbour is untouched: `fstat` is what every program needs.
            assert_eq!(decide(&prog, 5, [0; 6]), RET_ALLOW);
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
