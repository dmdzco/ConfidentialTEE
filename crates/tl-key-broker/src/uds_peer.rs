//! Connects to a Unix socket only if the right process listens on it. vLLM runs as its own user and
//! can write to the directory its socket is in. Were it taken over, it could put a symlink there, or
//! remove the socket so that another process can bind the name. Whoever answered would get the API
//! key and the job's prompts. The kernel compiles this same file by path, as it does `http1.rs`,
//! which leaves both servers one place for the unsafe calls.

use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Instant;

/// A process's effective user and group.
pub type Peer = (u32, u32);

/// Who vLLM is in the worker VM. The kernel checks at compile time that its jail agrees.
pub const VLLM_PEER: Peer = (10_002, 10_102);

/// Who must listen on vLLM's socket. PID 1 is root and starts vLLM as [`VLLM_PEER`]; elsewhere, as in
/// tests on a laptop, nobody can change users, so there is nothing to compare with.
pub fn vllm_peer() -> Option<Peer> {
    // SAFETY: this call takes nothing, changes nothing and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    // Unit tests in a Linux container are root too, but the servers they start are not vLLM.
    (cfg!(target_os = "linux") && !cfg!(test) && root).then_some(VLLM_PEER)
}

/// Connects to `path`, which must be a socket itself and no link to one, and to `expected` if that is
/// given. The credentials are those of whoever called `listen`, so they also cover a path that is
/// exchanged after it was looked at. Nothing has been written when this returns.
pub fn connect(path: &Path, expected: Option<Peer>) -> Result<UnixStream, &'static str> {
    checked(path, expected, |target| UnixStream::connect(target))
}

/// The same, given up at `deadline`.
pub fn connect_by(
    path: &Path,
    expected: Option<Peer>,
    deadline: Instant,
) -> Result<UnixStream, &'static str> {
    checked(path, expected, |target| open_by(target, deadline))
}

fn checked(
    path: &Path,
    expected: Option<Peer>,
    open: impl FnOnce(&Path) -> io::Result<UnixStream>,
) -> Result<UnixStream, &'static str> {
    #[cfg(target_os = "linux")]
    let (_pinned, target_buf) = pin_socket_path(path)?;
    #[cfg(target_os = "linux")]
    let target = target_buf.as_path();
    #[cfg(not(target_os = "linux"))]
    let target = {
        let kind = std::fs::symlink_metadata(path).map_err(|_| "uds_connect")?;
        let is_socket = kind.file_type().is_socket();
        is_socket.then_some(()).ok_or("uds_not_a_socket")?;
        path
    };
    let stream = open(target).map_err(|_| "uds_connect")?;
    if let Some(expected) = expected {
        let found = peer_of(&stream).map_err(|_| "uds_peer_unknown")?;
        (found == expected).then_some(()).ok_or("uds_wrong_peer")?;
    }
    Ok(stream)
}

#[cfg(target_os = "linux")]
fn pin_socket_path(path: &Path) -> Result<(OwnedFd, std::path::PathBuf), &'static str> {
    use std::ffi::CString;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().ok_or("uds_connect")?;
    let parent_c = CString::new(parent.as_os_str().as_bytes()).map_err(|_| "uds_connect")?;
    let name_c = CString::new(name.as_bytes()).map_err(|_| "uds_connect")?;
    // SAFETY: both C strings are null-terminated and outlive the calls; returned fds are owned once.
    let dir_fd = unsafe {
        let fd = libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err("uds_connect");
        }
        OwnedFd::from_raw_fd(fd)
    };
    // SAFETY: `dir_fd` is open and `name_c` is null-terminated; returned fd is owned once.
    let sock_fd = unsafe {
        let fd = libc::openat(
            dir_fd.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err("uds_connect");
        }
        OwnedFd::from_raw_fd(fd)
    };
    // SAFETY: `sock_fd` is open and `st` is zeroed before `fstat`.
    let is_socket = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(sock_fd.as_raw_fd(), &mut st) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
    };
    is_socket.then_some(()).ok_or("uds_not_a_socket")?;
    let proc_path = std::path::PathBuf::from(format!("/proc/self/fd/{}", sock_fd.as_raw_fd()));
    Ok((sock_fd, proc_path))
}

/// Connects to whoever listens on `path`, and gives up at `deadline`. On Linux a listener whose queue
/// is full keeps a caller waiting, for ever if need be, and the standard library sets no limit. The
/// limit is the socket's write timeout, which also holds for `connect` (socket(7)). macOS never waits
/// here: it refuses at once.
pub fn open_by(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    // SAFETY: the type is plain integers, for which zero is a value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let name = path.as_os_str().as_bytes();
    // One byte stays zero and ends the name. An empty name would mean something else on Linux.
    let fits = !name.is_empty() && name.len() < addr.sun_path.len() && !name.contains(&0);
    fits.then_some(()).ok_or(ErrorKind::InvalidInput)?;
    for (to, from) in addr.sun_path.iter_mut().zip(name) {
        *to = *from as libc::c_char;
    }

    let stream = UnixStream::from(stream_socket()?);
    loop {
        let left = deadline.checked_duration_since(Instant::now());
        let left = left.filter(|d| !d.is_zero()).ok_or(ErrorKind::TimedOut)?;
        stream.set_write_timeout(Some(left))?;
        // SAFETY: the descriptor is open for the whole call, which reads `addr` and no more than it.
        let rc = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                (&raw const addr).cast(),
                size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return Ok(stream);
        }
        let e = io::Error::last_os_error();
        // A signal ends the wait without a connection, so it can be tried again on the same socket.
        if e.kind() != ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// A new socket that no program started from here inherits.
fn stream_socket() -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    const KIND: libc::c_int = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    const KIND: libc::c_int = libc::SOCK_STREAM;
    // SAFETY: the call takes no pointers.
    let fd = unsafe { libc::socket(libc::AF_UNIX, KIND, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor was just made, and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: the descriptor is open, and the call only sets a flag on it.
    #[cfg(not(target_os = "linux"))]
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn peer_of(stream: &UnixStream) -> io::Result<Peer> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let size = size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = size;
    // SAFETY: the descriptor is open for the whole call, which writes at most `len` bytes into
    // `cred` and the size it wrote into `len`. Both outlive it.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let whole = len == size;
    let peer = whole.then_some((cred.uid, cred.gid));
    peer.ok_or(io::ErrorKind::InvalidData.into())
}

#[cfg(not(target_os = "linux"))]
fn peer_of(stream: &UnixStream) -> io::Result<Peer> {
    let (mut uid, mut gid) = (u32::MAX, u32::MAX);
    // SAFETY: the descriptor is open for the whole call, which writes one id into each variable.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((uid, gid))
}

/// The user and group of this process, whom a test's own listener runs as.
#[cfg(test)]
pub(crate) fn me() -> Peer {
    // SAFETY: neither call takes or changes anything, and neither can fail.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// Fills the queue of `listener`, which nobody accepts from, and returns the connections in it.
#[cfg(test)]
pub(crate) fn fill_queue(
    listener: &std::os::unix::net::UnixListener,
    path: &Path,
) -> Vec<UnixStream> {
    // SAFETY: the descriptor is open, and the call only shortens the queue of a socket that listens.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
    let mut queued = Vec::new();
    let soon = || Instant::now() + std::time::Duration::from_millis(200);
    while let Ok(stream) = open_by(path, soon()) {
        queued.push(stream);
        assert!(queued.len() < 64, "the queue has no end");
    }
    queued
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    fn folder(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tl-peer-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn only_the_expected_process_is_connected_to() {
        let dir = folder("creds");
        let path = dir.join("up.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (uid, gid) = me();
        for expected in [None, Some((uid, gid))] {
            connect(&path, expected).unwrap();
            listener.accept().unwrap();
            let soon = Instant::now() + std::time::Duration::from_secs(5);
            connect_by(&path, expected, soon).unwrap();
            listener.accept().unwrap();
        }
        for wrong in [(uid + 1, gid), (uid, gid + 1), VLLM_PEER] {
            assert_eq!(connect(&path, Some(wrong)).err(), Some("uds_wrong_peer"));
            let (mut peer, _) = listener.accept().unwrap();
            assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0, "it was sent something");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_connection_is_refused_past_its_deadline_and_for_a_name_that_does_not_fit() {
        let dir = folder("by");
        let path = dir.join("up.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let late = open_by(&path, Instant::now()).unwrap_err();
        assert_eq!(late.kind(), ErrorKind::TimedOut);
        let soon = Instant::now() + std::time::Duration::from_secs(5);
        for name in [String::new(), "a\0b".into(), "a".repeat(200)] {
            let refused = open_by(Path::new(&name), soon).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::InvalidInput, "{name:?}");
        }
        let nobody = listener.accept().unwrap_err();
        assert_eq!(nobody.kind(), ErrorKind::WouldBlock);

        // Bytes go both ways, and a program started from here does not get the socket.
        let mut stream = open_by(&path, soon).unwrap();
        // SAFETY: the descriptor is open, and the call only reads its flags.
        let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_nonblocking(false).unwrap();
        let mut got = [0; 2];
        io::Write::write_all(&mut stream, b"hi").unwrap();
        peer.read_exact(&mut got).unwrap();
        io::Write::write_all(&mut peer, &got).unwrap();
        stream.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hi");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn links_and_other_files_are_refused_without_a_connection() {
        let dir = folder("links");
        let real = dir.join("real.sock");
        let listener = UnixListener::bind(&real).unwrap();
        listener.set_nonblocking(true).unwrap();
        let path = dir.join("up.sock");
        let refused = Some("uds_not_a_socket");
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert_eq!(connect(&path, None).err(), refused);
        assert_eq!(connect(&path, Some(me())).err(), refused);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"").unwrap();
        assert_eq!(connect(&path, None).err(), refused);
        assert_eq!(connect(&dir, None).err(), refused);
        assert_eq!(connect(&dir.join("none"), None).err(), Some("uds_connect"));
        let nobody = listener.accept().unwrap_err();
        assert_eq!(nobody.kind(), io::ErrorKind::WouldBlock);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
