//! Connects to the model server's and the launcher's sockets without ever waiting long for them. A connect
//! to a Unix socket
//! waits while the listener's queue is full, and `UnixStream::connect` has no limit for that. A model
//! server that was taken over could stop to accept, and PID 1 could then neither end the job nor wipe
//! it. Here the socket gets its limit first, and whoever must be able to cut it learns of it before
//! the connect. `uds_peer` checks the listener in the same way, without a limit.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::ensure;
use crate::http1::DeadlineStream;
use crate::uds_peer::{vllm_peer, Peer};

/// The most that a connect may take. The queue of a healthy server is never full: it has more places
/// than the proxy has threads.
pub const CONNECT_LIMIT: Duration = Duration::from_secs(5);
const MAX_ANSWER_BYTES: u64 = 256 * 1024;

/// A socket that is not connected yet. `limit` bounds its connect, and every read and write until
/// the caller sets another.
pub fn socket(limit: Duration) -> Result<UnixStream, &'static str> {
    #[cfg(target_os = "linux")]
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let kind = libc::SOCK_STREAM;
    // SAFETY: a new descriptor, if there is one, belongs to nobody but the stream made of it.
    let stream = unsafe {
        let fd = libc::socket(libc::AF_UNIX, kind, 0);
        ensure(fd >= 0, "uds_socket")?;
        UnixStream::from_raw_fd(fd)
    };
    let set = stream.set_write_timeout(Some(limit));
    let set = set.and_then(|()| stream.set_read_timeout(Some(limit)));
    set.map_err(|_| "uds_socket").map(|()| stream)
}

/// Connects `stream` to `path`, which must be a socket itself and no link to one, and to `expected` if
/// that is given. The credentials are those of whoever called `listen`, so they also cover a path that
/// is exchanged after it was looked at. Nothing has been written when this returns.
pub fn connect(
    stream: &UnixStream,
    path: &Path,
    expected: Option<Peer>,
) -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    let (_pinned, target_buf) = pin_socket_path(path)?;
    #[cfg(target_os = "linux")]
    let target = target_buf.as_path();
    #[cfg(not(target_os = "linux"))]
    let target = {
        let kind = std::fs::symlink_metadata(path).map_err(|_| "uds_connect")?;
        ensure(kind.file_type().is_socket(), "uds_not_a_socket")?;
        path
    };
    connect_to(stream, target).map_err(|_| "uds_connect")?;
    let Some(expected) = expected else {
        return Ok(());
    };
    let found = peer_of(stream).map_err(|_| "uds_peer_unknown")?;
    ensure(found == expected, "uds_wrong_peer")
}

#[cfg(target_os = "linux")]
fn pin_socket_path(
    path: &Path,
) -> Result<(std::os::fd::OwnedFd, std::path::PathBuf), &'static str> {
    use std::ffi::CString;
    use std::os::fd::OwnedFd;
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
        ensure(fd >= 0, "uds_connect")?;
        OwnedFd::from_raw_fd(fd)
    };
    // SAFETY: `dir_fd` is open and `name_c` is null-terminated; returned fd is owned once.
    let sock_fd = unsafe {
        let fd = libc::openat(
            dir_fd.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        ensure(fd >= 0, "uds_connect")?;
        OwnedFd::from_raw_fd(fd)
    };
    // SAFETY: `sock_fd` is open and `st` is zeroed before `fstat`.
    let is_socket = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(sock_fd.as_raw_fd(), &mut st) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
    };
    ensure(is_socket, "uds_not_a_socket")?;
    let proc_path = std::path::PathBuf::from(format!("/proc/self/fd/{}", sock_fd.as_raw_fd()));
    Ok((sock_fd, proc_path))
}

fn connect_to(stream: &UnixStream, path: &Path) -> io::Result<()> {
    // SAFETY: a zeroed sockaddr_un is valid: an address without a name.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let name = path.as_os_str().as_bytes();
    // One byte stays zero and ends the name.
    if name.len() >= addr.sun_path.len() || name.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (to, from) in addr.sun_path.iter_mut().zip(name) {
        *to = *from as libc::c_char;
    }
    let len = size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: the descriptor is open for the whole call, which only reads `len` bytes of `addr`.
    let rc = unsafe { libc::connect(stream.as_raw_fd(), (&raw const addr).cast(), len) };
    if rc == 0 {
        return Ok(());
    }
    Err(io::Error::last_os_error())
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
    if rc != 0 || len != size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((cred.uid, cred.gid))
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

/// A stream to `path`, as [`connect`] makes one, within `limit`.
pub fn connect_timeout(
    path: &Path,
    expected: Option<Peer>,
    limit: Duration,
) -> Result<UnixStream, &'static str> {
    let stream = socket(limit)?;
    connect(&stream, path, expected).map(|()| stream)
}

/// Asks the model server one thing and returns the body of a 200 answer. `timeout` bounds the whole
/// exchange with its connect.
pub fn ask_model(
    uds: &Path,
    (method, target): (&str, &str),
    api_key: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Zeroizing<String>, &'static str> {
    let deadline = Instant::now() + timeout;
    let stream = connect_timeout(uds, vllm_peer(), timeout.min(CONNECT_LIMIT))?;
    exchange(stream, (method, target), Some(api_key), body, deadline)
}

/// The same for the launcher, which gets no key. It runs beside this container, as a user that nobody here
/// can name.
pub fn ask_launcher(
    uds: &Path,
    target: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Zeroizing<String>, &'static str> {
    let deadline = Instant::now() + timeout;
    let stream = connect_timeout(uds, None, timeout)?;
    exchange(stream, ("POST", target), None, body, deadline)
}

/// HTTP/1.0 keeps the launcher's Go server from answering in chunks, which it otherwise does for tokens over
/// 2 KiB.
fn exchange(
    mut stream: UnixStream,
    (method, target): (&str, &str),
    bearer: Option<&str>,
    body: &[u8],
    deadline: Instant,
) -> Result<Zeroizing<String>, &'static str> {
    let mut stream = DeadlineStream {
        inner: &mut stream,
        deadline,
        set_timeout: |s: &mut UnixStream, left| {
            s.set_write_timeout(Some(left))?;
            s.set_read_timeout(Some(left))
        },
    };
    let auth = bearer.map(|key| format!("Authorization: Bearer {key}\r\n"));
    let auth = Zeroizing::new(auth.unwrap_or_default());
    let head = Zeroizing::new(format!(
        "{method} {target} HTTP/1.0\r\nHost: localhost\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        *auth,
        body.len()
    ));
    let sent = stream.write_all(head.as_bytes());
    let sent = sent.and_then(|()| stream.write_all(body));
    sent.map_err(|_| "uds_write")?;
    let mut raw = Zeroizing::new(String::new());
    let read = stream.take(MAX_ANSWER_BYTES).read_to_string(&mut raw);
    read.map_err(|_| "uds_read")?;
    let (head, body) = raw.split_once("\r\n\r\n").ok_or("uds_bad_http")?;
    let ok = head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200");
    ensure(ok, "uds_non_200")?;
    Ok(Zeroizing::new(body.into()))
}

/// Fills the queue of a listener that accepts nobody, and returns what is in it. The next connect waits
/// on Linux, and is refused at once on macOS.
#[cfg(test)]
pub(crate) fn fill_queue(
    listener: &std::os::unix::net::UnixListener,
    path: &Path,
) -> Vec<UnixStream> {
    // SAFETY: the listener is open, and `listen` only sets how many may wait.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
    let mut queued = vec![];
    loop {
        let stream = socket(Duration::from_millis(300)).unwrap();
        match connect(&stream, path, None) {
            Ok(()) => queued.push(stream),
            Err(code) => {
                assert_eq!(code, "uds_connect");
                return queued;
            }
        }
        assert!(queued.len() < 64, "the queue has no end");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uds_peer::{me, VLLM_PEER};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    const SHORT: Duration = Duration::from_millis(300);

    fn folder(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tl-uds-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn reach(path: &Path, expected: Option<Peer>) -> Result<UnixStream, &'static str> {
        connect_timeout(path, expected, SHORT)
    }

    /// RT1-09. Linux waits for a place in the queue, and macOS refuses at once.
    #[test]
    fn a_listener_that_never_accepts_cannot_hold_a_connect() {
        let dir = folder("full");
        let path = dir.join("up.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let started = Instant::now();
        let _queued = fill_queue(&listener, &path);
        assert_eq!(reach(&path, None).err(), Some("uds_connect"));
        let asked = ask_model(&path, ("GET", "/health"), "key", b"", SHORT);
        assert_eq!(asked.err(), Some("uds_connect"));
        assert!(started.elapsed() < Duration::from_secs(5));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One that accepts and never answers is held to the same total time.
    #[test]
    fn a_silent_listener_cannot_hold_a_question() {
        let dir = folder("silent");
        let path = dir.join("up.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        let started = Instant::now();
        let asked = ask_model(&path, ("GET", "/health"), "key", b"", SHORT);
        assert_eq!(asked.err(), Some("uds_read"));
        assert!(started.elapsed() < Duration::from_secs(5));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_the_expected_process_behind_a_real_socket_is_reached() {
        let dir = folder("who");
        let (real, link) = (dir.join("real.sock"), dir.join("link.sock"));
        let listener = UnixListener::bind(&real).unwrap();
        let (uid, gid) = me();
        for expected in [None, Some((uid, gid))] {
            reach(&real, expected).unwrap();
            listener.accept().unwrap();
        }
        for wrong in [(uid + 1, gid), (uid, gid + 1), VLLM_PEER] {
            assert_eq!(reach(&real, Some(wrong)).err(), Some("uds_wrong_peer"));
            let (mut peer, _) = listener.accept().unwrap();
            assert_eq!(peer.read(&mut [0]).unwrap(), 0, "it was sent something");
        }
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::fs::write(dir.join("file"), b"").unwrap();
        let long = dir.join("x".repeat(200));
        for (path, want) in [
            (&link, "uds_not_a_socket"),
            (&dir.join("file"), "uds_not_a_socket"),
            (&dir, "uds_not_a_socket"),
            (&dir.join("none"), "uds_connect"),
            (&long, "uds_connect"),
        ] {
            assert_eq!(reach(path, None).err(), Some(want), "{path:?}");
        }
        listener.set_nonblocking(true).unwrap();
        let nobody = listener.accept().unwrap_err();
        assert_eq!(nobody.kind(), io::ErrorKind::WouldBlock);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
