//! Connects to a Unix socket only if the right process listens on it. vLLM runs as its own user and
//! can write to the directory its socket is in. Were it taken over, it could put a symlink there, or
//! remove the socket so that another process can bind the name. Whoever answered would get the API
//! key and the job's prompts. The kernel compiles this same file by path, as it does `http1.rs`,
//! which leaves both servers one place for the unsafe calls.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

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
    let kind = std::fs::symlink_metadata(path).map_err(|_| "uds_connect")?;
    let is_socket = kind.file_type().is_socket();
    is_socket.then_some(()).ok_or("uds_not_a_socket")?;
    let stream = UnixStream::connect(path).map_err(|_| "uds_connect")?;
    if let Some(expected) = expected {
        let found = peer_of(&stream).map_err(|_| "uds_peer_unknown")?;
        (found == expected).then_some(()).ok_or("uds_wrong_peer")?;
    }
    Ok(stream)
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
        }
        for wrong in [(uid + 1, gid), (uid, gid + 1), VLLM_PEER] {
            assert_eq!(connect(&path, Some(wrong)).err(), Some("uds_wrong_peer"));
            let (mut peer, _) = listener.accept().unwrap();
            assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0, "it was sent something");
        }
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
