//! Passes open descriptors over a Unix socket (`SCM_RIGHTS`): files on the control channel, a
//! program's socket to a parked child, and the box's connections to the model.

use std::io::{self, ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use tl_tee_core::wire::MAX_BUNDLES;

/// The most descriptors one message carries: every bundle of the largest job that client and broker
/// accept. The model's weights are 46 files.
pub const MAX_FDS: usize = MAX_BUNDLES;
const _: () = assert!(MAX_FDS <= 253, "Linux takes no more on one message");

/// Room for the control header and [`MAX_FDS`] descriptors, aligned as the header must be.
type Control = [u64; 2 + MAX_FDS / 2];
const NO_CONTROL: Control = [0; 2 + MAX_FDS / 2];

/// A message over `iov` with control space for `fds` descriptors, at most [`MAX_FDS`].
fn message(iov: &mut libc::iovec, control: &mut Control, fds: usize) -> libc::msghdr {
    // SAFETY: a zeroed msghdr is valid, and CMSG_SPACE only computes a size.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = iov;
        msg.msg_iovlen = 1;
        if fds > 0 {
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE((fds * size_of::<RawFd>()) as u32) as _;
        }
        msg
    }
}

/// Makes a system call again for as long as a signal interrupts it, and returns its byte count.
fn uninterrupted(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        if let Ok(bytes) = usize::try_from(call()) {
            return Ok(bytes);
        }
        let error = io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Sends all of `data`, with `fds` attached to its first byte.
pub fn send_with_fds(mut sock: &UnixStream, data: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    if fds.len() > MAX_FDS {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut control = NO_CONTROL;
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    let msg = message(&mut iov, &mut control, fds.len());
    // SAFETY: `msg` points at `iov`, `data` and `control`, which outlive the call, and sendmsg only
    // reads them. The descriptors are written inside the space that `message` reserved.
    let sent = unsafe {
        if !fds.is_empty() {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of_val(fds) as u32) as _;
            let first = libc::CMSG_DATA(cmsg).cast::<RawFd>();
            for (i, fd) in fds.iter().enumerate() {
                first.add(i).write_unaligned(fd.as_raw_fd());
            }
        }
        uninterrupted(|| libc::sendmsg(sock.as_raw_fd(), &msg, 0))?
    };
    sock.write_all(&data[sent..])
}

/// Fills `data` and returns the descriptors that came with its first byte, at most `max`. On any
/// error every descriptor that did arrive is closed.
pub fn recv_with_fds(
    mut sock: &UnixStream,
    data: &mut [u8],
    max: usize,
) -> io::Result<Vec<OwnedFd>> {
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    let mut control = NO_CONTROL;
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // Always the full room: macOS leaves descriptors that do not fit open and names them nowhere.
    let mut msg = message(&mut iov, &mut control, MAX_FDS);
    let mut fds = Vec::new();
    // SAFETY: `msg` points at `data` and `control`, which outlive the call. The kernel fills in
    // whole control messages, and each descriptor in them is new and owned by nobody else.
    let got = unsafe {
        let got = uninterrupted(|| libc::recvmsg(sock.as_raw_fd(), &mut msg, flags))?;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let bytes = ((*cmsg).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                let first = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for i in 0..bytes / size_of::<RawFd>() {
                    fds.push(OwnedFd::from_raw_fd(first.add(i).read_unaligned()));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        got
    };
    if got == 0 {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 || fds.len() > max {
        return Err(ErrorKind::InvalidData.into());
    }
    sock.read_exact(&mut data[got..])?;
    Ok(fds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::os::unix::thread::JoinHandleExt;
    use std::time::Duration;

    /// Sends one byte with `sent` copies of a socket, asks for at most `max`, and checks that the
    /// receiver left none open. Returns how many it got.
    fn pass(sent: usize, max: usize) -> io::Result<usize> {
        let (tx, rx) = UnixStream::pair().unwrap();
        let (passed, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        send_with_fds(&tx, b"x", &vec![passed.as_fd(); sent]).unwrap();
        let got = recv_with_fds(&rx, &mut [0], max).map(|fds| fds.len());
        // Every copy is closed, so the other end sees the end of the stream.
        drop(passed);
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0, "a descriptor leaked");
        got
    }

    #[test]
    fn as_many_descriptors_arrive_as_were_asked_for_and_none_leaks() {
        for count in [0, 1, 2, 46, MAX_FDS] {
            assert_eq!(pass(count, count).unwrap(), count);
        }
        for (sent, max) in [(1, 0), (2, 1), (4, 3), (MAX_FDS, 1)] {
            let refused = pass(sent, max).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::InvalidData, "{sent} for {max}");
        }
        let (tx, _rx) = UnixStream::pair().unwrap();
        let too_many = vec![tx.as_fd(); MAX_FDS + 1];
        assert!(send_with_fds(&tx, b"x", &too_many).is_err());
    }

    extern "C" fn ignore(_: libc::c_int) {}

    /// Sends signals to a thread that waits in `wait`, then lets it go on with `finish`.
    fn interrupt<T: Send + 'static>(
        wait: impl FnOnce() -> T + Send + 'static,
        finish: impl FnOnce(),
    ) -> T {
        // SAFETY: the handler does nothing, and without SA_RESTART a signal ends the call it
        // meets with EINTR. No other code in this process uses SIGUSR1.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = ignore as extern "C" fn(libc::c_int) as libc::sighandler_t;
            assert_eq!(
                libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()),
                0
            );
        }
        let waiting = std::thread::spawn(wait);
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(5));
            // SAFETY: the thread is not joined yet, so its id is still valid.
            unsafe { libc::pthread_kill(waiting.as_pthread_t(), libc::SIGUSR1) };
        }
        finish();
        waiting.join().unwrap()
    }

    #[test]
    fn a_signal_does_not_end_a_receive_or_a_send() {
        let (tx, rx) = UnixStream::pair().unwrap();
        let got = interrupt(
            move || recv_with_fds(&rx, &mut [0], 1).map(|fds| fds.len()),
            || send_with_fds(&tx, b"x", &[tx.as_fd()]).unwrap(),
        );
        assert_eq!(got.unwrap(), 1);

        // A full socket, so that the send waits until its peer reads.
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        tx.set_nonblocking(true).unwrap();
        let mut full = 0;
        while let Ok(n) = tx.write(&[0; 4096]) {
            full += n;
        }
        tx.set_nonblocking(false).unwrap();
        let mut all = Vec::new();
        let sent = interrupt(
            move || send_with_fds(&tx, b"x", &[]),
            || {
                let mut head = vec![0; full];
                rx.read_exact(&mut head).unwrap();
            },
        );
        sent.unwrap();
        rx.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"x");
    }

    #[test]
    fn data_that_ends_early_is_an_error_and_closes_what_came_with_it() {
        let (tx, rx) = UnixStream::pair().unwrap();
        let (passed, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        send_with_fds(&tx, b"half", &[passed.as_fd()]).unwrap();
        drop((tx, passed));
        assert!(recv_with_fds(&rx, &mut [0; 8], 1).is_err());
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0, "a descriptor leaked");
        assert!(recv_with_fds(&rx, &mut [0; 8], 1).is_err());
    }
}
