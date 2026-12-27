//! Hands the sandboxed box its connections to the model. The box may not open any socket itself:
//! it asks over an inherited one, and gets one end of a new socket pair whose other end the proxy
//! serves (`C`/`K`/`E`/`T`, as in `model_link.py`).
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

use crate::fd_pass::send_with_fds;

const ML_ASK: u8 = b'C';
const ML_GIVEN: u8 = b'K';
const ML_FAILED: u8 = b'E';
const ML_TAKEN: u8 = b'T';

/// Waits until the box asks for a connection, gives it one end and returns the other. `None` once
/// the box has gone or broken the protocol; an error if the system had no socket to give, after
/// which the box may ask again.
pub fn next_connection(mut link: &UnixStream) -> Option<io::Result<UnixStream>> {
    let mut byte = [0];
    link.read_exact(&mut byte).ok()?;
    if byte[0] != ML_ASK {
        return None;
    }
    let (ours, theirs) = match UnixStream::pair() {
        Ok(pair) => pair,
        Err(e) => return link.write_all(&[ML_FAILED]).ok().map(|()| Err(e)),
    };
    send_with_fds(link, &[ML_GIVEN], &[theirs.as_fd()]).ok()?;
    link.read_exact(&mut byte).ok()?;
    (byte[0] == ML_TAKEN).then_some(Ok(ours))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd_pass::tests::recv_with_fds;
    use std::thread;

    /// Asks as the closed code does. The answer to a real asker must be waited for elsewhere.
    fn ask(mut link: &UnixStream, taken: u8) -> UnixStream {
        link.write_all(&[ML_ASK]).unwrap();
        let mut tag = [0];
        let mut fds = recv_with_fds(link, &mut tag, 1).unwrap();
        assert_eq!(tag[0], ML_GIVEN);
        link.write_all(&[taken]).unwrap();
        UnixStream::from(fds.pop().unwrap())
    }

    #[test]
    fn each_request_gives_the_box_one_end_and_the_proxy_the_other() {
        let (ours, boxed) = UnixStream::pair().unwrap();
        thread::scope(|scope| {
            let asked = scope.spawn(|| [ask(&boxed, ML_TAKEN), ask(&boxed, ML_TAKEN)]);
            let given = [(); 2].map(|()| next_connection(&ours).unwrap().unwrap());
            for ((mut theirs, mut ours), word) in
                asked.join().unwrap().into_iter().zip(given).zip(["a", "b"])
            {
                theirs.write_all(word.as_bytes()).unwrap();
                drop(theirs);
                let mut got = String::new();
                ours.read_to_string(&mut got).unwrap();
                assert_eq!(got, word);
            }
        });
        drop(boxed);
        assert!(next_connection(&ours).is_none(), "the box is gone");
    }

    #[test]
    fn a_box_that_breaks_the_protocol_gets_nothing_more() {
        let (ours, mut boxed) = UnixStream::pair().unwrap();
        boxed.write_all(b"X").unwrap();
        assert!(next_connection(&ours).is_none());
        thread::scope(|scope| {
            scope.spawn(|| ask(&boxed, b'?'));
            assert!(next_connection(&ours).is_none());
        });
    }
}
