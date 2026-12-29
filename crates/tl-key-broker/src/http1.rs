//! The little HTTP/1 both servers need: refusals, a strict bounded head reader, streams with one
//! deadline for a whole exchange, a fixed pool of threads, a Unix-socket client, and the
//! launcher's token endpoint. The enclave kernel compiles this same file by path, so neither binary
//! carries the other's code.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{mpsc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::uds_peer;

pub const LAUNCHER_UDS: &str = "/run/container_launcher/teeserver.sock";
const MAX_UDS_RESPONSE_BYTES: u64 = 128 * 1024;

/// Goes on only if `ok`. Codes are fixed and never hold any data of a request or a job.
pub fn ensure(ok: bool, code: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(code)
}

/// A refusal: its HTTP status and a fixed code that never holds request data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub code: &'static str,
}

pub const fn refuse(status: u16, code: &'static str) -> Refusal {
    Refusal { status, code }
}

pub fn check(ok: bool, status: u16, code: &'static str) -> Result<(), Refusal> {
    ok.then_some(()).ok_or(refuse(status, code))
}

pub struct ParsedHead {
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub content_len: usize,
}

/// Seconds since 1970, refused if the clock is plainly unset: every expiry check rests on it.
pub fn now_unix_checked() -> Result<i64, &'static str> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let secs = now.map_err(|_| "clock_before_epoch")?.as_secs();
    let secs = i64::try_from(secs).map_err(|_| "clock_invalid")?;
    ensure(secs >= 1_700_000_000, "clock_invalid").map(|()| secs)
}

/// Resets the socket timeout to the time left before EVERY read and write, so a peer that trickles
/// bytes, or takes them slowly, cannot hold the connection open. A timeout that cannot be set fails
/// the call.
pub struct DeadlineStream<'a, S, F: Fn(&mut S, Duration) -> io::Result<()>> {
    pub inner: &'a mut S,
    pub deadline: Instant,
    pub set_timeout: F,
}

impl<S, F: Fn(&mut S, Duration) -> io::Result<()>> DeadlineStream<'_, S, F> {
    fn arm(&mut self) -> io::Result<&mut S> {
        let left = self.deadline.checked_duration_since(Instant::now());
        let left = left.filter(|d| !d.is_zero()).ok_or(ErrorKind::TimedOut)?;
        (self.set_timeout)(self.inner, left)?;
        Ok(self.inner)
    }
}

impl<S: Read, F: Fn(&mut S, Duration) -> io::Result<()>> Read for DeadlineStream<'_, S, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm()?.read(buf)
    }
}

impl<S: Write, F: Fn(&mut S, Duration) -> io::Result<()>> Write for DeadlineStream<'_, S, F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm()?.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The code for a failed read. A socket timeout may surface as `WouldBlock`.
pub fn read_error(e: &io::Error) -> &'static str {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "conn_deadline_exceeded",
        ErrorKind::UnexpectedEof => "truncated_body",
        _ => "io_read_failed",
    }
}

/// The JSON body `{"<field>":"<code>"}` of a refusal. Codes are fixed words of our own, and none
/// holds a character that JSON escapes.
pub fn error_body(field: &str, code: &str) -> Vec<u8> {
    format!(r#"{{"{field}":"{code}"}}"#).into_bytes()
}

/// A whole answer. The connection ends with it. A body that is not JSON is one of our own binary
/// messages.
pub fn answer(status: u16, body: &[u8]) -> Vec<u8> {
    let json = body.starts_with(b"{");
    let kind = if json { "json" } else { "octet-stream" };
    let len = body.len();
    let head = format!("HTTP/1.1 {status} \r\nContent-Type: application/{kind}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n");
    [head.as_bytes(), body].concat()
}

/// Hands each connection to one of `threads` threads. `accept` returns `None` to stop, and an error
/// when nobody is there or the system is short of something; then it is asked again after `idle`.
/// Connections beyond the queue are dropped, not kept waiting. Returns once every thread has ended.
pub fn serve_pool<S: Send>(
    threads: usize,
    queue: usize,
    idle: Duration,
    accept: impl FnMut() -> Option<io::Result<S>>,
    handle: impl Fn(S) + Sync,
) {
    serve_pool_with_full(threads, queue, idle, accept, drop, handle);
}

/// Like [`serve_pool`], invoking `on_full` for any accepted connection that cannot fit in the
/// bounded queue instead of silently dropping it.
pub fn serve_pool_with_full<S: Send>(
    threads: usize,
    queue: usize,
    idle: Duration,
    mut accept: impl FnMut() -> Option<io::Result<S>>,
    on_full: impl Fn(S),
    handle: impl Fn(S) + Sync,
) {
    let (tx, rx) = mpsc::sync_channel(queue);
    let rx = Mutex::new(rx);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let next = rx.lock().unwrap_or_else(PoisonError::into_inner).recv();
                let Ok(stream) = next else { return };
                handle(stream);
            });
        }
        while let Some(next) = accept() {
            match next {
                Ok(stream) => {
                    if let Err(mpsc::TrySendError::Full(s) | mpsc::TrySendError::Disconnected(s)) =
                        tx.try_send(stream)
                    {
                        on_full(s);
                    }
                }
                Err(_) => std::thread::sleep(idle),
            }
        }
        drop(tx);
    });
}

/// An RFC 9110 `token`, which methods and header names are.
fn is_token(text: &str) -> bool {
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    !text.is_empty() && text.bytes().all(tchar)
}

/// Reads one request head. Anything two parsers could read differently is refused: chunked
/// bodies, repeated or signed lengths, bare line breaks, odd header names, control characters.
pub fn read_head<R: Read>(
    br: &mut BufReader<R>,
    max_head: usize,
    max_body: usize,
) -> Result<ParsedHead, &'static str> {
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        ensure(head.len() < max_head, "headers_too_large")?;
        match br.read(&mut byte) {
            Ok(0) => return Err("eof_in_headers"),
            Ok(_) => head.push(byte[0]),
            Err(e) => return Err(read_error(&e)),
        }
    }
    let text = std::str::from_utf8(&head[..head.len() - 4]).map_err(|_| "non_utf8_headers")?;
    let broken = |line: &str| line.contains(['\r', '\n']);
    ensure(!text.split("\r\n").any(broken), "bare_cr_or_lf")?;
    let mut lines = text.split("\r\n");
    let request: Vec<&str> = lines.next().unwrap_or_default().split(' ').collect();
    let [method, target, "HTTP/1.1" | "HTTP/1.0"] = request[..] else {
        return Err("invalid_http_version");
    };
    ensure(is_token(method), "invalid_method")?;
    let visible = !target.is_empty() && target.bytes().all(|b| b.is_ascii_graphic());
    ensure(visible, "invalid_target")?;
    let mut headers = BTreeMap::new();
    let mut content_len = 0;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("malformed_header")?;
        ensure(is_token(name), "invalid_header_name")?;
        let printable = value.bytes().all(|b| b == b'\t' || !b.is_ascii_control());
        ensure(printable, "invalid_header_value")?;
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        match name.as_str() {
            "transfer-encoding" => return Err("transfer_encoding_forbidden"),
            "content-length" if headers.contains_key(&name) => {
                return Err("duplicate_content_length");
            }
            "content-length" => {
                let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
                let len = value.parse().ok().filter(|_| digits);
                content_len = len.ok_or("invalid_content_length")?;
                ensure(content_len <= max_body, "body_too_large")?;
            }
            "authorization" | "x-broker-relay-token" | "host" if headers.contains_key(&name) => {
                return Err("duplicate_sensitive_header");
            }
            _ => {}
        }
        headers.insert(name, value.into());
    }
    Ok(ParsedHead {
        method: method.into(),
        target: target.into(),
        headers,
        content_len,
    })
}

/// One HTTP/1.0 request over a Unix socket; returns the body of a 200 answer. `timeout` bounds the
/// whole exchange, from connecting to the last byte of the answer. Only vLLM is ever given a key, so with a `bearer` the peer must be vLLM.
pub fn uds_roundtrip(
    uds: &Path,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &[u8],
    timeout: Duration,
) -> Result<String, &'static str> {
    let deadline = Instant::now() + timeout;
    let auth = bearer.map(|t| format!("Authorization: Bearer {t}\r\n"));
    let request = format!(
        "{method} {path} HTTP/1.0\r\nHost: localhost\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        auth.unwrap_or_default(),
        body.len()
    );
    let mut stream = match bearer {
        Some(_) => uds_peer::connect_by(uds, uds_peer::vllm_peer(), deadline)?,
        None => uds_peer::connect_by(uds, None, deadline)?,
    };
    let mut stream = DeadlineStream {
        inner: &mut stream,
        deadline,
        set_timeout: |s: &mut UnixStream, left| {
            s.set_write_timeout(Some(left))?;
            s.set_read_timeout(Some(left))
        },
    };
    let request = [request.as_bytes(), body].concat();
    stream.write_all(&request).map_err(|_| "uds_write")?;
    let mut raw = String::new();
    let read = stream.take(MAX_UDS_RESPONSE_BYTES).read_to_string(&mut raw);
    read.map_err(|_| "uds_read")?;
    let (head, body) = raw.split_once("\r\n\r\n").ok_or("uds_bad_http")?;
    let ok = head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200");
    ok.then(|| body.into()).ok_or("uds_non_200")
}

/// Asks the Confidential Space launcher for a PKI token over `nonces`. HTTP/1.0 keeps its Go
/// server from answering in chunks, which it otherwise does for tokens over 2 KiB. Neither the
/// audience nor a nonce, which is hex, holds a character that JSON escapes.
pub fn fetch_launcher_pki_token(
    uds: &Path,
    audience: &str,
    nonces: &[String],
    timeout: Duration,
) -> Result<String, &'static str> {
    let nonces = nonces.join(r#"",""#);
    let body = format!(r#"{{"audience":"{audience}","nonces":["{nonces}"],"token_type":"PKI"}}"#);
    let answer = uds_roundtrip(uds, "POST", "/v1/token", None, body.as_bytes(), timeout)?;
    let token = answer.trim();
    let is_b64url = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let mut segments = token.split('.');
    let shaped = token.split('.').count() == 3
        && segments.all(|s| !s.is_empty() && s.bytes().all(is_b64url));
    shaped.then(|| token.into()).ok_or("launcher_malformed_jwt")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn head_error(raw: &str) -> &'static str {
        let mut br = BufReader::new(raw.as_bytes());
        read_head(&mut br, 4096, 4096).err().expect(raw)
    }

    #[test]
    fn read_head_refuses_anything_two_parsers_could_read_differently() {
        for (raw, want) in [
            ("GET /a\nX: y HTTP/1.1\r\n\r\n", "bare_cr_or_lf"),
            ("GET / HTTP/1.1\r\nA: b\nC: d\r\n\r\n", "bare_cr_or_lf"),
            ("GET / HTTP/1.1\r\nA : b\r\n\r\n", "invalid_header_name"),
            ("GET / HTTP/1.1\r\n folded\r\n\r\n", "malformed_header"),
            ("GET  / HTTP/1.1\r\n\r\n", "invalid_http_version"),
            ("GET / HTTP/2\r\n\r\n", "invalid_http_version"),
            ("GET / HTTP/1.1\r\n", "eof_in_headers"),
            (
                "GET / HTTP/1.1\r\nAuthorization: a\r\nauthorization: b\r\n\r\n",
                "duplicate_sensitive_header",
            ),
            (
                "POST / HTTP/1.1\r\nContent-Length: +2\r\n\r\n{}",
                "invalid_content_length",
            ),
            (
                "POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
                "duplicate_content_length",
            ),
            (
                "POST / HTTP/1.1\r\nContent-Length: 4097\r\n\r\n",
                "body_too_large",
            ),
        ] {
            assert_eq!(head_error(raw), want, "{raw:?}");
        }
        let endless = "A".repeat(5000);
        assert_eq!(head_error(&endless), "headers_too_large");
    }

    /// Found by fuzzing: a NUL or another control character got through in the method, the target and
    /// the values.
    #[test]
    fn read_head_refuses_control_characters_everywhere() {
        let controls = (0..0x20).chain([0x7f]).map(char::from);
        for c in controls.filter(|c| !"\r\n".contains(*c)) {
            for (raw, want) in [
                (format!("G{c}ET / HTTP/1.1\r\n\r\n"), "invalid_method"),
                (format!("{c}GET / HTTP/1.1\r\n\r\n"), "invalid_method"),
                (format!("GET /a{c} HTTP/1.1\r\n\r\n"), "invalid_target"),
                (
                    format!("GET / HTTP/1.1\r\nX{c}: y\r\n\r\n"),
                    "invalid_header_name",
                ),
            ] {
                assert_eq!(head_error(&raw), want, "{raw:?}");
            }
            if c != '\t' {
                for value in [format!("a{c}b"), format!("{c}"), format!("a{c}")] {
                    let raw = format!("GET / HTTP/1.1\r\nX: {value}\r\n\r\n");
                    assert_eq!(head_error(&raw), "invalid_header_value", "{raw:?}");
                }
            }
        }
        for (raw, want) in [
            (" / HTTP/1.1\r\n\r\n", "invalid_method"),
            ("G(T / HTTP/1.1\r\n\r\n", "invalid_method"),
            ("G\u{c9}T / HTTP/1.1\r\n\r\n", "invalid_method"),
            ("GET  HTTP/1.1\r\n\r\n", "invalid_target"),
            ("GET /\u{e9} HTTP/1.1\r\n\r\n", "invalid_target"),
            ("GET / HTTP/1.1\r\n: y\r\n\r\n", "invalid_header_name"),
        ] {
            assert_eq!(head_error(raw), want, "{raw:?}");
        }
        // A tab is allowed inside a value and around it.
        let raw = "M-SEARCH /a?b=%00~ HTTP/1.1\r\nX:\ta\tb c~\t\r\nY: \u{e9}\r\n\r\n";
        let head = read_head(&mut BufReader::new(raw.as_bytes()), 4096, 0);
        let head = head.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((&*head.method, &*head.target), ("M-SEARCH", "/a?b=%00~"));
        assert_eq!(
            (&*head.headers["x"], &*head.headers["y"]),
            ("a\tb c~", "\u{e9}")
        );
    }

    /// Step 0: a body whose length two parsers read differently is how requests are smuggled, so no
    /// spelling of the header is read, with or without a length beside it.
    #[test]
    fn read_head_refuses_transfer_encoding_in_every_spelling() {
        for line in [
            "Transfer-Encoding: chunked",
            "transfer-encoding: chunked",
            "TRANSFER-ENCODING: Chunked",
            "Transfer-Encoding:chunked",
            "Transfer-Encoding: identity",
            "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding:",
        ] {
            for head in [
                format!("{line}\r\n"),
                format!("Content-Length: 5\r\n{line}\r\n"),
                format!("{line}\r\nContent-Length: 5\r\n"),
            ] {
                let raw = format!("POST /park HTTP/1.1\r\n{head}\r\n0\r\n\r\n");
                assert_eq!(head_error(&raw), "transfer_encoding_forbidden", "{raw:?}");
            }
        }
        for (line, want) in [
            ("Transfer-Encoding : chunked", "invalid_header_name"),
            (" Transfer-Encoding: chunked", "invalid_header_name"),
            ("X: y\nTransfer-Encoding: chunked", "bare_cr_or_lf"),
        ] {
            let raw = format!("POST /park HTTP/1.1\r\n{line}\r\n\r\n");
            assert_eq!(head_error(&raw), want, "{raw:?}");
        }
    }

    #[test]
    fn trickled_bytes_stop_at_the_total_deadline() {
        /// One byte per read, each well inside any per-read timeout.
        struct Trickle(usize);
        impl Read for Trickle {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(1));
                self.0 += 1;
                buf[0] = b'A';
                Ok(1)
            }
        }
        let mut slow = Trickle(0);
        let left = std::cell::RefCell::new(Vec::new());
        let mut br = BufReader::new(DeadlineStream {
            inner: &mut slow,
            deadline: Instant::now() + Duration::from_millis(200),
            set_timeout: |_: &mut Trickle, d| {
                left.borrow_mut().push(d);
                Ok(())
            },
        });
        let res = read_head(&mut br, 1 << 20, 0);
        assert_eq!(res.err(), Some("conn_deadline_exceeded"));
        assert!(left.borrow().len() > 1 && left.borrow().is_sorted_by(|a, b| a > b));

        // A socket whose timeout cannot be set is dropped, never read without a bound.
        let mut ready = &b"GET / HTTP/1.1\r\n\r\n"[..];
        let mut br = BufReader::new(DeadlineStream {
            inner: &mut ready,
            deadline: Instant::now() + Duration::from_secs(5),
            set_timeout: |_: &mut &[u8], _| Err(io::Error::other("no timeout")),
        });
        let res = read_head(&mut br, 4096, 0);
        assert_eq!(res.err(), Some("io_read_failed"));
    }

    /// S6: a timeout for each write lets a peer that takes a few bytes at a time hold on for ever.
    #[test]
    fn a_reader_that_takes_bytes_slowly_stops_at_the_total_deadline() {
        struct Sip(usize);
        impl Write for Sip {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(1));
                self.0 += 1;
                Ok(1)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut slow = Sip(0);
        let mut out = DeadlineStream {
            inner: &mut slow,
            deadline: Instant::now() + Duration::from_millis(200),
            set_timeout: |_: &mut Sip, _| Ok(()),
        };
        let res = out.write_all(&answer(200, &[4; 1 << 20]));
        assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!((2..=200).contains(&slow.0), "{}", slow.0);
    }

    #[test]
    fn answers_name_the_kind_of_their_body() {
        let json = String::from_utf8(answer(400, &error_body("error", "bad"))).unwrap();
        let head = "HTTP/1.1 400 \r\nContent-Type: application/json\r\nContent-Length: 15\r\n";
        assert!(json.starts_with(head) && json.ends_with("\r\n\r\n{\"error\":\"bad\"}"));
        let binary = String::from_utf8(answer(200, b"\x04")).unwrap();
        assert!(binary.contains("application/octet-stream") && binary.ends_with("\r\n\r\n\x04"));
    }

    /// B-M1: the first request to vLLM carries its key, so it must not follow a link somewhere else.
    #[test]
    fn a_key_is_not_sent_through_a_link() {
        let dir = std::env::temp_dir().join(format!("tl-http1-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (real, link) = (dir.join("real.sock"), dir.join("vllm.sock"));
        let listener = UnixListener::bind(&real).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let limit = Duration::from_secs(5);
        let asked = uds_roundtrip(&link, "GET", "/health", Some("key"), &[], limit);
        assert_eq!(asked, Err("uds_not_a_socket"));
        let nobody = listener.accept().unwrap_err();
        assert_eq!(nobody.kind(), ErrorKind::WouldBlock);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// H3: only the exchange had a deadline, not the connection. On Linux a launcher that accepts nobody
    /// then held up the start, or the one thread that refreshes the token, for good.
    #[test]
    fn a_launcher_that_accepts_nobody_or_says_nothing_is_given_up_at_the_deadline() {
        let dir = std::env::temp_dir().join(format!("tl-http1-full-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("teeserver.sock");
        let nonces = ["n1".to_string()];
        let limit = Duration::from_millis(300);
        let fetch = || {
            let start = Instant::now();
            let failed = fetch_launcher_pki_token(&sock, "aud", &nonces, limit).unwrap_err();
            assert!(start.elapsed() < Duration::from_secs(5), "{failed}");
            failed
        };
        assert_eq!(fetch(), "uds_connect", "nothing is there");

        // The connection waits in the queue, where it can be written to, but no answer ever comes.
        let listener = UnixListener::bind(&sock).unwrap();
        assert_eq!(fetch(), "uds_read");

        let queued = uds_peer::fill_queue(&listener, &sock);
        assert_eq!(fetch(), "uds_connect", "the queue is full");
        let start = Instant::now();
        let asked = uds_roundtrip(&sock, "GET", "/health", Some("key"), &[], limit);
        assert_eq!(asked, Err("uds_connect"));
        assert!(start.elapsed() < Duration::from_secs(5));

        // A listener that is gone leaves its file behind.
        drop((queued, listener));
        assert_eq!(fetch(), "uds_connect");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn launcher_tokens_must_look_like_a_jwt() {
        let dir = std::env::temp_dir().join(format!("tl-http1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("teeserver.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let answers = ["eyJ0.eyJw.sig_1-2", "eyJ0.eyJw", "eyJ0..sig", "a.b.c\nd"];
        let server = std::thread::spawn(move || {
            answers.map(|token| {
                let (mut s, _) = listener.accept().unwrap();
                let mut br = BufReader::new(&s);
                let head = read_head(&mut br, 4096, 4096).unwrap();
                let mut body = vec![0; head.content_len];
                br.read_exact(&mut body).unwrap();
                let len = token.len();
                let head_out = format!("HTTP/1.0 200 OK\r\nContent-Length: {len}\r\n\r\n");
                s.write_all((head_out + token).as_bytes()).unwrap();
                crate::testkit::end_answer(s);
                (head.target, String::from_utf8(body).unwrap())
            })
        });
        let nonces = ["n1".to_string()];
        let fetch = || fetch_launcher_pki_token(&sock, "aud", &nonces, Duration::from_secs(5));
        assert_eq!(fetch(), Ok("eyJ0.eyJw.sig_1-2".into()));
        for _ in 1..4 {
            assert_eq!(fetch(), Err("launcher_malformed_jwt"));
        }
        let (target, body) = server.join().unwrap()[0].clone();
        let want = r#"{"audience":"aud","nonces":["n1"],"token_type":"PKI"}"#;
        assert_eq!((target.as_str(), body.as_str()), ("/v1/token", want));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn serve_pool_with_full_invokes_on_full_without_blocking() {
        use std::sync::{Arc, Barrier};
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let mut items = vec![1usize, 2, 3].into_iter();
        let rejected = Mutex::new(Vec::new());
        let handled = Mutex::new(Vec::new());
        let (entered_w, release_w) = (entered.clone(), release.clone());
        let mut first = true;
        serve_pool_with_full(
            1,
            1,
            Duration::from_millis(5),
            || {
                let next = items.next()?;
                if first {
                    first = false;
                } else if next == 2 {
                    entered.wait(); // ensure item 1 is held by the single worker thread
                }
                Some(Ok(next))
            },
            |full| {
                rejected.lock().unwrap().push(full);
                release.wait(); // unblock worker once overflow fired immediately
            },
            |item| {
                if item == 1 {
                    entered_w.wait();
                    release_w.wait();
                }
                handled.lock().unwrap().push(item);
            },
        );
        assert_eq!(*rejected.lock().unwrap(), vec![3]);
        assert_eq!(*handled.lock().unwrap(), vec![1, 2]);
    }
}
