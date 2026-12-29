//! One HTTP/1.1 request over a connection that ends with it. The reader is strict and bounded, and it
//! follows nothing: a redirect is a refusal like any other, so no token ever goes where a server
//! points. What says yes must say how long it is, or, if it is small, come in chunks. Of a refusal only
//! its status leaves this file, and its reason if that is one of [`REASONS`].
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

use tl_tee_core::json::Obj;
use zeroize::{Zeroize, Zeroizing};

use crate::ensure;

const MAX_HEAD_BYTES: usize = 16 * 1024;
/// How much of a refusal's body is looked at for its code.
const MAX_REFUSAL_BYTES: usize = 4096;
const COPY_BYTES: usize = 64 * 1024;
const ATTEMPTS: u32 = 5;
const LONGEST_PAUSE: u32 = 15;

/// The reasons of the broker and the scheduler that are passed on. Any other word of a server stays
/// here: PID 1 says nothing that was not written into it.
const REASONS: [&str; 49] = [
    "attempt_id_mismatch",
    "attestation_rate_limited",
    "batch_id_mismatch",
    "batch_not_found",
    "batch_not_reserved",
    "batch_worker_mismatch",
    "boot_token_stale",
    "broker_bad_response",
    "broker_timeout",
    "broker_unattested",
    "broker_unavailable",
    "bundle_not_found",
    "burned_table_full",
    "challenge_superseded",
    "challenge_table_full",
    "challenge_unknown_or_used",
    "clock_behind_attestation",
    "clock_jumped",
    "conn_deadline_exceeded",
    "grant_not_found",
    "grant_not_found_or_consumed",
    "instance_id_already_burned",
    "invalid_slot_done_signature",
    "job_binding_mismatch",
    "job_not_claimed",
    "job_not_found",
    "missing_nonce",
    "rate_limited",
    "release_superseded",
    "result_part_too_large",
    "result_too_large",
    "server_busy",
    "stale_attempt",
    "unauthorized",
    "unexpected_body",
    "unknown_route",
    "v4_not_configured",
    "worker_attestation_invalid",
    "worker_image_rejected_by_grant",
    "worker_instance_id_mismatch",
    "worker_key_already_pinned",
    "worker_key_not_attested",
    "worker_not_found",
    "worker_not_registered",
    "worker_policy_expired",
    "worker_protocol_mismatch",
    "worker_terminated",
    "worker_upload_failed",
    "worker_weights_rejected_by_grant",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The server's refusal: its status, and its reason if that is one of [`REASONS`].
    Status(u16, Option<&'static str>),
    /// No whole answer came, or one that breaks the rules here.
    Broken(&'static str),
    /// PID 1 did not even ask: the code says what kept it, such as a token that it could not get.
    NotSent(&'static str),
}

impl From<&'static str> for HttpError {
    fn from(code: &'static str) -> Self {
        Self::Broken(code)
    }
}

impl HttpError {
    /// A refusal of what was asked stays one however often it is asked.
    fn is_final(&self) -> bool {
        match self {
            Self::Status(status, _) => *status < 500 && ![408, 429].contains(status),
            Self::Broken(_) => false,
            Self::NotSent(_) => true,
        }
    }

    /// What may be reported: `what` failed, and how.
    pub fn code(&self, what: &str) -> String {
        match self {
            Self::Status(status, None) => format!("{what}_{status}"),
            Self::Status(status, Some(code)) => format!("{what}_{status}_{code}"),
            Self::Broken(code) => format!("{what}_{code}"),
            Self::NotSent(code) => code.to_string(),
        }
    }
}

/// Counts failures and pauses between tries, longer each time. `second` is a second, but for tests.
pub struct Patience {
    second: Duration,
    failures: u32,
}

impl Patience {
    pub fn new(second: Duration) -> Self {
        Self {
            second,
            failures: 0,
        }
    }

    /// Whether to try again after `error`. Waits first if so.
    fn again(&mut self, error: &HttpError) -> bool {
        self.failures += 1;
        if error.is_final() || self.failures >= ATTEMPTS {
            return false;
        }
        std::thread::sleep(self.second * LONGEST_PAUSE.min(1 << self.failures));
        true
    }

    /// Whether to try again after `error` while staying strictly before `deadline` with at least
    /// `min_attempt` left after the backoff pause. Returns `false` immediately (without sleeping)
    /// if `remaining < pause + min_attempt`, preventing a doomed retry with too little budget left.
    fn again_until(&mut self, error: &HttpError, deadline: Instant, min_attempt: Duration) -> bool {
        self.failures += 1;
        if error.is_final() || self.failures >= ATTEMPTS {
            return false;
        }
        let pause = self.second * LONGEST_PAUSE.min(1 << self.failures);
        let needed = pause.saturating_add(min_attempt);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < needed || (needed.is_zero() && remaining.is_zero()) {
            return false;
        }
        std::thread::sleep(pause);
        true
    }
}

/// Does `work`, again if the network or the server failed. All of it must be safe to repeat.
pub fn persist<T>(
    second: Duration,
    mut work: impl FnMut() -> Result<T, HttpError>,
) -> Result<T, HttpError> {
    let mut patience = Patience::new(second);
    loop {
        match work() {
            Err(error) if patience.again(&error) => {}
            done => return done,
        }
    }
}

/// Like [`persist`], but strictly bounded by `deadline`: never begins an attempt unless at least
/// `min_attempt` remains before `deadline` (and never when `deadline` has passed), and never
/// sleeps into a window smaller than `min_attempt`.
pub fn persist_until<T>(
    second: Duration,
    deadline: Instant,
    min_attempt: Duration,
    expired_code: &'static str,
    mut work: impl FnMut() -> Result<T, HttpError>,
) -> Result<T, HttpError> {
    let mut patience = Patience::new(second);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || remaining < min_attempt {
            return Err(HttpError::NotSent(expired_code));
        }
        match work() {
            Err(error) if patience.again_until(&error, deadline, min_attempt) => {}
            done => return done,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Body<'a> {
    Bytes(&'a [u8]),
    /// This many bytes of the file from this place on. They are read anew for every request.
    Part(&'a File, u64, u64),
}

impl Body<'_> {
    pub const NONE: Self = Body::Bytes(&[]);

    fn len(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::Part(_, _, len) => *len,
        }
    }

    fn write_to(&self, stream: &mut impl Write) -> io::Result<()> {
        match *self {
            Self::Bytes(bytes) => stream.write_all(bytes),
            Self::Part(mut file, from, mut left) => {
                file.seek(SeekFrom::Start(from))?;
                let mut buf = vec![0; COPY_BYTES];
                while left > 0 {
                    let part = &mut buf[..left.min(COPY_BYTES as u64) as usize];
                    file.read_exact(part)?;
                    stream.write_all(part)?;
                    left -= part.len() as u64;
                }
                Ok(())
            }
        }
    }
}

pub struct Request<'a> {
    pub method: &'static str,
    /// The path and query, already encoded.
    pub target: &'a str,
    pub headers: &'a [(&'static str, &'a str)],
    pub body: Body<'a>,
}

impl Request<'_> {
    /// The head, refused if anything in it could be read as a second header or request.
    fn head(&self, host: &str, range: Option<u64>) -> Result<Zeroizing<String>, &'static str> {
        let visible = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic());
        let target_ok = self.target.starts_with('/') && visible(self.target);
        ensure(target_ok && visible(host), "bad_request_target")?;
        let printable = |text: &str| text.bytes().all(|b| b == b' ' || b.is_ascii_graphic());
        let values_ok = self.headers.iter().all(|(_, value)| printable(value));
        ensure(values_ok, "bad_request_header")?;
        let mut head = Zeroizing::new(String::with_capacity(MAX_HEAD_BYTES));
        let mut line = |parts: &[&str]| {
            for part in parts {
                head.push_str(part);
            }
            head.push_str("\r\n");
        };
        line(&[self.method, " ", self.target, " HTTP/1.1"]);
        line(&["Host: ", host]);
        line(&["Connection: close"]);
        line(&["Accept-Encoding: identity"]);
        if self.method != "GET" {
            line(&["Content-Length: ", &self.body.len().to_string()]);
        }
        if let Some(from) = range {
            line(&["Range: bytes=", &from.to_string(), "-"]);
        }
        for (name, value) in self.headers {
            line(&[name, ": ", value]);
        }
        line(&[]);
        Ok(head)
    }
}

/// The status line and the headers that matter here.
struct Head {
    status: u16,
    headers: BTreeMap<&'static str, String>,
    /// One of these came twice, and could be read in two ways.
    repeated: bool,
}

/// These say what the body is, and the last one who sent it.
const KNOWN_HEADERS: [&str; 5] = [
    "content-length",
    "transfer-encoding",
    "content-range",
    "content-encoding",
    "metadata-flavor",
];

impl Head {
    fn get(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    /// How long the body of an answer is that says yes. One that lasts until the connection ends cannot
    /// be told from one that was cut.
    fn length(&self) -> Result<u64, &'static str> {
        ensure(!self.repeated, "repeated_answer_header")?;
        let coding = self.get("transfer-encoding");
        ensure(coding.is_none(), "answer_in_chunks")?;
        self.check_not_encoded()?;
        let length = self.get("content-length").ok_or("answer_without_length")?;
        decimal(length).ok_or("bad_answer_length")
    }

    /// The same for a small answer, or `None` if it comes in chunks: Google's servers send some so whose
    /// length they do not know at first. One that has both a length and chunks is refused, as two readers
    /// could end it at two places.
    fn length_or_chunks(&self) -> Result<Option<u64>, &'static str> {
        if !self.is_in_chunks() || self.get("content-length").is_some() {
            return self.length().map(Some);
        }
        ensure(!self.repeated, "repeated_answer_header")?;
        self.check_not_encoded().map(|()| None)
    }

    /// Whether chunks are the one coding of the body. Its name may be in any case (RFC 9112, 7).
    fn is_in_chunks(&self) -> bool {
        let coding = self.get("transfer-encoding");
        coding.is_some_and(|coding| coding.eq_ignore_ascii_case("chunked"))
    }

    fn check_not_encoded(&self) -> Result<(), &'static str> {
        let coding = self.get("content-encoding");
        ensure(coding.is_none_or(|c| c == "identity"), "answer_encoded")
    }
}

fn read_failed(error: &io::Error) -> &'static str {
    match error.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "read_timed_out",
        ErrorKind::UnexpectedEof => "answer_cut_short",
        _ => "read_failed",
    }
}

fn read_head(br: &mut impl Read) -> Result<Head, &'static str> {
    let mut raw = Vec::with_capacity(1024);
    let mut byte = [0];
    while !raw.ends_with(b"\r\n\r\n") {
        ensure(raw.len() < MAX_HEAD_BYTES, "answer_head_too_large")?;
        br.read_exact(&mut byte).map_err(|e| read_failed(&e))?;
        raw.push(byte[0]);
    }
    let text = std::str::from_utf8(&raw[..raw.len() - 4]).map_err(|_| "bad_answer_head")?;
    let allowed = |line: &str| line.chars().all(|c| c == '\t' || !c.is_control());
    ensure(text.split("\r\n").all(allowed), "bad_answer_head")?;
    let mut lines = text.split("\r\n");
    let status = status_of(lines.next().unwrap_or_default()).ok_or("bad_status_line")?;
    let (mut headers, mut repeated) = (BTreeMap::new(), false);
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("bad_answer_head")?;
        let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        ensure(
            !name.is_empty() && name.bytes().all(token),
            "bad_answer_head",
        )?;
        let name = name.to_ascii_lowercase();
        if let Some(known) = KNOWN_HEADERS.into_iter().find(|known| *known == name) {
            let value = value.trim_matches([' ', '\t']).to_string();
            repeated |= headers.insert(known, value).is_some();
        }
    }
    Ok(Head {
        status,
        headers,
        repeated,
    })
}

/// `HTTP/1.1 200` and a reason or none. An interim answer (1xx) was never asked for.
fn status_of(line: &str) -> Option<u16> {
    let rest = line.strip_prefix("HTTP/1.1 ");
    let rest = rest.or(line.strip_prefix("HTTP/1.0 "))?;
    let (digits, reason) = rest.split_at_checked(3)?;
    let ended = reason.is_empty() || reason.starts_with(' ');
    let status = decimal(digits).filter(|_| ended)?;
    u16::try_from(status)
        .ok()
        .filter(|s| (200..600).contains(s))
}

/// Digits only: `parse` alone would also take a sign.
fn decimal(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    text.parse().ok().filter(|_| digits)
}

/// The start, end and total of `bytes 5-9/10`.
fn content_range(value: &str) -> Option<[u64; 3]> {
    let (span, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (from, to) = span.split_once('-')?;
    Some([decimal(from)?, decimal(to)?, decimal(total)?])
}

/// Reads ahead, as `BufReader` does, but keeps nothing of what it has handed on, and wipes the rest at
/// its end: the metadata server's answers are tokens, and they come through here.
struct Wiped<S> {
    from: S,
    buf: Zeroizing<Vec<u8>>,
    /// What was read ahead and not handed on yet.
    ready: std::ops::Range<usize>,
}

impl<S> Wiped<S> {
    fn new(from: S) -> Self {
        Self {
            from,
            buf: Zeroizing::new(vec![0; MAX_HEAD_BYTES]),
            ready: 0..0,
        }
    }
}

impl<S: Read> Read for Wiped<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.ready.is_empty() {
            // A large part goes straight to where it belongs.
            if out.len() >= self.buf.len() {
                return self.from.read(out);
            }
            self.ready = 0..self.from.read(&mut self.buf)?;
        }
        let ready = &mut self.buf[self.ready.clone()];
        let n = ready.len().min(out.len());
        out[..n].copy_from_slice(&ready[..n]);
        ready[..n].zeroize();
        self.ready.start += n;
        Ok(n)
    }
}

/// The body of an answer whose length was given, and exactly that much of it: an early end is an
/// error.
pub struct Exact<S> {
    from: Wiped<S>,
    left: u64,
}

impl<S> Exact<S> {
    fn new(head: &Head, from: Wiped<S>) -> Result<Self, &'static str> {
        let left = head.length()?;
        Ok(Self { from, left })
    }
}

impl<S: Read> Read for Exact<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let most = usize::try_from(self.left).map_or(buf.len(), |left| left.min(buf.len()));
        if most == 0 {
            // What the connection does after the body is no concern of the body's.
            return Ok(0);
        }
        let n = self.from.read(&mut buf[..most])?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// Sends the request and reads the answer's head. Only a 2xx is an answer; the rest are errors. How long
/// its body is, whoever calls this must find out.
fn exchange<S: Read + Write>(
    mut stream: S,
    host: &str,
    request: &Request<'_>,
    range: Option<u64>,
) -> Result<(Head, Wiped<S>), HttpError> {
    let head = request.head(host, range).map_err(HttpError::NotSent)?;
    let sent = stream.write_all(head.as_bytes());
    let sent = sent.and_then(|()| request.body.write_to(&mut stream));
    let sent = sent.and_then(|()| stream.flush());
    let mut from = Wiped::new(stream);
    // A server may refuse a body before it has read all of it, and its reason is the better one.
    let head = read_head(&mut from).map_err(|code| match sent {
        Ok(()) => code,
        Err(_) => "write_failed",
    })?;
    match head.status {
        200..300 => {
            sent.map_err(|_| "write_failed")?;
            Ok((head, from))
        }
        300..400 => Err(HttpError::Status(head.status, None)),
        // However its body comes, the status decides, and with it whether to ask again.
        status => Err(HttpError::Status(status, reason(&mut from, &head))),
    }
}

/// The reason in the JSON of a refusal: the broker calls it `error` and the scheduler `detail`.
/// Google's own servers send a page in HTML instead, often in chunks.
fn reason(from: &mut impl Read, head: &Head) -> Option<&'static str> {
    let mut raw = Zeroizing::new(Vec::new());
    match (head.get("content-length"), head.get("transfer-encoding")) {
        _ if head.repeated => return None,
        (Some(length), None) => {
            let length = decimal(length).and_then(|len| usize::try_from(len).ok());
            raw.resize(length.filter(|len| *len <= MAX_REFUSAL_BYTES)?, 0);
            from.read_exact(&mut raw).ok()?;
        }
        (None, _) if head.is_in_chunks() => read_chunks(from, MAX_REFUSAL_BYTES, &mut raw).ok()?,
        _ => return None,
    }
    let mut doc = Obj::parse_strict(&raw).ok()?;
    let mut fields = ["error", "detail"].into_iter();
    let field = fields.find(|f| doc.0.contains_key(*f))?;
    let given: String = doc.take(field).ok()?;
    REASONS.into_iter().find(|known| *known == given)
}

/// Sends the request and returns the whole answer, which may have at most `max` bytes.
pub fn ask<S: Read + Write>(
    stream: S,
    host: &str,
    request: &Request<'_>,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    ask_as(stream, host, request, max, None)
}

/// The same of the VM's metadata server, which puts its name on every answer. A proxy that was asked
/// by mistake, or anybody else at its address, does not.
pub fn ask_metadata<S: Read + Write>(
    stream: S,
    host: &str,
    request: &Request<'_>,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    ask_as(stream, host, request, max, Some("Google"))
}

fn ask_as<S: Read + Write>(
    stream: S,
    host: &str,
    request: &Request<'_>,
    max: usize,
    flavor: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let (head, mut from) = exchange(stream, host, request, None)?;
    let length = head.length_or_chunks()?;
    ensure(head.status != 206, "unasked_range")?;
    let known = flavor.is_none() || head.get("metadata-flavor") == flavor;
    ensure(known, "not_the_metadata_server")?;
    let Some(length) = length else {
        // All the room at once: growing would leave a copy of a token behind.
        let mut whole = Zeroizing::new(Vec::with_capacity(max));
        read_chunks(&mut from, max, &mut whole)?;
        return Ok(whole);
    };
    let len = usize::try_from(length).ok().filter(|len| *len <= max);
    let mut whole = Zeroizing::new(vec![0; len.ok_or("answer_too_large")?]);
    from.read_exact(&mut whole).map_err(|e| read_failed(&e))?;
    Ok(whole)
}

/// Asks for a large file whose size is known, from byte `from` on, and returns the rest of it as it
/// comes. The answer must be exactly that part of a file of exactly that size.
pub fn fetch<S: Read + Write>(
    stream: S,
    host: &str,
    request: &Request<'_>,
    from: u64,
    size: u64,
) -> Result<Exact<S>, HttpError> {
    let (head, body) = exchange(stream, host, request, (from > 0).then_some(from))?;
    let body = Exact::new(&head, body)?;
    let range = head.get("content-range");
    let right_part = match from {
        0 => head.status == 200 && range.is_none(),
        _ => {
            let want = size.checked_sub(1).map(|last| [from, last, size]);
            head.status == 206 && range.and_then(content_range) == want
        }
    };
    ensure(right_part, "wrong_range")?;
    ensure(Some(body.left) == size.checked_sub(from), "wrong_length")?;
    Ok(body)
}

/// Like [`fetch`], for a file whose size only the server knows. It may have at most `max` bytes.
pub fn fetch_unsized<S: Read + Write>(
    stream: S,
    host: &str,
    request: &Request<'_>,
    max: u64,
) -> Result<Exact<S>, HttpError> {
    let (head, body) = exchange(stream, host, request, None)?;
    let body = Exact::new(&head, body)?;
    ensure(head.status == 200, "wrong_range")?;
    ensure(body.left <= max, "answer_too_large")?;
    Ok(body)
}

/// Chunks without extensions or trailers, `max` bytes in all. Only a small answer or a refusal may come
/// in them.
fn read_chunks(
    from: &mut impl Read,
    max: usize,
    body: &mut Zeroizing<Vec<u8>>,
) -> Result<(), &'static str> {
    let mut exact = |buf: &mut [u8]| from.read_exact(buf).map_err(|e| read_failed(&e));
    loop {
        let (mut size, mut digits, mut byte) = (0usize, 0, [0]);
        loop {
            exact(&mut byte)?;
            let Some(digit) = char::from(byte[0]).to_digit(16) else {
                break;
            };
            digits += 1;
            ensure(digits <= 8, "bad_chunk")?;
            size = size * 16 + digit as usize;
        }
        let mut end = [0];
        exact(&mut end)?;
        ensure(digits > 0 && [byte[0], end[0]] == *b"\r\n", "bad_chunk")?;
        let start = body.len();
        ensure(size <= max - start, "answer_too_large")?;
        body.resize(start + size, 0);
        exact(&mut body[start..])?;
        let mut end = [0; 2];
        exact(&mut end)?;
        ensure(end == *b"\r\n", "bad_chunk")?;
        if size == 0 {
            return Ok(());
        }
    }
}

/// Reads one large file over as many connections as it takes. `open` asks for the file from a given
/// byte on. After a break the next connection goes on exactly there, so whoever hashes what comes out
/// hashes the file once. It gives up after a refusal, after [`ATTEMPTS`] failures without a byte
/// between them, or at `until`, however well it goes, and tells `gave_up` why.
pub struct Resuming<R, O, G> {
    open: O,
    gave_up: G,
    body: Option<R>,
    at: u64,
    size: u64,
    patience: Patience,
    until: Instant,
}

impl<R: Read, O: FnMut(u64) -> Result<R, HttpError>, G: FnMut(&HttpError)> Resuming<R, O, G> {
    pub fn new(size: u64, second: Duration, until: Instant, open: O, gave_up: G) -> Self {
        Self {
            open,
            gave_up,
            body: None,
            at: 0,
            size,
            patience: Patience::new(second),
            until,
        }
    }

    fn next(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        let body = match &mut self.body {
            Some(body) => body,
            None => self.body.insert((self.open)(self.at)?),
        };
        Ok(body.read(buf).map_err(|e| read_failed(&e))?)
    }
}

impl<R: Read, O: FnMut(u64) -> Result<R, HttpError>, G: FnMut(&HttpError)> Read
    for Resuming<R, O, G>
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at == self.size || buf.is_empty() {
            return Ok(0);
        }
        loop {
            // Also while every read brings something: a server that sends a little at a time would
            // otherwise have the limit of each connection, one after the other, for each file.
            if Instant::now() >= self.until {
                self.body = None;
                (self.gave_up)(&HttpError::Broken("took_too_long"));
                return Err(ErrorKind::TimedOut.into());
            }
            let error = match self.next(buf) {
                Ok(0) => HttpError::Broken("answer_cut_short"),
                Ok(n) => {
                    self.at += n as u64;
                    self.patience.failures = 0;
                    return Ok(n);
                }
                Err(error) => error,
            };
            self.body = None;
            if Instant::now() >= self.until || !self.patience.again(&error) {
                (self.gave_up)(&error);
                return Err(ErrorKind::ConnectionAborted.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{Endpoint, Limits};
    use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream};
    use std::sync::Mutex;
    use std::thread;

    const QUICK: Limits = Limits {
        connect: Duration::from_secs(5),
        idle: Duration::from_secs(5),
        total: Duration::from_secs(10),
    };
    const TICK: Duration = Duration::from_millis(1);

    /// A server that has already answered. Keeps what it is sent.
    struct Said<'a>(&'a [u8], Vec<u8>);

    impl Read for Said<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Said<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.1.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    const GET: Request<'_> = Request {
        method: "GET",
        target: "/a?b=c",
        headers: &[],
        body: Body::NONE,
    };

    fn small(answer: &str, max: usize) -> Result<String, HttpError> {
        let got = ask(Said(answer.as_bytes(), vec![]), "h", &GET, max)?;
        Ok(String::from_utf8(got.to_vec()).unwrap())
    }

    fn broken<T>(code: &'static str) -> Result<T, HttpError> {
        Err(HttpError::Broken(code))
    }

    #[test]
    fn a_request_is_written_exactly_once_and_nothing_in_it_can_add_a_header() {
        let path = std::env::temp_dir().join(format!("tl-http-body-{}", std::process::id()));
        std::fs::write(&path, b"0123456789").unwrap();
        let file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let headers = [("Authorization", "Bearer t"), ("X-Attempt-Id", "a-1")];
        let want =
            "PUT /p HTTP/1.1\r\nHost: h\r\nConnection: close\r\nAccept-Encoding: identity\r\n\
            Content-Length: 4\r\nAuthorization: Bearer t\r\nX-Attempt-Id: a-1\r\n\r\n3456";
        // Twice, as after a failure: the file is read from the same place again.
        for body in [
            Body::Part(&file, 3, 4),
            Body::Bytes(b"3456"),
            Body::Part(&file, 3, 4),
        ] {
            let request = Request {
                method: "PUT",
                target: "/p",
                headers: &headers,
                body,
            };
            let mut server = Said(b"HTTP/1.1 201 \r\nContent-Length: 0\r\n\r\n", vec![]);
            struct Lent<'a, 'b>(&'a mut Said<'b>);
            impl Read for Lent<'_, '_> {
                fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                    self.0.read(buf)
                }
            }
            impl Write for Lent<'_, '_> {
                fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                    self.0.write(buf)
                }
                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }
            assert!(ask(Lent(&mut server), "h", &request, 0).unwrap().is_empty());
            assert_eq!(std::str::from_utf8(&server.1).unwrap(), want);
        }
        // A file that is shorter than was said must not leave a request half sent and believed.
        let short = Request {
            method: "PUT",
            target: "/p",
            headers: &[],
            body: Body::Part(&file, 8, 4),
        };
        let answer = Said(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", vec![]);
        assert_eq!(ask(answer, "h", &short, 9), broken("write_failed"));

        for target in [
            "",
            "a",
            "/a b",
            "/a\r\nX: y",
            "/a\n",
            "/\u{e9}",
            "http://x/",
        ] {
            let request = Request { target, ..GET };
            let refused = ask(Said(b"", vec![]), "h", &request, 9);
            let want = Err(HttpError::NotSent("bad_request_target"));
            assert_eq!(refused, want, "{target:?}");
        }
        for value in ["a\r\nX: y", "a\nb", "a\0", "\u{e9}"] {
            let headers = [("Authorization", value)];
            let request = Request {
                headers: &headers,
                ..GET
            };
            let refused = ask(Said(b"", vec![]), "h", &request, 9);
            let want = Err(HttpError::NotSent("bad_request_header"));
            assert_eq!(refused, want, "{value:?}");
        }
    }

    #[test]
    fn a_small_answer_comes_with_its_length() {
        for (answer, want) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", "hello"),
            (
                "HTTP/1.0 200\r\ncontent-length:5\r\n\r\nhello, and more",
                "hello",
            ),
            ("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n", ""),
            (
                "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 1\r\n\r\na",
                "a",
            ),
            // Two of a header that decides nothing.
            (
                "HTTP/1.1 200 OK\r\nX: 1\r\nX: 2\r\nContent-Length: 0\r\n\r\n",
                "",
            ),
        ] {
            assert_eq!(small(answer, 5).unwrap(), want, "{answer:?}");
        }
    }

    /// Whatever two readers could understand in two ways is no answer.
    #[test]
    fn an_answer_that_could_be_read_in_two_ways_is_refused() {
        for (head, body, code) in [
            (
                "Content-Length: 1\r\nContent-Length: 1",
                "a",
                "repeated_answer_header",
            ),
            (
                "Content-Length: 1\r\ncontent-length: 2",
                "ab",
                "repeated_answer_header",
            ),
            (
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
                "0\r\n\r\n",
                "repeated_answer_header",
            ),
            (
                "Content-Length: 3\r\nTransfer-Encoding: chunked",
                "0\r\n\r\n",
                "answer_in_chunks",
            ),
            (
                "Transfer-Encoding: Chunked\r\nContent-Length: 0",
                "0\r\n\r\n",
                "answer_in_chunks",
            ),
            (
                "Transfer-Encoding: chunked\r\nContent-Encoding: gzip",
                "0\r\n\r\n",
                "answer_encoded",
            ),
            (
                "Transfer-Encoding: chunked, chunked",
                "0\r\n\r\n",
                "answer_in_chunks",
            ),
            (
                "Transfer-Encoding: gzip, chunked",
                "0\r\n\r\n",
                "answer_in_chunks",
            ),
            (
                "Transfer-Encoding: identity\r\nContent-Length: 0",
                "",
                "answer_in_chunks",
            ),
            ("Content-Length: +1", "a", "bad_answer_length"),
            ("Content-Length: 1, 1", "a", "bad_answer_length"),
            ("Content-Length:", "", "bad_answer_length"),
            (
                "Content-Length: 99999999999999999999",
                "",
                "bad_answer_length",
            ),
            ("Content-Length : 1", "a", "bad_answer_head"),
            (" Content-Length: 1", "a", "bad_answer_head"),
            ("X: a\nContent-Length: 1", "a", "bad_answer_head"),
            ("X: a\rb\r\nContent-Length: 1", "a", "bad_answer_head"),
            ("X\r\nContent-Length: 1", "a", "bad_answer_head"),
            ("X: \0\r\nContent-Length: 1", "a", "bad_answer_head"),
            ("X: y", "until the end", "answer_without_length"),
            (
                "Content-Length: 1\r\nContent-Encoding: gzip",
                "a",
                "answer_encoded",
            ),
            ("Content-Length: 9", "short", "answer_cut_short"),
            ("Content-Length: 10", "0123456789", "answer_too_large"),
        ] {
            let answer = format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n{body}");
            assert_eq!(small(&answer, 9), broken(code), "{answer:?}");
        }
        for line in [
            "HTTP/1.1 200OK",
            "HTTP/1.1 20",
            "HTTP/1.1  200 OK",
            "HTTP/1.1 +20 OK",
            "HTTP/1.1 100 Continue",
            "HTTP/1.1 600 OK",
            "HTTP/2 200 OK",
            "http/1.1 200 OK",
            "ICY 200 OK",
            "",
        ] {
            let answer = format!("{line}\r\nContent-Length: 0\r\n\r\n");
            assert_eq!(small(&answer, 9), broken("bad_status_line"), "{line}");
        }
        assert_eq!(small("", 9), broken("answer_cut_short"));
        let nothing = "HTTP/1.1 204 No Content\r\n\r\n";
        assert_eq!(small(nothing, 9), broken("answer_without_length"));
        let endless = format!("HTTP/1.1 200 OK\r\nX: {}", "a".repeat(MAX_HEAD_BYTES));
        assert_eq!(small(&endless, 9), broken("answer_head_too_large"));
    }

    /// BU-03: Google's servers send small answers so whose length they do not know when they begin.
    #[test]
    fn a_small_answer_may_come_in_chunks_and_a_file_may_not() {
        for coding in ["chunked", "Chunked", "CHUNKED", "\tchunked "] {
            let answer = |body: &str| {
                format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {coding}\r\n\r\n{body}")
            };
            let whole = answer("2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n");
            assert_eq!(small(&whole, 5).unwrap(), "hello", "{coding}");
            assert_eq!(small(&whole, 4), broken("answer_too_large"));
            assert_eq!(small(&answer("0\r\n\r\n"), 5).unwrap(), "");
            // Without its last chunk it may have been cut.
            let cut = answer("5\r\nhello\r\n");
            assert_eq!(small(&cut, 5), broken("answer_cut_short"));
            let odd = answer("5;a=b\r\nhello\r\n0\r\n\r\n");
            assert_eq!(small(&odd, 5), broken("bad_chunk"));

            let said = || Said(whole.as_bytes(), vec![]);
            let refused = fetch(said(), "h", &GET, 0, 5).err();
            assert_eq!(refused, Some("answer_in_chunks".into()));
            let refused = fetch_unsized(said(), "h", &GET, 5).err();
            assert_eq!(refused, Some("answer_in_chunks".into()));
            let refusal = whole.replace("200", "403");
            assert_eq!(small(&refusal, 5), Err(HttpError::Status(403, None)));
        }
        // The reason of a refusal is found in the same way.
        let body = r#"{"error":"unauthorized"}"#;
        let refusal = format!(
            "HTTP/1.1 403 X\r\nTransfer-Encoding: Chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        let want = HttpError::Status(403, Some("unauthorized"));
        assert_eq!(small(&refusal, 5), Err(want));
    }

    /// DC-AUD-07: `BufReader` gave the memory that a token had passed through back as it was.
    #[test]
    fn nothing_that_was_handed_on_stays_in_the_buffer() {
        let sent: Vec<u8> = (0..40_000u32).map(|i| (i % 255) as u8 + 1).collect();
        let mut reader = Wiped::new(&sent[..]);
        let mut got: Vec<u8> = vec![];
        for size in [1, 1, 100, 5000].into_iter().cycle() {
            let mut part = vec![0; size];
            let n = reader.read(&mut part).unwrap();
            got.extend(&part[..n]);
            let ready = reader.ready.clone();
            assert!(reader.buf[..ready.start].iter().all(|b| *b == 0));
            assert_eq!(reader.buf[ready], sent[got.len()..][..reader.ready.len()]);
            if n == 0 {
                break;
            }
        }
        assert!(got == sent && reader.buf.iter().all(|b| *b == 0));
        // A part as large as the buffer never touches it.
        let mut reader = Wiped::new(&sent[..]);
        let mut part = vec![0; MAX_HEAD_BYTES];
        assert_eq!(reader.read(&mut part).unwrap(), MAX_HEAD_BYTES);
        assert!(part == sent[..MAX_HEAD_BYTES] && reader.buf.iter().all(|b| *b == 0));
    }

    #[test]
    fn chunks_are_read_in_one_way_only() {
        let read = |raw: &str| {
            let mut body = Zeroizing::new(vec![]);
            let read = read_chunks(&mut raw.as_bytes(), 9, &mut body);
            read.map(|()| String::from_utf8(body.to_vec()).unwrap())
        };
        assert_eq!(read("2\r\nhe\r\n003\r\nllo\r\n0\r\n\r\n").unwrap(), "hello");
        assert_eq!(read("0\r\n\r\n").unwrap(), "");
        for (raw, want) in [
            ("a\r\n0123456789\r\n0\r\n\r\n", "answer_too_large"),
            ("5\r\n01234\r\n5\r\n01234\r\n0\r\n\r\n", "answer_too_large"),
            ("ffffffff\r\n", "answer_too_large"),
            ("000000001\r\na\r\n0\r\n\r\n", "bad_chunk"),
            ("1;x=y\r\na\r\n0\r\n\r\n", "bad_chunk"),
            ("1 \r\na\r\n0\r\n\r\n", "bad_chunk"),
            ("1\na\r\n0\r\n\r\n", "bad_chunk"),
            ("\r\na\r\n0\r\n\r\n", "bad_chunk"),
            ("-1\r\na\r\n0\r\n\r\n", "bad_chunk"),
            ("1\r\nab\r\n0\r\n\r\n", "bad_chunk"),
            ("0\r\nX: trailer\r\n\r\n", "bad_chunk"),
            ("1\r\na\r\n", "answer_cut_short"),
        ] {
            assert_eq!(read(raw), Err(want), "{raw:?}");
        }
    }

    #[test]
    fn of_a_refusal_only_the_status_and_a_known_reason_are_kept() {
        let known = "worker_image_rejected_by_grant";
        for (body, want) in [
            (&*format!(r#"{{"error":"{known}"}}"#), Some(known)),
            (r#"{"detail":"stale_attempt"}"#, Some("stale_attempt")),
            (
                r#"{"detail":"stale_attempt","error":"unauthorized"}"#,
                Some("unauthorized"),
            ),
            // Well-formed, but no word that is written here.
            (r#"{"error":"the_name_of_a_friend"}"#, None),
            (r#"{"error":"stale_attempt "}"#, None),
            (r#"{"error":{"code":403,"message":"private"}}"#, None),
            (r#"{"error":"<html>"}"#, None),
            (r#"{"error":""}"#, None),
            (r#"{"message":"private"}"#, None),
            ("private", None),
            ("", None),
            (
                &format!(r#"{{"error":"{known}","x":"{}"}}"#, "x".repeat(5000)),
                None,
            ),
        ] {
            let want = HttpError::Status(403, want);
            let len = body.len();
            let chunks = format!("{len:x}\r\n{body}\r\n0\r\n\r\n");
            for rest in [
                format!("Content-Length: {len}\r\n\r\n{body}"),
                format!("Transfer-Encoding: chunked\r\n\r\n{chunks}"),
            ] {
                if len == 0 && rest.starts_with('T') {
                    continue; // an empty body has no chunk but the last
                }
                let answer = format!("HTTP/1.1 403 Forbidden\r\n{rest}");
                assert_eq!(small(&answer, 9), Err(want.clone()), "{answer}");
            }
        }
        let coded = HttpError::Status(403, Some("stale_attempt"));
        assert_eq!(coded.code("broker"), "broker_403_stale_attempt");
        assert_eq!(HttpError::Broken("x").code("upload"), "upload_x");
        assert_eq!(HttpError::NotSent("x").code("upload"), "x");
        let mut sorted = REASONS;
        sorted.sort();
        assert_eq!(sorted, REASONS);
    }

    /// DC-5: a page of Google's frontend is a reason to ask again, however it comes.
    #[test]
    fn a_refusal_with_any_body_keeps_its_status() {
        let page = "<html>try again in 30 seconds</html>";
        for rest in [
            format!("Transfer-Encoding: chunked\r\n\r\n24\r\n{page}\r\n0\r\n\r\n"),
            format!("Transfer-Encoding: chunked\r\n\r\n{page}"),
            "Transfer-Encoding: chunked\r\n\r\n".into(),
            "Transfer-Encoding: gzip, chunked\r\n\r\nx".into(),
            "Content-Encoding: gzip\r\nContent-Length: 2\r\n\r\nxx".into(),
            "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nx".into(),
            "Content-Length: 1\r\nContent-Length: 2\r\n\r\nxx".into(),
            "Content-Length: many\r\n\r\nxx".into(),
            "Content-Length: 99999999\r\n\r\nxx".into(),
            format!("\r\n{page}"),
        ] {
            for (status, again) in [(500, true), (502, true), (503, true), (404, false)] {
                let answer = format!("HTTP/1.1 {status} X\r\n{rest}");
                let refused = small(&answer, 9).unwrap_err();
                assert_eq!(refused, HttpError::Status(status, None), "{answer:?}");
                assert_eq!(!refused.is_final(), again);
            }
        }
    }

    /// DC-15.
    #[test]
    fn only_the_metadata_server_is_believed_to_be_it() {
        let ask = |headers: &str| {
            let answer = format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\nabc");
            let got = ask_metadata(Said(answer.as_bytes(), vec![]), "h", &GET, 9);
            got.map(|raw| raw.to_vec())
        };
        let good = "Content-Length: 3\r\nMetadata-Flavor: Google";
        assert_eq!(ask(good).unwrap(), b"abc");
        for (headers, code) in [
            ("Content-Length: 3", "not_the_metadata_server"),
            (
                "Content-Length: 3\r\nMetadata-Flavor: google",
                "not_the_metadata_server",
            ),
            (
                &format!("{good}\r\nMetadata-Flavor: x"),
                "repeated_answer_header",
            ),
            ("Metadata-Flavor: Google", "answer_without_length"),
            ("Transfer-Encoding: chunked", "not_the_metadata_server"),
        ] {
            assert_eq!(ask(headers), broken(code), "{headers}");
        }
    }

    /// Fails a test in which fewer requests come than were expected, where `accept` would hang.
    fn accept(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let started = Instant::now();
        loop {
            if let Ok((tcp, _)) = listener.accept() {
                tcp.set_nonblocking(false).unwrap();
                return tcp;
            }
            assert!(started.elapsed() < QUICK.total, "no request came");
            thread::sleep(TICK);
        }
    }

    /// A server on this machine that gives each connection the next answer and keeps the requests.
    fn serve(answers: Vec<Vec<u8>>) -> (SocketAddrV4, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            panic!("an IPv4 address")
        };
        let server = thread::spawn(move || {
            let requests = answers.into_iter().map(|answer| {
                let mut tcp = accept(&listener);
                let (mut head, mut byte) = (Vec::new(), [0]);
                while !head.ends_with(b"\r\n\r\n") {
                    tcp.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                tcp.write_all(&answer).unwrap();
                String::from_utf8(head).unwrap()
            });
            requests.collect()
        });
        (addr, server)
    }

    /// A redirect takes along every header, a token too, in most clients.
    #[test]
    fn a_redirect_is_never_followed() {
        let trap = TcpListener::bind("127.0.0.1:0").unwrap();
        trap.set_nonblocking(true).unwrap();
        let to = trap.local_addr().unwrap();
        for status in [300, 301, 302, 303, 307, 308] {
            let answer = format!(
                "HTTP/1.1 {status} Found\r\nLocation: http://{to}/\r\nContent-Length: 21\r\n\r\n{{\"error\":\"go there\"}}!"
            );
            let (addr, server) = serve(vec![answer.into_bytes()]);
            let endpoint = Endpoint::plain(addr).unwrap();
            let headers = [("Authorization", "Bearer secret")];
            let request = Request {
                headers: &headers,
                ..GET
            };
            // `persist` does not ask again either: the server takes one connection only.
            let refused = persist(TICK, || {
                let stream = endpoint.connect(&QUICK)?;
                ask(stream, endpoint.host(), &request, 100)
            });
            assert_eq!(refused, Err(HttpError::Status(status, None)));
            assert_eq!(server.join().unwrap().len(), 1);
        }
        let nobody = trap.accept().unwrap_err();
        assert_eq!(nobody.kind(), ErrorKind::WouldBlock, "the trap was visited");
    }

    #[test]
    fn a_failure_is_tried_again_and_a_refusal_is_not() {
        let refusal = |status| HttpError::Status(status, None);
        for (error, tries) in [
            (HttpError::Broken("connect_failed"), 5),
            (HttpError::NotSent("metadata_404"), 1),
            (refusal(500), 5),
            (refusal(503), 5),
            (refusal(429), 5),
            (refusal(408), 5),
            (refusal(302), 1),
            (refusal(403), 1),
            (refusal(404), 1),
        ] {
            let mut count = 0;
            let done: Result<(), _> = persist(TICK, || {
                count += 1;
                Err(error.clone())
            });
            assert_eq!((done, count), (Err(error), tries));
        }
        let mut count = 0;
        let done = persist(TICK, || {
            count += 1;
            if count < 5 {
                return Err(refusal(503));
            }
            Ok(count)
        });
        assert_eq!(done, Ok(5));
    }

    fn part(data: &[u8], from: usize, sent: usize) -> Vec<u8> {
        let (left, size) = (data.len() - from, data.len());
        let head = match from {
            0 => format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n"),
            _ => format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Length: {left}\r\nContent-Range: bytes {from}-{}/{size}\r\n\r\n",
                size - 1
            ),
        };
        [head.as_bytes(), &data[from..from + sent]].concat()
    }

    /// Reads a file of `size` bytes from the server that gives these answers.
    fn download(size: u64, answers: Vec<Vec<u8>>) -> (Result<Vec<u8>, String>, Vec<String>) {
        let (addr, server) = serve(answers);
        let endpoint = Endpoint::plain(addr).unwrap();
        let why = Mutex::new(String::new());
        let mut file = Resuming::new(
            size,
            TICK,
            Instant::now() + QUICK.total,
            |from| fetch(endpoint.connect(&QUICK)?, endpoint.host(), &GET, from, size),
            |error| *why.lock().unwrap() = error.code("download"),
        );
        let mut got = Vec::new();
        let read = file.read_to_end(&mut got);
        let result = read.map(|_| got).map_err(|_| why.lock().unwrap().clone());
        (result, server.join().unwrap())
    }

    #[test]
    fn a_broken_download_goes_on_where_it_stopped() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let size = data.len() as u64;
        // More breaks than a file without progress may have.
        let stops = [0, 1, 40_000, 40_001, 70_000, 80_000, 99_999, 100_000];
        let answers = stops.windows(2).map(|w| part(&data, w[0], w[1] - w[0]));
        let (got, requests) = download(size, answers.collect());
        assert_eq!(got.unwrap(), data);
        assert!(!requests[0].contains("Range"));
        for (request, from) in requests[1..].iter().zip(&stops[1..]) {
            assert!(request.contains(&format!("\r\nRange: bytes={from}-\r\n")));
        }
        // A server error in between is waited out.
        let busy = b"HTTP/1.1 503 \r\nContent-Length: 0\r\n\r\n".to_vec();
        let answers = vec![
            part(&data, 0, 10),
            busy.clone(),
            busy,
            part(&data, 10, 99_990),
        ];
        assert_eq!(download(size, answers).0.unwrap(), data);
    }

    /// M4: every read brings a byte, so nothing ever fails, and only the whole takes too long.
    #[test]
    fn a_download_that_drips_ends_at_its_limit() {
        const LIMIT: Duration = Duration::from_millis(200);
        struct Drip;
        impl Read for Drip {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                thread::sleep(TICK);
                buf[0] = b'x';
                Ok(1)
            }
        }
        let (mut opened, mut why) = (0, vec![]);
        let started = Instant::now();
        let open = |_| {
            opened += 1;
            Ok(Drip)
        };
        let gave_up = |error: &HttpError| why.push(error.code("download"));
        let mut file = Resuming::new(1 << 40, TICK, started + LIMIT, open, gave_up);
        let refused = file.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::TimedOut);
        assert!((LIMIT..QUICK.total).contains(&started.elapsed()));
        assert_eq!((opened, why), (1, vec!["download_took_too_long".into()]));
        // One that is whole already is no failure, however late it is.
        let mut done = Resuming::new(0, TICK, started, |_| Ok(Drip), |_| panic!("it is whole"));
        assert_eq!(done.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn a_part_that_is_not_the_one_asked_for_is_refused() {
        let data = b"0123456789";
        let range = |status, len: usize, range: &str| {
            format!("HTTP/1.1 {status} X\r\nContent-Length: {len}\r\nContent-Range: {range}\r\n\r\n56789")
                .into_bytes()
        };
        let whole = part(data, 0, 10);
        for (answer, code) in [
            // The whole file again, from its start.
            (whole.clone(), "download_wrong_range"),
            (range(206, 5, "bytes 4-9/10"), "download_wrong_range"),
            (range(206, 5, "bytes 5-9/11"), "download_wrong_range"),
            (range(206, 5, "bytes 5-9/*"), "download_wrong_range"),
            (range(206, 5, "bytes 5-8/10"), "download_wrong_range"),
            (range(206, 5, "5-9/10"), "download_wrong_range"),
            (range(200, 5, "bytes 5-9/10"), "download_wrong_range"),
            (range(206, 4, "bytes 5-9/10"), "download_wrong_length"),
            (
                b"HTTP/1.1 206 X\r\nTransfer-Encoding: chunked\r\nContent-Range: bytes 5-9/10\r\n\r\n".to_vec(),
                "download_answer_in_chunks",
            ),
        ] {
            // The break after the first part is the first of the five failures.
            let answers = [vec![part(data, 0, 5)], vec![answer; 4]].concat();
            assert_eq!(download(10, answers).0, Err(code.into()));
        }
        // From the start, too: the size is the one that is pinned.
        let answers = vec![whole.clone(); 5];
        assert_eq!(download(9, answers).0, Err("download_wrong_length".into()));
        // A refusal ends it at once.
        let gone = b"HTTP/1.1 404 \r\nContent-Length: 0\r\n\r\n".to_vec();
        assert_eq!(download(10, vec![gone]).0, Err("download_404".into()));
        assert_eq!(download(0, vec![]).0.unwrap(), b"");
    }

    #[test]
    fn a_file_of_unknown_size_has_a_limit() {
        let get = |answer: &'static [u8], max| {
            let mut body = fetch_unsized(Said(answer, vec![]), "h", &GET, max)?;
            let mut got = Vec::new();
            let read = body.read_to_end(&mut got);
            read.map_err(|e| read_failed(&e))?;
            Ok(got)
        };
        let ten = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789";
        assert_eq!(get(ten, 10).unwrap(), b"0123456789");
        assert_eq!(get(ten, 9), broken("answer_too_large"));
        assert_eq!(get(&ten[..45], 10), broken("answer_cut_short"));
    }

    /// A TLS server that just goes away is an error to read from, also for a body that came whole.
    #[test]
    fn nothing_is_read_after_the_end_of_a_body() {
        struct Gone(Said<'static>);
        impl Read for Gone {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.0.read(buf)? {
                    0 => Err(ErrorKind::UnexpectedEof.into()),
                    n => Ok(n),
                }
            }
        }
        impl Write for Gone {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        let read = |answer| {
            let mut kept = vec![];
            let body = fetch_unsized(Gone(Said(answer, vec![])), "h", &GET, 9);
            body.unwrap().read_to_end(&mut kept).map(|_| kept)
        };
        assert_eq!(read(answer).unwrap(), b"abc");
        let short = read(&answer[..answer.len() - 1]).unwrap_err();
        assert_eq!(short.kind(), ErrorKind::UnexpectedEof);
    }

    /// The scheduler and its proxy answer 413 without reading a body that is too large.
    #[test]
    fn a_server_that_refuses_a_body_early_is_still_understood() {
        struct Closed(Said<'static>);
        impl Read for Closed {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read(buf)
            }
        }
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let post = Request {
            method: "POST",
            body: Body::Bytes(b"large"),
            ..GET
        };
        for (answer, want) in [
            (
                &b"HTTP/1.1 413 \r\nContent-Length: 0\r\n\r\n"[..],
                HttpError::Status(413, None),
            ),
            (
                b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n",
                "write_failed".into(),
            ),
            (b"", "write_failed".into()),
        ] {
            let got = ask(Closed(Said(answer, vec![])), "h", &post, 9);
            assert_eq!(got, Err(want));
        }
    }

    #[test]
    fn persist_until_stops_before_deadline_without_late_retry() {
        // 1. Already expired deadline must never invoke `work`.
        let mut calls = 0u32;
        let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let res: Result<(), HttpError> = persist_until(
            Duration::from_millis(50),
            past,
            Duration::from_millis(20),
            "claim_expired",
            || {
                calls += 1;
                Ok(())
            },
        );
        assert_eq!(res, Err(HttpError::NotSent("claim_expired")));
        assert_eq!(calls, 0);

        // 2. Remaining time smaller than `min_attempt` must never invoke `work`.
        let tight = Instant::now() + Duration::from_millis(30);
        let res: Result<(), HttpError> = persist_until(
            Duration::from_millis(5),
            tight,
            Duration::from_millis(100),
            "claim_expired",
            || {
                calls += 1;
                Ok(())
            },
        );
        assert_eq!(res, Err(HttpError::NotSent("claim_expired")));
        assert_eq!(calls, 0);

        // 3. Remaining time larger than `pause` (2 * 30ms = 60ms) but smaller than
        //    `pause + min_attempt` (60ms + 120ms = 180ms) must stop immediately after attempt 1
        //    without sleeping or issuing a doomed second attempt.
        let started = Instant::now();
        let deadline = started + Duration::from_millis(140);
        let mut attempts = 0u32;
        let res: Result<(), HttpError> = persist_until(
            Duration::from_millis(30),
            deadline,
            Duration::from_millis(120),
            "claim_expired",
            || {
                attempts += 1;
                Err(HttpError::Status(503, None))
            },
        );
        assert_eq!(res, Err(HttpError::Status(503, None)));
        assert_eq!(attempts, 1);
        assert!(started.elapsed() < Duration::from_millis(80));

        // 4. With enough budget for `pause + min_attempt`, retry succeeds within the deadline.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut tries = 0u32;
        let ok = persist_until(
            Duration::from_millis(5),
            deadline,
            Duration::from_millis(50),
            "claim_expired",
            || {
                tries += 1;
                if tries < 2 {
                    Err(HttpError::Status(503, None))
                } else {
                    Ok(42)
                }
            },
        );
        assert_eq!(ok, Ok(42));
        assert_eq!(tries, 2);
    }

    #[test]
    fn added_v4_diagnostic_reasons_are_preserved() {
        for code in [
            "server_busy",
            "broker_timeout",
            "clock_behind_attestation",
            "clock_jumped",
            "boot_token_stale",
            "v4_not_configured",
            "worker_upload_failed",
        ] {
            assert!(REASONS.contains(&code), "missing {code}");
        }
    }
}
