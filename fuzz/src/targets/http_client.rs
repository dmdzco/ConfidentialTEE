//! `tl_enclave_kernel::http_client`, with which PID 1 asks Google, the scheduler and the broker. The
//! first byte of a case picks what is asked, the next three how the answer arrives, where the
//! connection breaks and which limits hold, and the rest is what the server sends. One kind of case
//! turns it around: there the rest is what goes into the request.
//!
//! A second reader, written from the module's description, must agree on every answer whether it is
//! taken, what its body is, and what is kept of a refusal; and a careless reader, like the ones that
//! smuggling relies on, must not find a second framing in anything that was taken.

use std::io::{self, ErrorKind, Read, Write};
use std::time::Duration;

use tl_enclave_kernel::http_client::{
    ask, ask_metadata, fetch, fetch_unsized, persist, Body, HttpError, Request,
};
use tl_tee_core::json::{JsonValue, Obj};
use zeroize::Zeroizing;

use crate::engine::{havoc, Rng};

pub const REACHES: &[&str] = &[
    // What is taken.
    "small answer",
    "small answer in chunks",
    "metadata",
    "metadata in chunks",
    "whole file",
    "rest of a file",
    "file of unknown size",
    "request sent",
    // Bodies that end too early, after a head that was right.
    "file cut short",
    "file broken off",
    // Refusals of the server.
    "redirect",
    "4xx",
    "4xx with its reason",
    "5xx",
    "5xx with its reason",
    // Refusals of the client, by its own codes.
    "answer_cut_short",
    "answer_encoded",
    "answer_head_too_large",
    "answer_in_chunks",
    "answer_too_large",
    "answer_without_length",
    "bad_answer_head",
    "bad_answer_length",
    "bad_chunk",
    "bad_request_header",
    "bad_request_target",
    "bad_status_line",
    "not_the_metadata_server",
    "read_failed",
    "read_timed_out",
    "repeated_answer_header",
    "unasked_range",
    "write_failed",
    "wrong_length",
    "wrong_range",
];

const ASK: u8 = 0;
const METADATA: u8 = 1;
const FETCH: u8 = 2;
const UNSIZED: u8 = 3;
const REQUEST: u8 = 4;
/// Added to the first byte: the server stops reading before it has the whole request.
const DEAF: u8 = 0x80;

/// How much a small answer or a file of unknown size may have.
const MOST: [usize; 6] = [5, 64, 0, 4096, 20_000, 1 << 20];
/// From which byte on a file is asked for, and how large it is. The last three make no
/// sense, and only for the very last is there an answer that fits: an empty one.
const PARTS: [(u64, u64); 8] = [
    (0, 5),
    (5, 10),
    (0, 0),
    (1, 64),
    (0, 20_000),
    (10, 9),
    (3, 0),
    (u64::MAX, u64::MAX),
];
const MAX_HEAD: usize = 16 * 1024;
const MAX_REFUSAL: usize = 4096;

/// How a connection ends once everything has arrived.
const ENDS: [(u8, ErrorKind); 3] = [
    (255, ErrorKind::ConnectionReset),
    (254, ErrorKind::UnexpectedEof),
    (253, ErrorKind::TimedOut),
];

/// A server that has already answered. It hands the answer out in pieces, as a socket does, and keeps
/// what it is sent. `step` of 0 means all at once; 253 and more, that the connection breaks.
pub struct Pieces<'a, 'k> {
    rest: &'a [u8],
    step: u8,
    turn: usize,
    /// How much of the request it still takes.
    room: usize,
    kept: &'k mut Vec<u8>,
}

impl<'a, 'k> Pieces<'a, 'k> {
    pub fn new(rest: &'a [u8], step: u8, kept: &'k mut Vec<u8>) -> Self {
        let (turn, room) = (0, usize::MAX);
        Self {
            rest,
            step,
            turn,
            room,
            kept,
        }
    }
}

fn end_of(step: u8) -> Option<ErrorKind> {
    let end = ENDS.iter().find(|(at, _)| *at == step);
    end.map(|(_, kind)| *kind)
}

impl Read for Pieces<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let end = end_of(self.step);
        if let (Some(kind), true, false) = (end, self.rest.is_empty(), buf.is_empty()) {
            return Err(kind.into());
        }
        self.turn += 1;
        let step = match self.step {
            0 => usize::MAX,
            253.. => 7,
            step => 1 + (self.turn * usize::from(step)) % 37,
        };
        let n = step.min(self.rest.len()).min(buf.len());
        buf[..n].copy_from_slice(&self.rest[..n]);
        self.rest = &self.rest[n..];
        Ok(n)
    }
}

impl Write for Pieces<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.room == 0 && !buf.is_empty() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let n = buf.len().min(self.room);
        self.kept.extend_from_slice(&buf[..n]);
        self.room -= n;
        Ok(n)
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

/// What came of one request.
#[derive(Debug, PartialEq)]
enum Got {
    Whole(Vec<u8>),
    /// The head was right, and then the body ended early: what had come, and how it ended.
    Partly(Vec<u8>, ErrorKind),
    Refused(HttpError),
}

fn exchange(kind: u8, limit: u8, deaf: bool, raw: &[u8], step: u8) -> Got {
    let mut kept = Vec::new();
    let mut server = Pieces::new(raw, step, &mut kept);
    if deaf {
        server.room = 9;
    }
    let (from, size) = part(limit);
    let small = |got: Result<Zeroizing<Vec<u8>>, _>| got.map(|body| Ok(body.to_vec()));
    // Reads a file as `Resuming` does, in parts, until its end or an error.
    fn file(mut body: impl Read) -> Result<Vec<u8>, (Vec<u8>, ErrorKind)> {
        let (mut got, mut buf) = (Vec::new(), [0; 1000]);
        loop {
            match body.read(&mut buf) {
                Ok(0) => return Ok(got),
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => return Err((got, e.kind())),
            }
        }
    }
    let got = match kind {
        ASK => small(ask(server, "h", &GET, most(limit))),
        METADATA => small(ask_metadata(server, "h", &GET, most(limit))),
        FETCH => fetch(server, "h", &GET, from, size).map(file),
        _ => fetch_unsized(server, "h", &GET, most(limit) as u64).map(file),
    };
    // Exactly one request was written, whatever came back.
    let range = match (kind, from) {
        (FETCH, 1..) => format!("Range: bytes={from}-\r\n"),
        _ => String::new(),
    };
    let head = "GET /a?b=c HTTP/1.1\r\nHost: h\r\nConnection: close\r\nAccept-Encoding: identity";
    let want = format!("{head}\r\n{range}\r\n");
    assert_eq!(kept, &want.as_bytes()[..if deaf { 9 } else { want.len() }]);
    match got {
        Ok(Ok(body)) => Got::Whole(body),
        Ok(Err((body, kind))) => Got::Partly(body, kind),
        Err(error) => Got::Refused(error),
    }
}

fn most(limit: u8) -> usize {
    MOST[usize::from(limit) % MOST.len()]
}

fn part(limit: u8) -> (u64, u64) {
    PARTS[usize::from(limit) % PARTS.len()]
}

pub fn run(input: &[u8]) -> &'static str {
    let [kind, step, cut, limit, raw @ ..] = input else {
        return "no mode";
    };
    let deaf = kind & DEAF != 0;
    match (kind & !DEAF) % 5 {
        REQUEST => request(*limit, raw),
        kind => answer(kind, *step, *cut, *limit, deaf, raw),
    }
}

/// Reads one answer twice, as it is and in pieces, and compares both with the second reader.
fn answer(kind: u8, step: u8, cut: u8, limit: u8, deaf: bool, raw: &[u8]) -> &'static str {
    let step = step.max(1);
    let arrives = match end_of(step) {
        // Also right after the last byte: then only who reads too much notices.
        Some(_) => &raw[..(raw.len() * usize::from(cut)).div_ceil(255)],
        None => raw,
    };
    let whole = exchange(kind, limit, deaf, raw, 0);
    let expected = reference(kind, limit, deaf, raw);
    check(kind, limit, raw, &whole, &expected);
    let pieces = exchange(kind, limit, deaf, arrives, step);
    if end_of(step).is_none() {
        assert_eq!(whole, pieces, "it matters how the bytes arrive");
        return label(kind, limit, raw, &pieces);
    }
    // A connection that broke is judged by what had come until then.
    let expected = reference(kind, limit, deaf, arrives);
    check(kind, limit, arrives, &pieces, &expected);
    if let (Got::Whole(got), Got::Whole(whole)) = (&pieces, &whole) {
        assert_eq!(got, whole, "a broken connection changed the answer");
    }
    label(kind, limit, arrives, &pieces)
}

fn check(kind: u8, limit: u8, raw: &[u8], got: &Got, expected: &Want) {
    match (got, expected) {
        (Got::Whole(body), Want::Whole(want)) => {
            assert_eq!(body, want, "the two readers disagree about the body");
            nothing_to_smuggle(kind, raw);
            let most = match kind {
                FETCH => part(limit).1,
                _ => most(limit) as u64,
            };
            assert!(body.len() as u64 <= most, "a body over the limit");
        }
        (Got::Partly(body, _), Want::Partly(want)) => {
            assert_eq!(body, want, "the two readers disagree about a cut body");
            nothing_to_smuggle(kind, raw);
        }
        (Got::Refused(error @ HttpError::Status(status, reason)), Want::Status(want, word)) => {
            assert_eq!((status, reason), (want, word), "a refusal was misread");
            only_our_own_words(error, *status, *reason);
        }
        (Got::Refused(error @ HttpError::Broken(_)), Want::Broken) => {
            assert_eq!(tries(error), 5, "a broken answer is asked for again");
        }
        _ => panic!("the two readers disagree: {got:?}, but {expected:?}"),
    }
}

/// How often `persist` asks for something that always fails so.
fn tries(error: &HttpError) -> u32 {
    let mut count = 0;
    let done: Result<(), _> = persist(Duration::ZERO, || {
        count += 1;
        Err(error.clone())
    });
    assert_eq!(done.as_ref(), Err(error));
    count
}

/// Nothing that a server wrote is in what PID 1 reports, and the status alone says whether it asks
/// again: Google's frontends send a page with their 5xx, in chunks of any spelling.
fn only_our_own_words(error: &HttpError, status: u16, reason: Option<&'static str>) {
    let want = match reason {
        Some(word) => {
            assert!(REASONS.contains(&word), "a word that is not ours: {word}");
            assert!(status >= 400, "a redirect has no reason");
            format!("x_{status}_{word}")
        }
        None => format!("x_{status}"),
    };
    assert_eq!(error.code("x"), want);
    let again = matches!(status, 408 | 429 | 500..=599);
    assert_eq!(tries(error), if again { 5 } else { 1 }, "{status}");
}

fn label(kind: u8, limit: u8, raw: &[u8], got: &Got) -> &'static str {
    let chunks = || {
        let head = &raw[..head_end(raw).unwrap_or(0)];
        framings(head).iter().any(|(name, _)| name == TE)
    };
    match got {
        Got::Whole(_) => match kind {
            ASK if chunks() => "small answer in chunks",
            ASK => "small answer",
            METADATA if chunks() => "metadata in chunks",
            METADATA => "metadata",
            FETCH if part(limit).0 > 0 => "rest of a file",
            FETCH => "whole file",
            _ => "file of unknown size",
        },
        Got::Partly(_, ErrorKind::UnexpectedEof) => "file cut short",
        Got::Partly(..) => "file broken off",
        Got::Refused(HttpError::Status(status, reason)) => match (status, reason) {
            (300..=399, _) => "redirect",
            (400..=499, None) => "4xx",
            (400..=499, Some(_)) => "4xx with its reason",
            (_, None) => "5xx",
            (_, Some(_)) => "5xx with its reason",
        },
        Got::Refused(HttpError::Broken(code) | HttpError::NotSent(code)) => code,
    }
}

// ---- The second reader -----------------------------------------------------------------------

/// What the second reader makes of an answer. It says that one is broken, but not how.
#[derive(Debug)]
enum Want {
    Whole(Vec<u8>),
    Partly(Vec<u8>),
    Status(u16, Option<&'static str>),
    Broken,
}

const CL: &str = "content-length";
const TE: &str = "transfer-encoding";

fn head_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n")
}

/// The status, all headers in their order, and where the body begins.
type Parts<'a> = (u16, Vec<(String, &'a str)>, &'a [u8]);

/// Takes the whole input at once and splits it by the grammar.
fn split(raw: &[u8]) -> Option<Parts<'_>> {
    let end = head_end(raw).filter(|end| end + 4 <= MAX_HEAD)?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = head.split("\r\n");
    // Neither the C0 nor the C1 controls, but a tab.
    let control = |c: char| matches!(c, '\0'..='\x08' | '\x0a'..='\x1f' | '\x7f'..='\u{9f}');
    if lines.clone().any(|line| line.contains(control)) {
        return None;
    }
    let first = lines.next()?.as_bytes();
    let (version, rest) = first.split_at_checked(9)?;
    let known = version == b"HTTP/1.1 " || version == b"HTTP/1.0 ";
    let digits = rest.split(|b| *b == b' ').next()?;
    let &[a @ b'2'..=b'5', b @ b'0'..=b'9', c @ b'0'..=b'9'] = digits else {
        return None;
    };
    let status = [a, b, c]
        .iter()
        .fold(0, |n, d| n * 10 + u16::from(d - b'0'));
    let mut headers = Vec::new();
    for line in lines {
        let colon = line.find(':')?;
        let name = &line[..colon];
        let token = |b: u8| (0x21..0x7f).contains(&b) && !b"\"(),/:;<=>?@[\\]{}".contains(&b);
        if name.is_empty() || !name.bytes().all(token) {
            return None;
        }
        let blank = |c: char| c == ' ' || c == '\t';
        headers.push((
            name.to_ascii_lowercase(),
            line[colon + 1..].trim_matches(blank),
        ));
    }
    known.then_some((status, headers, &raw[end + 4..]))
}

/// A number of digits only, however many zeros are in front of it.
fn number(text: &str) -> Option<u64> {
    let plain = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let digits = text.trim_start_matches('0');
    if !plain || digits.len() > 20 {
        return None;
    }
    let value = digits
        .bytes()
        .fold(0u128, |n, d| n * 10 + u128::from(d - b'0'));
    u64::try_from(value).ok()
}

/// The body in chunks at the start of `rest`, if it is whole and has at most `most` bytes.
fn dechunked(mut rest: &[u8], most: usize) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n")?;
        let (size, after) = (&rest[..line], &rest[line + 2..]);
        if !(1..=8).contains(&size.len()) || !size.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let size = u64::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()? as usize;
        if size > most - body.len() || after.len() < size + 2 {
            return None;
        }
        body.extend_from_slice(&after[..size]);
        rest = after[size..].strip_prefix(b"\r\n")?;
        if size == 0 {
            return Some(body);
        }
    }
}

fn reference(kind: u8, limit: u8, deaf: bool, raw: &[u8]) -> Want {
    let Some((status, headers, rest)) = split(raw) else {
        return Want::Broken;
    };
    let all = |name: &str| -> Vec<&str> {
        let same = headers.iter().filter(|(n, _)| n == name);
        same.map(|(_, value)| *value).collect()
    };
    let known = [
        CL,
        TE,
        "content-range",
        "content-encoding",
        "metadata-flavor",
    ];
    let twice = known.iter().any(|name| all(name).len() > 1);
    let (lengths, codings) = (all(CL), all(TE));
    // `Some(None)` means that it comes in chunks.
    let framing = match (&lengths[..], &codings[..]) {
        _ if twice => None,
        ([length], []) => number(length).map(Some),
        ([], [coding]) if coding.eq_ignore_ascii_case("chunked") => Some(None),
        _ => None,
    };
    if status >= 300 {
        let body = match framing {
            _ if status < 400 => None,
            Some(None) => dechunked(rest, MAX_REFUSAL),
            Some(Some(len)) if len <= MAX_REFUSAL as u64 => {
                rest.get(..len as usize).map(<[u8]>::to_vec)
            }
            _ => None,
        };
        return Want::Status(status, body.and_then(|body| word_of(&body)));
    }
    let encoded = all("content-encoding").iter().any(|c| *c != "identity");
    let Some(framing) = framing.filter(|_| !deaf && !encoded) else {
        return Want::Broken;
    };
    let body = match (kind, framing) {
        (ASK | METADATA, _) if status == 206 => None,
        (METADATA, _) if all("metadata-flavor") != ["Google"] => None,
        (ASK | METADATA, None) => dechunked(rest, most(limit)),
        (ASK | METADATA, Some(len)) if len <= most(limit) as u64 => {
            rest.get(..len as usize).map(<[u8]>::to_vec)
        }
        (FETCH, Some(len)) if right_part(limit, status, len, &all("content-range")) => {
            return file(rest, len);
        }
        (UNSIZED, Some(len)) if status == 200 && len <= most(limit) as u64 => {
            return file(rest, len);
        }
        _ => None,
    };
    body.map_or(Want::Broken, Want::Whole)
}

/// What comes of a file of `len` bytes. Its head is known to be right before the body has come.
fn file(rest: &[u8], len: u64) -> Want {
    match usize::try_from(len).ok().and_then(|len| rest.get(..len)) {
        Some(body) => Want::Whole(body.to_vec()),
        None => Want::Partly(rest.to_vec()),
    }
}

/// Whether this is the part of the file that was asked for, and nothing else.
fn right_part(limit: u8, status: u16, len: u64, ranges: &[&str]) -> bool {
    let (from, size) = part(limit);
    if from == 0 {
        return status == 200 && ranges.is_empty() && len == size;
    }
    let [range] = ranges else {
        return false;
    };
    let numbers: Option<Vec<u64>> = range
        .strip_prefix("bytes ")
        .map(|r| r.splitn(2, '/').flat_map(|half| half.split('-')))
        .and_then(|parts| parts.map(number).collect());
    let slash = range.find('/') > range.find('-');
    let right = size > 0 && slash && numbers.is_some_and(|n| n == [from, size - 1, size]);
    status == 206 && right && from.checked_add(len) == Some(size)
}

/// The word in a refusal, if it is one of [`REASONS`]. The `json` target attacks the parser itself.
fn word_of(body: &[u8]) -> Option<&'static str> {
    let doc = Obj::parse_strict(body).ok()?;
    let value = doc.0.get("error").or(doc.0.get("detail"))?;
    let JsonValue::Str(text) = value else {
        return None;
    };
    REASONS.iter().find(|word| **word == text.as_str()).copied()
}

/// Every line of a head that a careless proxy could take for a length or a coding: after any line
/// break, with spaces and control characters around its name, in either case.
fn framings(head: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    for line in head.split(|b| matches!(b, b'\r' | b'\n')).skip(1) {
        let mut halves = line.splitn(2, |b| *b == b':');
        let name = halves.next().unwrap_or_default();
        let name = name.iter().filter(|b| b.is_ascii_graphic());
        let name: String = name.map(|b| char::from(b.to_ascii_lowercase())).collect();
        if name == CL || name == TE {
            let value = halves.next().unwrap_or_default().trim_ascii();
            found.push((name, value.to_vec()));
        }
    }
    found
}

/// Reads the head of an answer that was taken as a careless proxy would. It must find one framing, the
/// same, and a status that neither points elsewhere nor announces another answer.
fn nothing_to_smuggle(kind: u8, raw: &[u8]) {
    let head = &raw[..head_end(raw).expect("a head that was taken ends")];
    let framings = framings(head);
    let [(name, value)] = &framings[..] else {
        panic!("not one framing got through: {framings:?}");
    };
    if name == TE {
        assert!(kind == ASK || kind == METADATA, "a file came in chunks");
        assert_eq!(value.to_ascii_lowercase(), b"chunked");
    } else {
        assert!(!value.is_empty() && value.iter().all(u8::is_ascii_digit));
    }
    let status = head.split(|b| *b == b' ').nth(1).unwrap_or_default();
    assert!(status.starts_with(b"2"), "no 2xx got through");
}

// ---- The other way round ---------------------------------------------------------------------

/// Between the parts of a case that is a request.
const BETWEEN: u8 = 0x1e;

fn request(limit: u8, raw: &[u8]) -> &'static str {
    let mut parts = raw.splitn(5, |b| *b == BETWEEN);
    let parts: [_; 5] =
        std::array::from_fn(|_| String::from_utf8_lossy(parts.next().unwrap_or_default()));
    let method = ["GET", "POST", "PUT"][usize::from(limit) % 3];
    send(method, parts.each_ref().map(|part| &**part))
}

/// Sends a request with this target, host, two header values and body. Nothing in them may add a line,
/// and what is refused is refused before a byte of it is written.
pub fn send(method: &'static str, [target, host, first, second, body]: [&str; 5]) -> &'static str {
    let request = Request {
        method,
        target,
        headers: &[("Authorization", first), ("X-Attempt-Id", second)],
        body: Body::Bytes(body.as_bytes()),
    };
    let mut kept = Vec::new();
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let sent = ask(Pieces::new(answer, 0, &mut kept), host, &request, 2);
    let within = |text: &str, low: char| text.chars().all(|c| (low..='~').contains(&c));
    let valid = target.starts_with('/')
        && !host.is_empty()
        && within(target, '!')
        && within(host, '!')
        && within(first, ' ')
        && within(second, ' ');
    if !valid {
        let Err(error @ HttpError::NotSent(code)) = &sent else {
            panic!("it was sent, or refused in another way: {sent:?}");
        };
        assert!(kept.is_empty(), "a part of it was sent");
        assert_eq!((error.code("x").as_str(), tries(error)), (*code, 1));
        return code;
    }
    assert_eq!(sent.expect("a valid request").as_slice(), b"ok");
    // However careless its reader is about line breaks, there is one request with these lines.
    let head = kept
        .strip_suffix(body.as_bytes())
        .expect("the body as given");
    let head = head.strip_suffix(b"\r\n\r\n").expect("the end of the head");
    let text = std::str::from_utf8(head).expect("ASCII");
    let length = format!("Content-Length: {}", body.len());
    let lines = [
        &format!("{method} {target} HTTP/1.1"),
        &format!("Host: {host}"),
        "Connection: close",
        "Accept-Encoding: identity",
        &length,
        &format!("Authorization: {first}"),
        &format!("X-Attempt-Id: {second}"),
    ];
    let lines = lines
        .into_iter()
        .filter(|l| method != "GET" || *l != length);
    let found = text.split("\r\n").flat_map(|l| l.split(['\r', '\n']));
    assert!(found.eq(lines), "another line got in: {text:?}");
    "request sent"
}

// ---- What the server sends -------------------------------------------------------------------

/// The words that PID 1 passes on, written down a second time: a new one is a decision.
const REASONS: [&str; 34] = [
    "attempt_id_mismatch",
    "batch_id_mismatch",
    "batch_not_found",
    "batch_not_reserved",
    "batch_worker_mismatch",
    "broker_bad_response",
    "broker_unattested",
    "broker_unavailable",
    "bundle_not_found",
    "burned_table_full",
    "challenge_table_full",
    "challenge_unknown_or_used",
    "grant_not_found",
    "grant_not_found_or_consumed",
    "instance_id_already_burned",
    "invalid_slot_done_signature",
    "job_not_claimed",
    "job_not_found",
    "missing_nonce",
    "rate_limited",
    "release_superseded",
    "result_part_too_large",
    "result_too_large",
    "stale_attempt",
    "unauthorized",
    "unexpected_body",
    "unknown_route",
    "worker_image_rejected_by_grant",
    "worker_not_found",
    "worker_not_registered",
    "worker_policy_expired",
    "worker_protocol_mismatch",
    "worker_terminated",
    "worker_weights_rejected_by_grant",
];

pub const DICT: &[&[u8]] = &[
    b"\r\n",
    b"\r\n\r\n",
    b"\n",
    b"\r",
    b"\0",
    b" ",
    b"\t",
    b":",
    b"\x0b",
    b"\x7f",
    b"\xc2\x85",
    b"\xe2\x80\xa8",
    b"\xff",
    b"\r\n folded",
    b"\r\n\tchunked",
    b"Content-Length: 5\r\n",
    b"content-length: 5, 5\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Transfer-Encoding : chunked\r\n",
    b"\nTransfer-Encoding: chunked",
    b"Content-Encoding: gzip\r\n",
    b"Content-Range: bytes 5-9/10\r\n",
    b"Metadata-Flavor: Google\r\n",
    b"Location: https://evil.example/\r\n",
    b"HTTP/1.1 200 OK\r\n",
    b"HTTP/1.1 100 Continue\r\n\r\n",
    b"HTTP/1.1 302 Found\r\n",
    b"0\r\n\r\n",
    b"0\r\nX-Smuggled: 1\r\n\r\n",
    b"5;a=b\r\nhello\r\n",
    b"ffffffffffffffff\r\n",
    b"10000000000000000\r\n",
    b"\x1e",
];
const LINES: &[&str] = &[
    "HTTP/1.1 000 Zero",
    "HTTP/1.1 100 Continue",
    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK",
    "HTTP/1.1 101 Switching Protocols",
    "HTTP/1.1 103 Early Hints",
    "HTTP/1.1 199 X",
    "HTTP/1.1 201 Created",
    "HTTP/1.1 204 No Content",
    "HTTP/1.1 206 Partial Content",
    "HTTP/1.1 299",
    "HTTP/1.1 600 X",
    "HTTP/1.1 999 X",
    "HTTP/1.1 200",
    "HTTP/1.1 200 ",
    "HTTP/1.1 200OK",
    "HTTP/1.1 2000 OK",
    "HTTP/1.1 20",
    "HTTP/1.1  200 OK",
    "HTTP/1.1 +20 OK",
    "HTTP/1.1 -20 OK",
    "HTTP/1.1 2 0 OK",
    "HTTP/1.1 20é",
    "HTTP/1.1 ٢٠٠ OK",
    "HTTP/1.1\t200\tOK",
    "HTTP/1.1 200\tOK",
    "HTTP/1.2 200 OK",
    "HTTP/2 200 OK",
    "http/1.1 200 OK",
    "ICY 200 OK",
    " HTTP/1.1 200 OK",
    "\r\nHTTP/1.1 200 OK",
    "HTTP/1.1 200 O\0K",
    "HTTP/1.1 200 OK\rX: y",
    "HTTP/1.1 200 OK\nX: y",
    "HTTP/1.1 302 OK\nHTTP/1.1 200 OK",
    "HTTP/1.1 200 é",
    "",
];
const REFUSALS: &[&str] = &[
    "300", "301", "302", "303", "304", "307", "308", "399", "400", "401", "403", "404", "408",
    "409", "413", "429", "499", "500", "502", "503", "504", "599",
];
const LENGTHS: &[&str] = &[
    "0",
    "5",
    "05",
    "+5",
    "-5",
    "-0",
    "5,5",
    "5, 5",
    "5 5",
    "0x5",
    "5e0",
    "5.0",
    "",
    "٥",
    "4096",
    "4097",
    "20000",
    "20001",
    "1048576",
    "1048577",
    "4294967296",
    "4294967301",
    "18446744073709551615",
    "18446744073709551616",
    "18446744073709551621",
    "99999999999999999999999",
    "0000000000000000000000000000000000005",
    "5\0",
    "5;",
    "\"5\"",
    "many",
];
const CODINGS: &[&str] = &[
    "chunked",
    "Chunked",
    "CHUNKED",
    "\tchunked ",
    "gzip",
    "gzip, chunked",
    "chunked, gzip",
    "chunked, chunked",
    "chunked,",
    "chunked;q=1",
    "\"chunked\"",
    "identity",
    "\u{b}chunked",
    "chunKed\u{212a}",
    "xchunked",
    "",
];
const RANGES: &[&str] = &[
    "bytes 5-9/10",
    "bytes 05-09/010",
    "bytes 5-9/11",
    "bytes 5-9/*",
    "bytes 5-8/10",
    "bytes 4-9/10",
    "bytes 0-4/5",
    "bytes */10",
    "bytes 9-5/10",
    "bytes 5-9",
    "bytes 5/9-10",
    "bytes 5-9/10/10",
    "bytes 5-9-9/10",
    "bytes=5-9/10",
    "Bytes 5-9/10",
    "bytes  5-9/10",
    "bytes 5 - 9/10",
    "bytes -5-9/10",
    "bytes +5-9/10",
    "5-9/10",
    "bytes 18446744073709551621-9/10",
    "bytes 18446744073709551615-18446744073709551614/18446744073709551615",
    "",
];
const HEADERS: &[&str] = &[
    "X: y",
    "X:",
    ": y",
    "no colon",
    " Content-Length: 5",
    "\tchunked",
    "Content-Length : 5",
    "Content_Length: 5",
    "Content-Length\0: 5",
    "Transfer-Encoding : chunked",
    "Transfer-Encoding\t: chunked",
    "Transfer\u{2010}Encoding: chunked",
    "X: a\nContent-Length: 5",
    "X: a\rTransfer-Encoding: chunked",
    "X: \0",
    "X: \u{85}",
    "X: a\tb",
    "X: é",
    "Content-Encoding: identity",
    "Content-Encoding: Identity",
    "Content-Encoding: gzip",
    "Content-Encoding:",
    "Metadata-Flavor: Google",
    "Metadata-Flavor: google",
    "Metadata-Flavor: Google, Google",
    "Location: https://evil.example/",
    "Trailer: X-Smuggled",
    "Upgrade: h2c",
    "Connection: keep-alive",
];
/// In front of a chunk, in place of its size.
const SIZES: &[&str] = &[
    "ffffffffffffffff",
    "10000000000000000",
    "100000005",
    "ffffffff",
    "7fffffff",
    "000000005",
    "00000005",
    "05",
    "-5",
    "+5",
    "0x5",
    "5 ",
    " 5",
    "5;ext=val",
    "5;",
    "5\t",
    "",
    "g",
    "٥",
];
const ENDS_OF_LINES: &[&str] = &["\n", "\r", "\r\r\n", "\n\r\n", "\n\r", ""];

/// A body in chunks, with each hostile part now and then.
fn chunked(rng: &mut Rng, body: &[u8], hostile: bool) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut rest = body;
    let odd = |rng: &mut Rng| hostile && rng.one_in(8);
    while !rest.is_empty() {
        let (part, after) = rest.split_at(rng.range(1, rest.len()));
        let size = match odd(rng) {
            true => rng.pick(SIZES).into(),
            false if rng.one_in(4) => format!("{:04X}", part.len()),
            false => format!("{:x}", part.len()),
        };
        let mut end = || match odd(rng) {
            true => rng.pick(ENDS_OF_LINES),
            false => "\r\n",
        };
        let (before, behind) = (end(), end());
        raw.extend_from_slice(format!("{size}{before}").as_bytes());
        raw.extend_from_slice(part);
        raw.extend_from_slice(behind.as_bytes());
        rest = after;
    }
    let last = match odd(rng) {
        true => rng.pick(&[
            "",
            "0\r\n",
            "0\r\nX-Smuggled: 1\r\n\r\n",
            "0;a=b\r\n\r\n",
            "00\r\n\r\n",
            "0\n\n",
            "-0\r\n\r\n",
        ]),
        false => "0\r\n\r\n",
    };
    raw.extend_from_slice(last.as_bytes());
    raw
}

/// What a refusal says about itself.
fn refusal(rng: &mut Rng) -> Vec<u8> {
    let word = match rng.one_in(3) {
        true => rng.pick(&[
            "a_friends_name",
            "stale_attempt ",
            "Unauthorized",
            "\\u0075nauthorized",
            "stale_attempt\\r\\nX: y",
            "",
        ]),
        false => rng.pick(&REASONS),
    };
    let key = rng.pick(&["error", "detail", "message"]);
    let text = match rng.below(9) {
        0 => "<html>try again in 30 seconds</html>".into(),
        1 => format!(r#"{{"{key}":{{"message":"{word}"}}}}"#),
        2 => format!(r#"{{"detail":"{word}","error":"stale_attempt"}}"#),
        3 => format!(r#"{{"{key}":"{word}","{key}":"{word}"}}"#),
        4 => {
            // Just within the limit, or just over it.
            let pad = "x".repeat(4096 - 17 - key.len() - word.len() + rng.below(9));
            format!(r#"{{"{key}":"{word}","x":"{pad}"}}"#)
        }
        _ => format!(r#"{{"{key}":"{word}"}}"#),
    };
    text.into_bytes()
}

/// A whole answer to what `kind` and `limit` ask, mostly one that is taken.
pub fn response(rng: &mut Rng, kind: u8, limit: u8) -> Vec<u8> {
    let hostile = rng.one_in(2);
    let odd = |rng: &mut Rng, n: usize| hostile && rng.one_in(n);
    let refused = rng.one_in(6);
    let (from, size) = part(limit);
    let line = match (kind, from) {
        _ if odd(rng, 5) => rng.pick(LINES).into(),
        _ if refused => format!("HTTP/1.1 {} X", rng.pick(REFUSALS)),
        (FETCH, 1..) => "HTTP/1.1 206 Partial Content".into(),
        _ => "HTTP/1.1 200 OK".into(),
    };
    let body = match kind {
        _ if refused => refusal(rng),
        FETCH if !odd(rng, 6) => rng.bytes(size.saturating_sub(from).min(20_000) as usize),
        _ => {
            let most = match rng.one_in(40) {
                true => most(limit).min(20_000) + 1,
                false => most(limit).min(70),
            };
            let len = rng.below(most + 1);
            rng.bytes(len)
        }
    };
    let mut headers = Vec::new();
    let in_chunks = match kind {
        ASK | METADATA => rng.one_in(3),
        _ => refused && rng.one_in(2) || odd(rng, 12),
    };
    if in_chunks {
        let known = if odd(rng, 3) { CODINGS } else { &CODINGS[..4] };
        let coding = rng.pick(known);
        headers.push(format!("Transfer-Encoding: {coding}"));
    }
    if !in_chunks || odd(rng, 5) {
        let length = match odd(rng, 5) {
            true => rng.pick(LENGTHS).into(),
            false => body.len().to_string(),
        };
        headers.push(format!("Content-Length: {length}"));
    }
    if kind == FETCH && from > 0 || odd(rng, 15) {
        headers.push(match odd(rng, 4) {
            true => format!("Content-Range: {}", rng.pick(RANGES)),
            false => format!(
                "Content-Range: bytes {from}-{}/{size}",
                size.wrapping_sub(1)
            ),
        });
    }
    if kind == METADATA && !odd(rng, 6) {
        headers.push("Metadata-Flavor: Google".into());
    }
    for _ in 0..rng.below(3) {
        headers.push(match hostile {
            true => rng.pick(HEADERS).into(),
            false => "X: y".into(),
        });
    }
    if odd(rng, 8) {
        let again = headers[rng.below(headers.len())].clone();
        headers.push(again);
    }
    if rng.one_in(200) {
        let len: usize = headers.iter().map(|h| h.len() + 2).sum();
        let near = MAX_HEAD.saturating_sub(line.len() + len + 9);
        headers.push(format!("X: {}", "x".repeat(near + rng.below(8))));
    }
    let at = rng.below(headers.len());
    headers.rotate_left(at);
    let mut raw = format!("{line}\r\n");
    for header in headers {
        let name = header.find(':').unwrap_or(0);
        let header = match rng.below(8) {
            0 => header[..name].to_uppercase() + &header[name..],
            1 => header[..name].to_lowercase() + &header[name..],
            _ => header,
        };
        let end = match odd(rng, 40) {
            true => rng.pick(ENDS_OF_LINES),
            false => "\r\n",
        };
        raw += &format!("{header}{end}");
    }
    raw += "\r\n";
    let mut raw = raw.into_bytes();
    raw.extend(match in_chunks {
        true => chunked(rng, &body, hostile),
        false => body,
    });
    match rng.below(12) {
        0 => raw.extend(rng.bytes(9)),
        1 => raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        2 => raw.truncate(raw.len() - rng.below(raw.len().min(12))),
        _ => {}
    }
    raw
}

/// The parts of a request, with something in them now and then that would add a line.
fn outgoing(rng: &mut Rng) -> Vec<u8> {
    const ODD: &[&str] = &[
        "",
        "\r\nX: y",
        "\r\n\r\nGET / HTTP/1.1\r\n",
        "\n",
        "\r",
        "\0",
        "\t",
        " ",
        "\u{7f}",
        "é",
        "\u{85}",
        "\u{2028}",
        "\u{10a}\u{10d}",
        "#",
        "\\",
    ];
    let plain = [
        "/v1/teegen/jobs/job-1/worker?a=b",
        "teegen-ab12-uc.a.run.app",
        "Bearer ya29.a-b_c",
        "attempt-1",
        "{}",
    ];
    let mut raw = Vec::new();
    for (i, part) in plain.into_iter().enumerate() {
        let mut part = part.to_string();
        if rng.one_in(8) {
            let at = [0, 1, part.len()][rng.below(3)];
            part.insert_str(at, rng.pick(ODD));
        }
        if rng.one_in(30) {
            part = rng
                .pick(&["", "https://evil.example/", "*", "//evil.example/", "/"])
                .into();
        }
        if i > 0 {
            raw.push(BETWEEN);
        }
        raw.extend_from_slice(part.as_bytes());
    }
    raw
}

pub fn generate(rng: &mut Rng) -> Vec<u8> {
    let limit = match rng.below(3) {
        0 => rng.byte() % 24,
        n => n as u8 - 1,
    };
    let kind = match rng.below(9) {
        0 => REQUEST,
        n => (n % 4) as u8,
    };
    let make = |rng: &mut Rng| match kind {
        REQUEST => outgoing(rng),
        _ => response(rng, kind, limit),
    };
    let mut raw = make(rng);
    if rng.one_in(3) {
        let other = make(rng);
        havoc(rng, &mut raw, DICT, &[&other]);
    }
    let step = match rng.below(10) {
        0 => rng.range(253, 255) as u8,
        _ => rng.byte(),
    };
    let deaf = if rng.one_in(40) { DEAF } else { 0 };
    let cut = if rng.one_in(8) { 255 } else { rng.byte() };
    raw.splice(0..0, [kind | deaf, step, cut, limit]);
    raw
}
