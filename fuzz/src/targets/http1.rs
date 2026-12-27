//! `tl_key_broker::http1::read_head`, which both servers use. The first byte of a case picks the
//! limits, the second how the bytes arrive, and the rest is what the peer sends.
//!
//! A second reader, written from the module's description, must agree on every head whether it is
//! valid and what it says; and a deliberately lenient reader, like the ones that smuggling relies
//! on, must not find a second length or a transfer encoding in anything that was accepted.

use std::collections::BTreeMap;
use std::io::{self, BufReader, Read};

use tl_key_broker::http1::{read_head, ParsedHead};

use crate::engine::{havoc, Rng};

/// The broker's limits, the kernel's, and two that random heads reach easily.
const LIMITS: [(usize, usize); 4] = [
    (8 * 1024, 256 * 1024),
    (16 * 1024, 8 * 1024 * 1024),
    (160, 1000),
    (64, 0),
];
pub const BROKER: u8 = 0;

pub const REACHES: &[&str] = &[
    "ok",
    "ok, short body",
    "headers_too_large",
    "eof_in_headers",
    "non_utf8_headers",
    "bare_cr_or_lf",
    "invalid_http_version",
    "invalid_method",
    "invalid_target",
    "malformed_header",
    "invalid_header_name",
    "invalid_header_value",
    "transfer_encoding_forbidden",
    "duplicate_content_length",
    "invalid_content_length",
    "body_too_large",
    "duplicate_sensitive_header",
    "io_read_failed",
];

/// Hands out a stream in pieces, as a socket does. `step` of 0 means all at once; 255 means that the
/// connection breaks halfway.
struct Pieces<'a> {
    rest: &'a [u8],
    step: u8,
    turn: usize,
    breaks_at: usize,
}

impl<'a> Pieces<'a> {
    fn new(rest: &'a [u8], step: u8) -> Self {
        let breaks_at = if step == 255 { rest.len() / 2 } else { 0 };
        Self {
            rest,
            step,
            turn: 0,
            breaks_at,
        }
    }
}

impl Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.step == 255 && self.rest.len() <= self.breaks_at {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        self.turn += 1;
        let step = match self.step {
            0 => usize::MAX,
            255 => 7,
            step => 1 + (self.turn * usize::from(step)) % 37,
        };
        let n = step.min(self.rest.len()).min(buf.len());
        buf[..n].copy_from_slice(&self.rest[..n]);
        self.rest = &self.rest[n..];
        Ok(n)
    }
}

type Head = (String, String, BTreeMap<String, String>, usize);

fn parts(head: ParsedHead) -> Head {
    (head.method, head.target, head.headers, head.content_len)
}

/// Reads a head, and then a body as long as the head says, as the servers do.
fn exchange(
    raw: &[u8],
    step: u8,
    limits: (usize, usize),
) -> Result<(Head, Option<usize>), &'static str> {
    let mut br = BufReader::new(Pieces::new(raw, step));
    let head = read_head(&mut br, limits.0, limits.1)?;
    assert!(head.content_len <= limits.1, "a length over the limit");
    // Not one byte after the head was taken: the body starts exactly there.
    let mut rest = Vec::new();
    let read = br.read_to_end(&mut rest);
    assert!(raw.ends_with(&rest) || read.is_err());
    let body = (rest.len() >= head.content_len).then_some(rest.len());
    Ok((parts(head), body))
}

pub fn run(input: &[u8]) -> &'static str {
    let [limits, step, raw @ ..] = input else {
        return "no mode";
    };
    let limits = LIMITS[usize::from(*limits) % LIMITS.len()];
    let whole = exchange(raw, 0, limits);
    let step = (*step).max(1);
    let pieces = exchange(raw, step, limits);
    match step {
        255 => {
            // A broken connection may only turn an answer into an error.
            if let Ok((head, _)) = &pieces {
                assert!(whole.as_ref().is_ok_and(|(whole, _)| whole == head));
            }
        }
        _ => assert!(whole == pieces, "it matters how the bytes arrive"),
    }

    let expected = reference(raw, limits);
    let label = match &whole {
        Ok((head, body)) => {
            assert!(expected.as_ref() == Some(head), "the two readers disagree");
            let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            assert!(end + 4 <= limits.0);
            assert_eq!(body.unwrap_or(raw.len() - end - 4), raw.len() - end - 4);
            nothing_to_smuggle(&raw[..end], head);
            if body.is_some() {
                "ok"
            } else {
                "ok, short body"
            }
        }
        Err(code) => {
            assert!(expected.is_none(), "refused what is valid: {code}");
            code
        }
    };
    match pieces {
        Err(code) if step == 255 => code,
        _ => label,
    }
}

/// The second reader. It takes the whole input at once and splits it by the grammar.
fn reference(raw: &[u8], (max_head, max_body): (usize, usize)) -> Option<Head> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let lines: Vec<&str> = head.split("\r\n").collect();
    let clean = lines
        .iter()
        .all(|l| !l.bytes().any(|b| b == b'\r' || b == b'\n'));
    if end + 4 > max_head || !clean {
        return None;
    }
    let (method, rest) = lines[0].split_once(' ')?;
    let (target, version) = rest.split_once(' ')?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return None;
    }
    let visible = |b: u8| (0x21..0x7f).contains(&b);
    let token = |b: u8| visible(b) && !b"\"(),/:;<=>?@[\\]{}".contains(&b);
    if method.is_empty() || !method.bytes().all(token) {
        return None;
    }
    if target.is_empty() || !target.bytes().all(visible) {
        return None;
    }
    let (mut headers, mut length) = (BTreeMap::new(), 0);
    for line in &lines[1..] {
        let colon = line.find(':')?;
        let name = line[..colon].to_ascii_lowercase();
        if name.is_empty() || !name.bytes().all(token) || name == "transfer-encoding" {
            return None;
        }
        // A tab is the one control character that a value may hold.
        if line[colon + 1..]
            .bytes()
            .any(|b| matches!(b, 0..=8 | 10..=31 | 127))
        {
            return None;
        }
        let blank = |c: char| c == ' ' || c == '\t';
        let value = line[colon + 1..].trim_matches(blank).to_string();
        let once = [
            "content-length",
            "authorization",
            "host",
            "x-broker-relay-token",
        ];
        if name == "content-length" {
            // More digits than any limit has can still be a small number, behind zeros.
            let digits = value.trim_start_matches('0');
            let numeric = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
            if !numeric || digits.len() > 19 {
                return None;
            }
            length = if digits.is_empty() {
                0
            } else {
                digits.parse().ok()?
            };
            if length > max_body {
                return None;
            }
        }
        let again = headers.insert(name.clone(), value).is_some();
        if again && once.contains(&name.as_str()) {
            return None;
        }
    }
    Some((method.into(), target.into(), headers, length))
}

/// Reads an accepted head as a careless proxy would: any line break, spaces and control characters
/// around names, either case. It must find the same single length and no transfer encoding.
fn nothing_to_smuggle(head: &[u8], (_, _, headers, length): &Head) {
    let mut lengths = Vec::new();
    for line in head.split(|b| matches!(b, b'\r' | b'\n')).skip(1) {
        let mut halves = line.splitn(2, |b| *b == b':');
        let name = halves.next().unwrap_or_default();
        let name: Vec<u8> = name
            .iter()
            .filter(|b| b.is_ascii_graphic())
            .copied()
            .collect();
        match name.to_ascii_lowercase().as_slice() {
            b"transfer-encoding" => panic!("a transfer encoding got through"),
            b"content-length" => lengths.push(halves.next().unwrap_or_default().trim_ascii()),
            _ => {}
        }
    }
    assert!(lengths.len() <= 1, "two lengths got through");
    if let Some(text) = lengths.first() {
        let value = text
            .iter()
            .fold(0usize, |n, d| n * 10 + usize::from(d - b'0'));
        assert_eq!(value, *length);
    }
    // Whatever odd characters a value holds, it is kept whole or refused, never cut short.
    let kept = |v: &String| head.windows(v.len().max(1)).any(|w| w == v.as_bytes());
    assert!(headers.values().all(|v| v.is_empty() || kept(v)));
}

pub const DICT: &[&[u8]] = &[
    b"\r\n",
    b"\r\n\r\n",
    b"\n",
    b"\r",
    b"\n\n",
    b"\0",
    b" ",
    b"\t",
    b":",
    b"\x0b",
    b"\x0c",
    b"\x7f",
    b"\x85",
    b"\xc2\x85",
    b"\xe2\x80\xa8",
    b"\xff",
    b"\r\n folded",
    b"\r\n\tfolded",
    b"Content-Length: 5\r\n",
    b"Content-Length:0\r\n",
    b"content-length: 5, 5\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Transfer-Encoding : chunked\r\n",
    b"\nTransfer-Encoding: chunked",
    b"transfer-encoding:\r\n",
    b"Host: a\r\n",
    b"Authorization: Bearer x\r\n",
    b"X-Broker-Relay-Token: secret\r\n",
    b"HTTP/1.1",
    b"HTTP/1.0",
    b"HTTP/2",
    b"GET /health HTTP/1.1\r\n\r\n",
    b"0\r\n\r\n",
    b"5;a=b\r\nhello\r\n0\r\n\r\n",
];
const LENGTHS: &[&str] = &[
    "0",
    "00",
    "5",
    "05",
    "+5",
    "-5",
    "-0",
    "5 ",
    " 5",
    "5\t",
    "5,5",
    "5 5",
    "0x5",
    "5e0",
    "5.0",
    "",
    "٥",
    "５",
    "999",
    "1000",
    "1001",
    "262144",
    "262145",
    "8388608",
    "8388609",
    "4294967296",
    "18446744073709551615",
    "18446744073709551616",
    "18446744073709551621",
    "99999999999999999999999",
    "0000000000000000000000000000000000005",
    "5\0",
    "5;",
    "\"5\"",
    "NaN",
    "5\u{b}",
];
const NAMES: &[&str] = &[
    "Host",
    "X-A",
    "Accept",
    "Authorization",
    "X-Broker-Relay-Token",
    "Content-Type",
    "Cookie",
    "Content-Length",
    "content-length",
    "CONTENT-LENGTH",
    "Content_Length",
    "Content-Length ",
    " Content-Length",
    "Transfer-Encoding",
    "transfer-encoding",
    "TRANSFER-ENCODING",
    "Transfer-Encoding ",
    "Transfer-Encoding\t",
    "Transfer\u{2010}Encoding",
    "Transfer-Encoding\0",
    "\0Transfer-Encoding",
    "",
    "a b",
    "é",
    "x\u{7f}",
    "Trailer",
    "TE",
    "Expect",
    "Upgrade",
];
const VALUES: &[&str] = &[
    "a",
    "",
    "chunked",
    "identity",
    "gzip, chunked",
    "\tchunked",
    "\u{b}chunked",
    "x\0y",
    "\0",
    "a:b",
    "5",
    "  padded\t ",
    "é",
    "secret-tok",
    "x\rX: y",
    "x\nContent-Length: 9",
    "x\r\n folded",
    "100-continue",
    "\u{1b}[2J",
    "h2c",
];
const LINES: &[&str] = &[
    "GET /health HTTP/1.1",
    "POST /park HTTP/1.1",
    "POST /release HTTP/1.0",
    "POST /cancel HTTP/1.1",
    "GET /attest?nonce=00 HTTP/1.1",
    "GET  / HTTP/1.1",
    "GET / HTTP/1.1 ",
    " GET / HTTP/1.1",
    "GET /",
    "GET / HTTP/2",
    "GET / HTTP/1.2",
    "GET / http/1.1",
    "GET\t/\tHTTP/1.1",
    "  HTTP/1.1",
    "GET /a\0b HTTP/1.1",
    "G\0T / HTTP/1.1",
    "GET /\rX: y HTTP/1.1",
    "GET /\nX: y HTTP/1.1",
    "GET http://a/ HTTP/1.1",
    "CONNECT a:1 HTTP/1.1",
    "GET /é HTTP/1.1",
    "",
    "\r\nGET / HTTP/1.1",
    "PRI * HTTP/2.0",
];

/// A whole request, mostly well formed, with each hostile part now and then.
pub fn request(rng: &mut Rng) -> Vec<u8> {
    let hostile = rng.one_in(2);
    let line = match hostile && rng.one_in(4) {
        true => rng.pick(LINES),
        false => rng.pick(&LINES[..5]),
    };
    let mut raw = format!("{line}\r\n");
    let count = match rng.below(200) {
        0 => 3000,
        1..=4 => rng.range(100, 400),
        _ => rng.below(5),
    };
    for i in 0..count {
        let name = match (count, hostile) {
            (100.., _) => format!("a{}", i % 7),
            (_, true) => rng.pick(NAMES).into(),
            _ => rng.pick(&NAMES[..7]).to_string(),
        };
        let value = match name.to_ascii_lowercase().contains("length") {
            true => rng.pick(LENGTHS),
            false if hostile => rng.pick(VALUES),
            false => "v",
        };
        let gap = if rng.one_in(6) { "" } else { " " };
        let end = match hostile && rng.one_in(25) {
            true => rng.pick(&["\n", "\r", "\r\r\n", "\n\r\n"]),
            false => "\r\n",
        };
        raw += &format!("{name}:{gap}{value}{end}");
    }
    let body = rng.below(12);
    if rng.one_in(3) {
        let length = if hostile {
            rng.pick(LENGTHS).into()
        } else {
            body.to_string()
        };
        raw += &format!("Content-Length: {length}\r\n");
    }
    if rng.one_in(300) {
        let near = rng.range(8000, 8300);
        raw += &format!("X-Big: {}\r\n", "x".repeat(near.saturating_sub(raw.len())));
    }
    raw += "\r\n";
    let mut raw = raw.into_bytes();
    raw.extend(match rng.one_in(4) {
        true => b"5\r\nhello\r\n0\r\n\r\n".to_vec(),
        false => rng.bytes(body),
    });
    raw
}

pub fn generate(rng: &mut Rng) -> Vec<u8> {
    let mut raw = request(rng);
    match rng.below(8) {
        0..=2 => {
            let other = request(rng);
            havoc(rng, &mut raw, DICT, &[&other]);
        }
        3 => raw.truncate(rng.below(raw.len() + 1)),
        _ => {}
    }
    let limits = match rng.below(6) {
        0 => 1,
        1 => 2,
        2 => 3,
        _ => BROKER,
    };
    let step = if rng.one_in(16) { 255 } else { rng.byte() };
    raw.splice(0..0, [limits, step]);
    raw
}
