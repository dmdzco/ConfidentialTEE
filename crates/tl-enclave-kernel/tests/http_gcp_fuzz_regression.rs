//! Hostile answers for PID 1's HTTP client, and hostile words of the metadata server and the scheduler: a
//! fixed list with the exact refusal of each, and every cut and many small changes of answers that are
//! taken. The fuzzer in `tee/tcb/fuzz` runs millions of such cases against a second reader; this file
//! needs nothing of it.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tl_enclave_kernel::gcp::{
    access_token, one_line, Cloud, DirectBrokerClient, GcsClient, JobSpec, SchedulerClient,
    PROFILE_SCHEDULER,
};
use tl_enclave_kernel::http_client::{
    ask, ask_metadata, fetch, fetch_unsized, Body, HttpError, Request,
};
use tl_tee_core::json::Obj;
use zeroize::Zeroizing;

// ---- The HTTP client -------------------------------------------------------------------------

/// A server that has already answered: at most `step` bytes for each read, and then `end`.
struct Server<'a> {
    rest: &'a [u8],
    step: usize,
    end: Option<ErrorKind>,
    kept: Vec<u8>,
}

impl Read for Server<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let (true, Some(end)) = (self.rest.is_empty(), self.end) {
            return Err(end.into());
        }
        let most = self.step.min(buf.len());
        self.rest.read(&mut buf[..most])
    }
}

impl Write for Server<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.kept.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const GET: Request<'_> = Request {
    method: "GET",
    target: "/a",
    headers: &[],
    body: Body::NONE,
};
const MOST: usize = 9;

#[derive(Clone, Copy, Debug)]
enum How {
    Ask,
    Metadata,
    /// From this byte on, of a file of this size.
    Fetch(u64, u64),
    Unsized,
}

fn once(how: How, raw: &[u8], step: usize, end: Option<ErrorKind>) -> Result<Vec<u8>, HttpError> {
    let mut server = Server {
        rest: raw,
        step,
        end,
        kept: vec![],
    };
    let server = &mut server;
    let body = match how {
        How::Ask => return ask(server, "h", &GET, MOST).map(|body| body.to_vec()),
        How::Metadata => return ask_metadata(server, "h", &GET, MOST).map(|body| body.to_vec()),
        How::Fetch(from, size) => fetch(server, "h", &GET, from, size),
        How::Unsized => fetch_unsized(server, "h", &GET, MOST as u64),
    };
    let (mut body, mut got) = (body?, vec![]);
    let read = body.read_to_end(&mut got);
    read.map_err(|_| HttpError::Broken("body cut short"))?;
    Ok(got)
}

/// What comes of an answer, the same however its bytes arrive.
fn outcome(how: How, raw: &[u8]) -> Result<Vec<u8>, HttpError> {
    let whole = once(how, raw, usize::MAX, None);
    for step in [1, 2, 3, 7, 100] {
        assert_eq!(once(how, raw, step, None), whole, "in parts of {step}");
    }
    whole
}

fn code(how: How, raw: &str) -> String {
    match outcome(how, raw.as_bytes()) {
        Ok(body) => format!("ok {}", String::from_utf8(body).unwrap()),
        Err(error) => error.code("x"),
    }
}

#[test]
fn nothing_that_two_readers_could_frame_differently_is_taken() {
    let ok = |headers: &str| format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\nhello");
    let (twice, chunks) = ("x_repeated_answer_header", "x_answer_in_chunks");
    let (length, head) = ("x_bad_answer_length", "x_bad_answer_head");
    for (headers, want) in [
        ("Content-Length: 5", "ok hello"),
        ("content-LENGTH:\t5 ", "ok hello"),
        ("Content-Length: 0000000000000000000000005", "ok hello"),
        // Two framings at once, in either order and however they are spelled.
        ("Content-Length: 5\r\nTransfer-Encoding: chunked", chunks),
        ("Transfer-Encoding: Chunked\r\nContent-Length: 5", chunks),
        ("tRANSFER-eNCODING:\tCHUNKED\r\nContent-Length: 0", chunks),
        ("Transfer-Encoding: identity\r\nContent-Length: 5", chunks),
        ("Transfer-Encoding: gzip, chunked", chunks),
        ("Transfer-Encoding: chunked, gzip", chunks),
        ("Transfer-Encoding: chunked;q=1", chunks),
        ("Transfer-Encoding:", chunks),
        // Two of one, even if they agree.
        ("Content-Length: 5\r\nContent-Length: 5", twice),
        ("Content-Length: 5\r\ncontent-length: 0", twice),
        (
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            twice,
        ),
        ("Content-Length: 5, 5", length),
        ("Content-Length: -5", length),
        ("Content-Length: +5", length),
        ("Content-Length: 0x5", length),
        ("Content-Length: 5e0", length),
        ("Content-Length: \u{665}", length),
        ("Content-Length:", length),
        // 2^64, and 2^64 + 5, which wraps to 5.
        ("Content-Length: 18446744073709551616", length),
        ("Content-Length: 18446744073709551621", length),
        ("Content-Length: 18446744073709551615", "x_answer_too_large"),
        ("Content-Length: 10", "x_answer_too_large"),
        ("Content-Length: 6", "x_answer_cut_short"),
        ("X: y", "x_answer_without_length"),
        (
            "Content-Length: 5\r\nContent-Encoding: gzip",
            "x_answer_encoded",
        ),
        // Names and line breaks that only some readers see.
        ("Content-Length : 5", head),
        ("Content-Length: 5\r\n folded", head),
        ("X: y\r\n\tTransfer-Encoding: chunked", head),
        ("X: y\nTransfer-Encoding: chunked", head),
        ("X: y\rContent-Length: 5", head),
        ("Content-Length: 5\0", head),
        ("Content-Length: 5\u{85}", head),
        ("Transfer-Encoding\0: chunked", head),
        ("Transfer\u{2010}Encoding: chunked", head),
        (": y", head),
        ("no colon", head),
    ] {
        assert_eq!(code(How::Ask, &ok(headers)), want, "{headers:?}");
    }
    let bytes = outcome(How::Ask, b"HTTP/1.1 200 \xff\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(bytes, Err("bad_answer_head".into()));
    let head = |n: usize| {
        let start = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ";
        format!("{start}{}\r\n\r\n", "x".repeat(n - start.len() - 4))
    };
    assert_eq!(code(How::Ask, &head(16 * 1024)), "ok ");
    assert_eq!(
        code(How::Ask, &head(16 * 1024 + 1)),
        "x_answer_head_too_large"
    );
}

#[test]
fn only_a_2xx_is_an_answer_and_no_other_is_followed_or_waited_for() {
    let every = [How::Ask, How::Metadata, How::Fetch(0, 5), How::Unsized];
    let answer = |status: &str| {
        format!(
            "HTTP/1.1 {status} X\r\nLocation: https://evil.example/\r\nMetadata-Flavor: Google\r\n\
             Content-Length: 5\r\n\r\nhello"
        )
    };
    for how in every {
        assert_eq!(code(how, &answer("200")), "ok hello");
        // An interim answer never leads to the one behind it.
        for status in ["000", "099", "100", "101", "103", "199", "600", "999"] {
            let both = answer(status) + &answer("200");
            assert_eq!(code(how, &both), "x_bad_status_line", "{status}");
        }
        for status in [300, 301, 302, 303, 304, 307, 308, 399] {
            let refused = outcome(how, answer(&status.to_string()).as_bytes());
            assert_eq!(refused, Err(HttpError::Status(status, None)));
        }
    }
    for line in [
        "HTTP/1.1 200OK",
        "HTTP/1.1 2000 OK",
        "HTTP/1.1 20",
        "HTTP/1.1  200 OK",
        "HTTP/1.1 +20 OK",
        "HTTP/1.1\t200\tOK",
        "HTTP/2 200 OK",
        "http/1.1 200 OK",
        "HTTP/1.1 \u{662}\u{660}\u{660} OK",
        "HTTP/1.1 20\u{e9}",
        "",
    ] {
        let raw = format!("{line}\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(code(How::Ask, &raw), "x_bad_status_line", "{line:?}");
    }
}

#[test]
fn chunks_are_read_in_one_way_and_never_for_a_file() {
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (bad, large) = ("x_bad_chunk", "x_answer_too_large");
    let short = "x_answer_cut_short";
    for (body, want) in [
        ("5\r\nhello\r\n0\r\n\r\n", "ok hello"),
        ("2\r\nhe\r\n00000003\r\nllo\r\n000\r\n\r\nmore", "ok hello"),
        ("0\r\n\r\n", "ok "),
        ("9\r\n123456789\r\n0\r\n\r\n", "ok 123456789"),
        ("A\r\n0123456789\r\n0\r\n\r\n", large),
        ("5\r\nhello\r\n5\r\nhello\r\n0\r\n\r\n", large),
        // These promise far more than there is, and ask for no memory.
        ("ffffffff\r\n", large),
        ("7fffffff\r\n", large),
        ("5\r\nhello\r\nffffffff\r\n", large),
        ("ffffffffffffffff\r\n", bad),
        ("10000000000000000\r\n", bad),
        ("10000000000000005\r\nhello\r\n0\r\n\r\n", bad),
        ("-5\r\nhello\r\n0\r\n\r\n", bad),
        ("+5\r\nhello\r\n0\r\n\r\n", bad),
        ("0x5\r\nhello\r\n0\r\n\r\n", bad),
        ("5 \r\nhello\r\n0\r\n\r\n", bad),
        ("5;ext=val\r\nhello\r\n0\r\n\r\n", bad),
        ("\r\nhello\r\n0\r\n\r\n", bad),
        ("5\nhello\n0\n\n", bad),
        ("5\r\nhello0\r\n\r\n", bad),
        ("5\r\nhello!\r\n0\r\n\r\n", bad),
        ("5\r\nhello\r\n0\r\nX-Smuggled: 1\r\n\r\n", bad),
        ("5\r\nhello\r\n0;a=b\r\n\r\n", bad),
        ("5\r\nhel", short),
        ("5\r\nhello\r\n", short),
        ("5\r\nhello\r\n0\r\n", short),
        ("", short),
    ] {
        let raw = format!("{head}{body}");
        assert_eq!(code(How::Ask, &raw), want, "{body:?}");
        for how in [How::Fetch(0, 5), How::Unsized] {
            assert_eq!(code(how, &raw), "x_answer_in_chunks", "{body:?}");
        }
    }
}

#[test]
fn a_part_of_a_file_is_exactly_the_one_that_was_asked_for() {
    let answer = |status: u16, length: &str, range: &str| {
        let range = match range {
            "" => String::new(),
            range => format!("Content-Range: {range}\r\n"),
        };
        format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\n{range}\r\nhello, and more")
    };
    let rest = How::Fetch(5, 10);
    assert_eq!(code(rest, &answer(206, "5", "bytes 5-9/10")), "ok hello");
    for range in [
        "",
        "bytes 4-9/10",
        "bytes 5-8/10",
        "bytes 5-9/11",
        "bytes 5-9/*",
        "bytes */10",
        "bytes 5-9",
        "bytes 5/9-10",
        "bytes 5-9/10/10",
        "bytes 5-9-9/10",
        "bytes=5-9/10",
        "Bytes 5-9/10",
        "bytes +5-9/10",
        "bytes 5 -9/10",
        // 2^64 + 5.
        "bytes 18446744073709551621-9/10",
    ] {
        let refused = code(rest, &answer(206, "5", range));
        assert_eq!(refused, "x_wrong_range", "{range:?}");
    }
    let range = "bytes 5-9/10";
    assert_eq!(code(rest, &answer(200, "5", range)), "x_wrong_range");
    for length in ["0", "4", "6", "10", "18446744073709551615"] {
        let refused = code(rest, &answer(206, length, range));
        assert_eq!(refused, "x_wrong_length", "{length}");
    }
    let twice = answer(206, "5", &format!("{range}\r\nContent-Range: {range}"));
    assert_eq!(code(rest, &twice), "x_repeated_answer_header");
    // Nobody asked for a part here.
    for how in [How::Fetch(0, 5), How::Unsized] {
        let refused = code(how, &answer(206, "5", "bytes 0-4/5"));
        assert_eq!(refused, "x_wrong_range", "{how:?}");
    }
    let ranged = code(How::Fetch(0, 5), &answer(200, "5", "bytes 0-4/5"));
    assert_eq!(ranged, "x_wrong_range");
    assert_eq!(code(How::Ask, &answer(206, "5", "")), "x_unasked_range");
    // The size is the one that is pinned, and an early end is an error.
    let whole = answer(200, "5", "");
    assert_eq!(code(How::Fetch(0, 5), &whole), "ok hello");
    assert_eq!(code(How::Fetch(0, 4), &whole), "x_wrong_length");
    let cut = whole.split(", and").next().unwrap().strip_suffix('o');
    assert_eq!(code(How::Fetch(0, 5), cut.unwrap()), "x_body cut short");
    let large = answer(200, "10", "");
    assert_eq!(code(How::Unsized, &large), "x_answer_too_large");
}

/// Wherever a connection breaks and however it does, what comes of it is the whole answer or an error.
#[test]
fn no_cut_and_no_break_changes_an_answer() {
    let head = "HTTP/1.1 200 OK\r\nMetadata-Flavor: Google\r\n";
    let long = format!("{head}Content-Length: 5\r\n\r\nhello");
    let chunks =
        format!("{head}Transfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n");
    let part = "HTTP/1.1 206 X\r\nContent-Length: 5\r\nContent-Range: bytes 5-9/10\r\n\r\nhello";
    for (how, raw) in [
        (How::Ask, &long),
        (How::Metadata, &long),
        (How::Fetch(0, 5), &long),
        (How::Unsized, &long),
        (How::Ask, &chunks),
        (How::Metadata, &chunks),
        (How::Fetch(5, 10), &part.to_string()),
    ] {
        let raw = raw.as_bytes();
        let ends = [
            None,
            Some(ErrorKind::ConnectionReset),
            Some(ErrorKind::UnexpectedEof),
            Some(ErrorKind::TimedOut),
        ];
        for (end, step) in ends.into_iter().flat_map(|end| [(end, 3), (end, 1000)]) {
            // Nothing is read behind the last byte, so how the connection ends is of no interest.
            assert_eq!(once(how, raw, step, end).unwrap(), b"hello");
            for cut in 0..raw.len() {
                let got = once(how, &raw[..cut], step, end);
                assert!(
                    matches!(got, Err(HttpError::Broken(_))),
                    "{how:?} {cut} {got:?}"
                );
            }
        }
        // One changed byte may make it another answer, but never one over the limit or a crash.
        for at in 0..raw.len() {
            for new in *b"\0\n\r 05;\xff" {
                let mut raw = raw.to_vec();
                raw[at] = new;
                let whole = once(how, &raw, 1000, None);
                assert_eq!(once(how, &raw, 3, None), whole, "{how:?} {at} {new}");
                if let Ok(body) = whole {
                    assert!(body.len() <= MOST, "{how:?} {at} {new}");
                }
            }
        }
    }
}

#[test]
fn a_refusal_says_nothing_but_its_status_and_our_own_words() {
    let known = r#"{"error":"stale_attempt"}"#;
    let size = known.len();
    let chunks = format!("{size:x}\r\n{known}\r\n0\r\n\r\n");
    for (rest, want) in [
        (format!("Content-Length: {size}\r\n\r\n{known}"), true),
        (format!("Transfer-Encoding: chunked\r\n\r\n{chunks}"), true),
        (format!("Transfer-Encoding: CHUNKED\r\n\r\n{chunks}"), true),
        // Whatever could be read in two ways has no reason, but keeps its status.
        (
            format!("Transfer-Encoding: gzip, chunked\r\n\r\n{chunks}"),
            false,
        ),
        (
            format!("Content-Length: {size}\r\nTransfer-Encoding: chunked\r\n\r\n{known}"),
            false,
        ),
        (
            format!("Content-Length: {size}\r\nContent-Length: {size}\r\n\r\n{known}"),
            false,
        ),
        (format!("Content-Length: 9999999\r\n\r\n{known}"), false),
        (format!("\r\n{known}"), false),
        (
            "Transfer-Encoding: Chunked\r\n\r\nffffffff\r\n<html>".into(),
            false,
        ),
        (
            "Content-Length: 22\r\n\r\n{\"error\":\"my_password\"}".into(),
            false,
        ),
        (
            "Content-Length: 37\r\n\r\n{\"error\":\"stale_attempt\",\"error\":\"x\"}".into(),
            false,
        ),
    ] {
        for status in [400, 403, 404, 429, 500, 502, 503] {
            let raw = format!("HTTP/1.1 {status} secret words\r\n{rest}");
            let reason = want.then_some("stale_attempt");
            let refused = HttpError::Status(status, reason);
            for how in [How::Ask, How::Metadata, How::Fetch(5, 10), How::Unsized] {
                let got = outcome(how, raw.as_bytes());
                assert_eq!(got, Err(refused.clone()), "{raw:?}");
            }
        }
    }
}

#[test]
fn nothing_in_a_request_can_end_a_line() {
    let send = |target: &str, host: &str, value: &str| {
        let mut server = Server {
            rest: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            step: 100,
            end: None,
            kept: vec![],
        };
        let request = Request {
            target,
            headers: &[("Authorization", value)],
            ..GET
        };
        let sent = ask(&mut server, host, &request, MOST).map(drop);
        (sent, server.kept)
    };
    let (sent, kept) = send("/a?b=%0d%0a", "h", "Bearer a b");
    let want = "GET /a?b=%0d%0a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\
                Accept-Encoding: identity\r\nAuthorization: Bearer a b\r\n\r\n";
    assert_eq!((sent, kept), (Ok(()), want.as_bytes().to_vec()));
    // Every control character, and characters whose last byte is one: "\u{10d}" ends in 0x0d.
    let odd = (0..=0x9f).filter_map(char::from_u32);
    let odd = odd
        .filter(|c| c.is_control())
        .chain("\u{e9}\u{10a}\u{10d}\u{2028}".chars());
    for c in odd {
        for text in [
            format!("{c}"),
            format!("a{c}"),
            format!("a{c}b"),
            format!("{c}b"),
        ] {
            let refused = |code| (Err(HttpError::NotSent(code)), vec![]);
            let target = send(&format!("/{text}"), "h", "v");
            assert_eq!(target, refused("bad_request_target"), "{c:?}");
            assert_eq!(send("/", &text, "v"), refused("bad_request_target"));
            assert_eq!(send("/", "h", &text), refused("bad_request_header"));
        }
    }
    for (target, host) in [
        ("", "h"),
        ("a", "h"),
        ("https://h/", "h"),
        ("/a b", "h"),
        ("/", ""),
    ] {
        let refused = send(target, host, "v").0;
        assert_eq!(refused, Err(HttpError::NotSent("bad_request_target")));
    }
}

#[test]
fn only_who_says_exactly_that_it_is_the_metadata_server_is_believed() {
    let answer = |status: &str, flavor: &str| {
        code(
            How::Metadata,
            &format!("HTTP/1.1 {status} X\r\nContent-Length: 1\r\n{flavor}\r\na"),
        )
    };
    assert_eq!(answer("200", "metadata-flavor:Google\r\n"), "ok a");
    let other = "x_not_the_metadata_server";
    for (flavor, want) in [
        ("", other),
        ("Metadata-Flavor: google\r\n", other),
        ("Metadata-Flavor: GOOGLE\r\n", other),
        ("Metadata-Flavor: Google, Google\r\n", other),
        ("Metadata-Flavor: Google\u{a0}\r\n", other),
        ("Metadata-Flavor:\r\n", other),
        ("X-Metadata-Flavor: Google\r\n", other),
        ("Server: Metadata-Flavor: Google\r\n", other),
        ("Metadata-Flavor : Google\r\n", "x_bad_answer_head"),
        ("X: y\nMetadata-Flavor: Google\r\n", "x_bad_answer_head"),
        (
            "Metadata-Flavor: Google\r\nmetadata-flavor: Google\r\n",
            "x_repeated_answer_header",
        ),
    ] {
        for status in ["200", "201", "299"] {
            assert_eq!(answer(status, flavor), want, "{flavor:?}");
        }
    }
}

// ---- The metadata server and the scheduler ---------------------------------------------------

const ORIGIN: &str = "https://teegen-ab12-uc.a.run.app";

/// A cloud at a port where nobody listens. Whoever gets as far as asking for a token fails there.
fn nobody() -> Cloud {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
    let root = include_bytes!("../src/roots/gtsr1.der");
    Cloud::loopback(addr, SocketAddr::V4(addr), &[root], Duration::ZERO).unwrap()
}

#[test]
fn a_scheduler_is_a_service_of_cloud_run_and_not_one_character_more() {
    let google = Cloud::production().unwrap();
    let new = |url: &str, worker: &str| SchedulerClient::new(&google, url, worker).err();
    for url in [ORIGIN, "https://a.run.app", "https://xn--bcher-kva.run.app"] {
        assert_eq!(new(url, "worker-1"), None, "{url}");
    }
    let label = |n: usize| format!("https://{}.run.app", "a".repeat(n));
    assert_eq!(new(&label(63), "w"), None);
    let refused = Some("bad_scheduler_metadata");
    assert_eq!(new(&label(64), "w"), refused);
    for url in [
        "https://good.run.app@evil.example",
        "https://user:pass@good.run.app",
        "https://evil.example@good.run.app",
        "https://good.run.app:443",
        "https://good.run.app:8443",
        "https://good.run.app:",
        "https://good.run.app/",
        "https://good.run.app/path",
        "https://good.run.app?a=b",
        "https://good.run.app#a",
        "https://good.run.app\\",
        "https://good.run.app\r\nX: y",
        "https://good.run.app\n",
        "https://good.run.app\0",
        "https://good.run.app ",
        " https://good.run.app",
        "https://good.run.app.",
        "https://good.run.app.evil.example",
        "https://evil.example/.run.app",
        "https://evil.example#.run.app",
        "https://evil.example\\.run.app",
        "https://evilrun.app",
        "https://run.app",
        "https://.run.app",
        "https://a..run.app",
        "https://-a.run.app",
        "https://a_b.run.app",
        "https://GOOD.run.app",
        "https://b\u{fc}cher.run.app",
        "https://good\u{ff0e}run.app",
        "https://127.0.0.1",
        "https://[::1]",
        "https://169.254.169.254",
        "https:///good.run.app",
        "http://good.run.app",
        "HTTPS://good.run.app",
        "file://good.run.app",
        "good.run.app",
        "https://",
        "",
    ] {
        assert_eq!(new(url, "worker-1"), refused, "{url:?}");
    }
    for worker in ["", ".", "..", "w/../x", "a b", "a\r\nX: y", "a\0", "\u{e9}"] {
        assert_eq!(new(ORIGIN, worker), refused, "{worker:?}");
    }
}

#[test]
fn no_url_that_leads_elsewhere_gets_as_far_as_a_token() {
    let cloud = nobody();
    let scheduler = SchedulerClient::new(&cloud, ORIGIN, "worker-1").unwrap();
    let ask = |url: &str| {
        let sent = scheduler.send("GET", url, &[]).map(drop).unwrap_err();
        assert_eq!(scheduler.put(url, "a", Body::NONE), Err(sent.clone()));
        let file = scheduler.file(url, std::path::Path::new("/nowhere"));
        assert_eq!(file.map(drop), Err(sent.clone()));
        sent
    };
    assert_eq!(ask(&scheduler.job_url("job-1")), "metadata_unreachable");
    assert_eq!(ask(&scheduler.broker_url("b-1")), "metadata_unreachable");
    for after in [
        "",
        ".evil.example/x",
        "@evil.example/x",
        ":pass@evil.example/x",
        ":443/x",
        ":8443/x",
        "?/x",
        "#/x",
        "\\/x",
        "\\evil.example/x",
        "\r\n/x",
        "\n/x",
        "\0/x",
        " /x",
        "\t/x",
        "%2f/x",
        "\u{2044}x",
    ] {
        assert_eq!(ask(&format!("{ORIGIN}{after}")), "foreign_url", "{after:?}");
    }
    for url in [
        "",
        "/v1/teegen/jobs/job-1/worker",
        "//teegen-ab12-uc.a.run.app/x",
        "http://teegen-ab12-uc.a.run.app/x",
        "HTTPS://teegen-ab12-uc.a.run.app/x",
        "https://TEEGEN-ab12-uc.a.run.app/x",
        " https://teegen-ab12-uc.a.run.app/x",
        "https:\\\\teegen-ab12-uc.a.run.app/x",
        "https://user@teegen-ab12-uc.a.run.app/x",
        "https://evil.example/https://teegen-ab12-uc.a.run.app/x",
        "https://teegen-ab12-u\u{441}.a.run.app/x",
    ] {
        assert_eq!(ask(url), "foreign_url", "{url:?}");
    }
}

const JOB: &str = r#"{"job_id":"job-1","batch_id":"batch-1","attempt_id":"attempt-1","broker_url":"http://10.0.0.2:8080","job_gcs_prefix":"gs://bucket/jobs/1","artifacts_gcs_prefix":"gs://bucket/pinned","bundle_names":["b0","b1"],"deadline_secs":60,"min_policy_version":5,"min_broker_release_version":0}"#;
const CLAIM: &str = r#"{"job_id":"job-1","batch_id":"batch-1","attempt_id":"attempt-1","broker_url":"https://teegen-ab12-uc.a.run.app/v1/teegen/batches/batch-1/worker/v4","job_url":"https://teegen-ab12-uc.a.run.app/v1/teegen/jobs/job-1/worker","artifacts_gcs_prefix":"gs://bucket/pinned","bundle_names":["b0","b1"],"deadline_secs":60,"min_policy_version":5,"min_broker_release_version":0,"max_part_bytes":16777216,"new":[1.5]}"#;

fn changed(doc: &str, from: &str, to: &str) -> String {
    assert_eq!(doc.matches(from).count(), 1, "{from}");
    doc.replace(from, to)
}

fn claim(raw: &str) -> Result<JobSpec, &'static str> {
    let cloud = nobody();
    let scheduler = SchedulerClient::new(&cloud, ORIGIN, "worker-1").unwrap();
    let doc = Obj::parse(raw.as_bytes(), PROFILE_SCHEDULER).map_err(|e| e.detail)?;
    JobSpec::of_claim(doc, &scheduler)
}

/// Both ways to describe a job keep to the same rules.
#[test]
fn a_hostile_job_or_claim_is_refused() {
    let job = |raw: &str| JobSpec::parse(raw.as_bytes());
    let (single, claimed) = (job(JOB).unwrap(), claim(CLAIM).unwrap());
    assert_eq!(single.bundle_names, claimed.bundle_names);
    let names = |n: usize| {
        let names: Vec<_> = (0..n).map(|i| format!("\"n{i}\"")).collect();
        format!("[{}]", names.join(","))
    };
    let id = |n: usize| format!("[\"{}\"]", "a".repeat(n));
    let (deadline, bundles) = (r#""deadline_secs":60"#, r#"["b0","b1"]"#);
    for (from, to) in [
        (deadline, r#""deadline_secs":1"#),
        (deadline, r#""deadline_secs":86100"#),
        (bundles, &names(128)),
        (bundles, &id(128)),
        ("gs://bucket/pinned", "gs://bucket"),
        ("gs://bucket/pinned", "gs://bucket/a/B_c-d.e/"),
        (
            r#""min_policy_version":5"#,
            r#""min_policy_version":9223372036854775807"#,
        ),
    ] {
        assert!(job(&changed(JOB, from, to)).is_ok(), "{to}");
        assert!(claim(&changed(CLAIM, from, to)).is_ok(), "{to}");
    }
    let bad = Err("bad_job_spec");
    for (from, to) in [
        (deadline, r#""deadline_secs":0"#),
        (deadline, r#""deadline_secs":86101"#),
        (deadline, r#""deadline_secs":-1"#),
        (deadline, r#""deadline_secs":"60""#),
        (deadline, r#""deadline_secs":null"#),
        (deadline, r#""deadline":60"#),
        (r#""min_policy_version":5"#, r#""min_policy_version":-5"#),
        (r#""min_policy_version":5"#, r#""min_policy_version":true"#),
        (bundles, "[]"),
        (bundles, "\"b0\""),
        (bundles, "[7]"),
        (bundles, "[[\"b0\"]]"),
        (bundles, r#"[""]"#),
        (bundles, r#"["../b0"]"#),
        (bundles, r#"[".."]"#),
        (bundles, r#"["a/b"]"#),
        (bundles, r#"["a\\b"]"#),
        (bundles, r#"["a\u0000"]"#),
        (bundles, r#"["a\r\nX: y"]"#),
        (bundles, &names(129)),
        (bundles, &id(129)),
        (r#""job_id":"job-1""#, r#""job_id":"""#),
        (r#""job_id":"job-1""#, r#""job_id":"../x""#),
        (r#""job_id":"job-1""#, r#""job_id":"a?b""#),
        (r#""job_id":"job-1""#, r#""job_id":{}"#),
        (r#""attempt-1""#, r#""a\r\nX: y""#),
        ("gs://bucket/pinned", "gs://"),
        ("gs://bucket/pinned", "gs://bucket/../x"),
        ("gs://bucket/pinned", "gs://bucket//x"),
        ("gs://bucket/pinned", "gs://bucket/a?b"),
        ("gs://bucket/pinned", "gs://BUCKET"),
        ("gs://bucket/pinned", "https://bucket"),
    ] {
        assert_eq!(job(&changed(JOB, from, to)), bad, "{to}");
        assert_eq!(claim(&changed(CLAIM, from, to)), bad, "{to}");
    }
    // A job of its own is exactly this and nothing more.
    let deep = |n: usize| format!("{{\"x\":{}{},", "[".repeat(n), "]".repeat(n));
    for raw in [
        JOB.replacen('{', r#"{"extra":1,"#, 1),
        JOB.replacen('{', r#"{"job_id":"job-1","#, 1),
        JOB.replacen('{', r#"{"\u006aob_id":"job-1","#, 1),
        JOB.replacen('{', &deep(10), 1),
        JOB.replacen('{', &deep(100_000), 1),
        changed(JOB, deadline, r#""deadline_secs":60.0"#),
        changed(JOB, deadline, r#""deadline_secs":18446744073709551676"#),
        format!("{JOB}{JOB}"),
        format!("[{JOB}]"),
        String::new(),
    ] {
        assert_eq!(job(&raw), bad);
    }
    assert_eq!(JobSpec::parse(b"\xff"), bad);
    for cut in 0..JOB.len() {
        assert_eq!(job(&JOB[..cut]), bad, "cut at {cut}");
    }
}

/// Finding 4 of the fuzzer, fixed. PID 1 opens each bundle once, and refused a job that names one twice
/// only when the broker had released its keys, which it does once.
#[test]
fn a_job_that_names_a_bundle_twice_is_refused_before_its_grant_is_spent() {
    for names in [
        r#"["b0","b0"]"#,
        r#"["b0","b1","b0"]"#,
        r#"["b0","\u0062\u0030"]"#,
    ] {
        let job = JobSpec::parse(changed(JOB, r#"["b0","b1"]"#, names).as_bytes());
        assert_eq!(job, Err("bad_job_spec"), "{names}");
        let claim = claim(&changed(CLAIM, r#"["b0","b1"]"#, names));
        assert_eq!(claim, Err("bad_job_spec"), "{names}");
    }
    // Case-insensitive collisions are refused before grant release (matches wire.rs::validate_member_name_set).
    let job = changed(JOB, r#"["b0","b1"]"#, r#"["b0","B0"]"#);
    assert_eq!(JobSpec::parse(job.as_bytes()), Err("bad_job_spec"));
}

#[test]
fn a_claim_decides_neither_where_anything_goes_nor_how_it_is_cut() {
    for (from, to) in [
        ("/jobs/job-1/worker", "/jobs/job-2/worker"),
        ("/jobs/job-1/worker", "/jobs/job-1/worker/"),
        ("/jobs/job-1/worker", "/jobs/job-1/worker?a"),
        ("/jobs/job-1/worker", r"/jobs/job-1/worker\r\nX: y"),
        ("/batches/batch-1/worker/v4", "/batches/batch-1/worker/v3"),
        ("app/v1/teegen/jobs", "app.evil.example/v1/teegen/jobs"),
        ("app/v1/teegen/jobs", "app@evil.example/v1/teegen/jobs"),
        ("app/v1/teegen/jobs", "app:443/v1/teegen/jobs"),
        ("app/v1/teegen/jobs", r"app\\v1/teegen/jobs"),
        (
            "app/v1/teegen/batches",
            "app.evil.example/v1/teegen/batches",
        ),
        ("app/v1/teegen/batches", r"app\r\n/v1/teegen/batches"),
        (
            "https://teegen-ab12-uc.a.run.app/v1/teegen/jobs",
            "/v1/teegen/jobs",
        ),
    ] {
        let refused = claim(&changed(CLAIM, from, to));
        assert_eq!(refused, Err("foreign_url"), "{to:?}");
    }
    let part = r#""max_part_bytes":16777216"#;
    assert!(claim(&changed(CLAIM, part, r#""max_part_bytes":16777217"#)).is_ok());
    for to in ["16777215", "0", "-1", "1.6777216e7", "\"16777216\"", "null"] {
        let raw = changed(CLAIM, part, &format!("\"max_part_bytes\":{to}"));
        assert_eq!(claim(&raw), Err("bad_job_spec"), "{to}");
    }
}

#[test]
fn a_token_or_an_attribute_never_ends_a_header() {
    let token = |raw: &str| access_token(raw).map(|token| token.to_string());
    for raw in [
        r#"{"access_token":"ya29.a-b_c","expires_in":3599,"token_type":"Bearer"}"#,
        r#"{"access_token":"\u0079a29.a-b_c","new":[{"x":1.5}]}"#,
    ] {
        assert_eq!(token(raw).unwrap(), "ya29.a-b_c");
    }
    for raw in [
        r#"{"access_token":"a\r\nX: y"}"#,
        r#"{"access_token":"a\u000d\u000aX:y"}"#,
        r#"{"access_token":"a\u0000"}"#,
        r#"{"access_token":"a\u007f"}"#,
        r#"{"access_token":"a b"}"#,
        r#"{"access_token":"\u00e9"}"#,
        r#"{"access_token":""}"#,
        r#"{"access_token":7}"#,
        r#"{"access_token":["a"]}"#,
        r#"{"access_token":"a","access_token":"b"}"#,
        r#"{"access_token":"a","\u0061ccess_token":"b"}"#,
        r#"{"Access_token":"a"}"#,
        r#"{"access_token":"a""#,
        r#"["access_token"]"#,
        "ya29.a",
        "",
    ] {
        assert_eq!(token(raw), Err("metadata_bad_token"), "{raw}");
    }

    let value = |text: &str| one_line(Zeroizing::new(text.into())).map(|text| text.to_string());
    assert_eq!(value("relay token").unwrap(), "relay token");
    for c in (0..=0x9f)
        .filter_map(char::from_u32)
        .filter(|c| c.is_control())
    {
        for text in [format!("{c}"), format!("a{c}"), format!("a{c}b")] {
            assert_eq!(value(&text), Err("metadata_bad_value"), "{c:?}");
        }
    }
}

#[test]
fn a_folder_and_a_broker_are_only_what_they_must_be() {
    let cloud = nobody();
    let folder = |prefix: &str| GcsClient::read_only(&cloud, prefix).err();
    for prefix in ["gs://b", "gs://b/", "gs://b/a/", "gs://b/...a"] {
        assert_eq!(folder(prefix), None, "{prefix}");
    }
    for prefix in [
        "",
        "b",
        "gs:/b",
        "GS://b",
        "gs://",
        "gs:///x",
        "gs://..",
        "gs://b/..",
        "gs://b/a/../",
        "gs://b//",
        "gs://b//a",
        "gs://b/%2e%2e",
        "gs://b/a\r\n",
        "gs://b@c/a",
        "gs://b:80/a",
    ] {
        assert_eq!(folder(prefix), Some("bad_gcs_prefix"), "{prefix:?}");
    }
    let broker = |url: &str| DirectBrokerClient::new(&cloud, url, Zeroizing::default()).err();
    for url in [
        "http://10.0.0.2:8080",
        "http://172.31.0.1:1",
        "http://192.168.1.1:65535",
    ] {
        assert_eq!(broker(url), None, "{url}");
    }
    for url in [
        "http://10.0.0.2",
        "http://10.0.0.2:0",
        "http://10.0.0.2:65536",
        "http://10.0.0.2:80/",
        "http://10.0.0.2:80@8.8.8.8:80",
        "http://user@10.0.0.2:80",
        "http://10.0.0.2:80\r\nX: y",
        "http://010.0.0.2:80",
        "http://167772162:80",
        "http://172.32.0.1:80",
        "http://8.8.8.8:80",
        "http://0.0.0.0:80",
        "http://169.254.169.254:80",
        "http://[::1]:80",
        "http://localhost:80",
        "https://10.0.0.2:80",
        "",
    ] {
        assert_eq!(broker(url), Some("bad_job_spec"), "{url:?}");
    }
}
