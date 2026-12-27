//! Hostile requests for the HTTP/1 reader that both servers use, and for the broker behind it: a
//! fixed list with the exact refusal of each, and a few thousand seeded cases. The checks behind
//! them, a second reader among them, are those of the fuzzer in `tee/tcb/fuzz`.
#![allow(dead_code)] // the shared modules hold more than this file uses

#[path = "../../../fuzz/src/targets/broker.rs"]
mod broker;
#[path = "../../../fuzz/src/engine.rs"]
mod engine;
#[path = "../../../fuzz/src/fixtures.rs"]
mod fixtures;
#[path = "../../../fuzz/src/targets/http1.rs"]
mod http1;
#[path = "../../tl-enclave-kernel/src/json_out.rs"]
mod json_out;
#[path = "../../tl-tee-core/tests/testkit/mod.rs"]
mod testkit;
#[path = "../../../fuzz/src/targets/wire.rs"]
mod wire;

use engine::Rng;

/// The outcome under the broker's limits, the same however the bytes arrive.
fn outcome(raw: &str) -> &'static str {
    let one = |step: u8| http1::run(&[&[http1::BROKER, step], raw.as_bytes()].concat());
    let whole = one(1);
    assert!([2, 36, 37, 74, 200]
        .into_iter()
        .all(|step| one(step) == whole));
    whole
}

#[test]
fn nothing_that_two_readers_could_frame_differently_is_read() {
    let post = |headers: &str| outcome(&format!("POST /park HTTP/1.1\r\n{headers}\r\nhello"));
    let (te, name) = ("transfer_encoding_forbidden", "invalid_header_name");
    let (length, bare) = ("invalid_content_length", "bare_cr_or_lf");
    let value = "invalid_header_value";
    for (headers, want) in [
        ("Content-Length: 5\r\n", "ok"),
        ("Content-Length: 0005\r\n", "ok"),
        ("content-LENGTH:\t5 \r\n", "ok"),
        ("", "ok"),
        ("Content-Length: 6\r\n", "ok, short body"),
        // Two framings at once, in either order and however they are spelled.
        ("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", te),
        ("Transfer-Encoding: chunked\r\nContent-Length: 5\r\n", te),
        ("tRANSFER-eNCODING:\tchunked\r\n", te),
        ("tRANSFER-eNCODING:\x0bchunked\r\n", value),
        ("Transfer-Encoding: identity\r\n", te),
        ("Transfer-Encoding : chunked\r\n", name),
        ("Transfer-Encoding\0: chunked\r\n", name),
        ("\tTransfer-Encoding: chunked\r\n", name),
        ("X: y\nTransfer-Encoding: chunked\r\n", bare),
        ("X: y\rTransfer-Encoding: chunked\r\n", bare),
        // Two lengths, even if they agree.
        (
            "Content-Length: 5\r\nContent-Length: 5\r\n",
            "duplicate_content_length",
        ),
        (
            "Content-Length: 5\r\ncontent-length: 0\r\n",
            "duplicate_content_length",
        ),
        ("Content-Length: 5, 5\r\n", length),
        ("Content-Length: -5\r\n", length),
        ("Content-Length: +5\r\n", length),
        ("Content-Length: 0x5\r\n", length),
        ("Content-Length: 5e0\r\n", length),
        ("Content-Length: 5\0\r\n", value),
        ("Content-Length: \u{665}\r\n", length),
        ("Content-Length:\r\n", length),
        // 2^64 + 5, which wraps to 5.
        ("Content-Length: 18446744073709551621\r\n", length),
        ("Content-Length: 18446744073709551615\r\n", "body_too_large"),
        ("Content-Length: 262145\r\n", "body_too_large"),
        // A line that goes on in the next one.
        ("X: y\r\n folded\r\n", "malformed_header"),
        ("X: y\r\n folded: z\r\n", name),
        ("Content-Length:\r\n 5\r\n", length),
        // The ones that decide who is asking.
        ("Host: a\r\nHOST: b\r\n", "duplicate_sensitive_header"),
        (
            "Authorization: a\r\nauthorization: a\r\n",
            "duplicate_sensitive_header",
        ),
        (
            "X-Broker-Relay-Token: a\r\nx-broker-relay-token: b\r\n",
            "duplicate_sensitive_header",
        ),
        (": y\r\n", name),
        ("no colon\r\n", "malformed_header"),
    ] {
        assert_eq!(post(headers), want, "{headers:?}");
    }
    for (raw, want) in [
        ("GET / HTTP/1.1\r\nX: y\r\n", "eof_in_headers"),
        ("GET / HTTP/1.1\n\n", "eof_in_headers"),
        ("GET  / HTTP/1.1\r\n\r\n", "invalid_http_version"),
        ("GET / HTTP/1.1 \r\n\r\n", "invalid_http_version"),
        ("GET\t/\tHTTP/1.1\r\n\r\n", "invalid_http_version"),
        ("GET /a b HTTP/1.1\r\n\r\n", "invalid_http_version"),
        ("GET / HTTP/1.1\rX: y\r\n\r\n", bare),
        ("\r\nGET / HTTP/1.1\r\n\r\n", "invalid_http_version"),
        ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "invalid_http_version"),
    ] {
        assert_eq!(outcome(raw), want, "{raw:?}");
    }
}

#[test]
fn a_flood_of_headers_ends_at_the_size_limit() {
    let with = |line: &str, n: usize| format!("GET / HTTP/1.1\r\n{}\r\n", line.repeat(n));
    // 16 bytes of request line, 2 at the end, and 4 for each header.
    assert_eq!(outcome(&with("a:\r\n", 2043)), "ok");
    assert_eq!(outcome(&with("a:\r\n", 2044)), "headers_too_large");
    assert_eq!(outcome(&with("a:\r\n", 100_000)), "headers_too_large");
    assert_eq!(outcome(&with(&"x".repeat(9000), 1)), "headers_too_large");
}

/// Finding 3 of the fuzzer, fixed. Control characters were refused only in a header's name. Now none
/// is read anywhere in a head, except a tab in a value.
#[test]
fn no_control_character_is_read_but_a_tab_in_a_value() {
    for c in (0..=127u8).map(char::from).filter(char::is_ascii_control) {
        // Line breaks end or break a line, which the tests above cover.
        if matches!(c, '\r' | '\n') {
            continue;
        }
        let head = |method: &str, target: &str, value: &str| {
            outcome(&format!(
                "{method} {target} HTTP/1.1\r\nX-A:{value}\r\n\r\n"
            ))
        };
        let value = if c == '\t' {
            "ok"
        } else {
            "invalid_header_value"
        };
        for (before, after) in [("", "x"), ("x", ""), ("x", "x")] {
            let with = format!("{before}{c}{after}");
            assert_eq!(head(&with, "/", ""), "invalid_method", "{c:?}");
            assert_eq!(head("GET", &with, ""), "invalid_target", "{c:?}");
            assert_eq!(head("GET", "/", &with), value, "{c:?}");
        }
    }
    // Nor is a target empty or beyond ASCII, or a method anything but a token.
    for (raw, want) in [
        ("GET  HTTP/1.1\r\n\r\n", "invalid_target"),
        ("GET /é HTTP/1.1\r\n\r\n", "invalid_target"),
        (" / HTTP/1.1\r\n\r\n", "invalid_method"),
        ("G(T / HTTP/1.1\r\n\r\n", "invalid_method"),
        ("GET / HTTP/1.1\r\nX-A: é\r\n\r\n", "ok"),
    ] {
        assert_eq!(outcome(raw), want, "{raw:?}");
    }
    let ask = |target: &str, token: &str| {
        let raw = format!("GET {target} HTTP/1.1\r\nX-Broker-Relay-Token: {token}\r\n\r\n");
        broker::run(&[&[0, 0], raw.as_bytes()].concat())
    };
    let attest = format!("/attest?nonce={}", "ab".repeat(32));
    assert_eq!(ask(&attest, "secret-tok"), "200");
    assert_eq!(ask("/health", ""), "200");
    for (target, token) in [
        (&attest[..], "secret-tok\0"),
        ("/health\0", ""),
        ("/health\0", "x"),
    ] {
        assert_eq!(ask(target, token), "refused head", "{target:?} {token:?}");
    }
}

fn cases(name: &str, count: u64, make: fn(&mut Rng) -> Vec<u8>, run: fn(&[u8]) -> &'static str) {
    for index in 0..count {
        run(&make(&mut Rng::for_case(1, name, index)));
    }
}

#[test]
fn http1_seeded_cases() {
    cases("http1", 8000, http1::generate, http1::run);
}

#[test]
fn broker_seeded_cases() {
    cases("broker", 500, broker::generate, broker::run);
}
