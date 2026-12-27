//! `tl_tee_core::json` and the text codecs beside it. The first byte of a case picks the limits, the
//! rest is the document. A second parser, written from RFC 8259 and the module's stated limits and
//! not from its code, must agree on every document whether it is valid.

use std::collections::HashSet;

use tl_tee_core::json::{Field, JsonProfile, JsonValue, Obj, PROFILE_STRICT};
use tl_tee_core::{b64_decode, b64url_decode, hex_decode_fixed, hex_encode};

use crate::engine::{havoc, Rng};
use crate::json_out::JsonOut;
use crate::testkit::b64_encode;

/// The kernel's limits for what vLLM says. The kernel is not a library that others link, so the
/// numbers are repeated here; `tests/json.rs` compares them with its source.
pub const PROFILE_VLLM: JsonProfile = JsonProfile {
    max_bytes: 8 * 1024 * 1024,
    allow_floats: true,
    ..PROFILE_STRICT
};
/// The limits for the claims of a token.
const PROFILE_CLAIMS: JsonProfile = JsonProfile {
    max_bytes: 65_536,
    allow_floats: true,
    ..PROFILE_STRICT
};
/// So small that random documents land on both sides of every limit.
const PROFILE_TINY: JsonProfile = JsonProfile {
    max_bytes: 96,
    max_depth: 3,
    max_nodes: 9,
    allow_floats: true,
};
const PROFILES: [JsonProfile; 4] = [PROFILE_STRICT, PROFILE_VLLM, PROFILE_CLAIMS, PROFILE_TINY];
const STRICT: u8 = 0;
const VLLM: u8 = 1;
const CODECS: u8 = 4;

pub const REACHES: &[&str] = &[
    "ok",
    "size bounds",
    "utf8",
    "trailing",
    "limits",
    "token",
    "literal",
    "container",
    "key",
    "delimiter",
    "duplicate key",
    "unterminated or control char",
    "surrogate",
    "unicode",
    "escape",
    "bad hex",
    "bad unicode escape",
    "zero",
    "neg zero",
    "digits",
    "float",
    "non-finite",
    "i64",
    "obj",
];

pub fn run(input: &[u8]) -> &'static str {
    let Some((mode, raw)) = input.split_first() else {
        return "no mode";
    };
    match mode % 5 {
        CODECS => codecs(raw),
        mode => document(raw, PROFILES[usize::from(mode)]),
    }
}

/// Parses one document and checks everything that must hold for any document.
pub fn document(raw: &[u8], profile: JsonProfile) -> &'static str {
    let parsed = Obj::parse(raw, profile);
    let valid = reference::is_valid(raw, &profile);
    assert_eq!(parsed.is_ok(), valid, "the two parsers disagree");
    let again = Obj::parse(raw, profile).map(|o| o.0);
    let obj = match parsed {
        Ok(obj) => obj,
        Err(e) => {
            assert!(again.is_err_and(|again| again == e), "not deterministic");
            return e.detail;
        }
    };
    assert!(again.is_ok_and(|again| again == obj.0), "not deterministic");

    // What was read is written in one form, and reading that form changes nothing. A float may be
    // written longer than it was, so the size limit does not apply.
    let written = obj.encode();
    let roomy = JsonProfile {
        max_bytes: usize::MAX,
        ..profile
    };
    let read = Obj::parse(&written, roomy).expect("our own output parses");
    assert!(read.0 == obj.0, "a round trip changed the value");
    assert!(*read.encode() == *written, "two canonical forms");
    if raw.len() <= 4096 {
        typed_reads(&obj);
    }
    "ok"
}

fn typed_reads(obj: &Obj) {
    for (key, value) in &obj.0 {
        let is = |ok: bool, want: bool| assert_eq!(ok, want, "a field was read as another type");
        let (text, int) = match value {
            JsonValue::Str(s) => (Some(s.as_str()), None),
            JsonValue::Int(i) => (None, Some(*i)),
            _ => (None, None),
        };
        is(
            read::<bool>(obj, key).is_some(),
            matches!(value, JsonValue::Bool(_)),
        );
        assert_eq!(read::<i64>(obj, key), int);
        assert_eq!(
            read::<u64>(obj, key),
            int.and_then(|i| u64::try_from(i).ok())
        );
        assert_eq!(read::<String>(obj, key).as_deref(), text);
        if let Some(bytes) = read::<Vec<u8>>(obj, key) {
            assert_eq!(
                Some(b64_encode(&bytes).as_str()),
                text,
                "second Base64 form"
            );
        }
        is(
            read::<Obj>(obj, key).is_some(),
            matches!(value, JsonValue::Object(_)),
        );
        let _ = (read::<[u8; 32]>(obj, key), read::<Vec<String>>(obj, key));
        let _ = (read::<Vec<Obj>>(obj, key), read::<Vec<Vec<u8>>>(obj, key));
        let mut rest = obj.clone();
        rest.0.remove(key);
        assert!(rest.take::<JsonValue>(key).is_err() && rest.take_or(key, true) == Ok(true));
        assert_eq!(rest.0.is_empty(), rest.done().is_ok());
    }
}

fn read<T: Field>(obj: &Obj, key: &str) -> Option<T> {
    obj.clone().take(key).ok()
}

/// Every text has at most one reading, and every reading has one text.
fn codecs(raw: &[u8]) -> &'static str {
    let text = String::from_utf8_lossy(raw);
    let url = |b: &[u8]| {
        let standard = b64_encode(b).replace('+', "-").replace('/', "_");
        standard.trim_end_matches('=').to_string()
    };
    let standard = b64_decode(&text);
    let unpadded = b64url_decode(&text, 64);
    let hex = hex_decode_fixed::<32>(&text, true);
    if let Ok(bytes) = &standard {
        assert_eq!(b64_encode(bytes), text);
    }
    if let Ok(bytes) = &unpadded {
        assert!(bytes.len() <= 64);
        assert_eq!(url(bytes), text);
    }
    if let Ok(bytes) = &hex {
        assert_eq!(hex_encode(bytes), text);
    }
    if let Ok(bytes) = hex_decode_fixed::<32>(&text, false) {
        assert_eq!(hex_encode(&bytes), text.to_ascii_lowercase());
    }
    assert_eq!(b64_decode(&b64_encode(raw)).as_deref(), Ok(raw));
    assert_eq!(b64url_decode(&url(raw), raw.len()).as_deref(), Ok(raw));
    if !raw.is_empty() {
        assert!(b64url_decode(&url(raw), raw.len() - 1).is_err());
    }
    let errors = [standard.err(), unpadded.err(), hex.err()];
    errors
        .into_iter()
        .flatten()
        .next()
        .map_or("ok", |e| e.detail)
}

/// The second parser: a loop over bytes with its own stack, where the one under test recurses.
mod reference {
    use super::*;

    enum Open {
        Array,
        Object(HashSet<String>),
    }

    pub fn is_valid(raw: &[u8], limits: &JsonProfile) -> bool {
        let sized = (1..=limits.max_bytes).contains(&raw.len());
        let starts = raw.iter().find(|b| !b" \t\r\n".contains(b)) == Some(&b'{');
        sized && starts && std::str::from_utf8(raw).is_ok() && check(raw, limits).is_some()
    }

    fn check(raw: &[u8], limits: &JsonProfile) -> Option<()> {
        let mut at = 0;
        let mut open: Vec<Open> = Vec::new();
        let mut values = 0;
        loop {
            // A value starts here.
            skip(raw, &mut at);
            values += 1;
            if open.len() > limits.max_depth || values > limits.max_nodes {
                return None;
            }
            let mut ended = true;
            match *raw.get(at)? {
                b'[' => {
                    at += 1;
                    skip(raw, &mut at);
                    match raw.get(at)? {
                        b']' => at += 1,
                        _ => {
                            open.push(Open::Array);
                            ended = false;
                        }
                    }
                }
                b'{' => {
                    at += 1;
                    skip(raw, &mut at);
                    match raw.get(at)? {
                        b'}' => at += 1,
                        _ => {
                            let first = key(raw, &mut at)?;
                            open.push(Open::Object([first].into()));
                            ended = false;
                        }
                    }
                }
                b'"' => drop(string(raw, &mut at)?),
                b'-' | b'0'..=b'9' => number(raw, &mut at, limits.allow_floats)?,
                _ => {
                    let words = [&b"null"[..], b"true", b"false"];
                    at += words.iter().find(|w| raw[at..].starts_with(w))?.len();
                }
            }
            // After a whole value: close what ends here, until another value has to follow.
            while ended {
                skip(raw, &mut at);
                let Some(inner) = open.last_mut() else {
                    return (at == raw.len()).then_some(());
                };
                let next = *raw.get(at)?;
                at += 1;
                match (inner, next) {
                    (Open::Array, b']') | (Open::Object(_), b'}') => drop(open.pop()),
                    (Open::Array, b',') => ended = false,
                    (Open::Object(seen), b',') => {
                        skip(raw, &mut at);
                        if !seen.insert(key(raw, &mut at)?) {
                            return None;
                        }
                        ended = false;
                    }
                    _ => return None,
                }
            }
        }
    }

    fn skip(raw: &[u8], at: &mut usize) {
        while raw.get(*at).is_some_and(|b| b" \t\r\n".contains(b)) {
            *at += 1;
        }
    }

    fn key(raw: &[u8], at: &mut usize) -> Option<String> {
        let key = string(raw, at)?;
        skip(raw, at);
        let colon = raw.get(*at) == Some(&b':');
        *at += 1;
        colon.then_some(key)
    }

    /// Collects UTF-16 units, so that surrogate pairs are judged by the standard library at the end.
    fn string(raw: &[u8], at: &mut usize) -> Option<String> {
        if raw.get(*at) != Some(&b'"') {
            return None;
        }
        *at += 1;
        let mut units: Vec<u16> = Vec::new();
        loop {
            let rest = &raw[*at..];
            match *rest.first()? {
                b'"' => {
                    *at += 1;
                    return String::from_utf16(&units).ok();
                }
                b'\\' => {
                    let short = |c: char| (c as u16, 2);
                    let (unit, len) = match *rest.get(1)? {
                        c @ (b'"' | b'\\' | b'/') => short(char::from(c)),
                        b'b' => short('\u{8}'),
                        b'f' => short('\u{c}'),
                        b'n' => short('\n'),
                        b'r' => short('\r'),
                        b't' => short('\t'),
                        b'u' => {
                            let digits = rest.get(2..6)?;
                            let value = digits
                                .iter()
                                .try_fold(0, |v, d| Some(v * 16 + char::from(*d).to_digit(16)?))?;
                            (value as u16, 6)
                        }
                        _ => return None,
                    };
                    units.push(unit);
                    *at += len;
                }
                0..=0x1f => return None,
                first => {
                    let len = match first {
                        0..=0x7f => 1,
                        0x80..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    units.extend(std::str::from_utf8(&rest[..len]).ok()?.encode_utf16());
                    *at += len;
                }
            }
        }
    }

    fn number(raw: &[u8], at: &mut usize, floats: bool) -> Option<()> {
        let start = *at;
        let digits = |at: &mut usize| {
            let from = *at;
            while raw.get(*at).is_some_and(u8::is_ascii_digit) {
                *at += 1;
            }
            *at - from
        };
        *at += usize::from(raw[start] == b'-');
        let zero = raw.get(*at) == Some(&b'0');
        let whole = digits(at);
        if whole == 0 || (zero && whole > 1) {
            return None;
        }
        let mut float = false;
        if raw.get(*at) == Some(&b'.') {
            *at += 1;
            float = true;
            (digits(at) > 0).then_some(())?;
        }
        if matches!(raw.get(*at), Some(b'e' | b'E')) {
            *at += 1;
            float = true;
            *at += usize::from(matches!(raw.get(*at), Some(b'+' | b'-')));
            (digits(at) > 0).then_some(())?;
        }
        let text = std::str::from_utf8(&raw[start..*at]).ok()?;
        let ok = match float {
            true => floats && text.parse::<f64>().is_ok_and(f64::is_finite),
            false => text != "-0" && text.parse::<i128>().is_ok_and(|n| i64::try_from(n).is_ok()),
        };
        ok.then_some(())
    }
}

const NUMBERS: &[&str] = &[
    "0",
    "-0",
    "-0.0",
    "00",
    "01",
    "-01",
    "-",
    "+1",
    ".5",
    "1.",
    "1.e1",
    "1e",
    "1e+",
    "1e-",
    "0e0",
    "0.7",
    "1e9999",
    "-1e9999",
    "1e-9999",
    "1.7976931348623157e308",
    "1.7976931348623159e308",
    "5e-324",
    "NaN",
    "Infinity",
    "-Infinity",
    "9223372036854775807",
    "9223372036854775808",
    "-9223372036854775808",
    "-9223372036854775809",
    "18446744073709551616",
    "1E400",
    "0x10",
    "340282366920938463463374607431768211456",
    "1_000",
    "1e00000000000000000001",
];
const STRINGS: &[&str] = &[
    r"",
    r"a",
    r"\ud800",
    r"\udbff",
    r"\udc00",
    r"\udfff",
    r"\ud83d\ude00",
    r"\ud83d\ud83d",
    r"\ud83dA",
    r"\ud83d\n",
    r"\ud83d\u0041",
    r"\ude00\ud83d",
    r"\uD83D\uDE00",
    r"\u",
    r"\u00",
    r"\u+041",
    r"\u00g0",
    r"\u0000",
    r"\u001f",
    r"\u0022",
    r"\u005c",
    r"\x41",
    r"\'",
    r"\",
    r"\\",
    r"\\\",
    "\\\"",
    r"\/\b\f\n\r\t",
    "\u{7f}",
    "\u{2028}",
    "é",
    "\u{1f600}",
    "\u{feff}",
    "\u{ffff}",
    "\n",
    "\r",
    "\t",
    "\0",
    "\u{1}",
    "\u{1f}",
    r"\ud83d\ude0",
    r"\uffff",
    r"\\u0041",
    "'",
];
/// Different spellings of the same few keys, so that duplicates show only once they are unescaped.
const KEYS: &[&str] = &[
    "a",
    r"\u0061",
    "b",
    r"\u0062",
    "é",
    r"\u00e9",
    r"\u00E9",
    "alg",
    r"\u0061lg",
    r"\/",
    "/",
    "",
    "\u{1f600}",
    r"\ud83d\ude00",
    "x5c",
    "\u{e9}",
];
pub const DICT: &[&[u8]] = &[
    b"{",
    b"}",
    b"[",
    b"]",
    b",",
    b":",
    b"\"",
    b"\\",
    b"null",
    b"true",
    b"false",
    b"nul",
    b"\\u",
    b"\\ud800",
    b"\\udc00",
    b"\\\"",
    b"-0",
    b"1e9999",
    b"0.5",
    b"9223372036854775808",
    b"{\"a\":",
    b"{\"\\u0061\":1,\"a\":2}",
    b"\xff",
    b"\xc0\x80",
    b"\xed\xa0\x80",
    b"\xf4\x90\x80\x80",
    b"\xef\xbb\xbf",
    b"\0",
    b"\x1f",
    b"/**/",
    b" ",
    b"\t\r\n",
    b"\x0b",
    b"\xc2\xa0",
    b"NaN",
    b"\"a\":1,",
];

fn space(rng: &mut Rng, out: &mut String) {
    if rng.one_in(6) {
        // The last two are spaces to some, but not to JSON.
        let kinds = if rng.one_in(40) { 6 } else { 4 };
        out.push_str(rng.pick(&[" ", "\t", "\r\n", "  \n", "\u{b}", "\u{a0}"][..kinds]));
    }
}

fn quoted(rng: &mut Rng, faulty: bool, out: &mut String) {
    out.push('"');
    for _ in 0..rng.below(4) {
        match rng.below(if faulty { 3 } else { 2 }) {
            0 => out.push(char::from(b'a' + rng.below(26) as u8)),
            1 => out.push_str(rng.pick(&[
                r"\n",
                "é",
                r"\ud83d\ude00",
                r"\u0041",
                r"\\",
                r#"\""#,
                " ",
            ])),
            _ => out.push_str(rng.pick(STRINGS)),
        }
    }
    out.push('"');
}

fn value(rng: &mut Rng, depth: usize, faulty: bool, out: &mut String) {
    space(rng, out);
    match rng.below(if depth == 0 { 5 } else { 9 }) {
        0 => out.push_str(rng.pick(&["null", "true", "false"])),
        1 if faulty => out.push_str(rng.pick(NUMBERS)),
        1 => out.push_str(&(rng.number() as i64).to_string()),
        2 if rng.one_in(3) => {
            let float = f64::from_bits(rng.u64());
            out.push_str(&format!(
                "{:?}",
                if float.is_finite() { float } else { 0.5 }
            ));
        }
        2..=4 => quoted(rng, faulty, out),
        5 | 6 => {
            out.push('[');
            for i in 0..rng.below(5) {
                out.push_str(if i > 0 { "," } else { "" });
                value(rng, depth - 1, faulty, out);
            }
            space(rng, out);
            out.push(']');
        }
        _ => object(rng, depth - 1, faulty, out),
    }
    space(rng, out);
}

fn object(rng: &mut Rng, depth: usize, faulty: bool, out: &mut String) {
    out.push('{');
    for i in 0..rng.below(5) {
        out.push_str(if i > 0 { "," } else { "" });
        space(rng, out);
        match rng.below(3) {
            0 => out.push_str(&format!("\"{}\"", rng.pick(KEYS))),
            1 => quoted(rng, faulty, out),
            _ => out.push_str(&format!("\"k{i}\"")),
        }
        space(rng, out);
        out.push(':');
        value(rng, depth, faulty, out);
    }
    space(rng, out);
    out.push('}');
}

/// A document right at one of the limits, one step past it, or absurdly far past it.
pub fn at_a_limit(rng: &mut Rng, profile: &JsonProfile) -> String {
    let near = |rng: &mut Rng, limit: usize| (limit + rng.below(4)).saturating_sub(2);
    match rng.below(4) {
        0 => {
            let deep = match rng.below(8) {
                0 => 50_000,
                _ => near(rng, profile.max_depth),
            };
            let (open, close) = *rng.pick(&[&("[", "]"), &("{\"a\":", "}")]);
            let closing = if rng.one_in(4) { 0 } else { deep };
            format!("{{\"d\":{}0{}}}", open.repeat(deep), close.repeat(closing))
        }
        1 => {
            let items = near(rng, profile.max_nodes);
            format!("{{\"n\":[{}]}}", vec!["0"; items].join(","))
        }
        2 => {
            let items = near(rng, profile.max_nodes);
            let items: Vec<String> = (0..items).map(|i| format!("\"{i}\":0")).collect();
            format!("{{{}}}", items.join(","))
        }
        _ => {
            let size = near(rng, profile.max_bytes);
            let fill = rng.pick(&["x", " ", r"\n", "é"]);
            let mut doc = format!("{{\"s\":\"{}", fill.repeat((size - 9) / fill.len()));
            let missing = (size - 2).saturating_sub(doc.len());
            doc.push_str(&"y".repeat(missing));
            doc + "\"}"
        }
    }
}

pub fn generate(rng: &mut Rng) -> Vec<u8> {
    let mode = rng.below(5) as u8;
    let mut raw = match (mode, rng.below(4000)) {
        (CODECS, _) => codec_text(rng),
        // Megabytes at a time, so only now and then.
        (VLLM, 0..=2) => at_a_limit(rng, &PROFILE_VLLM).into_bytes(),
        (STRICT, 0..=39) => at_a_limit(rng, &PROFILE_STRICT).into_bytes(),
        (3, 0..=1500) => at_a_limit(rng, &PROFILE_TINY).into_bytes(),
        _ => {
            let (faulty, mut out) = (rng.one_in(3), String::new());
            space(rng, &mut out);
            match rng.one_in(30) {
                true => value(rng, 3, faulty, &mut out),
                false => object(rng, 3, faulty, &mut out),
            }
            space(rng, &mut out);
            out.into_bytes()
        }
    };
    if rng.one_in(3) {
        let other = br#"{"alg":"RS256","x5c":["AAAA"],"n":[1,-2,0.5e3],"o":{"\u0061":null}}"#;
        havoc(rng, &mut raw, DICT, &[other]);
    }
    raw.insert(0, mode);
    raw
}

fn codec_text(rng: &mut Rng) -> Vec<u8> {
    let len = if rng.one_in(3) { 32 } else { rng.below(70) };
    let bytes = rng.bytes(len);
    let mut text = match rng.below(4) {
        0 => b64_encode(&bytes),
        1 => b64_encode(&bytes)
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_"),
        2 => hex_encode(&bytes),
        _ => hex_encode(&bytes).to_uppercase(),
    }
    .into_bytes();
    if rng.one_in(2) {
        havoc(
            rng,
            &mut text,
            &[b"=", b"==", b"+", b"-", b"/", b"_", b"\n", b"A", b"g"],
            &[],
        );
    }
    text
}
