//! JSON for the parties that speak nothing else: Google's tokens, Rekor, the signed trust documents
//! and vLLM. A bounded parser that refuses duplicate keys, and the typed reader `Obj`. The wire
//! between our own programs is binary: see `wire`.

use std::collections::BTreeMap;
use std::mem;

use zeroize::Zeroizing;

use crate::{b64_decode, b64_decode_fixed, hex_decode_fixed, CoreResult, Domain};

pub type JsonObject = BTreeMap<String, JsonValue>;

/// It may hold what a tenant wrote, so only this crate's tests can print it.
#[derive(Clone, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    /// Only ever written: a document that holds a number past `i64` is still refused.
    UInt(u64),
    Float(f64),
    Str(Zeroizing<String>),
    Array(Vec<JsonValue>),
    Object(JsonObject),
}

impl JsonValue {
    pub fn str(s: &str) -> Self {
        Self::Str(Zeroizing::new(s.into()))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct JsonProfile {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub allow_floats: bool,
}

pub const PROFILE_STRICT: JsonProfile = JsonProfile {
    max_bytes: 256 * 1024,
    max_depth: 16,
    max_nodes: 16_384,
    allow_floats: false,
};

const JSON: Domain = Domain("json");

fn parse_json(bytes: &[u8], profile: JsonProfile) -> CoreResult<JsonValue> {
    let size_ok = !bytes.is_empty() && bytes.len() <= profile.max_bytes;
    JSON.check(size_ok, "size bounds")?;
    let mut p = Parser {
        src: std::str::from_utf8(bytes).map_err(|_| JSON.err("utf8"))?,
        pos: 0,
        nodes: 0,
        profile,
    };
    p.skip_ws();
    let val = p.value(0)?;
    p.skip_ws();
    JSON.check(p.pos == p.src.len(), "trailing")?;
    Ok(val)
}

/// Recursive-descent parser. `pos` always sits on a `char` boundary: it only ever moves
/// past ASCII bytes or past a whole run of string content.
struct Parser<'a> {
    src: &'a str,
    pos: usize,
    nodes: usize,
    profile: JsonProfile,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    /// Advances past the longest run of bytes matching `f` and returns its length.
    fn skip_while(&mut self, f: impl Fn(u8) -> bool) -> usize {
        let rest = &self.src.as_bytes()[self.pos..];
        let n = rest.iter().take_while(|&&b| f(b)).count();
        self.pos += n;
        n
    }

    fn skip_ws(&mut self) {
        self.skip_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    }

    fn eat_if(&mut self, b: u8) -> bool {
        let hit = self.peek() == Some(b);
        self.pos += usize::from(hit);
        hit
    }

    fn lit(&mut self, lit: &str, val: JsonValue) -> CoreResult<JsonValue> {
        JSON.check(self.src[self.pos..].starts_with(lit), "literal")?;
        self.pos += lit.len();
        Ok(val)
    }

    fn value(&mut self, depth: usize) -> CoreResult<JsonValue> {
        self.nodes += 1;
        let within = depth <= self.profile.max_depth && self.nodes <= self.profile.max_nodes;
        JSON.check(within, "limits")?;
        match self.peek() {
            Some(b'n') => self.lit("null", JsonValue::Null),
            Some(b't') => self.lit("true", JsonValue::Bool(true)),
            Some(b'f') => self.lit("false", JsonValue::Bool(false)),
            Some(b'"') => self.string().map(JsonValue::Str),
            Some(b'[') => self.array(depth + 1),
            Some(b'{') => self.object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(JSON.err("token")),
        }
    }

    /// Moves to the next container item, or consumes `close` and returns `false`.
    fn next_item(&mut self, first: bool, close: u8) -> CoreResult<bool> {
        self.skip_ws();
        if self.eat_if(close) {
            return Ok(false);
        }
        JSON.check(first || self.eat_if(b','), "container")?;
        self.skip_ws();
        Ok(true)
    }

    fn array(&mut self, depth: usize) -> CoreResult<JsonValue> {
        self.pos += 1;
        let mut items = Vec::new();
        while self.next_item(items.is_empty(), b']')? {
            items.push(self.value(depth)?);
        }
        Ok(JsonValue::Array(items))
    }

    fn object(&mut self, depth: usize) -> CoreResult<JsonValue> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        while self.next_item(map.is_empty(), b'}')? {
            JSON.check(self.peek() == Some(b'"'), "key")?;
            let key = mem::take(&mut *self.string()?);
            self.skip_ws();
            JSON.check(self.eat_if(b':'), "delimiter")?;
            self.skip_ws();
            let val = self.value(depth)?;
            JSON.check(map.insert(key, val).is_none(), "duplicate key")?;
        }
        Ok(JsonValue::Object(map))
    }

    fn string(&mut self) -> CoreResult<Zeroizing<String>> {
        self.pos += 1;
        // Decoding never makes a string longer, so room for the raw text up to the closing quote
        // means that `out` never moves and leaves a copy behind.
        let mut escaped = false;
        let raw_len = self.src[self.pos..].bytes().position(|b| {
            let closes = b == b'"' && !escaped;
            escaped = b == b'\\' && !escaped;
            closes
        });
        let mut out = Zeroizing::new(String::with_capacity(raw_len.unwrap_or(0)));
        loop {
            let start = self.pos;
            self.skip_while(|b| b >= 0x20 && b != b'"' && b != b'\\');
            out.push_str(&self.src[start..self.pos]);
            if self.eat_if(b'"') {
                return Ok(out);
            }
            JSON.check(self.eat_if(b'\\'), "unterminated or control char")?;
            out.push(self.escape()?);
        }
    }

    fn escape(&mut self) -> CoreResult<char> {
        let esc = self.peek().ok_or(JSON.err("eof"))?;
        self.pos += 1;
        Ok(match esc {
            b'"' | b'\\' | b'/' => char::from(esc),
            b'b' => '\x08',
            b'f' => '\x0c',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.hex4()?;
                let mut units = vec![first];
                if (0xd800..=0xdbff).contains(&first) {
                    JSON.check(self.eat_if(b'\\') && self.eat_if(b'u'), "surrogate")?;
                    units.push(self.hex4()?);
                }
                let decoded = char::decode_utf16(units).next();
                decoded.and_then(Result::ok).ok_or(JSON.err("unicode"))?
            }
            _ => return Err(JSON.err("escape")),
        })
    }

    fn hex4(&mut self) -> CoreResult<u16> {
        let raw = self.src.get(self.pos..self.pos + 4);
        let unit = hex_decode_fixed::<2>(raw.ok_or(JSON.err("bad unicode escape"))?, false)?;
        self.pos += 4;
        Ok(u16::from_be_bytes(unit))
    }

    fn number(&mut self) -> CoreResult<JsonValue> {
        let start = self.pos;
        self.eat_if(b'-');
        let leading_zero = self.peek() == Some(b'0');
        JSON.check(self.digits()? == 1 || !leading_zero, "zero")?;
        let frac = self.eat_if(b'.');
        if frac {
            self.digits()?;
        }
        let exp = self.eat_if(b'e') || self.eat_if(b'E');
        if exp {
            let _sign = self.eat_if(b'+') || self.eat_if(b'-');
            self.digits()?;
        }
        let raw = &self.src[start..self.pos];
        if frac || exp {
            JSON.check(self.profile.allow_floats, "float")?;
            let f: f64 = raw.parse().map_err(|_| JSON.err("float"))?;
            JSON.check(f.is_finite(), "non-finite")?;
            return Ok(JsonValue::Float(f));
        }
        JSON.check(raw != "-0", "neg zero")?;
        raw.parse().map(JsonValue::Int).map_err(|_| JSON.err("i64"))
    }

    fn digits(&mut self) -> CoreResult<usize> {
        let n = self.skip_while(|b| b.is_ascii_digit());
        JSON.check(n > 0, "digits")?;
        Ok(n)
    }
}

/// Checks the text of one field.
pub type Rule = fn(&str) -> CoreResult<()>;

/// A Rust type that is read from exactly one JSON form.
pub trait Field: Sized {
    fn from_json(v: JsonValue) -> CoreResult<Self>;
}

impl Field for JsonValue {
    fn from_json(v: JsonValue) -> CoreResult<Self> {
        Ok(v)
    }
}

impl Field for Obj {
    fn from_json(v: JsonValue) -> CoreResult<Self> {
        match v {
            JsonValue::Object(m) => Ok(Self(m)),
            _ => Err(JSON.err("obj")),
        }
    }
}

impl Field for bool {
    fn from_json(v: JsonValue) -> CoreResult<Self> {
        match v {
            JsonValue::Bool(b) => Ok(b),
            _ => Err(JSON.err("bool")),
        }
    }
}

impl Field for i64 {
    fn from_json(v: JsonValue) -> CoreResult<Self> {
        match v {
            JsonValue::Int(i) => Ok(i),
            _ => Err(JSON.err("int")),
        }
    }
}

impl Field for u64 {
    fn from_json(v: JsonValue) -> CoreResult<Self> {
        Self::try_from(i64::from_json(v)?).map_err(|_| JSON.err("uint"))
    }
}

impl Field for String {
    fn from_json(v: JsonValue) -> CoreResult<Self> {
        match v {
            JsonValue::Str(mut s) => Ok(mem::take(&mut *s)),
            _ => Err(JSON.err("str")),
        }
    }
}

/// Bytes travel as canonical Base64.
impl<const N: usize> Field for [u8; N] {
    fn from_json(v: JsonValue) -> CoreResult<Self> {
        b64_decode_fixed(&String::from_json(v)?)
    }
}

impl Field for Vec<u8> {
    fn from_json(v: JsonValue) -> CoreResult<Self> {
        b64_decode(&String::from_json(v)?)
    }
}

impl<T: Field> Field for Vec<T> {
    fn from_json(v: JsonValue) -> CoreResult<Self> {
        match v {
            JsonValue::Array(items) => items.into_iter().map(T::from_json).collect(),
            _ => Err(JSON.err("arr")),
        }
    }
}

/// A JSON object that is read field by field. A reader calls [`Obj::done`] last, so a field it does
/// not know is an error instead of being ignored.
#[derive(Clone, Default)]
pub struct Obj(pub JsonObject);

impl Obj {
    pub fn parse(raw: &[u8], profile: JsonProfile) -> CoreResult<Self> {
        Self::from_json(parse_json(raw, profile)?)
    }

    pub fn parse_strict(raw: &[u8]) -> CoreResult<Self> {
        Self::parse(raw, PROFILE_STRICT)
    }

    pub fn take<T: Field>(&mut self, k: &str) -> CoreResult<T> {
        T::from_json(self.0.remove(k).ok_or(JSON.err("missing field"))?)
    }

    /// Yields `default` when `k` is absent. A present but malformed value still fails.
    pub fn take_or<T: Field>(&mut self, k: &str, default: T) -> CoreResult<T> {
        if self.0.contains_key(k) {
            self.take(k)
        } else {
            Ok(default)
        }
    }

    /// Takes a string that must pass `rule`.
    pub fn take_valid(&mut self, k: &str, rule: Rule) -> CoreResult<String> {
        let s: String = self.take(k)?;
        rule(&s)?;
        Ok(s)
    }

    pub fn done(self) -> CoreResult<()> {
        JSON.check(self.0.is_empty(), "extra field")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::JsonOut;

    const FLOATS: JsonProfile = JsonProfile {
        max_bytes: 8 * 1024 * 1024,
        allow_floats: true,
        ..PROFILE_STRICT
    };

    fn error(raw: &str, profile: JsonProfile) -> Option<&'static str> {
        parse_json(raw.as_bytes(), profile).err().map(|e| e.detail)
    }

    #[test]
    fn strict_rejects_duplicates_floats_and_broken_escapes() {
        for (raw, want) in [
            (r#"{"a":1,"a":2}"#, "duplicate key"),
            (r#"{"t":0.7}"#, "float"),
            (r#"{"s":"\ud800"}"#, "surrogate"),
            (r#"{"s":"\udc00"}"#, "unicode"),
            (r#"{"s":"\u+041"}"#, "bad hex"),
            (r#"{"n":-0}"#, "neg zero"),
            (r#"{"n":01}"#, "zero"),
            (r#"{"a":1} trailing"#, "trailing"),
            ("{\"s\":\"a\nb\"}", "unterminated or control char"),
        ] {
            assert_eq!(error(raw, PROFILE_STRICT), Some(want), "{raw}");
        }
        let ok = Obj::parse_strict(br#"{"b":2,"a":"\ud83d\ude00"}"#).unwrap();
        let want = "{\"a\":\"\u{1f600}\",\"b\":2}";
        assert_eq!(*ok.encode(), want.as_bytes());
    }

    #[test]
    fn finite_floats_and_non_ascii_keys_are_read_and_written_unchanged() {
        let raw = r#"{"schema":{"größe":[1.0,0.15,1e300,-2.5e-7]},"top_p":0.95}"#;
        let obj = Obj::parse(raw.as_bytes(), FLOATS).unwrap();
        assert_eq!(*obj.encode(), raw.as_bytes());
        assert_eq!(error(r#"{"t":1e500}"#, FLOATS), Some("non-finite"));
    }

    #[test]
    fn node_and_depth_limits_hold_at_the_boundary() {
        let list = |n: usize| format!("[{}]", vec!["0"; n].join(","));
        let (nodes, depth) = (PROFILE_STRICT.max_nodes, PROFILE_STRICT.max_depth);
        assert_eq!(error(&list(nodes - 1), PROFILE_STRICT), None);
        assert_eq!(error(&list(nodes), PROFILE_STRICT), Some("limits"));
        let nest = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert_eq!(error(&nest(depth + 1), PROFILE_STRICT), None);
        assert_eq!(error(&nest(depth + 2), PROFILE_STRICT), Some("limits"));
    }

    #[test]
    fn a_string_with_escapes_never_outgrows_its_first_buffer() {
        for text in [r#"\"key"#, r"\\\\", r"\u00e9\ud83d\ude00", "é", ""] {
            let raw = format!("{}{}", text, "x".repeat(4096));
            let quoted = format!("\"{raw}\", \"next\"");
            let mut p = Parser {
                src: &quoted,
                pos: 0,
                nodes: 0,
                profile: PROFILE_STRICT,
            };
            // A string that had to grow would have at least doubled its buffer.
            assert_eq!(p.string().unwrap().capacity(), raw.len(), "{text}");
        }
    }

    #[test]
    fn multi_megabyte_string_parses_and_reencodes_unchanged() {
        // Rescanning the rest of the buffer per character would need ~10^13 byte reads here.
        let doc = format!("{{\"s\":\"{}\\n\"}}", "h\u{e9}llo ".repeat(1_000_000));
        let obj = Obj::parse(doc.as_bytes(), FLOATS).unwrap();
        assert_eq!(*obj.encode(), doc.as_bytes());
    }
}
