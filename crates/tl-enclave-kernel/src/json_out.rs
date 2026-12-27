//! Writes JSON for the readers that take nothing else: vLLM, the box and the scheduler. Keys are
//! sorted and nothing is indented, as in Python's
//! `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
#![forbid(unsafe_code)]

use std::fmt::{self, Write};

use tl_tee_core::json::{JsonObject, JsonValue, Obj};
use zeroize::Zeroizing;

/// Builds an object field by field and encodes it.
pub trait JsonOut: Sized {
    fn val(self, k: &str, v: JsonValue) -> Self;
    fn encode(&self) -> Zeroizing<Vec<u8>>;

    fn s(self, k: &str, v: &str) -> Self {
        self.val(k, JsonValue::str(v))
    }

    fn i(self, k: &str, v: i64) -> Self {
        self.val(k, JsonValue::Int(v))
    }
}

impl JsonOut for Obj {
    fn val(mut self, k: &str, v: JsonValue) -> Self {
        self.0.insert(k.into(), v);
        self
    }

    /// Encodes twice through the same writer: first to count bytes, then into a zeroizing buffer
    /// of exactly that size, so what a tenant wrote is never left behind by a reallocation.
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut size = ByteCount(0);
        let mut out = Zeroizing::new(String::new());
        // Neither writer ever fails.
        let _ = enc_obj(&self.0, &mut size);
        out.reserve_exact(size.0);
        let _ = enc_obj(&self.0, &mut *out);
        Zeroizing::new(std::mem::take(&mut *out).into_bytes())
    }
}

struct ByteCount(usize);

impl Write for ByteCount {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 += s.len();
        Ok(())
    }
}

fn enc_val(val: &JsonValue, out: &mut impl Write) -> fmt::Result {
    match val {
        JsonValue::Null => out.write_str("null"),
        JsonValue::Bool(b) => write!(out, "{b}"),
        JsonValue::Int(i) => write!(out, "{i}"),
        JsonValue::UInt(u) => write!(out, "{u}"),
        // Rust's shortest round-trip form of a finite float is always a valid JSON number.
        JsonValue::Float(f) => write!(out, "{f:?}"),
        JsonValue::Str(s) => enc_str(s, out),
        JsonValue::Array(items) => {
            out.write_char('[')?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.write_char(',')?;
                }
                enc_val(item, out)?;
            }
            out.write_char(']')
        }
        JsonValue::Object(m) => enc_obj(m, out),
    }
}

fn enc_obj(map: &JsonObject, out: &mut impl Write) -> fmt::Result {
    out.write_char('{')?;
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.write_char(',')?;
        }
        enc_str(k, out)?;
        out.write_char(':')?;
        enc_val(v, out)?;
    }
    out.write_char('}')
}

fn enc_str(s: &str, out: &mut impl Write) -> fmt::Result {
    out.write_char('"')?;
    for ch in s.chars() {
        match ch {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            '\x08' => out.write_str("\\b")?,
            '\x0c' => out.write_str("\\f")?,
            '\n' => out.write_str("\\n")?,
            '\r' => out.write_str("\\r")?,
            '\t' => out.write_str("\\t")?,
            '\0'..='\x1f' => write!(out, "\\u{:04x}", u32::from(ch))?,
            _ => out.write_char(ch)?,
        }
    }
    out.write_char('"')
}
