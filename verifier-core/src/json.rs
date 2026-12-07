// SPDX-License-Identifier: MIT OR Apache-2.0
//! Canonical JSON (RFC 8785), SHA-256, and the small set of ECMAScript comparison rules the
//! specification is written against (strict equality of absent and present members).

use serde_json::Value;
use sha2::{Digest, Sha256};

/// The input cannot be processed: it is not the shape the specification requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

pub fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in d.iter() {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 15) as u32, 16).unwrap());
    }
    s
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str("\\u00");
                out.push(char::from_digit((c as u32) >> 4, 16).unwrap());
                out.push(char::from_digit((c as u32) & 15, 16).unwrap());
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_value(out: &mut String, v: &Value) -> Result<(), Malformed> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let f = n.as_f64().ok_or(Malformed)?;
            if !f.is_finite() {
                return Err(Malformed);
            }
            out.push_str(ryu_js::Buffer::new().format_finite(f));
        }
        Value::String(s) => write_string(out, s),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, x)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, k);
                out.push(':');
                write_value(out, &m[*k])?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// The canonical text of a value.
pub fn canonical(v: &Value) -> Result<String, Malformed> {
    let mut s = String::new();
    write_value(&mut s, v)?;
    Ok(s)
}

/// The canonical text of an object made of the members that are present.
pub fn canonical_members(members: &[(&str, Option<&Value>)]) -> Result<String, Malformed> {
    let mut m = serde_json::Map::new();
    for (k, v) in members {
        if let Some(v) = v {
            m.insert((*k).to_string(), (*v).clone());
        }
    }
    canonical(&Value::Object(m))
}

/// `value.member` in ECMAScript: the member of an object, and nothing for anything else.
pub fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(m) => m.get(key),
        _ => None,
    }
}

/// `a === b` for values that came out of JSON.parse. Containers are never equal: they are never the same object.
pub fn strict_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => match (a, b) {
            (Value::Null, Value::Null) => true,
            (Value::Bool(x), Value::Bool(y)) => x == y,
            (Value::String(x), Value::String(y)) => x == y,
            (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
            _ => false,
        },
        _ => false,
    }
}

pub fn is_str(v: Option<&Value>, s: &str) -> bool {
    matches!(v, Some(Value::String(x)) if x == s)
}

pub fn is_null(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Null))
}

/// `String(value)` for the scalar values an identifier can be; other values cannot be named.
pub fn js_string(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.as_f64().map(|f| ryu_js::Buffer::new().format(f).to_string()).unwrap_or_default(),
        Value::String(s) => s.clone(),
        Value::Array(_) => "[array]".into(),
        Value::Object(_) => "[object Object]".into(),
    }
}
