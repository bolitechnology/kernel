// SPDX-License-Identifier: MIT OR Apache-2.0
//! Clear signing: what a person is shown is decoded from what was signed, never from what the
//! host page says. The core ships no descriptor for any product; a descriptor is data the
//! derivative supplies.
//!
//! Inputs: a descriptor (labels and JSON Pointers into the signed transaction), a receipt whose body
//! carries `descriptor_sha256` and `transaction`, the receipt's keys, and the transaction the host
//! intends to carry out. The answer is valid only when the receipt verifies, the descriptor is the
//! one the receipt names, and the host's transaction is exactly the signed one; the lines shown are
//! read from the signed body.

use crate::json::{canonical, get, is_str, sha256_hex};
use crate::verify::verify_receipt;
use serde_json::{json, Value};

fn invalid(reason: &str) -> Value {
    json!({"valid": false, "reason": reason})
}

/// RFC 6901 JSON Pointer.
fn pointer<'a>(v: &'a Value, p: &str) -> Option<&'a Value> {
    if p.is_empty() {
        return Some(v);
    }
    let mut cur = v;
    for part in p.strip_prefix('/')?.split('/') {
        let key = part.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            Value::Object(m) => m.get(&key)?,
            Value::Array(a) => {
                if key.len() > 1 && key.starts_with('0') || !key.bytes().all(|b| b.is_ascii_digit()) || key.is_empty() {
                    return None;
                }
                a.get(key.parse::<usize>().ok()?)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(_) => canonical(v).ok(),
        _ => None,
    }
}

pub fn clear_sign(descriptor: &Value, receipt: &Value, keys: &Value, transaction: &Value) -> Value {
    let Ok(descriptor_text) = canonical(descriptor) else { return invalid("descriptor_malformed") };
    let (Some(Value::String(title)), Some(Value::Array(fields))) = (get(descriptor, "title"), get(descriptor, "fields")) else { return invalid("descriptor_malformed") };
    let found = verify_receipt(receipt, keys);
    if found["valid"] != Value::Bool(true) {
        return json!({"valid": false, "reason": "receipt", "receipt_reason": found["reason"]});
    }
    let body = get(receipt, "body").unwrap_or(&Value::Null);
    let descriptor_sha = sha256_hex(descriptor_text.as_bytes());
    if !is_str(get(body, "descriptor_sha256"), &descriptor_sha) {
        return invalid("descriptor_hash");
    }
    let Some(signed) = get(body, "transaction") else { return invalid("no_transaction") };
    let (Ok(a), Ok(b)) = (canonical(signed), canonical(transaction)) else { return invalid("transaction_mismatch") };
    if a != b {
        return invalid("transaction_mismatch");
    }
    let mut lines = Vec::new();
    for f in fields {
        let (Some(Value::String(label)), Some(Value::String(path))) = (get(f, "label"), get(f, "pointer")) else { return invalid("descriptor_malformed") };
        let Some(value) = pointer(signed, path).and_then(text_of) else { return json!({"valid": false, "reason": "descriptor_field", "field": label}) };
        let value = match get(f, "format") {
            None => value,
            Some(Value::String(fmt)) if fmt == "text" => value,
            Some(Value::String(fmt)) if fmt == "amount" => {
                let Some(Value::String(cp)) = get(f, "currency_pointer") else { return invalid("descriptor_malformed") };
                let Some(cur) = pointer(signed, cp).and_then(text_of) else { return json!({"valid": false, "reason": "descriptor_field", "field": label}) };
                format!("{value} {cur}")
            }
            Some(_) => return invalid("descriptor_malformed"),
        };
        lines.push(json!({"label": label, "value": value}));
    }
    json!({
        "valid": true, "reason": null, "title": title, "lines": lines,
        "receipt_id": get(receipt, "id"), "descriptor_sha256": descriptor_sha, "transaction_sha256": sha256_hex(b.as_bytes()),
    })
}
