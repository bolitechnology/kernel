// SPDX-License-Identifier: MIT OR Apache-2.0
//! One-time and stateful key state (spec 15). A ledger is the ordered list of state records for one key; this module
//! checks that list: every record attested, no index reserved or used for two different requests, no use after a burn,
//! and the signer's counter never going down. Pure computation over the records; it cannot know about records it was
//! not shown, so it proves "every record I saw is consistent", never "this key was not used elsewhere".

use crate::json::{canonical, get};
use crate::schemes::{decode_canonical_base64, verify_signature};
use serde_json::{json, Value};
use std::collections::HashMap;

fn bad(i: usize, reason: &str) -> Value {
    json!({"ok": false, "records": i, "first_bad": i, "reason": reason})
}

fn is_hex64(v: &Value) -> bool {
    v.as_str().is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

fn find<'a>(keys: &'a Value, id: &str) -> Option<&'a Value> {
    keys.as_array()?.iter().find(|k| get(k, "id").and_then(Value::as_str) == Some(id))
}

/// `key` is `{id, uses, signer_key}`: `uses` the number of indices (1 for a one-time key), `signer_key` the id in `keys` whose
/// attestation a `used` record needs. `records` is the ledger; `keys` is a list of `{id, algorithm, public_key}`.
pub fn check_state(key: &Value, records: &Value, keys: &Value) -> Value {
    let (Some(key_id), Some(uses), Some(signer)) = (get(key, "id").and_then(Value::as_str), get(key, "uses").and_then(Value::as_u64), get(key, "signer_key").and_then(Value::as_str)) else {
        return json!({"ok": false, "records": 0, "first_bad": 0, "reason": "malformed"});
    };
    let Some(list) = records.as_array() else { return json!({"ok": false, "records": 0, "first_bad": 0, "reason": "malformed"}) };
    // index -> (request hash, used)
    let mut seen: HashMap<u64, (String, bool)> = HashMap::new();
    let mut burned_from: Option<u64> = None;
    let mut counter = 0u64;
    for (i, r) in list.iter().enumerate() {
        let (Some(rkey), Some(index), Some(status), Some(c), Some(by), Some(att)) = (
            get(r, "key_id").and_then(Value::as_str),
            get(r, "index").and_then(Value::as_u64),
            get(r, "status").and_then(Value::as_str),
            get(r, "counter").and_then(Value::as_u64),
            get(r, "attested_by").and_then(Value::as_str),
            get(r, "attestation").and_then(Value::as_str),
        ) else { return bad(i, "malformed") };
        let Some(hash) = get(r, "request_sha256").filter(|h| is_hex64(h)).and_then(Value::as_str) else { return bad(i, "malformed") };
        if rkey != key_id {
            return bad(i, "wrong_key");
        }
        // The attestation covers the record without itself.
        let Value::Object(m) = r else { return bad(i, "malformed") };
        let mut body = m.clone();
        body.remove("attestation");
        let Ok(text) = canonical(&Value::Object(body)) else { return bad(i, "malformed") };
        if status == "used" && by != signer {
            return bad(i, "attester");
        }
        let Some(k) = find(keys, by) else { return bad(i, "attester") };
        let (Some(alg), Some(pk)) = (get(k, "algorithm").and_then(Value::as_str), get(k, "public_key")) else { return bad(i, "attester") };
        if decode_canonical_base64(att).is_none() && !att.starts_with('{') {
            return bad(i, "attestation");
        }
        if !verify_signature(alg, Some(pk), text.as_bytes(), get(r, "attestation")) {
            return bad(i, "attestation");
        }
        if index >= uses {
            return bad(i, "index_out_of_range");
        }
        if c < counter {
            return bad(i, "rollback");
        }
        counter = c;
        match status {
            "burned" => {
                if hash != "0".repeat(64) {
                    return bad(i, "malformed");
                }
                burned_from = Some(burned_from.map_or(index, |b| b.min(index)));
            }
            "reserved" | "used" => {
                if burned_from.is_some_and(|b| index >= b) {
                    return bad(i, "use_after_burn");
                }
                match seen.get(&index) {
                    None if status == "used" => return bad(i, "status_transition"),
                    None => {
                        seen.insert(index, (hash.to_string(), false));
                    }
                    Some((h, _)) if h != hash => return bad(i, "reuse"),
                    Some((_, true)) => return bad(i, "status_transition"),
                    Some((_, false)) if status == "reserved" => {} // a retried reservation of the same request
                    Some((h, false)) => {
                        let h = h.clone();
                        seen.insert(index, (h, true));
                    }
                }
            }
            _ => return bad(i, "malformed"),
        }
    }
    json!({"ok": true, "records": list.len(), "first_bad": Value::Null, "reason": Value::Null})
}
