// SPDX-License-Identifier: MIT OR Apache-2.0
//! Receipts, rotations, audit chains, bundles and exports (specification sections 5 to 9).
//! The control flow follows the specification step by step; a step that cannot be taken on the
//! shape of the input is `Malformed`, and the public wrappers turn that into the verdicts the
//! specification names. Nothing here panics, reads a clock, or touches a network.

use crate::json::{canonical, canonical_members, get, is_null, is_str, js_string, sha256_hex, strict_eq, Malformed};
use crate::schemes::verify_signature;
use crate::time::parse_time;
use serde_json::{json, Map, Value};

type R<T> = Result<T, Malformed>;

fn malformed_chain() -> Value {
    json!({"ok": false, "entries": 0, "first_bad_seq": 0, "reason": "malformed"})
}

fn string_of(v: Option<&Value>) -> Option<&str> {
    match v {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

fn time_of(v: Option<&Value>) -> Option<i64> {
    string_of(v).and_then(parse_time)
}

/// `keys.find((k) => k.id === id)`: keys must be a list, and a null among them reached before a match is malformed.
fn find_key<'a>(keys: &'a Value, id: Option<&Value>) -> R<Option<&'a Value>> {
    let Value::Array(list) = keys else { return Err(Malformed) };
    for k in list {
        if k.is_null() {
            return Err(Malformed);
        }
        if strict_eq(get(k, "id"), id) {
            return Ok(Some(k));
        }
    }
    Ok(None)
}

/// Is `at` inside the key's window `[valid_from, valid_to)`? `valid_to` must be null or readable.
fn in_window(key: &Value, at: i64) -> bool {
    let from_ok = time_of(get(key, "valid_from")).is_some_and(|f| f <= at);
    let to = get(key, "valid_to");
    let to_ok = is_null(to) || time_of(to).is_some_and(|t| at < t);
    from_ok && to_ok
}

fn finding(id: Option<&Value>, valid: bool, reason: Option<&str>) -> Value {
    let mut m = Map::new();
    if let Some(id) = id {
        m.insert("id".into(), id.clone());
    }
    m.insert("valid".into(), Value::Bool(valid));
    m.insert("reason".into(), reason.map_or(Value::Null, |r| Value::String(r.into())));
    Value::Object(m)
}

fn verify_receipt_inner(receipt: &Value, keys: &Value) -> R<Value> {
    let id = get(receipt, "id");
    let fail = |reason: &str| Ok(finding(id, false, Some(reason)));
    let Some(body) = get(receipt, "body") else { return Err(Malformed) };
    let text = canonical(body)?;
    if !is_str(get(receipt, "body_sha256"), &sha256_hex(text.as_bytes())) {
        return fail("body_hash");
    }
    let Some(key) = find_key(keys, get(receipt, "key_id"))? else { return fail("key_known") };
    if !is_str(get(key, "purpose"), "receipt") {
        return fail("key_purpose");
    }
    let Some(at) = time_of(get(receipt, "issued_at")) else { return fail("issued_at") };
    if !in_window(key, at) {
        return fail("key_valid_at_issue");
    }
    if !is_null(get(key, "revoked_at")) {
        return fail("key_not_revoked");
    }
    if !strict_eq(get(receipt, "signature_alg"), get(key, "algorithm")) {
        return fail("algorithm");
    }
    let alg = string_of(get(key, "algorithm")).unwrap_or("");
    if !verify_signature(alg, get(key, "public_key"), text.as_bytes(), get(receipt, "signature")) {
        return fail("signature");
    }
    Ok(finding(id, true, None))
}

/// Checks one receipt against the keys. Never fails: input that is not a receipt, or not keys, is invalid.
pub fn verify_receipt(receipt: &Value, keys: &Value) -> Value {
    verify_receipt_inner(receipt, keys).unwrap_or_else(|_| {
        let id = match get(receipt, "id") {
            None | Some(Value::Null) => String::new(),
            Some(v) => js_string(v),
        };
        finding(Some(&Value::String(id)), false, Some("malformed"))
    })
}

/// The commitment a key publishes for its successor.
pub fn key_commitment(key: &Value) -> R<String> {
    Ok(sha256_hex(canonical_members(&[("algorithm", get(key, "algorithm")), ("public_key", get(key, "public_key"))])?.as_bytes()))
}

fn rotation_finding(old: Option<&Value>, new: Option<&Value>, valid: bool, reason: Option<&str>) -> Value {
    let mut m = Map::new();
    if let Some(v) = old {
        m.insert("old_key_id".into(), v.clone());
    }
    if let Some(v) = new {
        m.insert("new_key_id".into(), v.clone());
    }
    m.insert("valid".into(), Value::Bool(valid));
    m.insert("reason".into(), reason.map_or(Value::Null, |r| Value::String(r.into())));
    Value::Object(m)
}

pub fn verify_rotation(rotation: &Value, keys: &Value) -> R<Value> {
    if rotation.is_null() {
        return Err(Malformed);
    }
    let new_key = match get(rotation, "new_key") {
        None | Some(Value::Null) => return Err(Malformed),
        Some(k) => k,
    };
    let old_id = get(rotation, "old_key_id");
    let new_id = get(new_key, "id");
    let fail = |reason: &str| Ok(rotation_finding(old_id, new_id, false, Some(reason)));
    let Some(old) = find_key(keys, old_id)? else { return fail("old_key_known") };
    let commitment = get(old, "next_key_commitment");
    let truthy = match commitment {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(_) => true,
    };
    if !truthy {
        return fail("no_commitment");
    }
    let new_commitment = Value::String(key_commitment(new_key)?);
    if !strict_eq(Some(&new_commitment), commitment) {
        return fail("commitment_mismatch");
    }
    if !strict_eq(get(rotation, "signature_alg"), get(old, "algorithm")) {
        return fail("algorithm");
    }
    let bytes = canonical_members(&[
        ("old_key_id", get(old, "id")),
        ("new_key_id", new_id),
        ("new_key_commitment", Some(&new_commitment)),
        ("at", get(rotation, "at")),
    ])?;
    let alg = string_of(get(old, "algorithm")).unwrap_or("");
    if !verify_signature(alg, get(old, "public_key"), bytes.as_bytes(), get(rotation, "signature")) {
        return fail("signature");
    }
    Ok(rotation_finding(old_id, new_id, true, None))
}

fn is_safe_integer(v: Option<&Value>) -> Option<f64> {
    let f = match v {
        Some(Value::Number(n)) => n.as_f64()?,
        _ => return None,
    };
    if f.is_finite() && f.fract() == 0.0 && f.abs() <= 9007199254740991.0 { Some(f) } else { None }
}

fn entry_hash(e: &Value) -> R<String> {
    let detail = match get(e, "detail") {
        None | Some(Value::Null) => Value::Null,
        Some(v) => v.clone(),
    };
    let text = canonical_members(&[
        ("mode", get(e, "mode")),
        ("actor", get(e, "actor")),
        ("action", get(e, "action")),
        ("target_type", get(e, "target_type")),
        ("target_id", get(e, "target_id")),
        ("request_id", get(e, "request_id")),
        ("detail", Some(&detail)),
        ("previous_hash", get(e, "previous_hash")),
        ("at", get(e, "at")),
    ])?;
    Ok(sha256_hex(text.as_bytes()))
}

/// Walks entries in ascending seq and reports the first that does not fit.
pub fn verify_audit_chain(entries: &Value, previous_head: &Value) -> R<Value> {
    let Value::Array(list) = entries else { return Err(Malformed) };
    let mut head = previous_head.clone();
    let mut count = 0usize;
    let mut last_seq = f64::NEG_INFINITY;
    for e in list {
        if e.is_null() {
            return Err(Malformed);
        }
        let seq = get(e, "seq");
        let bad = |reason: &str| {
            let mut m = Map::new();
            m.insert("ok".into(), Value::Bool(false));
            m.insert("entries".into(), json!(count));
            if let Some(s) = seq {
                m.insert("first_bad_seq".into(), s.clone());
            }
            m.insert("reason".into(), Value::String(reason.into()));
            Ok(Value::Object(m))
        };
        match is_safe_integer(seq) {
            Some(s) if s > last_seq => last_seq = s,
            _ => return bad("link_mismatch"),
        }
        if !is_str(get(e, "hash_alg"), "sha-256") {
            return bad("unknown_hash_alg");
        }
        if !strict_eq(get(e, "previous_hash"), Some(&head)) {
            return bad("link_mismatch");
        }
        let hash = entry_hash(e)?;
        if !is_str(get(e, "entry_hash"), &hash) {
            return bad("hash_mismatch");
        }
        head = Value::String(hash);
        count += 1;
    }
    Ok(json!({"ok": true, "entries": count, "head": head}))
}

fn all_valid(findings: &[Value]) -> bool {
    findings.iter().all(|f| f["valid"] == Value::Bool(true))
}

fn verify_bundle_inner(bundle: &Value) -> R<Value> {
    let Some(Value::Array(receipts_in)) = get(bundle, "receipts") else { return Err(Malformed) };
    let keys = get(bundle, "keys").unwrap_or(&Value::Null);
    let mut receipts: Vec<Value> = receipts_in.iter().map(|r| verify_receipt(r, keys)).collect();
    let previous = match get(bundle, "audit_previous_head") {
        None | Some(Value::Null) => Value::Null,
        Some(v) => v.clone(),
    };
    let audit_in = get(bundle, "audit").unwrap_or(&Value::Null);
    if previous.is_null() {
        // A whole chain records every receipt as `receipt.issued`; a receipt it does not record is not part of this history.
        let Value::Array(entries) = audit_in else { return Err(Malformed) };
        if receipts_in.iter().any(Value::is_null) {
            return Err(Malformed);
        }
        let mut recorded: Vec<(String, Option<Value>)> = Vec::new();
        for e in entries {
            if e.is_null() {
                return Err(Malformed);
            }
            if is_str(get(e, "action"), "receipt.issued") {
                let key = match get(e, "target_id") {
                    Some(v) => js_string(v),
                    None => "undefined".into(),
                };
                let value = get(e, "detail").and_then(|d| get(d, "body_sha256")).cloned();
                match recorded.iter_mut().find(|(k, _)| *k == key) {
                    Some(slot) => slot.1 = value,
                    None => recorded.push((key, value)),
                }
            }
        }
        for (i, r) in receipts_in.iter().enumerate() {
            if receipts[i]["valid"] == Value::Bool(true) {
                let hit = string_of(get(r, "id")).and_then(|id| recorded.iter().find(|(k, _)| k == id)).and_then(|(_, v)| v.as_ref());
                if !strict_eq(hit, get(r, "body_sha256")) {
                    receipts[i] = finding(get(r, "id"), false, Some("not_in_audit_log"));
                }
            }
        }
        let present: Vec<&str> = receipts_in.iter().filter_map(|r| string_of(get(r, "id"))).collect();
        for (id, _) in &recorded {
            if !present.contains(&id.as_str()) {
                receipts.push(finding(Some(&Value::String(id.clone())), false, Some("receipt_missing")));
            }
        }
    }
    let rotations_in = match get(bundle, "rotations") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a.clone(),
        Some(_) => return Err(Malformed),
    };
    let mut rotations = Vec::new();
    for r in &rotations_in {
        rotations.push(verify_rotation(r, keys)?);
    }
    let audit = verify_audit_chain(audit_in, &previous)?;
    let valid = audit["ok"] == Value::Bool(true) && all_valid(&receipts) && all_valid(&rotations);
    Ok(json!({"valid": valid, "receipts": receipts, "rotations": rotations, "audit": audit}))
}

/// Checks a bundle: every receipt, every rotation and the audit chain. Never fails: input that is not a bundle is invalid.
pub fn verify_bundle(bundle: &Value) -> Value {
    verify_bundle_inner(bundle).unwrap_or_else(|_| json!({"valid": false, "receipts": [], "rotations": [], "audit": malformed_chain()}))
}

fn export_verdict(valid: bool, reason: Option<&str>, bundle: Option<Value>) -> Value {
    json!({"valid": valid, "reason": reason, "bundle": bundle})
}

/// The export manifest format written today.
pub const EXPORT_FORMAT: &str = "evidence-export/2";
/// The frozen identifier of version 1. Read only: issued exports keep verifying.
pub const EXPORT_FORMAT_LEGACY_V1: &str = "boli-evidence-v1";

fn verify_export_inner(e: &Value, tsa_certs: &[String]) -> R<Value> {
    let fail = |reason: &str| Ok(export_verdict(false, Some(reason), None));
    let m = match get(e, "manifest") {
        None | Some(Value::Null) => return Err(Malformed),
        Some(m) => m,
    };
    // The manifest format. `evidence-export/2` is the current identifier. `boli-evidence-v1` is the frozen
    // identifier of version 1: exports issued under it stay verifiable, and nothing new is written with it.
    // The two versions differ in the identifier only.
    if !is_str(get(m, "format"), EXPORT_FORMAT) && !is_str(get(m, "format"), EXPORT_FORMAT_LEGACY_V1) {
        return fail("format");
    }
    let Some(bundle) = get(e, "bundle") else { return Err(Malformed) };
    if !is_str(get(m, "bundle_sha256"), &sha256_hex(canonical(bundle)?.as_bytes())) {
        return fail("bundle_hash");
    }
    let count_is = |v: Option<&Value>, n: usize| matches!(v, Some(Value::Number(x)) if x.as_f64() == Some(n as f64));
    let Some(Value::Array(receipts)) = get(bundle, "receipts") else { return Err(Malformed) };
    if !count_is(get(m, "receipts"), receipts.len()) {
        return fail("counts");
    }
    let Some(Value::Array(audit)) = get(bundle, "audit") else { return Err(Malformed) };
    if !count_is(get(m, "audit_entries"), audit.len()) {
        return fail("counts");
    }
    let last = match audit.last() {
        Some(x) if !x.is_null() => get(x, "entry_hash").cloned().unwrap_or(Value::Null),
        _ => Value::Null,
    };
    if !strict_eq(Some(&last), get(m, "audit_head")) {
        return fail("audit_head");
    }
    let keys = get(bundle, "keys").unwrap_or(&Value::Null);
    let Some(key) = find_key(keys, get(e, "key_id"))? else { return fail("key_known") };
    let Some(at) = time_of(get(m, "created_at")) else { return fail("created_at") };
    if !in_window(key, at) || !is_null(get(key, "revoked_at")) {
        return fail("key_valid_at_export");
    }
    let alg = string_of(get(key, "algorithm")).unwrap_or("");
    if !strict_eq(get(e, "signature_alg"), get(key, "algorithm")) || !verify_signature(alg, get(key, "public_key"), canonical(m)?.as_bytes(), get(e, "signature")) {
        return fail("manifest_signature");
    }
    let Some(Value::Array(anchors)) = get(m, "anchors") else { return Err(Malformed) };
    let mut timestamps: Vec<Value> = Vec::new();
    let mut checkpoints: Vec<Value> = Vec::new();
    for a in anchors {
        if a.is_null() {
            return Err(Malformed);
        }
        let head = match get(a, "entries") {
            Some(Value::Number(n)) if n.as_f64() == Some(0.0) => Some(Value::Null),
            Some(Value::Number(n)) => {
                let idx = n.as_f64().unwrap_or(f64::NAN) - 1.0;
                if idx >= 0.0 && idx.fract() == 0.0 && (idx as usize) < audit.len() {
                    let x = &audit[idx as usize];
                    if x.is_null() { None } else { get(x, "entry_hash").cloned() }
                } else {
                    None
                }
            }
            _ => None,
        };
        match &head {
            Some(h) if strict_eq(Some(h), get(a, "head_hash")) => {}
            _ => return fail("anchor_head"),
        }
        if let Some(proof) = get(a, "proof") {
            if !matches!(proof, Value::Null | Value::Bool(false)) {
                // The token must cover the hash of exactly this checkpoint, which in turn names this log, length and head.
                let Some(at) = get(a, "checkpoint_at") else { return fail("anchor_checkpoint") };
                let checkpoint = canonical_members(&[("log_id", get(m, "log_id")), ("entries", get(a, "entries")), ("head_hash", get(a, "head_hash")), ("at", Some(at))])?;
                let expected = sha256_hex(checkpoint.as_bytes());
                if !is_str(get(a, "checkpoint_sha256"), &expected) {
                    return fail("anchor_checkpoint");
                }
                if is_str(get(proof, "type"), "signature") {
                    // A checkpoint signed by a key of the bundle whose purpose is `checkpoint`: a second signature over the head of
                    // the chain, under its own scheme. The first failing check names the reason.
                    let k = find_key(keys, get(proof, "key_id"))?;
                    let reason = match k {
                        None => Some("key_known"),
                        Some(k) if !is_str(get(k, "purpose"), "checkpoint") => Some("key_purpose"),
                        Some(k) if !time_of(Some(at)).is_some_and(|when| in_window(k, when)) => Some("key_valid_at_checkpoint"),
                        Some(k) if !is_null(get(k, "revoked_at")) => Some("key_not_revoked"),
                        Some(k) if !strict_eq(get(proof, "signature_alg"), get(k, "algorithm")) => Some("algorithm"),
                        Some(k) if !verify_signature(string_of(get(k, "algorithm")).unwrap_or(""), get(k, "public_key"), checkpoint.as_bytes(), get(proof, "signature")) => Some("signature"),
                        Some(_) => None,
                    };
                    checkpoints.push(json!({
                        "reference": get(a, "reference").cloned().unwrap_or(Value::Null), "key_id": text_of(get(proof, "key_id")), "signature_alg": text_of(get(proof, "signature_alg")),
                        "entries": get(a, "entries").cloned().unwrap_or(Value::Null), "valid": reason.is_none(), "reason": reason,
                    }));
                    if reason.is_some() {
                        let mut out = json!({"valid": false, "reason": "anchor_signature", "bundle": null, "checkpoints": checkpoints});
                        if !timestamps.is_empty() {
                            out["timestamps"] = Value::Array(timestamps);
                        }
                        return Ok(out);
                    }
                    continue;
                }
                let Some(Value::String(token_text)) = get(proof, "token") else { return Err(Malformed) };
                let token = crate::schemes::decode_base64_lenient(token_text);
                let t = crate::tsa::verify_timestamp_token(&token, &expected, tsa_certs);
                let mut entry = timestamp_json(&t);
                if let (Value::Object(m), Some(r)) = (&mut entry, get(a, "reference")) {
                    m.insert("reference".into(), r.clone());
                }
                let invalid = !t.valid;
                timestamps.push(entry);
                if invalid {
                    let mut out = json!({"valid": false, "reason": "anchor_timestamp", "bundle": null, "timestamps": timestamps});
                    if !checkpoints.is_empty() {
                        out["checkpoints"] = Value::Array(checkpoints);
                    }
                    return Ok(out);
                }
            }
        }
    }
    let verdict = verify_bundle(bundle);
    let valid = verdict["valid"] == Value::Bool(true);
    let mut out = export_verdict(valid, if valid { None } else { Some("bundle") }, Some(verdict));
    if !timestamps.is_empty() {
        out["timestamps"] = Value::Array(timestamps);
    }
    if !checkpoints.is_empty() {
        out["checkpoints"] = Value::Array(checkpoints);
    }
    Ok(out)
}

/// A member as text, the way the first implementation reports it: a string as it is, anything else by its JSON text.
fn text_of(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => "undefined".into(),
    }
}

fn timestamp_json(t: &crate::tsa::Finding) -> Value {
    json!({
        "valid": t.valid, "trusted": t.trusted, "reasons": t.reasons, "gen_time": t.gen_time, "serial": t.serial, "policy": t.policy,
        "imprint_sha256": t.imprint_sha256, "nonce": t.nonce, "tsa": t.tsa, "statement": t.statement,
    })
}

/// Checks an export. `tsa_certs` are PEM texts of the time-stamp roots to trust; without them a token's signature and imprint are
/// checked but `trusted` stays false.
pub fn verify_export(e: &Value, tsa_certs: &[String]) -> Value {
    verify_export_inner(e, tsa_certs).unwrap_or_else(|_| export_verdict(false, Some("malformed"), None))
}
