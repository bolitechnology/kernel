// SPDX-License-Identifier: MIT OR Apache-2.0
//! The offline evidence verifier. Pure computation: no network, no clock, no filesystem.
//!
//! `run(kind, input)` is the one entry point shared by the native tests, the WebAssembly module and
//! any foreign-function caller: it takes the `input` of a conformance vector as JSON text and answers
//! the `expect` of that vector as JSON text.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod clear_sign;
pub mod json;
pub mod schemes;
pub mod state;
pub mod time;
pub mod tsa;
pub mod verify;
pub mod xmss;

use json::{canonical, get, sha256_hex};
use serde_json::{json, Value};

/// Capabilities this build declares. A vector that `requires` another is skipped.
pub const CAPABILITIES: &[&str] = &["es256", "clear_sign", "rfc3161"];

/// The AuthScheme registry (spec 14), data not code.
const AUTH_SCHEMES: &str = include_str!("../../spec/auth-schemes.json");

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn parse(input: &[u8]) -> Option<Value> {
    serde_json::from_slice(input).ok()
}

fn member<'a>(v: &'a Value, k: &str) -> &'a Value {
    get(v, k).unwrap_or(&Value::Null)
}

/// Runs one operation on JSON text. Returns JSON text. Never panics on any input.
pub fn run(kind: &str, input: &[u8]) -> Vec<u8> {
    let out = match parse(input) {
        None => json!({"error": "malformed"}),
        Some(i) => run_value(kind, &i),
    };
    serde_json::to_vec(&out).unwrap_or_else(|_| b"{\"error\":\"malformed\"}".to_vec())
}

pub fn run_value(kind: &str, i: &Value) -> Value {
    match kind {
        "canonical" => {
            let text = match get(i, "json") {
                Some(Value::String(s)) => s,
                _ => return json!({"error": "malformed"}),
            };
            match serde_json::from_str::<Value>(text).ok().and_then(|v| canonical(&v).ok()) {
                Some(c) => json!({"canonical": c, "sha256": sha256_hex(c.as_bytes())}),
                None => json!({"error": "malformed"}),
            }
        }
        "sha256" => match get(i, "utf8") {
            Some(Value::String(s)) => json!({"sha256": sha256_hex(s.as_bytes())}),
            _ => json!({"error": "malformed"}),
        },
        "signature" => {
            let (Some(Value::String(alg)), Some(Value::String(data))) = (get(i, "alg"), get(i, "data")) else { return json!({"error": "malformed"}) };
            let Some(data) = schemes::decode_canonical_base64(data) else { return json!({"error": "malformed"}) };
            // `context` (base64) is read only for the FIPS 204 and FIPS 205 schemes, whose registered use is the empty context.
            if let (Some(Value::String(ctx)), Some(Value::String(pk)), Some(Value::String(sg))) = (get(i, "context"), get(i, "public_key"), get(i, "signature")) {
                if schemes::verify_fips_with_context(alg, &[], &[], &[], &[]).is_some() {
                    let (Some(ctx), Some(pk), Some(sg)) = (schemes::decode_canonical_base64(ctx), schemes::decode_canonical_base64(pk), schemes::decode_canonical_base64(sg)) else { return json!({"valid": false}) };
                    return json!({"valid": schemes::verify_fips_with_context(alg, &pk, &data, &ctx, &sg).unwrap_or(false)});
                }
            }
            json!({"valid": schemes::verify_signature(alg, get(i, "public_key"), &data, get(i, "signature"))})
        }
        "state_ledger" => state::check_state(member(i, "key"), member(i, "records"), member(i, "keys")),
        "auth_scheme" => match get(i, "id").and_then(Value::as_str).and_then(|id| serde_json::from_str::<Value>(AUTH_SCHEMES).ok()?.get(id).cloned()) {
            Some(d) => d,
            None => json!({"error": "unknown_scheme"}),
        },
        "audit_chain" => verify::verify_audit_chain(member(i, "entries"), member(i, "previous_head"))
            .unwrap_or_else(|_| json!({"ok": false, "entries": 0, "first_bad_seq": 0, "reason": "malformed"})),
        "receipt" => verify::verify_receipt(member(i, "receipt"), member(i, "keys")),
        "rotation" => verify::verify_rotation(member(i, "rotation"), member(i, "keys")).unwrap_or_else(|_| json!({"error": "malformed"})),
        "bundle" => verify::verify_bundle(member(i, "bundle")),
        "export" => {
            let certs: Vec<String> = match get(i, "tsa_certificates") {
                Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                _ => Vec::new(),
            };
            verify::verify_export(member(i, "export"), &certs)
        }
        "timestamp_token" => {
            let (Some(Value::String(token)), Some(Value::String(expected))) = (get(i, "token"), get(i, "expected_sha256")) else { return json!({"error": "malformed"}) };
            let certs: Vec<String> = match get(i, "trusted_certificates") {
                Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                _ => Vec::new(),
            };
            let f = tsa::verify_timestamp_token(&schemes::decode_base64_lenient(token), expected, &certs);
            json!({"valid": f.valid, "trusted": f.trusted, "gen_time": f.gen_time, "imprint_sha256": f.imprint_sha256})
        }
        "clear_sign" => clear_sign::clear_sign(member(i, "descriptor"), member(i, "receipt"), member(i, "keys"), member(i, "transaction")),
        _ => json!({"error": "unknown_kind"}),
    }
}

// The C interface, for WebAssembly and native callers. All memory crossing it is allocated by this
// module and freed by it: the caller asks `pc_alloc` for room, writes into it, and frees what
// `pc_run` returns with `pc_free`.
#[allow(unsafe_code)]
pub mod ffi {
    use super::run;

    fn leak(buf: Vec<u8>) -> *mut u8 {
        Box::into_raw(buf.into_boxed_slice()) as *mut u8
    }

    /// Room for `len` bytes, to be written by the caller and freed with `pc_free(ptr, len)`.
    #[no_mangle]
    pub extern "C" fn pc_alloc(len: usize) -> *mut u8 {
        leak(vec![0u8; len.max(1)])
    }

    /// # Safety
    /// `ptr` must come from `pc_alloc(len)` (with `len.max(1)` bytes) or from `pc_run` (with `pc_result_len`).
    #[no_mangle]
    pub unsafe extern "C" fn pc_free(ptr: *mut u8, len: usize) {
        if !ptr.is_null() {
            drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len.max(1))) });
        }
    }

    /// Returns a buffer of `4 + n` bytes: n as little-endian u32, then n bytes of JSON.
    ///
    /// # Safety
    /// The two pointers must point to `kind_len` and `input_len` readable bytes.
    #[no_mangle]
    pub unsafe extern "C" fn pc_run(kind: *const u8, kind_len: usize, input: *const u8, input_len: usize) -> *mut u8 {
        let kind = unsafe { std::slice::from_raw_parts(kind, kind_len) };
        let input = unsafe { std::slice::from_raw_parts(input, input_len) };
        let out = match std::str::from_utf8(kind) {
            Ok(k) => run(k, input),
            Err(_) => b"{\"error\":\"unknown_kind\"}".to_vec(),
        };
        let mut buf = Vec::with_capacity(out.len() + 4);
        buf.extend_from_slice(&(out.len() as u32).to_le_bytes());
        buf.extend_from_slice(&out);
        leak(buf)
    }

    /// The length of a buffer returned by `pc_run`, including its 4-byte prefix.
    ///
    /// # Safety
    /// `ptr` must come from `pc_run`.
    #[no_mangle]
    pub unsafe extern "C" fn pc_result_len(ptr: *const u8) -> usize {
        let p = unsafe { std::slice::from_raw_parts(ptr, 4) };
        u32::from_le_bytes([p[0], p[1], p[2], p[3]]) as usize + 4
    }
}
