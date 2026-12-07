// SPDX-License-Identifier: MIT OR Apache-2.0
//! The verifier must answer, never panic, on any input. Deterministic pseudo-random garbage and mutated
//! vectors go through every operation; deep nesting and unpaired surrogates have the answers the
//! specification gives.

use evidence_verifier_core::run;
use serde_json::Value;
use std::path::PathBuf;

const KINDS: &[&str] = &["canonical", "sha256", "signature", "audit_chain", "receipt", "rotation", "bundle", "export", "clear_sign", "timestamp_token", "nope"];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn vectors() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("vectors");
    let index: Value = serde_json::from_slice(&std::fs::read(dir.join("index.json")).unwrap()).unwrap();
    let mut out = Vec::new();
    for (name, _) in index["files"].as_object().unwrap() {
        let suite: Value = serde_json::from_slice(&std::fs::read(dir.join(format!("{name}.json"))).unwrap()).unwrap();
        let kind = suite["kind"].as_str().unwrap().to_string();
        for v in suite["vectors"].as_array().unwrap() {
            out.push((kind.clone(), serde_json::to_vec(&v["input"]).unwrap()));
        }
    }
    out
}

#[test]
fn garbage_never_panics() {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for _ in 0..3000 {
        let len = (rng.next() % 200) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        for k in KINDS {
            let _ = run(k, &bytes);
        }
    }
    for text in ["", "null", "[]", "{}", "\"x\"", "1", "{\"bundle\":5}", "{\"export\":{\"manifest\":{}}}", "{\"receipt\":{\"body\":{}},\"keys\":[null]}"] {
        for k in KINDS {
            let _ = run(k, text.as_bytes());
        }
    }
}

#[test]
fn mutated_vectors_never_panic() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let all = vectors();
    for (kind, input) in &all {
        for _ in 0..6 {
            let mut b = input.clone();
            if b.is_empty() {
                continue;
            }
            for _ in 0..1 + rng.next() % 3 {
                let i = (rng.next() as usize) % b.len();
                match rng.next() % 3 {
                    0 => b[i] = rng.next() as u8,
                    1 => b[i] ^= 1 << (rng.next() % 8),
                    _ => {
                        b.remove(i);
                        if b.is_empty() {
                            break;
                        }
                    }
                }
            }
            let _ = run(kind, &b);
        }
    }
}

#[test]
fn nesting_beyond_the_limit_is_malformed_not_a_crash() {
    for depth in [100usize, 127, 128, 129, 1000, 100_000] {
        let text = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let input = serde_json::json!({ "json": text });
        let out = run("canonical", input.to_string().as_bytes());
        let v: Value = serde_json::from_slice(&out).unwrap();
        if depth <= 127 {
            assert!(v.get("canonical").is_some(), "depth {depth}");
        } else {
            assert_eq!(v["error"], "malformed", "depth {depth}");
        }
    }
    // The same nesting inside a bundle must not crash either.
    let deep = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
    let out = run("bundle", format!("{{\"bundle\":{{\"receipts\":{deep}}}}}").as_bytes());
    assert!(!out.is_empty());
}

#[test]
fn an_unpaired_surrogate_is_malformed() {
    let backslash = char::from(92u8);
    let input = serde_json::json!({ "json": format!("[\"{backslash}ud800\"]") });
    let v: Value = serde_json::from_slice(&run("canonical", input.to_string().as_bytes())).unwrap();
    assert_eq!(v["error"], "malformed");
}

#[test]
fn a_large_bundle_verifies_in_reasonable_time() {
    let v = vectors().into_iter().find(|(k, i)| k == "bundle" && String::from_utf8_lossy(i).len() > 100_000).expect("a large bundle vector");
    let t = std::time::Instant::now();
    let out = run("bundle", &v.1);
    assert!(t.elapsed().as_secs() < 10, "took {:?}", t.elapsed());
    assert!(!out.is_empty());
}
