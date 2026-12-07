// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs every conformance vector in ../vectors natively. A vector that `requires` a capability this build
//! does not declare is skipped and counted.

use evidence_verifier_core::{run_value, CAPABILITIES};
use serde_json::Value;
use std::path::PathBuf;

/// Numbers compared as doubles, the way JSON values are compared across languages.
fn norm(v: &Value) -> Value {
    match v {
        Value::Number(n) => serde_json::Number::from_f64(n.as_f64().unwrap()).map(Value::Number).unwrap(),
        Value::Array(a) => Value::Array(a.iter().map(norm).collect()),
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), norm(v))).collect()),
        o => o.clone(),
    }
}

#[test]
fn every_vector_passes() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("vectors");
    let index: Value = serde_json::from_slice(&std::fs::read(dir.join("index.json")).unwrap()).unwrap();
    let (mut ran, mut skipped, mut failed) = (0usize, 0usize, Vec::new());
    for (name, count) in index["files"].as_object().unwrap() {
        let suite: Value = serde_json::from_slice(&std::fs::read(dir.join(format!("{name}.json"))).unwrap()).unwrap();
        let kind = suite["kind"].as_str().unwrap();
        let vectors = suite["vectors"].as_array().unwrap();
        assert_eq!(vectors.len() as u64, count.as_u64().unwrap(), "{name}: count");
        for v in vectors {
            let requires = v.get("requires").and_then(|r| r.as_array()).cloned().unwrap_or_default();
            if requires.iter().any(|r| !CAPABILITIES.contains(&r.as_str().unwrap())) {
                skipped += 1;
                continue;
            }
            let got = run_value(kind, &v["input"]);
            if norm(&got) != norm(&v["expect"]) {
                failed.push(format!("{}\n   got      {}\n   expected {}", v["id"], got.to_string().chars().take(300).collect::<String>(), v["expect"].to_string().chars().take(300).collect::<String>()));
            } else {
                ran += 1;
            }
        }
    }
    println!("conformance: {ran} passed, {skipped} skipped, {} failed", failed.len());
    assert!(failed.is_empty(), "{} vectors failed:\n{}", failed.len(), failed.join("\n"));
}
