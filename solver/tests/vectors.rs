// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! Known-answer vectors for the lock (`vectors/lock.json`). For seeded keys at every level: the witness script's size,
//! counted operations, SHA-256 and P2WSH scriptPubKey. At the debug levels also the spend the one-thread search finds
//! for a fixed template: nonce, trial count, witness item count and the SHA-256 of the serialized transaction.
//! A second implementation that reproduces this file builds the same lock and the same spend.
//! `BOLI_WRITE_VECTORS=1 cargo test --release --test vectors` rewrites the file.

use boli_solver::keys::Keys;
use boli_solver::params::Params;
use boli_solver::script;
use boli_solver::search::*;
use boli_solver::sighash::sha256;
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;

const KEY_SEED: u64 = 1;
const WALK_SEED: u64 = 1;

fn template() -> Template {
    Template { version: 2, txid: "11".repeat(32), vout: 1, value_sats: 100_000, outputs: vec![(hex::decode("0014").unwrap().into_iter().chain([7u8; 20]).collect(), 99_000)] }
}

fn compute() -> Value {
    let mut levels = vec![];
    for level in ["debug-56", "debug-64", "debug-72", "segwit-80", "segwit-88", "segwit-91"] {
        let p = Params::level(level).unwrap();
        let keys = Keys::generate(&p, Some(KEY_SEED));
        let s = script::build(&p, &keys.commitments(), &keys.ordinary_pubkey());
        let mut row = json!({
            "level": level, "h": p.h, "n": p.n, "c": p.c, "mu": p.mu, "d": p.d,
            "script_bytes": s.bytes.len(), "counted_ops": script::count_ops(&s.bytes),
            "script_sha256": hex::encode(sha256(&s.bytes)),
            "script_pub_key": format!("0020{}", hex::encode(sha256(&s.bytes))),
        });
        if level == "debug-56" || level == "debug-64" {
            let job = Job::new(p, keys, &template()).unwrap();
            let o = Options { threads: 1, seed: WALK_SEED, ..Options::default() };
            let solved = solve(&job, &o, &AtomicBool::new(false), &|_| {}).expect("solved");
            row["spend"] = json!({
                "sequence": solved.sequence, "locktime": solved.locktime, "trials": solved.trials,
                "witness_items": solved.stack.len(),
                "tx_bytes": solved.tx_hex.len() / 2,
                "tx_sha256": hex::encode(sha256(&hex::decode(&solved.tx_hex).unwrap())),
            });
        }
        levels.push(row);
    }
    json!({
        "format": "boli-solver-lock-vectors-1",
        "key_seed": KEY_SEED, "walk_seed": WALK_SEED, "threads": 1,
        "template": { "version": 2, "txid": "11".repeat(32), "vout": 1, "value_sats": 100_000,
            "outputs": [{ "script_pub_key": format!("0014{}", "07".repeat(20)), "value_sats": 99_000 }] },
        "levels": levels,
    })
}

#[test]
fn lock_vectors_reproduce() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/lock.json");
    let got = compute();
    if std::env::var("BOLI_WRITE_VECTORS").is_ok() {
        std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors")).unwrap();
        std::fs::write(path, serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
    }
    let want: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("vectors/lock.json")).unwrap();
    assert_eq!(got, want, "the lock no longer reproduces vectors/lock.json");
}
