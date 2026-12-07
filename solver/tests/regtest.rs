// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! Consensus oracle: builds the vault output, solves, and has Bitcoin Core (regtest) accept the spend with
//! testmempoolaccept, mine it, and reject tampered variants. Skipped unless BOLI_BITCOIN_DIR (a Bitcoin Core `bin`
//! directory) or BOLI_BITCOIN_WSL (the same inside WSL) names the binaries. Regtest only.

use boli_solver::keys::Keys;
use boli_solver::params::Params;
use boli_solver::search::*;
use serde_json::{json, Value};
use std::process::Command;
use std::sync::atomic::AtomicBool;

/// Each node of a test run gets its own port and data directory, so the tests can run in any order or in parallel.
static NODES: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

struct Node { prefix: Vec<String>, datadir: String, port: u16, child: std::cell::RefCell<Option<std::process::Child>> }
impl Node {
    fn find() -> Option<Node> {
        let n = NODES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let port = 18950 + (std::process::id() % 400) as u16 + 400 * n;
        if let Ok(wsl) = std::env::var("BOLI_BITCOIN_WSL") {
            let dir = format!("/tmp/boli-solver-regtest-{}-{n}", std::process::id());
            return Some(Node { prefix: vec!["wsl".into(), "-d".into(), std::env::var("BOLI_WSL_DISTRO").unwrap_or("Ubuntu".into()), "--".into(), wsl], datadir: dir, port, child: Default::default() });
        }
        let d = std::env::var("BOLI_BITCOIN_DIR").ok()?;
        let dir = std::env::temp_dir().join(format!("boli-solver-regtest-{}-{n}", std::process::id()));
        Some(Node { prefix: vec![format!("{d}/bitcoind")], datadir: dir.to_string_lossy().into(), port, child: Default::default() })
    }
    fn run(&self, bin: &str, extra: &[&str]) -> Result<String, String> { self.run_in(bin, extra, None) }
    fn run_in(&self, bin: &str, extra: &[&str], stdin: Option<&str>) -> Result<String, String> {
        let mut parts = self.prefix.clone();
        let last = parts.pop().unwrap();
        parts.push(format!("{}/{}", std::path::Path::new(&last).parent().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default(), bin));
        let mut c = Command::new(&parts[0]);
        c.args(&parts[1..]);
        c.args(["-regtest", &format!("-datadir={}", self.datadir), &format!("-rpcport={}", self.port), "-rpcuser=t", "-rpcpassword=t"]);
        c.args(extra);
        use std::io::Write;
        c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        let mut ch = c.spawn().map_err(|e| e.to_string())?;
        { let mut i = ch.stdin.take().unwrap(); if let Some(t) = stdin { let _ = i.write_all(t.as_bytes()); } }
        let o = ch.wait_with_output().map_err(|e| e.to_string())?;
        if !o.status.success() { return Err(String::from_utf8_lossy(&o.stderr).trim().to_string() + &String::from_utf8_lossy(&o.stdout)); }
        Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
    }
    fn start(&self) {
        if self.prefix[0] == "wsl" { Command::new("wsl").args(["-d", "Ubuntu", "--", "mkdir", "-p", &self.datadir]).status().unwrap(); } else { std::fs::create_dir_all(&self.datadir).unwrap(); }
        let mut parts = self.prefix.clone();
        let mut c = Command::new(parts.remove(0));
        c.args(parts);
        c.args(["-regtest", &format!("-datadir={}", self.datadir), &format!("-rpcport={}", self.port), "-rpcuser=t", "-rpcpassword=t", "-listen=0", "-fallbackfee=0.0002", "-printtoconsole=0"]);
        c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        *self.child.borrow_mut() = Some(c.spawn().expect("start bitcoind"));
    }
    fn cli(&self, args: &[&str]) -> Value {
        let mut a = vec!["-rpcwait"]; a.extend(args);
        let out = self.run("bitcoin-cli", &a).unwrap_or_else(|e| panic!("bitcoin-cli {args:?}: {e}"));
        serde_json::from_str(&out).unwrap_or(Value::String(out))
    }
    /// testmempoolaccept for raw tx hex values (the JSON goes through stdin: quotes do not survive `wsl` arguments).
    fn accept(&self, hexes: &[&str]) -> Value {
        let out = self.run_in("bitcoin-cli", &["-rpcwait", "-stdin", "testmempoolaccept"], Some(&(json!(hexes).to_string() + "
"))).unwrap_or_else(|e| panic!("testmempoolaccept: {e}"));
        serde_json::from_str(&out).unwrap()
    }
    fn stop(&self) { let _ = self.run("bitcoin-cli", &["stop"]); if let Some(mut c) = self.child.borrow_mut().take() { let _ = c.wait(); } }
}

fn flip_output_value(tx_hex: &str, delta: i64) -> String {
    // single-input segwit tx: version(4) 0001 | 01 | outpoint(36) | 00 | seq(4) | nout | value(8)...
    let mut b = hex::decode(tx_hex).unwrap();
    let off = 4 + 2 + 1 + 36 + 1 + 4 + 1;
    let v = u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
    b[off..off + 8].copy_from_slice(&((v as i64 + delta) as u64).to_le_bytes());
    hex::encode(b)
}

fn run_level(level: &str, seed: u64) { run_level_on(level, seed, false) }

/// The same on the CPU (8 threads) or, with the `gpu` feature, on the first OpenCL GPU.
fn run_level_on(level: &str, seed: u64, gpu: bool) {
    let Some(node) = Node::find() else { eprintln!("SKIPPED: set BOLI_BITCOIN_DIR or BOLI_BITCOIN_WSL"); return; };
    node.start();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        node.cli(&["createwallet", "w"]);
        let addr = node.cli(&["-rpcwallet=w", "getnewaddress"]).as_str().unwrap().to_string();
        node.cli(&["generatetoaddress", "101", &addr]);

        let p = Params::level(level).unwrap();
        let keys = Keys::generate(&p, Some(seed));
        let script = boli_solver::script::build(&p, &keys.commitments(), &keys.ordinary_pubkey());
        let script_hex = hex::encode(&script.bytes);
        let vault = node.cli(&["decodescript", &script_hex]);
        let vault_addr = vault["segwit"]["address"].as_str().unwrap().to_string();
        let value_sats = 1_000_000u64;
        let fund = node.cli(&["-rpcwallet=w", "sendtoaddress", &vault_addr, "0.01"]).as_str().unwrap().to_string();
        node.cli(&["generatetoaddress", "1", &addr]);
        let ftx = node.cli(&["-rpcwallet=w", "gettransaction", &fund, "true", "true"]);
        let vout = ftx["decoded"]["vout"].as_array().unwrap().iter().find(|o| o["scriptPubKey"]["hex"] == vault["segwit"]["hex"]).unwrap()["n"].as_u64().unwrap() as u32;
        let dest = node.cli(&["-rpcwallet=w", "getnewaddress"]).as_str().unwrap().to_string();
        let dest_spk = node.cli(&["-rpcwallet=w", "getaddressinfo", &dest])["scriptPubKey"].as_str().unwrap().to_string();
        let fee = 3000u64;
        let t = Template { version: 2, txid: fund.clone(), vout, value_sats, outputs: vec![(hex::decode(dest_spk).unwrap(), value_sats - fee)] };
        let job = Job::new(p, keys, &t).unwrap();
        let options = Options { threads: 8, seed, ..Options::default() };
        #[cfg(feature = "gpu")]
        let s = if gpu {
            let pause_ms = std::env::var("BOLI_GPU_PAUSE_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
            boli_solver::gpu::solve_gpu(&job, &options, &boli_solver::gpu::GpuOptions { device: 0, batch_log2: 26, pause_ms }, &AtomicBool::new(false), &|_| {}).expect("gpu solver")
        } else { solve(&job, &options, &AtomicBool::new(false), &|_| {}).expect("solver") };
        #[cfg(not(feature = "gpu"))]
        let s = { assert!(!gpu, "built without the gpu feature"); solve(&job, &options, &AtomicBool::new(false), &|_| {}).expect("solver") };
        eprintln!("{level}: backend {}", if gpu { "gpu" } else { "cpu, 8 threads" });
        eprintln!("{level}: solved in {:?} after {} trials; tx {} bytes", s.elapsed, s.trials, s.tx_hex.len() / 2);

        let ok = node.accept(&[&s.tx_hex]);
        assert_eq!(ok[0]["allowed"], true, "consensus/policy: {ok}");
        eprintln!("testmempoolaccept: {}", ok[0]);

        // negative tests, each with a witness that was valid for the original
        let less = flip_output_value(&s.tx_hex, -1);
        let r = node.accept(&[&less]);
        assert_eq!(r[0]["allowed"], false, "payment reduced by one satoshi must be rejected");
        eprintln!("output value -1 sat: rejected: {}", r[0]["reject-reason"]);
        let mut w = s.stack.clone();
        let k = w.len() - 5; // an A public key of position 1 region
        w[k][5] ^= 1;
        let tampered = tx_hex(&job.core, s.sequence, s.locktime, &w);
        let r = node.accept(&[&tampered]);
        assert_eq!(r[0]["allowed"], false, "tampered witness must be rejected");
        eprintln!("tampered witness: rejected: {}", r[0]["reject-reason"]);
        let tampered_lt = tx_hex(&job.core, s.sequence, s.locktime + 1, &s.stack);
        let r = node.accept(&[&tampered_lt]);
        assert_eq!(r[0]["allowed"], false, "changed nonce must be rejected");
        eprintln!("changed nLockTime: rejected: {}", r[0]["reject-reason"]);

        let txid = node.cli(&["sendrawtransaction", &s.tx_hex]).as_str().unwrap().to_string();
        let blocks = node.cli(&["generatetoaddress", "1", &addr]);
        let blk = node.cli(&["getblock", blocks[0].as_str().unwrap()]);
        assert!(blk["tx"].as_array().unwrap().iter().any(|x| x == &Value::String(txid.clone())), "mined");
        eprintln!("mined {txid} in block {}", blocks[0]);
        let info = node.cli(&["getrawtransaction", &txid, "true", blocks[0].as_str().unwrap()]);
        eprintln!("vsize {} weight {}", info["vsize"], info["weight"]);
    }));
    node.stop();
    if let Err(e) = result { std::panic::resume_unwind(e); }
}

#[test]
fn regtest_accepts_debug_64_spend() { run_level("debug-64", 21); }
#[test]
fn regtest_accepts_80_bit_spend() { run_level("segwit-80", 22); }

// GPU runs (cargo test --release --features gpu --test regtest -- --ignored --nocapture <name>). The 88 and 91-bit
// searches take minutes to hours, so they run only when asked for.
#[cfg(feature = "gpu")]
#[test]
fn regtest_accepts_debug_64_spend_gpu() { run_level_on("debug-64", 31, true); }
#[cfg(feature = "gpu")]
#[test]
#[ignore]
fn regtest_accepts_80_bit_spend_gpu() { run_level_on("segwit-80", 32, true); }
#[cfg(feature = "gpu")]
#[test]
#[ignore]
fn regtest_accepts_88_bit_spend_gpu() { run_level_on("segwit-88", 33, true); }
#[cfg(feature = "gpu")]
#[test]
#[ignore]
fn regtest_accepts_91_bit_spend_gpu() { run_level_on("segwit-91", 34, true); }
