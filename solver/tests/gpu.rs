// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! The GPU kernel against the CPU path. Needs the `gpu` feature and an OpenCL GPU device; without a device the tests
//! say so and pass (set BOLI_GPU_REQUIRED=1 to make a missing device a failure).
#![cfg(feature = "gpu")]
use boli_solver::gpu::{devices, solve_gpu, GpuOptions, Scanner};
use boli_solver::keys::Keys;
use boli_solver::params::Params;
use boli_solver::search::*;
use std::sync::atomic::AtomicBool;

fn template() -> Template {
    Template { version: 2, txid: "11".repeat(32), vout: 1, value_sats: 100_000, outputs: vec![(hex::decode("0014").unwrap().into_iter().chain([7u8; 20]).collect(), 99_000)] }
}
fn job(level: &str, seed: u64) -> Job {
    let p = Params::level(level).unwrap();
    Job::new(p.clone(), Keys::generate(&p, Some(seed)), &template()).unwrap()
}
fn have_gpu() -> bool {
    match devices() {
        Ok(d) if !d.is_empty() => { eprintln!("OpenCL GPU devices: {d:?}"); true }
        other => {
            if std::env::var("BOLI_GPU_REQUIRED").is_ok() { panic!("no OpenCL GPU device: {other:?}"); }
            eprintln!("SKIPPED: no OpenCL GPU device ({other:?})");
            false
        }
    }
}

/// Same position-1 hits as the CPU path over fixed trial ranges, at every level's message layout.
fn same_hits(level: &str, key_seed: u64, n0: u64, len: u64, at_least: usize) {
    let j = job(level, key_seed);
    let mut sc = Scanner::new(&j, 0).expect("scanner");
    let cpu = first_hits_cpu(&j, n0, len);
    let (gpu, reported) = sc.first_hits(n0, len).expect("gpu scan");
    eprintln!("{level}: {len} trials from {n0}: cpu hits {}, gpu hits {}, device reported {reported}", cpu.len(), gpu.len());
    assert_eq!(cpu, gpu, "{level}: GPU and CPU position-1 hits differ");
    assert!(cpu.len() >= at_least, "{level}: the range has too few hits ({}) to be a test", cpu.len());
    // The device's test is wide by a few units in 2^64 only: it must not report much more than the real hits.
    assert!(reported as usize <= cpu.len() + cpu.len() / 4 + 8, "{level}: device reported {reported} for {} hits", cpu.len());
}

#[test]
fn kernel_hits_equal_cpu_hits_debug_levels() {
    if !have_gpu() { return; }
    same_hits("debug-56", 31, walk_start(1), 1 << 14, 1000);
    same_hits("debug-64", 32, walk_start(2), 1 << 20, 500);
    same_hits("debug-72", 33, walk_start(3), 1 << 22, 10);
}

#[test]
fn kernel_hits_equal_cpu_hits_at_the_end_of_a_locktime_span() {
    if !have_gpu() { return; }
    let span = 1u64 << LOCKTIME_SPAN_LOG2;
    same_hits("debug-64", 34, 5 * span - (1 << 18), 1 << 18, 100); // the last values of one nSequence
    same_hits("debug-64", 34, 5 * span, 1 << 18, 100); // the first values of the next
}

#[test]
fn kernel_hits_equal_cpu_hits_paper_levels() {
    if !have_gpu() { return; }
    same_hits("segwit-80", 35, walk_start(4), 1 << 26, 1);
    // 88 and 91 bits: position-1 hits are about 2^-32.7 and 2^-40.2 per trial, so a CPU range has none. The layouts
    // (79 and 110 commitments) are covered by the hashes: the device must report nothing the CPU does not hit.
    same_hits("segwit-88", 36, walk_start(5), 1 << 22, 0);
    same_hits("segwit-91", 37, walk_start(6), 1 << 22, 0);
}

#[test]
fn more_reports_than_the_buffer_holds_are_split_not_lost() {
    if !have_gpu() { return; }
    same_hits("debug-56", 38, walk_start(7), 1 << 19, 100_000);
}

#[test]
fn gpu_and_cpu_solve_the_same_nonce() {
    if !have_gpu() { return; }
    for (level, seed) in [("debug-56", 41u64), ("debug-64", 42), ("debug-72", 43)] {
        let j = job(level, seed);
        let o = Options { threads: 1, seed, ..Options::default() };
        let c = solve(&j, &o, &AtomicBool::new(false), &|_| {}).expect("cpu");
        let g = solve_gpu(&j, &o, &GpuOptions { batch_log2: 20, ..GpuOptions::default() }, &AtomicBool::new(false), &|_| {}).expect("gpu");
        eprintln!("{level}: cpu trials {}, gpu trials {}", c.trials, g.trials);
        assert_eq!((c.sequence, c.locktime), (g.sequence, g.locktime), "{level}: different nonce");
        assert_eq!(c.trials, g.trials, "{level}: different trial count");
        assert_eq!(c.stack, g.stack);
        assert_eq!(c.tx_hex, g.tx_hex);
    }
}

#[test]
fn gpu_search_honours_max_trials_and_cancel() {
    if !have_gpu() { return; }
    let j = job("segwit-91", 44);
    let r = solve_gpu(&j, &Options { max_trials: 1 << 24, ..Options::default() }, &GpuOptions { batch_log2: 22, ..GpuOptions::default() }, &AtomicBool::new(false), &|_| {});
    assert!(matches!(r, Err(SolveError::Exhausted { trials }) if trials == 1 << 24), "{r:?}");
    let r = solve_gpu(&j, &Options::default(), &GpuOptions::default(), &AtomicBool::new(true), &|_| {});
    assert!(matches!(r, Err(SolveError::Cancelled { trials: 0 })), "{r:?}");
}
