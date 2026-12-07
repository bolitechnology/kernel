// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! Command line for the solver. Results are JSON on stdout, progress is JSON lines on stderr, and a line "cancel" on stdin
//! stops a running search.

use boli_solver::keys::{KeyFile, Keys};
use boli_solver::params::Params;
use boli_solver::script;
use boli_solver::search::*;
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::json;
use std::io::BufRead;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Parser)]
#[command(name = "boli-solver", version, about = "Clean-room solver for the P2WSH introspection-signature lock (experimental, regtest only)")]
struct Cli { #[command(subcommand)] cmd: Cmd }

#[derive(Subcommand)]
enum Cmd {
    /// Generate the vault's secret scalars and ordinary key. The output file is secret until the vault is spent.
    Keygen { #[arg(long)] level: String, #[arg(long)] out: String, #[arg(long)] seed: Option<u64> },
    /// Print the witness script and its P2WSH scriptPubKey for a key file.
    Address { #[arg(long)] keys: String },
    /// Solve a spend request (JSON file) and print the witness.
    Solve {
        #[arg(long)] keys: String, #[arg(long)] request: String,
        #[arg(long, default_value_t = 1)] threads: usize, #[arg(long, default_value_t = 0)] seed: u64,
        #[arg(long)] no_midstate: bool, #[arg(long)] no_sorted: bool, #[arg(long)] eager: bool,
        #[arg(long, default_value_t = 0)] max_trials: u64, #[arg(long)] quiet: bool,
        /// Search on an OpenCL GPU (needs a build with `--features gpu`); `--threads` and the variant switches do not apply.
        #[arg(long)] gpu: bool, #[arg(long, default_value_t = 0)] gpu_device: usize, #[arg(long, default_value_t = 26)] gpu_batch_log2: u32, #[arg(long, default_value_t = 0)] gpu_pause_ms: u64,
    },
    /// Run many solves on fresh keys and report trials and times per run (for the benchmark).
    Distribution {
        #[arg(long)] level: String, #[arg(long, default_value_t = 30)] runs: u32, #[arg(long, default_value_t = 1)] threads: usize,
        #[arg(long, default_value_t = 1)] seed: u64,
        #[arg(long)] gpu: bool, #[arg(long, default_value_t = 0)] gpu_device: usize, #[arg(long, default_value_t = 26)] gpu_batch_log2: u32, #[arg(long, default_value_t = 0)] gpu_pause_ms: u64,
    },
    /// Measure the trial rate over a fixed number of trials with one optimisation variant.
    Rate {
        #[arg(long)] level: String, #[arg(long, default_value_t = 1 << 22)] trials: u64, #[arg(long, default_value_t = 1)] threads: usize,
        #[arg(long)] no_midstate: bool, #[arg(long)] no_sorted: bool, #[arg(long)] eager: bool,
        #[arg(long)] gpu: bool, #[arg(long, default_value_t = 0)] gpu_device: usize, #[arg(long, default_value_t = 26)] gpu_batch_log2: u32, #[arg(long, default_value_t = 0)] gpu_pause_ms: u64,
    },
    /// List the OpenCL GPU devices `--gpu-device` can name.
    Devices,
    /// Print the layout figures (script size, counted operations, forgery target, expected trials).
    Info { #[arg(long)] level: String },
}

#[derive(Deserialize)]
struct ReqIn { txid: String, vout: u32, value_sats: u64 }
#[derive(Deserialize)]
struct ReqOut { script_pub_key: String, value_sats: u64 }
#[derive(Deserialize)]
struct Request { inputs: Vec<ReqIn>, outputs: Vec<ReqOut>, #[allow(dead_code)] fee_sats: Option<u64>, bit_level: String }

fn load_keys(path: &str) -> Result<(Params, Keys), String> {
    let f: KeyFile = serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?).map_err(|e| e.to_string())?;
    let p = Params::level(&f.level).ok_or(format!("unknown level {}", f.level))?;
    Ok((p, Keys::from_file(&f)?))
}

fn template_of(r: &Request) -> Result<Template, String> {
    if r.inputs.len() != 1 { return Err("the lock guards one input: the template must have exactly one input".into()); }
    let i = &r.inputs[0];
    let outputs = r.outputs.iter().map(|o| Ok((hex::decode(&o.script_pub_key).map_err(|e| e.to_string())?, o.value_sats))).collect::<Result<Vec<_>, String>>()?;
    Ok(Template { version: 2, txid: i.txid.clone(), vout: i.vout, value_sats: i.value_sats, outputs })
}

fn dummy_template() -> Template { Template { version: 2, txid: "00".repeat(32), vout: 0, value_sats: 100_000, outputs: vec![(vec![0x00, 0x14].into_iter().chain([1u8; 20]).collect(), 99_000)] } }

/// Which backend runs the search.
#[cfg_attr(not(feature = "gpu"), allow(dead_code))]
struct Gpu { on: bool, device: usize, batch_log2: u32, pause_ms: u64 }
impl Gpu {
    #[cfg(feature = "gpu")]
    fn solve(&self, job: &Job, o: &Options, cancel: &AtomicBool, progress: &(dyn Fn(Progress) + Sync)) -> Result<Solved, SolveError> {
        if !self.on { return solve(job, o, cancel, progress); }
        boli_solver::gpu::solve_gpu(job, o, &boli_solver::gpu::GpuOptions { device: self.device, batch_log2: self.batch_log2, pause_ms: self.pause_ms }, cancel, progress)
    }
    #[cfg(not(feature = "gpu"))]
    fn solve(&self, job: &Job, o: &Options, cancel: &AtomicBool, progress: &(dyn Fn(Progress) + Sync)) -> Result<Solved, SolveError> {
        if self.on { return Err(SolveError::Invalid("this binary was built without the gpu feature (cargo build --release --features gpu)".into())); }
        solve(job, o, cancel, progress)
    }
    /// Device name for the result, or None on the CPU.
    fn name(&self) -> Option<String> {
        if !self.on { return None; }
        #[cfg(feature = "gpu")]
        { return boli_solver::gpu::devices().ok().and_then(|d| d.get(self.device).cloned()); }
        #[cfg(not(feature = "gpu"))]
        { None }
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) { println!("{}", json!({ "ok": false, "reason": e })); std::process::exit(1); }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Keygen { level, out, seed } => {
            let p = Params::level(&level).ok_or("unknown level")?;
            let k = Keys::generate(&p, seed);
            std::fs::write(&out, serde_json::to_string_pretty(&k.to_file(&level)).unwrap()).map_err(|e| e.to_string())?;
            println!("{}", json!({ "ok": true, "keys": out, "level": level }));
        }
        Cmd::Address { keys } => {
            let (p, k) = load_keys(&keys)?;
            let s = script::build(&p, &k.commitments(), &k.ordinary_pubkey());
            let h = boli_solver::sighash::sha256(&s.bytes);
            println!("{}", json!({ "ok": true, "level": p.name, "witness_script": hex::encode(&s.bytes), "script_pub_key": format!("0020{}", hex::encode(h)), "script_bytes": s.bytes.len(), "counted_ops": script::count_ops(&s.bytes) }));
        }
        Cmd::Solve { keys, request, threads, seed, no_midstate, no_sorted, eager, max_trials, quiet, gpu, gpu_device, gpu_batch_log2, gpu_pause_ms } => {
            let gpu = Gpu { on: gpu, device: gpu_device, batch_log2: gpu_batch_log2, pause_ms: gpu_pause_ms };
            let (p0, k) = load_keys(&keys)?;
            let req: Request = serde_json::from_str(&std::fs::read_to_string(&request).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            let want = Params::level(&req.bit_level).ok_or(format!("unknown bit level {}", req.bit_level))?;
            if want.name != p0.name { return Err(format!("key file is for {}, request asks for {}", p0.name, want.name)); }
            let job = Job::new(p0, k, &template_of(&req)?).map_err(|e| e.to_string())?;
            let cancel = AtomicBool::new(false);
            std::thread::scope(|sc| {
                sc.spawn(|| { for l in std::io::stdin().lock().lines() { if l.map_or(false, |l| l.trim() == "cancel") { cancel.store(true, Ordering::Relaxed); break; } } });
                let o = Options { threads, seed, midstate: !no_midstate, sorted: !no_sorted, lazy: !eager, max_trials };
                let res = gpu.solve(&job, &o, &cancel, &|pr| { if !quiet { eprintln!("{}", json!({ "progress": { "trials": pr.trials, "elapsed_ms": pr.elapsed.as_millis() as u64, "rate": pr.rate } })); } });
                match res {
                    Ok(s) => println!("{}", json!({
                        "ok": true, "witness": { "stack": s.stack.iter().map(hex::encode).collect::<Vec<_>>() },
                        "bit_level": job.params.name, "solver_ms": s.elapsed.as_millis() as u64, "trials": s.trials,
                        "tx": { "version": 2, "sequence": s.sequence, "locktime": s.locktime }, "tx_hex": s.tx_hex,
                        "solver": match gpu.name() {
                            Some(d) => format!("boli-solver {} (clean-room, from the PQSB paper; OpenCL GPU: {d})", env!("CARGO_PKG_VERSION")),
                            None => concat!("boli-solver ", env!("CARGO_PKG_VERSION"), " (clean-room, from the PQSB paper)").to_string(),
                        },
                    })),
                    Err(e) => println!("{}", json!({ "ok": false, "reason": e.to_string() })),
                }
                std::process::exit(0); // the stdin reader may still be blocked
            });
        }
        Cmd::Distribution { level, runs, threads, seed, gpu, gpu_device, gpu_batch_log2, gpu_pause_ms } => {
            let gpu = Gpu { on: gpu, device: gpu_device, batch_log2: gpu_batch_log2, pause_ms: gpu_pause_ms };
            let p = Params::level(&level).ok_or("unknown level")?;
            let mut rows = vec![];
            for i in 0..runs {
                let k = Keys::generate(&p, Some(seed * 1_000_003 + i as u64));
                let job = Job::new(p.clone(), k, &dummy_template()).map_err(|e| e.to_string())?;
                let o = Options { threads, seed: seed * 7919 + i as u64, ..Options::default() };
                let s = gpu.solve(&job, &o, &AtomicBool::new(false), &|_| {}).map_err(|e| e.to_string())?;
                println!("{}", json!({ "run": i, "trials": s.trials, "log2_trials": (s.trials as f64).log2(), "seconds": s.elapsed.as_secs_f64(), "arrangements": s.assignment.arrangements }));
                rows.push((s.trials as f64, s.elapsed.as_secs_f64()));
            }
            let n = rows.len() as f64;
            let mean_t = rows.iter().map(|r| r.0).sum::<f64>() / n;
            let mut secs: Vec<f64> = rows.iter().map(|r| r.1).collect(); secs.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let mut tr: Vec<f64> = rows.iter().map(|r| r.0).collect(); tr.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!("{}", json!({ "summary": { "level": level, "runs": runs, "threads": threads, "gpu": gpu.name(), "mean_trials": mean_t, "median_trials": tr[tr.len() / 2],
                "mean_seconds": secs.iter().sum::<f64>() / n, "median_seconds": secs[secs.len() / 2], "min_seconds": secs[0], "max_seconds": secs[secs.len() - 1],
                "expected_trials_paper_f95": (p.log2_expected_trials(0.95)).exp2() } }));
        }
        Cmd::Rate { level, trials, threads, no_midstate, no_sorted, eager, gpu, gpu_device, gpu_batch_log2, gpu_pause_ms } => {
            let gpu = Gpu { on: gpu, device: gpu_device, batch_log2: gpu_batch_log2, pause_ms: gpu_pause_ms };
            let p = Params::level(&level).ok_or("unknown level")?;
            // 'segwit-91' keys would be the same cost per trial; any level works for the rate.
            let k = Keys::generate(&p, Some(42));
            let job = Job::new(p, k, &dummy_template()).map_err(|e| e.to_string())?;
            let o = Options { threads, seed: 1, midstate: !no_midstate, sorted: !no_sorted, lazy: !eager, max_trials: trials };
            let t = std::time::Instant::now();
            let r = gpu.solve(&job, &o, &AtomicBool::new(false), &|_| {});
            let (n, solved) = match &r { Ok(s) => (s.trials, true), Err(SolveError::Exhausted { trials }) => (*trials, false), Err(e) => return Err(e.to_string()) };
            let secs = t.elapsed().as_secs_f64();
            println!("{}", json!({ "level": job.params.name, "threads": threads, "gpu": gpu.name(), "gpu_batch_log2": if gpu.on { Some(gpu_batch_log2) } else { None }, "midstate": !no_midstate, "sorted": !no_sorted, "lazy": !eager,
                "soft_sha": cfg!(feature = "soft-sha"), "trials": n, "seconds": secs, "trials_per_second": n as f64 / secs, "stopped_early_on_a_solution": solved }));
        }
        Cmd::Devices => {
            #[cfg(feature = "gpu")]
            println!("{}", json!({ "ok": true, "devices": boli_solver::gpu::devices()? }));
            #[cfg(not(feature = "gpu"))]
            return Err("this binary was built without the gpu feature".into());
        }
        Cmd::Info { level } => {
            let p = Params::level(&level).ok_or("unknown level")?;
            let k = Keys::generate(&p, Some(1));
            let s = script::build(&p, &k.commitments(), &k.ordinary_pubkey());
            println!("{}", json!({ "level": p.name, "h": p.h, "n": p.n, "c": p.c, "mu": p.mu, "d": p.d, "script_bytes": s.bytes.len(), "counted_ops": script::count_ops(&s.bytes),
                "forgery_bits_first_term": -p.log2_forgery_first_term(), "paper_bits": p.paper_bits, "log2_expected_trials_f95": p.log2_expected_trials(0.95), "paper_log2_trials": p.paper_log2_trials,
                "log2_w": p.log2_w(), "witness_items": 5 * p.h + p.c + 2 }));
        }
    }
    Ok(())
}
