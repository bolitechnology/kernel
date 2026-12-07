// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! The nonce search and the public library API (request in, witness out, progress, cancel).
//!
//! Trial structure (paper Sections 5.2.6 and 8.1, which varied locktime and sequence): a trial is one (nSequence, nLockTime)
//! pair. Per trial the first two digests z_0 and z_1 decide almost everything: position 1 is the narrowest window (2^-24.7
//! per trial over all committed scalars), so the other digests are computed only for those rare hits.

use crate::keys::Keys;
use crate::params::Params;
use crate::predicate::{challenge, evaluate, Assignment, Table};
use crate::script::{self, Script};
use crate::sighash::{self, Prepared, SpendCore};
use crate::u256::{self, U};
use crate::witness;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// nLockTime values used: 500,000,000 (the time-based range) up to 2^30 values above. All are in the past for any chain
/// whose median time is later than about 1.57e9 (2019), so the transaction is final whatever the nSequence.
pub const LOCKTIME_BASE: u32 = 500_000_000;
pub const LOCKTIME_SPAN_LOG2: u32 = 30;
/// nSequence values used: bit 31 set (relative lock time disabled, BIP68) and not final, 2^31 values.
pub const SEQUENCE_BASE: u32 = 0x8000_0000;
pub const CHUNK_LOG2: u32 = 16;

#[derive(Clone, Debug)]
pub struct Options {
    pub threads: usize,
    /// Starts the nonce walk at a point derived from this seed (same seed, same walk).
    pub seed: u64,
    /// Reuse SHA-256 midstates (otherwise every block of the preimage is compressed for every trial).
    pub midstate: bool,
    /// Binary search in the sorted table (otherwise a linear scan of all 2N entries).
    pub sorted: bool,
    /// Compute only z_0 and z_1 per trial (otherwise all h+1 digests per trial).
    pub lazy: bool,
    /// Stop after this many trials without a result (0 = no limit).
    pub max_trials: u64,
}
impl Default for Options {
    fn default() -> Self { Options { threads: 1, seed: 0, midstate: true, sorted: true, lazy: true, max_trials: 0 } }
}

#[derive(Clone, Debug)]
pub struct Template {
    pub version: u32,
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub outputs: Vec<(Vec<u8>, u64)>,
}
impl Template {
    pub fn core(&self) -> Result<SpendCore, String> {
        let mut txid_wire: [u8; 32] = hex::decode(&self.txid).map_err(|e| e.to_string())?.try_into().map_err(|_| "txid must be 32 bytes")?;
        txid_wire.reverse();
        Ok(SpendCore { version: self.version, txid_wire, vout: self.vout, value_sats: self.value_sats, outputs: self.outputs.clone() })
    }
}

#[derive(Clone, Debug)]
pub struct Progress { pub trials: u64, pub elapsed: Duration, pub rate: f64 }

#[derive(Debug)]
pub struct Solved {
    pub stack: Vec<Vec<u8>>,
    pub sequence: u32,
    pub locktime: u32,
    pub trials: u64,
    pub elapsed: Duration,
    pub assignment: Assignment,
    pub tx_hex: String,
}

#[derive(Debug)]
pub enum SolveError { Cancelled { trials: u64 }, Exhausted { trials: u64 }, Invalid(String) }
impl std::fmt::Display for SolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { SolveError::Cancelled { trials } => write!(f, "cancelled after {trials} trials"), SolveError::Exhausted { trials } => write!(f, "no solution within {trials} trials"), SolveError::Invalid(s) => write!(f, "{s}") }
    }
}

/// Everything fixed for a vault and a spend template.
pub struct Job {
    pub params: Params,
    pub keys: Keys,
    pub script: Script,
    pub table: Table,
    pub core: SpendCore,
}
impl Job {
    pub fn new(params: Params, keys: Keys, template: &Template) -> Result<Job, SolveError> {
        if keys.scalars.len() != params.n { return Err(SolveError::Invalid(format!("key file has {} scalars, level {} needs {}", keys.scalars.len(), params.name, params.n))); }
        let script = script::build(&params, &keys.commitments(), &keys.ordinary_pubkey());
        let table = Table::new(&params, &keys.scalars);
        let core = template.core().map_err(SolveError::Invalid)?;
        Ok(Job { params, keys, script, table, core })
    }
    /// Digests z_0..z_h for one nonce, by the plain reference computation.
    pub fn digests(&self, sequence: u32, locktime: u32) -> Vec<[u8; 32]> {
        (0..=self.params.h).map(|l| self.core.digest(self.script.script_code(l), sequence, locktime)).collect()
    }
    pub fn prepared(&self, sequence: u32, contexts: usize) -> Vec<Prepared> {
        (0..contexts).map(|l| Prepared::new(&self.core.prefix(self.script.script_code(l), sequence))).collect()
    }
}

/// First trial of the walk for a seed (a multiple of the chunk size), so that runs with different seeds cover different nonces.
pub fn walk_start(seed: u64) -> u64 { (seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - 40)) << CHUNK_LOG2 }

/// Reference for the GPU kernel: the walk's trials in [n0, n0 + len) whose first two digests hit the position-1 window,
/// by the CPU path one trial at a time.
pub fn first_hits_cpu(job: &Job, n0: u64, len: u64) -> Vec<u64> {
    let mut out = vec![];
    let mut prep: Option<(u32, Vec<Prepared>)> = None;
    for n in n0..n0 + len {
        let (seq, lt) = nonce_of(n);
        if prep.as_ref().map_or(true, |p| p.0 != seq) { prep = Some((seq, job.prepared(seq, 2))); }
        let p = &prep.as_ref().unwrap().1;
        let d = challenge(&u256::from_words(&p[0].hash_words(lt)), &u256::from_words(&p[1].hash_words(lt)));
        if job.table.hit(&d, 0) { out.push(n); }
    }
    out
}

struct Found { sequence: u32, locktime: u32, trials_before: u64 }

/// The n-th nonce of the walk: nLockTime takes the low 30 bits, nSequence the next 31.
pub fn nonce_of(n: u64) -> (u32, u32) {
    let span = 1u64 << LOCKTIME_SPAN_LOG2;
    (SEQUENCE_BASE + ((n >> LOCKTIME_SPAN_LOG2) as u32 & 0x7fff_ffff), LOCKTIME_BASE + (n & (span - 1)) as u32)
}

fn scan_chunk(job: &Job, o: &Options, base: u64, stop: &AtomicBool, done: &mut u64) -> Option<(u32, u32, u64)> {
    let (seq, lt0) = nonce_of(base);
    let ctxs = if o.lazy { 2 } else { job.params.h + 1 };
    let prep = job.prepared(seq, ctxs);
    let n = 1u64 << CHUNK_LOG2;
    for i in 0..n {
        let lt = lt0 + i as u32;
        if i & 1023 == 0 && stop.load(Ordering::Relaxed) { return None; }
        *done += 1;
        let hash = |k: usize| -> U {
            let w = if o.midstate { prep[k].hash_words(lt) } else { prep[k].hash_words_full(lt) };
            u256::from_words(&w)
        };
        let z0 = hash(0);
        let z1 = hash(1);
        let d = challenge(&z0, &z1);
        let first = if o.sorted { job.table.hit(&d, 0) } else { job.table.hit_linear(&d, 0) };
        if !o.lazy {
            // Eager variant: all the other digests are computed for every trial whatever the first test said.
            let z: Vec<U> = (0..ctxs).map(|k| if k < 2 { if k == 0 { z0 } else { z1 } } else { hash(k) }).collect();
            if first && evaluate(&job.params, &job.table, &z).is_some() { return Some((seq, lt, *done)); }
            continue;
        }
        if first && verify_candidate(job, seq, lt).is_some() { return Some((seq, lt, *done)); }
    }
    None
}

/// Slow path for a first-position hit: all ten digests, full evaluation.
pub fn verify_candidate(job: &Job, seq: u32, lt: u32) -> Option<Assignment> {
    let digests = job.digests(seq, lt);
    let z: Vec<U> = digests.iter().map(|d| u256::reduce(&u256::from_be_bytes(d))).collect();
    evaluate(&job.params, &job.table, &z)
}

/// Runs the search. `progress` is called about every 250 ms; `cancel` is checked continuously.
pub fn solve(job: &Job, o: &Options, cancel: &AtomicBool, progress: &(dyn Fn(Progress) + Sync)) -> Result<Solved, SolveError> {
    let start = Instant::now();
    let threads = o.threads.max(1);
    let stop = AtomicBool::new(false);
    let next = AtomicU64::new(0);
    let total = AtomicU64::new(0);
    let found: Mutex<Option<Found>> = Mutex::new(None);
    let start_chunk = walk_start(o.seed) >> CHUNK_LOG2;
    let max_chunks = if o.max_trials == 0 { u64::MAX } else { (o.max_trials >> CHUNK_LOG2).max(1) };
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| {
                let mut local = 0u64;
                loop {
                    if stop.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed) { break; }
                    let c = next.fetch_add(1, Ordering::Relaxed);
                    if c >= max_chunks { break; }
                    let base = (start_chunk + c) << CHUNK_LOG2;
                    let before = local;
                    let r = scan_chunk(job, o, base, &stop, &mut local);
                    total.fetch_add(local - before, Ordering::Relaxed);
                    if let Some((seq, lt, _)) = r {
                        let mut g = found.lock().unwrap();
                        if g.is_none() { *g = Some(Found { sequence: seq, locktime: lt, trials_before: total.load(Ordering::Relaxed) }); }
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            });
        }
        // Progress reporter on this thread until the workers finish.
        loop {
            std::thread::sleep(Duration::from_millis(1));
            if stop.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed) || next.load(Ordering::Relaxed) >= max_chunks.saturating_add(threads as u64) { break; }
            static LAST: Mutex<Option<Instant>> = Mutex::new(None);
            let mut l = LAST.lock().unwrap();
            if l.map_or(true, |t| t.elapsed() >= Duration::from_millis(250)) {
                *l = Some(Instant::now());
                let t = total.load(Ordering::Relaxed);
                progress(Progress { trials: t, elapsed: start.elapsed(), rate: t as f64 / start.elapsed().as_secs_f64() });
            }
        }
    });
    let trials = total.load(Ordering::Relaxed);
    let elapsed = start.elapsed();
    let f = found.into_inner().unwrap();
    let Some(f) = f else {
        return Err(if cancel.load(Ordering::Relaxed) { SolveError::Cancelled { trials } } else { SolveError::Exhausted { trials } });
    };
    let _ = f.trials_before;
    finish(job, f.sequence, f.locktime, trials, elapsed)
}

/// Builds and checks the witness for a found nonce.
pub fn finish(job: &Job, sequence: u32, locktime: u32, trials: u64, elapsed: Duration) -> Result<Solved, SolveError> {
    let digests = job.digests(sequence, locktime);
    let z: Vec<U> = digests.iter().map(|d| u256::reduce(&u256::from_be_bytes(d))).collect();
    let a = evaluate(&job.params, &job.table, &z).ok_or_else(|| SolveError::Invalid("found nonce failed re-evaluation".into()))?;
    let w = witness::build(&job.params, &job.keys, &job.script, &a, &digests).map_err(SolveError::Invalid)?;
    witness::verify_relations(&job.params, &w, &digests).map_err(SolveError::Invalid)?;
    let tx_hex = tx_hex(&job.core, sequence, locktime, &w.stack);
    Ok(Solved { stack: w.stack, sequence, locktime, trials, elapsed, assignment: a, tx_hex })
}

/// Segwit serialization of the spend.
pub fn tx_hex(core: &SpendCore, sequence: u32, locktime: u32, stack: &[Vec<u8>]) -> String {
    let mut b = vec![];
    b.extend(core.version.to_le_bytes());
    b.extend([0, 1, 1]);
    b.extend(core.txid_wire);
    b.extend(core.vout.to_le_bytes());
    b.push(0);
    b.extend(sequence.to_le_bytes());
    b.extend(sighash::varint(core.outputs.len()));
    for (spk, v) in &core.outputs { b.extend(v.to_le_bytes()); b.extend(sighash::varint(spk.len())); b.extend(spk); }
    b.extend(sighash::varint(stack.len()));
    for it in stack { b.extend(sighash::varint(it.len())); b.extend(it); }
    b.extend(locktime.to_le_bytes());
    hex::encode(b)
}
