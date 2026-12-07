# Benchmark

One machine, measured on 6 and 7 December 2026. Rates on other hardware will differ. All spends are on Bitcoin Core
regtest. The security levels are classical forgery bounds for a spend in flight.

## Hardware and build

| | |
|---|---|
| CPU | Intel Core i7-14700F, 20 cores (8 P-cores with 2 threads each, 12 E-cores), 28 logical processors; SHA extensions and AVX2 present |
| GPU | NVIDIA GeForce RTX 5070 Ti, 16 GB, the driver's OpenCL 3.0 platform |
| OS | Windows 11 Pro; the Bitcoin Core node ran in WSL2 Ubuntu on the same host |
| Toolchain | rustc 1.99.0, `cargo build --release` (`opt-level=3`, `lto=true`, `codegen-units=1`, no `target-cpu=native`); `sha2` 0.10.9, `secp256k1` 0.29; with `--features gpu`: `opencl3` 0.12.4 |
| Node | Bitcoin Core v32.1.0, regtest |
| Load | The machine ran other work during the measurements. All runs were at BelowNormal priority and pinned to the first N logical processors (one-thread rows: processor 0; 8-thread rows: processors 0 to 7, four P-cores; 16-thread row: all eight P-cores). The GPU was shared too. Rates are therefore conservative and noisy. |

## What a trial is

One trial is one `(nSequence, nLockTime)` pair. Per trial the solver computes the first two BIP143 digests, forms
`d = 2 (z1 - z0) mod q`, and tests it against the sorted table of the `2N` values `±s_j` with the exact-length window
of position 1. That is four SHA-256 compressions per trial: one tail block and one outer block per digest, with the
prefix midstate precomputed. A position-1 hit (about 2^-24.7 of trials at the 80-bit layout) triggers the full check
of all digests.

## CPU: optimisations, measured one at a time

Level `segwit-80`, one thread, 2,097,152 trials per run, three repetitions. Raw lines: `bench/results/rates.jsonl`;
script: `bench/run-rates.ps1`. Each row adds one change to the row above.

| Variant | Runs (M trials/s) | Median |
|---|---|---|
| A. portable SHA-256 (`--features soft-sha`), full preimage hashed per trial, linear scan over 2N entries, all 10 digests per trial | 0.03, 0.04, 0.08 | 0.04 |
| B. + hardware SHA-256 (SHA-NI through `sha2`) | 0.22, 0.11, 0.28 | 0.22 |
| C. + midstate reuse | 0.41, 0.59, 0.60 | 0.59 |
| D. + early exit (only z0 and z1 per trial) | 0.87, 0.99, 0.96 | 0.96 |
| E. + sorted lookup (binary search over ±s_j) | 4.40, 4.67, 4.41 | 4.41 |

Rows A to D are short runs and show orders of magnitude; E is the rate to quote.

Thread scaling, final variant, 2^21 trials per thread:

| Threads | Trials/s |
|---|---|
| 1 | 4.19 M |
| 2 (one core, both hyper-threads) | 6.26 M |
| 4 (2 cores) | 13.6 M |
| 8 (4 cores) | 27.8 M |
| 16 (8 P-cores) | 58.0 M |

## CPU: solve times

Expected trials come from the paper's formulas (Section 6.3) with f = 0.95; the code reproduces the paper's Table 1
(2^31.79, 2^39.79, 2^42.64) in `tests/core.rs`. Raw lines: `bench/results/distribution-*.jsonl`; script:
`bench/run-distribution.ps1`.

| Level | Runs | Threads | Expected trials | Mean trials | Median trials | Mean s | Median s | Min / max s |
|---|---|---|---|---|---|---|---|---|
| `debug-64` | 100, fresh keys each | 1 | 56,699 | 57,821 | 50,275 | 0.018 | 0.015 | 0.001 / 0.088 |
| `debug-72` | 30 | 1 | 14,515,014 | 12,046,226 | 10,000,504 | 3.36 | 3.32 | 0.17 / 15.3 |
| `segwit-80` | 5 | 8 | 3,715,843,660 | 1,765,333,839 | 1,579,382,353 | 82.5 | 71.2 | 5.6 / 184.3 |
| `segwit-80`, regtest spend | 1 | 8 | same | 7,046,874,134 | | 327.3 | | |

The `debug-64` mean is within 2% of the expectation over 100 runs. Solve time is roughly geometric (standard
deviation about equal to the mean), so the spread of the 80-bit runs, 5.6 s to 327 s, is what the distribution
predicts. The 8-thread rate during these runs was about 21.5 M trials/s.

At the measured 58.0 M trials/s on 16 threads the expected 80-bit search is 64 s. The same rate puts an 88-bit search
at about 4.4 hours and a 91-bit search at about 32 hours on the CPU; the GPU backend ran those.

## GPU

The kernel (`src/gpu_kernel.cl`) computes, per trial, the top 64 bits of the first two digests from midstates the
host prepares, and applies a slightly wide position-1 test: a bitmap on the top 16 bits, then a binary search. It
never misses a hit; every report is checked again exactly on the CPU, and the full check then runs as in the CPU
solver. Settings: 2^26 trials per dispatch; the regtest runs used a 2 ms pause between dispatches
(`BOLI_GPU_PAUSE_MS=2`) to share the card.

Correctness (`cargo test --release --features gpu --test gpu`, 6 tests): over fixed trial ranges at the debug levels
and at the three paper levels the kernel reports exactly the hits the CPU path finds, including at the end of a
locktime span; more reports than the buffer holds are split, not lost; the GPU search and the one-thread CPU search
find the same nonce for the same seed; the trial limit and cancel are honoured.

Rate (`boli-solver rate --gpu --trials 8589934592`, 2^33 trials per run):

| Level | Runs (seconds) | Trials/s |
|---|---|---|
| `segwit-88` | 4.474, 4.469, 4.479 | 1.92e9 each |
| `segwit-91` | 3.617 | 2.37e9 |

The 91-bit layout tests faster per trial because its table is larger and its window shorter.

Solves with a regtest spend (`cargo test --release --features gpu --test regtest -- --ignored --nocapture`, keys from
the seed in the test):

| Level | Expected trials | Trials | Seconds | Rate in the run | Transaction |
|---|---|---|---|---|---|
| `debug-64` | 56,699 | 112,371 | 0.16 | | `e04ea3da0ebb8b89811c7ac66616dd0c8f13ffeb7530f596baee87744d7bc525`, vsize 1061 |
| `segwit-88` | 2^39.79 (about 9.5e11) | 1,176,252,136,235 (2^40.10) | 648.7 | 1.81e9/s | `4729afc58f64e2cc0380eb9f501de94a7279d0dfbf5b3954eb9c3db5d192fbc9`, 3,991 bytes, vsize 1060, weight 4237 |
| `segwit-91` | 2^42.64 (about 6.9e12) | 418,077,308,198 (2^38.60) | 186.8 | 2.24e9/s | `1698ecaf37edcc875a7607467bb9a73a5a9a9c23c217311882435af68d642cf8`, 4,444 bytes, vsize 1173, weight 4690 |

The transaction ids are regtest ids from those runs; a rerun with the same seeds reproduces the spends on a fresh
chain.

Each is one draw from a roughly geometric distribution. The 88-bit run took 1.24 times the expected number of trials.
The 91-bit run was an early draw at 0.06 times the expected number, an outcome with a probability of about 6%; the
typical 91-bit time on this card is the projection, not 187 s. At 1.92e9 trials/s the expected 88-bit search is about
8 minutes, and at 2.37e9 trials/s the expected 91-bit search is about 48 minutes.

## Consensus and policy evidence

`tests/regtest.rs` funds the lock on regtest, solves, then asks Bitcoin Core v32.1.0:

- `testmempoolaccept`: allowed, at `debug-64`, 80, 88 and 91 bits. The 80-bit spend: vsize 1060, weight 4239.
- `sendrawtransaction` and one mined block: the transaction is in the block.
- Three changed variants of each valid spend are refused with `mempool-script-verify-flag-failed (Signature must be
  zero for failed CHECK(MULTI)SIG operation)`: the payment reduced by one satoshi, one changed byte in a witness
  public key, and a changed `nLockTime`.

Layout checks against the paper's text (unit tests): script 1,985 bytes and 201 counted operations for N=79, 2,629
bytes for N=110; stack depths equal to the formulas of Appendix C; W = 2^55.33 and 2^53.43; 50 witness items before
the script; about 95% of candidates with exactly mu = 120 arrangements.

## Reproduce

```sh
cargo build --release --locked
cargo build --release --locked --features soft-sha --target-dir target-soft
cargo build --release --locked --features gpu
cargo test --release --locked --features gpu --test gpu
target/release/boli-solver rate --level segwit-88 --trials 8589934592 --gpu
BOLI_BITCOIN_DIR=/path/to/bitcoin/bin cargo test --release --locked --test regtest -- --nocapture
BOLI_BITCOIN_DIR=/path/to/bitcoin/bin cargo test --release --locked --features gpu --test regtest -- --ignored --nocapture regtest_accepts_88_bit_spend_gpu
powershell -File bench/run-rates.ps1 -Trials 2097152 -Reps 3      # Windows: one-thread ablation and thread scaling
powershell -File bench/run-distribution.ps1                       # Windows: solve-time distributions
```
