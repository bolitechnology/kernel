# Changelog

## 0.1.0 - 2026-12-07

First public release.

- The P2WSH one-time lock at the 80, 88 and 91 bit levels, with test levels at 56, 64 and 72 bits.
- Key generation, the CPU search (hardware SHA-256, midstate reuse, early exit, sorted lookup) and the witness
  builder, with an independent check of every ECDSA relation.
- OpenCL GPU backend (feature `gpu`), checked trial for trial against the CPU path.
- Known-answer vectors (`vectors/lock.json`).
- Bitcoin Core regtest tests and `scripts/regtest-demo.sh`: spends accepted by policy and mined at 80, 88 and
  91 bits; changed variants refused.
- Benchmark write-up and raw results.
