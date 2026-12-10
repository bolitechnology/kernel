# Changelog

All notable changes to this repository are recorded here. Versions follow the kernel version in `package.json`.

## Unreleased

- State ledger: `StateLedger.restore` refuses a snapshot with fewer records than were already stored, or behind an optional high-water mark (records, counter), with reason `rollback`. Tests in `test/unit/state-ledger.test.ts`.
- Bitcoin solver: known-answer vectors (`solver/vectors/lock.json`, `solver/tests/vectors.rs`).
- `tools/make-bitcoin-vault.ts` writes the stand-alone Bitcoin tree published at
  https://github.com/bolitechnology/bitcoin-vault from `solver/` and `solver/standalone/`.

## 0.4.0 - 2026-12-07

First public release.

- Specifications: evidence (`spec/SPEC.md`), trusted view, attestation, runtime, and the scheme registry.
- Conformance vectors: 553 cases across valid, invalid, edge, agility, rotation and hostile inputs.
- Neutral identifiers: `evidence-export/2`, `runtime-attestation/2`, `measured-runtime`; version 1 identifiers stay
  readable by verifiers and are never written.
- Verifier in Rust, native and WebAssembly, with a TypeScript wrapper and a reproducible container build.
- Signature schemes: Ed25519, ES256, ML-DSA, SLH-DSA, XMSS, WOTS+ and hybrids, with a signed state ledger for
  one-time and stateful keys.
- Trusted view: frame, host helper, descriptor shape, Swift and Kotlin counterparts.
- Attestation verifiers: Apple App Attest, Android key attestation, Play Integrity verdicts, AMD SEV-SNP, Intel TDX.
- Measured runtime: launcher, guard interface, offline check of a TPM-quoted attestation.
- Chain bindings: Bitcoin solver and TypeScript side, EVM one-time-key account, Solana one-time-key vault.
- `finance/`: the evidence SDK, clear-signing descriptors and decoders, the Solana binding in TypeScript.

Test mode. No package is published to a registry.
