# Boli kernel

An open kernel for verifiable evidence of what a system approved and signed, with signature agility from Ed25519 to post-quantum schemes: a specification, conformance vectors, a small verifier in Rust and WebAssembly, a trusted view, attestation verifiers, a measured runtime, and chain bindings for one-time and post-quantum keys.

Anyone can check a receipt, an audit log or an export offline, with no account and no call to the party that
issued it. The verifier is pure computation: no network, no clock, no filesystem.

**Status.** Version 0.4, test mode, test networks only. The code has not had an independent security review.

## What is here

The repository root is the kernel. It is generic: it holds no product's rules, descriptors or branding. A product
supplies its own descriptors, guard and policy and configures the primitives here.

| Path | What it is |
|---|---|
| `spec/` | The specifications: `SPEC.md` (canonical form, receipts, key rotation, audit chains, bundles and exports, RFC 3161 time-stamps, clear signing, signature schemes, the one-time-key state ledger), `TRUSTED-VIEW.md`, `ATTESTATION.md`, `RUNTIME.md`, and the scheme registry. |
| `vectors/` | The conformance vectors. They define correct: every implementation passes every vector, and a new case enters the suite before any code. |
| `verifier-core/` | The reference verifier in Rust. Compiles natively and to WebAssembly. |
| `verifier-ts/`, `vendor/verifier-core/` | A thin TypeScript wrapper over the WebAssembly build, and the built module the TypeScript side loads. |
| `common/` | Canonical JSON and a strict CBOR decoder in TypeScript. |
| `trusted-view/` | The trusted-view frame, the host-page helper, the descriptor shape, and native counterparts in Swift and Kotlin with their vectors. |
| `attest/` | Verifiers for Apple App Attest, Android key attestation, Play Integrity verdicts, AMD SEV-SNP reports and Intel TDX quotes. |
| `runtime/` | The launcher that runs a guard component and the verifier in a sandbox and measures them, the guard interface, and the offline check of a TPM-quoted runtime attestation. |
| `src/` | TypeScript: signature schemes and hash-based signatures (`signer/`), the state ledger (`pq/`, `pure/`), the offline verifier (`verifier/`, `evidence/`). |
| `view-demo/` | A browser demo of the trusted view, and the conformance suite run in a browser. |
| `release/`, `tools/` | The reproducible build and signed-release recipe, the release checker, vector and fixture generators. |
| `test/` | Unit tests of `src/`, and the conformance vectors as the TypeScript side reads them. |

Chain bindings for one-time and post-quantum keys:

| Path | What it is |
|---|---|
| `solver/`, `src/bitcoin/` | Bitcoin: an independent, clean-room solver for a P2WSH introspection-signature lock described in a published paper, and its TypeScript side. See `solver/NOTICE`. Also published stand-alone, for Bitcoin developers, at https://github.com/bolitechnology/bitcoin-vault: that repository is generated from this one by `node tools/make-bitcoin-vault.ts <out-dir>`, and this one is the source. |
| `contracts/pq-account/` | EVM: a one-time-key account (ERC-4337) with an on-chain WOTS+ verifier. |
| `contracts/pq-solana-vault/` | Solana: a one-time-key vault program. |
| `src/chains/registry.ts` | The test-network registry. |

`finance/` is Boli's open finance layer, a separate part built on the kernel: the evidence SDK, clear-signing
descriptors and decoders, and the Solana binding in TypeScript. The kernel imports nothing from it. See
`finance/README.md`.

## Build and run the conformance vectors

Linux, or WSL on Windows. You need Rust stable from rustup (tested with 1.98), Node.js 22.14 or later and a C
compiler. The optional steps also need Foundry (contracts), podman (release build), and for the runtime the Rust
targets `wasm32-unknown-unknown` and `x86_64-unknown-linux-musl`, `wasm-tools`, `swtpm` and `tpm2-tools`.

```sh
git clone https://github.com/bolitechnology/kernel.git && cd kernel

node tools/check-vectors.mjs                  # the suite is well formed
cargo test --locked -p evidence-verifier-core # the Rust verifier against every vector, plus robustness tests
npm ci && npm run typecheck && npm test       # the TypeScript side: kernel packages, then src/
```

The optional steps:

```sh
(cd solver && cargo test --release --locked)                  # the Bitcoin solver
(cd contracts/pq-solana-vault && cargo test --locked)         # the Solana program, native tests
(cd contracts/pq-account && bash setup.sh && forge test)      # the EVM contracts (Foundry)
bash runtime/build.sh                                         # the launcher and the example guard (runtime/README.md)
sh release/build.sh "$PWD/release/out"                        # the reproducible WebAssembly build (podman)
cmp release/out/verifier.wasm vendor/verifier-core/verifier.wasm   # the vendored module is that build
```

The container build gives the same bytes on every run; `release/README.md` describes how.

## Cost benchmarks

`tools/bench-costs/run.sh` prints one markdown table of the sizes and costs of the WOTS+ (RFC 8391, w 16, n 32) verification: signature, public key and EVM calldata sizes, EVM gas of the Solidity verifier (from the forge tests in `contracts/pq-account`), and the Solana compute units. It needs Foundry (`forge`, `cast`); `contracts/pq-account/setup.sh` fetches the test dependencies on first run. Without Foundry the EVM cells read "not measured". The Solana cell is the range measured on devnet (396,766 to 449,578 per spend), not reproduced by the script; an in-repo measurement is a TODO.

```
tools/bench-costs/run.sh
```

## Verify a receipt offline

```sh
npm ci && npm run sdk:build
node finance/sdk/bin/boli-verify.mjs finance/sdk/examples/bundle.json
```

The command reads a bundle or export file, checks every receipt signature, key rotation and the audit chain, and
prints the verdict. It makes no network call. A valid result means the signatures and the chain are intact; it does
not make the content true. Replace the example with your own file, or call `verifyEvidenceExport` from
`finance/sdk/src/` in your own code. The same checks are in Rust in `verifier-core/`.

## Identifiers

The kernel's identifiers carry no brand. Formats and wire names:

| Identifier | What it names |
|---|---|
| `evidence-export/2` | The export manifest format (`spec/SPEC.md`, section 9). |
| `runtime-attestation/2`, `runtime-measurement/2` | The runtime attestation document and the prefix of its measurement (`spec/RUNTIME.md`). |
| `measured-runtime`, `measured-runtime:guard@1.0.0` | The launcher and the guard interface package. |
| `trusted-view-swift/0.2.0`, `trusted-view-kotlin/0.2.0` | The native trusted-view cores, as they name themselves in a signed decision. |
| `verifier-release/2` | The release metadata format (`release/`). |
| `evidence-verifier-core`, `evidence-verifier-ts`, `trusted-view-demo` | The Rust crate and the TypeScript packages. |

Version 1 stays readable. Verifiers accept `boli-evidence-v1` exports and `boli-runtime-attestation/1` documents
(measurement prefix `boli-runtime-measurement/1`), so evidence issued under them keeps verifying. Nothing is written
under those names, and the vector suites `export`, `export-checkpoint` and the fixture `attestation-swtpm-v1.json`
hold them in place. Names under `finance/` and in the chain bindings (`@boli/evidence-sdk`, `boli-solver`, the
on-chain domain strings) are Boli's own.

## Chain coverage

Where each binding has run. Test funds only, no mainnet.

| Binding | Local chain | Public test network |
|---|---|---|
| Bitcoin (`solver/`, `src/bitcoin/`) | Bitcoin Core regtest: spends at the 80, 88 and 91 bit levels solved and mined in a block | not run on signet or testnet |
| EVM (`contracts/pq-account/`) | anvil with the ERC-4337 reference EntryPoint: full flow | Tempo testnet (Moderato, chain id 42431): full flow. Not run on Ethereum Sepolia |
| Solana (`contracts/pq-solana-vault/`) | `solana-test-validator`: full flow | Solana devnet: full flow, program `4ja34PTWjgskgob15qMy12EQywP75ZRpMgENKjDyrMHr` |

Measured costs of the public test-network runs (7 December 2026, two runs each, receipts at https://boli.technology/proof/):
Solana devnet spends used 396,766 to 449,578 compute units (four spends); on Tempo's EVM testnet a payment used
1.09 to 1.39 million gas and creating the account 9.46 to 9.59 million.

Attestation verifiers are tested on recorded samples and vendor test vectors. Every runtime attestation made so
far used a software TPM.

## Not included

Three parts of the Solana and EVM tooling are not in this repository, because they are tied to Boli's commercial
policy engine: the Solana recovery-key flow, the vector runner that uses it, and the reader for the Ethereum
clear-signing descriptor format (ERC 7730). The hosted service, its policy engine and its dashboard are commercial
and are not here. No package is published to a registry from this repository yet.

## Documents

- Specifications: `spec/SPEC.md`, `spec/TRUSTED-VIEW.md`, `spec/ATTESTATION.md`, `spec/RUNTIME.md`
- Vectors and their format: `vectors/README.md`
- Reproducible build and releases: `release/README.md`
- Changes: `CHANGELOG.md`
- Contributing: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`
- Reporting a vulnerability: `SECURITY.md`

## Licence

Licensed under either of the Apache License, Version 2.0 (`LICENSE-APACHE`) or the MIT license (`LICENSE-MIT`),
at your option. Copyright Boli and contributors. See `NOTICE` for third-party material.
