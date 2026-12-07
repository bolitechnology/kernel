# runtime

The measured runtime: a launcher that runs a guard component and the verifier module in a sandbox, measures
both, and has a TPM quote the measurement; and the offline check of that attestation. Specification:
`spec/RUNTIME.md`.

| Path | What it is |
|---|---|
| `wit/guard.wit` | The guard interface: an import-free component exporting `run(kind, input) -> output`. |
| `host/` | The launcher (`measured-runtime`, Rust, wasmtime): `measure`, `run` (JSON lines), `attest` (TPM quote through tpm2-tools). |
| `launcher.ts` | The client side: start the launcher, measure, run one operation, make an attestation, the reference a receipt carries. |
| `attestation.ts` | The offline verifier of a runtime attestation and of a receipt's reference to it. |
| `example-guard/` | The smallest guard, for the tests. It decides nothing. |
| `test/` | `attestation.test.ts` (recorded attestation, needs nothing) and `launcher.test.ts` (needs the built files). |

The kernel holds no rules of any product. A product writes its own guard against `wit/guard.wit`, builds it to
a component, and pins its hash in the policy it gives the verifier.

## Build and test

```sh
runtime/build.sh        # Rust stable (wasm32-unknown-unknown, x86_64-unknown-linux-musl) and wasm-tools
cargo build --locked --release -p evidence-verifier-core --target wasm32-unknown-unknown
RUNTIME_BIN=runtime/dist/measured-runtime RUNTIME_GUARD=runtime/dist/example-guard.component.wasm \
RUNTIME_VERIFIER=target/wasm32-unknown-unknown/release/evidence_verifier_core.wasm npm test
```

The attestation test starts a software TPM (swtpm) and uses tpm2-tools. A hardware TPM is never used unless
`--allow-hardware-tpm` is passed to the launcher by hand.

## Status

Test mode, unaudited. Every attestation made so far used a software TPM; the launcher is not itself measured.
The names `measured-runtime`, `runtime-attestation/2`, `runtime-measurement/2` and `measured-runtime:guard` are wire
identifiers: they are inside measurements and attestation documents and do not change. Version 1 documents
(`boli-runtime-attestation/1`) stay verifiable and are never written: `spec/RUNTIME.md`, section 5.
