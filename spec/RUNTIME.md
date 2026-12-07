# Measured runtime

Status: version 1, test mode, unaudited. Every attestation made by this project so far used a software TPM.

This part of the kernel defines three things: the interface of a *guard* (a piece of decision logic that can be
measured and re-run by anyone), the *launcher* that runs a guard and the verifier module in a sandbox and
measures them, and the *runtime attestation* document with the rules for checking it offline.

It is generic. A guard may hold any rules; the kernel ships only an example guard that decides nothing
(`runtime/example-guard`). Products supply their own guard and their own policy for which measurements they
accept.

## 1. Guard interface

A guard is a WebAssembly component with no imports at all: no clock, no network, no files, no randomness. It
exports one function (`runtime/wit/guard.wit`):

```
package measured-runtime:guard@1.0.0;
world guard {
  export run: func(kind: string, input: string) -> string;
}
```

- `kind` names an operation; `input` and the result are JSON text.
- Every answer is a function of the input text alone, so anyone holding the component can run it again and
  compare.
- A guard answers `about` with `{ "version": ..., "kinds": [...] }`. An unknown kind returns
  `{ "error": "unknown_kind" }`; input that is not JSON returns `{ "error": "input_not_json" }`.

The verifier is the kernel's verifier built as a core WebAssembly module with no imports (exports `memory`,
`pc_alloc`, `pc_run`, `pc_result_len`, `pc_free`).

## 2. Launcher

The reference launcher is `runtime/host` (binary `measured-runtime`, wasmtime).

```
measured-runtime measure --guard G --verifier V
measured-runtime run     --guard G --verifier V [--expect MEASUREMENT]
measured-runtime attest  --guard G --verifier V --tcti T --state DIR --context JSON [--pcr 15] [--allow-hardware-tpm]
```

Rules a launcher keeps:

1. Both modules are instantiated with an empty linker. A guard that is not a component, a verifier that is
   not a core module, or a verifier with any import does not start.
2. Each call gets a fresh instance, a memory cap (256 MiB) and a fuel budget. Nothing carries over between
   calls.
3. `run` reads JSON lines on standard input, `{ "target": "guard" | "verifier", "kind": ..., "input": "<JSON text>" }`
   (at most 8 MiB a line), and writes one line per request:
   `{ "ok": true, "output", "input_sha256", "output_sha256", "measurement" }` or `{ "ok": false, "error" }`.
4. With `--expect`, the launcher exits before serving anything if the measurement differs.
5. `attest` refuses a TCTI that reaches a hardware TPM (`device`, `tabrmd`) unless `--allow-hardware-tpm` is
   given.

A launcher isolates the component, not the process: it may itself be run under operating-system confinement
(namespaces, a system-call filter). That layer is outside this specification.

### Measurement

```
measurement.value = SHA-256( "runtime-measurement/2\n" + guard_sha256 + "\n" + verifier_sha256 + "\n" )
```

with both hashes as lower-case hex of the SHA-256 of the module files. (Version 1, read only: the prefix was
`boli-runtime-measurement/1`; see section 5.) `measure` prints
`{ "runtime", "guard_sha256", "verifier_sha256", "value" }`.

## 3. Runtime attestation document

```
{
  "format": "runtime-attestation/2",
  "measurement": { "runtime", "guard_sha256", "verifier_sha256", "value" },
  "context": { ... },                      // free-form facts the quote is bound to (names: lower-case words; values: strings)
  "tpm": {
    "pcr": 0..23, "bank": "sha256",
    "event_log": [ "<hex 32 bytes>", ... ], // every value extended into the PCR since the TPM was reset
    "pcr_value": "<hex>",
    "quote": "<base64 TPMS_ATTEST>", "signature": "<base64>", "signature_format": "ecdsa-der",
    "ak_public_pem": "<PEM, P-256>",
    "tcti": "swtpm" | "device" | ...
  }
}
```

`attest` extends `measurement.value` into the PCR unless it is already the last event (a restart with the same
modules does not extend twice), appends it to the event log kept in `--state`, and asks the TPM for a quote
over that one PCR. The qualifying data of the quote is the SHA-256 of the canonical JSON of `context`.

### Verification (`runtime/attestation.ts`, `verifyRuntimeAttestation`)

The verifier is given the document and a policy: the attestation keys it trusts and, optionally, the exact
guard and verifier hashes it expects. The checks, in order, with the reason returned when one fails:

| # | Check | Reason |
|---|---|---|
| 0 | Format string, PCR 0 to 23, bank `sha256`, event log of 1 to 4096 entries | `format` |
| 1 | The document's attestation key is one of the trusted keys (compared as SPKI) | `attestation_key_unreadable`, `attestation_key_not_trusted` |
| 2 | The signature over the quote verifies under that key (ECDSA P-256, SHA-256, DER) | `quote_signature` |
| 3 | The quote is a `TPMS_ATTEST` of type quote selecting exactly that one SHA-256 PCR | `quote_magic`, `quote_type`, `quote_truncated`, `quote_trailing_bytes`, `quote_selection` |
| 4 | SHA-256 of the replayed event log equals the quoted PCR digest. Replay: start at 32 zero bytes, then `SHA-256(previous || event)` for each event | `event_log_malformed`, `pcr_mismatch` |
| 5 | `measurement.value` is the measurement of the two stated hashes | `measurement_inconsistent` |
| 6 | Every event equals `measurement.value` | `event_log_has_other_measurements` |
| 7 | The stated hashes are the expected ones, when the policy names them | `guard_not_expected`, `verifier_not_expected` |
| 8 | The quote's qualifying data equals SHA-256 of the canonical JSON of `context` | `context_mismatch` |

The result carries `valid`, `reason`, `attestation_sha256` (SHA-256 of the canonical JSON of the whole
document), the measurement, the context, the TPM clock and counters from the signed structure, and `limits`.

### Reference from a receipt

A receipt made by a service that decides through a measured guard carries, in its signed body,

```
"runtime_attestation": { "attestation_sha256", "measurement", "guard_sha256" }
```

`verifyReceiptRuntime` checks that the attestation is valid and that the three values are those of the
attestation given (`receipt_has_no_runtime_attestation`, `receipt_names_another_attestation`,
`receipt_measurement_mismatch`).

## 4. What a valid attestation does not show

These are returned with every result (`limits`):

- The attestation key is one the operator pinned. Its link to a TPM maker's endorsement certificate is not
  checked.
- A software TPM gives no hardware protection.
- The launcher that measures the modules is not itself measured: no measured boot or IMA chain is checked.
- It shows which modules were loaded, not that every decision of the service passed through them.

Out of scope: attestation of what a machine-learning model computed (hash records of model stages and replay
of them) is a different thing with a similar name and is not defined here.

## 5. Version 1 (frozen, read only)

Documents made before the identifiers were made neutral carry `"format": "boli-runtime-attestation/1"`, a
measurement computed with the prefix `boli-runtime-measurement/1` and a `runtime` text that starts with
`boli-runtime/`. A verifier accepts them under the same rules, using that prefix for the measurement. A launcher
never writes them. The two versions differ in these identifiers only.

## 6. Conformance

- `runtime/test/fixtures/attestation-swtpm.json`: a recorded attestation (software TPM). An implementation of
  the verification rules must accept it under its own key and return the listed reason for each alteration in
  `runtime/test/attestation.test.ts`.
- `runtime/test/fixtures/attestation-swtpm-v1.json`: a recorded version 1 attestation. It must still verify.
- `runtime/test/launcher.test.ts`: the launcher rules, run against the example guard.
