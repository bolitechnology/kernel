# Reference payment flow

An end-to-end, offline demonstration of the gate for a fintech that initiates bank payments with ISO 20022 pain.001 files.

For each file it runs: provenance and signature check, simulation diff (the document is read by `Pain001Reader` and compared with what the agent declared), policy and authority, value tiers, then hold, two-approver release over the approval digest, a signed hybrid (Ed25519 + ML-DSA-65) receipt, offline verification of that receipt, tamper rejection and replay refusal.

## Run

From the repository root (Node 22.14 or later, `npm ci --ignore-scripts` once):

```
node --experimental-strip-types --disable-warning=ExperimentalWarning examples/reference-payment-flow/run.ts
```

To run one file, pass its path and the amount the agent declares, in minor units:

```
node --experimental-strip-types --disable-warning=ExperimentalWarning examples/reference-payment-flow/run.ts path/to/file.pain001.xml 250000
```

The test `test/unit/reference-flow.test.ts` runs the same flow, so it cannot rot.

## Fixtures

| File | What it shows |
| --- | --- |
| `fixtures/benign.pain001.xml` | Known beneficiary, EUR 2500.00. Held by amount, high tier, released by two approvers on different devices, receipt issued and verified. |
| `fixtures/lookalike.pain001.xml` | Beneficiary IBAN shares its start and end with the approved one. Held and flagged as possible address poisoning; one approver cannot release it. |
| `fixtures/amount-mismatch.pain001.xml` | Document says EUR 25000.00, the agent declared EUR 2500.00. Refused at the simulation diff, nothing signed. |

`fixtures/manifest.json` lists the declared amount for each.

## Chain adapter

`finance/src/chains/adapter.ts` defines `ChainAdapter { submit(signedReceipt) => txRef }` and a `NoopChainAdapter` used by the test. Bitcoin, EVM and Solana bindings would implement this interface (see the comment at the top of that file). Each must verify the receipt offline first, be idempotent on receipt id, and never sign. None is implemented and no adapter here makes a network call.

## Limits

- Fixtures only. The pain.001 files, keys and IBANs are made up; keys are generated on every run.
- State is in memory (`MemoryStateStore`). The file-backed store exists but is not used here.
- Attestation is not exercised: the approvers are an HSM and an external clear-signing device, so no phone-passkey attestation is checked. The `FakeAttestationVerifier` in the repository checks claim names only and verifies no certificate chain.
- Nothing is sent to a bank or to a chain. The no-op adapter only returns a deterministic reference.
- The "agent declared amount" is a field in the manifest, standing in for the request your own system would build.
- Time is a simulated clock; the demo jumps ahead 601 seconds to pass the hold delay.
- Only the first credit transfer in a file is run; the gate expects one transfer per request.
- The receipt key is a single in-process key. Key custody, rotation and anchoring of receipts are outside this example.
