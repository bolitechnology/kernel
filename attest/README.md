# attest

Verifiers for attestation statements. Pure checks: the caller supplies the statement, the challenge it issued,
the roots it trusts and the time. No network, no clock, no storage. Evidence formats: `spec/ATTESTATION.md`.

| File | Verifies |
|---|---|
| `src/apple.ts` | Apple App Attest: attestation object (first use of a key) and assertion (later requests). |
| `src/android.ts` | Android key attestation: certificate chain and key description (security level, verified boot). |
| `src/play-integrity.ts` | A decoded Play Integrity verdict against the request it was asked for. |
| `src/confidential.ts` | AMD SEV-SNP attestation report (VCEK, ARK/ASK chain) and Intel TDX version 4 quote. |
| `src/chain.ts`, `src/der.ts` | X.509 chain check to a given root list; a minimal DER reader. |
| `src/roots.ts`, `src/confidential-roots.ts` | The vendors published roots, as fetched on the dates in `test/fixtures/README.md`. |
| `src/evidence.ts` | The result shapes (`DeviceEvidence`) and the stated limits every result carries. |

Test: `npm test` at the repository root. Fixtures in `test/fixtures/` are recorded third-party samples, vendor
test vectors and synthetic chains (`tools/make-attest-fixtures.ts`); see the README files there.

Status: verifier only, unaudited. Nothing here was run against a physical device or confidential-computing
hardware by this project; each result says so in its `limits`.
