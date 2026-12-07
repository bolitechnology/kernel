# common

Small TypeScript modules every other kernel package uses.

| File | What it is |
|---|---|
| `canonical.ts` | Canonical JSON (the form of `spec/SPEC.md`) and SHA-256 helpers for anything signed or chained. |
| `cbor.ts` | A strict CBOR decoder for attestation objects and COSE structures. |
| `text-rules.ts` | Named, bounded patterns for instruction-like text, in versioned rule sets a product picks by name. |

Test: `npm test` at the repository root (`common/test/canonical.test.ts` runs `vectors/canonical.json`).
