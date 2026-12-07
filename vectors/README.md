# Conformance vectors, spec version 1

One directory of JSON files, one per suite; `index.json` lists them with their counts.

```
{ "spec": "1", "suite": "<file>", "kind": "<kind>", "vectors": [ { id, category, description, requires?, input, expect } ] }
```

- `category`: `valid`, `invalid`, `edge`, `rotation`, `agility`, `hostile`.
- `requires`: capabilities an implementation must declare (`rfc3161`, `es256`, `clear_sign`) for the vector to apply; others skip it and count it as skipped.
- Results are compared as JSON values (deep equality; member order and absent-versus-undefined do not matter).

| kind | file | input | expect |
|---|---|---|---|
| `canonical` | canonical | `{json}` text | `{canonical, sha256}` or `{error:"malformed"}` |
| `sha256` | sha256 | `{utf8}` | `{sha256}` |
| `signature` | signature, signature-pq | `{alg, public_key, data(b64), signature, context?(b64)}` | `{valid}`; `context` is read only for `ml-dsa-65` and `slh-dsa-sha2-128s` |
| `audit_chain` | audit-chain | `{entries, previous_head}` | chain verdict (spec 7) |
| `receipt` | receipt | `{receipt, keys}` | receipt finding (spec 5) |
| `rotation` | rotation | `{rotation, keys}` | rotation finding (spec 6) or `{error:"malformed"}` |
| `bundle` | bundle | `{bundle}` | bundle verdict (spec 8) |
| `export` | export, export-checkpoint, export-v2 | `{export}` | export verdict (spec 9). `export-v2` carries manifests of the current format, `evidence-export/2`, and the boundary cases with version 1. `export` and `export-checkpoint` carry manifests of the frozen version 1 (`boli-evidence-v1`): they stay in the suite so that issued exports keep verifying |
| `clear_sign` | clear-sign | `{descriptor, receipt, keys, transaction}` | clear-signing verdict (spec 12); capability `clear_sign` |
| `auth_scheme` | auth-scheme | `{id}` | the registry descriptor (spec 14) or `{error:"unknown_scheme"}` |
| `state_ledger` | state-ledger | `{key:{id,uses,signer_key}, records, keys}` | `{ok, records, first_bad, reason}` (spec 15) |
| `timestamp_token` | timestamp-token | `{token(b64), expected_sha256, trusted_certificates[]}` | `{valid, trusted, gen_time, imprint_sha256}` |

Verdict codes are the `reason` strings of the specification: `body_hash key_known key_purpose issued_at
key_valid_at_issue key_not_revoked algorithm signature malformed not_in_audit_log receipt_missing old_key_known
no_commitment commitment_mismatch hash_mismatch link_mismatch unknown_hash_alg format bundle_hash counts audit_head
created_at key_valid_at_export manifest_signature anchor_head anchor_checkpoint anchor_timestamp bundle`.

## Provenance

Seeded from the test fixtures and the logic of the first implementation (a service verifier outside this repository). Expectations are what that
implementation answers; cases in category `valid` are asserted to verify when generated. Keys come from fixed
seeds. ML-DSA signatures are randomised by the library, so the committed files, not a re-run, are the suite.

The files `signature-es256`, `receipt-es256` and `clear-sign` are not from the first implementation: `tools/gen-extra-vectors.mjs` makes them with node:crypto, with expectations written from the specification.

The files `signature-pq`, `auth-scheme` and `state-ledger` are made by `tools/gen-pq-vectors.mjs`. Known answers: XMSS and WOTS+ from the reference implementation (`tools/pq-kat/`, CC0, commit in the script header); ML-DSA-65 and SLH-DSA-SHA2-128s from NIST ACVP-Server (`ML-DSA-sigVer-FIPS204`, `SLH-DSA-sigVer-FIPS205`, external interface, pure, every test of that parameter set including NIST's own rejection cases). Rejection, hybrid and state cases are derived from those with expectations written by hand. The ACVP cases pass the registered scheme's empty context only where NIST's context is empty; the rest exercise the same code with `context`.
