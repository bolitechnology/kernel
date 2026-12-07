# Evidence format and verification, version 1

Status: draft 1, frozen from the behaviour of the first implementation. The vector suite in `vectors/` is the
definition of correct; where this text and a vector disagree, the vector wins and this text is fixed.

An implementation of this specification is a **verifier**: given an evidence bundle (or export) as JSON text it
answers valid or invalid, with a code, using no network, no clock and no database. Nothing here describes how
evidence is made, only how it is checked.

## 1. Data

All input is JSON (RFC 8259). Numbers are IEEE 754 doubles, as ECMAScript reads them. Where an object has two
members of the same name, the last one wins. Text is Unicode; strings that contain an unpaired surrogate are
**out of scope** (see section 11).

```
Key       { id, purpose, algorithm, public_key, valid_from, valid_to|null, revoked_at|null, next_key_commitment? }
Receipt   { id, body, body_sha256, signature, signature_alg, key_id, issued_at }
Rotation  { old_key_id, new_key: Key, at, signature, signature_alg }
AuditRow  { seq, mode, actor, action, target_type, target_id, request_id, detail, previous_hash, at, entry_hash, hash_alg }
Bundle    { keys[], receipts[], audit[], audit_previous_head?, rotations?[] }
Export    { manifest, signature, signature_alg, key_id, bundle }
```

## 2. Canonical form

The canonical form of a JSON value is RFC 8785 (JSON Canonicalization Scheme): no whitespace; members sorted by
UTF-16 code units; strings escaped as `JSON.stringify` writes them (only `"`, `\`, and U+0000..U+001F are
escaped, using `\b \t \n \f \r` where they exist and `\u00xx` in lower case otherwise); numbers written as
ECMAScript `Number.prototype.toString` writes them (`-0` is `0`, `1e+21`, `5e-7`). A number outside the double
range, or text that is not JSON, has no canonical form: the verdict is `malformed`.

`sha256(text)` is SHA-256 of the UTF-8 bytes, written as lower-case hex. A hash compared against a stored hash is
compared as text, so upper-case hex does not match.

## 3. Schemes

A signature always names its scheme; the scheme is looked up in this table and nothing else is tried.

| id | public key | signature | notes |
|---|---|---|---|
| `ed25519` | 32 bytes | 64 bytes | RFC 8032, strict: a non-canonical S (S >= L) is rejected |
| `ml-dsa-65` | 1952 bytes | 3309 bytes | FIPS 204, pure ML-DSA, empty context |
| `ed25519+ml-dsa-65` | JSON `{"ed25519":b64,"ml-dsa-65":b64}` | JSON of the same shape | both must verify; a missing member fails |
| `slh-dsa-sha2-128s` | 32 bytes | 7856 bytes | FIPS 205 pure SLH-DSA-SHA2-128s, empty context; stateless |
| `ml-dsa-87` | 2592 bytes | 4627 bytes | FIPS 204, pure ML-DSA, category 5, empty context |
| `slh-dsa-sha2-256s` | 64 bytes | 29792 bytes | FIPS 205 pure SLH-DSA-SHA2-256s, category 5, empty context; stateless; slow to sign, meant for checkpoints |
| `slh-dsa-sha2-256f` | 64 bytes | 49856 bytes | FIPS 205 pure SLH-DSA-SHA2-256f, category 5, empty context; stateless; faster to sign, larger |
| `ed25519+ml-dsa-87` | JSON object, one member per scheme | JSON of the same shape | every member must be present and verify |
| `ed25519+ml-dsa-65+slh-dsa-sha2-128s`, `ed25519+ml-dsa-87+slh-dsa-sha2-256s`, `ed25519+ml-dsa-87+slh-dsa-sha2-256f` | JSON object, one member per scheme | JSON of the same shape | three-way (curve, lattice, hash): every member must be present and verify. Only the listed combinations are schemes; members beyond those the identifier names are ignored |
| `xmss-sha2-10-256` | 68 bytes: OID `00000001`, root, public seed | 2500 bytes: index, r, WOTS+ signature, authentication path | RFC 8391 XMSS-SHA2_10_256; stateful, 1024 signatures per key (section 15) |
| `wots-plus-sha2-256` | 64 bytes: public seed, L-tree compressed public key | 2144 bytes | RFC 8391 WOTS+ (w 16, n 32) over SHA-256(data), one signature per key (section 15) |
| `ed25519+xmss-sha2-10-256` | JSON `{"ed25519":b64,"xmss-sha2-10-256":b64}` | JSON of the same shape | both must verify; a missing member fails |
| `es256` | 65 bytes, uncompressed SEC1 point | 64 bytes, `r \|\| s` | ECDSA P-256 over SHA-256; no low-S rule; capability `es256`, not used by the first implementation |

Keys and signatures are written as standard base64 with padding. Only the canonical text counts: text that
decodes to the same bytes but is written differently (no padding, URL-safe alphabet, whitespace, changed
trailing bits) is invalid. An unknown or differently-cased scheme name never verifies. Verification never
throws: any failure, including a malformed key, is `false`.

Signed bytes: receipts sign the canonical text of `body`; manifests sign the canonical text of the manifest;
a rotation signs the canonical text of
`{old_key_id, new_key_id, new_key_commitment, at}`.

## 4. Time

A time is an RFC 3339 / ISO 8601 date-time string. Comparison is by milliseconds since the epoch. A value that is
not a string, or not readable as a time, is unreadable; an unreadable time is never inside a validity window.
(Readable forms are the ones the vectors use: `YYYY-MM-DDTHH:MM:SS(.fff)?(Z|+HH:MM|-HH:MM)`.)

## 5. Receipts

`verify_receipt(receipt, keys)` returns `{id, valid, reason}`. Checks run in this order and the first failure
is the reason:

1. `body_hash`: `sha256(canonical(body)) == body_sha256`.
2. `key_known`: the first key whose `id` equals `key_id`.
3. `key_purpose`: the key's `purpose` is `"receipt"`.
4. `issued_at`: `issued_at` is readable.
5. `key_valid_at_issue`: `valid_from <= issued_at`, and `valid_to` is `null` or `issued_at < valid_to`.
   (`valid_to` must be `null` or readable; an absent `valid_to` fails here.)
6. `key_not_revoked`: `revoked_at` is `null`. (Any other value, including an absent one, fails.)
7. `algorithm`: `signature_alg == key.algorithm`.
8. `signature`: the scheme verifies the canonical text of `body`.

Input that is not a receipt, or keys that are not a list of keys, gives `reason: "malformed"` and never an
exception. Keys are searched in order and a non-object key reached before a match is `malformed`.

## 6. Rotations

A key may publish `next_key_commitment = sha256(canonical({algorithm, public_key}))` of its successor.
`verify_rotation(rotation, keys)` returns `{old_key_id, new_key_id, valid, reason}`:
`old_key_known`, `no_commitment` (the old key published none), `commitment_mismatch`, `algorithm`
(`signature_alg` differs from the old key's), `signature`. The new key's validity window is not signed over.
A rotation that is not an object with an object `new_key` is `malformed`.

## 7. Audit chain

Each entry's hash is `sha256(canonical({mode, actor, action, target_type, target_id, request_id, detail, previous_hash, at}))`
with `detail` replaced by `null` when absent; members that are absent are left out. `seq` and `hash_alg` are not
hashed. `verify_audit_chain(entries, previous_head)` walks entries in order; the first problem ends the walk:

- `link_mismatch`: `seq` is not a safe integer or does not increase strictly, or `previous_hash` differs from the
  hash of the entry before (the given `previous_head`, `null` at the start of a chain, for the first).
- `unknown_hash_alg`: `hash_alg` is not exactly `sha-256`.
- `hash_mismatch`: the recomputed hash differs from `entry_hash`.

Result: `{ok:true, entries, head}` or `{ok:false, entries, first_bad_seq, reason}`, where `entries` counts the
entries that passed. The order of the checks per entry is: seq, hash_alg, link, hash. An entry that is not an
object, or entries that are not a list, is `{ok:false, entries:0, first_bad_seq:0, reason:"malformed"}` at the
bundle level.

## 8. Bundles

`verify_bundle(bundle)` checks every receipt (section 5), every rotation, and the chain from
`audit_previous_head` (default `null`). When `audit_previous_head` is `null` the chain is a whole log, and then
every receipt must appear in it as an action `receipt.issued` whose `target_id` is the receipt id and whose
`detail.body_sha256` equals the receipt's `body_sha256`; a receipt the log does not record is
`not_in_audit_log`, and a recorded receipt that is absent from the bundle adds a finding with reason
`receipt_missing`. The bundle is valid when the chain is ok and every receipt and rotation finding is valid.
Members the format does not define are ignored. A bundle that is not an object with list members is
`{valid:false, receipts:[], rotations:[], audit:{ok:false, entries:0, first_bad_seq:0, reason:"malformed"}}`.

## 9. Exports

An export wraps a bundle in a manifest signed by one of the bundle's keys. `verify_export` returns
`{valid, reason, bundle}` (and `timestamps` when there are time-stamp proofs). Checks in order, the first failure
is the reason: `format` (the manifest's `format` is `evidence-export/2`; a verifier also accepts `boli-evidence-v1`,
the frozen identifier of version 1, so exports issued under it stay verifiable; a writer never emits it; the two
versions differ in the identifier only),
`bundle_hash` (`sha256(canonical(bundle)) == bundle_sha256`), `counts`, `audit_head`, `key_known` (`key_id`),
`created_at`, `key_valid_at_export` (the key's window contains `created_at` and it is not revoked),
`manifest_signature` (`signature_alg == key.algorithm` and the signature over the canonical manifest verifies),
then for each anchor `anchor_head` (the chain hash after `entries` entries equals `head_hash`; `null` when
`entries` is 0), and for an anchor with a proof `anchor_checkpoint` (the proof covers
`sha256(canonical({log_id, entries, head_hash, at}))`, where `at` is the anchor's `checkpoint_at`), then
`anchor_timestamp` for a proof of type `rfc3161` or `anchor_signature` for a proof of type `signature`. Last the
bundle is verified: `valid` is the bundle's verdict and `reason` is `bundle` when it fails. Anything not an
export gives `malformed`.

A proof of type `signature` is a signed checkpoint: `{type, key_id, signature_alg, signature, statement}`, a
second signature over the head of the chain under its own scheme, so that a slow or large scheme covers every
entry without signing each receipt. The signature is over the canonical checkpoint text. Each one adds a finding
`{reference, key_id, signature_alg, entries, valid, reason}` to the verdict's `checkpoints`; the first failing
check is the reason: `key_known` (`key_id` is a key of the bundle), `key_purpose` (its `purpose` is
`"checkpoint"`), `key_valid_at_checkpoint` (its window contains `checkpoint_at`), `key_not_revoked`,
`algorithm` (`signature_alg == key.algorithm`), `signature`. A failing checkpoint ends the check with
`anchor_signature` and no bundle verdict.

## 10. Time-stamp tokens (capability `rfc3161`)

A token is an RFC 3161 TimeStampToken (CMS SignedData, DER). `verify_timestamp_token(token, expected_sha256,
trusted_certificates)` returns `valid` (structure, message imprint equals the expected SHA-256, signature, the
signer certificate's key usage), `trusted` (the signer chains to a given root), `gen_time` and `imprint_sha256`.
An implementation without this capability declares it and the suite skips these vectors.

## 11. Known differences between the first implementation and this text

Recorded so that they are decisions, not accidents. Vectors do not cover them; each is to be settled by a vector
before an implementation relies on it.

- A string with an unpaired surrogate (`"\ud800"`) is accepted by ECMAScript JSON parsers and escaped on output;
  a Rust parser rejects it. This text: out of scope, an implementation may answer `malformed`.
- Nesting deeper than 128 levels: an implementation may answer `malformed`.
- A nonexistent calendar date (`2026-02-30`) is read by V8 as 2 March; this text says unreadable.
- Non-string receipt ids, and coercions such as a numeric `issued_at`: this text says `malformed` or unreadable.
- A string where a list is required is `malformed`; some ECMAScript code would iterate its characters.

## 12. Clear signing (capability `clear_sign`)

What a person is shown is decoded from what was signed, never from what the host page says.
`clear_sign(descriptor, receipt, keys, transaction)`: a descriptor is `{id, title, fields:[{label, pointer,
format?, currency_pointer?}]}` where `pointer` is an RFC 6901 JSON Pointer into the signed transaction and
`format` is `text` (default) or `amount` (the value, a space, then the value at `currency_pointer`). The receipt
body carries `descriptor_sha256` (SHA-256 of the canonical descriptor) and `transaction`. The answer is valid only if,
in this order: the descriptor is well formed (`descriptor_malformed`); the receipt verifies (`receipt`, with
`receipt_reason`); the receipt names exactly this descriptor (`descriptor_hash`); the receipt carries a transaction
(`no_transaction`); the host's transaction has the same canonical form as the signed one, including members the
descriptor does not show (`transaction_mismatch`); every pointer finds a string, number or boolean in the signed
transaction (`descriptor_field`, with the label as `field`). The lines returned are read from the signed
transaction. The core ships no descriptor for any product.

## 13. Conformance

`vectors/*.json`, described in `vectors/README.md`. An implementation passes when every vector it has not
skipped through `requires` gives exactly the expected result. A new case enters the suite first. A scheme is
admitted to section 3 and to the registry in section 14 only with known-answer signatures made by an
implementation other than the verifier (a standard's own vectors or the reference implementation's output),
rejection cases, and, for a hybrid, a case for each member failing alone.

## 14. Authentication schemes (AuthScheme)

`spec/auth-schemes.json` is data, not code: one descriptor per scheme id of section 3, answered by the `auth_scheme` operation.

| member | meaning |
|---|---|
| `id` | the identifier of section 3 |
| `family` | `elliptic-curve`, `lattice`, `stateless-hash-based`, `stateful-hash-based`, `one-time-hash-based`, `hybrid` |
| `security_claim`, `adversary` | what the scheme is believed to resist and against whom (`classical`, `classical-and-quantum-forgery`); a claim about the mathematics, never about an implementation or a deployment |
| `key_uses` | `{kind:"unlimited"}` or `{kind:"limited", uses:N}`: the number of signatures one key may make |
| `sizes` | public key and signature bytes (absent for a hybrid: the sum of its members) |
| `state` | `none`, `stateful` (a counter must never repeat or go back) or `one-time` (one signature, then the key is spent) |
| `verification_venue` | where verification is implemented and tested: `offline-verifier`, `evm-contract`, `evm-precompile-or-library`, `native` |
| `standard` | the text that defines it |
| `components` | for a hybrid, the member scheme ids; a verifier requires all of them |

Verification never needs the descriptor; the registry is for policy, which uses it to refuse a scheme a venue cannot verify
and to require a state ledger for any scheme whose `state` is not `none`.

## 15. One-time and stateful keys: the state model

A key whose scheme has `state` other than `none` is fatal on reuse: a second signature under the same index
lets a third party forge. Every such key has a ledger, an ordered list of state records, checked by `state_ledger`.

A record: `{key_id, index, request_sha256, status, counter, attested_by, attestation}`.

- `index`: the position being used (0 for a one-time key; below `uses` for a many-use key).
- `request_sha256`: SHA-256 (lowercase hex) of the canonical signing request the index is reserved or used for; 64 zeros for `burned`.
- `status`: `reserved` (the index is promised to this request before anything is signed), `used` (the signer returned a signature for it) or `burned` (this index and every higher one is withdrawn, as on revocation).
- `counter`: how many indices the attester considers consumed after this record. It never decreases.
- `attested_by`, `attestation`: the id of a key in the supplied keys and its signature (section 3 encoding) over the canonical text of the record without `attestation`. A `used` record must be attested by the key's `signer_key`, the signer's own attestation key; `reserved` and `burned` by any listed key (the ledger operator's).

The check answers `{ok, records, first_bad, reason}`; the first failing record, in order, decides. Reasons: `malformed`,
`wrong_key`, `attester`, `attestation`, `index_out_of_range`, `rollback` (the counter went down: the signer's state was restored),
`use_after_burn`, `reuse` (an index already reserved or used for a different request), `status_transition` (used without a
reservation, or used twice). A retried reservation of the same request is accepted.

Limits, stated so that nobody relies on more: the check proves that every record it was shown is consistent. It cannot
prove that a signer never signed twice outside the ledger, or that it kept no other copy of its key. Rollback is
detected only if a later record shows a lower counter. Signers should hold the counter in hardware that cannot be restored.
