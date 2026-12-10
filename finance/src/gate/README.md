# Pre-execution gate (reference)

A pure TypeScript module that decides allow, hold or refuse on a payment instruction before anything is signed or sent. No network, no wall clock (the clock is injected), deterministic. It signs nothing: on allow it returns a signing request for the caller to pass to the signer.

Checks, in order:

1. Provenance. Only an authenticated channel can authorise. The instruction must carry a signature (any scheme in `src/signer/schemes.ts`, including the ed25519 + ML-DSA hybrids) by a known principal, be dated within the allowed skew, and use a nonce not seen before. Text that arrived via email, web, a document, agent tool output or voice is labelled `content` and is refused: it is data. A request flagged `untrusted` is refused too.
2. Intent decode. The plan is simulated (`Simulator`; the pain.001 reader is used for bank payments) and compared with the stated request (`intentMismatches`). Any difference, an unreadable plan or an invalid IBAN is a refusal.
3. Policy. A per-principal authority: asset, per-payment cap (`termsMismatches`), deny list, expiry, revocation. A breach is a refusal.
4. Velocity and novelty. A new or look-alike beneficiary, an amount at or above the hold threshold, or a total over the rolling window cap is a hold, with a time delay.
5. Allow or release. Only on allow, or on release of a hold, a signing request is produced. Every decision, refusals included, is appended to a hash chain (`src/pure/audit-chain.ts`).

A hold is released only by `Gate.release(holdId, quorum)`: the delay must have passed, a valid quorum (`src/signer/quorum`) over the instruction digest is required, and any approval from the requester, by id or by key, is refused. A hold with no valid quorum stays held.

Tests: `test/unit/gate.test.ts` (attack table and happy path) and `test/unit/gate-adversarial.test.ts` (property-based invariants: untrusted sources, signed-plan fidelity, replay, rolling cap, hold release, string and number tricks, audit chain, time). The clock must not go backwards: a regression is refused.
## Approver binding (`approver.ts`)

An approval binds to `approvalDigest`: SHA-256 over a length-prefixed encoding of the transaction canonical bytes, nonce, policy id, expiry and the display text the gate parsed itself. Approvers sign `approvalMessage(digest)` with every algorithm listed (default: ed25519 and ml-dsa-65, both required). The device screen is not trusted; a different rendering gives a different digest. `Gate.evaluate` returns the digest, tier and display text in `hold.approval`.

Tiers, set per authority in `approval`: low tier (below `high_tier_amount`, known payee) accepts one approver on phone-passkey (with attestation accepted by the injected `AttestationVerifier`), external-clear-signing or hsm. High tier (at or above the threshold, new or look-alike payee, or a policy change via `Gate.applyPolicyChange`) needs external-clear-signing or hsm and two approvals with different `approverId` and different `deviceId`. Requester ids and keys are excluded. Any invalid approval in the list fails the release.

A real attestation verifier must check: the attested challenge equals the approval digest; security level (TEE or StrongBox, or Secure Enclave); patch level; verified boot and locked bootloader; chain to both current Google roots (RSA and ECDSA) with revocation; the attested key is the registered approver key. The `verified` flag on the evidence is a hint from the device and is never trusted.

Tests: `test/unit/gate.test.ts` (attack table and happy path), `test/unit/gate-adversarial.test.ts` (property-based invariants), `test/unit/approver.test.ts` (binding, tiers), `test/unit/state-store.test.ts` (crash, truncation, rollback, reload).

## Limits

- A compromised approver device or key defeats the quorum. The gate cannot tell a coerced or malware-driven approver from a real one.
- The gate is only as good as the simulator. A contract bug or a malicious third-party contract is outside it: an unreadable call is refused, but a readable call into a flawed contract is not caught.
- Look-alike detection is a heuristic (near-equal strings, same start and end). It will miss some look-alikes and flag some innocent ones.
- State is durable only with `FileStateStore`; the default `MemoryStateStore` loses everything on restart. The file store is single process: there is no locking across processes, so two gates on one file will corrupt it (the journal hash chain makes that fail loudly on the next open, it does not prevent it). `revoke()` is in memory and is not journaled.
- Rollback detection needs a high-water mark (`store.highWater()`) that the caller keeps on a different medium and passes on open. With `highWater: null`, truncation at a record boundary and restore of an older copy are undetectable. A mark older than the latest acknowledged decision lets that many decisions be rolled back unnoticed.
- A hardware attestation verifier is not implemented here, only its interface and a test fake. A phone-passkey approval is only as strong as the verifier injected.
- The audit chain shows tampering inside the log; it does not stop deletion of the whole log or anchor it externally.
- Nothing here has been independently reviewed or audited.
- Tests use generated fixtures only. No real accounts, keys, banks or chains are involved.
