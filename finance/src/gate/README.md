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

## Limits

- A compromised approver device or key defeats the quorum. The gate cannot tell a coerced or malware-driven approver from a real one.
- The gate is only as good as the simulator. A contract bug or a malicious third-party contract is outside it: an unreadable call is refused, but a readable call into a flawed contract is not caught.
- Look-alike detection is a heuristic (near-equal strings, same start and end). It will miss some look-alikes and flag some innocent ones.
- State (nonces, spend window, holds, audit log) is in memory. Persistence, concurrency and restart safety are not built.
- The audit chain shows tampering inside the log; it does not stop deletion of the whole log or anchor it externally.
- Nothing here has been independently reviewed or audited.
- Tests use generated fixtures only. No real accounts, keys, banks or chains are involved.
