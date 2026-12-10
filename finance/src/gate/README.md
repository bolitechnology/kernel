# Pre-execution gate (reference)

A pure TypeScript module that decides allow, hold or refuse on a payment instruction before anything is signed or sent. No network, no wall clock (the clock is injected), deterministic. It signs nothing: on allow it returns a signing request for the caller to pass to the signer.

Checks, in order:

1. Provenance. Only an authenticated channel can authorise. The instruction must carry a signature (any scheme in `src/signer/schemes.ts`, including the ed25519 + ML-DSA hybrids) by a known principal, be dated within the allowed skew, and use a nonce not seen before. Text that arrived via email, web, a document, agent tool output or voice is labelled `content` and is refused: it is data. A request flagged `untrusted` is refused too.
2. Intent decode. The plan is simulated (`Simulator`; the pain.001 reader is used for bank payments) and compared with the stated request (`intentMismatches`). Any difference, an unreadable plan or an invalid IBAN is a refusal.
3. Policy. A per-principal authority: asset, per-payment cap (`termsMismatches`), deny list, expiry, revocation. A breach is a refusal.
4. Velocity and novelty. A new or look-alike beneficiary, an amount at or above the hold threshold, or a total over the rolling window cap is a hold, with a time delay.
5. Allow or release. Only on allow, or on release of a hold, a signing request is produced. Every decision, refusals included, is appended to a hash chain (`src/pure/audit-chain.ts`).

A hold is released only by `Gate.release(holdId, quorum)`: the delay must have passed, a valid quorum (`src/signer/quorum`) over the instruction digest is required, and any approval from the requester, by id or by key, is refused. A hold with no valid quorum stays held.

The clock must not go backwards: a regression is refused.

## Approver binding (`approver.ts`)

An approval binds to `approvalDigest`: SHA-256 over a length-prefixed encoding of the transaction canonical bytes, nonce, policy id, expiry and the display text the gate parsed itself. Approvers sign `approvalMessage(digest)` with every algorithm listed (default: ed25519 and ml-dsa-65, both required). The device screen is not trusted; a different rendering gives a different digest. `Gate.evaluate` returns the digest, tier and display text in `hold.approval`.

Tiers, set per authority in `approval`: low tier (below `high_tier_amount`, known payee) accepts one approver on phone-passkey (with attestation accepted by the injected `AttestationVerifier`), external-clear-signing or hsm. High tier (at or above the threshold, new or look-alike payee, or a policy change via `Gate.applyPolicyChange`) needs external-clear-signing or hsm and two approvals with different `approverId` and different `deviceId`. Requester ids and keys are excluded. Any invalid approval in the list fails the release.

A real attestation verifier must check: the attested challenge equals the approval digest; security level (TEE or StrongBox, or Secure Enclave); patch level; verified boot and locked bootloader; chain to both current Google roots (RSA and ECDSA) with revocation; the attested key is the registered approver key. The `verified` flag on the evidence is a hint from the device and is never trusted.

Tests: `test/unit/gate.test.ts` (attack table and happy path), `test/unit/gate-adversarial.test.ts` (property-based invariants), `test/unit/approver.test.ts` (binding, tiers), `test/unit/state-store.test.ts` (crash, truncation, rollback, reload), `test/unit/gate-advisors.test.ts` and `test/unit/gate-advisor-models.test.ts` (advisors).

## Advisors (optional, friction only)

`advisors/` holds model-backed advisors the gate can consult through `GateConfig.advisors`. The rule is one-directional: an advisor can add friction and nothing else.

- The contract (`advisors/types.ts`): `advise(instruction, history, context)` returns `{signals: [{kind, score 0..1, calibrated?, reason}], effect: "none" | "hold" | "escalate"}`. No type says allow, lifts a refusal, releases a hold, or names a payee or amount. The advisor receives a frozen read-only projection built by the gate, so it cannot change what is signed.
- The run-time guard (`advisors/guard.ts`) rejects the whole output on any unknown key (an extra `allow`, `amount`, `decision`), a non-finite or out-of-range score, an unknown effect, a thrown error or a timeout. The gate itself never reads anything from advice other than the effect and the signals.
- Order: advisors run only after provenance, intent decode and policy. A refusal stays a refusal and no advisor is called. An allow can become a hold; a hold stays a hold (advisors can lengthen the delay with `escalate`, by `escalate_delay_factor`, default 2). Release still goes only through `Gate.release` with the quorum.
- Fail closed: if a critical advisor fails, times out or returns malformed output, an instruction at or above `fail_closed_at_or_above` (base units, one value or one per asset, default `"0"` = everything) is held. Below the tier the deterministic result stands. Each run (id, status ok/error/timeout/malformed, effect, signals with scores as fixed-point strings) is written into the audit record.
- Advisors: `ForecastAdvisor` (Chronos-3 `POST /forecasts`; only `chronos-3-*` ids are accepted; escalates outside the [p05, p95] band, configurable); `EmbeddingAdvisor` (embeddinggemma-2; a payee that is not known but very near a known one is held); `DecisionAdvisor` (typed questions needs_review / tactic / severity, each with `none_of_these`; options de-duplicated before sending; calibration hook with temperature and isotonic placeholders; runs against an injected `DecisionClient`, no live client until a decision model is served); `ExplainerAdvisor` (qwen4-35b-a3b; writes a human-readable reason for a hold, strict JSON `{explanation, effect: none|escalate}`, not critical).
- Untrusted text: the decision and explainer models get gate-parsed numbers, booleans and a fixed vocabulary of reason codes (`advisors/facts.ts`). The embedding advisor sees only the payee identifier. Memo and other free text from the requester are never sent to any model.
- Live use: `PlatformClient` reads the key from the environment variable `BOLI_TZL_KEY`, sends it as a bearer token, and never logs or echoes it. It uses `/forecasts`, which returns no signed receipt; if `/time/forecasts` is adopted later, its receipt id must be stored in the audit record first.
- Evaluation: `node --experimental-strip-types tools/gate-advisor-eval/index.ts` generates synthetic series with slow-drip, new-payee and amount-ramp attacks and prints detection and false-hold rates beside a rolling z-score baseline. Offline it uses simple stand-ins, not the real models; with `BOLI_TZL_KEY` set it uses the live client (default 10 trials per scenario).

### Advisor limits

- Advisors cannot make a payment safe. They can only make a risky one slower. A good attacker who stays inside the learned band, uses a known payee and keeps the amount normal passes every advisor (the slow-drip result in the evaluation shows it).
- A statistical forecast flags about 10% of honest payments by construction at p05/p95. That is a false-hold rate paid in operator time; widen the band to trade it for misses.
- Chronos-3 sees amounts only, not payees, dates or purpose. Amounts are converted to JavaScript numbers, so amounts above 2^53 base units lose precision.
- Embedding similarity of addresses and IBANs is weak: these strings are not language. It catches some look-alikes and misses others; it is an addition to `lookAlike`, not a replacement.
- The decision model is not served yet. Scores are not probabilities unless `calibrated` is true, and the calibrators are placeholders fitted on synthetic data only. The reported calibration error comes from a synthetic model and says nothing about a real one.
- The response layout of `/forecasts` quantiles (level by step) is read from the OpenAPI schema and not yet checked against a live answer.
- The advisor timeout uses the real clock; the rest of the gate takes an injected clock. Holds raised by an advisor are not re-checked at release.
- The explainer only runs when the deterministic checks already held; a hold raised only by another advisor gets no explanation. Its text is cleaned (printable ASCII, 400 characters, no links) but is still model output: show it as text, never as markup.
- Advisor history is the gate in-memory history of allowed payments; a restart empties it unless seeded with `advisors.history`.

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
