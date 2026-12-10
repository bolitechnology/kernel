// SPDX-License-Identifier: MIT OR Apache-2.0
// Keeps examples/reference-payment-flow from rotting: the whole demo runs here, offline, on the fixtures.
import assert from "node:assert/strict";
import { test } from "node:test";
import { runFlow } from "../../examples/reference-payment-flow/run.ts";
import { NoopChainAdapter } from "../../finance/src/chains/adapter.ts";
import { verifyReceiptOffline } from "../../src/verifier/index.ts";

const adapter = new NoopChainAdapter();
const report = await runFlow(undefined, adapter);
const by = (name: string) => report.fixtures.find((f) => f.file.startsWith(name))!;

test("benign file: hold, high tier, two approvers release it, hybrid receipt verifies offline", () => {
  const b = by("benign");
  assert.equal(b.decision, "hold");
  assert.equal(b.tier, "high");
  assert.equal(b.released, true);
  assert.equal(b.receipt!.signature_alg, "ed25519+ml-dsa-65");
  assert.equal(b.verifyOk, true);
  assert.equal((b.receipt!.body as { approval_digest: string }).approval_digest, b.approvalDigest);
});

test("look-alike beneficiary is held and flagged, and one approver cannot release it", () => {
  const l = by("lookalike");
  assert.equal(l.decision, "hold");
  assert.match(l.reasons.join(" "), /looks like the approved/);
  assert.equal(l.released, false);
  assert.equal(l.receipt, undefined);
});

test("amount that disagrees with the document is refused before anything is signed", () => {
  const m = by("amount-mismatch");
  assert.equal(m.decision, "refuse");
  assert.match(m.reasons.join(" "), /A transfer moves 2500000, not 250000/);
  assert.equal(m.receipt, undefined);
});

test("tampered receipt is rejected, edited or re-hashed", () => {
  const b = by("benign");
  assert.equal(b.tamperRejected!.amount, "body_hash");
  assert.equal(b.tamperRejected!.rehashed, "signature");
  const edited = { ...b.receipt!, signature_alg: "ed25519" };
  assert.equal(verifyReceiptOffline(edited, []).valid, false);
});

test("replay is refused: instruction, hold release, and chain submission", () => {
  const r = by("benign").replay!;
  assert.match(r.instruction, /^refuse: .*replay/);
  assert.match(r.release, /^refused: no such hold/);
  assert.match(r.submit, /^same txRef/);
  assert.equal(adapter.submitted.length, 1);
});

test("no-op chain adapter is idempotent on receipt id and sends nothing", async () => {
  const a = new NoopChainAdapter();
  const rc = by("benign").receipt!;
  const x = await a.submit(rc), y = await a.submit(rc);
  assert.equal(x, y);
  assert.match(x, /^noop:[0-9a-f]{16}$/);
  assert.equal(a.submitted.length, 1);
});
