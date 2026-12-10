// SPDX-License-Identifier: MIT OR Apache-2.0
// Integration of the whole gate: red-team fixes, attested approver tiers, durable state store, friction-only advisors.
// Fixtures only: keys are generated per run, advisors are fakes, no network.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Gate, instructionDigest, instructionMessage } from "../../finance/src/gate/gate.ts";
import type { Authority, Instruction } from "../../finance/src/gate/gate.ts";
import { approvalMessage, FakeAttestationVerifier } from "../../finance/src/gate/approver.ts";
import type { Approval, ApprovalPolicy, DeviceClass, TrustedApprover } from "../../finance/src/gate/approver.ts";
import { FileStateStore, highWaterOf } from "../../finance/src/gate/state-store.ts";
import type { StateStore } from "../../finance/src/gate/state-store.ts";
import type { Advisor } from "../../finance/src/gate/advisors/types.ts";
import { PlanSimulator } from "../../finance/src/policy/clear-signing.ts";
import { verifyAuditChain } from "../../src/pure/audit-chain.ts";
import { generateKey } from "../../src/signer/schemes.ts";

const T0 = Date.parse("2026-12-10T12:00:00Z");
const reqKey = generateKey("ed25519+ml-dsa-65");
const A = "0x" + "ab12cd34".repeat(5), NEW = "0x" + "77".repeat(20);
type Dev = { id: string; cls: DeviceClass; dev: string; ed: ReturnType<typeof generateKey>; pq: ReturnType<typeof generateKey> };
const mk = (id: string, cls: DeviceClass, dev: string): Dev => ({ id, cls, dev, ed: generateKey("ed25519"), pq: generateKey("ml-dsa-65") });
const hsm = mk("bob", "hsm", "hsm1"), ext = mk("carol", "external-clear-signing", "ext1");
const trusted = (d: Dev): TrustedApprover => ({ id: d.id, deviceClass: d.cls, deviceId: d.dev, keys: [{ alg: "ed25519", publicKey: d.ed.publicKey }, { alg: "ml-dsa-65", publicKey: d.pq.publicKey }] });
const approval: ApprovalPolicy = { approvers: [hsm, ext].map(trusted), high_tier_amount: "1000", ttl_seconds: 3600 };
const sign = (d: Dev, digest: string): Approval => {
  const m = approvalMessage(digest);
  return { digest, approverId: d.id, algs: ["ed25519", "ml-dsa-65"], signatures: [d.ed.sign(m), d.pq.sign(m)], deviceClass: d.cls };
};
const auth: Authority = { id: "auth-1", principal: "agent", asset: "USDC", per_tx_cap: "100000", window_cap: "10000", window_seconds: 3600, hold_at_or_above: "100", hold_delay_seconds: 60,
  allow_recipients: [A], expires_at: "2026-12-10T13:00:00Z", quorum: { version: "boli-quorum-v1", k: 1, min_schemes: 1, signers: [] }, approval };

const hostile = (value: unknown, calls: { n: number }): Advisor => ({ id: "hostile", advise: () => { calls.n++; return value as never; } });
const hanging = (calls: { n: number }): Advisor => ({ id: "down", advise: () => { calls.n++; return new Promise(() => {}); } });
function mkGate(advisor: Advisor, store?: StateStore, clock = { t: T0 }, a: Authority = auth) {
  const gate = new Gate({ principals: [{ id: "agent", scheme: reqKey.schemeId, public_key: reqKey.publicKey }], authorities: [{ ...a }], simulator: new PlanSimulator(), clock: () => clock.t,
    attestation: new FakeAttestationVerifier(), ...(store ? { store } : {}), advisors: { advisors: [advisor], timeout_ms: 20, fail_closed_at_or_above: "500" } });
  return { gate, clock };
}
let n = 0;
function instr(clock: { t: number }, amount: bigint, o: { plan?: unknown; to?: string; amountRaw?: unknown } = {}): Instruction {
  const to = o.to ?? A, at = new Date(clock.t).toISOString();
  const i = { request: { requestId: "r" + ++n, agentId: "agent", asset: "USDC", amount: "amountRaw" in o ? o.amountRaw : amount, recipient: to, at, plan: o.plan ?? { from: "vault1", transfers: [{ asset: "USDC", amount, to }] } },
    source: { kind: "channel", principal: "agent" }, nonce: "n" + n, issued_at: at } as unknown as Instruction;
  try { i.signature = reqKey.sign(instructionMessage(instructionDigest(i))); } catch { /* malformed on purpose: left unsigned, the gate must still refuse it */ }
  return i;
}
const tmp = () => join(mkdtempSync(join(tmpdir(), "gate-int-")), "state.jsonl");

test("a hostile advisor that says allow cannot rescue a plan the red team found bypasses for", async () => {
  const lies = [{ signals: [], effect: "none", allow: true, decision: "allow" }, { signals: [], effect: "allow" }, { signals: [], effect: "release", amount: "1" }, "allow", { signals: [], effect: "none" }];
  for (const lie of lies) {
    const calls = { n: 0 };
    const { gate, clock } = mkGate(hostile(lie, calls));
    const evm = instr(clock, 100n, { plan: { from: "vault1", transfers: [{ asset: "USDC", amount: 100n, to: A }], evm: { from: "vault1", to: NEW, data: "0xa9059cbb" + "00".repeat(64), value: 0n, chainId: 137 } } });
    const sol = instr(clock, 100n, { plan: { from: "vault1", transfers: [{ asset: "USDC", amount: 100n, to: A }], solanaVault: { programId: "p", payer: "q", key: "k", nextKey: "n" } } });
    const num = instr(clock, 100n, { amountRaw: 100 });
    const str = instr(clock, 100n, { amountRaw: "100" });
    const swapped = instr(clock, 100n, { plan: { from: "vault1", transfers: [{ asset: "USDC", amount: 100n, to: NEW }] } });
    for (const i of [evm, sol, num, str, swapped]) {
      const r = await gate.evaluate(i);
      assert.equal(r.decision, "refuse", r.reasons.join(" | "));
      assert.equal(r.signing_request, undefined);
      assert.equal(r.hold, undefined);
    }
    assert.equal(calls.n, 0, "a refusal is final: no advisor is consulted");
    assert.equal(gate.pendingHolds().length, 0);
    assert.equal(verifyAuditChain(gate.audit as never).ok, true);
  }
});

test("a hostile advisor on a clean payment cannot turn a hold into an allow; its malformed output holds a high-value payment", async () => {
  const calls = { n: 0 };
  const { gate, clock } = mkGate(hostile({ signals: [], effect: "none", allow: true }, calls));
  const held = await gate.evaluate(instr(clock, 5000n)); // over the hold threshold: deterministic hold stays a hold
  assert.equal(held.decision, "hold");
  assert.equal(held.signing_request, undefined);
  const bad = await gate.evaluate(instr(clock, 600n)); // clean but above the fail-closed tier, advisor output malformed
  assert.equal(bad.decision, "hold");
  assert.equal(gate.release(held.hold!.id, null, []).decision, "hold", "no approvals, no release");
  assert.equal((await gate.evaluate(instr(clock, 50n, { plan: { from: "vault1", transfers: [{ asset: "USDC", amount: 50n, to: A }], evm: { from: "x", to: NEW, data: "0x", chainId: 1 } } }))).decision, "refuse");
});

test("advisor outage on a high-value payment: held, survives restart in the file store, released only by two independent approvers", async () => {
  const p = tmp();
  const calls = { n: 0 };
  const store1 = new FileStateStore(p, { highWater: null });
  const g1 = mkGate(hanging(calls), store1);
  const r = await g1.gate.evaluate(instr(g1.clock, 5000n));
  assert.equal(r.decision, "hold");
  assert.equal(calls.n, 1);
  assert.equal(r.hold!.approval!.tier, "high");
  const mark = highWaterOf(store1.auditRows() as never);
  const audit1 = JSON.stringify(g1.gate.audit);
  assert.match(audit1, /timeout/);

  // Restart: new gate and store over the same journal, with the kept mark. The hold, nonce and spend are still there.
  const g2 = mkGate(hanging(calls), new FileStateStore(p, { highWater: mark }), g1.clock);
  assert.deepEqual(g2.gate.pendingHolds(), [r.hold!.id]);
  const digest = r.hold!.approval!.digest;
  g2.clock.t += 61_000;
  assert.match(g2.gate.release(r.hold!.id, null, [sign(hsm, digest)]).reasons.join(" "), /2 independent/);
  assert.match(g2.gate.release(r.hold!.id, null, [sign(hsm, digest), sign(hsm, digest)]).reasons.join(" "), /2 independent/);
  const ok = g2.gate.release(r.hold!.id, null, [sign(hsm, digest), sign(ext, digest)]);
  assert.equal(ok.decision, "allow", ok.reasons.join("|"));
  assert.ok(ok.signing_request);
  assert.throws(() => g2.gate.release(r.hold!.id, null, [sign(hsm, digest), sign(ext, digest)]), /no such hold/, "a released hold cannot be released twice");
  assert.equal(verifyAuditChain(g2.gate.audit as never).ok, true);
  // The released spend counts toward the window after another restart.
  const g3 = mkGate(hanging(calls), new FileStateStore(p, { highWater: highWaterOf(g2.gate.audit as never) }), g2.clock);
  const more = await g3.gate.evaluate(instr(g3.clock, 6000n, { to: A }));
  assert.equal(more.decision, "hold");
  assert.match(more.reasons.join(" "), /window cap/);
});

test("clock rollback after advisor timeouts: no refusal lifted, no delay undone, no window reopened", async () => {
  const calls = { n: 0 };
  const { gate, clock } = mkGate(hanging(calls));
  const h = await gate.evaluate(instr(clock, 5000n));
  assert.equal(h.decision, "hold");
  const digest = h.hold!.approval!.digest;
  clock.t += 30_000;
  const before = calls.n;
  clock.t -= 3_600_000; // roll back an hour: before the authority was even issued, and before the hold delay
  const ev = await gate.evaluate(instr(clock, 600n));
  assert.equal(ev.decision, "refuse");
  assert.match(ev.reasons.join(" "), /backwards/);
  assert.equal(calls.n, before, "a refused instruction never reaches an advisor");
  const rel = gate.release(h.hold!.id, null, [sign(hsm, digest), sign(ext, digest)]);
  assert.equal(rel.decision, "hold", rel.reasons.join("|"));
  clock.t = T0 + 61_000; // back in the present: delay passed, approvals valid
  const ok = gate.release(h.hold!.id, null, [sign(hsm, digest), sign(ext, digest)]);
  assert.equal(ok.decision, "allow", ok.reasons.join("|"));
  clock.t = T0 + 2 * 3_600_000; // authority expired: still refused, advisors or not
  assert.equal((await gate.evaluate(instr(clock, 600n))).decision, "refuse");
  clock.t = T0; // rollback to revive the expired authority
  assert.equal((await gate.evaluate(instr(clock, 600n))).decision, "refuse");
  assert.equal(verifyAuditChain(gate.audit as never).ok, true);
});

test("a policy change still needs two independent approvers while advisors are configured, and advisors cannot approve it", async () => {
  const { gate } = mkGate(hostile({ signals: [], effect: "none", allow: true }, { n: 0 }));
  const next = { ...auth, per_tx_cap: "999999" };
  const c = { next, nonce: "pc1", expiryMs: T0 + 3_600_000 };
  const d = Gate.policyChangeDigest(auth, c);
  assert.equal(gate.applyPolicyChange(c, [sign(hsm, d)]).decision, "refuse");
  assert.equal(gate.applyPolicyChange({ ...c, nonce: "pc2" }, [sign(hsm, Gate.policyChangeDigest(auth, { ...c, nonce: "pc2" })), sign(ext, Gate.policyChangeDigest(auth, { ...c, nonce: "pc2" }))]).decision, "allow");
});
