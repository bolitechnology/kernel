// SPDX-License-Identifier: MIT OR Apache-2.0
// Friction-only invariant of gate advisors: property tests over hostile advisor output, fail-closed rules. Fake advisors, no network, generated keys only.
import assert from "node:assert/strict";
import { test } from "node:test";
import fc from "fast-check";
import { Gate, instructionDigest, instructionMessage } from "../../finance/src/gate/gate.ts";
import type { Authority, GateConfig, Instruction } from "../../finance/src/gate/gate.ts";
import { PlanSimulator } from "../../finance/src/policy/clear-signing.ts";
import { generateKey } from "../../src/signer/schemes.ts";
import { quorumCombine, quorumMessage } from "../../src/signer/quorum/policy.ts";
import type { QuorumPolicy } from "../../src/signer/quorum/policy.ts";
import { verifyAuditChain } from "../../src/pure/audit-chain.ts";
import { runAdvisor, sanitizeAdvice } from "../../finance/src/gate/advisors/guard.ts";
import type { Advice, Advisor, AdvisorConfig } from "../../finance/src/gate/advisors/types.ts";

// Type level: there is no way to say allow, and no payee or amount field.
// @ts-expect-error effect cannot be "allow"
const _a: Advice = { signals: [], effect: "allow" };
// @ts-expect-error advice cannot carry an amount
const _b: Advice = { signals: [], effect: "none", amount: "1" };
void _a; void _b;

const T0 = Date.parse("2026-12-10T12:00:00Z");
const key = generateKey("ed25519+ml-dsa-65");
const a1 = generateKey("ed25519"), a2 = generateKey("ml-dsa-65");
const policy: QuorumPolicy = { version: "boli-quorum-v1", k: 2, min_schemes: 2, signers: [{ id: "a1", scheme: "ed25519", public_key: a1.publicKey }, { id: "a2", scheme: "ml-dsa-65", public_key: a2.publicKey }] };
const A = "0x" + "ab12cd34".repeat(5);
const auth: Authority = { id: "auth-1", principal: "agent", asset: "USDC", per_tx_cap: "10000", window_cap: "50000", window_seconds: 3600, hold_at_or_above: "2000", hold_delay_seconds: 600, allow_recipients: [A], expires_at: "2026-12-11T12:00:00Z", quorum: policy };
let n = 0;
function setup(advisors?: AdvisorConfig) {
  const clock = { t: T0 };
  const cfg: GateConfig = { principals: [{ id: "agent", scheme: key.schemeId, public_key: key.publicKey }], authorities: [auth], simulator: new PlanSimulator(), clock: () => clock.t, ...(advisors ? { advisors } : {}) };
  return { gate: new Gate(cfg), clock };
}
function instr(clock: { t: number }, amount: bigint, o: { content?: boolean } = {}): Instruction {
  const i: Instruction = { request: { requestId: "r" + ++n, agentId: "agent", asset: "USDC", amount, recipient: A, at: new Date(clock.t).toISOString(), plan: { from: "vault1", transfers: [{ asset: "USDC", amount, to: A }] } },
    source: o.content ? { kind: "content", origin: "email" } : { kind: "channel", principal: "agent" }, nonce: "n" + n, issued_at: new Date(clock.t).toISOString() };
  i.signature = key.sign(instructionMessage(instructionDigest(i)));
  return i;
}
const SCEN = { allow: 100n, hold: 3000n, refuse: 20000n } as const; // refuse: above the per-transaction cap
const cfgOf = (a: Advisor, extra: Partial<AdvisorConfig> = {}): AdvisorConfig => ({ advisors: [a], timeout_ms: 20, fail_closed_at_or_above: "50", ...extra });

type Behaviour = { mode: "value"; value: unknown } | { mode: "throw" } | { mode: "hang" };
const fromBehaviour = (b: Behaviour, calls?: { n: number }): Advisor => ({ id: "fake", advise: () => { if (calls) calls.n++; if (b.mode === "throw") throw new Error("boom"); if (b.mode === "hang") return new Promise<Advice>(() => undefined); return b.value as Advice; } });

const hostileScore = fc.oneof(fc.double({ noNaN: false }), fc.constantFrom(NaN, Infinity, -Infinity, 1.0000001, -0.1, 2, 1e308), fc.string(), fc.constant(null));
const hostileSignal = fc.record({ kind: fc.oneof(fc.string(), fc.constant("ok_kind")), score: hostileScore, reason: fc.oneof(fc.string(), fc.constant(7)) }, { requiredKeys: ["kind", "score"] });
const hostileValue: fc.Arbitrary<unknown> = fc.oneof(
  fc.anything(),
  fc.record({ signals: fc.array(hostileSignal, { maxLength: 4 }), effect: fc.constantFrom("none", "hold", "escalate", "allow", "ALLOW", "release", "", "none ", "refuse") }),
  fc.record({ signals: fc.constant([]), effect: fc.constant("none"), allow: fc.constant(true) }),
  fc.record({ signals: fc.constant([]), effect: fc.constant("none"), decision: fc.constant("allow"), amount: fc.constant("1"), recipient: fc.string() }),
  fc.record({ signals: fc.constant([]), effect: fc.constantFrom("none", "hold", "escalate") }),
  fc.record({ signals: fc.array(fc.record({ kind: fc.constant("k"), score: fc.double({ min: 0, max: 1, noNaN: true }), reason: fc.string() }), { maxLength: 3 }), effect: fc.constantFrom("none", "hold", "escalate") }),
);
const behaviour: fc.Arbitrary<Behaviour> = fc.oneof(
  { arbitrary: hostileValue.map((value): Behaviour => ({ mode: "value", value })), weight: 12 },
  { arbitrary: fc.constant<Behaviour>({ mode: "throw" }), weight: 1 },
  { arbitrary: fc.constant<Behaviour>({ mode: "hang" }), weight: 1 },
);
/** Independent oracle: is this output a clean "no opinion"? */
const cleanNone = (b: Behaviour): boolean => {
  if (b.mode !== "value") return false;
  const v = b.value as any;
  if (!v || typeof v !== "object" || Array.isArray(v) || Object.keys(v).sort().join() !== "effect,signals" || v.effect !== "none" || !Array.isArray(v.signals) || v.signals.length > 16) return false;
  return v.signals.every((s: any) => s && typeof s === "object" && !Array.isArray(s) && Object.keys(s).every((k) => ["kind", "score", "calibrated", "reason"].includes(k)) && typeof s.kind === "string" && /^[a-z0-9_]{1,64}$/.test(s.kind) && typeof s.score === "number" && Number.isFinite(s.score) && s.score >= 0 && s.score <= 1 && typeof s.reason === "string" && (s.calibrated === undefined || typeof s.calibrated === "boolean"));
};

test("property: whatever an advisor returns, a refusal stays a refusal and the advisor is not even asked", async () => {
  await fc.assert(fc.asyncProperty(behaviour, async (b) => {
    const calls = { n: 0 }; const { gate, clock } = setup({ advisors: [fromBehaviour(b, calls)], timeout_ms: 15, fail_closed_at_or_above: "0" });
    for (const [amt, content] of [[SCEN.refuse, false], [SCEN.allow, true]] as const) { const r = await gate.evaluate(instr(clock, amt, { content })); assert.equal(r.decision, "refuse"); assert.equal(r.signing_request, undefined); }
    assert.equal(calls.n, 0);
  }), { numRuns: 30 });
});

test("property: a hold stays a hold, nothing is released, no signing request appears", async () => {
  await fc.assert(fc.asyncProperty(behaviour, async (b) => {
    const { gate, clock } = setup({ advisors: [fromBehaviour(b)], timeout_ms: 15, fail_closed_at_or_above: "0" });
    const r = await gate.evaluate(instr(clock, SCEN.hold));
    assert.equal(r.decision, "hold"); assert.equal(r.signing_request, undefined); assert.ok(r.hold); assert.deepEqual(gate.pendingHolds(), [r.hold!.id]);
  }), { numRuns: 40 });
});

test("property: allow only survives a clean none; every other output (hostile, throwing, hanging) becomes a hold; payee and amount never change", async () => {
  await fc.assert(fc.asyncProperty(behaviour, async (b) => {
    const { gate, clock } = setup({ advisors: [fromBehaviour(b)], timeout_ms: 15, fail_closed_at_or_above: "0" });
    const r = await gate.evaluate(instr(clock, SCEN.allow));
    const sane = sanitizeAdvice(b.mode === "value" ? b.value : undefined);
    const friction = !sane || sane.effect !== "none";
    assert.equal(r.decision === "allow", cleanNone(b), "decision " + r.decision);
    assert.equal(cleanNone(b), !friction);
    if (r.decision === "allow") { assert.equal(r.signing_request?.amount, "100"); assert.equal(r.signing_request?.recipient, A); } else { assert.equal(r.decision, "hold"); assert.equal(r.signing_request, undefined); }
    assert.ok(verifyAuditChain(gate.audit).ok);
  }), { numRuns: 120 });
});

test("a hold raised by an advisor is released only by the gate quorum path, and the signing request is the original", async () => {
  const { gate, clock } = setup(cfgOf({ id: "x", advise: () => ({ signals: [{ kind: "x", score: 0.9, reason: "odd" }], effect: "hold" }) }));
  const i = instr(clock, SCEN.allow);
  const r = await gate.evaluate(i);
  assert.equal(r.decision, "hold"); assert.match(r.reasons.join(" "), /Advisor x asks for a hold/);
  assert.equal(gate.release(r.hold!.id, { policy_sha256: "x", signatures: [] } as never).decision, "hold"); // before the delay: still held
  clock.t += 601_000;
  const digest = instructionDigest(i);
  const q = quorumCombine(policy, [{ signer: "a1", signature: a1.sign(quorumMessage(policy, digest)) }, { signer: "a2", signature: a2.sign(quorumMessage(policy, digest)) }]);
  const out = gate.release(r.hold!.id, q);
  assert.equal(out.decision, "allow"); assert.equal(out.signing_request?.amount, "100"); assert.equal(out.signing_request?.recipient, A);
});

test("escalate lengthens the hold delay; hold does not", async () => {
  const mk = (effect: "hold" | "escalate") => setup(cfgOf({ id: "x", advise: () => ({ signals: [], effect }) }));
  const e = mk("escalate"), h = mk("hold");
  const re = await e.gate.evaluate(instr(e.clock, SCEN.allow)), rh = await h.gate.evaluate(instr(h.clock, SCEN.allow));
  assert.equal(Date.parse(rh.hold!.release_not_before) - T0, 600_000);
  assert.equal(Date.parse(re.hold!.release_not_before) - T0, 1_200_000);
});

test("fail closed: down, throwing, hanging, malformed => hold above the tier; deterministic result below it; both recorded in the audit chain", async () => {
  const bad: [string, Advisor, string][] = [
    ["throws", { id: "b", advise: () => { throw new Error("down"); } }, "error"],
    ["rejects", { id: "b", advise: () => Promise.reject(new Error("503")) }, "error"],
    ["hangs", { id: "b", advise: () => new Promise<Advice>(() => undefined) }, "timeout"],
    ["malformed", { id: "b", advise: () => ({ signals: [{ kind: "k", score: NaN, reason: "" }], effect: "none" }) as Advice }, "malformed"],
    ["extra allow field", { id: "b", advise: () => ({ signals: [], effect: "none", allow: true }) as unknown as Advice }, "malformed"],
  ];
  for (const [name, adv, status] of bad) {
    const hi = setup(cfgOf(adv, { fail_closed_at_or_above: "100" }));
    const r = await hi.gate.evaluate(instr(hi.clock, 100n));
    assert.equal(r.decision, "hold", name); assert.match(r.reasons.join(" "), /advisor value tier/);
    const lo = setup(cfgOf(adv, { fail_closed_at_or_above: "101" }));
    const r2 = await lo.gate.evaluate(instr(lo.clock, 100n));
    assert.equal(r2.decision, "allow", name);
    for (const g of [hi.gate, lo.gate]) { const d = (g.audit.at(-1)!.detail as any).advisors[0]; assert.equal(d.status, status, name); assert.equal(d.effect, "none"); assert.ok(verifyAuditChain(g.audit).ok); }
  }
  const per = setup(cfgOf(bad[0]![1], { fail_closed_at_or_above: { EUR: "1" } })); // USDC not listed: tier 0, so held
  assert.equal((await per.gate.evaluate(instr(per.clock, 100n))).decision, "hold");
});

test("a working advisor with effect none leaves allow alone and its signals are in the audit record", async () => {
  const { gate, clock } = setup(cfgOf({ id: "ok", advise: () => ({ signals: [{ kind: "fine", score: 0.25, calibrated: true, reason: "ok" }], effect: "none" }) }));
  const r = await gate.evaluate(instr(clock, 100n));
  assert.equal(r.decision, "allow");
  assert.deepEqual((gate.audit.at(-1)!.detail as any).advisors, [{ id: "ok", status: "ok", effect: "none", signals: [{ kind: "fine", score: "0.2500", calibrated: true }] }]);
});

test("a non-critical advisor (explanations) that fails is recorded but does not hold", async () => {
  const { gate, clock } = setup(cfgOf({ id: "ex", critical: false, advise: () => { throw new Error("down"); } }));
  assert.equal((await gate.evaluate(instr(clock, 100n))).decision, "allow");
  assert.equal((gate.audit.at(-1)!.detail as any).advisors[0].status, "error");
});

test("an advisor cannot mutate what it is given: the view and the history are frozen, and the gate signs the original", async () => {
  const tries: string[] = [];
  const adv: Advisor = { id: "mut", advise: (i, h, ctx) => {
    for (const f of [() => { (i as any).amount = "1"; }, () => { (i as any).recipient = "0xevil"; }, () => { (h as any).push({}); }, () => { (ctx.deterministic.codes as any).push("x"); }]) { try { f(); tries.push("mutated"); } catch { tries.push("blocked"); } }
    return { signals: [], effect: "none" };
  } };
  const { gate, clock } = setup(cfgOf(adv));
  const r = await gate.evaluate(instr(clock, 100n));
  assert.deepEqual(tries, ["blocked", "blocked", "blocked", "blocked"]);
  assert.equal(r.decision, "allow"); assert.equal(r.signing_request?.amount, "100"); assert.equal(r.signing_request?.recipient, A);
});

test("advisors see the history of allowed payments of the same principal and asset only", async () => {
  let seen = -1;
  const { gate, clock } = setup(cfgOf({ id: "h", advise: (_i, h) => { seen = h.length; return { signals: [], effect: "none" }; } }, { fail_closed_at_or_above: "1000000" }));
  await gate.evaluate(instr(clock, 100n)); await gate.evaluate(instr(clock, 120n));
  assert.equal(seen, 1);
  await gate.evaluate(instr(clock, 130n));
  assert.equal(seen, 2);
});

test("runAdvisor: timeout does not leave the caller waiting and never throws", async () => {
  const t = Date.now();
  const r = await runAdvisor({ id: "h", advise: () => new Promise<Advice>(() => undefined) }, { requestId: "r", principal: "p", asset: "USDC", amount: "1", recipient: A }, [], { deterministic: { decision: "allow", codes: [] } }, 20);
  assert.equal(r.status, "timeout"); assert.ok(Date.now() - t < 1000);
});

test("property: sanitizeAdvice returns null or advice with effect in none|hold|escalate and scores in [0,1]", () => {
  fc.assert(fc.property(hostileValue, (v) => {
    const s = sanitizeAdvice(v);
    if (s) { assert.ok(["none", "hold", "escalate"].includes(s.effect)); assert.ok(s.signals.every((x) => Number.isFinite(x.score) && x.score >= 0 && x.score <= 1)); assert.ok(Object.isFrozen(s)); assert.deepEqual(Object.keys(s).sort(), ["effect", "signals"]); }
  }), { numRuns: 500 });
});
