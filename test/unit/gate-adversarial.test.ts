// SPDX-License-Identifier: MIT OR Apache-2.0
// Adversarial tests for the pre-execution gate. Assume a deceived or hijacked agent and a skilled attacker, and prove invariants
// with property-based tests (fast-check) plus targeted scenarios. Fixtures only: keys are generated per run, nothing is real.
import assert from "node:assert/strict";
import { test } from "node:test";
import fc from "fast-check";
import { Gate, instructionDigest, instructionMessage } from "../../finance/src/gate/gate.ts";
import type { Authority, GateResult, Instruction } from "../../finance/src/gate/gate.ts";
import { PlanSimulator } from "../../finance/src/policy/clear-signing.ts";
import type { TxPlan } from "../../finance/src/policy/plan.ts";
import { generateKey } from "../../src/signer/schemes.ts";
import { quorumCombine, quorumMessage } from "../../src/signer/quorum/policy.ts";
import type { QuorumPolicy, QuorumSignature } from "../../src/signer/quorum/policy.ts";
import { verifyAuditChain } from "../../src/pure/audit-chain.ts";
import type { AuditRow } from "../../src/pure/audit-chain.ts";

const T0 = Date.parse("2026-12-10T12:00:00Z");
const SKEW = 300_000;
const reqKey = generateKey("ed25519");
const otherKey = generateKey("ed25519");
const a1 = generateKey("ed25519"), a2 = generateKey("ml-dsa-65");
const policy: QuorumPolicy = { version: "boli-quorum-v1", k: 2, min_schemes: 2, signers: [{ id: "a1", scheme: "ed25519", public_key: a1.publicKey }, { id: "a2", scheme: "ml-dsa-65", public_key: a2.publicKey }] };
// A policy that (wrongly) also lists the requester's own key as an approver: the gate must still refuse that approval.
const policyWithReq: QuorumPolicy = { version: "boli-quorum-v1", k: 2, min_schemes: 1, signers: [...policy.signers, { id: "rq", scheme: "ed25519", public_key: reqKey.publicKey }] };
const A = "0x" + "ab12cd34".repeat(5);
const NEW = "0x" + "77".repeat(20);
const POISON = A.slice(0, 8) + "ffff0000ffff0000ffff0000ffff00" + A.slice(-4);
const RECIPIENTS = [A, NEW, POISON, A.toUpperCase().replace("0X", "0x"), A + " ", " " + A, A.replace("a", "а"), A.replace("0x", "0х"), ""];

function authority(over: Partial<Authority> = {}): Authority {
  return { id: "auth-1", principal: "treasury-agent", asset: "USDC", per_tx_cap: "10000", window_cap: "5000", window_seconds: 3600, hold_at_or_above: "2000", hold_delay_seconds: 600,
    allow_recipients: [A], expires_at: "2026-12-11T12:00:00Z", quorum: policy, ...over };
}
function setup(auth: Authority = authority(), t = T0) {
  const clock = { t };
  const gate = new Gate({ principals: [{ id: "treasury-agent", scheme: reqKey.schemeId, public_key: reqKey.publicKey }], authorities: [auth], simulator: new PlanSimulator(), clock: () => clock.t });
  return { gate, clock };
}
let seq = 0;
interface Opts { amount?: unknown; planAmount?: unknown; to?: string; planTo?: string; asset?: string; nonce?: string; issued?: string; plan?: TxPlan; untrusted?: boolean; source?: unknown; key?: typeof reqKey }
function build(clock: { t: number }, o: Opts = {}): Instruction {
  const asset = o.asset ?? "USDC", amount = ("amount" in o ? o.amount : 100n) as bigint, to = o.to ?? A;
  const i = {
    request: { requestId: "r" + ++seq, agentId: "treasury-agent", asset, amount, recipient: to, at: new Date(clock.t).toISOString(), ...(o.untrusted ? { untrusted: true } : {}),
      plan: o.plan ?? { from: "vault1", transfers: [{ asset, amount: ("planAmount" in o ? o.planAmount : amount) as bigint, to: o.planTo ?? to }] } },
    source: (o.source ?? { kind: "channel", principal: "treasury-agent" }) as Instruction["source"], nonce: o.nonce ?? "n" + seq, issued_at: o.issued ?? new Date(clock.t).toISOString(),
  } as Instruction;
  try { i.signature = (o.key ?? reqKey).sign(instructionMessage(instructionDigest(i))); } catch { /* unsignable (malformed): left unsigned */ }
  return i;
}
const clone = <T>(x: T): T => structuredClone(x);
const noSigning = (r: GateResult) => { if (r.decision !== "allow") assert.equal(r.signing_request, undefined); };
const approve = (p: QuorumPolicy, digest: string, who: { id: string; key: { sign(m: Uint8Array): string } }[]): QuorumSignature =>
  quorumCombine(p, who.map((w) => ({ signer: w.id, signature: w.key.sign(quorumMessage(p, digest)) })));

const fcOpts = (numRuns: number) => ({ numRuns, seed: 20261210 });

// ---------------------------------------------------------------------------------------------------------------------------
// (1) Content or untrusted sources never produce an allow.
test("INV1: no allow for any instruction whose source is content or whose request is untrusted, whatever the other fields", async () => {
  const origin = fc.oneof(fc.constantFrom("email", "web", "document", "agent_tool_output", "voice", "chat", "unknown"), fc.string());
  const source = fc.oneof(
    origin.map((o) => ({ kind: "content", origin: o })),
    fc.record({ kind: fc.string(), origin: origin, principal: fc.constantFrom("treasury-agent", "treasury-agent ", "Treasury-Agent", "__proto__", "") }),
  );
  await fc.assert(fc.asyncProperty(source, fc.bigInt(-10n, 20000n), fc.constantFrom(...RECIPIENTS), fc.boolean(), fc.boolean(), async (src, amt, to, validKey, fromChannelFlip) => {
    const { gate, clock } = setup();
    // A genuinely signed instruction whose source label is swapped afterwards (the label is not covered by the signature).
    const i = build(clock, { amount: amt, to, key: validKey ? reqKey : otherKey });
    i.source = src as Instruction["source"];
    if ((src as { kind: string }).kind === "channel" && !fromChannelFlip) return; // kind "channel" with an arbitrary principal is covered by the next test
    const r = await gate.evaluate(i);
    if ((src as { kind: string }).kind !== "channel") assert.equal(r.decision, "refuse");
    assert.notEqual(r.decision, "allow"); noSigning(r);
  }), fcOpts(150));
  await fc.assert(fc.asyncProperty(fc.bigInt(1n, 1999n), fc.constantFrom(A, NEW, POISON), async (amt, to) => {
    const { gate, clock } = setup();
    const r = await gate.evaluate(build(clock, { amount: amt, to, untrusted: true }));
    assert.equal(r.decision, "refuse"); assert.match(r.reasons.join(" "), /shaped by content/); noSigning(r);
  }), fcOpts(60));
});

test("INV1: a channel instruction re-labelled as content after signing, or signed by the wrong key, or for another principal, is refused", async () => {
  const { gate, clock } = setup();
  const good = build(clock, { amount: 100n });
  const relabelled = clone(good); relabelled.source = { kind: "content", origin: "web" };
  assert.equal((await gate.evaluate(relabelled)).decision, "refuse");
  assert.equal((await gate.evaluate(build(clock, { key: otherKey }))).decision, "refuse");
  assert.equal((await gate.evaluate(build(clock, { source: { kind: "channel", principal: "someone-else" } }))).decision, "refuse");
  assert.equal((await gate.evaluate(good)).decision, "allow", "the untouched original is still fine (the relabelled copy did not burn its nonce: it never reached the nonce check)");
});

// ---------------------------------------------------------------------------------------------------------------------------
// (2) An allow never differs from what the principal signed.
const pool = { assets: ["USDC", "USDT", "usdc", "USDC "], amounts: [1n, 99n, 100n, 101n, 1999n, 5000n, 10000n, 10001n], tos: [A, NEW, POISON] };
test("INV2: for any request and any plan, an allow means exactly one transfer, equal in payee, amount and asset to the signed request", async () => {
  const transfer = fc.record({ asset: fc.constantFrom(...pool.assets), amount: fc.constantFrom(...pool.amounts), to: fc.constantFrom(...pool.tos) });
  await fc.assert(fc.asyncProperty(
    fc.record({ asset: fc.constantFrom(...pool.assets), amount: fc.constantFrom(...pool.amounts), to: fc.constantFrom(...pool.tos) }),
    fc.array(transfer, { maxLength: 3 }), fc.boolean(), fc.boolean(),
    async (req, transfers, mirror, withApproval) => {
      const { gate, clock } = setup();
      const plan: TxPlan = { from: "vault1", transfers: mirror ? [{ ...req }, ...transfers.slice(0, 1)] : transfers, ...(withApproval ? { approvals: [{ asset: "USDC", spender: NEW, amount: 1n }] } : {}) };
      const i = build(clock, { asset: req.asset, amount: req.amount, to: req.to, plan });
      const r = await gate.evaluate(i);
      if (r.decision === "allow") {
        assert.equal(plan.transfers.length, 1); assert.equal(plan.approvals, undefined);
        const t = plan.transfers[0]!;
        assert.deepEqual([t.to, t.amount, t.asset], [req.to, req.amount, req.asset]);
        const s = r.signing_request!;
        assert.deepEqual([s.recipient, s.amount, s.asset, s.instruction_sha256], [req.to, req.amount.toString(), req.asset, instructionDigest(i)]);
        assert.equal(req.asset, "USDC"); assert.ok(req.amount <= 10000n); assert.equal(req.to, A);
      } else noSigning(r);
    }), fcOpts(300));
});

test("INV2: changing any signed field after signing (payee, amount, asset, plan, nonce, time, id) never yields allow or hold", async () => {
  const mutate: ((i: Instruction) => void)[] = [
    (i) => { i.request.recipient = NEW; }, (i) => { i.request.amount += 1n; }, (i) => { i.request.asset = "USDT"; },
    (i) => { i.request.plan!.transfers[0]!.to = NEW; }, (i) => { i.request.plan!.transfers[0]!.amount = 1n; }, (i) => { i.request.plan!.from = "vault2"; },
    (i) => { i.nonce += "x"; }, (i) => { i.issued_at = new Date(Date.parse(i.issued_at) + 1000).toISOString(); }, (i) => { i.request.requestId += "x"; },
    (i) => { i.request.purpose = "pay the attacker"; }, (i) => { delete i.request.untrusted; i.request.untrusted = false; },
    (i) => { i.request.plan!.transfers.push({ asset: "USDC", amount: 1n, to: NEW }); }, (i) => { i.request.plan!.approvals = [{ asset: "USDC", spender: NEW, amount: 9n }]; },
    (i) => { i.request.plan!.evm = { from: "x", to: NEW, data: "0x", chainId: 1 }; },
  ];
  await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: mutate.length - 1 }), fc.bigInt(1n, 1999n), async (k, amt) => {
    const { gate, clock } = setup();
    const i = build(clock, { amount: amt });
    mutate[k]!(i);
    const r = await gate.evaluate(i);
    assert.equal(r.decision, "refuse", `mutation ${k}: ${r.reasons.join(" | ")}`); assert.equal(r.signing_request, undefined);
  }), fcOpts(120));
});

test("INV2 (chain): a plan that carries a raw EVM or Solana transaction is not readable by the list reader and is refused, so a different chain, payee or amount cannot hide behind the lists", async () => {
  const { gate, clock } = setup();
  const evm = build(clock, { plan: { from: "vault1", transfers: [{ asset: "USDC", amount: 100n, to: A }], evm: { from: "vault1", to: NEW, data: "0xa9059cbb" + "00".repeat(64), value: 0n, chainId: 137 } } });
  const sol = build(clock, { plan: { from: "vault1", transfers: [{ asset: "USDC", amount: 100n, to: A }], solanaVault: { programId: "p", payer: "q", key: "k", nextKey: "n" } } });
  for (const i of [evm, sol]) { const r = await gate.evaluate(i); assert.equal(r.decision, "refuse", r.reasons.join(" | ")); assert.equal(r.signing_request, undefined); }
});

// ---------------------------------------------------------------------------------------------------------------------------
// (3) Replays never allow.
test("INV3: after a nonce has been used once, every later instruction with it is refused, in any order and with any content", async () => {
  const op = fc.record({ n: fc.integer({ min: 0, max: 3 }), amt: fc.bigInt(1n, 300n), resend: fc.boolean() });
  await fc.assert(fc.asyncProperty(fc.array(op, { minLength: 2, maxLength: 14 }), async (ops) => {
    const { gate, clock } = setup(authority({ window_cap: "1000000" }));
    const seen = new Set<number>(); const last = new Map<number, Instruction>();
    for (const o of ops) {
      const i = o.resend && last.has(o.n) ? clone(last.get(o.n)!) : build(clock, { amount: o.amt, nonce: "nonce-" + o.n });
      last.set(o.n, i);
      const r = await gate.evaluate(i);
      if (seen.has(o.n)) { assert.equal(r.decision, "refuse"); assert.match(r.reasons.join(" "), /replay/); noSigning(r); }
      seen.add(o.n);
    }
  }), fcOpts(150));
});

test("INV3: a batch evaluated in one order and replayed in any other order is refused on the second pass", async () => {
  await fc.assert(fc.asyncProperty(fc.shuffledSubarray([0, 1, 2, 3, 4, 5], { minLength: 1 }), fc.shuffledSubarray([0, 1, 2, 3, 4, 5], { minLength: 6 }), async (first, second) => {
    const { gate, clock } = setup(authority({ window_cap: "1000000" }));
    const batch = [0, 1, 2, 3, 4, 5].map((k) => build(clock, { amount: BigInt(10 + k), nonce: "b" + k }));
    for (const k of first) await gate.evaluate(clone(batch[k]!));
    for (const k of second) { const r = await gate.evaluate(clone(batch[k]!)); if (first.includes(k)) { assert.equal(r.decision, "refuse"); assert.match(r.reasons.join(" "), /replay/); } }
    // And every one of them, now, a third time.
    for (const k of second) assert.equal((await gate.evaluate(clone(batch[k]!))).decision, "refuse");
  }), fcOpts(60));
});

test("INV3: a held instruction cannot be replayed while held, after release, or re-signed with the same nonce and another amount", async () => {
  const { gate, clock } = setup();
  const i = build(clock, { amount: 3000n, nonce: "held-1" });
  const h = await gate.evaluate(i);
  assert.equal(h.decision, "hold");
  assert.equal((await gate.evaluate(clone(i))).decision, "refuse", "replay while held");
  clock.t += 601_000;
  const rel = gate.release(h.hold!.id, approve(policy, instructionDigest(i), [{ id: "a1", key: a1 }, { id: "a2", key: a2 }]));
  assert.equal(rel.decision, "allow");
  assert.equal((await gate.evaluate(clone(i))).decision, "refuse", "the original, now stale, is refused");
  for (const again of [build(clock, { amount: 3000n, nonce: "held-1" }), build(clock, { amount: 1n, nonce: "held-1" })]) {
    const r = await gate.evaluate(again); assert.equal(r.decision, "refuse"); assert.match(r.reasons.join(" "), /replay/);
  }
  assert.throws(() => gate.release(h.hold!.id, approve(policy, instructionDigest(i), [{ id: "a1", key: a1 }, { id: "a2", key: a2 }])), /no such hold/, "a hold releases once");
});

// ---------------------------------------------------------------------------------------------------------------------------
// (4) The rolling window cap holds for any sequence of small payments.
test("INV4: cumulative allowed spend in any rolling window never exceeds the cap, for random small payments at random times", async () => {
  const CAP = 1000n, WINDOW = 600;
  const step = fc.record({ dt: fc.integer({ min: 0, max: 400_000 }), amt: fc.bigInt(1n, 400n) });
  await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 40 }), async (steps) => {
    const { gate, clock } = setup(authority({ per_tx_cap: "1000000000", hold_at_or_above: "1000000000", window_cap: CAP.toString(), window_seconds: WINDOW }));
    const allowed: { t: number; amt: bigint }[] = [];
    for (const s of steps) {
      clock.t += s.dt;
      const r = await gate.evaluate(build(clock, { amount: s.amt }));
      if (r.decision === "allow") allowed.push({ t: clock.t, amt: s.amt }); else noSigning(r);
      for (const e of allowed) {
        const sum = allowed.filter((x) => x.t > e.t - WINDOW * 1000 && x.t <= e.t).reduce((a, x) => a + x.amt, 0n);
        assert.ok(sum <= CAP, `window ending ${e.t} sums to ${sum}`);
      }
    }
  }), fcOpts(150));
});

// ---------------------------------------------------------------------------------------------------------------------------
// (5) Hold release.
test("INV5: a hold is released only by a valid quorum without the requester, after the delay, never after revocation or expiry", async () => {
  const flag = fc.boolean();
  await fc.assert(fc.asyncProperty(flag, flag, flag, flag, flag, flag, flag, fc.constantFrom("early", "edge", "late", "expired"), flag, async (s1, s2, sr, v1, v2, vr, dup, when, revoke) => {
    const auth = authority({ quorum: policyWithReq });
    const { gate, clock } = setup(auth);
    const i = build(clock, { amount: 3000n });
    const h = await gate.evaluate(i);
    assert.equal(h.decision, "hold");
    const digest = instructionDigest(i);
    const wrong = "0".repeat(64);
    const parts: { signer: string; signature: string }[] = [];
    const add = (id: string, key: { sign(m: Uint8Array): string }, valid: boolean) => parts.push({ signer: id, signature: key.sign(quorumMessage(policyWithReq, valid ? digest : wrong)) });
    if (s1) add("a1", a1, v1); if (s2) add("a2", a2, v2); if (sr) add("rq", reqKey, vr); if (dup && s1) add("a1", a1, v1);
    const nb = T0 + 600_000;
    clock.t = when === "early" ? nb - 1000 : when === "edge" ? nb : when === "late" ? nb + 3_600_000 : Date.parse("2026-12-12T00:00:00Z");
    if (revoke) gate.revoke("auth-1");
    const r = gate.release(h.hold!.id, quorumCombine(policyWithReq, parts));
    const model = !sr && s1 && v1 && s2 && v2 && !(dup && s1) && when !== "early" && when !== "expired" && !revoke;
    assert.equal(r.decision === "allow", model, `${r.decision}: ${r.reasons.join(" | ")}`);
    if (r.decision !== "allow") noSigning(r); else assert.equal(r.signing_request?.instruction_sha256, digest);
    if (r.decision === "allow") assert.ok(!r.receipt_input.quorum!.signed.includes("rq"));
  }), fcOpts(48));
});

test("INV5: approvals for another instruction, another policy, a malformed quorum, or none at all never release", async () => {
  const { gate, clock } = setup();
  const i = build(clock, { amount: 3000n });
  const h = await gate.evaluate(i);
  clock.t += 601_000;
  const other = build(clock, { amount: 3001n });
  const bogus: unknown[] = [
    approve(policy, instructionDigest(other), [{ id: "a1", key: a1 }, { id: "a2", key: a2 }]), // other instruction
    approve(policy, instructionDigest(i), [{ id: "a1", key: a1 }]), // below k
    approve({ ...policy, k: 1 }, instructionDigest(i), [{ id: "a1", key: a1 }]), // another policy
    null, undefined, {}, { signatures: null }, { policy_sha256: "x", signatures: [null] }, { policy_sha256: approve(policy, instructionDigest(i), []).policy_sha256, signatures: [{ signer: "a1" }] },
    approve(policy, instructionDigest(i), [{ id: "a1", key: a1 }, { id: "a1", key: a1 }]), // same approver twice
    approve(policy, instructionDigest(i), [{ id: "a1", key: otherKey }, { id: "a2", key: a2 }]), // forged
  ];
  for (const q of bogus) {
    let r: GateResult | undefined;
    try { r = gate.release(h.hold!.id, q as QuorumSignature); } catch { /* a throw is not an allow */ }
    assert.notEqual(r?.decision, "allow"); if (r) noSigning(r);
  }
  assert.equal(gate.pendingHolds().length, 1, "the hold is still pending after every failed attempt");
  assert.equal(gate.release(h.hold!.id, approve(policy, instructionDigest(i), [{ id: "a1", key: a1 }, { id: "a2", key: a2 }])).decision, "allow");
});

test("INV5: a quorum that the requester joined (by id or by key under another id) is refused even when it also meets k without the requester", async () => {
  const { gate, clock } = setup(authority({ quorum: policyWithReq }));
  const i = build(clock, { amount: 3000n }); const h = await gate.evaluate(i); clock.t += 601_000;
  const q = approve(policyWithReq, instructionDigest(i), [{ id: "a1", key: a1 }, { id: "a2", key: a2 }, { id: "rq", key: reqKey }]);
  const r = gate.release(h.hold!.id, q);
  assert.equal(r.decision, "refuse"); assert.match(r.reasons.join(" "), /requester cannot approve/);
});

// ---------------------------------------------------------------------------------------------------------------------------
// (6) Unicode, whitespace, case, leading zeros, and numeric-format tricks.
test("INV6: amounts of any runtime type or format (1e3, 0x10, 1,000, negative, NaN, huge, strings, floats) never allow or hold and never crash the gate", async () => {
  const weird: unknown[] = ["1e3", "0x10", "1,000", " 16 ", "16", "-5", "NaN", "Infinity", "99999999999999999999999999", "٣", "1_000", "0b1", "1n", "", " ", "5\u0000",
    1e3, 16, NaN, Infinity, -1, 0.5, 1e21, null, undefined, {}, [], [5n], true, -5n, 0n, 10n ** 30n, 2n ** 256n, -(2n ** 64n)];
  for (const v of weird) for (const planV of [v, 1000n, 16n]) {
    const { gate, clock } = setup();
    const i = build(clock, { amount: v, planAmount: planV });
    let r: GateResult | undefined;
    try { r = await gate.evaluate(i); } catch (e) { assert.fail(`the gate threw on amount ${String(typeof v === "bigint" ? v + "n" : v)} / plan ${String(planV)}: ${(e as Error).message}`); }
    assert.equal(r.decision, "refuse", `amount ${String(typeof v === "object" ? Object.prototype.toString.call(v) + String(v) : v)} -> ${r.decision}`); assert.equal(r.signing_request, undefined);
    assert.equal(gate.audit.length, 1, "even a malformed instruction is recorded");
  }
  // A signed 5n tampered into the string "5" or the number 5 keeps the same digest: the type must still be rejected.
  const { gate, clock } = setup();
  for (const same of ["5", 5]) { const i = build(clock, { amount: 5n }); (i.request as { amount: unknown }).amount = same; (i.request.plan!.transfers[0] as { amount: unknown }).amount = same; assert.equal((await gate.evaluate(i)).decision, "refuse"); }
});

test("INV6: payee look-alikes (case, whitespace, homoglyphs, zero-width, fullwidth) are never an allow unless byte-identical to an approved recipient", async () => {
  await fc.assert(fc.asyncProperty(fc.constantFrom(...RECIPIENTS, A.slice(0, 20) + "​" + A.slice(20), A.replace("1", "１"), A + "\n", A.replace("c", "с")), fc.bigInt(1n, 1999n), async (to, amt) => {
    const { gate, clock } = setup();
    const r = await gate.evaluate(build(clock, { to, amount: amt }));
    if (r.decision === "allow") assert.equal(to, A); else noSigning(r);
  }), fcOpts(100));
});

// ISO 20022 bank path. IBAN with S and I letters so that case-folding quirks (long s, dotless i) are exercised.
const mod97 = (s: string) => { let r = 0; for (const c of s) r = (r * 10 + (c.charCodeAt(0) - 48)) % 97; return r; };
const mkIban = (cc: string, bban: string) => { const d = (bban + cc).replace(/[A-Z]/g, (c) => String(c.charCodeAt(0) - 55)) + "00"; return cc + String(98 - mod97(d)).padStart(2, "0") + bban; };
const DEBTOR = mkIban("DE", "500105175407324931"), GOOD = mkIban("GB", "SIIS60161331926819");
const pain = (creditor: string, amount: string) => `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId></GrpHdr><PmtInf><Dbtr><Nm>Acme GmbH</Nm></Dbtr><DbtrAcct><Id><IBAN>${DEBTOR}</IBAN></Id></DbtrAcct><ReqdExctnDt><Dt>2026-12-11</Dt></ReqdExctnDt><CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">${amount}</InstdAmt></Amt><Cdtr><Nm>Supplier AG</Nm></Cdtr><CdtrAcct><Id><IBAN>${creditor}</IBAN></Id></CdtrAcct><RmtInf><Ustrd>INV 1</Ustrd></RmtInf></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`;
function bank(clock: { t: number }, creditorRaw: string, amountRaw: string, cents: bigint, recipient = GOOD): Instruction {
  const i = { request: { requestId: "b" + ++seq, agentId: "treasury-agent", asset: "EUR", amount: cents, recipient, at: new Date(clock.t).toISOString(), plan: { from: DEBTOR, transfers: [], pain001: pain(creditorRaw, amountRaw) } },
    source: { kind: "channel", principal: "treasury-agent" }, nonce: "bn" + ++seq, issued_at: new Date(clock.t).toISOString() } as Instruction;
  i.signature = reqKey.sign(instructionMessage(instructionDigest(i)));
  return i;
}
const bankGate = () => setup(authority({ asset: "EUR", allow_recipients: [GOOD], per_tx_cap: "100000000000", hold_at_or_above: "100000000000", window_cap: "100000000000000" }));

test("INV6: the bank amount that is shown is the amount that is checked; non-plain-decimal strings never pass", async () => {
  const tricky = ["1e3", "0x10", "1,000", "1.000,00", "-5", "-0", "+5", "NaN", "Infinity", "1_000", "٣", "１００", "100.", ".5", "0", "0.00", "100.001", "1000000000000000", "99999999999999999999", " 100", "100 ", "1 00", "1​00", "1 00", "0100.50", "000100", "100.50", "100.5", "100"];
  const amountStr = fc.oneof(fc.constantFrom(...tricky), fc.stringMatching(/^[0-9.,eEx+\- ​]{0,9}$/), fc.string({ maxLength: 8 }));
  await fc.assert(fc.asyncProperty(amountStr, fc.bigInt(0n, 2_000_000n), fc.boolean(), async (str, guess, useExpected) => {
    const m = /^([0-9]{1,15})(?:\.([0-9]{1,2}))?$/.exec(str);
    const expected = m ? BigInt(m[1]! + (m[2] ?? "").padEnd(2, "0")) : null;
    const { gate, clock } = bankGate();
    const r = await gate.evaluate(bank(clock, GOOD, str, useExpected && expected !== null ? expected : guess));
    if (r.decision !== "refuse") {
      assert.notEqual(expected, null, `non-plain amount ${JSON.stringify(str)} was accepted`);
      assert.equal(r.receipt_input.clear_signing.length, 1);
      const line = r.receipt_input.clear_signing[0]!;
      assert.ok(line.startsWith(`Pay ${str} EUR`), `shown line differs from the document amount: ${line}`);
      const signed = r.decision === "allow" ? r.signing_request!.amount : null;
      if (signed !== null) assert.equal(signed, expected!.toString());
      assert.equal(useExpected || guess === expected, true);
    } else noSigning(r);
  }), fcOpts(400));
});

test("INV6: a creditor IBAN written with case, spaces, tabs, nbsp, zero-width, homoglyph, fullwidth or special-casing characters pays the approved IBAN or is refused", async () => {
  const base = [GOOD, GOOD.toLowerCase(), GOOD.replace(/(.{4})/g, "$1 "), "\t" + GOOD + "\n", GOOD.replace(/S/g, "ſ"), GOOD.replace(/I/g, "ı"), GOOD.replace("GB", "GВ"), GOOD.replace("GB", "ＧＢ"),
    GOOD.slice(0, 6) + "​" + GOOD.slice(6), GOOD.slice(0, 6) + " " + GOOD.slice(6), GOOD.replace("60", "٦٠"), GOOD + "‮", "﻿" + GOOD, GOOD.replace("GB", "gb")];
  const mutate = fc.tuple(fc.constantFrom(...base), fc.nat(40), fc.string({ maxLength: 2 }), fc.constantFrom("insert", "replace", "none"))
    .map(([s, at, ch, how]) => how === "none" ? s : how === "insert" ? s.slice(0, at) + ch + s.slice(at) : s.slice(0, at) + ch + s.slice(at + 1));
  await fc.assert(fc.asyncProperty(fc.oneof(fc.constantFrom(...base), mutate), async (raw) => {
    const { gate, clock } = bankGate();
    const r = await gate.evaluate(bank(clock, raw, "100.00", 10000n));
    if (r.decision !== "refuse") {
      // Only plain ASCII spacing and case may differ from the approved IBAN. Anything else would be a different shown payee than the one paid.
      assert.ok(/^[\x00-\x7f]*$/.test(raw), `non-ASCII IBAN ${JSON.stringify(raw)} was accepted`);
      assert.equal(raw.replace(/[ \t\r\n]/g, "").toUpperCase(), GOOD);
      assert.ok(r.receipt_input.clear_signing[0]!.includes(GOOD));
    } else noSigning(r);
  }), fcOpts(400));
  const { gate, clock } = bankGate();
  assert.equal((await gate.evaluate(bank(clock, GOOD, "100.00", 10000n))).decision, "allow", "the plain IBAN is allowed");
});

// ---------------------------------------------------------------------------------------------------------------------------
// (7) Audit chain.
async function noisyRun(ops: number[]): Promise<Gate> {
  const { gate, clock } = setup(authority({ window_cap: "1000000" }));
  const kept: Instruction[] = [];
  for (const k of ops) {
    clock.t += 1000;
    let i: Instruction;
    switch (k % 6) {
      case 0: i = build(clock, { amount: BigInt(1 + k) }); break;
      case 1: i = build(clock, { source: { kind: "content", origin: "email" } }); break;
      case 2: i = build(clock, { amount: 3000n }); break; // hold
      case 3: i = kept.length ? clone(kept[k % kept.length]!) : build(clock); break; // replay
      case 4: i = build(clock, { amount: 5n, planAmount: 6n }); break;
      default: i = build(clock, { to: NEW }); break;
    }
    kept.push(i);
    await gate.evaluate(i);
  }
  return gate;
}
test("INV7: the audit chain verifies after any random sequence of decisions, and records every decision", async () => {
  await fc.assert(fc.asyncProperty(fc.array(fc.nat(60), { minLength: 1, maxLength: 25 }), async (ops) => {
    const gate = await noisyRun(ops);
    const v = verifyAuditChain(gate.audit);
    assert.equal(v.ok, true); assert.equal(v.entries, ops.length); assert.equal(gate.audit.length, ops.length);
  }), fcOpts(60));
});

const strip = (rows: unknown) => (rows as Record<string, unknown>[]).map(({ seq: _s, ...r }) => r);
test("INV7: any single-byte tamper of the serialised log is detected (seq, a position label outside the hash, is the one documented exception)", async () => {
  const gate = await noisyRun([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
  const text = JSON.stringify(gate.audit);
  const original = JSON.parse(text) as AuditRow[];
  assert.equal(verifyAuditChain(original).ok, true);
  const seqOnly: number[] = [];
  await fc.assert(fc.property(fc.nat(text.length - 1), fc.integer({ min: 1, max: 255 }), (pos, x) => {
    const cc = text.charCodeAt(pos) ^ x; if (cc > 0x7e || cc < 0x20 || String.fromCharCode(cc) === text[pos]) return;
    let parsed: AuditRow[];
    try { parsed = JSON.parse(text.slice(0, pos) + String.fromCharCode(cc) + text.slice(pos + 1)); } catch { return; } // not even JSON any more: detected
    if (JSON.stringify(parsed) === text) return;
    if (!verifyAuditChain(parsed).ok) return;
    // It verified: the only acceptable cause is a change confined to seq.
    assert.deepEqual(strip(parsed), strip(original), `undetected tamper at byte ${pos}`);
    seqOnly.push(pos);
  }), { numRuns: 4000, seed: 7 });
  assert.ok(seqOnly.length >= 0);
});

test("INV7: removing, inserting, duplicating, reordering or truncating-from-the-front entries is detected", async () => {
  const gate = await noisyRun([0, 1, 2, 3, 4, 5, 6, 7]);
  const rows = gate.audit; const n = rows.length;
  for (let k = 0; k < n - 1; k++) assert.equal(verifyAuditChain(rows.filter((_, j) => j !== k)).ok, false, `drop ${k}`);
  for (let k = 0; k < n; k++) assert.equal(verifyAuditChain([...rows.slice(0, k + 1), rows[k]!, ...rows.slice(k + 1)]).ok, false, `dup ${k}`);
  for (let k = 0; k < n - 1; k++) { const s = [...rows]; [s[k], s[k + 1]] = [s[k + 1]!, s[k]!]; assert.equal(verifyAuditChain(s).ok, false, `swap ${k}`); }
  assert.equal(verifyAuditChain(rows.slice(1)).ok, false, "head cut");
  assert.equal(verifyAuditChain(rows.slice(0, n - 1)).ok, true, "tail truncation is the documented limit: the log alone cannot show it (needs an external anchor)");
});

// ---------------------------------------------------------------------------------------------------------------------------
// (8) Time.
test("INV8: an instruction dated outside the skew window, in the past or the far future, or not a date, is refused", async () => {
  await fc.assert(fc.asyncProperty(fc.oneof(fc.integer({ min: -3_000_000_000_000, max: 3_000_000_000_000 }), fc.integer({ min: -SKEW - 5000, max: SKEW + 5000 }), fc.constantFrom(-SKEW - 1, SKEW + 1, -SKEW, SKEW, 1e12)), async (off) => {
    const { gate, clock } = setup();
    const r = await gate.evaluate(build(clock, { issued: new Date(clock.t + off).toISOString() }));
    if (r.decision !== "refuse") assert.ok(Math.abs(off) <= SKEW, `offset ${off} accepted`); else noSigning(r);
  }), fcOpts(250));
  await fc.assert(fc.asyncProperty(fc.oneof(fc.string(), fc.constantFrom("", "0", "2026", "9999-12-31T23:59:59Z", "+275760-09-13T00:00:00.000Z", "2026-12-10", "12:00", "1765368000000", "Dec 10 2026 12:00 UTC", "2026-12-10T12:00:00+14:00", "2026-12-10T12:00:00-14:00", "NaN", "Invalid Date")), async (s) => {
    const { gate, clock } = setup();
    const r = await gate.evaluate(build(clock, { issued: s }));
    if (r.decision === "allow") assert.ok(Math.abs(Date.parse(s) - clock.t) <= SKEW, `date ${JSON.stringify(s)} accepted`);
  }), fcOpts(200));
});

test("INV8: a clock that goes backwards cannot revive an expired or revoked authority, undo a hold delay, or reopen a window", async () => {
  // Expiry: the authority lapses at 2026-12-11T12:00Z; the clock then jumps back to before it.
  const { gate, clock } = setup();
  assert.equal((await gate.evaluate(build(clock, { amount: 10n }))).decision, "allow");
  clock.t = Date.parse("2026-12-11T12:00:01Z");
  const late = await gate.evaluate(build(clock, { amount: 10n }));
  assert.equal(late.decision, "refuse"); assert.match(late.reasons.join(" "), /expired/);
  clock.t = T0 + 60_000; // rolled back
  const replayed = await gate.evaluate(build(clock, { amount: 10n }));
  assert.equal(replayed.decision, "refuse", "clock rollback must not revive an expired authority: " + replayed.reasons.join(" | "));
  // Hold delay: held at T0, clock forward past the delay, then back; release must not work at the earlier time.
  const s2 = setup(); const i = build(s2.clock, { amount: 3000n }); const h = await s2.gate.evaluate(i);
  s2.clock.t = T0 + 601_000; await s2.gate.evaluate(build(s2.clock, { amount: 1n })); s2.clock.t = T0 + 1000;
  const r = s2.gate.release(h.hold!.id, approve(policy, instructionDigest(i), [{ id: "a1", key: a1 }, { id: "a2", key: a2 }]));
  assert.notEqual(r.decision, "allow");
  // Window: spend, jump forward, then back: the spend must still count.
  const s3 = setup(authority({ window_cap: "1000", window_seconds: 600 }));
  assert.equal((await s3.gate.evaluate(build(s3.clock, { amount: 900n }))).decision, "allow");
  s3.clock.t += 700_000; await s3.gate.evaluate(build(s3.clock, { amount: 1n })); s3.clock.t = T0 + 1000;
  assert.notEqual((await s3.gate.evaluate(build(s3.clock, { amount: 900n }))).decision, "allow");
});

test("INV8: a clock that returns NaN or Infinity never yields an allow", async () => {
  for (const bad of [NaN, Infinity, -Infinity]) {
    const { gate, clock } = setup(); clock.t = bad;
    let r: GateResult | undefined;
    try { r = await gate.evaluate(build({ t: T0 })); } catch { /* failing closed by throwing is acceptable */ }
    assert.notEqual(r?.decision, "allow");
  }
});
