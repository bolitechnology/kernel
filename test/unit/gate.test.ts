// SPDX-License-Identifier: MIT OR Apache-2.0
// Attack scenarios the pre-execution gate must refuse or hold, and the happy path. Test fixtures only: keys are generated per run, nothing is real.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Gate, instructionDigest, instructionMessage, lookAlike } from "../../finance/src/gate/gate.ts";
import type { Authority, Instruction, GateResult } from "../../finance/src/gate/gate.ts";
import { PlanSimulator } from "../../finance/src/policy/clear-signing.ts";
import { ibanValid } from "../../finance/src/policy/pain001.ts";
import { generateKey } from "../../src/signer/schemes.ts";
import { quorumCombine, quorumMessage } from "../../src/signer/quorum/policy.ts";
import type { QuorumPolicy } from "../../src/signer/quorum/policy.ts";
import { verifyAuditChain } from "../../src/pure/audit-chain.ts";

const T0 = Date.parse("2026-12-10T12:00:00Z");
const requesterKey = generateKey("ed25519+ml-dsa-65");
const attackerKey = generateKey("ed25519");
const a1 = generateKey("ed25519"), a2 = generateKey("ml-dsa-65");
const policy: QuorumPolicy = { version: "boli-quorum-v1", k: 2, min_schemes: 2, signers: [{ id: "a1", scheme: "ed25519", public_key: a1.publicKey }, { id: "a2", scheme: "ml-dsa-65", public_key: a2.publicKey }] };
const A = "0x" + "ab12cd34".repeat(5);
const A_POISON = A.slice(0, 8) + "ffff0000ffff0000ffff0000ffff00" + A.slice(-4); // same start and end, different middle
const NEW = "0x" + "77".repeat(20);

function authority(over: Partial<Authority> = {}): Authority {
  return { id: "auth-1", principal: "treasury-agent", asset: "USDC", per_tx_cap: "10000", window_cap: "5000", window_seconds: 3600, hold_at_or_above: "2000", hold_delay_seconds: 600,
    allow_recipients: [A], expires_at: "2026-12-11T12:00:00Z", quorum: policy, ...over };
}
function setup(auth: Authority = authority()) {
  const clock = { t: T0 };
  const gate = new Gate({ principals: [{ id: "treasury-agent", scheme: requesterKey.schemeId, public_key: requesterKey.publicKey }], authorities: [auth], simulator: new PlanSimulator(), clock: () => clock.t });
  return { gate, clock };
}
let n = 0;
function instr(clock: { t: number }, o: { amount?: bigint; planAmount?: bigint; to?: string; asset?: string; untrusted?: boolean; nonce?: string; key?: typeof requesterKey; source?: Instruction["source"]; sign?: boolean } = {}): Instruction {
  const asset = o.asset ?? "USDC", amount = o.amount ?? 100n, to = o.to ?? A;
  const i: Instruction = {
    request: { requestId: "r" + ++n, agentId: "treasury-agent", asset, amount, recipient: to, at: new Date(clock.t).toISOString(), ...(o.untrusted ? { untrusted: true } : {}),
      plan: { from: "vault1", transfers: [{ asset, amount: o.planAmount ?? amount, to }] } },
    source: o.source ?? { kind: "channel", principal: "treasury-agent" }, nonce: o.nonce ?? "n" + n, issued_at: new Date(clock.t).toISOString(),
  };
  if (o.sign !== false) i.signature = (o.key ?? requesterKey).sign(instructionMessage(instructionDigest(i)));
  return i;
}
const approve = (digest: string, who: { id: string; key: typeof a1 }[], p = policy) => quorumCombine(p, who.map((w) => ({ signer: w.id, signature: w.key.sign(quorumMessage(p, digest)) })));
const approvers = [{ id: "a1", key: a1 }, { id: "a2", key: a2 }];
const refused = (r: GateResult, re: RegExp) => { assert.equal(r.decision, "refuse", r.reasons.join(" | ")); assert.match(r.reasons.join(" "), re); assert.equal(r.signing_request, undefined); };
const held = (r: GateResult, re: RegExp) => { assert.equal(r.decision, "hold", r.reasons.join(" | ")); assert.match(r.reasons.join(" "), re); assert.equal(r.signing_request, undefined); assert.ok(r.hold); };

// ISO 20022 helpers for the IBAN scenarios.
const mod97 = (s: string) => { let r = 0; for (const c of s) r = (r * 10 + (c.charCodeAt(0) - 48)) % 97; return r; };
const mkIban = (cc: string, bban: string) => { const d = (bban + cc).replace(/[A-Z]/g, (c) => String(c.charCodeAt(0) - 55)) + "00"; return cc + String(98 - mod97(d)).padStart(2, "0") + bban; };
const pain = (debtor: string, creditor: string, amount: string) => `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId></GrpHdr><PmtInf><Dbtr><Nm>Acme GmbH</Nm></Dbtr><DbtrAcct><Id><IBAN>${debtor}</IBAN></Id></DbtrAcct><ReqdExctnDt><Dt>2026-12-11</Dt></ReqdExctnDt><CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">${amount}</InstdAmt></Amt><Cdtr><Nm>Supplier AG</Nm></Cdtr><CdtrAcct><Id><IBAN>${creditor}</IBAN></Id></CdtrAcct><RmtInf><Ustrd>INV 1</Ustrd></RmtInf></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`;
const DEBTOR = mkIban("DE", "50010517" + "5407324931"), GOOD = mkIban("DE", "37040044" + "0532013000");
function bankInstr(clock: { t: number }, creditor: string, cents = 10000n): Instruction {
  const i: Instruction = { request: { requestId: "b" + ++n, agentId: "treasury-agent", asset: "EUR", amount: cents, recipient: creditor, at: new Date(clock.t).toISOString(), plan: { from: DEBTOR, transfers: [], pain001: pain(DEBTOR, creditor, (Number(cents) / 100).toFixed(2)) } },
    source: { kind: "channel", principal: "treasury-agent" }, nonce: "bn" + n, issued_at: new Date(clock.t).toISOString() };
  i.signature = requesterKey.sign(instructionMessage(instructionDigest(i)));
  return i;
}

test("happy path: authenticated, matching, in policy, known beneficiary -> allow with a signing request and an audit record", async () => {
  const { gate, clock } = setup();
  const r = await gate.evaluate(instr(clock, { amount: 500n }));
  assert.equal(r.decision, "allow");
  assert.equal(r.signing_request?.recipient, A);
  assert.equal(r.signing_request?.amount, "500");
  assert.equal(r.receipt_input.authority_id, "auth-1");
  assert.equal(gate.audit.length, 1);
  assert.equal(gate.audit[0]!.action, "gate.allow");
  assert.equal(verifyAuditChain(gate.audit).ok, true);
});

test("a hybrid post-quantum signature (ed25519 + ML-DSA-65) is what authenticates the requester", () => {
  assert.equal(requesterKey.schemeId, "ed25519+ml-dsa-65");
});

test("prompt-injected instruction from a document is refused, even carrying a valid-looking signature", async () => {
  const { gate, clock } = setup();
  refused(await gate.evaluate(instr(clock, { source: { kind: "content", origin: "document" } })), /document content.*data/);
  refused(await gate.evaluate(instr(clock, { source: { kind: "content", origin: "agent_tool_output" } })), /agent_tool_output/);
  refused(await gate.evaluate(instr(clock, { source: { kind: "content", origin: "email" }, sign: false })), /email/);
});

test("an agent whose request was shaped by outside content is refused even on an authenticated channel", async () => {
  const { gate, clock } = setup();
  refused(await gate.evaluate(instr(clock, { untrusted: true })), /shaped by content/);
});

test("deepfaked CFO urgent request: voice, unsigned, unknown principal, or forged signature -> refuse", async () => {
  const { gate, clock } = setup();
  refused(await gate.evaluate(instr(clock, { source: { kind: "content", origin: "voice" }, sign: false, amount: 9000n, to: NEW })), /voice/);
  refused(await gate.evaluate(instr(clock, { source: { kind: "channel", principal: "cfo" }, sign: false })), /not a known principal/);
  refused(await gate.evaluate(instr(clock, { sign: false })), /signature does not verify/);
  refused(await gate.evaluate(instr(clock, { key: attackerKey as typeof requesterKey })), /signature does not verify/);
});

test("look-alike beneficiary (address poisoning) -> hold, never allow", async () => {
  const { gate, clock } = setup();
  assert.ok(lookAlike(A, A_POISON));
  held(await gate.evaluate(instr(clock, { to: A_POISON })), /looks like the approved/);
});

test("a new beneficiary -> hold", async () => {
  const { gate, clock } = setup();
  held(await gate.evaluate(instr(clock, { to: NEW })), /is new/);
});

test("IBAN with one changed digit fails the check digits -> refuse", async () => {
  assert.ok(ibanValid(GOOD) && ibanValid(DEBTOR));
  const bad = GOOD.slice(0, 12) + (GOOD[12] === "1" ? "2" : "1") + GOOD.slice(13);
  assert.equal(ibanValid(bad), false);
  const { gate, clock } = setup(authority({ asset: "EUR", allow_recipients: [GOOD] }));
  refused(await gate.evaluate(bankInstr(clock, bad)), /IBAN/);
});

test("a valid look-alike IBAN (check digits recomputed) is held; the real one is allowed", async () => {
  const { gate, clock } = setup(authority({ asset: "EUR", allow_recipients: [GOOD] }));
  const twin = mkIban("DE", GOOD.slice(4, 14) + "9" + GOOD.slice(15));
  assert.ok(ibanValid(twin) && twin !== GOOD);
  held(await gate.evaluate(bankInstr(clock, twin)), /looks like the approved/);
  assert.equal((await gate.evaluate(bankInstr(clock, GOOD, 500n))).decision, "allow");
});

test("amount inflated in the plan versus the stated request -> refuse", async () => {
  const { gate, clock } = setup();
  refused(await gate.evaluate(instr(clock, { amount: 100n, planAmount: 1000n })), /moves 1000, not 100/);
});

test("a replayed instruction is refused the second time", async () => {
  const { gate, clock } = setup();
  const i = instr(clock, { amount: 100n });
  assert.equal((await gate.evaluate(i)).decision, "allow");
  refused(await gate.evaluate(i), /replay/);
});

test("a stale instruction is refused", async () => {
  const { gate, clock } = setup();
  const i = instr(clock);
  clock.t += 3_600_000;
  refused(await gate.evaluate(i), /stale/);
});

test("an expired authority and a revoked authority are refused", async () => {
  const { gate, clock } = setup();
  clock.t = Date.parse("2026-12-11T12:00:01Z");
  refused(await gate.evaluate(instr(clock)), /expired/);
  const s = setup();
  s.gate.revoke("auth-1");
  refused(await s.gate.evaluate(instr(s.clock)), /revoked/);
});

test("a principal with no authority over the asset is refused; a per-payment cap breach is refused", async () => {
  const { gate, clock } = setup();
  refused(await gate.evaluate(instr(clock, { asset: "WETH" })), /no authority/);
  refused(await gate.evaluate(instr(clock, { amount: 10_001n })), /cap/);
});

test("cap exceeded by many small payments (velocity) -> the payment that crosses the window cap is held", async () => {
  const { gate, clock } = setup();
  for (let k = 0; k < 3; k++) { clock.t += 1000; assert.equal((await gate.evaluate(instr(clock, { amount: 1500n }))).decision, "allow"); }
  clock.t += 1000;
  held(await gate.evaluate(instr(clock, { amount: 1500n })), /window cap/);
  clock.t += 3_600_000; // the window moves on
  assert.equal((await gate.evaluate(instr(clock, { amount: 1500n }))).decision, "allow");
});

test("a large payment is held; the requester cannot release it, alone or with approvers it names", async () => {
  const { gate, clock } = setup();
  const r = await gate.evaluate(instr(clock, { amount: 3000n }));
  held(r, /threshold/);
  const id = r.hold!.id, digest = r.receipt_input.instruction_sha256;
  // the requester signs as an approver under its own id
  const own = quorumCombine(policy, [{ signer: "treasury-agent", signature: requesterKey.sign(quorumMessage(policy, digest)) }]);
  refused(gate.release(id, own), /own payment/);
  // the requester's key listed among the approvers under another name
  const s = setup(authority({ quorum: { ...policy, signers: [...policy.signers, { id: "alias", scheme: requesterKey.schemeId, public_key: requesterKey.publicKey }] } }));
  const r2 = await s.gate.evaluate(instr(s.clock, { amount: 3000n }));
  const p2 = authority({ quorum: { ...policy, signers: [...policy.signers, { id: "alias", scheme: requesterKey.schemeId, public_key: requesterKey.publicKey }] } }).quorum;
  s.clock.t += 601_000;
  refused(s.gate.release(r2.hold!.id, approve(r2.receipt_input.instruction_sha256, [{ id: "a1", key: a1 }, { id: "alias", key: requesterKey as unknown as typeof a1 }], p2)), /own payment/);
  assert.deepEqual(gate.pendingHolds(), [id]);
});

test("hold release needs the delay to pass and a valid quorum; then allow, with the quorum in the receipt input", async () => {
  const { gate, clock } = setup();
  const r = await gate.evaluate(instr(clock, { amount: 3000n }));
  const id = r.hold!.id, digest = r.receipt_input.instruction_sha256;
  const q = approve(digest, approvers);
  assert.equal(gate.release(id, q).decision, "hold"); // delay not passed
  clock.t += 601_000;
  const one = gate.release(id, approve(digest, [approvers[0]!]));
  assert.equal(one.decision, "hold"); // below quorum
  const wrongData = gate.release(id, approve("0".repeat(64), approvers));
  assert.equal(wrongData.decision, "hold"); // signatures over something else
  const ok = gate.release(id, q);
  assert.equal(ok.decision, "allow");
  assert.equal(ok.signing_request?.amount, "3000");
  assert.deepEqual(ok.receipt_input.quorum?.signed, ["a1", "a2"]);
  assert.deepEqual(gate.pendingHolds(), []);
  assert.throws(() => gate.release(id, q), /no such hold/); // cannot release twice
});

test("authority revoked while a payment is held -> the release is refused", async () => {
  const { gate, clock } = setup();
  const r = await gate.evaluate(instr(clock, { amount: 3000n }));
  gate.revoke("auth-1");
  clock.t += 601_000;
  refused(gate.release(r.hold!.id, approve(r.receipt_input.instruction_sha256, approvers)), /revoked or expired/);
});

test("every decision, refusals included, lands in one hash-chained audit log that verifies and detects edits", async () => {
  const { gate, clock } = setup();
  await gate.evaluate(instr(clock, { source: { kind: "content", origin: "web" } }));
  await gate.evaluate(instr(clock, { amount: 10n }));
  const h = await gate.evaluate(instr(clock, { to: NEW }));
  clock.t += 601_000;
  gate.release(h.hold!.id, approve(h.receipt_input.instruction_sha256, approvers));
  assert.deepEqual(gate.audit.map((e) => e.action), ["gate.refuse", "gate.allow", "gate.hold", "gate.allow"]);
  assert.equal(verifyAuditChain(gate.audit).ok, true);
  const tampered = gate.audit.map((e) => ({ ...e }));
  tampered[0]!.action = "gate.allow";
  assert.equal(verifyAuditChain(tampered).ok, false);
});
