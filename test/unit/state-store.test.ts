// SPDX-License-Identifier: MIT OR Apache-2.0
// Durable gate state: crash between append and return, truncation and rollback, reload.
import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, readFileSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Gate, instructionDigest, instructionMessage } from "../../finance/src/gate/gate.ts";
import type { Authority, Instruction } from "../../finance/src/gate/gate.ts";
import { FileStateStore, StoreRefusal } from "../../finance/src/gate/state-store.ts";
import type { HighWater, StateStore } from "../../finance/src/gate/state-store.ts";
import { PlanSimulator } from "../../finance/src/policy/clear-signing.ts";
import { generateKey } from "../../src/signer/schemes.ts";
import { verifyAuditChain } from "../../src/pure/audit-chain.ts";

const T0 = Date.parse("2026-12-10T12:00:00Z");
const key = generateKey("ed25519+ml-dsa-65");
const A = "0x" + "ab12cd34".repeat(5), NEW = "0x" + "77".repeat(20);
const auth: Authority = { id: "auth-1", principal: "agent", asset: "USDC", per_tx_cap: "100000", window_cap: "1000", window_seconds: 3600, hold_at_or_above: "5000", hold_delay_seconds: 60,
  allow_recipients: [A], expires_at: "2026-12-11T12:00:00Z", quorum: { version: "boli-quorum-v1", k: 1, min_schemes: 1, signers: [] } };
const mkGate = (store: StateStore, clock = { t: T0 }) => ({ clock, gate: new Gate({ principals: [{ id: "agent", scheme: key.schemeId, public_key: key.publicKey }], authorities: [auth], simulator: new PlanSimulator(), clock: () => clock.t, store }) });
let n = 0;
const instr = (clock: { t: number }, amount: bigint, nonce?: string, to = A): Instruction => {
  const i: Instruction = { request: { requestId: "r" + ++n, agentId: "agent", asset: "USDC", amount, recipient: to, at: new Date(clock.t).toISOString(), plan: { from: "v", transfers: [{ asset: "USDC", amount, to }] } },
    source: { kind: "channel", principal: "agent" }, nonce: nonce ?? "n" + n, issued_at: new Date(clock.t).toISOString() };
  i.signature = key.sign(instructionMessage(instructionDigest(i)));
  return i;
};
const tmp = () => join(mkdtempSync(join(tmpdir(), "gate-store-")), "state.jsonl");
const open = (p: string, highWater: HighWater | null, afterAppend?: (r: { t: string }) => void) => new FileStateStore(p, { highWater, afterAppend });
const refusal = (f: () => unknown, reason: string) => assert.throws(f, (e: unknown) => e instanceof StoreRefusal && e.reason === reason);

test("reload: nonces, spend window, holds and the audit chain survive a restart", async () => {
  const p = tmp();
  const s1 = open(p, null); const g1 = mkGate(s1);
  const first = instr(g1.clock, 600n, "same");
  assert.equal((await g1.gate.evaluate(first)).decision, "allow");
  const h = await g1.gate.evaluate(instr(g1.clock, 100n, undefined, NEW));
  assert.equal(h.decision, "hold");
  const mark = s1.highWater(); s1.close();

  const s2 = open(p, mark); const g2 = mkGate(s2);
  assert.equal(g2.gate.audit.length, 2);
  assert.equal(verifyAuditChain(g2.gate.audit).ok, true);
  assert.deepEqual(g2.gate.pendingHolds(), [h.hold!.id]);
  assert.match((await g2.gate.evaluate(first)).reasons.join(" "), /replay/); // nonce kept
  assert.equal((await g2.gate.evaluate(instr(g2.clock, 500n))).decision, "hold"); // 600 + 500 > window cap 1000: spend kept
  assert.equal(g2.gate.audit.length, 4); // the replay refusal is recorded too
  assert.equal(verifyAuditChain(g2.gate.audit).ok, true);
  s2.close();
});

test("crash between append and return: the record is durable, the replay is refused, the spend counts", async () => {
  const p = tmp();
  const s1 = open(p, null, (r) => { if (r.t === "audit") throw new Error("crash"); });
  const g1 = mkGate(s1);
  const i = instr(g1.clock, 900n, "crashy");
  await assert.rejects(g1.gate.evaluate(i), /crash/); // the caller never saw allow
  s1.close();
  const s2 = open(p, null); const g2 = mkGate(s2);
  assert.equal(g2.gate.audit.length, 1);
  assert.equal(g2.gate.audit[0]!.action, "gate.allow"); // recorded before it could be returned
  assert.match((await g2.gate.evaluate(i)).reasons.join(" "), /replay/);
  assert.equal((await g2.gate.evaluate(instr(g2.clock, 200n))).decision, "hold"); // 900 already counted
  s2.close();
});

test("a torn last line (crash mid-write, never acknowledged) is cut off; acknowledged records stay", async () => {
  const p = tmp();
  const s1 = open(p, null); const g1 = mkGate(s1);
  await g1.gate.evaluate(instr(g1.clock, 100n));
  const mark = s1.highWater(); s1.close();
  appendFileSync(p, "deadbeef {\"s\":99,\"p\":\"x\",\"r\":{\"t\":\"nonce\",\"k\":\"half");
  const s2 = open(p, mark);
  assert.equal(s2.repairedTail, true);
  assert.equal(s2.auditRows().length, 1);
  s2.close();
  const s3 = open(p, mark); assert.equal(s3.repairedTail, false); s3.close();
});

test("truncation at a line boundary behind the high-water mark is a rollback refusal", async () => {
  const p = tmp();
  const s1 = open(p, null); const g1 = mkGate(s1);
  await g1.gate.evaluate(instr(g1.clock, 100n));
  const afterFirst = readFileSync(p).length;
  await g1.gate.evaluate(instr(g1.clock, 100n));
  const mark = s1.highWater(); assert.equal(mark.seq, 2); s1.close();
  truncateSync(p, afterFirst);
  refusal(() => open(p, mark), "rollback");
  // without a mark the same truncation is undetectable: this is the documented limit
  open(p, null).close();
});

test("rollback to an older file copy, a swapped history, an edited line and a removed line are refused", async () => {
  const p = tmp();
  const s1 = open(p, null); const g1 = mkGate(s1);
  await g1.gate.evaluate(instr(g1.clock, 100n));
  const old = readFileSync(p, "utf8");
  await g1.gate.evaluate(instr(g1.clock, 100n));
  const mark = s1.highWater(); s1.close();
  const full = readFileSync(p, "utf8");
  writeFileSync(p, old);
  refusal(() => open(p, mark), "rollback");
  const lines = full.split("\n");
  writeFileSync(p, lines.map((l, k) => (k === 1 ? l.replace("100", "101") : l)).join("\n"));
  refusal(() => open(p, mark), "corrupt");
  writeFileSync(p, [lines[0], ...lines.slice(2)].join("\n"));
  refusal(() => open(p, mark), "corrupt");
  // another history of the same length: hash at the mark differs
  const q = tmp(); const sq = open(q, null); const gq = mkGate(sq);
  await gq.gate.evaluate(instr(gq.clock, 100n)); await gq.gate.evaluate(instr(gq.clock, 100n)); sq.close();
  refusal(() => open(q, mark), "rollback");
});

test("a deleted hold stays deleted after reload", async () => {
  const p = tmp();
  const s1 = open(p, null); const g1 = mkGate(s1);
  const h = await g1.gate.evaluate(instr(g1.clock, 6000n));
  assert.equal(h.decision, "hold");
  s1.deleteHold(h.hold!.id); // as release does
  const mark = s1.highWater(); s1.close();
  const s2 = open(p, mark);
  assert.deepEqual(s2.holdIds(), []);
  s2.close();
});
