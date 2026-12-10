// SPDX-License-Identifier: MIT OR Apache-2.0
// Approver binding and value tiers. Fixtures only: keys are generated per run.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Gate, instructionDigest, instructionMessage } from "../../finance/src/gate/gate.ts";
import type { Authority, Instruction } from "../../finance/src/gate/gate.ts";
import { approvalDigest, approvalMessage, FakeAttestationVerifier, verifyApproval } from "../../finance/src/gate/approver.ts";
import type { Approval, ApprovalPolicy, DeviceClass, TrustedApprover } from "../../finance/src/gate/approver.ts";
import { PlanSimulator } from "../../finance/src/policy/clear-signing.ts";
import { generateKey } from "../../src/signer/schemes.ts";

const T0 = Date.parse("2026-12-10T12:00:00Z");
const reqKey = generateKey("ed25519+ml-dsa-65");
const A = "0x" + "ab12cd34".repeat(5), NEW = "0x" + "77".repeat(20);
type Dev = { id: string; cls: DeviceClass; dev: string; ed: ReturnType<typeof generateKey>; pq: ReturnType<typeof generateKey> };
const mk = (id: string, cls: DeviceClass, dev: string): Dev => ({ id, cls, dev, ed: generateKey("ed25519"), pq: generateKey("ml-dsa-65") });
const phone = mk("alice", "phone-passkey", "ph1"), hsm1 = mk("bob", "hsm", "hsm1"), ext = mk("carol", "external-clear-signing", "ext1"), hsm1b = mk("bob2", "hsm", "hsm1");
const trusted = (d: Dev): TrustedApprover => ({ id: d.id, deviceClass: d.cls, deviceId: d.dev, keys: [{ alg: "ed25519", publicKey: d.ed.publicKey }, { alg: "ml-dsa-65", publicKey: d.pq.publicKey }] });
const policy: ApprovalPolicy = { approvers: [phone, hsm1, ext, hsm1b].map(trusted), high_tier_amount: "1000", ttl_seconds: 3600 };
const good = { challenge: "", securityLevel: "StrongBox", patchLevel: "2026-11", verifiedBoot: "Verified", roots: ["google-rsa", "google-ecdsa"] };

function sign(d: Dev, digest: string, o: { only?: string[]; att?: Partial<typeof good> | null; cls?: DeviceClass } = {}): Approval {
  const m = approvalMessage(digest), algs = o.only ?? ["ed25519", "ml-dsa-65"];
  const a: Approval = { digest, approverId: d.id, algs, signatures: algs.map((x) => (x === "ed25519" ? d.ed : d.pq).sign(m)), deviceClass: o.cls ?? d.cls };
  if (d.cls === "phone-passkey" && o.att !== null) a.attestation = { kind: "android-key", verified: true, claims: { ...good, challenge: digest, ...o.att } };
  return a;
}
function setup(over: Partial<Authority> = {}) {
  const clock = { t: T0 };
  const auth: Authority = { id: "auth-1", principal: "agent", asset: "USDC", per_tx_cap: "100000", window_cap: "1000000", window_seconds: 3600, hold_at_or_above: "100", hold_delay_seconds: 60,
    allow_recipients: [A], expires_at: "2026-12-11T12:00:00Z", quorum: { version: "boli-quorum-v1", k: 1, min_schemes: 1, signers: [] }, approval: policy, ...over };
  const gate = new Gate({ principals: [{ id: "agent", scheme: reqKey.schemeId, public_key: reqKey.publicKey }], authorities: [auth], simulator: new PlanSimulator(), clock: () => clock.t, attestation: new FakeAttestationVerifier() });
  return { gate, clock };
}
let n = 0;
async function hold(g: Gate, clock: { t: number }, amount: bigint, to = A) {
  const i: Instruction = { request: { requestId: "r" + ++n, agentId: "agent", asset: "USDC", amount, recipient: to, at: new Date(clock.t).toISOString(), plan: { from: "v", transfers: [{ asset: "USDC", amount, to }] } },
    source: { kind: "channel", principal: "agent" }, nonce: "n" + n, issued_at: new Date(clock.t).toISOString() };
  i.signature = reqKey.sign(instructionMessage(instructionDigest(i)));
  const r = await g.evaluate(i);
  assert.equal(r.decision, "hold", r.reasons.join("|"));
  return { id: r.hold!.id, ap: r.hold!.approval!, i };
}

test("digest is length-prefixed: shifting bytes between fields changes it, every field is bound", () => {
  const b = { txBytes: new Uint8Array([1, 2, 3]), nonce: "n", policyId: "p", expiryMs: 5, displayText: "pay" };
  const d = approvalDigest(b);
  assert.notEqual(d, approvalDigest({ ...b, nonce: "np", policyId: "" }));
  for (const o of [{ txBytes: new Uint8Array([1, 2, 4]) }, { nonce: "m" }, { policyId: "q" }, { expiryMs: 6 }, { displayText: "pay!" }]) assert.notEqual(d, approvalDigest({ ...b, ...o }));
  assert.equal(d, approvalDigest({ ...b }));
});

test("low tier: one phone-passkey approver with verified attestation releases the hold", async () => {
  const { gate, clock } = setup();
  const h = await hold(gate, clock, 500n);
  assert.equal(h.ap.tier, "low");
  clock.t += 61_000;
  const r = gate.release(h.id, null, [sign(phone, h.ap.digest)]);
  assert.equal(r.decision, "allow", r.reasons.join("|"));
  assert.deepEqual(r.receipt_input.approvers, ["alice"]);
});

test("low tier: attestation missing, self-claimed only, or failing the verifier keeps the hold", async () => {
  for (const att of [null, { challenge: "other" }, { securityLevel: "Software" }, { verifiedBoot: "Unverified" }, { patchLevel: "2020-01" }, { roots: ["google-rsa"] }]) {
    const { gate, clock } = setup();
    const h = await hold(gate, clock, 500n);
    clock.t += 61_000;
    const r = gate.release(h.id, null, [sign(phone, h.ap.digest, { att: att as never })]);
    assert.equal(r.decision, "hold", JSON.stringify(att));
    assert.match(r.reasons.join(" "), /attestation/);
  }
});

test("high tier (amount, new payee): a phone alone is refused; one hsm is not enough; two independent approvers release", async () => {
  for (const [amount, to] of [[5000n, A], [500n, NEW]] as const) {
    const { gate, clock } = setup();
    const h = await hold(gate, clock, amount, to);
    assert.equal(h.ap.tier, "high");
    clock.t += 61_000;
    assert.match(gate.release(h.id, null, [sign(phone, h.ap.digest)]).reasons.join(" "), /not allowed for this tier/);
    assert.match(gate.release(h.id, null, [sign(hsm1, h.ap.digest)]).reasons.join(" "), /2 independent/);
    assert.match(gate.release(h.id, null, [sign(hsm1, h.ap.digest), sign(hsm1, h.ap.digest)]).reasons.join(" "), /2 independent/);
    assert.match(gate.release(h.id, null, [sign(hsm1, h.ap.digest), sign(hsm1b, h.ap.digest)]).reasons.join(" "), /2 independent/); // same device
    const ok = gate.release(h.id, null, [sign(hsm1, h.ap.digest), sign(ext, h.ap.digest)]);
    assert.equal(ok.decision, "allow", ok.reasons.join("|"));
  }
});

test("approval is bound to the digest: another hold, a changed display, a missing algorithm, a forged half, an expired approval all fail", async () => {
  const { gate, clock } = setup();
  const h1 = await hold(gate, clock, 500n), h2 = await hold(gate, clock, 600n);
  assert.notEqual(h1.ap.digest, h2.ap.digest);
  clock.t += 61_000;
  assert.match(gate.release(h1.id, null, [sign(phone, h2.ap.digest)]).reasons.join(" "), /another digest/);
  assert.match(gate.release(h1.id, null, [sign(phone, h1.ap.digest, { only: ["ed25519"] })]).reasons.join(" "), /missing required algorithm ml-dsa-65/);
  const forged = sign(phone, h1.ap.digest); forged.signatures[1] = sign(hsm1, h1.ap.digest).signatures[1]!;
  assert.match(gate.release(h1.id, null, [forged]).reasons.join(" "), /ml-dsa-65 signature does not verify/);
  assert.match(gate.release(h1.id, null, [sign(phone, h1.ap.digest, { cls: "hsm" })]).reasons.join(" "), /device class does not match/);
  clock.t += 3600_000; // past the approval expiry
  assert.match(gate.release(h1.id, null, [sign(phone, h1.ap.digest)]).reasons.join(" "), /expired/);
  // unit: the display text is part of the digest, so a different rendering cannot reuse the signature
  const a = sign(phone, "d1");
  assert.equal(verifyApproval(a, "d2", policy.approvers, T0, { expiryMs: T0 + 1, allowed: ["phone-passkey"] }).ok, false);
});

test("the requester cannot approve; the delay still applies", async () => {
  const { gate, clock } = setup();
  const h = await hold(gate, clock, 500n);
  assert.match(gate.release(h.id, null, [sign(phone, h.ap.digest)]).reasons.join(" "), /delay has not passed/);
  clock.t += 61_000;
  const own = mk("agent", "hsm", "hsmx");
  const { gate: g2, clock: c2 } = setup({ approval: { ...policy, approvers: [...policy.approvers, trusted(own)] } });
  const h2 = await hold(g2, c2, 500n); c2.t += 61_000;
  assert.match(g2.release(h2.id, null, [sign(own, h2.ap.digest)]).reasons.join(" "), /requester cannot approve/);
});

test("policy change needs the high tier, two independent approvers, and is bound to the change", () => {
  const { gate } = setup();
  const cur = (gate as never as { cfg: { authorities: Authority[] } }).cfg.authorities[0]!;
  const next = { ...cur, per_tx_cap: "999999" };
  const ch = { next, nonce: "c1", expiryMs: T0 + 3600_000 };
  const d = Gate.policyChangeDigest(cur, ch);
  assert.match(gate.applyPolicyChange(ch, [sign(phone, d)]).reasons.join(" "), /not allowed for this tier/);
  assert.equal(gate.applyPolicyChange({ ...ch, nonce: "c0" }, []).decision, "refuse");
  const other = Gate.policyChangeDigest(cur, { ...ch, next: { ...next, per_tx_cap: "1" } });
  assert.match(gate.applyPolicyChange({ ...ch, nonce: "c3" }, [sign(hsm1, other), sign(ext, other)]).reasons.join(" "), /another digest/);
  const ch2 = { ...ch, nonce: "c2" }, d2 = Gate.policyChangeDigest(cur, ch2);
  assert.equal(gate.applyPolicyChange(ch2, [sign(hsm1, d2), sign(ext, d2)]).decision, "allow");
  assert.equal((gate as never as { cfg: { authorities: Authority[] } }).cfg.authorities[0]!.per_tx_cap, "999999");
  assert.match(gate.applyPolicyChange(ch2, [sign(hsm1, d2), sign(ext, d2)]).reasons.join(" "), /replay/);
});
