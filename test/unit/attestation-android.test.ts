// SPDX-License-Identifier: MIT OR Apache-2.0
// Android Key Attestation verifier against SYNTHETIC chains (test CA -> intermediate -> leaf with a hand-encoded extension). Not real device output.
import assert from "node:assert/strict";
import { test } from "node:test";
import { AndroidKeyAttestationVerifier, ANDROID_EVIDENCE_KIND, CompositeAttestationVerifier, parseKeyDescription } from "../../finance/src/gate/attestation/index.ts";
import type { StatusList } from "../../finance/src/gate/attestation/index.ts";
import { approvalDigest, approvalMessage, verifyApproval, verifyTiered } from "../../finance/src/gate/approver.ts";
import type { Approval, ApprovalPolicy, AttestationEvidence, TrustedApprover } from "../../finance/src/gate/approver.ts";
import { generateKey } from "../../src/signer/schemes.ts";
import { androidChain, basicConstraints, day, ecKey, keyDescription, makeCert, makePki, NOW } from "./helpers/attest-fixtures.ts";
import type { KdSpec, Pki } from "./helpers/attest-fixtures.ts";

const DIGEST = approvalDigest({ txBytes: new Uint8Array([1, 2, 3]), nonce: "n1", policyId: "p1", expiryMs: NOW + 60_000, displayText: "pay 5" });
const CH = Uint8Array.from(Buffer.from(DIGEST, "hex"));
const fresh = (): StatusList => ({ fetchedAt: NOW - 3600_000, entries: {} });
const ctx = { challenge: DIGEST, approverId: "a1", deviceId: "d1", now: NOW };
const pki = makePki();

function run(kd: KdSpec = {}, o: { pki?: Pki; chainPki?: Pki; vopts?: Record<string, unknown>; chain?: Parameters<typeof androidChain>[2]; mutate?: (x5c: string[]) => void } = {}) {
  const p = o.pki ?? pki;
  const { x5c } = androidChain(o.chainPki ?? p, keyDescription({ challenge: CH, ...kd }), o.chain);
  o.mutate?.(x5c);
  const v = new AndroidKeyAttestationVerifier({ anchors: [p.rootDer], revocationList: fresh, minPatchLevel: "2026-06", ...o.vopts });
  const ev: AttestationEvidence = { kind: ANDROID_EVIDENCE_KIND, verified: true, claims: { x5c } };
  return { r: v.verify(ev, ctx), v, ev };
}
const bad = (r: { ok: boolean; reasons: string[] }, frag: string) => { assert.equal(r.ok, false); assert.ok(r.reasons.some((x) => x.includes(frag)), frag + " not in " + JSON.stringify(r.reasons)); };

test("android: a good synthetic attestation passes", () => { const { r } = run(); assert.deepEqual(r, { ok: true, reasons: [] }); });
test("android: StrongBox and day-precision patch level pass", () => { assert.equal(run({ attestationLevel: 2, keymasterLevel: 2, patch: 20260915 }, { vopts: { requireStrongBox: true } }).r.ok, true); });
test("android: wrong challenge", () => bad(run({ challenge: new Uint8Array(32).fill(1) }).r, "attested challenge"));
test("android: software-only attestation level", () => bad(run({ attestationLevel: 0 }).r, "attestationSecurityLevel"));
test("android: software-only keymaster level", () => bad(run({ keymasterLevel: 0 }).r, "keymasterSecurityLevel"));
test("android: TEE is refused when StrongBox is required", () => bad(run({}, { vopts: { requireStrongBox: true } }).r, "StrongBox"));
test("android: unlocked bootloader", () => bad(run({ locked: false }).r, "not locked"));
test("android: unverified boot (self signed, unverified, failed)", () => { for (const s of [1, 2, 3]) bad(run({ state: s }).r, "not Verified"); });
test("android: old patch level", () => bad(run({ patch: 202603 }).r, "osPatchLevel"));
test("android: rootOfTrust only in softwareEnforced is not trusted", () => bad(run({ rotInSoftware: true }).r, "no rootOfTrust"));
test("android: key not generated in the device", () => bad(run({ origin: 2 }).r, "GENERATED"));
test("android: key without SIGN purpose", () => bad(run({ purpose: [3] }).r, "SIGN"));
test("android: old attestation version", () => bad(run({ attestationVersion: 2 }).r, "attestationVersion"));
test("android: expired leaf", () => bad(run({}, { chain: { notAfter: day(-1) } }).r, "expired"));
test("android: expired intermediate", () => { const p = makePki({ interNotAfter: day(-1) }); bad(run({}, { pki: p }).r, "expired"); });
test("android: untrusted root", () => bad(run({}, { vopts: { anchors: [makePki().rootDer] } }).r, "pinned trust anchor"));
test("android: no anchors configured", () => bad(run({}, { vopts: { anchors: [] } }).r, "no trust anchors"));
test("android: either of two pinned anchors is accepted", () => assert.equal(run({}, { vopts: { anchors: [makePki().rootDer, pki.rootDer] } }).r.ok, true));
test("android: leaf signed by the wrong key", () => bad(run({}, { chain: { signer: makePki().inter } }).r, "signature does not verify"));
test("android: tampered certificate byte", () => {
  const { r } = run({}, { mutate: (x) => { const b = Buffer.from(x[0]!, "base64"); b[b.length - 5]! ^= 1; x[0] = b.toString("base64"); } });
  assert.equal(r.ok, false);
});
test("android: truncated extension", () => {
  const kd = keyDescription({ challenge: CH });
  const { x5c } = androidChain(pki, kd.subarray(0, kd.length - 10));
  // The outer SEQUENCE length no longer matches, so the certificate itself or the extension fails to parse.
  const v = new AndroidKeyAttestationVerifier({ anchors: [pki.rootDer], revocationList: fresh });
  const r = v.verify({ kind: ANDROID_EVIDENCE_KIND, verified: true, claims: { x5c } }, ctx);
  assert.equal(r.ok, false);
  assert.throws(() => parseKeyDescription(kd.subarray(0, kd.length - 10)));
  assert.throws(() => parseKeyDescription(kd.subarray(0, 12)));
  assert.throws(() => parseKeyDescription(new Uint8Array(0)));
});
test("android: leaf without the extension", () => {
  const leaf = ecKey();
  const der = makeCert({ subject: { CN: "no ext" }, issuerName: { CN: "Synthetic Test Intermediate" }, key: leaf, signer: pki.inter, extensions: [basicConstraints(false)] });
  const v = new AndroidKeyAttestationVerifier({ anchors: [pki.rootDer], revocationList: fresh });
  bad(v.verify({ kind: ANDROID_EVIDENCE_KIND, verified: true, claims: { x5c: [der, pki.interDer].map((d) => Buffer.from(d).toString("base64")) } }, ctx), "no key attestation extension");
});
test("android: revoked leaf serial, stale list, missing list", () => {
  bad(run({}, { vopts: { revocationList: () => ({ fetchedAt: NOW, entries: { "3e8": { status: "REVOKED", reason: "KEY_COMPROMISE" } } }) } }).r, "revoked");
  bad(run({}, { vopts: { revocationList: () => ({ fetchedAt: NOW - 30 * 86_400_000, entries: {} }) } }).r, "stale");
  bad(run({}, { vopts: { revocationList: undefined } }).r, "no revocation status list");
  assert.equal(run({}, { vopts: { revocationList: undefined, allowMissingRevocationList: true } }).r.ok, true);
});
test("android: registered key binding", () => {
  const { x5c, leaf } = androidChain(pki, keyDescription({ challenge: CH }));
  const mk = (spki: Uint8Array | undefined) => new AndroidKeyAttestationVerifier({ anchors: [pki.rootDer], revocationList: fresh, registeredKey: () => (spki ? Buffer.from(spki).toString("base64") : undefined) });
  const ev: AttestationEvidence = { kind: ANDROID_EVIDENCE_KIND, verified: true, claims: { x5c } };
  assert.equal(mk(leaf.spki).verify(ev, ctx).ok, true);
  bad(mk(makePki().root.spki).verify(ev, ctx), "registered approver key");
  bad(mk(undefined).verify(ev, ctx), "no registered key");
});
test("android: malformed evidence is refused, device hint cannot help", () => {
  const v = new AndroidKeyAttestationVerifier({ anchors: [pki.rootDer], revocationList: fresh });
  bad(v.verify({ kind: "other", verified: true, claims: {} }, ctx), "kind");
  bad(v.verify({ kind: ANDROID_EVIDENCE_KIND, verified: true, claims: {} }, ctx), "x5c");
  bad(v.verify({ kind: ANDROID_EVIDENCE_KIND, verified: true, claims: { x5c: ["AAAA"] } }, ctx), "does not parse");
  const { ev } = run();
  bad(v.verify({ ...ev, verified: false }, ctx), "not verified");
});

// ---- wired into the approver tiers through the existing interface ----
test("android: wired into verifyApproval and verifyTiered (low tier phone passkey)", async () => {
  const ed = generateKey("ed25519"), ml = generateKey("ml-dsa-65");
  const approver: TrustedApprover = { id: "a1", deviceClass: "phone-passkey", deviceId: "d1", keys: [{ alg: "ed25519", publicKey: ed.publicKey }, { alg: "ml-dsa-65", publicKey: ml.publicKey }] };
  const policy: ApprovalPolicy = { approvers: [approver], high_tier_amount: "1000", ttl_seconds: 600 };
  const msg = approvalMessage(DIGEST);
  const { x5c } = androidChain(pki, keyDescription({ challenge: CH }));
  const mkApproval = (claims: Record<string, unknown>): Approval => ({
    digest: DIGEST, approverId: "a1", algs: ["ed25519", "ml-dsa-65"], signatures: [ed.sign(msg), ml.sign(msg)],
    deviceClass: "phone-passkey", attestation: { kind: ANDROID_EVIDENCE_KIND, verified: true, claims },
  });
  const verifier = new CompositeAttestationVerifier({ [ANDROID_EVIDENCE_KIND]: new AndroidKeyAttestationVerifier({ anchors: [pki.rootDer], revocationList: fresh, minPatchLevel: "2026-06" }) });
  const o = { expiryMs: NOW + 60_000, allowed: ["phone-passkey" as const], verifier };
  assert.equal(verifyApproval(mkApproval({ x5c }), DIGEST, [approver], NOW, o).ok, true);
  const swapped = androidChain(pki, keyDescription({ challenge: new Uint8Array(32) })).x5c;
  const r = verifyApproval(mkApproval({ x5c: swapped }), DIGEST, [approver], NOW, o);
  assert.equal(r.ok, false);
  const t = verifyTiered([mkApproval({ x5c })], DIGEST, policy, { amount: 5n, newPayee: false, policyChange: false }, NOW, NOW + 60_000, verifier, []);
  assert.equal(t.ok, true);
  const t2 = verifyTiered([mkApproval({ x5c: swapped })], DIGEST, policy, { amount: 5n, newPayee: false, policyChange: false }, NOW, NOW + 60_000, verifier, []);
  assert.equal(t2.ok, false);
});
