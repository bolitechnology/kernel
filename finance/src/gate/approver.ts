// SPDX-License-Identifier: MIT OR Apache-2.0
// Approver binding for the gate. An approval binds to a canonical digest, never to a screen: the digest covers the
// transaction bytes, the nonce, the policy id, the expiry and the text the gate itself parsed from the transaction.
// What an approver device displays is a convenience; what it signs is the digest.

import { sha256Hex } from "../../../common/canonical.ts";
import { verifySignature } from "../../../src/signer/schemes.ts";

export type DeviceClass = "phone-passkey" | "external-clear-signing" | "hsm";

/** SHA-256 (hex) over a length-prefixed (u32 big-endian) encoding of the fields below, under a domain tag. */
export function approvalDigest(f: { txBytes: Uint8Array; nonce: string; policyId: string; expiryMs: number; displayText: string }): string {
  const te = new TextEncoder();
  const parts = [te.encode("boli-approval-digest-v1"), f.txBytes, te.encode(f.nonce), te.encode(f.policyId), te.encode(String(f.expiryMs)), te.encode(f.displayText)];
  const out = new Uint8Array(parts.reduce((n, p) => n + 4 + p.length, 0));
  const dv = new DataView(out.buffer);
  let o = 0;
  for (const p of parts) { dv.setUint32(o, p.length, false); out.set(p, o + 4); o += 4 + p.length; }
  return sha256Hex(out);
}
/** The bytes an approver signs. */
export const approvalMessage = (digest: string): Uint8Array => new TextEncoder().encode("boli-approval-v1\n" + digest);

export interface AttestationEvidence { kind: string; /** A hint from the device. Never trusted: the verifier decides. A false value is refused. */ verified: boolean; claims: Record<string, unknown> }
export interface Approval {
  digest: string;
  approverId: string;
  /** Scheme ids, parallel to `signatures`. */
  algs: string[];
  signatures: string[];
  deviceClass: DeviceClass;
  attestation?: AttestationEvidence;
}

/**
 * Injected. A real implementation (Android Key Attestation, Apple App Attest) is NOT in this repository. It must check, at least:
 *  - challenge: the attested challenge equals `ctx.challenge` (the approval digest), so the key signed this approval and not another;
 *  - security level: key in TEE or StrongBox (Android) or Secure Enclave (Apple), not software;
 *  - patch level: OS and vendor patch levels no older than the policy allows;
 *  - verified boot: state Verified, bootloader locked;
 *  - roots: the certificate chain ends in a trusted root, and for Android BOTH current Google attestation roots (RSA and the newer ECDSA root) are pinned; revocation list consulted;
 *  - key binding: the attested public key is the approver key registered for `ctx.approverId`.
 */
export interface AttestationVerifier {
  verify(evidence: AttestationEvidence, ctx: { challenge: string; approverId: string; deviceId: string; now: number }): { ok: boolean; reasons: string[] };
}

/** Test fake. Checks the claim names a real verifier would, against claims the test supplies. Verifies no certificate chain. */
export class FakeAttestationVerifier implements AttestationVerifier {
  private readonly o: { minPatch?: string; roots?: string[] };
  constructor(o: { minPatch?: string; roots?: string[] } = {}) { this.o = o; }
  verify(e: AttestationEvidence, ctx: { challenge: string }): { ok: boolean; reasons: string[] } {
    const c = e.claims, r: string[] = [];
    if (c.challenge !== ctx.challenge) r.push("attested challenge is not the approval digest");
    if (c.securityLevel !== "TEE" && c.securityLevel !== "StrongBox") r.push("key is not hardware backed");
    if (typeof c.patchLevel !== "string" || c.patchLevel < (this.o.minPatch ?? "2026-01")) r.push("patch level too old");
    if (c.verifiedBoot !== "Verified") r.push("verified boot not satisfied");
    const roots = this.o.roots ?? ["google-rsa", "google-ecdsa"];
    if (!Array.isArray(c.roots) || !roots.every((x) => (c.roots as unknown[]).includes(x))) r.push("both Google roots not pinned");
    return { ok: r.length === 0, reasons: r };
  }
}

export interface TrustedApprover {
  id: string;
  deviceClass: DeviceClass;
  /** The physical device or HSM slot. Two approvals from one device are not independent. */
  deviceId: string;
  keys: { alg: string; publicKey: string }[];
}
export interface ApprovalPolicy {
  approvers: TrustedApprover[];
  /** Base units. At or above it, the high tier applies. */
  high_tier_amount: string;
  /** How long after the hold delay an approval stays valid. */
  ttl_seconds: number;
  /** Default ed25519 and ml-dsa-65: both must verify. */
  required_algs?: string[];
}
export type Tier = "low" | "high";
export interface TierContext { amount: bigint; newPayee: boolean; policyChange: boolean }

export function tierFor(p: ApprovalPolicy, c: TierContext): { tier: Tier; allowed: DeviceClass[]; min: number } {
  const high = c.policyChange || c.newPayee || c.amount >= BigInt(p.high_tier_amount);
  return high ? { tier: "high", allowed: ["external-clear-signing", "hsm"], min: 2 } : { tier: "low", allowed: ["phone-passkey", "external-clear-signing", "hsm"], min: 1 };
}

export type ApprovalCheck = { ok: true; approverId: string; deviceId: string } | { ok: false; reason: string };

/** One approval: bound to the expected digest, not expired, a trusted approver of an allowed class, every listed algorithm verifies and no required one is missing. */
export function verifyApproval(a: Approval, expectedDigest: string, trusted: TrustedApprover[], now: number,
  o: { expiryMs: number; allowed: DeviceClass[]; requiredAlgs?: string[]; verifier?: AttestationVerifier }): ApprovalCheck {
  const no = (reason: string): ApprovalCheck => ({ ok: false, reason: a?.approverId + ": " + reason });
  if (!a || typeof a.digest !== "string" || a.digest !== expectedDigest) return no("the approval is for another digest");
  if (now >= o.expiryMs) return no("the approval expired");
  const t = trusted.find((x) => x.id === a.approverId);
  if (!t) return no("not a trusted approver");
  if (a.deviceClass !== t.deviceClass) return no("device class does not match the registered one");
  if (!o.allowed.includes(a.deviceClass)) return no(a.deviceClass + " is not allowed for this tier");
  if (!Array.isArray(a.algs) || !Array.isArray(a.signatures) || a.algs.length !== a.signatures.length || new Set(a.algs).size !== a.algs.length) return no("malformed algorithm list");
  for (const need of o.requiredAlgs ?? ["ed25519", "ml-dsa-65"]) if (!a.algs.includes(need)) return no("missing required algorithm " + need);
  const msg = approvalMessage(expectedDigest);
  for (let k = 0; k < a.algs.length; k++) {
    const key = t.keys.find((x) => x.alg === a.algs[k]);
    if (!key) return no("no registered key for " + a.algs[k]);
    if (typeof a.signatures[k] !== "string" || !verifySignature(a.algs[k]!, key.publicKey, msg, a.signatures[k]!)) return no(a.algs[k] + " signature does not verify");
  }
  if (a.deviceClass === "phone-passkey") {
    if (!a.attestation || a.attestation.verified === false) return no("a phone passkey needs verified attestation");
    if (!o.verifier) return no("no attestation verifier is configured");
    const v = o.verifier.verify(a.attestation, { challenge: expectedDigest, approverId: t.id, deviceId: t.deviceId, now });
    if (!v.ok) return no("attestation failed (" + v.reasons.join("; ") + ")");
  }
  return { ok: true, approverId: t.id, deviceId: t.deviceId };
}

/** All approvals must verify (a bad one is an error, not skipped). The high tier needs two with different approverId AND different deviceId. */
export function verifyTiered(as: Approval[], digest: string, p: ApprovalPolicy, c: TierContext, now: number, expiryMs: number,
  verifier: AttestationVerifier | undefined, excludeIds: string[]): { ok: true; tier: Tier; approvers: string[] } | { ok: false; tier: Tier; reason: string } {
  const t = tierFor(p, c);
  if (!Array.isArray(as) || as.length === 0) return { ok: false, tier: t.tier, reason: "no approvals; the " + t.tier + " tier needs " + t.min };
  const ids = new Set<string>(), devs = new Set<string>();
  for (const a of as) {
    if (excludeIds.includes(a?.approverId)) return { ok: false, tier: t.tier, reason: "the requester cannot approve its own payment" };
    const r = verifyApproval(a, digest, p.approvers, now, { expiryMs, allowed: t.allowed, requiredAlgs: p.required_algs, verifier });
    if (!r.ok) return { ok: false, tier: t.tier, reason: r.reason };
    ids.add(r.approverId); devs.add(r.deviceId);
  }
  if (ids.size < t.min || devs.size < t.min) return { ok: false, tier: t.tier, reason: "the " + t.tier + " tier needs " + t.min + " independent approvers (different approver and different device)" };
  return { ok: true, tier: t.tier, approvers: [...ids] };
}
