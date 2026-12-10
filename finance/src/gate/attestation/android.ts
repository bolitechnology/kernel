// SPDX-License-Identifier: MIT OR Apache-2.0
// Android Key Attestation verifier (offline). Evidence: kind "android-key-attestation", claims.x5c = base64 DER certificates, leaf first.
// Challenge convention: the attested challenge is the 32 raw bytes of the approval digest (hex-decoded ctx.challenge).
// Parses the KeyDescription extension (OID 1.3.6.1.4.1.11129.2.1.17). Synthetic-vector tested only; see README.md.

import { timingSafeEqual } from "node:crypto";
import type { AttestationEvidence, AttestationVerifier } from "../approver.ts";
import { tbsExtensions, validateChain } from "./chain.ts";
import type { ChainOptions } from "./chain.ts";
import { children, derInt, DerError, isUniversal, parseDer } from "./der.ts";
import type { DerNode } from "./der.ts";

export const ANDROID_KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";
export const ANDROID_EVIDENCE_KIND = "android-key-attestation";
export const SECURITY_LEVEL = { Software: 0, TrustedEnvironment: 1, StrongBox: 2 } as const;
export const VERIFIED_BOOT = { Verified: 0, SelfSigned: 1, Unverified: 2, Failed: 3 } as const;

export interface AuthorizationList {
  purpose?: number[];
  origin?: number;
  rootOfTrust?: { verifiedBootKey: Uint8Array; deviceLocked: boolean; verifiedBootState: number; verifiedBootHash?: Uint8Array };
  /** YYYYMM, or YYYYMMDD on newer devices. */
  osPatchLevel?: number;
  vendorPatchLevel?: number;
  bootPatchLevel?: number;
}
export interface KeyDescription {
  attestationVersion: number;
  attestationSecurityLevel: number;
  keymasterVersion: number;
  keymasterSecurityLevel: number;
  attestationChallenge: Uint8Array;
  uniqueId: Uint8Array;
  softwareEnforced: AuthorizationList;
  teeEnforced: AuthorizationList;
}

function parseAuthList(n: DerNode): AuthorizationList {
  if (!isUniversal(n, 16)) throw new DerError("AuthorizationList is not a SEQUENCE");
  const out: AuthorizationList = {};
  let last = -1;
  for (const e of children(n)) {
    if (e.cls !== 2) throw new DerError("unexpected non-context tag in AuthorizationList");
    if (e.tag <= last) throw new DerError("AuthorizationList tags out of order");
    last = e.tag;
    const inner = children(e);
    if (inner.length !== 1) throw new DerError("tag " + e.tag + " must wrap exactly one value");
    const v = inner[0]!;
    switch (e.tag) {
      case 1: if (!isUniversal(v, 17)) throw new DerError("purpose is not a SET"); out.purpose = children(v).map(derInt); break;
      case 702: out.origin = derInt(v); break;
      case 704: {
        const f = children(v);
        if (!isUniversal(v, 16) || f.length < 3 || !isUniversal(f[0]!, 4) || !isUniversal(f[1]!, 1) || !isUniversal(f[2]!, 10)) throw new DerError("malformed RootOfTrust");
        out.rootOfTrust = { verifiedBootKey: f[0]!.content, deviceLocked: f[1]!.content[0] === 0xff, verifiedBootState: derInt(f[2]!), verifiedBootHash: f[3] && isUniversal(f[3], 4) ? f[3].content : undefined };
        break;
      }
      case 706: out.osPatchLevel = derInt(v); break;
      case 718: out.vendorPatchLevel = derInt(v); break;
      case 719: out.bootPatchLevel = derInt(v); break;
      default: break; // tags this verifier does not use
    }
  }
  return out;
}

export function parseKeyDescription(ext: Uint8Array): KeyDescription {
  const f = children(parseDer(ext));
  if (f.length < 8) throw new DerError("KeyDescription too short");
  if (!isUniversal(f[4]!, 4) || !isUniversal(f[5]!, 4)) throw new DerError("challenge or uniqueId is not an OCTET STRING");
  return {
    attestationVersion: derInt(f[0]!), attestationSecurityLevel: derInt(f[1]!), keymasterVersion: derInt(f[2]!), keymasterSecurityLevel: derInt(f[3]!),
    attestationChallenge: f[4]!.content, uniqueId: f[5]!.content, softwareEnforced: parseAuthList(f[6]!), teeEnforced: parseAuthList(f[7]!),
  };
}

export interface AndroidVerifierOptions extends ChainOptions {
  /** Minimum OS patch level as "YYYY-MM" (a day part is ignored). Default "2026-01". */
  minPatchLevel?: string;
  /** Default 3 (Keymaster 4). */
  minAttestationVersion?: number;
  /** Require StrongBox rather than TEE or StrongBox. */
  requireStrongBox?: boolean;
  /** Registered approver key as SPKI DER, base64. When given, the attested key must equal it. Strongly recommended. */
  registeredKey?: (approverId: string) => string | undefined;
}

const patchYm = (v: number): number => (v >= 10_000_000 ? Math.floor(v / 100) : v);
const hexBytes = (h: string): Uint8Array | undefined => (/^([0-9a-f]{2})+$/i.test(h) ? Uint8Array.from(Buffer.from(h, "hex")) : undefined);
const eq = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && timingSafeEqual(a, b);

export class AndroidKeyAttestationVerifier implements AttestationVerifier {
  private readonly o: AndroidVerifierOptions;
  constructor(o: AndroidVerifierOptions) { this.o = o; }

  verify(e: AttestationEvidence, ctx: { challenge: string; approverId: string; deviceId: string; now: number }): { ok: boolean; reasons: string[] } {
    const no = (...reasons: string[]) => ({ ok: false, reasons });
    if (e.kind !== ANDROID_EVIDENCE_KIND) return no("evidence kind is not " + ANDROID_EVIDENCE_KIND);
    if (e.verified === false) return no("the device reported the attestation as not verified");
    const x5c = e.claims?.x5c;
    if (!Array.isArray(x5c) || x5c.length === 0 || !x5c.every((x) => typeof x === "string")) return no("claims.x5c must be a non-empty array of base64 certificates");
    const chain = validateChain((x5c as string[]).map((s) => Uint8Array.from(Buffer.from(s, "base64"))), ctx.now, this.o);
    if (!chain.ok) return no(...chain.reasons);
    const leaf = chain.certs[0]!;

    let kd: KeyDescription;
    try {
      const ext = tbsExtensions(leaf).get(ANDROID_KEY_ATTESTATION_OID);
      if (!ext) return no("leaf has no key attestation extension");
      kd = parseKeyDescription(ext.value);
    } catch (err) { return no("key attestation extension is malformed: " + (err as Error).message); }

    const r: string[] = [];
    const min = this.o.minAttestationVersion ?? 3;
    if (kd.attestationVersion < min) r.push("attestationVersion " + kd.attestationVersion + " is below " + min);
    const okLevel = (l: number) => (this.o.requireStrongBox ? l === 2 : l === 1 || l === 2);
    if (!okLevel(kd.attestationSecurityLevel)) r.push("attestationSecurityLevel " + kd.attestationSecurityLevel + " is not " + (this.o.requireStrongBox ? "StrongBox" : "TEE or StrongBox"));
    if (!okLevel(kd.keymasterSecurityLevel)) r.push("keymasterSecurityLevel " + kd.keymasterSecurityLevel + " is not " + (this.o.requireStrongBox ? "StrongBox" : "TEE or StrongBox"));

    const want = hexBytes(ctx.challenge);
    if (!want) r.push("expected challenge is not hex");
    else if (!eq(kd.attestationChallenge, want)) r.push("attested challenge is not the approval digest");

    // Properties are only trusted when enforced by the TEE; the same tag in softwareEnforced is ignored.
    const t = kd.teeEnforced;
    const rot = t.rootOfTrust;
    if (!rot) r.push("no rootOfTrust in teeEnforced");
    else {
      if (rot.verifiedBootState !== VERIFIED_BOOT.Verified) r.push("verified boot state is " + rot.verifiedBootState + ", not Verified");
      if (!rot.deviceLocked) r.push("bootloader is not locked");
    }
    if (t.osPatchLevel === undefined) r.push("no osPatchLevel in teeEnforced");
    else {
      const m = /^(\d{4})-(\d{2})/.exec(this.o.minPatchLevel ?? "2026-01");
      if (!m) r.push("configured minPatchLevel is invalid");
      else if (patchYm(t.osPatchLevel) < Number(m[1]) * 100 + Number(m[2])) r.push("osPatchLevel " + t.osPatchLevel + " is older than " + (this.o.minPatchLevel ?? "2026-01"));
    }
    if (!t.purpose?.includes(2)) r.push("key purpose does not include SIGN");
    if (t.origin !== 0) r.push("key origin is not GENERATED");

    const reg = this.o.registeredKey?.(ctx.approverId);
    if (this.o.registeredKey) {
      if (!reg) r.push("no registered key for " + ctx.approverId);
      else if (!Buffer.from(leaf.publicKey.export({ type: "spki", format: "der" })).equals(Buffer.from(reg, "base64"))) r.push("attested key is not the registered approver key");
    }
    return { ok: r.length === 0, reasons: r };
  }
}

