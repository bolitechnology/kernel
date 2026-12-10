// SPDX-License-Identifier: MIT OR Apache-2.0
// WebAuthn (W3C Level 3) attestation statement verifier: formats "packed" (x5c and self), "tpm" (section 8.3, see tpm.ts) and "none".
// Evidence: kind "webauthn-attestation", claims.attestationObject and claims.clientDataJSON (both base64url).
// Challenge convention: clientData.challenge == base64url(32 raw bytes of the approval digest). Synthetic-vector tested only.

import { createHash, createPublicKey, verify as cryptoVerify, X509Certificate } from "node:crypto";
import type { KeyObject } from "node:crypto";
import type { AttestationEvidence, AttestationVerifier } from "../approver.ts";
import { decodeCbor, decodeCborExact } from "./cbor.ts";
import type { Cbor } from "./cbor.ts";
import { certVersion, isLeafOnly, tbsExtensions, validateChain } from "./chain.ts";
import type { ChainOptions } from "./chain.ts";
import { parseDer } from "./der.ts";
import { verifyTpmStatement } from "./tpm.ts";

export const WEBAUTHN_EVIDENCE_KIND = "webauthn-attestation";
const sha256 = (b: Uint8Array): Uint8Array => createHash("sha256").update(b).digest();
const b64u = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, "base64url"));
const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

export interface AuthenticatorData {
  rpIdHash: Uint8Array;
  flags: number;
  userPresent: boolean;
  userVerified: boolean;
  signCount: number;
  aaguid?: Uint8Array;
  credentialId?: Uint8Array;
  credentialPublicKey?: Map<number | string, Cbor>;
}

/** Strict parse of authenticatorData (W3C WebAuthn L3, section 6.1). Throws on truncation or trailing bytes. */
export function parseAuthenticatorData(ad: Uint8Array): AuthenticatorData {
  if (ad.length < 37) throw new Error("authenticatorData shorter than 37 bytes");
  const flags = ad[32]!;
  const out: AuthenticatorData = {
    rpIdHash: ad.subarray(0, 32), flags, userPresent: (flags & 0x01) !== 0, userVerified: (flags & 0x04) !== 0,
    signCount: new DataView(ad.buffer, ad.byteOffset + 33, 4).getUint32(0, false),
  };
  let o = 37;
  if (flags & 0x40) {
    if (ad.length < o + 18) throw new Error("truncated attested credential data");
    out.aaguid = ad.subarray(o, o + 16);
    const len = new DataView(ad.buffer, ad.byteOffset + o + 16, 2).getUint16(0, false);
    o += 18;
    if (len === 0 || len > 1023 || ad.length < o + len) throw new Error("bad credentialId length");
    out.credentialId = ad.subarray(o, o + len);
    o += len;
    const k = decodeCbor(ad, o);
    if (!(k.value instanceof Map)) throw new Error("credentialPublicKey is not a map");
    out.credentialPublicKey = k.value;
    o = k.next;
  }
  if (flags & 0x80) { const x = decodeCbor(ad, o); o = x.next; }
  if (o !== ad.length) throw new Error("trailing bytes in authenticatorData");
  return out;
}

/** Counter rule: both zero means the authenticator has no counter; otherwise the new value must be strictly greater. */
export function checkSignCount(previous: number | undefined, next: number): boolean {
  if (previous === undefined) return true;
  if (previous === 0 && next === 0) return true;
  return next > previous;
}

const b = (v: Cbor | undefined): Uint8Array | undefined => (v instanceof Uint8Array ? v : undefined);
/** COSE_Key to a KeyObject. Supports ES256 (-7, P-256), EdDSA (-8, Ed25519), RS256 (-257). */
export function coseToKey(k: Map<number | string, Cbor>): { key: KeyObject; alg: number } {
  const kty = k.get(1), alg = k.get(3);
  if (typeof alg !== "number") throw new Error("COSE key has no alg");
  const u = (x: Uint8Array | undefined): string => { if (!x) throw new Error("COSE key parameter missing"); return Buffer.from(x).toString("base64url"); };
  if (kty === 2 && alg === -7 && k.get(-1) === 1) return { key: createPublicKey({ key: { kty: "EC", crv: "P-256", x: u(b(k.get(-2))), y: u(b(k.get(-3))) }, format: "jwk" }), alg };
  if (kty === 1 && alg === -8 && k.get(-1) === 6) return { key: createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: u(b(k.get(-2))) }, format: "jwk" }), alg };
  if (kty === 3 && alg === -257) return { key: createPublicKey({ key: { kty: "RSA", n: u(b(k.get(-1))), e: u(b(k.get(-2))) }, format: "jwk" }), alg };
  throw new Error("unsupported COSE key (kty " + String(kty) + ", alg " + alg + ")");
}
function sigVerify(alg: number, key: KeyObject, data: Uint8Array, sig: Uint8Array): boolean {
  try {
    if (alg === -7 || alg === -257) return cryptoVerify("sha256", data, key, sig);
    if (alg === -8) return cryptoVerify(null, data, key, sig);
  } catch { /* malformed signature */ }
  return false;
}

export interface WebAuthnVerifierOptions {
  rpId: string;
  /** Exact origins accepted in clientDataJSON. When omitted the origin is not checked. */
  allowedOrigins?: string[];
  /** Required for "packed" with x5c and for "tpm". Same shape as the Android verifier. */
  chain?: ChainOptions;
  /** User verification flag required. Set true for the high tier. Default true. */
  requireUserVerification?: boolean;
  /** Accept "none" (no attestation, no hardware proof). Default false. */
  allowNone?: boolean;
  /** Accept packed self attestation (no hardware proof). Default false. */
  allowSelf?: boolean;
  /** Allowed AAGUIDs as lower-case hex (32 chars). When given, an authenticator outside it is refused. */
  allowedAaguids?: string[];
  /** Last accepted signature counter per credentialId (base64url). */
  lastSignCount?: (credentialId: string) => number | undefined;
  /** Registered credential public key as SPKI DER base64 for the approver. */
  registeredKey?: (approverId: string) => string | undefined;
}

export class WebAuthnAttestationVerifier implements AttestationVerifier {
  private readonly o: WebAuthnVerifierOptions;
  constructor(o: WebAuthnVerifierOptions) { this.o = o; }

  verify(e: AttestationEvidence, ctx: { challenge: string; approverId: string; deviceId: string; now: number }): { ok: boolean; reasons: string[] } {
    const no = (...reasons: string[]) => ({ ok: false, reasons });
    if (e.kind !== WEBAUTHN_EVIDENCE_KIND) return no("evidence kind is not " + WEBAUTHN_EVIDENCE_KIND);
    if (e.verified === false) return no("the device reported the attestation as not verified");
    const c = e.claims;
    if (typeof c?.attestationObject !== "string" || typeof c?.clientDataJSON !== "string") return no("claims.attestationObject and claims.clientDataJSON are required");
    const r: string[] = [];
    try {
      const cdBytes = b64u(c.clientDataJSON);
      const cd = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(cdBytes)) as Record<string, unknown>;
      if (cd.type !== "webauthn.create") r.push("clientData.type is not webauthn.create");
      const want = /^([0-9a-f]{2})+$/i.test(ctx.challenge) ? Buffer.from(ctx.challenge, "hex").toString("base64url") : undefined;
      if (!want) r.push("expected challenge is not hex");
      else if (cd.challenge !== want) r.push("clientData challenge is not the approval digest");
      if (this.o.allowedOrigins && !this.o.allowedOrigins.includes(String(cd.origin))) r.push("origin is not allowed");
      if (cd.crossOrigin === true) r.push("cross-origin ceremony");
      const clientDataHash = sha256(cdBytes);

      const ao = decodeCborExact(b64u(c.attestationObject));
      if (!(ao instanceof Map)) return no("attestationObject is not a map");
      const fmt = ao.get("fmt"), attStmt = ao.get("attStmt"), authData = ao.get("authData");
      if (typeof fmt !== "string" || !(attStmt instanceof Map) || !(authData instanceof Uint8Array)) return no("attestationObject is missing fmt, attStmt or authData");
      const ad = parseAuthenticatorData(authData);

      if (toHex(ad.rpIdHash) !== toHex(sha256(new TextEncoder().encode(this.o.rpId)))) r.push("rpIdHash does not match the relying party");
      if (!ad.userPresent) r.push("user presence flag is not set");
      if ((this.o.requireUserVerification ?? true) && !ad.userVerified) r.push("user verification flag is not set");
      if (!ad.aaguid || !ad.credentialId || !ad.credentialPublicKey) return no(...r, "authenticatorData has no attested credential data");
      if (this.o.allowedAaguids && !this.o.allowedAaguids.includes(toHex(ad.aaguid))) r.push("AAGUID is not allowed");
      const cred = coseToKey(ad.credentialPublicKey);
      if (!checkSignCount(this.o.lastSignCount?.(Buffer.from(ad.credentialId).toString("base64url")), ad.signCount)) r.push("signature counter did not increase");

      const signed = new Uint8Array(authData.length + 32);
      signed.set(authData); signed.set(clientDataHash, authData.length);

      if (fmt === "none") {
        if (!this.o.allowNone) r.push("attestation format none is not accepted");
        else if (attStmt.size !== 0) r.push("none attStmt must be empty");
      } else if (fmt === "packed") {
        const alg = attStmt.get("alg"), sig = attStmt.get("sig"), x5c = attStmt.get("x5c");
        if (typeof alg !== "number" || !(sig instanceof Uint8Array)) return no(...r, "packed attStmt needs alg and sig");
        if (attStmt.has("ecdaaKeyId")) r.push("ECDAA is not supported");
        if (x5c === undefined) {
          if (!this.o.allowSelf) r.push("packed self attestation is not accepted");
          else if (alg !== cred.alg) r.push("self attestation alg does not match the credential key");
          else if (!sigVerify(alg, cred.key, signed, sig)) r.push("self attestation signature does not verify");
        } else {
          if (!Array.isArray(x5c) || x5c.length === 0 || !x5c.every((x) => x instanceof Uint8Array)) return no(...r, "x5c must be a non-empty array of certificates");
          if (!this.o.chain) return no(...r, "no trust anchors are configured for x5c attestation");
          const ch = validateChain(x5c as Uint8Array[], ctx.now, this.o.chain);
          if (!ch.ok) r.push(...ch.reasons);
          else {
            const leaf: X509Certificate = ch.certs[0]!;
            if (!sigVerify(alg, leaf.publicKey, signed, sig)) r.push("attestation signature does not verify under the leaf certificate");
            if (certVersion(leaf) !== 3) r.push("attestation certificate is not v3");
            const subj = leaf.subject.split("\n");
            if (!subj.includes("OU=Authenticator Attestation")) r.push("attestation certificate subject OU is not Authenticator Attestation");
            if (!subj.some((s) => s.startsWith("C=")) || !subj.some((s) => s.startsWith("O=")) || !subj.some((s) => s.startsWith("CN="))) r.push("attestation certificate subject needs C, O and CN");
            if (!isLeafOnly(leaf)) r.push("attestation certificate has CA=true");
            const g = tbsExtensions(leaf).get("1.3.6.1.4.1.45724.1.1.4");
            if (g) {
              const inner = parseDer(g.value);
              if (g.critical || inner.tag !== 4 || toHex(inner.content) !== toHex(ad.aaguid)) r.push("id-fido-gen-ce-aaguid does not match the authenticator AAGUID");
            }
          }
        }
      } else if (fmt === "tpm") {
        if (!this.o.chain) return no(...r, "no trust anchors are configured for tpm attestation");
        const t = verifyTpmStatement({ attStmt, authData, clientDataHash, aaguid: ad.aaguid, credentialPublicKey: ad.credentialPublicKey, now: ctx.now, chain: this.o.chain });
        r.push(...t.reasons);
      } else return no(...r, "attestation format " + fmt + " is not supported");

      const reg = this.o.registeredKey?.(ctx.approverId);
      if (this.o.registeredKey) {
        if (!reg) r.push("no registered key for " + ctx.approverId);
        else if (!Buffer.from(cred.key.export({ type: "spki", format: "der" })).equals(Buffer.from(reg, "base64"))) r.push("credential key is not the registered approver key");
      }
    } catch (err) { r.push("malformed attestation: " + (err as Error).message); }
    return { ok: r.length === 0, reasons: r };
  }
}
