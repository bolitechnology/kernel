// SPDX-License-Identifier: MIT OR Apache-2.0
// Apple App Attest attestation verifier, written from Apple's public "Validating apps that connect to your server" steps.
// NOT tested against a real device or a real Apple attestation object; synthetic vectors only. The receipt is NOT processed
// (no fraud metric, no risk count). Anchors (Apple App Attestation Root CA) are supplied by the caller.
// Evidence: kind "apple-app-attest", claims.attestationObject (base64), claims.keyId (base64, SHA-256 of the public key).
// Challenge convention: clientDataHash = SHA-256 of the 32 raw bytes of the approval digest.

import { createHash, timingSafeEqual } from "node:crypto";
import type { AttestationEvidence, AttestationVerifier } from "../approver.ts";
import { decodeCborExact } from "./cbor.ts";
import { tbsExtensions, validateChain } from "./chain.ts";
import type { ChainOptions } from "./chain.ts";
import { children, parseDer } from "./der.ts";
import { parseAuthenticatorData } from "./webauthn.ts";

export const APPLE_EVIDENCE_KIND = "apple-app-attest";
export const APPLE_NONCE_OID = "1.2.840.113635.100.8.2";
const sha256 = (b: Uint8Array): Buffer => createHash("sha256").update(b).digest();
const eq = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && timingSafeEqual(a, b);
const ascii16 = (s: string): Buffer => { const o = Buffer.alloc(16); o.write(s, "ascii"); return o; };

export interface AppleVerifierOptions extends ChainOptions {
  /** "<TeamID>.<BundleID>". */
  appId: string;
  /** Accept the development environment AAGUID ("appattestdevelop"). Default false. */
  allowDevelopment?: boolean;
  /** Registered key id (base64) for the approver. When given, keyId must equal it. */
  registeredKeyId?: (approverId: string) => string | undefined;
}

export class AppleAppAttestVerifier implements AttestationVerifier {
  private readonly o: AppleVerifierOptions;
  constructor(o: AppleVerifierOptions) { this.o = o; }

  verify(e: AttestationEvidence, ctx: { challenge: string; approverId: string; deviceId: string; now: number }): { ok: boolean; reasons: string[] } {
    const no = (...reasons: string[]) => ({ ok: false, reasons });
    if (e.kind !== APPLE_EVIDENCE_KIND) return no("evidence kind is not " + APPLE_EVIDENCE_KIND);
    if (e.verified === false) return no("the device reported the attestation as not verified");
    const c = e.claims;
    if (typeof c?.attestationObject !== "string" || typeof c?.keyId !== "string") return no("claims.attestationObject and claims.keyId are required");
    if (!/^([0-9a-f]{2})+$/i.test(ctx.challenge)) return no("expected challenge is not hex");
    const r: string[] = [];
    try {
      const ao = decodeCborExact(Uint8Array.from(Buffer.from(c.attestationObject, "base64")));
      if (!(ao instanceof Map)) return no("attestationObject is not a map");
      const stmt = ao.get("attStmt"), authData = ao.get("authData");
      if (ao.get("fmt") !== "apple-appattest") return no("fmt is not apple-appattest");
      if (!(stmt instanceof Map) || !(authData instanceof Uint8Array)) return no("attStmt or authData missing");
      const x5c = stmt.get("x5c");
      if (!Array.isArray(x5c) || x5c.length < 1 || !x5c.every((x) => x instanceof Uint8Array)) return no("x5c missing");

      const ch = validateChain(x5c as Uint8Array[], ctx.now, this.o);
      if (!ch.ok) return no(...ch.reasons);
      const leaf = ch.certs[0]!;

      // Step: nonce = SHA256(authData || SHA256(challenge)); must equal the value in the credential certificate extension.
      const clientDataHash = sha256(Buffer.from(ctx.challenge, "hex"));
      const nonce = sha256(Buffer.concat([authData, clientDataHash]));
      const ext = tbsExtensions(leaf).get(APPLE_NONCE_OID);
      if (!ext) r.push("credential certificate has no nonce extension");
      else {
        // SEQUENCE { [1] EXPLICIT { OCTET STRING } }
        const inner = children(children(parseDer(ext.value))[0]!)[0]!;
        if (inner.tag !== 4 || !eq(inner.content, nonce)) r.push("nonce does not match authData and the challenge");
      }

      // Step: SHA256(uncompressed public key point) must equal keyId.
      const spki = children(parseDer(Uint8Array.from(leaf.publicKey.export({ type: "spki", format: "der" }))));
      const point = spki[1]!.content.subarray(1); // BIT STRING without the unused-bits byte
      const keyHash = sha256(point);
      const keyId = Buffer.from(c.keyId, "base64");
      if (!eq(keyHash, keyId)) r.push("keyId is not the hash of the credential public key");
      const reg = this.o.registeredKeyId?.(ctx.approverId);
      if (this.o.registeredKeyId && (!reg || !eq(Buffer.from(reg, "base64"), keyId))) r.push("keyId is not the registered key for " + ctx.approverId);

      const ad = parseAuthenticatorData(authData);
      if (!eq(ad.rpIdHash, sha256(new TextEncoder().encode(this.o.appId)))) r.push("rpIdHash is not SHA-256 of the app id");
      if (ad.signCount !== 0) r.push("signature counter is not zero");
      if (!ad.aaguid) r.push("no attested credential data");
      else {
        const prod = eq(ad.aaguid, ascii16("appattest")), dev = eq(ad.aaguid, Buffer.from("appattestdevelop", "ascii"));
        if (!prod && !(dev && this.o.allowDevelopment)) r.push("AAGUID is not the production App Attest value");
      }
      if (!ad.credentialId || !eq(ad.credentialId, keyId)) r.push("credentialId does not equal keyId");
    } catch (err) { r.push("malformed attestation: " + (err as Error).message); }
    return { ok: r.length === 0, reasons: r };
  }
}
