// SPDX-License-Identifier: MIT OR Apache-2.0
// WebAuthn "tpm" attestation statement verifier (W3C WebAuthn Level 3, section 8.3 "TPM Attestation Statement Format",
// verification procedure; certificate rules in section 8.3.1). Structures follow TPM 2.0 Library Part 2 (TPMS_ATTEST, TPMT_PUBLIC,
// TPMT_SIGNATURE) and Part 1 section 16 (Name). Offsets below are written from the TPM spec as remembered, not re-read: see README.
// Synthetic-vector tested only. Not yet run against a real TPM.

import { createHash, verify as cryptoVerify, constants, X509Certificate } from "node:crypto";
import type { KeyObject } from "node:crypto";
import type { Cbor } from "./cbor.ts";
import { certVersion, isLeafOnly, tbsExtensions, validateChain } from "./chain.ts";
import type { ChainOptions } from "./chain.ts";
import { children, derOid, parseDer, tlv } from "./der.ts";

const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const eq = (a: Uint8Array, b: Uint8Array): boolean => Buffer.from(a).equals(Buffer.from(b));
const stripZeros = (b: Uint8Array): string => toHex(b).replace(/^(00)+/, "");

export const TPM_GENERATED_VALUE = 0xff544347;
export const TPM_ST_ATTEST_CERTIFY = 0x8017;
const TPM_ALG = { RSA: 0x0001, SHA1: 0x0004, SHA256: 0x000b, SHA384: 0x000c, SHA512: 0x000d, NULL: 0x0010, RSASSA: 0x0014, RSAPSS: 0x0016, ECDSA: 0x0018, ECDAA: 0x001a, ECC: 0x0023, SM2: 0x001b, ECSCHNORR: 0x001c, RSAES: 0x0015, OAEP: 0x0017, ECDH: 0x0019, KDF_MGF1: 0x0007, KDF1_SP800_56A: 0x0020, KDF2: 0x0021, KDF1_SP800_108: 0x0022 } as const;
const HASH_BY_TPM: Record<number, string> = { [TPM_ALG.SHA1]: "sha1", [TPM_ALG.SHA256]: "sha256", [TPM_ALG.SHA384]: "sha384", [TPM_ALG.SHA512]: "sha512" };
const TPM_CURVE: Record<number, number> = { 1: 0x0003, 2: 0x0004, 3: 0x0005 }; // COSE crv (P-256, P-384, P-521) to TPM_ECC_CURVE

/** COSE alg to { hash, kind }. */
const COSE_ALG: Record<number, { hash: string; kind: "rsa" | "pss" | "ec" }> = {
  [-65535]: { hash: "sha1", kind: "rsa" }, [-257]: { hash: "sha256", kind: "rsa" }, [-258]: { hash: "sha384", kind: "rsa" }, [-259]: { hash: "sha512", kind: "rsa" },
  [-37]: { hash: "sha256", kind: "pss" }, [-38]: { hash: "sha384", kind: "pss" }, [-39]: { hash: "sha512", kind: "pss" },
  [-7]: { hash: "sha256", kind: "ec" }, [-35]: { hash: "sha384", kind: "ec" }, [-36]: { hash: "sha512", kind: "ec" },
};

class Reader {
  o = 0;
  readonly b: Uint8Array;
  constructor(b: Uint8Array) { this.b = b; }
  take(n: number): Uint8Array { if (n < 0 || this.o + n > this.b.length) throw new Error("truncated TPM structure"); const r = this.b.subarray(this.o, this.o + n); this.o += n; return r; }
  u8(): number { return this.take(1)[0]!; }
  u16(): number { const t = this.take(2); return (t[0]! << 8) | t[1]!; }
  u32(): number { const t = this.take(4); return ((t[0]! << 24) | (t[1]! << 16) | (t[2]! << 8) | t[3]!) >>> 0; }
  tpm2b(): Uint8Array { return this.take(this.u16()); }
  done(): void { if (this.o !== this.b.length) throw new Error("trailing bytes in TPM structure"); }
}

export interface TpmPubArea { type: "rsa" | "ecc"; nameAlg: number; n?: Uint8Array; e?: number; curve?: number; x?: Uint8Array; y?: Uint8Array }

/** TPMT_PUBLIC (Part 2, 12.2.4). Strict: throws on truncation, unknown algorithms, trailing bytes. */
export function parsePubArea(b: Uint8Array): TpmPubArea {
  const r = new Reader(b);
  const type = r.u16(), nameAlg = r.u16();
  if (!HASH_BY_TPM[nameAlg]) throw new Error("unsupported nameAlg 0x" + nameAlg.toString(16));
  r.u32(); // objectAttributes
  r.tpm2b(); // authPolicy
  const sym = (): void => { const a = r.u16(); if (a !== TPM_ALG.NULL) { r.u16(); r.u16(); } }; // algorithm, keyBits, mode
  if (type === TPM_ALG.RSA) {
    sym();
    const scheme = r.u16(); if (scheme !== TPM_ALG.NULL) r.u16(); // details.hashAlg (RSASSA, RSAPSS, OAEP, RSAES has none)
    const keyBits = r.u16(); const exp = r.u32();
    const n = r.tpm2b(); r.done();
    if (n.length * 8 !== keyBits) throw new Error("RSA keyBits does not match the modulus length");
    return { type: "rsa", nameAlg, n, e: exp === 0 ? 65537 : exp };
  }
  if (type === TPM_ALG.ECC) {
    sym();
    const scheme = r.u16(); if (scheme !== TPM_ALG.NULL) { r.u16(); if (scheme === TPM_ALG.ECDAA) r.u16(); }
    const curve = r.u16();
    const kdf = r.u16(); if (kdf !== TPM_ALG.NULL) r.u16();
    const x = r.tpm2b(), y = r.tpm2b(); r.done();
    return { type: "ecc", nameAlg, curve, x, y };
  }
  throw new Error("unsupported TPMT_PUBLIC type 0x" + type.toString(16));
}

export interface TpmCertInfo { magic: number; type: number; extraData: Uint8Array; name: Uint8Array }
/** TPMS_ATTEST (Part 2, 10.12.8) with TPMS_CERTIFY_INFO attested (10.12.3). qualifiedSigner, clockInfo, firmwareVersion are skipped. */
export function parseCertInfo(b: Uint8Array): TpmCertInfo {
  const r = new Reader(b);
  const magic = r.u32(), type = r.u16();
  r.tpm2b(); // qualifiedSigner
  const extraData = r.tpm2b();
  r.take(17); r.take(8); // clockInfo (u64 clock, u32 resetCount, u32 restartCount, u8 safe), firmwareVersion
  if (type !== TPM_ST_ATTEST_CERTIFY) return { magic, type, extraData, name: new Uint8Array(0) }; // attested layout differs: caller rejects
  const name = r.tpm2b(); r.tpm2b(); // name, qualifiedName
  r.done();
  return { magic, type, extraData, name };
}

/** Name of a TPMT_PUBLIC: nameAlg (2 bytes, big endian) || H_nameAlg(pubArea) (Part 1, section 16). */
export function tpmName(pubArea: Uint8Array, nameAlg: number): Uint8Array {
  const h = createHash(HASH_BY_TPM[nameAlg]!).update(pubArea).digest();
  return Buffer.concat([Buffer.from([nameAlg >> 8, nameAlg & 255]), h]);
}

const derUint = (b: Uint8Array): Uint8Array => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; const v = b.subarray(i); return tlv(0, false, 2, v[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), v]) : v); };

/** sig is a TPMT_SIGNATURE (Part 2, 11.3.4) per the spec. Returns the raw signature in node format, or undefined if sig is not one. */
function fromTpmtSignature(sig: Uint8Array, hash: string): { raw: Uint8Array } | { error: string } | undefined {
  try {
    const r = new Reader(sig);
    const sa = r.u16();
    if (sa === TPM_ALG.RSASSA || sa === TPM_ALG.RSAPSS) {
      const h = r.u16(); const s = r.tpm2b(); r.done();
      if (HASH_BY_TPM[h] !== hash) return { error: "TPMT_SIGNATURE hash does not match alg" };
      return { raw: s };
    }
    if (sa === TPM_ALG.ECDSA) {
      const h = r.u16(); const rr = r.tpm2b(), ss = r.tpm2b(); r.done();
      if (HASH_BY_TPM[h] !== hash) return { error: "TPMT_SIGNATURE hash does not match alg" };
      return { raw: tlv(0, true, 16, Buffer.concat([derUint(rr), derUint(ss)])) };
    }
  } catch { /* not a TPMT_SIGNATURE */ }
  return undefined;
}

function checkSig(alg: number, key: KeyObject, data: Uint8Array, sig: Uint8Array, reasons: string[]): boolean {
  const a = COSE_ALG[alg];
  if (!a) { reasons.push("unsupported TPM attestation alg " + alg); return false; }
  const wantKey = a.kind === "ec" ? "ec" : "rsa";
  if (key.asymmetricKeyType !== wantKey && !(a.kind === "pss" && key.asymmetricKeyType === "rsa-pss")) { reasons.push("AIK key type does not match alg"); return false; }
  let raw: Uint8Array = sig;
  const t = fromTpmtSignature(sig, a.hash);
  if (t && "error" in t) { reasons.push(t.error); return false; }
  if (t) raw = t.raw; // else: raw signature bytes (some platforms emit these; unverified against a real TPM)
  try {
    if (a.kind === "pss") return cryptoVerify(a.hash, data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_AUTO }, raw);
    return cryptoVerify(a.hash, data, key, raw);
  } catch { return false; }
}

const OID_EKU = "2.5.29.37", OID_SAN = "2.5.29.17", AIK_EKU = "2.23.133.8.3", AAGUID_EXT = "1.3.6.1.4.1.45724.1.1.4";
const TPM_SAN_ATTRS = { "2.23.133.2.1": "TPM manufacturer", "2.23.133.2.2": "TPM model", "2.23.133.2.3": "TPM version" } as const;

/** AIK certificate requirements, section 8.3.1. Returns reasons for each failure. */
export function checkAikCertificate(c: X509Certificate): string[] {
  const r: string[] = [];
  try {
    if (certVersion(c) !== 3) r.push("AIK certificate is not v3");
    const tbs = children(children(parseDer(c.raw))[0]!);
    const hasVer = tbs[0]!.cls === 2 && tbs[0]!.tag === 0;
    const subject = tbs[hasVer ? 5 : 4]!;
    if (subject.tag !== 16 || children(subject).length !== 0) r.push("AIK certificate subject is not empty");
    if (!isLeafOnly(c)) r.push("AIK certificate has CA=true");
    const exts = tbsExtensions(c);
    const san = exts.get(OID_SAN);
    if (!san) r.push("AIK certificate has no Subject Alternative Name");
    else {
      // TPMv2-EK-Profile 3.2.9: a directoryName holding the TPM manufacturer, model and version attributes. Values are not checked.
      const found = new Set<string>();
      for (const gn of children(parseDer(san.value))) {
        if (gn.cls !== 2 || gn.tag !== 4) continue;
        for (const rdn of children(children(gn)[0]!)) for (const atv of children(rdn)) found.add(derOid(children(atv)[0]!));
      }
      for (const [oid, label] of Object.entries(TPM_SAN_ATTRS)) if (!found.has(oid)) r.push("AIK certificate SAN lacks " + label + " (" + oid + ")");
    }
    const eku = exts.get(OID_EKU);
    if (!eku) r.push("AIK certificate has no Extended Key Usage");
    else if (!children(parseDer(eku.value)).some((n) => derOid(n) === AIK_EKU)) r.push("AIK certificate EKU lacks " + AIK_EKU);
  } catch (e) { r.push("AIK certificate does not parse: " + (e as Error).message); }
  return r;
}

export interface TpmVerifyInput {
  attStmt: Map<number | string, Cbor>;
  authData: Uint8Array;
  clientDataHash: Uint8Array;
  aaguid: Uint8Array;
  credentialPublicKey: Map<number | string, Cbor>;
  now: number;
  /** Trust anchors. When absent, the chain step fails closed but signature and structure are still checked and reported. */
  chain?: ChainOptions;
}
export interface TpmVerifyResult {
  ok: boolean;
  reasons: string[];
  /** certInfo, pubArea, key binding and the signature over certInfo all passed (independent of the chain). */
  signatureOk: boolean;
  chainOk: boolean;
  aik?: X509Certificate;
}

/** WebAuthn L3 section 8.3 verification procedure. Never throws. */
export function verifyTpmStatement(i: TpmVerifyInput): TpmVerifyResult {
  const r: string[] = [];
  const res = (aik?: X509Certificate, signatureOk = false, chainOk = false): TpmVerifyResult => ({ ok: r.length === 0, reasons: r, signatureOk, chainOk, aik });
  try {
    const s = i.attStmt;
    const ver = s.get("ver"), alg = s.get("alg"), sig = s.get("sig"), x5c = s.get("x5c"), certInfoB = s.get("certInfo"), pubAreaB = s.get("pubArea");
    if (ver !== "2.0") r.push("tpm attStmt ver is not 2.0");
    if (typeof alg !== "number" || !(sig instanceof Uint8Array) || !(certInfoB instanceof Uint8Array) || !(pubAreaB instanceof Uint8Array)) { r.push("tpm attStmt needs alg, sig, certInfo and pubArea"); return res(); }
    if (!Array.isArray(x5c) || x5c.length === 0 || !x5c.every((x) => x instanceof Uint8Array)) { r.push("tpm attStmt x5c must be a non-empty array of certificates"); return res(); }
    const a = COSE_ALG[alg];
    if (!a) { r.push("unsupported TPM attestation alg " + alg); return res(); }

    // Step 2: the pubArea key is the credentialPublicKey.
    const pub = parsePubArea(pubAreaB);
    const k = i.credentialPublicKey;
    const kb = (v: Cbor | undefined): Uint8Array => { if (!(v instanceof Uint8Array)) throw new Error("COSE key parameter missing"); return v; };
    if (pub.type === "rsa") {
      if (k.get(1) !== 3) r.push("pubArea is RSA but the credential key is not");
      else {
        if (stripZeros(pub.n!) !== stripZeros(kb(k.get(-1)))) r.push("pubArea modulus differs from the credential public key");
        const e = kb(k.get(-2)); if (BigInt("0x" + (toHex(e) || "0")) !== BigInt(pub.e!)) r.push("pubArea exponent differs from the credential public key");
      }
    } else {
      if (k.get(1) !== 2) r.push("pubArea is ECC but the credential key is not");
      else {
        if (TPM_CURVE[k.get(-1) as number] !== pub.curve) r.push("pubArea curve differs from the credential public key");
        if (stripZeros(pub.x!) !== stripZeros(kb(k.get(-2))) || stripZeros(pub.y!) !== stripZeros(kb(k.get(-3)))) r.push("pubArea point differs from the credential public key");
      }
    }

    // Step 3 and 4: certInfo.
    const ci = parseCertInfo(certInfoB);
    if (ci.magic !== TPM_GENERATED_VALUE) r.push("certInfo magic is not TPM_GENERATED_VALUE");
    if (ci.type !== TPM_ST_ATTEST_CERTIFY) r.push("certInfo type is not TPM_ST_ATTEST_CERTIFY");
    const attToBeSigned = Buffer.concat([i.authData, i.clientDataHash]);
    if (!eq(ci.extraData, createHash(a.hash).update(attToBeSigned).digest())) r.push("certInfo extraData is not the hash of attToBeSigned");
    if (!eq(ci.name, tpmName(pubAreaB, pub.nameAlg))) r.push("certInfo attested name does not match pubArea");

    // AIK certificate, aaguid extension, signature over certInfo.
    const aik = new X509Certificate(Buffer.from(x5c[0] as Uint8Array));
    r.push(...checkAikCertificate(aik));
    const g = tbsExtensions(aik).get(AAGUID_EXT);
    if (g) {
      const inner = parseDer(g.value);
      if (g.critical || inner.tag !== 4 || !eq(inner.content, i.aaguid)) r.push("id-fido-gen-ce-aaguid does not match the authenticator AAGUID");
    }
    if (!checkSig(alg, aik.publicKey, certInfoB, sig, r)) { if (!r.some((x) => x.includes("hash does not match") || x.includes("key type") || x.includes("unsupported"))) r.push("tpm signature over certInfo does not verify under the AIK certificate"); }
    const signatureOk = r.length === 0;

    // Trust path.
    let chainOk = false;
    if (!i.chain) r.push("no trust anchors are configured for tpm attestation");
    else {
      const ch = validateChain(x5c as Uint8Array[], i.now, i.chain);
      if (ch.ok) chainOk = true; else r.push(...ch.reasons);
    }
    return res(aik, signatureOk, chainOk);
  } catch (e) { r.push("malformed tpm attestation: " + (e as Error).message); return res(); }
}

