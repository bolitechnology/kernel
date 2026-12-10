// SPDX-License-Identifier: MIT OR Apache-2.0
// Offline certificate chain validation against caller-supplied pinned trust anchors. Shared by the Android, WebAuthn and Apple verifiers.
// Checks: DER parse, validity dates at `now`, issuer name and signature link for every hop, CA basicConstraints on every issuer,
// the top of the chain is a pinned anchor or is signed by one, and a caller-supplied revocation status list.
// Not checked: name constraints, policy constraints, path length, key usage bits, OCSP/CRL (nothing is fetched).

import { X509Certificate } from "node:crypto";
import { children, derOid, parseDer } from "./der.ts";

export interface StatusList {
  /** Epoch ms when the list was obtained. */
  fetchedAt: number;
  /** Key: certificate serial as lower-case hex without leading zeros (the format Google's attestation status list uses). */
  entries: Record<string, { status: string; reason?: string }>;
}

export interface ChainOptions {
  /** Pinned anchors. Certificates (X509Certificate, PEM string or DER bytes). Must be non-empty. */
  anchors: (X509Certificate | string | Uint8Array)[];
  /** Caller-supplied revocation input. Called per verification so the caller controls refresh. */
  revocationList?: () => StatusList | undefined;
  /** Default false: a missing revocation list fails closed. */
  allowMissingRevocationList?: boolean;
  /** Default 7 days. */
  revocationMaxAgeMs?: number;
}

export const toCert = (x: X509Certificate | string | Uint8Array): X509Certificate => (x instanceof X509Certificate ? x : new X509Certificate(typeof x === "string" ? x : Buffer.from(x)));
export const normSerial = (s: string): string => s.toLowerCase().replace(/^0+(?=.)/, "");

export function tbsExtensions(cert: X509Certificate): Map<string, { critical: boolean; value: Uint8Array }> {
  const tbs = children(parseDer(cert.raw))[0]!;
  const f = children(tbs);
  const out = new Map<string, { critical: boolean; value: Uint8Array }>();
  const ext = f.find((n) => n.cls === 2 && n.tag === 3);
  if (!ext) return out;
  for (const e of children(children(ext)[0]!)) {
    const p = children(e);
    const oid = derOid(p[0]!);
    const critical = p.length === 3 && p[1]!.content[0] === 0xff;
    const val = p[p.length - 1]!;
    if (val.tag !== 4) throw new Error("extension value is not an OCTET STRING");
    if (out.has(oid)) throw new Error("duplicate extension " + oid);
    out.set(oid, { critical, value: val.content });
  }
  return out;
}

/** Certificate version from DER: 3 when the [0] EXPLICIT version field says v3. */
export function certVersion(cert: X509Certificate): number {
  const f = children(children(parseDer(cert.raw))[0]!);
  const v = f[0]!;
  return v.cls === 2 && v.tag === 0 ? children(v)[0]!.content[0]! + 1 : 1;
}

export function isCa(cert: X509Certificate): boolean {
  const e = tbsExtensions(cert).get("2.5.29.19");
  if (!e) return false;
  const seq = children(parseDer(e.value));
  return seq.length > 0 && seq[0]!.tag === 1 && seq[0]!.content[0] === 0xff;
}

/** BasicConstraints present with cA FALSE or absent. */
export const isLeafOnly = (cert: X509Certificate): boolean => !isCa(cert);

export type ChainResult = { ok: true; certs: X509Certificate[] } | { ok: false; reasons: string[] };

/** `chainDer`: leaf first. Returns parsed certificates on success. */
export function validateChain(chainDer: Uint8Array[], now: number, o: ChainOptions): ChainResult {
  const fail = (...r: string[]): ChainResult => ({ ok: false, reasons: r });
  if (!o.anchors || o.anchors.length === 0) return fail("no trust anchors are configured");
  if (chainDer.length === 0) return fail("empty certificate chain");
  if (chainDer.length > 8) return fail("certificate chain too long");
  let certs: X509Certificate[], anchors: X509Certificate[];
  try { certs = chainDer.map((d) => new X509Certificate(Buffer.from(d))); } catch { return fail("certificate chain does not parse"); }
  try { anchors = o.anchors.map(toCert); } catch { return fail("a configured trust anchor does not parse"); }

  for (const [i, c] of certs.entries()) {
    if (now < c.validFromDate.getTime()) return fail("certificate " + i + " is not yet valid");
    if (now > c.validToDate.getTime()) return fail("certificate " + i + " has expired");
  }
  try {
    for (let i = 0; i < certs.length - 1; i++) {
      const c = certs[i]!, p = certs[i + 1]!;
      if (c.issuer !== p.subject) return fail("certificate " + i + " issuer does not match certificate " + (i + 1) + " subject");
      if (!isCa(p)) return fail("certificate " + (i + 1) + " is not a CA");
      if (!c.verify(p.publicKey)) return fail("certificate " + i + " signature does not verify under certificate " + (i + 1));
    }
    const top = certs[certs.length - 1]!;
    const topRaw = Buffer.from(top.raw);
    const pinned = anchors.find((a) => topRaw.equals(a.raw));
    let anchor: X509Certificate | undefined = pinned;
    if (!pinned) {
      anchor = anchors.find((a) => a.subject === top.issuer && isCa(a) && top.verify(a.publicKey));
      if (!anchor) return fail("chain does not end in a pinned trust anchor");
    }
    if (now < anchor!.validFromDate.getTime() || now > anchor!.validToDate.getTime()) return fail("trust anchor is outside its validity period");
    if (!pinned && !isCa(anchor!)) return fail("trust anchor is not a CA");
    // Revocation: caller-supplied list only.
    const list = o.revocationList?.();
    if (!list) { if (!o.allowMissingRevocationList) return fail("no revocation status list supplied"); }
    else {
      if (!Number.isFinite(list.fetchedAt) || now - list.fetchedAt > (o.revocationMaxAgeMs ?? 7 * 86_400_000)) return fail("revocation status list is stale");
      if (list.fetchedAt > now + 60_000) return fail("revocation status list is dated in the future");
      for (const [i, c] of certs.entries()) {
        const hit = list.entries[normSerial(c.serialNumber)];
        if (hit) return fail("certificate " + i + " is revoked or suspended (" + hit.status + (hit.reason ? ", " + hit.reason : "") + ")");
      }
    }
  } catch (e) { return fail("certificate processing error: " + (e as Error).message); }
  return { ok: true, certs };
}

