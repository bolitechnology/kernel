// SPDX-License-Identifier: MIT OR Apache-2.0
// Synthetic PKI and attestation builders for the attestation tests. Keys are generated per run. Nothing here is a real device or a real root.
import { createHash, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { enc } from "../../../finance/src/gate/attestation/der.ts";

export const NOW = Date.parse("2026-12-10T12:00:00Z");
export const day = (n: number): Date => new Date(NOW + n * 86_400_000);
export const sha256 = (b: Uint8Array): Buffer => createHash("sha256").update(b).digest();

export interface Key { priv: KeyObject; pub: KeyObject; spki: Uint8Array }
export function ecKey(): Key {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return { priv: privateKey, pub: publicKey, spki: publicKey.export({ type: "spki", format: "der" }) };
}

const OID = { C: "2.5.4.6", O: "2.5.4.10", OU: "2.5.4.11", CN: "2.5.4.3" } as const;
export const name = (rdn: Partial<Record<keyof typeof OID, string>>): Uint8Array =>
  enc.seq(...Object.entries(rdn).map(([k, v]) => enc.set(enc.seq(enc.oid(OID[k as keyof typeof OID]), enc.utf8(v!)))));
export const ext = (oid: string, value: Uint8Array, critical = false): Uint8Array => enc.seq(enc.oid(oid), ...(critical ? [enc.bool(true)] : []), enc.octets(value));
export const basicConstraints = (ca: boolean): Uint8Array => ext("2.5.29.19", enc.seq(...(ca ? [enc.bool(true)] : [])), true);

export interface CertSpec {
  subject: Partial<Record<keyof typeof OID, string>>;
  issuerName: Partial<Record<keyof typeof OID, string>>;
  key: Key;
  signer: Key;
  serial?: number;
  notBefore?: Date; notAfter?: Date;
  extensions?: Uint8Array[];
}
export function makeCert(s: CertSpec): Uint8Array {
  const alg = enc.seq(enc.oid("1.2.840.10045.4.3.2"));
  const tbs = enc.seq(
    enc.ctx(0, enc.int(2)), enc.int(s.serial ?? 1), alg, name(s.issuerName),
    enc.seq(enc.utcTime(s.notBefore ?? day(-300)), enc.utcTime(s.notAfter ?? day(3000))),
    name(s.subject), s.key.spki,
    ...(s.extensions ? [enc.ctx(3, enc.seq(...s.extensions))] : []),
  );
  return enc.seq(tbs, alg, enc.bitString(cryptoSign("sha256", tbs, s.signer.priv)));
}

export interface Pki { root: Key; rootDer: Uint8Array; inter: Key; interDer: Uint8Array }
export function makePki(o: { rootNotAfter?: Date; interNotAfter?: Date } = {}): Pki {
  const root = ecKey(), inter = ecKey();
  const rn = { CN: "Synthetic Test Root" }, inn = { CN: "Synthetic Test Intermediate" };
  const rootDer = makeCert({ subject: rn, issuerName: rn, key: root, signer: root, serial: 1, notAfter: o.rootNotAfter, extensions: [basicConstraints(true)] });
  const interDer = makeCert({ subject: inn, issuerName: rn, key: inter, signer: root, serial: 2, notAfter: o.interNotAfter, extensions: [basicConstraints(true)] });
  return { root, rootDer, inter, interDer };
}

// ---- Android KeyDescription ----
export interface KdSpec {
  attestationVersion?: number; attestationLevel?: number; keymasterLevel?: number; challenge?: Uint8Array;
  state?: number; locked?: boolean; patch?: number; origin?: number; purpose?: number[]; rotInSoftware?: boolean; noRot?: boolean;
}
export function keyDescription(s: KdSpec): Uint8Array {
  const rot = enc.ctx(704, enc.seq(enc.octets(new Uint8Array(32).fill(7)), enc.bool(s.locked ?? true), enc.enumerated(s.state ?? 0), enc.octets(new Uint8Array(32).fill(9))));
  const tee = enc.seq(
    enc.ctx(1, enc.set(...(s.purpose ?? [2]).map(enc.int))),
    enc.ctx(702, enc.int(s.origin ?? 0)),
    ...(s.noRot || s.rotInSoftware ? [] : [rot]),
    enc.ctx(706, enc.int(s.patch ?? 202612)),
  );
  const soft = enc.seq(...(s.rotInSoftware ? [rot] : []));
  return enc.seq(
    enc.int(s.attestationVersion ?? 300), enc.enumerated(s.attestationLevel ?? 1), enc.int(300), enc.enumerated(s.keymasterLevel ?? 1),
    enc.octets(s.challenge ?? new Uint8Array(32)), enc.octets(new Uint8Array(0)), soft, tee,
  );
}
export const ANDROID_OID = "1.3.6.1.4.1.11129.2.1.17";

/** Leaf-first chain (base64) for an Android attestation, plus the leaf key. */
export function androidChain(p: Pki, kd: Uint8Array, o: { notAfter?: Date; signer?: Key; serial?: number } = {}): { x5c: string[]; leaf: Key } {
  const leaf = ecKey();
  const der = makeCert({
    subject: { CN: "Android Keystore Key" }, issuerName: { CN: "Synthetic Test Intermediate" }, key: leaf, signer: o.signer ?? p.inter,
    serial: o.serial ?? 1000, notAfter: o.notAfter, extensions: [basicConstraints(false), ext(ANDROID_OID, kd)],
  });
  return { x5c: [der, p.interDer].map((d) => Buffer.from(d).toString("base64")), leaf };
}

// ---- CBOR encoder (tests only) ----
export type CborIn = number | Uint8Array | string | boolean | CborIn[] | Map<number | string, CborIn>;
export function cbor(v: CborIn): Uint8Array {
  const head = (major: number, n: number): number[] => (n < 24 ? [(major << 5) | n] : n < 256 ? [(major << 5) | 24, n] : [(major << 5) | 25, n >> 8, n & 255]);
  if (typeof v === "boolean") return Uint8Array.of(v ? 0xf5 : 0xf4);
  if (typeof v === "number") return Uint8Array.from(v >= 0 ? head(0, v) : head(1, -1 - v));
  if (typeof v === "string") { const b = new TextEncoder().encode(v); return enc.concat(Uint8Array.from(head(3, b.length)), b); }
  if (v instanceof Uint8Array) return enc.concat(Uint8Array.from(head(2, v.length)), v);
  if (Array.isArray(v)) return enc.concat(Uint8Array.from(head(4, v.length)), ...v.map(cbor));
  return enc.concat(Uint8Array.from(head(5, v.size)), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)]));
}
export const cmap = (o: [number | string, CborIn][]): Map<number | string, CborIn> => new Map(o);

export function coseEs256(pub: KeyObject): Map<number | string, CborIn> {
  const j = pub.export({ format: "jwk" }) as { x: string; y: string };
  return cmap([[1, 2], [3, -7], [-1, 1], [-2, Uint8Array.from(Buffer.from(j.x, "base64url"))], [-3, Uint8Array.from(Buffer.from(j.y, "base64url"))]]);
}

export function authData(o: { rpId: string; flags: number; counter?: number; aaguid?: Uint8Array; credId?: Uint8Array; cose?: Map<number | string, CborIn>; trailing?: Uint8Array }): Uint8Array {
  const c = o.counter ?? 0;
  const parts: Uint8Array[] = [sha256(new TextEncoder().encode(o.rpId)), Uint8Array.of(o.flags), Uint8Array.of(c >>> 24, (c >>> 16) & 255, (c >>> 8) & 255, c & 255)];
  if (o.aaguid && o.credId && o.cose) parts.push(o.aaguid, Uint8Array.of(o.credId.length >> 8, o.credId.length & 255), o.credId, cbor(o.cose));
  if (o.trailing) parts.push(o.trailing);
  return enc.concat(...parts);
}
