// SPDX-License-Identifier: MIT OR Apache-2.0
// Hash-based signatures from RFC 8391 (XMSS), over SHA-256 from node:crypto. No primitive is written here: this file
// only arranges SHA-256 calls the way RFC 8391 sections 3.1 and 4.1 say, and is pinned by the reference
// implementation's own output (test/vectors/conformance/signature-pq.json, github.com/XMSS/xmss-reference, CC0).
//
//   xmss-sha2-10-256     XMSS-SHA2_10_256, OID 1, 1024 signatures per key: verification only here (the tree is never built)
//   wots-plus-sha2-256   stand-alone WOTS+ (w 16, n 32): one signature per key; keygen, sign and verify
//
// Signing a WOTS+ key twice breaks it. Callers must hold the state rule (src/pq/state-ledger.ts) before they sign.

import { createHash, randomBytes } from "node:crypto";

const N = 32, LEN = 67, H = 10;
export const XMSS_PUBLIC_KEY = 68, XMSS_SIGNATURE = 4 + N + LEN * N + H * N;
export const WOTS_PUBLIC_KEY = 64, WOTS_SIGNATURE = LEN * N;

const sha = (...parts: Uint8Array[]): Uint8Array => { const h = createHash("sha256"); for (const p of parts) h.update(p); return new Uint8Array(h.digest()); };
const tagged = (tag: number, key: Uint8Array, msg: Uint8Array): Uint8Array => sha(new Uint8Array(31), Uint8Array.of(tag), key, msg);
const xor = (a: Uint8Array, b: Uint8Array): Uint8Array => a.map((x, i) => x ^ b[i]!);
const cat = (...p: Uint8Array[]): Uint8Array => { const o = new Uint8Array(p.reduce((s, x) => s + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };

class Adrs {
  w = new Uint32Array(8);
  bytes(): Uint8Array { const o = new Uint8Array(32); const v = new DataView(o.buffer); this.w.forEach((x, i) => v.setUint32(i * 4, x)); return o; }
  setType(t: number): void { this.w[3] = t; this.w.fill(0, 4); }
}
const prf = (seed: Uint8Array, a: Adrs) => tagged(3, seed, a.bytes());
function randHash(l: Uint8Array, r: Uint8Array, seed: Uint8Array, a: Adrs): Uint8Array {
  a.w[7] = 0; const key = prf(seed, a);
  a.w[7] = 1; const b0 = prf(seed, a);
  a.w[7] = 2; const b1 = prf(seed, a);
  return tagged(1, key, cat(xor(l, b0), xor(r, b1)));
}
function chain(x: Uint8Array, start: number, steps: number, seed: Uint8Array, a: Adrs): Uint8Array {
  let t = x;
  for (let j = start; j < start + steps; j++) {
    a.w[6] = j; a.w[7] = 0; const key = prf(seed, a);
    a.w[7] = 1; const bm = prf(seed, a);
    t = tagged(0, key, xor(t, bm));
  }
  return t;
}
function digits(msg: Uint8Array): number[] {
  const d: number[] = [];
  for (const b of msg) d.push(b >> 4, b & 15);
  const csum = d.reduce((s, x) => s + 15 - x, 0) << 4;
  d.push((csum >> 12) & 15, (csum >> 8) & 15, (csum >> 4) & 15);
  return d;
}
/** RFC 8391 algorithms 6 and 8: the compressed WOTS+ public key a signature implies. */
function leafFromSig(sig: Uint8Array, digest: Uint8Array, seed: Uint8Array, a: Adrs, addr: number): Uint8Array {
  a.setType(0); a.w[4] = addr;
  const pk = digits(digest).map((d, i) => { a.w[5] = i; return chain(sig.subarray(i * N, i * N + N), d, 15 - d, seed, a); });
  return ltree(pk, seed, a, addr);
}
function ltree(pkIn: Uint8Array[], seed: Uint8Array, a: Adrs, addr: number): Uint8Array {
  const pk = pkIn.slice();
  a.setType(1); a.w[4] = addr;
  let len = LEN, height = 0;
  while (len > 1) {
    a.w[5] = height;
    for (let i = 0; i < Math.floor(len / 2); i++) { a.w[6] = i; pk[i] = randHash(pk[2 * i]!, pk[2 * i + 1]!, seed, a); }
    if (len % 2 === 1) pk[Math.floor(len / 2)] = pk[len - 1]!;
    len = Math.ceil(len / 2); height++;
  }
  return pk[0]!;
}
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

/** XMSS-SHA2_10_256 verification. `publicKey` is OID || root || public seed. */
export function xmssVerify(publicKey: Uint8Array, data: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== XMSS_PUBLIC_KEY || signature.length !== XMSS_SIGNATURE) return false;
  if (publicKey[0] !== 0 || publicKey[1] !== 0 || publicKey[2] !== 0 || publicKey[3] !== 1) return false;
  const root = publicKey.subarray(4, 36), seed = publicKey.subarray(36, 68);
  const idx = new DataView(signature.buffer, signature.byteOffset, 4).getUint32(0);
  if (idx >= 1 << H) return false;
  const idxN = new Uint8Array(N); new DataView(idxN.buffer).setUint32(N - 4, idx);
  const m = tagged(2, cat(signature.subarray(4, 36), root, idxN), data);
  const a = new Adrs();
  let node = leafFromSig(signature.subarray(36, 36 + LEN * N), m, seed, a, idx);
  a.setType(2); a.w[6] = idx;
  const auth = signature.subarray(36 + LEN * N);
  for (let k = 0; k < H; k++) {
    a.w[5] = k;
    const sib = auth.subarray(k * N, k * N + N);
    if (((idx >> k) & 1) === 0) { a.w[6] = Math.floor(a.w[6]! / 2); node = randHash(node, sib, seed, a); }
    else { a.w[6] = (a.w[6]! - 1) / 2; node = randHash(sib, node, seed, a); }
  }
  return eq(node, root);
}

/** Stand-alone WOTS+ verification. `publicKey` is public seed || compressed public key; the signed value is SHA-256(data). */
export function wotsVerify(publicKey: Uint8Array, data: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== WOTS_PUBLIC_KEY || signature.length !== WOTS_SIGNATURE) return false;
  return eq(leafFromSig(signature, sha(data), publicKey.subarray(0, 32), new Adrs(), 0), publicKey.subarray(32));
}

export interface WotsKey { publicKey: Uint8Array; sign(data: Uint8Array): Uint8Array }
/** A one-time WOTS+ key from a 32-byte secret seed and a 32-byte public seed (random when not given). The secret chain starts are expanded as the XMSS reference does. */
export function wotsKeyPair(secretSeed: Uint8Array = randomBytes(32), publicSeed: Uint8Array = randomBytes(32)): WotsKey {
  const a = new Adrs(); a.setType(0);
  const starts: Uint8Array[] = [];
  for (let i = 0; i < LEN; i++) { a.w[5] = i; a.w[6] = 0; a.w[7] = 0; starts.push(sha(new Uint8Array(31), Uint8Array.of(4), secretSeed, publicSeed, a.bytes())); }
  const tops = starts.map((s, i) => { a.setType(0); a.w[5] = i; return chain(s, 0, 15, publicSeed, a); });
  const leaf = ltree(tops, publicSeed, new Adrs(), 0);
  return {
    publicKey: cat(publicSeed, leaf),
    sign(data) {
      const d = digits(sha(data)), b = new Adrs(); b.setType(0);
      return cat(...d.map((x, i) => { b.w[5] = i; return chain(starts[i]!, 0, x, publicSeed, b); }));
    },
  };
}
