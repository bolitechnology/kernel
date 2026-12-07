// SPDX-License-Identifier: MIT OR Apache-2.0
// A small CBOR codec (RFC 8949) for the COSE structures in the evidence export: unsigned and
// negative integers, byte and text strings, arrays, maps, tags, null and booleans. Encoding is
// deterministic (shortest integers, definite lengths, map keys kept in the order given).
// Not cryptography. Floats and indefinite lengths are rejected.

export class Tagged {
  readonly tag: number;
  readonly value: unknown;
  constructor(tag: number, value: unknown) { this.tag = tag; this.value = value; }
}
export type CborValue = number | bigint | string | boolean | null | Uint8Array | CborValue[] | Map<CborValue, CborValue> | Tagged;

function head(major: number, n: number | bigint): Buffer {
  const v = BigInt(n);
  if (v < 24n) return Buffer.from([(major << 5) | Number(v)]);
  if (v < 256n) return Buffer.from([(major << 5) | 24, Number(v)]);
  if (v < 65536n) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(Number(v), 1); return b; }
  if (v < 4294967296n) { const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(Number(v), 1); return b; }
  const b = Buffer.alloc(9); b[0] = (major << 5) | 27; b.writeBigUInt64BE(v, 1); return b;
}

export function cborEncode(v: CborValue): Buffer {
  if (v === null) return Buffer.from([0xf6]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === false) return Buffer.from([0xf4]);
  if (typeof v === "number" || typeof v === "bigint") {
    if (typeof v === "number" && !Number.isInteger(v)) throw new Error("cbor: floats are not supported");
    const b = BigInt(v);
    return b >= 0n ? head(0, b) : head(1, -1n - b);
  }
  if (typeof v === "string") { const t = Buffer.from(v, "utf8"); return Buffer.concat([head(3, t.length), t]); }
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), v]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cborEncode)]);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cborEncode(k), cborEncode(x)])]);
  if (v instanceof Tagged) return Buffer.concat([head(6, v.tag), cborEncode(v.value as CborValue)]);
  throw new Error("cbor: unsupported value");
}

function decodeAt(buf: Buffer): { value: CborValue; end: number } {
  let o = 0;
  const arg = (info: number): bigint => {
    if (info < 24) return BigInt(info);
    const size = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : 0;
    if (!size) throw new Error("cbor: unsupported length form");
    if (o + size > buf.length) throw new Error("cbor: truncated");
    const x = buf.readUIntBE(o, Math.min(size, 6)) as unknown;
    const v = size === 8 ? buf.readBigUInt64BE(o) : BigInt(x as number);
    o += size;
    return v;
  };
  const item = (depth: number): CborValue => {
    if (depth > 32) throw new Error("cbor: too deep");
    if (o >= buf.length) throw new Error("cbor: truncated");
    const b = buf[o++]!;
    const major = b >> 5, info = b & 31;
    if (major === 7) { if (info === 22) return null; if (info === 21) return true; if (info === 20) return false; throw new Error("cbor: unsupported simple value"); }
    const n = arg(info);
    const small = (): number => { if (n > 0x7fffffffn) throw new Error("cbor: too large"); return Number(n); };
    switch (major) {
      case 0: return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n;
      case 1: { const v = -1n - n; return v >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(v) : v; }
      case 2: { const l = small(); if (o + l > buf.length) throw new Error("cbor: truncated"); const s = new Uint8Array(buf.subarray(o, o + l)); o += l; return s; }
      case 3: { const l = small(); if (o + l > buf.length) throw new Error("cbor: truncated"); const s = buf.toString("utf8", o, o + l); o += l; return s; }
      case 4: { const l = small(); const a: CborValue[] = []; for (let i = 0; i < l; i++) a.push(item(depth + 1)); return a; }
      case 5: { const l = small(); const m = new Map<CborValue, CborValue>(); for (let i = 0; i < l; i++) { const k = item(depth + 1); m.set(k, item(depth + 1)); } return m; }
      default: return new Tagged(small(), item(depth + 1));
    }
  };
  const value = item(0);
  return { value, end: o };
}

/** Decodes input that is exactly one item. */
export function cborDecode(input: Uint8Array): CborValue {
  const buf = Buffer.from(input);
  const { value, end } = decodeAt(buf);
  if (end !== buf.length) throw new Error("cbor: trailing bytes");
  return value;
}

/** Decodes the first item and returns the bytes after it, for formats that put other data behind a CBOR item. */
export function cborDecodeFirst(input: Uint8Array): { value: CborValue; rest: Buffer } {
  const buf = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  const { value, end } = decodeAt(buf);
  return { value, rest: buf.subarray(end) };
}
