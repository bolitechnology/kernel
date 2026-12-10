// SPDX-License-Identifier: MIT OR Apache-2.0
// Minimal strict DER reader (definite lengths only) and the few encoders the tests need. No dependencies.

export interface DerNode {
  /** Class bits (0 universal, 1 application, 2 context, 3 private). */
  cls: number;
  constructed: boolean;
  /** Tag number (handles the high-tag form, needed for Android tags such as 704 and 706). */
  tag: number;
  /** Content bytes. */
  content: Uint8Array;
  /** Whole encoding: header and content. */
  raw: Uint8Array;
}

export class DerError extends Error {}

export function readDer(buf: Uint8Array, off = 0): { node: DerNode; next: number } {
  const start = off;
  if (off >= buf.length) throw new DerError("truncated: no tag");
  const b0 = buf[off++]!;
  const cls = b0 >> 6, constructed = (b0 & 0x20) !== 0;
  let tag = b0 & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    for (let i = 0; ; i++) {
      if (off >= buf.length) throw new DerError("truncated: high tag");
      if (i > 3) throw new DerError("tag too long");
      const b = buf[off++]!;
      if (i === 0 && b === 0x80) throw new DerError("non-minimal tag");
      tag = tag * 128 + (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
    if (tag < 31) throw new DerError("non-minimal tag");
  }
  if (off >= buf.length) throw new DerError("truncated: no length");
  const l0 = buf[off++]!;
  let len: number;
  if (l0 < 0x80) len = l0;
  else {
    const n = l0 & 0x7f;
    if (n === 0) throw new DerError("indefinite length is not DER");
    if (n > 4) throw new DerError("length too large");
    if (off + n > buf.length) throw new DerError("truncated: length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[off++]!;
    if (len < 0x80 || (n > 1 && buf[off - n] === 0)) throw new DerError("non-minimal length");
  }
  if (off + len > buf.length) throw new DerError("truncated: content");
  return { node: { cls, constructed, tag, content: buf.subarray(off, off + len), raw: buf.subarray(start, off + len) }, next: off + len };
}

/** Parse one value that must consume the whole buffer. */
export function parseDer(buf: Uint8Array): DerNode {
  const { node, next } = readDer(buf, 0);
  if (next !== buf.length) throw new DerError("trailing bytes");
  return node;
}

export function children(n: DerNode): DerNode[] {
  if (!n.constructed) throw new DerError("not constructed");
  const out: DerNode[] = [];
  let o = 0;
  while (o < n.content.length) { const r = readDer(n.content, o); out.push(r.node); o = r.next; }
  return out;
}

export const isUniversal = (n: DerNode, tag: number): boolean => n.cls === 0 && n.tag === tag;
export const isContext = (n: DerNode, tag: number): boolean => n.cls === 2 && n.tag === tag;

export function derInt(n: DerNode): number {
  if (!isUniversal(n, 2) && !isUniversal(n, 10)) throw new DerError("not an INTEGER/ENUMERATED");
  const c = n.content;
  if (c.length === 0 || c.length > 6) throw new DerError("integer size unsupported");
  if ((c[0]! & 0x80) !== 0) throw new DerError("negative integer unsupported");
  let v = 0;
  for (const b of c) v = v * 256 + b;
  return v;
}

export function derOid(n: DerNode): string {
  if (!isUniversal(n, 6) || n.content.length === 0) throw new DerError("not an OID");
  const c = n.content, parts: number[] = [];
  let v = 0;
  for (let i = 0; i < c.length; i++) {
    v = v * 128 + (c[i]! & 0x7f);
    if ((c[i]! & 0x80) === 0) {
      if (parts.length === 0) { const a = v < 80 ? Math.floor(v / 40) : 2; parts.push(a, v - a * 40); } else parts.push(v);
      v = 0;
    } else if (i === c.length - 1) throw new DerError("truncated OID");
  }
  return parts.join(".");
}

// ---- encoders (used by tests and fixtures) ----
const concat = (...a: Uint8Array[]): Uint8Array => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
function lenBytes(n: number): Uint8Array {
  if (n < 0x80) return Uint8Array.of(n);
  const b: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) b.unshift(v & 0xff);
  return Uint8Array.of(0x80 | b.length, ...b);
}
export function tlv(cls: number, constructed: boolean, tag: number, content: Uint8Array): Uint8Array {
  const first = (cls << 6) | (constructed ? 0x20 : 0);
  let head: number[];
  if (tag < 31) head = [first | tag];
  else {
    const digits: number[] = [];
    for (let v = tag; v > 0; v = Math.floor(v / 128)) digits.unshift(v & 0x7f);
    head = [first | 0x1f, ...digits.map((d, i) => (i < digits.length - 1 ? d | 0x80 : d))];
  }
  return concat(Uint8Array.from(head), lenBytes(content.length), content);
}
export const enc = {
  seq: (...c: Uint8Array[]): Uint8Array => tlv(0, true, 16, concat(...c)),
  set: (...c: Uint8Array[]): Uint8Array => tlv(0, true, 17, concat(...c)),
  int: (v: number): Uint8Array => {
    const b: number[] = [];
    for (let x = v; ; x = Math.floor(x / 256)) { b.unshift(x & 0xff); if (x < 256) break; }
    if (b[0]! & 0x80) b.unshift(0);
    return tlv(0, false, 2, Uint8Array.from(b));
  },
  enumerated: (v: number): Uint8Array => tlv(0, false, 10, enc.int(v).subarray(2)),
  bool: (v: boolean): Uint8Array => tlv(0, false, 1, Uint8Array.of(v ? 0xff : 0)),
  octets: (b: Uint8Array): Uint8Array => tlv(0, false, 4, b),
  null: (): Uint8Array => tlv(0, false, 5, new Uint8Array(0)),
  utf8: (s: string): Uint8Array => tlv(0, false, 12, new TextEncoder().encode(s)),
  oid: (s: string): Uint8Array => {
    const p = s.split(".").map(Number);
    const out: number[] = [];
    const push = (v: number): void => { const d: number[] = []; for (let x = v; ; x = Math.floor(x / 128)) { d.unshift(x & 0x7f); if (x < 128) break; } out.push(...d.map((x, i) => (i < d.length - 1 ? x | 0x80 : x))); };
    push(p[0]! * 40 + p[1]!);
    for (const x of p.slice(2)) push(x);
    return tlv(0, false, 6, Uint8Array.from(out));
  },
  bitString: (b: Uint8Array): Uint8Array => tlv(0, false, 3, concat(Uint8Array.of(0), b)),
  utcTime: (d: Date): Uint8Array => tlv(0, false, 23, new TextEncoder().encode(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z")),
  ctx: (tag: number, ...c: Uint8Array[]): Uint8Array => tlv(2, true, tag, concat(...c)),
  concat,
};
