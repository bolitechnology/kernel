// SPDX-License-Identifier: MIT OR Apache-2.0
// A small, read-only DER reader. It parses structure only (no cryptography): enough to reach an extension
// of an X.509 certificate and the fields of an attestation extension. Lengths are checked against the buffer.

export interface Der {
  /** Tag class: 0 universal, 1 application, 2 context, 3 private. */
  cls: number;
  constructed: boolean;
  tag: number;
  /** The content octets. */
  body: Buffer;
  /** The whole element, header included. */
  raw: Buffer;
}

export class DerError extends Error {}

/** Reads one element at `offset`; returns it and the offset after it. */
export function readDer(buf: Buffer, offset = 0): { el: Der; next: number } {
  let i = offset;
  if (i >= buf.length) throw new DerError("unexpected end");
  const first = buf[i++]!;
  const cls = first >> 6, constructed = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    for (let n = 0; ; n++) {
      if (i >= buf.length || n > 4) throw new DerError("bad tag");
      const b = buf[i++]!;
      tag = tag * 128 + (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
  }
  if (i >= buf.length) throw new DerError("unexpected end");
  let len = buf[i++]!;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || i + n > buf.length) throw new DerError("bad length");
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + buf[i++]!;
  }
  if (i + len > buf.length) throw new DerError("length beyond the data");
  return { el: { cls, constructed, tag, body: buf.subarray(i, i + len), raw: buf.subarray(offset, i + len) }, next: i + len };
}

/** The children of a constructed element. */
export function children(el: Der): Der[] {
  const out: Der[] = [];
  let at = 0;
  while (at < el.body.length) { const r = readDer(el.body, at); out.push(r.el); at = r.next; }
  return out;
}

export const UNIVERSAL = { BOOLEAN: 1, INTEGER: 2, OCTET_STRING: 4, OID: 6, ENUMERATED: 10, SEQUENCE: 16, SET: 17 } as const;

export function expect(el: Der | undefined, cls: number, tag: number, what: string): Der {
  if (!el || el.cls !== cls || el.tag !== tag) throw new DerError(`${what}: unexpected element`);
  return el;
}

export function derInt(el: Der): bigint {
  if (el.tag !== UNIVERSAL.INTEGER && el.tag !== UNIVERSAL.ENUMERATED) throw new DerError("not an integer");
  if (el.body.length === 0) throw new DerError("empty integer");
  let v = 0n;
  for (const b of el.body) v = (v << 8n) | BigInt(b);
  return el.body[0]! & 0x80 ? v - (1n << BigInt(8 * el.body.length)) : v;
}

export function derOid(el: Der): string {
  if (el.tag !== UNIVERSAL.OID || el.body.length === 0) throw new DerError("not an OID");
  const parts: number[] = [];
  let v = 0;
  for (const b of el.body) { v = v * 128 + (b & 0x7f); if ((b & 0x80) === 0) { parts.push(v); v = 0; } }
  const f = parts[0]!;
  const head = f < 40 ? [0, f] : f < 80 ? [1, f - 40] : [2, f - 80];
  return [...head, ...parts.slice(1)].join(".");
}

/** The extensions of a certificate: OID to { critical, value } where value is the DER inside the OCTET STRING. */
export function certExtensions(certDer: Buffer): Map<string, { critical: boolean; value: Buffer }> {
  const cert = expect(readDer(certDer).el, 0, UNIVERSAL.SEQUENCE, "certificate");
  const tbs = expect(children(cert)[0], 0, UNIVERSAL.SEQUENCE, "tbsCertificate");
  const out = new Map<string, { critical: boolean; value: Buffer }>();
  const ext = children(tbs).find((c) => c.cls === 2 && c.tag === 3);
  if (!ext) return out;
  const list = expect(children(ext)[0], 0, UNIVERSAL.SEQUENCE, "extensions");
  for (const e of children(list)) {
    const parts = children(e);
    const oid = derOid(parts[0]!);
    const critical = parts.length === 3 ? parts[1]!.body[0] !== 0 : false;
    const value = parts[parts.length - 1]!;
    if (value.tag !== UNIVERSAL.OCTET_STRING) throw new DerError("extension value");
    if (out.has(oid)) throw new DerError(`duplicate extension ${oid}`);
    out.set(oid, { critical, value: value.body });
  }
  return out;
}
