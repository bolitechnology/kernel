// SPDX-License-Identifier: MIT OR Apache-2.0
// Minimal strict CBOR reader for WebAuthn: definite lengths, integers, byte and text strings, arrays, maps, booleans, null.

export type Cbor = number | Uint8Array | string | boolean | null | Cbor[] | Map<number | string, Cbor>;
export class CborError extends Error {}

export function decodeCbor(buf: Uint8Array, off = 0, depth = 0): { value: Cbor; next: number } {
  if (depth > 8) throw new CborError("too deep");
  if (off >= buf.length) throw new CborError("truncated");
  const ib = buf[off++]!, major = ib >> 5, ai = ib & 0x1f;
  let arg: number;
  if (ai < 24) arg = ai;
  else if (ai >= 24 && ai <= 27) {
    const n = 1 << (ai - 24);
    if (off + n > buf.length) throw new CborError("truncated");
    arg = 0;
    for (let i = 0; i < n; i++) arg = arg * 256 + buf[off++]!;
    if (!Number.isSafeInteger(arg)) throw new CborError("integer too large");
  } else throw new CborError("unsupported additional info " + ai);
  switch (major) {
    case 0: return { value: arg, next: off };
    case 1: return { value: -1 - arg, next: off };
    case 2: case 3: {
      if (off + arg > buf.length) throw new CborError("truncated");
      const b = buf.subarray(off, off + arg);
      return { value: major === 2 ? b : new TextDecoder("utf-8", { fatal: true }).decode(b), next: off + arg };
    }
    case 4: {
      if (arg > buf.length) throw new CborError("array too long");
      const a: Cbor[] = [];
      for (let i = 0; i < arg; i++) { const r = decodeCbor(buf, off, depth + 1); a.push(r.value); off = r.next; }
      return { value: a, next: off };
    }
    case 5: {
      if (arg > buf.length) throw new CborError("map too long");
      const m = new Map<number | string, Cbor>();
      for (let i = 0; i < arg; i++) {
        const k = decodeCbor(buf, off, depth + 1); off = k.next;
        if (typeof k.value !== "number" && typeof k.value !== "string") throw new CborError("map key type");
        if (m.has(k.value)) throw new CborError("duplicate map key");
        const v = decodeCbor(buf, off, depth + 1); off = v.next;
        m.set(k.value, v.value);
      }
      return { value: m, next: off };
    }
    case 7:
      if (ai === 20) return { value: false, next: off };
      if (ai === 21) return { value: true, next: off };
      if (ai === 22) return { value: null, next: off };
      throw new CborError("unsupported simple value");
    default: throw new CborError("unsupported major type " + major);
  }
}

/** Decode one item that must consume the whole buffer. */
export function decodeCborExact(buf: Uint8Array): Cbor {
  const r = decodeCbor(buf, 0);
  if (r.next !== buf.length) throw new CborError("trailing bytes");
  return r.value;
}
