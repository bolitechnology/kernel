// SPDX-License-Identifier: MIT OR Apache-2.0
// Canonical JSON and hashing for anything that is signed or chained.
//
// The canonical form is RFC 8785 (JSON Canonicalization Scheme): object members sorted by
// UTF-16 code units, no whitespace, strings and numbers written as ECMAScript writes them.
// The design documents leave the canonical form for receipts and statements undecided
// between RFC 8785 and the exact bytes served; this module is the one place that choice lives.

import { createHash } from "node:crypto";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) throw new TypeError("canonical JSON cannot carry a non-finite number");
      return JSON.stringify(value);
    case "string":
      return JSON.stringify(value);
    case "bigint":
      // Amounts are strings in every body. A bigint reaching this point is written as one.
      return JSON.stringify(value.toString());
    case "object": {
      if (value instanceof Date) return JSON.stringify(value.toISOString());
      if (Array.isArray(value)) return "[" + value.map((v) => canonicalJson(v === undefined ? null : v)).join(",") + "]";
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj)
        .filter((k) => obj[k] !== undefined)
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k])).join(",") + "}";
    }
    default:
      throw new TypeError(`canonical JSON cannot carry a ${typeof value}`);
  }
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** SHA-256 of the canonical form of a JSON value, in lower-case hex. */
export function canonicalSha256(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}
