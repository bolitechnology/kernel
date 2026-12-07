// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from "node:assert/strict";
import { test } from "node:test";
import { auditEntryHash, verifyAuditChain } from "../../src/pure/audit-chain.ts";
import type { AuditContent, AuditRow } from "../../src/pure/audit-chain.ts";
import { canonicalJson, canonicalSha256, sha256Hex } from "../../common/canonical.ts";

test("canonical JSON sorts members, drops whitespace and is stable under key order", () => {
  assert.equal(canonicalJson({ b: 1, a: [true, null, "x"], c: { z: 0, y: "é" } }), '{"a":[true,null,"x"],"b":1,"c":{"y":"é","z":0}}');
  assert.equal(canonicalJson({ a: 1, b: 2 }), canonicalJson({ b: 2, a: 1 }));
  assert.equal(canonicalJson({ a: undefined, b: 1 }), '{"b":1}');
});

test("canonical JSON writes numbers and strings as ECMAScript does (RFC 8785)", () => {
  assert.equal(canonicalJson([1e21, 1.5, -0, 100, "€", "a\nb", "\u000f"]), '[1e+21,1.5,0,100,"€","a\\nb","\\u000f"]');
  // Members sort by UTF-16 code units: the RFC's own example.
  assert.equal(
    canonicalJson({ "€": "Euro Sign", "\r": "Carriage Return", "דּ": "Hebrew Letter Dalet With Dagesh", "1": "One", "😀": "Emoji", "\u0080": "Control", "ö": "Latin Small Letter O With Diaeresis" }),
    '{"\\r":"Carriage Return","1":"One","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign","😀":"Emoji","דּ":"Hebrew Letter Dalet With Dagesh"}',
  );
  assert.throws(() => canonicalJson(Number.NaN));
});

test("amounts held as bigint and times are written as strings", () => {
  assert.equal(canonicalJson({ units: 10n ** 30n, at: new Date("2026-11-13T10:00:00Z") }), '{"at":"2026-11-13T10:00:00.000Z","units":"1000000000000000000000000000000"}');
});

test("sha256Hex matches a known vector", () => {
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(canonicalSha256({ b: 1, a: 2 }), sha256Hex('{"a":2,"b":1}'));
});

function chain(n: number): AuditRow[] {
  const rows: AuditRow[] = [];
  let previous: string | null = null;
  for (let i = 1; i <= n; i++) {
    const content: AuditContent = {
      mode: "sandbox", actor: { kind: "key", id: "key_1", client_id: "cli_1", agent_id: null }, action: "control.set",
      target_type: "control", target_id: `ctl_${i}`, request_id: `req_${i}`, detail: { n: i }, previous_hash: previous,
      at: new Date(Date.UTC(2026, 10, 13, 10, 0, i)).toISOString(),
    };
    const entry_hash = auditEntryHash(content);
    rows.push({ ...content, seq: i, entry_hash, hash_alg: "sha-256" });
    previous = entry_hash;
  }
  return rows;
}

test("an untouched audit chain verifies and reports its head", () => {
  const rows = chain(5);
  assert.deepEqual(verifyAuditChain(rows), { ok: true, entries: 5, head: rows[4]!.entry_hash });
  assert.deepEqual(verifyAuditChain([]), { ok: true, entries: 0, head: null });
});

test("an edited entry is the first that does not fit", () => {
  const rows = chain(5);
  rows[2] = { ...rows[2]!, detail: { n: 99 } };
  assert.deepEqual(verifyAuditChain(rows), { ok: false, entries: 2, first_bad_seq: 3, reason: "hash_mismatch" });
});

test("a removed entry breaks the link at the entry after it", () => {
  const rows = chain(5);
  rows.splice(1, 1);
  assert.deepEqual(verifyAuditChain(rows), { ok: false, entries: 1, first_bad_seq: 3, reason: "link_mismatch" });
});

test("an entry rewritten with a fresh hash still breaks the link to the next one", () => {
  const rows = chain(4);
  const forged = { ...rows[1]!, action: "control.lift" };
  forged.entry_hash = auditEntryHash(forged);
  rows[1] = forged;
  assert.deepEqual(verifyAuditChain(rows), { ok: false, entries: 2, first_bad_seq: 3, reason: "link_mismatch" });
});

test("the hash algorithm is read from the entry, and an unknown one is not assumed", () => {
  const rows = chain(2);
  rows[1] = { ...rows[1]!, hash_alg: "sha3-256" };
  assert.deepEqual(verifyAuditChain(rows), { ok: false, entries: 1, first_bad_seq: 2, reason: "unknown_hash_alg" });
});

test("a chain can be verified from a known head", () => {
  const rows = chain(6);
  assert.equal(verifyAuditChain(rows.slice(3), rows[2]!.entry_hash).ok, true);
  assert.equal(verifyAuditChain(rows.slice(3), null).ok, false);
});
