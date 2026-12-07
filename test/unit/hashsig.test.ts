// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { wotsKeyPair, wotsVerify, xmssVerify } from "../../src/signer/hashsig.ts";

const vec = JSON.parse(readFileSync(join(import.meta.dirname, "..", "vectors", "conformance", "signature-pq.json"), "utf8")).vectors as { id: string; input: { public_key: string; data: string; signature: string } }[];
const get = (id: string) => { const v = vec.find((x) => x.id === id)!; const b = (s: string) => new Uint8Array(Buffer.from(s, "base64")); return { pk: b(v.input.public_key), data: b(v.input.data), sig: b(v.input.signature) }; };

test("the WOTS+ signer reproduces the reference implementation's signatures byte for byte", () => {
  // The reference known-answer run used secret seed 0..31 and public seed 100..131.
  const key = wotsKeyPair(Uint8Array.from({ length: 32 }, (_, i) => i), Uint8Array.from({ length: 32 }, (_, i) => 100 + i));
  for (const id of ["wots-valid-0", "wots-valid-1"]) {
    const v = get(id);
    assert.deepEqual(Buffer.from(key.publicKey), Buffer.from(v.pk));
    assert.deepEqual(Buffer.from(key.sign(v.data)), Buffer.from(v.sig));
    assert.equal(wotsVerify(v.pk, v.data, v.sig), true);
  }
});

test("a fresh WOTS+ key signs once and verifies; another message does not", () => {
  const key = wotsKeyPair();
  const sig = key.sign(Buffer.from("pay 1"));
  assert.equal(wotsVerify(key.publicKey, Buffer.from("pay 1"), sig), true);
  assert.equal(wotsVerify(key.publicKey, Buffer.from("pay 2"), sig), false);
});

test("XMSS verifies the reference signatures and rejects a changed one", () => {
  const v = get("xmss-valid-1");
  assert.equal(xmssVerify(v.pk, v.data, v.sig), true);
  const bad = Uint8Array.from(v.sig); bad[200]! ^= 1;
  assert.equal(xmssVerify(v.pk, v.data, bad), false);
});
