// SPDX-License-Identifier: MIT OR Apache-2.0
// The TypeScript canonical form against the kernel conformance vectors (vectors/canonical.json).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { canonicalJson, sha256Hex } from "../canonical.ts";

interface Vector { id: string; category: string; input: { json: string }; expect: { canonical?: string; sha256?: string } }
const suite = JSON.parse(readFileSync(new URL("../../vectors/canonical.json", import.meta.url), "utf8")) as { vectors: Vector[] };

test("canonical form: every valid vector with a canonical answer", () => {
  let n = 0;
  for (const v of suite.vectors) {
    if (v.category !== "valid" || v.expect.canonical === undefined) continue;
    const out = canonicalJson(JSON.parse(v.input.json));
    assert.equal(out, v.expect.canonical, v.id);
    if (v.expect.sha256) assert.equal(sha256Hex(out), v.expect.sha256, v.id);
    n++;
  }
  assert.ok(n > 0);
});
