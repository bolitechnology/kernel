// SPDX-License-Identifier: MIT OR Apache-2.0
// The TypeScript evidence checks (src/verifier/extended.ts) are a second implementation beside the
// vendored core, and cover any registered scheme the core does not know. They must give the core's answers: every receipt, rotation, bundle and export
// conformance vector is run through them here and compared with the expected result, which is
// what the core returns for the same input.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import * as extended from "../../src/verifier/extended.ts";
import { CORE_SCHEMES, checkSignature, verifyEvidenceExport, verifyReceiptOffline } from "../../src/verifier/index.ts";
import { VERIFIABLE_SCHEMES, generateKey } from "../../src/signer/schemes.ts";
import { loadSync } from "../../vendor/verifier-core/verifier.js";

const DIR = join(import.meta.dirname, "..", "vectors", "conformance");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const suite = (name: string) => (JSON.parse(readFileSync(join(DIR, `${name}.json`), "utf8")) as { vectors: { id: string; input: any; expect: unknown }[] }).vectors;
const norm = (v: unknown) => JSON.parse(JSON.stringify(v ?? null));
const MALFORMED_CHAIN = { ok: false, entries: 0, first_bad_seq: 0, reason: "malformed" };
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const guarded = (run: () => unknown, malformed: unknown) => { try { return run(); } catch { return malformed; } };

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const RUN: Record<string, (i: any) => unknown> = {
  receipt: (i) => guarded(() => extended.receipt(i.receipt, i.keys, checkSignature), { id: String(i.receipt?.id ?? ""), valid: false, reason: "malformed" }),
  "receipt-es256": (i) => RUN.receipt!(i),
  "receipt-evidence": (i) => RUN.receipt!(i),
  rotation: (i) => guarded(() => extended.rotation(i.rotation, i.keys, checkSignature), { error: "malformed" }),
  bundle: (i) => guarded(() => extended.bundle(i.bundle, checkSignature), { valid: false, receipts: [], rotations: [], audit: MALFORMED_CHAIN }),
  export: (i) => guarded(() => extended.exported(i.export, {}, checkSignature), { valid: false, reason: "malformed", bundle: null }),
  "export-checkpoint": (i) => RUN.export!(i),
};

for (const name of Object.keys(RUN)) {
  test(`extended checks agree with the expected results of ${name}`, () => {
    const differing: string[] = [];
    for (const v of suite(name)) {
      try { assert.deepStrictEqual(norm(RUN[name]!(v.input)), v.expect); } catch { differing.push(v.id); }
    }
    assert.deepEqual(differing, []);
  });
}

test("the list of core schemes is what the vendored core verifies", () => {
  const core = loadSync(readFileSync(new URL("../../vendor/verifier-core/verifier.wasm", import.meta.url)));
  const data = Buffer.from("which schemes does the core know");
  for (const id of VERIFIABLE_SCHEMES) {
    // Stateful and one-time schemes are signed by their holder; their core support is covered by signature-pq.json.
    if (id.includes("xmss") || id.includes("wots")) { assert.ok(CORE_SCHEMES.includes(id)); continue; }
    const k = generateKey(id as Parameters<typeof generateKey>[0]);
    const out = core.run<{ valid?: boolean }>("signature", { alg: id, public_key: k.publicKey, data: data.toString("base64"), signature: k.sign(data) });
    assert.equal(out.valid === true, CORE_SCHEMES.includes(id), `${id}: the list and the core disagree`);
  }
});

test("the WebAssembly core and the TypeScript checks give the same answer on every evidence vector", () => {
  const core = loadSync(readFileSync(new URL("../../vendor/verifier-core/verifier.wasm", import.meta.url)));
  const KIND: Record<string, string> = { receipt: "receipt", "receipt-es256": "receipt", "receipt-evidence": "receipt", rotation: "rotation", bundle: "bundle", export: "export", "export-checkpoint": "export" };
  const differing: string[] = [];
  let compared = 0;
  for (const name of Object.keys(RUN)) {
    for (const v of suite(name)) {
      compared++;
      const fromCore = norm(core.run(KIND[name]!, v.input));
      try { assert.deepStrictEqual(fromCore, norm(RUN[name]!(v.input))); assert.deepStrictEqual(fromCore, v.expect); } catch { differing.push(`${name}/${v.id}`); }
    }
  }
  assert.deepEqual(differing, []);
  assert.ok(compared > 150);
});

test("the core alone verifies evidence under the category-5 schemes, the three-way hybrids and a signed checkpoint", () => {
  const core = loadSync(readFileSync(new URL("../../vendor/verifier-core/verifier.wasm", import.meta.url)));
  const v = suite("receipt-evidence").find((x) => x.id === "receipt-ed25519+ml-dsa-65+slh-dsa-sha2-128s-valid")!;
  assert.equal(verifyReceiptOffline(v.input.receipt, v.input.keys).valid, true);
  assert.equal(core.run<{ valid?: boolean }>("receipt", v.input).valid, true);
  const e = suite("export-checkpoint").find((x) => x.id === "export-recommended-valid")!;
  for (const out of [verifyEvidenceExport(e.input.export), core.run<ReturnType<typeof verifyEvidenceExport>>("export", e.input)]) {
    assert.equal(out.valid, true);
    assert.deepEqual(out.checkpoints?.map((c) => [c.signature_alg, c.entries, c.valid]), [["slh-dsa-sha2-256s", 3, true]]);
  }
});
