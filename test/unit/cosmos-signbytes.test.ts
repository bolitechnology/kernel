// SPDX-License-Identifier: MIT OR Apache-2.0
// Synthetic known-answer vectors for the Boli side of the planned Cosmos ML-DSA-65 binding (not a real SignDoc).
import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { verifySignature } from "../../src/signer/schemes.ts";
import { canonicalJson } from "../../common/canonical.ts";

const suite = JSON.parse(readFileSync(join(import.meta.dirname, "..", "..", "vectors", "chain-bindings", "cosmos-ml-dsa-65-signbytes.json"), "utf8"));
const bytes = (s: string) => new Uint8Array(Buffer.from(s, "base64"));
const flip = (s: string) => { const b = Buffer.from(s, "base64"); const i = b.length >> 1; b[i] = (b[i] ?? 0) ^ 1; return b.toString("base64"); };

test("the suite is labelled synthetic", () => assert.equal(suite.synthetic, true));

for (const v of suite.vectors) {
  const { alg, public_key, data, signature, context } = v.input;
  test(`${v.id}: envelope is canonical JSON and the signature verifies under its context`, () => {
    assert.equal(Buffer.from(bytes(data)).toString("utf8"), canonicalJson(v.envelope));
    assert.equal(verifySignature(alg, public_key, bytes(data), signature, bytes(context)), true);
  });
  test(`${v.id}: tampering is rejected`, () => {
    assert.equal(verifySignature(alg, public_key, bytes(data), signature), false, "empty context");
    assert.equal(verifySignature(alg, public_key, bytes(data), signature, new TextEncoder().encode("other")), false, "other context");
    assert.equal(verifySignature(alg, public_key, bytes(data), flip(signature), bytes(context)), false, "signature");
    assert.equal(verifySignature(alg, public_key, bytes(flip(data)), signature, bytes(context)), false, "sign bytes");
    assert.equal(verifySignature(alg, flip(public_key), bytes(data), signature, bytes(context)), false, "key");
    const env = { ...v.envelope, authority_sha256: "0".repeat(64) };
    assert.equal(verifySignature(alg, public_key, new TextEncoder().encode(canonicalJson(env)), signature, bytes(context)), false, "authority hash");
  });
}
