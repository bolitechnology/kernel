// SPDX-License-Identifier: MIT OR Apache-2.0
// The host helper's checks of the view's signed answer, its canonical form against the kernel's, and the
// descriptor hash. No browser needed: the answer is made here with WebCrypto exactly as the view makes it.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { canonicalJson, sha256Hex } from "../../common/canonical.ts";
import { descriptorSha256, type Descriptor } from "../descriptor.ts";
import { canonicalJson as hostCanonical, sha256Hex as hostSha, verifyDecision } from "../host/view.ts";

const descriptor: Descriptor = { id: "example.note.v1", title: "Publish note", fields: [{ label: "Title", pointer: "/title" }, { label: "Audience", pointer: "/audience" }] };
const transaction = { kind: "note", title: "Minutes", audience: "everyone" };

test("the host helper's canonical form and hash are the kernel's", async () => {
  for (const v of [{ b: "2", a: { z: 1, y: [true, null, "x"] } }, "text", [3, 2, 1], { "é": "ü" }]) {
    assert.equal(hostCanonical(v), canonicalJson(v));
    assert.equal(await hostSha(hostCanonical(v)), sha256Hex(canonicalJson(v)));
  }
  assert.throws(() => hostCanonical({ a: 1.5 }));
});

test("a descriptor is named by the hash of its canonical form", () => {
  assert.equal(descriptorSha256(descriptor), sha256Hex(canonicalJson(descriptor)));
  assert.notEqual(descriptorSha256({ ...descriptor, title: "Other" }), descriptorSha256(descriptor));
});

async function viewAnswer(result: Record<string, unknown>) {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
  const key = Buffer.from(await crypto.subtle.exportKey("raw", pair.publicKey)).toString("base64");
  const canonical = canonicalJson(result);
  const sig = Buffer.from(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, Buffer.from(canonical))).toString("base64");
  return { key, message: { type: "result" as const, result_canonical: canonical, signature: sig, public_key: key } };
}

test("the page accepts the view's answer only if signature, announced key, nonce, transaction and descriptor all match", async () => {
  const result = { v: 1, nonce: "n1", decision: "approved", reason: null, receipt_id: "rcp_1", descriptor_sha256: descriptorSha256(descriptor), transaction_sha256: sha256Hex(canonicalJson(transaction)), verifier_sha256: "ab".repeat(32) };
  const { key, message } = await viewAnswer(result);
  const expect = { nonce: "n1", announcedKey: key, transaction, descriptor };
  assert.equal((await verifyDecision(message, expect)).ok, true);
  assert.deepEqual(await verifyDecision({ ...message, result_canonical: message.result_canonical.replace('"approved"', '"rejected"') }, expect), { ok: false, reason: "signature" });
  assert.deepEqual(await verifyDecision(message, { ...expect, announcedKey: (await viewAnswer(result)).key }), { ok: false, reason: "key" });
  assert.deepEqual(await verifyDecision(message, { ...expect, nonce: "n2" }), { ok: false, reason: "nonce" });
  assert.deepEqual(await verifyDecision(message, { ...expect, transaction: { ...transaction, audience: "nobody" } }), { ok: false, reason: "transaction" });
  assert.deepEqual(await verifyDecision(message, { ...expect, descriptor: { ...descriptor, title: "Other" } }), { ok: false, reason: "descriptor" });
  assert.deepEqual(await verifyDecision({ type: "result" } as any, expect), { ok: false, reason: "shape" });
});

test("the native vectors carry the kernel's canonical form", () => {
  const v = JSON.parse(readFileSync(new URL("../native/vectors/view-vectors.json", import.meta.url), "utf8")) as { canonicalSamples: { json: string; canonical: string; sha256: string }[] };
  assert.ok(v.canonicalSamples.length > 0);
  for (const c of v.canonicalSamples) {
    assert.equal(canonicalJson(JSON.parse(c.json)), c.canonical);
    assert.equal(sha256Hex(c.canonical), c.sha256);
  }
});
