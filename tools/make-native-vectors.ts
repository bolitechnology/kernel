// SPDX-License-Identifier: MIT OR Apache-2.0
// Writes trusted-view/native/vectors/view-vectors.json: cases the Swift and Kotlin view code must reproduce exactly, made
// with the service's own canonical JSON and an Ed25519 key from node:crypto (a test key, fixed seed).
//   node --experimental-strip-types tools/make-native-vectors.ts
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";
import { canonicalJson, sha256Hex } from "../common/canonical.ts";

const seed = createHash("sha256").update("trusted-view native vectors, test key").digest();
const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const pub = Buffer.from(createPublicKey(priv).export({ format: "jwk" }).x!, "base64url").toString("base64");
const keys = [{ id: "key_test_1", purpose: "receipt", algorithm: "ed25519", public_key: pub, valid_from: "2026-12-01T00:00:00.000Z", valid_to: null, revoked_at: null }];

const descriptor = { id: "money.transfer.v1", title: "Send payment", fields: [
  { label: "Amount", pointer: "/amount", format: "amount", currency_pointer: "/asset" },
  { label: "From", pointer: "/from" }, { label: "To", pointer: "/to" }] };
const transaction = { kind: "transfer", asset: "USDC", amount: "250000000", from: "0xaaaa", to: "0xbbbb" };
function receipt(tx: unknown, id = "rcp_1") {
  const body = { descriptor_sha256: sha256Hex(canonicalJson(descriptor)), transaction: tx, decision: "allowed" };
  const c = canonicalJson(body);
  return { id, body, body_sha256: sha256Hex(c), signature: sign(null, Buffer.from(c), priv).toString("base64"), signature_alg: "ed25519", key_id: "key_test_1", issued_at: "2026-12-06T10:00:00.000Z" };
}
const good = receipt(transaction);
const tampered = structuredClone(good); (tampered.body.transaction as any).amount = "2500000000";
const cases = [
  { name: "good", receipt: good, transaction, expect: { valid: true, reason: null, lines: [["Amount", "250000000 USDC"], ["From", "0xaaaa"], ["To", "0xbbbb"]] } },
  { name: "tampered receipt", receipt: tampered, transaction, expect: { valid: false, reason: "receipt", receipt_reason: "body_hash" } },
  { name: "altered amount", receipt: good, transaction: { ...transaction, amount: "2500000000" }, expect: { valid: false, reason: "transaction_mismatch" } },
  { name: "other descriptor", receipt: receipt(transaction), transaction, descriptor: { ...descriptor, title: "Other" }, expect: { valid: false, reason: "descriptor_hash" } },
  { name: "unknown key", receipt: { ...good, key_id: "key_other" }, transaction, expect: { valid: false, reason: "receipt", receipt_reason: "key_known" } },
];
const canonicalSamples = [
  { name: "sorted keys and nesting", value: { b: [1, { z: null, a: true }], a: "x" } },
  { name: "escapes", value: { s: "quote\" slash\ nl\n tab\t ctl\u0001 del\u007f" } },
  { name: "unicode kept raw", value: { "é": "日本語 \u{1F600}", " ": "x" } },
  { name: "integers", value: { n: -12, z: 0, big: 9007199254740991 } },
].map((x) => ({ name: x.name, json: JSON.stringify(x.value), canonical: canonicalJson(x.value), sha256: sha256Hex(canonicalJson(x.value)) }));
writeFileSync(new URL("../trusted-view/native/vectors/view-vectors.json", import.meta.url), JSON.stringify({ note: "Made by tools/make-native-vectors.ts. Test key; invented data.", keys, descriptor, now: "2026-12-06T12:00:00.000Z", cases, canonicalSamples }, null, 1) + "\n");
