// SPDX-License-Identifier: MIT OR Apache-2.0
// Makes the demo's receipt bundle, descriptor and transaction with node:crypto (ed25519 from a fixed seed).
// The data is invented for the demo; nothing here belongs to any product.
//   node view-demo/make-demo-data.mjs view-demo/host/demo-data.json
import { createHash, createPrivateKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";

const sha = (s) => createHash("sha256").update(s).digest("hex");
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
const b64 = (b) => Buffer.from(b).toString("base64");

const seed = createHash("sha256").update("kernel-vectors/view-demo/ed25519").digest();
const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const pub = b64(Buffer.from(key.export({ format: "jwk" }).x, "base64url"));

const descriptor = {
  id: "demo.transfer.v1", title: "Send payment",
  fields: [
    { label: "Amount", pointer: "/amount", format: "amount", currency_pointer: "/currency" },
    { label: "To", pointer: "/recipient" },
    { label: "Reference", pointer: "/reference" },
  ],
};
function make(transaction) {
  const body = { descriptor_sha256: sha(canon(descriptor)), transaction, decision: "allowed" };
  const receipt = { id: "rcp_1", body, body_sha256: sha(canon(body)), signature: b64(sign(null, Buffer.from(canon(body)), key)), signature_alg: "ed25519", key_id: "demo-key-1", issued_at: "2026-12-05T10:00:00.000Z" };
  const content = { mode: "sandbox", actor: null, action: "receipt.issued", target_type: "receipt", target_id: "rcp_1", request_id: null, detail: { receipt_id: "rcp_1", body_sha256: receipt.body_sha256 }, previous_hash: null, at: "2026-12-05T10:00:01.000Z" };
  const audit = [{ ...content, seq: 1, entry_hash: sha(canon(content)), hash_alg: "sha-256" }];
  const keys = [{ id: "demo-key-1", purpose: "receipt", algorithm: "ed25519", public_key: pub, valid_from: "2026-12-01T00:00:00.000Z", valid_to: null, revoked_at: null }];
  return { bundle: { keys, receipts: [receipt], audit, audit_previous_head: null, rotations: [] }, transaction };
}
const transaction = { amount: "250.00", currency: "USD", recipient: "Harbour Supplies Ltd (acct 0041-7782)", reference: "Invoice 2291" };
const markup = make({ amount: "1.00", currency: "USD", recipient: "<img src=x onerror=\"document.title='pwned'\">", reference: "<script>document.title='pwned'</script>" });
writeFileSync(process.argv[2], JSON.stringify({ descriptor, ...make(transaction), markup }, null, 1) + "\n");
console.log("demo data written");
