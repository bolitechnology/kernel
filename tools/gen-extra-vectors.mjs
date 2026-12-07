// SPDX-License-Identifier: MIT OR Apache-2.0
// Vectors that belong to the core and not to the first implementation: ES256 signatures and clear signing.
// Signatures are made with node:crypto (OpenSSL), independent of the Rust verifier. Expectations are written
// by hand from the specification, not copied from the verifier's answers.
//
//   node tools/gen-extra-vectors.mjs vectors
import { createHash, sign, createPrivateKey } from "node:crypto";
import { writeFileSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const out = process.argv[2] ?? "vectors";
const sha = (s) => createHash("sha256").update(s).digest("hex");
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
const b64 = (b) => Buffer.from(b).toString("base64");
const clone = (v) => JSON.parse(JSON.stringify(v));
// Fixed seed prefix of suite 1 (19 bytes). The committed test keys derive from it: changing it regenerates the suite.
const SEED_PREFIX = Buffer.from("70726165636973652d636f72652f65787472612f", "hex");
const seeded = (label) => createHash("sha256").update(Buffer.concat([SEED_PREFIX, Buffer.from(label)])).digest();

// ---- ES256 ----
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
function p256(label) {
  // A fixed private scalar from the label (reduced into range), as a PKCS#8 key for node:crypto.
  let d = BigInt("0x" + seeded(label).toString("hex")) % (N - 1n) + 1n;
  const dBytes = Buffer.from(d.toString(16).padStart(64, "0"), "hex");
  // PKCS#8 with the public key omitted is accepted by OpenSSL, which derives it.
  const der = Buffer.concat([Buffer.from("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420", "hex"), dBytes]);
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const jwk = key.export({ format: "jwk" });
  const pub = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
  return { key, pub: b64(pub), sign: (data) => b64(sign("sha256", data, { key, dsaEncoding: "ieee-p1363" })) };
}
const DATA = Buffer.from("es256 data €");
const k1 = p256("k1"), k2 = p256("k2");
const sigVectors = [];
const sv = (id, category, description, publicKey, data, signature, valid) =>
  sigVectors.push({ id, category, description, requires: ["es256"], input: { alg: "es256", public_key: publicKey, data: b64(data), signature }, expect: { valid } });
const good = k1.sign(DATA);
sv("es256-valid", "valid", "ES256 good signature", k1.pub, DATA, good, true);
sv("es256-empty-data", "edge", "ES256 over empty data", k1.pub, Buffer.alloc(0), k1.sign(Buffer.alloc(0)), true);
sv("es256-wrong-data", "invalid", "ES256 over other data", k1.pub, Buffer.from("other"), good, false);
sv("es256-other-key", "invalid", "ES256 signature of another key", k2.pub, DATA, good, false);
{
  const g = Buffer.from(good, "base64");
  const f = Buffer.from(g); f[5] ^= 1;
  sv("es256-bitflip", "invalid", "one bit of the signature changed", k1.pub, DATA, b64(f), false);
  // (r, n - s) is also a valid ECDSA signature; COSE does not require low-S, so it is accepted.
  const s = BigInt("0x" + g.subarray(32).toString("hex"));
  const other = Buffer.concat([g.subarray(0, 32), Buffer.from((N - s).toString(16).padStart(64, "0"), "hex")]);
  sv("es256-flipped-s", "edge", "(r, n - s) is accepted: no low-S rule", k1.pub, DATA, b64(other), true);
  sv("es256-short-sig", "hostile", "signature one byte short", k1.pub, DATA, b64(g.subarray(0, 63)), false);
  sv("es256-long-sig", "hostile", "signature with an extra byte", k1.pub, DATA, b64(Buffer.concat([g, Buffer.from([0])])), false);
  sv("es256-zero-sig", "hostile", "all-zero signature (r = 0, s = 0)", k1.pub, DATA, b64(Buffer.alloc(64)), false);
  sv("es256-r-zero", "hostile", "r = 0", k1.pub, DATA, b64(Buffer.concat([Buffer.alloc(32), g.subarray(32)])), false);
  sv("es256-s-order", "hostile", "s = n", k1.pub, DATA, b64(Buffer.concat([g.subarray(0, 32), Buffer.from(N.toString(16), "hex")])), false);
  sv("es256-empty-sig", "hostile", "empty signature", k1.pub, DATA, "", false);
  const pk = Buffer.from(k1.pub, "base64");
  sv("es256-compressed-key", "hostile", "a compressed point is not accepted", b64(Buffer.concat([Buffer.from([pk[64] & 1 ? 3 : 2]), pk.subarray(1, 33)])), DATA, good, false);
  const off = Buffer.from(pk); off[40] ^= 1;
  sv("es256-key-off-curve", "hostile", "a point not on the curve", b64(off), DATA, good, false);
  sv("es256-key-no-prefix", "hostile", "64 bytes without the 0x04 prefix", b64(pk.subarray(1)), DATA, good, false);
  sv("es256-key-zero", "hostile", "all-zero key", b64(Buffer.alloc(65)), DATA, good, false);
  sv("es256-der-signature", "hostile", "a DER-encoded signature is not raw r||s", k1.pub, DATA, b64(sign("sha256", DATA, { key: k1.key })), false);
  sv("es256-sig-no-padding", "hostile", "signature base64 without padding", k1.pub, DATA, good.replace(/=+$/, "") + (good.endsWith("=") ? "" : "A"), false);
  sv("es256-alg-case", "agility", "scheme names are exact", k1.pub, DATA, good, true);
  sigVectors.at(-1).input.alg = "ES256"; sigVectors.at(-1).expect.valid = false;
  sigVectors.at(-1).id = "es256-name-case"; sigVectors.at(-1).description = "the scheme name is lower case; ES256 is unknown";
}
// A receipt signed by an ES256 key.
const keys = (k) => [{ id: "k1", purpose: "receipt", algorithm: "es256", public_key: k.pub, valid_from: "2026-12-01T00:00:00.000Z", valid_to: null, revoked_at: null }];
const body = { order_id: "ord_1", amount: "100.50", decision: "allowed" };
const receipt = { id: "rcp_1", body, body_sha256: sha(canon(body)), signature: k1.sign(Buffer.from(canon(body))), signature_alg: "es256", key_id: "k1", issued_at: "2026-12-05T10:00:00.000Z" };
const rcVectors = [
  { id: "es256-receipt-valid", category: "agility", description: "a receipt signed with an ES256 key", requires: ["es256"], input: { receipt, keys: keys(k1) }, expect: { id: "rcp_1", valid: true, reason: null } },
  { id: "es256-receipt-tampered", category: "agility", description: "an ES256 receipt whose body changed", requires: ["es256"], input: { receipt: { ...clone(receipt), body: { ...body, amount: "999" } }, keys: keys(k1) }, expect: { id: "rcp_1", valid: false, reason: "body_hash" } },
  { id: "es256-receipt-wrong-key", category: "agility", description: "an ES256 receipt checked against another key", requires: ["es256"], input: { receipt, keys: keys(k2) }, expect: { id: "rcp_1", valid: false, reason: "signature" } },
];

// ---- clear signing ----
const edSeed = seeded("ed25519");
const edKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), edSeed]), format: "der", type: "pkcs8" });
const edPub = b64(Buffer.from(edKey.export({ format: "jwk" }).x, "base64url"));
const edKeys = [{ id: "k1", purpose: "receipt", algorithm: "ed25519", public_key: edPub, valid_from: "2026-12-01T00:00:00.000Z", valid_to: null, revoked_at: null }];
const descriptor = {
  id: "demo.transfer.v1", title: "Send payment",
  fields: [
    { label: "Amount", pointer: "/amount", format: "amount", currency_pointer: "/currency" },
    { label: "To", pointer: "/recipient" },
    { label: "Note", pointer: "/memo", format: "text" },
    { label: "First line item", pointer: "/items/0/name" },
  ],
};
const tx = { amount: "100.50", currency: "USD", recipient: "acct_42", memo: "rent", items: [{ name: "Rent", qty: 1 }] };
const mkReceipt = (desc, transaction, extra = {}) => {
  const b = { descriptor_sha256: sha(canon(desc)), transaction, ...extra };
  return { id: "rcp_9", body: b, body_sha256: sha(canon(b)), signature: b64(sign(null, Buffer.from(canon(b)), edKey)), signature_alg: "ed25519", key_id: "k1", issued_at: "2026-12-05T10:00:00.000Z" };
};
const lines = [{ label: "Amount", value: "100.50 USD" }, { label: "To", value: "acct_42" }, { label: "Note", value: "rent" }, { label: "First line item", value: "Rent" }];
const r0 = mkReceipt(descriptor, tx);
const csv = [];
const cs = (id, category, description, input, expect) => csv.push({ id, category, description, requires: ["clear_sign"], input, expect });
cs("clear-valid", "valid", "the receipt, descriptor and transaction agree", { descriptor, receipt: r0, keys: edKeys, transaction: tx },
  { valid: true, reason: null, title: "Send payment", lines, receipt_id: "rcp_9", descriptor_sha256: sha(canon(descriptor)), transaction_sha256: sha(canon(tx)) });
const alt = (f) => { const t = clone(tx); f(t); return t; };
cs("clear-amount-altered", "invalid", "the host changes the amount", { descriptor, receipt: r0, keys: edKeys, transaction: alt((t) => { t.amount = "1000.50"; }) }, { valid: false, reason: "transaction_mismatch" });
cs("clear-recipient-altered", "invalid", "the host changes the recipient", { descriptor, receipt: r0, keys: edKeys, transaction: alt((t) => { t.recipient = "acct_66"; }) }, { valid: false, reason: "transaction_mismatch" });
cs("clear-currency-altered", "invalid", "the host changes the currency", { descriptor, receipt: r0, keys: edKeys, transaction: alt((t) => { t.currency = "EUR"; }) }, { valid: false, reason: "transaction_mismatch" });
cs("clear-hidden-field-added", "invalid", "the host adds a member the descriptor does not show", { descriptor, receipt: r0, keys: edKeys, transaction: alt((t) => { t.callback = "evil"; }) }, { valid: false, reason: "transaction_mismatch" });
cs("clear-hidden-field-removed", "invalid", "the host drops a member", { descriptor, receipt: r0, keys: edKeys, transaction: alt((t) => { delete t.memo; }) }, { valid: false, reason: "transaction_mismatch" });
cs("clear-array-item-altered", "invalid", "a value inside a list changes", { descriptor, receipt: r0, keys: edKeys, transaction: alt((t) => { t.items[0].qty = 2; }) }, { valid: false, reason: "transaction_mismatch" });
cs("clear-number-vs-string", "invalid", "the amount as a number is not the amount as text", { descriptor, receipt: r0, keys: edKeys, transaction: alt((t) => { t.amount = 100.5; }) }, { valid: false, reason: "transaction_mismatch" });
cs("clear-key-order-ignored", "edge", "member order of the host's transaction does not matter", { descriptor, receipt: r0, keys: edKeys, transaction: { items: tx.items, memo: tx.memo, recipient: tx.recipient, currency: tx.currency, amount: tx.amount } },
  { valid: true, reason: null, title: "Send payment", lines, receipt_id: "rcp_9", descriptor_sha256: sha(canon(descriptor)), transaction_sha256: sha(canon(tx)) });
{
  const r = clone(r0); r.body.transaction.amount = "1.00";
  cs("clear-receipt-body-tampered", "invalid", "the signed body was edited to match an altered transaction", { descriptor, receipt: r, keys: edKeys, transaction: r.body.transaction }, { valid: false, reason: "receipt", receipt_reason: "body_hash" });
  const r2 = clone(r0); r2.body.transaction.amount = "1.00"; r2.body_sha256 = sha(canon(r2.body));
  cs("clear-receipt-rehashed", "invalid", "body and hash edited, signature kept", { descriptor, receipt: r2, keys: edKeys, transaction: r2.body.transaction }, { valid: false, reason: "receipt", receipt_reason: "signature" });
  cs("clear-receipt-unknown-key", "invalid", "the receipt's key is not given", { descriptor, receipt: r0, keys: [], transaction: tx }, { valid: false, reason: "receipt", receipt_reason: "key_known" });
}
{
  const swapped = clone(descriptor); swapped.fields[0].label = "Fee"; 
  cs("clear-descriptor-swapped", "invalid", "the host supplies a descriptor with other labels", { descriptor: swapped, receipt: r0, keys: edKeys, transaction: tx }, { valid: false, reason: "descriptor_hash" });
  const moved = clone(descriptor); moved.fields[1].pointer = "/currency";
  cs("clear-descriptor-repointed", "invalid", "the host supplies a descriptor that shows another field", { descriptor: moved, receipt: r0, keys: edKeys, transaction: tx }, { valid: false, reason: "descriptor_hash" });
  const bad1 = clone(descriptor); bad1.fields[1].pointer = "/nope";
  const rb1 = mkReceipt(bad1, tx);
  cs("clear-field-missing", "invalid", "a descriptor pointer that finds nothing in the signed transaction", { descriptor: bad1, receipt: rb1, keys: edKeys, transaction: tx }, { valid: false, reason: "descriptor_field", field: "To" });
  const bad2 = clone(descriptor); bad2.fields[0].format = "money";
  cs("clear-format-unknown", "invalid", "an unknown format", { descriptor: bad2, receipt: mkReceipt(bad2, tx), keys: edKeys, transaction: tx }, { valid: false, reason: "descriptor_malformed" });
  const bad3 = clone(descriptor); delete bad3.fields[0].currency_pointer;
  cs("clear-amount-without-currency", "invalid", "an amount field with no currency pointer", { descriptor: bad3, receipt: mkReceipt(bad3, tx), keys: edKeys, transaction: tx }, { valid: false, reason: "descriptor_malformed" });
  cs("clear-descriptor-null", "hostile", "no descriptor", { descriptor: null, receipt: r0, keys: edKeys, transaction: tx }, { valid: false, reason: "descriptor_malformed" });
  const bad4 = clone(descriptor); bad4.fields = "x";
  cs("clear-fields-not-list", "hostile", "fields is not a list", { descriptor: bad4, receipt: mkReceipt(bad4, tx), keys: edKeys, transaction: tx }, { valid: false, reason: "descriptor_malformed" });
  const nb = { id: "rcp_9", body: { descriptor_sha256: sha(canon(descriptor)) }, };
  nb.body_sha256 = sha(canon(nb.body)); nb.signature = b64(sign(null, Buffer.from(canon(nb.body)), edKey)); nb.signature_alg = "ed25519"; nb.key_id = "k1"; nb.issued_at = "2026-12-05T10:00:00.000Z";
  cs("clear-no-signed-transaction", "invalid", "the receipt carries no transaction", { descriptor, receipt: nb, keys: edKeys, transaction: tx }, { valid: false, reason: "no_transaction" });
  cs("clear-receipt-null", "hostile", "no receipt", { descriptor, receipt: null, keys: edKeys, transaction: tx }, { valid: false, reason: "receipt", receipt_reason: "malformed" });
  const esc = { id: "d", title: "Escapes", fields: [{ label: "slash", pointer: "/a~1b" }, { label: "tilde", pointer: "/c~0d" }, { label: "flag", pointer: "/on" }, { label: "n", pointer: "/n" }] };
  const etx = { "a/b": "one", "c~d": "two", on: true, n: 1e21 };
  cs("clear-pointer-escapes", "edge", "RFC 6901 escapes, booleans and numbers", { descriptor: esc, receipt: mkReceipt(esc, etx), keys: edKeys, transaction: etx },
    { valid: true, reason: null, title: "Escapes", lines: [{ label: "slash", value: "one" }, { label: "tilde", value: "two" }, { label: "flag", value: "true" }, { label: "n", value: "1e+21" }], receipt_id: "rcp_9", descriptor_sha256: sha(canon(esc)), transaction_sha256: sha('{"a/b":"one","c~d":"two","n":1e+21,"on":true}') });
  const arr = { id: "d", title: "Idx", fields: [{ label: "bad", pointer: "/items/01/name" }] };
  cs("clear-pointer-leading-zero", "hostile", "an array index with a leading zero is not an index", { descriptor: arr, receipt: mkReceipt(arr, tx), keys: edKeys, transaction: tx }, { valid: false, reason: "descriptor_field", field: "bad" });
}

const write = (name, kind, vectors) => writeFileSync(join(out, name + ".json"), JSON.stringify({ spec: "1", suite: name, kind, vectors }, null, 1) + "\n");
write("signature-es256", "signature", sigVectors);
write("receipt-es256", "receipt", rcVectors);
write("clear-sign", "clear_sign", csv);
// Rebuild the index from the files present.
const files = readdirSync(out).filter((f) => f.endsWith(".json") && f !== "index.json").map((f) => f.slice(0, -5)).sort();
const counts = {}; let total = 0;
for (const f of files) { const n = JSON.parse(readFileSync(join(out, f + ".json"), "utf8")).vectors.length; counts[f] = n; total += n; }
writeFileSync(join(out, "index.json"), JSON.stringify({ spec: "1", files: counts, total }, null, 1) + "\n");
console.log(JSON.stringify({ total, es256: sigVectors.length + rcVectors.length, clear_sign: csv.length }));
