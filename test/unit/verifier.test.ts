// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { auditEntryHash, type AuditRow } from "../../src/pure/audit-chain.ts";
import { canonicalJson, sha256Hex } from "../../common/canonical.ts";
import { verifyEvidenceBundle, type EvidenceBundle } from "../../src/verifier/index.ts";

function bundle(): EvidenceBundle {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
  const body = { order_id: "ord_1", amount: "100", decision: "allowed" };
  const canonical = canonicalJson(body);
  const receipt = {
    id: "rcp_1", body, body_sha256: sha256Hex(canonical), signature: sign(null, Buffer.from(canonical, "utf8"), privateKey).toString("base64"),
    signature_alg: "ed25519", key_id: "key_1", issued_at: "2026-12-05T10:00:00.000Z",
  };
  const audit: AuditRow[] = [];
  let previous: string | null = null;
  for (let seq = 1; seq <= 3; seq++) {
    const content = { mode: "sandbox" as const, actor: { id: "agent_1" }, action: seq === 1 ? "receipt.issued" : "payment.decided", target_type: seq === 1 ? "receipt" : "order", target_id: seq === 1 ? "rcp_1" : "ord_1", request_id: null, detail: seq === 1 ? { receipt_id: "rcp_1", body_sha256: sha256Hex(canonical) } : { seq }, previous_hash: previous, at: `2026-12-05T10:00:0${seq}.000Z` };
    const entry_hash = auditEntryHash(content);
    audit.push({ ...content, seq, entry_hash, hash_alg: "sha-256" });
    previous = entry_hash;
  }
  return { keys: [{ id: "key_1", purpose: "receipt", algorithm: "ed25519", public_key: raw, valid_from: "2026-12-01T00:00:00.000Z", valid_to: null, revoked_at: null }], receipts: [receipt], audit };
}

test("a good bundle verifies offline", () => {
  const v = verifyEvidenceBundle(bundle());
  assert.equal(v.valid, true);
  assert.deepEqual(v.receipts, [{ id: "rcp_1", valid: true, reason: null }]);
});

test("a tampered receipt body fails", () => {
  const b = bundle();
  b.receipts[0]!.body = { ...b.receipts[0]!.body, amount: "999999" };
  const v = verifyEvidenceBundle(b);
  assert.equal(v.valid, false);
  assert.equal(v.receipts[0]!.reason, "body_hash");
});

test("a receipt signed by another key fails", () => {
  const b = bundle();
  const other = bundle();
  b.keys[0]!.public_key = other.keys[0]!.public_key;
  assert.equal(verifyEvidenceBundle(b).receipts[0]!.reason, "signature");
});

test("a tampered audit entry fails and names the entry", () => {
  const b = bundle();
  b.audit[1]!.detail = { seq: 99 };
  const v = verifyEvidenceBundle(b);
  assert.equal(v.valid, false);
  assert.deepEqual(v.audit, { ok: false, entries: 1, first_bad_seq: 2, reason: "hash_mismatch" });
});

test("a removed audit entry fails", () => {
  const b = bundle();
  b.audit.splice(1, 1);
  const v = verifyEvidenceBundle(b);
  assert.equal(v.valid, false);
  assert.equal(v.audit.ok, false);
});
