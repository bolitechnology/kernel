// SPDX-License-Identifier: MIT OR Apache-2.0
// Evidence checks in TypeScript for the signature schemes and proofs the vendored WebAssembly core
// does not know yet: ML-DSA-87, the SLH-DSA SHA2-256 sets, the hybrids built from them, and a
// checkpoint signed by a log's checkpoint key. The rules are the core's rules (same order, same
// reason codes); test/unit/verifier-extended.test.ts runs every receipt, rotation, bundle and
// export conformance vector through this file and requires the core's answers. Evidence that
// uses only schemes the core knows never comes here (see ./index.ts).
//
// The core's source is not in this repository, so these schemes could not be added to it here.
// Until the core carries them, the WebAssembly module alone (the Verify page and the trusted
// view) reports such evidence as invalid; the SDK and the service verify it with this file.

import { verifyTimestampToken } from "../evidence/tsa.ts";
import { verifyAuditChain } from "../pure/audit-chain.ts";
import { canonicalJson, sha256Hex } from "../../common/canonical.ts";
import type {
  CheckpointFinding, EvidenceBundle, EvidenceExport, EvidenceKey, EvidenceReceipt, EvidenceRotation, EvidenceVerdict, ExportVerdict, ExportVerifyOptions, ReceiptFinding, RotationFinding,
} from "./index.ts";

/** True when `signature` verifies over `data` under the key for the scheme. Never throws. */
export type SignatureCheck = (alg: string, publicKey: string, data: Uint8Array, signature: string) => boolean;

const commitment = (key: Pick<EvidenceKey, "algorithm" | "public_key">) => sha256Hex(canonicalJson({ algorithm: key.algorithm, public_key: key.public_key }));
const within = (key: EvidenceKey, at: number) => Date.parse(key.valid_from) <= at && (key.valid_to === null || at < Date.parse(key.valid_to));

export function receipt(r: EvidenceReceipt, keys: EvidenceKey[], sig: SignatureCheck): ReceiptFinding {
  const fail = (reason: string): ReceiptFinding => ({ id: r.id, valid: false, reason });
  const canonical = canonicalJson(r.body);
  if (sha256Hex(canonical) !== r.body_sha256) return fail("body_hash");
  const key = keys.find((k) => k.id === r.key_id);
  if (!key) return fail("key_known");
  if (key.purpose !== "receipt") return fail("key_purpose");
  const at = Date.parse(r.issued_at);
  if (Number.isNaN(at)) return fail("issued_at");
  if (!within(key, at)) return fail("key_valid_at_issue");
  if (key.revoked_at !== null) return fail("key_not_revoked");
  if (r.signature_alg !== key.algorithm) return fail("algorithm");
  if (!sig(key.algorithm, key.public_key, Buffer.from(canonical, "utf8"), r.signature)) return fail("signature");
  return { id: r.id, valid: true, reason: null };
}

export function rotation(r: EvidenceRotation, keys: EvidenceKey[], sig: SignatureCheck): RotationFinding {
  const base = { old_key_id: r.old_key_id, new_key_id: r.new_key.id };
  const old = keys.find((k) => k.id === r.old_key_id);
  if (!old) return { ...base, valid: false, reason: "old_key_known" };
  if (!old.next_key_commitment) return { ...base, valid: false, reason: "no_commitment" };
  if (commitment(r.new_key) !== old.next_key_commitment) return { ...base, valid: false, reason: "commitment_mismatch" };
  if (r.signature_alg !== old.algorithm) return { ...base, valid: false, reason: "algorithm" };
  const bytes = Buffer.from(canonicalJson({ old_key_id: old.id, new_key_id: r.new_key.id, new_key_commitment: commitment(r.new_key), at: r.at }), "utf8");
  if (!sig(old.algorithm, old.public_key, bytes, r.signature)) return { ...base, valid: false, reason: "signature" };
  return { ...base, valid: true, reason: null };
}

export function bundle(b: EvidenceBundle, sig: SignatureCheck): EvidenceVerdict {
  // As in the core, a receipt that cannot be read (or keys that are not a list) is that receipt's failure, not the bundle's.
  const receipts = b.receipts.map((r): ReceiptFinding => { try { return receipt(r, b.keys, sig); } catch { return { id: String((r as { id?: unknown } | null)?.id ?? ""), valid: false, reason: "malformed" }; } });
  // With the chain from its first entry, every receipt must be the one the log recorded, and none may be missing.
  if ((b.audit_previous_head ?? null) === null) {
    const recorded = new Map<string, unknown>();
    for (const e of b.audit) if (e.action === "receipt.issued") recorded.set(String(e.target_id), (e.detail as { body_sha256?: unknown } | null)?.body_sha256);
    receipts.forEach((f, i) => {
      const r = b.receipts[i]!;
      if (f.valid && recorded.get(r.id) !== r.body_sha256) receipts[i] = { id: r.id, valid: false, reason: "not_in_audit_log" };
    });
    const present = new Set(b.receipts.map((r) => r.id));
    for (const id of recorded.keys()) if (!present.has(id)) receipts.push({ id, valid: false, reason: "receipt_missing" });
  }
  const rotations = (b.rotations ?? []).map((r) => rotation(r, b.keys, sig));
  const audit = verifyAuditChain(b.audit, b.audit_previous_head ?? null);
  return { valid: audit.ok && receipts.every((r) => r.valid) && rotations.every((r) => r.valid), receipts, rotations, audit };
}

export function exported(e: EvidenceExport, options: ExportVerifyOptions, sig: SignatureCheck): ExportVerdict {
  const fail = (reason: string): ExportVerdict => ({ valid: false, reason, bundle: null });
  const m = e.manifest;
  // Version 2 is current; version 1 is frozen and still read. They differ in the identifier only.
  if (m.format !== "evidence-export/2" && m.format !== "boli-evidence-v1") return fail("format");
  if (sha256Hex(canonicalJson(e.bundle)) !== m.bundle_sha256) return fail("bundle_hash");
  if (m.receipts !== e.bundle.receipts.length || m.audit_entries !== e.bundle.audit.length) return fail("counts");
  if ((e.bundle.audit.at(-1)?.entry_hash ?? null) !== m.audit_head) return fail("audit_head");
  const key = e.bundle.keys.find((k) => k.id === e.key_id);
  if (!key) return fail("key_known");
  const at = Date.parse(m.created_at);
  if (Number.isNaN(at)) return fail("created_at");
  if (!within(key, at) || key.revoked_at !== null) return fail("key_valid_at_export");
  if (e.signature_alg !== key.algorithm || !sig(key.algorithm, key.public_key, Buffer.from(canonicalJson(m), "utf8"), e.signature)) return fail("manifest_signature");
  const timestamps: NonNullable<ExportVerdict["timestamps"]> = [];
  const checkpoints: CheckpointFinding[] = [];
  const extras = () => ({ ...(timestamps.length ? { timestamps } : {}), ...(checkpoints.length ? { checkpoints } : {}) });
  for (const a of m.anchors) {
    const head = a.entries === 0 ? null : (e.bundle.audit[a.entries - 1]?.entry_hash ?? undefined);
    if (head === undefined || head !== a.head_hash) return fail("anchor_head");
    if (!a.proof) continue;
    const canonical = a.checkpoint_at === undefined ? null : canonicalJson({ log_id: m.log_id, entries: a.entries, head_hash: a.head_hash, at: a.checkpoint_at });
    if (canonical === null || sha256Hex(canonical) !== a.checkpoint_sha256) return fail("anchor_checkpoint");
    if (a.proof.type === "rfc3161") {
      const t = verifyTimestampToken(Buffer.from(a.proof.token, "base64"), a.checkpoint_sha256, { trustedCertificates: options.tsaCertificates });
      timestamps.push({ ...t, reference: a.reference });
      if (!t.valid) return { valid: false, reason: "anchor_timestamp", bundle: null, ...extras() };
    } else if (a.proof.type === "signature") {
      const p = a.proof;
      const k = e.bundle.keys.find((x) => x.id === p.key_id);
      const when = Date.parse(a.checkpoint_at!);
      const reason = !k ? "key_known" : k.purpose !== "checkpoint" ? "key_purpose" : Number.isNaN(when) || !within(k, when) ? "key_valid_at_checkpoint" : k.revoked_at !== null ? "key_not_revoked"
        : p.signature_alg !== k.algorithm ? "algorithm" : !sig(k.algorithm, k.public_key, Buffer.from(canonical, "utf8"), p.signature) ? "signature" : null;
      checkpoints.push({ reference: a.reference, key_id: String(p.key_id), signature_alg: String(p.signature_alg), entries: a.entries, valid: reason === null, reason });
      if (reason !== null) return { valid: false, reason: "anchor_signature", bundle: null, ...extras() };
    } else {
      return fail("malformed"); // a proof of a kind this verifier does not know, as the core answers
    }
  }
  const verdict = bundle(e.bundle, sig);
  return { valid: verdict.valid, reason: verdict.valid ? null : "bundle", bundle: verdict, ...extras() };
}
