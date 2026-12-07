// SPDX-License-Identifier: MIT OR Apache-2.0
// The offline verifier. It checks an evidence bundle (receipts, audit entries, the public keys
// that signed them and any key rotations) with no database, no network and no account. It
// imports only the canonical form, the audit hash chain, the scheme registry and node:crypto,
// so an auditor can run it alone.

import { readFileSync } from "node:fs";
import { loadSync } from "../../vendor/verifier-core/verifier.js";
import type { Verifier } from "../../vendor/verifier-core/verifier.js";
import { type AuditRow, type ChainVerdict } from "../pure/audit-chain.ts";
import { canonicalJson, sha256Hex } from "../../common/canonical.ts";
import type { AnchorProof } from "../evidence/anchor-types.ts";
import { type TimestampFinding } from "../evidence/tsa.ts";
import { verifySignature, VERIFIABLE_SCHEMES } from "../signer/schemes.ts";
import * as extended from "./extended.ts";

// The checks themselves run in the shared verifier core (WebAssembly, no imports, no network); this file keeps the
// types, the key commitment helpers the signing side needs, and the entry points the rest of the code calls.
let core: Verifier | undefined;
function engine(): Verifier {
  core ??= loadSync(readFileSync(new URL("../../vendor/verifier-core/verifier.wasm", import.meta.url)));
  return core;
}

export interface EvidenceKey {
  id: string;
  purpose: string;
  /** A scheme identifier from src/signer/schemes.ts. */
  algorithm: string;
  public_key: string;
  valid_from: string;
  valid_to: string | null;
  revoked_at: string | null;
  /** SHA-256 of the canonical form of the next key's algorithm and public key, fixed in advance. */
  next_key_commitment?: string | null;
}

export interface EvidenceReceipt {
  id: string;
  body: Record<string, unknown>;
  body_sha256: string;
  signature: string;
  signature_alg: string;
  key_id: string;
  issued_at: string;
}

/** A rotation: the current key vouches for the key whose commitment it published earlier. */
export interface EvidenceRotation {
  old_key_id: string;
  new_key: EvidenceKey;
  at: string;
  signature: string;
  signature_alg: string;
}

export interface EvidenceBundle {
  keys: EvidenceKey[];
  receipts: EvidenceReceipt[];
  /** Audit entries of one mode in ascending seq. */
  audit: AuditRow[];
  /** The hash the first audit entry must link to: null at the start of the chain. */
  audit_previous_head?: string | null;
  rotations?: EvidenceRotation[];
}

export interface ReceiptFinding { id: string; valid: boolean; reason: string | null }
export interface RotationFinding { old_key_id: string; new_key_id: string; valid: boolean; reason: string | null }
export interface EvidenceVerdict {
  valid: boolean;
  receipts: ReceiptFinding[];
  rotations: RotationFinding[];
  audit: ChainVerdict;
}

/** The commitment a key publishes for its successor. */
export function keyCommitment(key: Pick<EvidenceKey, "algorithm" | "public_key">): string {
  return sha256Hex(canonicalJson({ algorithm: key.algorithm, public_key: key.public_key }));
}

/** The bytes the old key signs to hand over to the new one. */
export function rotationBytes(oldKeyId: string, newKey: EvidenceKey, at: string): Uint8Array {
  return Buffer.from(canonicalJson({ old_key_id: oldKeyId, new_key_id: newKey.id, new_key_commitment: keyCommitment(newKey), at }), "utf8");
}

/** Checks that the old key's signature hands over to the new key, whose commitment the old key carried. Throws on input that is not a rotation. */
export function verifyRotation(rotation: EvidenceRotation, keys: EvidenceKey[]): RotationFinding {
  if (keysBeyondCore(keys) || beyondCore(rotation?.new_key?.algorithm)) return extended.rotation(rotation, keys, checkSignature);
  const out = engine().run<{ error?: string } & RotationFinding>("rotation", { rotation, keys });
  if (out.error) throw new Error(out.error);
  return out;
}

/** What an export says about itself, and what the exporting key signed. */
/** The export manifest format written today. */
export const EXPORT_FORMAT = "evidence-export/2";
/** The frozen identifier of version 1. Read only: exports issued under it stay verifiable; nothing new is written with it. */
export const EXPORT_FORMAT_LEGACY_V1 = "boli-evidence-v1";

export interface ExportManifest {
  format: typeof EXPORT_FORMAT | typeof EXPORT_FORMAT_LEGACY_V1;
  created_at: string;
  log_id: string;
  receipts: number;
  audit_entries: number;
  audit_head: string | null;
  key_ids: string[];
  bundle_sha256: string;
  anchors: { anchor_id: string; checkpoint_sha256: string; reference: string; independent: boolean; checkpoint_at?: string; proof?: AnchorProof; entries: number; head_hash: string | null }[];
}

export interface EvidenceExport {
  manifest: ExportManifest;
  signature: string;
  signature_alg: string;
  key_id: string;
  bundle: EvidenceBundle;
}

export interface ExportVerdict {
  valid: boolean;
  reason: string | null;
  bundle: EvidenceVerdict | null;
  /** One finding per time-stamp token in the manifest; absent when there are none. */
  timestamps?: (TimestampFinding & { reference: string })[];
  /** One finding per checkpoint signed by a checkpoint key; absent when there are none. */
  checkpoints?: CheckpointFinding[];
}

/** What a signed checkpoint showed: the key, its scheme, how many entries of the chain it covers. */
export interface CheckpointFinding { reference: string; key_id: string; signature_alg: string; entries: number; valid: boolean; reason: string | null }

export interface ExportVerifyOptions {
  /** PEM text of the time-stamp authority roots to trust. Without them a token's signature and imprint are checked but `trusted` stays false. */
  tsaCertificates?: string[];
}

const MALFORMED_CHAIN: ChainVerdict = { ok: false, entries: 0, first_bad_seq: 0, reason: "malformed" };

/** Schemes the vendored core verifies. Evidence under any other registered scheme is checked by ./extended.ts. */
export const CORE_SCHEMES: readonly string[] = ["ed25519", "es256", "ml-dsa-65", "slh-dsa-sha2-128s", "xmss-sha2-10-256", "wots-plus-sha2-256", "ed25519+ml-dsa-65", "ed25519+xmss-sha2-10-256",
  "ml-dsa-87", "slh-dsa-sha2-256s", "ed25519+ml-dsa-87", "ed25519+ml-dsa-65+slh-dsa-sha2-128s", "ed25519+ml-dsa-87+slh-dsa-sha2-256s"];
const beyondCore = (alg: unknown): boolean => typeof alg === "string" && !CORE_SCHEMES.includes(alg) && (VERIFIABLE_SCHEMES as readonly string[]).includes(alg);
const keysBeyondCore = (keys: unknown): boolean => Array.isArray(keys) && keys.some((k) => beyondCore((k as { algorithm?: unknown } | null)?.algorithm));
const bundleBeyondCore = (b: EvidenceBundle | null | undefined): boolean => keysBeyondCore(b?.keys) || (Array.isArray(b?.rotations) && b.rotations.some((r) => beyondCore(r?.new_key?.algorithm)));
/** One signature under any registered scheme: the core for the schemes it knows, the library otherwise. */
export const checkSignature: extended.SignatureCheck = (alg, publicKey, data, signature) => {
  if (!CORE_SCHEMES.includes(alg)) return verifySignature(alg, publicKey, data, signature);
  try { return engine().run<{ valid?: boolean }>("signature", { alg, public_key: publicKey, data: Buffer.from(data).toString("base64"), signature }).valid === true; } catch { return false; }
};

/** Checks one receipt against the keys. Never throws: input that is not a receipt, or not keys, is invalid. */
export function verifyReceiptOffline(receipt: EvidenceReceipt, keys: EvidenceKey[]): ReceiptFinding {
  try {
    if (keysBeyondCore(keys)) return extended.receipt(receipt, keys, checkSignature);
    const out = engine().run<ReceiptFinding & { error?: string }>("receipt", { receipt, keys });
    if (!out.error) return out;
  } catch { /* fall through */ }
  return { id: String((receipt as { id?: unknown } | null)?.id ?? ""), valid: false, reason: "malformed" };
}

/** Checks a bundle: every receipt, every key rotation and the audit chain. Never throws. */
export function verifyEvidenceBundle(bundle: EvidenceBundle): EvidenceVerdict {
  try {
    if (bundleBeyondCore(bundle)) return extended.bundle(bundle, checkSignature);
    const out = engine().run<EvidenceVerdict & { error?: string }>("bundle", { bundle });
    if (!out.error) return out;
  } catch { /* fall through */ }
  return { valid: false, receipts: [], rotations: [], audit: MALFORMED_CHAIN };
}

/** Checks an export: the manifest, its signature, the anchors and the bundle. Never throws. */
export function verifyEvidenceExport(e: EvidenceExport, options: ExportVerifyOptions = {}): ExportVerdict {
  try {
    if (bundleBeyondCore(e?.bundle)) return extended.exported(e, options, checkSignature);
    const out = engine().run<ExportVerdict & { error?: string }>("export", { export: e, tsa_certificates: options.tsaCertificates ?? [] });
    if (!out.error) return out;
  } catch { /* fall through */ }
  return { valid: false, reason: "malformed", bundle: null };
}
