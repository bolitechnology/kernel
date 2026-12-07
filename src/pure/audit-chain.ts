// SPDX-License-Identifier: MIT OR Apache-2.0
// The audit hash chain. Each entry's hash covers its content and the hash of the entry before
// it in the same mode, so an edit or a removal in the middle shows.

import { canonicalJson, sha256Hex } from "../../common/canonical.ts";

export const AUDIT_HASH_ALG = "sha-256";

export interface AuditContent {
  mode: "sandbox" | "live";
  actor: unknown;
  action: string;
  target_type: string | null;
  target_id: string | null;
  request_id: string | null;
  detail: unknown;
  previous_hash: string | null;
  /** ISO 8601 with milliseconds, UTC. */
  at: string;
}

export interface AuditRow extends AuditContent {
  seq: number;
  entry_hash: string;
  hash_alg: string;
}

/** The hash of one entry over its canonical form. */
export function auditEntryHash(entry: AuditContent, hashAlg: string = AUDIT_HASH_ALG): string {
  if (hashAlg !== AUDIT_HASH_ALG) throw new Error(`unsupported audit hash algorithm ${hashAlg}`);
  return sha256Hex(
    canonicalJson({
      mode: entry.mode,
      actor: entry.actor,
      action: entry.action,
      target_type: entry.target_type,
      target_id: entry.target_id,
      request_id: entry.request_id,
      detail: entry.detail ?? null,
      previous_hash: entry.previous_hash,
      at: entry.at,
    }),
  );
}

export type ChainVerdict =
  | { ok: true; entries: number; head: string | null }
  | { ok: false; entries: number; first_bad_seq: number; reason: "hash_mismatch" | "link_mismatch" | "unknown_hash_alg" | "malformed" };

/**
 * Walks entries of one mode in ascending seq and reports the first that does not fit.
 * `previousHead` is the hash the first entry given must link to: null at the start of the chain.
 */
export function verifyAuditChain(entries: AuditRow[], previousHead: string | null = null): ChainVerdict {
  let head = previousHead;
  let count = 0;
  let lastSeq = Number.NEGATIVE_INFINITY;
  for (const e of entries) {
    // `seq` is a position label and is not in the entry hash (the links are what bind order), so it is checked on its own: whole and strictly increasing.
    if (!Number.isSafeInteger(e.seq) || e.seq <= lastSeq) return { ok: false, entries: count, first_bad_seq: e.seq, reason: "link_mismatch" };
    lastSeq = e.seq;
    if (e.hash_alg !== AUDIT_HASH_ALG) return { ok: false, entries: count, first_bad_seq: e.seq, reason: "unknown_hash_alg" };
    if (e.previous_hash !== head) return { ok: false, entries: count, first_bad_seq: e.seq, reason: "link_mismatch" };
    if (auditEntryHash(e, e.hash_alg) !== e.entry_hash) return { ok: false, entries: count, first_bad_seq: e.seq, reason: "hash_mismatch" };
    head = e.entry_hash;
    count++;
  }
  return { ok: true, entries: count, head };
}
