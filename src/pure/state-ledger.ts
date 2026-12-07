// SPDX-License-Identifier: MIT OR Apache-2.0
// The state rule for one-time and stateful keys (core spec 15), as pure functions over records. `checkState` is the
// whole ledger check and passes the shared conformance vectors (test/vectors/conformance/state-ledger.json); `applyRecord`
// is the same check one record at a time, for a service that appends. Neither can know about records it was not shown:
// what they prove is that every record seen is consistent, never that a signer did not sign elsewhere.

import { canonicalJson } from "../../common/canonical.ts";
import { verifySignature } from "../signer/schemes.ts";

export type StateStatus = "reserved" | "used" | "burned";
export interface StateRecord {
  key_id: string; index: number; request_sha256: string; status: StateStatus; counter: number; attested_by: string; attestation: string;
}
export interface StateKeyRule { id: string; uses: number; signer_key: string }
export interface AttesterKey { id: string; algorithm: string; public_key: string }
export type StateReason = "malformed" | "wrong_key" | "attester" | "attestation" | "index_out_of_range" | "rollback" | "use_after_burn" | "reuse" | "status_transition";
export interface StateVerdict { ok: boolean; records: number; first_bad: number | null; reason: StateReason | null }

export const ZERO_HASH = "0".repeat(64);
const HEX64 = /^[0-9a-f]{64}$/;

/** What the check keeps while it reads records. */
export interface StateProgress {
  /** index -> request hash and whether it was used */
  seen: Map<number, { hash: string; used: boolean }>;
  burnedFrom: number | null;
  counter: number;
}
export const emptyProgress = (): StateProgress => ({ seen: new Map(), burnedFrom: null, counter: 0 });

/** The text an attestation signs: the record without the attestation, in canonical form. */
export const attestationText = (r: Omit<StateRecord, "attestation">): string => canonicalJson(r);

/** Checks one record against what came before. Returns a reason, or null and updates `p`. */
export function applyRecord(key: StateKeyRule, keys: readonly AttesterKey[], p: StateProgress, r: unknown): StateReason | null {
  const o = r as Partial<StateRecord> | null;
  if (!o || typeof o !== "object" || Array.isArray(o)) return "malformed";
  const { key_id, index, status, counter, attested_by, attestation, request_sha256 } = o;
  if (typeof key_id !== "string" || !Number.isSafeInteger(index) || (index as number) < 0 || typeof status !== "string" || !Number.isSafeInteger(counter) || (counter as number) < 0 || typeof attested_by !== "string" || typeof attestation !== "string" || typeof request_sha256 !== "string" || !HEX64.test(request_sha256)) return "malformed";
  if (key_id !== key.id) return "wrong_key";
  if (status === "used" && attested_by !== key.signer_key) return "attester";
  const attester = keys.find((k) => k.id === attested_by);
  if (!attester) return "attester";
  const { attestation: _a, ...body } = o as StateRecord;
  if (!verifySignature(attester.algorithm, attester.public_key, Buffer.from(canonicalJson(body)), attestation)) return "attestation";
  const i = index as number;
  if (i >= key.uses) return "index_out_of_range";
  if ((counter as number) < p.counter) return "rollback";
  p.counter = counter as number;
  if (status === "burned") {
    if (request_sha256 !== ZERO_HASH) return "malformed";
    p.burnedFrom = p.burnedFrom === null ? i : Math.min(p.burnedFrom, i);
    return null;
  }
  if (status !== "reserved" && status !== "used") return "malformed";
  if (p.burnedFrom !== null && i >= p.burnedFrom) return "use_after_burn";
  const seen = p.seen.get(i);
  if (!seen) { if (status === "used") return "status_transition"; p.seen.set(i, { hash: request_sha256, used: false }); return null; }
  if (seen.hash !== request_sha256) return "reuse";
  if (seen.used) return "status_transition";
  if (status === "used") seen.used = true;
  return null;
}

export function checkState(key: unknown, records: unknown, keys: unknown): StateVerdict {
  const k = key as Partial<StateKeyRule> | null;
  if (!k || typeof k.id !== "string" || !Number.isSafeInteger(k.uses) || typeof k.signer_key !== "string" || !Array.isArray(records)) return { ok: false, records: 0, first_bad: 0, reason: "malformed" };
  const p = emptyProgress();
  for (let i = 0; i < records.length; i++) {
    const reason = applyRecord(k as StateKeyRule, Array.isArray(keys) ? (keys as AttesterKey[]) : [], p, records[i]);
    if (reason) return { ok: false, records: i, first_bad: i, reason };
  }
  return { ok: true, records: records.length, first_bad: null, reason: null };
}
