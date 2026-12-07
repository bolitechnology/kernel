// SPDX-License-Identifier: MIT OR Apache-2.0
// The offline check of an algorithm-swap drill report. The report is the body of a signed receipt of the
// log that was switched, issued under the new scheme. With the bundle of the log and the renewed evidence
// records at hand, the check also confirms what the report says about them. No database, no network.

import { verifyEvidenceBundle, verifyReceiptOffline, type EvidenceBundle, type EvidenceKey, type EvidenceReceipt } from "./index.ts";
import { verifyEvidenceRecord, type EvidenceRecord } from "./evidence-record.ts";

export const DRILL_FORMAT = "boli-swap-drill-v1";

export interface SwapDrillReport {
  kind: "swap_drill";
  format: typeof DRILL_FORMAT;
  log_id: string;
  scheme_before: string;
  scheme_after: string;
  key_before: string;
  key_after: string;
  /** Each key hand-over of the drill, in order. More than one when the committed successor was not the target scheme. */
  hand_overs: { from_key: string; to_key: string; to_scheme: string }[];
  started_at: string;
  finished_at: string;
  /** Measured inside the service from the first step to the last check, before the report is signed and the transaction commits. */
  elapsed_ms: number;
  steps: { archive_ms: number; hand_over_ms: number; renew_ms: number; verify_ms: number };
  counts: { receipts: number; audit_entries: number; anchors: number; delegations: number; records_renewed: number; objects_covered: number };
  /** Every evidence record of the log after renewal: its links, the root and scheme of its last archive timestamp. */
  records: { id: string; links: number; head: string; head_alg: string; valid: boolean }[];
  checks: { bundle_before: boolean; bundle_after: boolean; records_valid: boolean; probe_receipt_alg: string; delegations_kept: boolean };
  verifier: { valid: boolean };
  test_mode: true;
}

export interface DrillCheck { name: string; ok: boolean }
export interface DrillVerdict { valid: boolean; reason: string | null; checks: DrillCheck[] }

export interface DrillEvidence {
  /** The bundle of the log, fetched after the drill. */
  bundle?: EvidenceBundle;
  /** The renewed records by id. */
  records?: Record<string, EvidenceRecord>;
}

/** Checks a drill report: its signature and scheme, that it is consistent, and, when given, the bundle and records it speaks of. Never throws. */
export function verifySwapDrill(receipt: EvidenceReceipt, keys: EvidenceKey[], evidence: DrillEvidence = {}): DrillVerdict {
  const checks: DrillCheck[] = [];
  const check = (name: string, ok: boolean) => { checks.push({ name, ok }); return ok; };
  try {
    const b = receipt?.body as unknown as SwapDrillReport;
    if (!check("report_format", b !== null && typeof b === "object" && b.kind === "swap_drill" && b.format === DRILL_FORMAT && Array.isArray(b.hand_overs) && Array.isArray(b.records)
      && b.counts !== null && typeof b.counts === "object" && b.checks !== null && typeof b.checks === "object")) return { valid: false, reason: "malformed", checks };
    check("receipt_signature", verifyReceiptOffline(receipt, keys).valid);
    check("signed_under_new_scheme", receipt.signature_alg === b.scheme_after && receipt.key_id === b.key_after && b.scheme_after !== b.scheme_before);
    const signer = keys.find((k) => k.id === b.key_after), old = keys.find((k) => k.id === b.key_before);
    check("keys_match_schemes", signer?.algorithm === b.scheme_after && old?.algorithm === b.scheme_before);
    check("hand_overs_connect", b.hand_overs.length > 0 && b.hand_overs[0]!.from_key === b.key_before && b.hand_overs.at(-1)!.to_key === b.key_after && b.hand_overs.at(-1)!.to_scheme === b.scheme_after
      && b.hand_overs.every((h, i) => i === 0 || h.from_key === b.hand_overs[i - 1]!.to_key));
    check("reported_checks_passed", b.verifier?.valid === true && b.checks.bundle_before === true && b.checks.bundle_after === true && b.checks.records_valid === true && b.checks.delegations_kept === true
      && b.checks.probe_receipt_alg === b.scheme_after && b.records.every((r) => r.valid === true && r.head_alg === b.scheme_after));
    check("times_and_counts", Date.parse(b.finished_at) >= Date.parse(b.started_at) && Number.isFinite(b.elapsed_ms) && b.elapsed_ms >= 0 && b.counts.records_renewed === b.records.length && b.records.length > 0);
    if (evidence.bundle) {
      const bundle = evidence.bundle;
      check("bundle_verifies", verifyEvidenceBundle(bundle).valid);
      check("bundle_holds_report", bundle.receipts.some((r) => r.id === receipt.id && r.signature === receipt.signature));
      check("bundle_counts", bundle.receipts.length > b.counts.receipts && bundle.audit.length >= b.counts.audit_entries);
      const rotations = bundle.rotations ?? [];
      check("bundle_hand_overs", b.hand_overs.every((h) => rotations.some((r) => r.old_key_id === h.from_key && r.new_key.id === h.to_key && r.new_key.algorithm === h.to_scheme)));
      check("old_receipts_kept", bundle.receipts.filter((r) => r.key_id === b.key_before).every((r) => r.signature_alg === b.scheme_before));
    }
    if (evidence.records) {
      for (const r of b.records) {
        const rec = evidence.records[r.id];
        const v = rec ? verifyEvidenceRecord(rec, evidence.bundle ? { keys: evidence.bundle.keys } : {}) : null;
        const last = rec?.chains.at(-1)?.timestamps.at(-1);
        check(`record_${r.id}`, v !== null && v.valid && v.links.length === r.links && last?.root === r.head
          && last.attestations.some((a) => a.type === "signature" && a.key_id === b.key_after && a.alg === b.scheme_after));
      }
    }
    const bad = checks.find((c) => !c.ok);
    return { valid: !bad, reason: bad ? bad.name : null, checks };
  } catch {
    return { valid: false, reason: "malformed", checks };
  }
}
