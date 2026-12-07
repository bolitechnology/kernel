// SPDX-License-Identifier: MIT OR Apache-2.0
// Stateful-key safety: what a signer's own account of its state means for a one-time or
// limited-use key, and when the key must be given up.
//
// A hash-based key with state is broken by signing twice at one index. The ledger refuses a
// second reservation, but it sees only what it is told: a signer restored from a backup has
// forgotten what it signed. So the signer reports its state (the next index it would use and a
// counter that only goes up, signed with its attestation key), and the ledger compares that
// with its own records. Any disagreement that could hide a reuse means the state is lost. The
// rule then is: fall back, never reuse. Every index left is closed for good, and requests go to
// the key's stateless fallback (a scheme with no state to lose) if one was registered.
//
// Pure: no clock, no I/O. Checking the report's signature is the caller's job.

import { canonicalJson } from "../../common/canonical.ts";

export const STATE_REPORT_FORMAT = "boli-state-report-v1";

export interface StateReport {
  format: typeof STATE_REPORT_FORMAT;
  key_id: string;
  /** The lowest index the signer has not signed with. */
  next_index: number;
  /** The signer's counter: it never goes down, and goes up with every signature. */
  counter: number;
  /** The signer's clock, for the record only. */
  at: string;
  attested_by: string;
  attestation: string;
}
/** The bytes the signer's attestation key signs. */
export const stateReportText = (r: Omit<StateReport, "attestation">): string => canonicalJson(r);

/** What the ledger knows of a key when a report arrives. */
export interface LedgerView {
  uses: number;
  /** Indices with a use recorded. */
  used: number[];
  /** Indices reserved for a request and not yet recorded as used. */
  reserved: number[];
  /** The highest counter accepted from the signer so far. */
  counter: number;
  /** The last report accepted, if any. */
  last_report: { next_index: number; counter: number } | null;
}

export type LossReason = "counter_rollback" | "index_rollback" | "index_ahead";
export type ReportFinding = { status: "consistent" } | { status: "state_lost"; reason: LossReason } | { status: "malformed" };

const whole = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;

/**
 * Compares a signer's report with the ledger's records.
 *   counter_rollback  the counter is below one the signer already showed: the signer was restored from an older state.
 *   index_rollback    the signer would sign next at an index the ledger has a use for, or below its own last report.
 *   index_ahead       the signer has signed at an index the ledger never reserved: a signature exists that nothing governed.
 * A signer ahead of the ledger only by indices that are reserved (signed, use not yet recorded) is consistent.
 */
export function judgeStateReport(view: LedgerView, report: Pick<StateReport, "next_index" | "counter">): ReportFinding {
  if (!view || !report || !whole(report.next_index) || !whole(report.counter) || !whole(view.uses) || !whole(view.counter) || !Array.isArray(view.used) || !Array.isArray(view.reserved)
    || !view.used.every(whole) || !view.reserved.every(whole) || report.next_index > view.uses) return { status: "malformed" };
  const lost = (reason: LossReason): ReportFinding => ({ status: "state_lost", reason });
  if (report.counter < view.counter || (view.last_report !== null && report.counter < view.last_report.counter)) return lost("counter_rollback");
  const afterUsed = view.used.length === 0 ? 0 : Math.max(...view.used) + 1;
  if (report.next_index < afterUsed || (view.last_report !== null && report.next_index < view.last_report.next_index)) return lost("index_rollback");
  const known = new Set([...view.used, ...view.reserved]);
  for (let i = 0; i < report.next_index; i++) if (!known.has(i)) return lost("index_ahead");
  return { status: "consistent" };
}

/** A stateless scheme held in reserve for a stateful key. */
export interface FallbackKey { scheme: string; public_key: string }

export type StateEvent =
  | { kind: "report"; report: StateReport; finding: ReportFinding }
  | { kind: "state_lost"; reason: LossReason | "declared"; closed_from: number | null }
  | { kind: "fallback_use"; request_sha256: string; signature_sha256: string; scheme: string };

/** True once any event says the state was lost. Nothing undoes it. */
export const stateLost = (events: readonly StateEvent[]): boolean => events.some((e) => e.kind === "state_lost");
