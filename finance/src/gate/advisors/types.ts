// SPDX-License-Identifier: MIT OR Apache-2.0
// Advisor contract. Hard invariant: an advisor can only ADD FRICTION. The types below have no way to say allow,
// to lift a refusal, to release a hold, or to name a payee or an amount. guard.ts enforces the same at run time.

/** none: no opinion. hold: the payment must be held. escalate: held with a longer delay. There is no value that means allow. */
export type AdvisorEffect = "none" | "hold" | "escalate";

export interface Signal {
  readonly kind: string;
  /** 0..1. Not a probability unless `calibrated` is true. */
  readonly score: number;
  readonly calibrated?: boolean;
  readonly reason: string;
}

export interface Advice { readonly signals: readonly Signal[]; readonly effect: AdvisorEffect }

/** Read-only projection of the instruction, built by the gate from fields it parsed itself. No free text from the requester. */
export interface AdvisorInstruction { readonly requestId: string; readonly principal: string; readonly asset: string; /** Base units. */ readonly amount: string; readonly recipient: string; readonly payee_name?: string }

/** One earlier payment of the same principal and asset that the gate allowed or released. */
export interface HistoryEntry { readonly at: number; /** Base units. */ readonly amount: string; readonly recipient: string; readonly payee_name?: string }
export interface StoredHistory extends HistoryEntry { readonly principal: string; readonly asset: string }

/** Reason codes the gate itself raised. Fixed vocabulary, so nothing a requester wrote reaches an advisor through them. */
export type HoldCode = "new_beneficiary" | "lookalike_beneficiary" | "amount_over_hold_threshold" | "window_cap";
export interface AdvisorContext { readonly deterministic: { readonly decision: "allow" | "hold"; readonly codes: readonly HoldCode[] } }

export interface Advisor {
  readonly id: string;
  /** Default true. A critical advisor that fails above the value tier makes the gate hold. A non-critical one (explanations) is only recorded. */
  readonly critical?: boolean;
  advise(instruction: AdvisorInstruction, history: readonly HistoryEntry[], context: AdvisorContext): Promise<Advice> | Advice;
}

export type AdvisorStatus = "ok" | "error" | "timeout" | "malformed";
export interface AdvisorRun { readonly id: string; readonly status: AdvisorStatus; readonly critical: boolean; readonly advice: Advice }

export interface AdvisorConfig {
  advisors: Advisor[];
  /** Default 2000. */
  timeout_ms?: number;
  /** Base units. Instructions at or above this need a working advisor, otherwise they are held. One value, or one per asset (an asset not listed uses "0"). Default "0": everything. */
  fail_closed_at_or_above?: string | Record<string, string>;
  /** Hold delay multiplier when an advisor escalates. At least 1. Default 2. */
  escalate_delay_factor?: number;
  /** Earlier payments from before this gate started. */
  history?: StoredHistory[];
}
