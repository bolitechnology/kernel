// SPDX-License-Identifier: MIT OR Apache-2.0
// Facts handed to language and decision models: numbers, booleans and a fixed vocabulary only. Nothing the requester wrote as text.
import type { AdvisorContext, AdvisorInstruction, HistoryEntry, HoldCode } from "./types.ts";

export interface DecisionFacts {
  amount_ratio_to_median: number;
  payee_known: boolean;
  payee_seen_count: number;
  history_count: number;
  /** Mean of the last 3 amounts over the median of the rest; 1 when there is too little history. */
  trend_ratio: number;
  deterministic_codes: HoldCode[];
}
const num = (s: string): number => Number(s);
const median = (xs: number[]): number => { if (!xs.length) return 0; const s = [...xs].sort((a, b) => a - b), m = s.length >> 1; return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2; };
const cap = (x: number): number => Number.isFinite(x) ? Math.min(1000, Math.round(x * 1000) / 1000) : 1000;

export function buildFacts(i: AdvisorInstruction, h: readonly HistoryEntry[], ctx: AdvisorContext): DecisionFacts {
  const amounts = h.map((e) => num(e.amount)), med = median(amounts);
  const last = amounts.slice(-3), rest = amounts.slice(0, -3);
  const restMed = median(rest);
  return {
    amount_ratio_to_median: med > 0 ? cap(num(i.amount) / med) : 0,
    payee_known: h.some((e) => e.recipient === i.recipient),
    payee_seen_count: h.filter((e) => e.recipient === i.recipient).length,
    history_count: h.length,
    trend_ratio: rest.length >= 3 && restMed > 0 ? cap(last.reduce((t, x) => t + x, 0) / last.length / restMed) : 1,
    deterministic_codes: [...ctx.deterministic.codes],
  };
}
