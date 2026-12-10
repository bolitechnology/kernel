// SPDX-License-Identifier: MIT OR Apache-2.0
// DecisionAdvisor: a single-pass decision model answers typed questions. Every question carries a mandatory "none_of_these" option.
// The model sees gate-parsed facts only (facts.ts), never requester text. Options are normalised and de-duplicated before they are sent, so
// repeating an option cannot shift probability mass (option-splitting bias).
// TODO(decision-endpoint): no decision-modality model is served on the platform yet (checked /v1/models, 10 Dec 2026). The target is Nemotron 3.5 Decision 8B,
// to be served by the owner. Until then there is no live client: UnavailableDecisionClient fails, and the gate fails closed above the value tier.
import { buildFacts } from "./facts.ts";
import type { DecisionFacts } from "./facts.ts";
import { identityCalibrator } from "./calibration.ts";
import type { Calibrator } from "./calibration.ts";
import type { Advice, Advisor, AdvisorContext, AdvisorInstruction, HistoryEntry, Signal } from "./types.ts";

export const NONE_OF_THESE = "none_of_these";
export const TACTICS = ["slow_drip", "new_payee", "amount_ramp", "lookalike_payee", "other"] as const;
export type QuestionId = "needs_review" | "tactic" | "severity";
export type DecisionQuestion =
  | { id: "needs_review"; kind: "yes_no"; options: string[] }
  | { id: "tactic"; kind: "choice"; options: string[] }
  | { id: "severity"; kind: "score"; min: 0; max: 1; allow_none: true };
export interface DecisionRequest { model: string; facts: DecisionFacts; questions: DecisionQuestion[] }
/** What a decision client must return. Probabilities per option (keys within the options asked); severity null means none_of_these. */
export interface DecisionAnswers { needs_review: Record<string, number>; tactic: Record<string, number>; severity: number | null }
export interface DecisionClient { decide(req: DecisionRequest): Promise<unknown> }

export class UnavailableDecisionClient implements DecisionClient {
  async decide(): Promise<unknown> { throw new Error("no decision-modality model is served yet"); }
}

/** trim, lower-case, drop duplicates and any caller-supplied none_of_these, then append none_of_these once. */
export function normalizeOptions(opts: readonly string[]): string[] {
  const seen = new Set<string>();
  for (const o of opts) { const k = o.trim().toLowerCase(); if (k && k !== NONE_OF_THESE) seen.add(k); }
  return [...seen, NONE_OF_THESE];
}

function probs(raw: unknown, options: string[]): Record<string, number> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("answer malformed");
  const r = raw as Record<string, unknown>;
  let sum = 0;
  for (const [k, v] of Object.entries(r)) { if (!options.includes(k) || typeof v !== "number" || !Number.isFinite(v) || v < 0 || v > 1) throw new Error("answer malformed"); sum += v; }
  if (sum < 0.95 || sum > 1.05) throw new Error("answer malformed");
  return r as Record<string, number>;
}
export function parseAnswers(raw: unknown, yn: string[], tactics: string[]): DecisionAnswers {
  if (!raw || typeof raw !== "object") throw new Error("answers malformed");
  const r = raw as Record<string, unknown>;
  const sev = r.severity;
  if (sev !== null && (typeof sev !== "number" || !Number.isFinite(sev) || sev < 0 || sev > 1)) throw new Error("answer malformed");
  return { needs_review: probs(r.needs_review, yn), tactic: probs(r.tactic, tactics), severity: sev as number | null };
}

export interface DecisionOptions { model?: string; calibrator?: Calibrator; review_threshold?: number; escalate_severity?: number; tactics?: readonly string[] }

export class DecisionAdvisor implements Advisor {
  readonly id = "decision";
  private readonly model: string; private readonly cal: Calibrator; private readonly reviewAt: number; private readonly escalateAt: number; private readonly tactics: string[];
  private readonly client: DecisionClient;
  constructor(client: DecisionClient, o: DecisionOptions = {}) {
    this.client = client;
    // Placeholder id, to be replaced when the owner serves the model.
    this.model = o.model ?? "nemotron-3.5-decision-8b"; this.cal = o.calibrator ?? identityCalibrator; this.reviewAt = o.review_threshold ?? 0.5; this.escalateAt = o.escalate_severity ?? 0.8;
    this.tactics = normalizeOptions(o.tactics ?? TACTICS);
  }
  async advise(i: AdvisorInstruction, h: readonly HistoryEntry[], ctx: AdvisorContext): Promise<Advice> {
    const yn = normalizeOptions(["yes", "no"]);
    const questions: DecisionQuestion[] = [{ id: "needs_review", kind: "yes_no", options: yn }, { id: "tactic", kind: "choice", options: this.tactics }, { id: "severity", kind: "score", min: 0, max: 1, allow_none: true }];
    const a = parseAnswers(await this.client.decide({ model: this.model, facts: buildFacts(i, h, ctx), questions }), yn, this.tactics);
    const calibrated = this.cal.id !== identityCalibrator.id;
    const pYes = Math.min(1, Math.max(0, this.cal.calibrate(a.needs_review.yes ?? 0)));
    const signals: Signal[] = [{ kind: "needs_review", score: pYes, calibrated, reason: "The decision model puts the chance that this needs review at " + pYes.toFixed(3) + "." }];
    const top = Object.entries(a.tactic).filter(([k]) => k !== NONE_OF_THESE).sort((x, y) => y[1] - x[1])[0];
    if (top && top[1] >= (a.tactic[NONE_OF_THESE] ?? 0) && top[1] > 0) signals.push({ kind: "tactic_" + top[0], score: Math.min(1, top[1]), calibrated: false, reason: "Most likely tactic: " + top[0] + "." });
    if (a.severity !== null) signals.push({ kind: "severity", score: a.severity, calibrated: false, reason: "Severity " + a.severity.toFixed(2) + "." });
    const effect = a.severity !== null && a.severity >= this.escalateAt ? "escalate" : pYes >= this.reviewAt ? "hold" : "none";
    return { signals, effect };
  }
}

/** How much the yes-probability moves when the yes option is repeated k times in the options sent. 0 means invariant. */
export async function splittingBias(client: DecisionClient, facts: DecisionFacts, k = 3, normalise = false): Promise<number> {
  const ask = async (yes: string[]) => { const opts = normalise ? normalizeOptions(yes) : [...yes, NONE_OF_THESE]; const r = (await client.decide({ model: "probe", facts, questions: [{ id: "needs_review", kind: "yes_no", options: opts }] })) as { needs_review: Record<string, number> }; return r.needs_review; };
  const base = await ask(["yes", "no"]), split = await ask(["yes", ...Array(k - 1).fill("yes"), "no"]);
  return Math.abs(Object.entries(split).filter(([x]) => x === "yes").reduce((s, [, v]) => s + v, 0) - (base.yes ?? 0));
}
