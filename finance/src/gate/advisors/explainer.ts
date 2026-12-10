// SPDX-License-Identifier: MIT OR Apache-2.0
// ExplainerAdvisor: a language model writes a short human-readable reason why a hold was raised. It can only add text and, at most, escalate.
// Input is the gate-parsed facts and fixed reason codes, never requester text. Output must be strict JSON {explanation, effect: none|escalate}
// and anything else is rejected. Not critical: if it is down, the payment is judged on the other checks and the failure is recorded.
import { buildFacts } from "./facts.ts";
import type { DecisionFacts } from "./facts.ts";
import { cleanText } from "./guard.ts";
import type { Advice, Advisor, AdvisorContext, AdvisorInstruction, HistoryEntry } from "./types.ts";

export interface ExplainerInput { codes: string[]; facts: DecisionFacts }
export interface ExplainerClient { explain(model: string, input: ExplainerInput): Promise<unknown> }
export interface ExplainerOptions { model?: string }

/** Strict schema check of the model output. Throws on anything but exactly {explanation: string, effect: "none"|"escalate"}. */
export function parseExplanation(raw: unknown): { explanation: string; effect: "none" | "escalate" } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("explainer output malformed");
  const r = raw as Record<string, unknown>;
  const keys = Object.keys(r);
  if (keys.length !== 2 || !keys.includes("explanation") || !keys.includes("effect")) throw new Error("explainer output malformed");
  if (r.effect !== "none" && r.effect !== "escalate") throw new Error("explainer output malformed");
  if (typeof r.explanation !== "string") throw new Error("explainer output malformed");
  const text = cleanText(r.explanation, 400);
  if (!text || /https?:|www\.|[<>`]/i.test(text)) throw new Error("explainer output malformed");
  return { explanation: text, effect: r.effect };
}

export class ExplainerAdvisor implements Advisor {
  readonly id = "explainer";
  readonly critical = false;
  private readonly model: string;
  private readonly client: ExplainerClient;
  constructor(client: ExplainerClient, o: ExplainerOptions = {}) { this.client = client; this.model = o.model ?? "qwen4-35b-a3b"; }
  async advise(i: AdvisorInstruction, h: readonly HistoryEntry[], ctx: AdvisorContext): Promise<Advice> {
    if (ctx.deterministic.decision !== "hold") return { signals: [], effect: "none" };
    const out = parseExplanation(await this.client.explain(this.model, { codes: [...ctx.deterministic.codes], facts: buildFacts(i, h, ctx) }));
    return { signals: [{ kind: "explanation", score: 0, reason: out.explanation }], effect: out.effect };
  }
}
