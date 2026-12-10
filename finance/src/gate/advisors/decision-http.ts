// SPDX-License-Identifier: MIT OR Apache-2.0
// HttpDecisionClient: talks to a local decision service (decision-serve, LiquidAI/d1-3B) over HTTP. POST {base}/decide.
// It only ever sends gate-parsed facts (DecisionFacts) and fixed question text. The answer is advice: DecisionAdvisor
// still validates it, and the gate uses it for friction only (hold or escalate), never to release a payment.
import type { DecisionClient, DecisionQuestion, DecisionRequest } from "./decision.ts";
import { NONE_OF_THESE } from "./decision.ts";

export const DEFAULT_DECISION_URL = "http://127.0.0.1:8099";
const DEFAULT_TIMEOUT_MS = 5000;

/** Score levels shown to the model for severity; the service returns the expected level, which is scaled to 0..1 here. */
export const SEVERITY_LEVELS = ["none", "low", "moderate", "high", "critical"] as const;

export interface HttpDecisionOptions {
  /** Base URL of the service. Default http://127.0.0.1:8099. */
  url?: string;
  /** fetch implementation; tests pass a fake. Default globalThis.fetch. */
  fetch?: typeof fetch;
  timeoutMs?: number;
  /** Question text per id. Fixed text only: never put requester-written text here. */
  texts?: Partial<Record<DecisionQuestion["id"], string>>;
}

const TEXTS: Record<DecisionQuestion["id"], string> = {
  needs_review: "Given these payment facts, should a human review this payment before it is released?",
  tactic: "Which fraud tactic do these payment facts most resemble?",
  severity: "How severe is the risk in these payment facts?",
};

interface WireQuestion { id: string; type: "choice" | "noul" | "score"; text: string; options?: string[] }
interface WireAnswer { id?: unknown; probabilities?: unknown; score?: unknown }

function toWire(q: DecisionQuestion, texts: Record<string, string>): WireQuestion {
  if (q.kind === "yes_no") return { id: q.id, type: "noul", text: texts[q.id]! };
  if (q.kind === "choice") return { id: q.id, type: "choice", text: texts[q.id]!, options: q.options.filter((o) => o !== NONE_OF_THESE) };
  return { id: q.id, type: "score", text: texts[q.id]!, options: [...SEVERITY_LEVELS] };
}

export class HttpDecisionClient implements DecisionClient {
  private readonly base: string; private readonly f: typeof fetch; private readonly timeoutMs: number; private readonly texts: Record<string, string>;
  constructor(o: HttpDecisionOptions = {}) {
    this.base = (o.url ?? DEFAULT_DECISION_URL).replace(/\/+$/, "");
    const f = o.fetch ?? globalThis.fetch;
    if (typeof f !== "function") throw new Error("no fetch available");
    this.f = f; this.timeoutMs = o.timeoutMs ?? DEFAULT_TIMEOUT_MS; this.texts = { ...TEXTS, ...(o.texts ?? {}) };
  }

  async decide(req: DecisionRequest): Promise<unknown> {
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), this.timeoutMs);
    let res: Response;
    try {
      res = await this.f(this.base + "/decide", { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ state: req.facts, questions: req.questions.map((q) => toWire(q, this.texts)) }), signal: ctl.signal });
    } catch { throw new Error("decision service unreachable"); } finally { clearTimeout(timer); }
    if (!res.ok) throw new Error("decision service returned " + res.status);
    let body: unknown;
    try { body = await res.json(); } catch { throw new Error("decision service answer malformed"); }
    return fromWire(body, req.questions);
  }
}

function fromWire(body: unknown, asked: DecisionQuestion[]): unknown {
  const list = body && typeof body === "object" ? (body as { answers?: unknown }).answers : undefined;
  if (!Array.isArray(list)) throw new Error("decision service answer malformed");
  const byId = new Map<string, WireAnswer>();
  for (const a of list as WireAnswer[]) if (a && typeof a.id === "string") byId.set(a.id, a);
  const probsFor = (id: DecisionQuestion["id"], options: string[]): Record<string, number> => {
    const p = byId.get(id)?.probabilities;
    if (!p || typeof p !== "object" || Array.isArray(p)) throw new Error("decision service answer malformed");
    const out: Record<string, number> = {};
    for (const o of options) { const v = (p as Record<string, unknown>)[o]; if (typeof v !== "number") throw new Error("decision service answer malformed"); out[o] = v; }
    return out;
  };
  const out: Record<string, unknown> = {};
  for (const q of asked) {
    if (q.kind === "yes_no") out.needs_review = probsFor("needs_review", ["yes", "no"]);
    else if (q.kind === "choice") out.tactic = probsFor("tactic", q.options);
    else { const s = byId.get("severity")?.score; out.severity = typeof s === "number" && Number.isFinite(s) ? Math.min(1, Math.max(0, s)) : null; }
  }
  return out;
}
