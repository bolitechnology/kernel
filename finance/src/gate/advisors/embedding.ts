// SPDX-License-Identifier: MIT OR Apache-2.0
// EmbeddingAdvisor: compares the payee identifier with the principal known payees. Not identical to a known payee but very near one => hold (look-alike).
// Only the recipient identifier (and a payee name, when the gate parsed one) is embedded. Memo and other free text are never sent.
import type { Advice, Advisor, AdvisorContext, AdvisorInstruction, HistoryEntry } from "./types.ts";

export interface EmbeddingClient { embed(model: string, texts: string[]): Promise<number[][]> }
export interface EmbeddingOptions { model?: string; near?: number; max_known?: number }

export function cosine(a: readonly number[], b: readonly number[]): number {
  let d = 0, x = 0, y = 0;
  for (let k = 0; k < a.length; k++) { d += a[k]! * b[k]!; x += a[k]! * a[k]!; y += b[k]! * b[k]!; }
  return x > 0 && y > 0 ? d / Math.sqrt(x * y) : 0;
}
const label = (r: string, n?: string) => n ? n + " " + r : r;

export class EmbeddingAdvisor implements Advisor {
  readonly id = "embedding";
  private readonly model: string; private readonly near: number; private readonly maxKnown: number;
  private readonly client: EmbeddingClient;
  constructor(client: EmbeddingClient, o: EmbeddingOptions = {}) { this.client = client; this.model = o.model ?? "embeddinggemma-2"; this.near = o.near ?? 0.9; this.maxKnown = o.max_known ?? 100; }
  async advise(i: AdvisorInstruction, h: readonly HistoryEntry[], _ctx?: AdvisorContext): Promise<Advice> {
    if (h.some((e) => e.recipient === i.recipient)) return { signals: [{ kind: "payee_known", score: 0, reason: "The payee appears in the history." }], effect: "none" };
    const known = new Map<string, string>();
    for (const e of h) known.set(e.recipient, label(e.recipient, e.payee_name));
    const labels = [...known.values()].slice(-this.maxKnown);
    if (!labels.length) return { signals: [{ kind: "no_payee_history", score: 0, reason: "No known payees to compare with." }], effect: "none" };
    const vecs = await this.client.embed(this.model, [label(i.recipient, i.payee_name), ...labels]);
    if (!Array.isArray(vecs) || vecs.length !== labels.length + 1) throw new Error("embedding response has the wrong count");
    const dim = vecs[0]?.length;
    if (!dim || vecs.some((v) => !Array.isArray(v) || v.length !== dim || v.some((x) => !Number.isFinite(x)))) throw new Error("embedding response malformed");
    let best = -1;
    for (let k = 1; k < vecs.length; k++) best = Math.max(best, cosine(vecs[0]!, vecs[k]!));
    const score = Math.max(0, Math.min(1, best));
    if (score >= this.near) return { signals: [{ kind: "lookalike_payee", score, calibrated: false, reason: "The payee is not a known payee but is very close to one (similarity " + score.toFixed(3) + ")." }], effect: "hold" };
    return { signals: [{ kind: "novel_payee", score: 1 - score, calibrated: false, reason: "The payee is far from every known payee (best similarity " + score.toFixed(3) + ")." }], effect: "none" };
  }
}
