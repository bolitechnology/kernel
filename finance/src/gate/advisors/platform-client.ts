// SPDX-License-Identifier: MIT OR Apache-2.0
// Live client for the Tenzro platform (forecasts, embeddings, chat). The key is read from the environment variable BOLI_TZL_KEY at construction and
// is never logged, never put in an error message and never stored anywhere else. Tests inject a fake fetch; nothing here runs in the test suite.
// Uses POST /forecasts (not /time/forecasts), so there is no signed receipt id to store.
import type { ForecastClient, ForecastRequest, ForecastResponse } from "./forecast.ts";
import type { EmbeddingClient } from "./embedding.ts";
import type { ExplainerClient, ExplainerInput } from "./explainer.ts";

export interface PlatformOptions { base_url?: string; key?: string; fetch?: typeof fetch; timeout_ms?: number }

export class PlatformClient implements ForecastClient, EmbeddingClient, ExplainerClient {
  private readonly base: string; private readonly key: string; private readonly f: typeof fetch; private readonly timeout: number;
  constructor(o: PlatformOptions = {}) {
    const key = o.key ?? process.env.BOLI_TZL_KEY;
    if (!key) throw new Error("BOLI_TZL_KEY is not set");
    this.key = key; this.base = (o.base_url ?? "https://platform.tenzro.xyz/v1").replace(/\/$/, ""); this.f = o.fetch ?? fetch; this.timeout = o.timeout_ms ?? 15000;
  }
  private async post(path: string, body: unknown): Promise<any> {
    const res = await this.f(this.base + path, { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + this.key }, body: JSON.stringify(body), signal: AbortSignal.timeout(this.timeout) });
    if (!res.ok) throw new Error("platform " + path + " answered " + res.status);
    return res.json();
  }
  async forecast(req: ForecastRequest): Promise<ForecastResponse> {
    const r = await this.post("/forecasts", req);
    return { point: r.point, quantile_levels: r.quantile_levels, quantiles: r.quantiles };
  }
  async embed(model: string, texts: string[]): Promise<number[][]> {
    const r = await this.post("/embeddings", { model, input: texts });
    return r.data.map((d: { embedding: number[] }) => d.embedding);
  }
  async explain(model: string, input: ExplainerInput): Promise<unknown> {
    const r = await this.post("/chat/completions", { model, temperature: 0, max_tokens: 300, messages: [
      { role: "system", content: "You explain in one or two plain sentences why a payment was held, using only the JSON facts given. Reply with JSON only: {\"explanation\": string, \"effect\": \"none\" or \"escalate\"}. Never reply with anything else." },
      { role: "user", content: JSON.stringify(input) }] });
    return JSON.parse(r.choices[0].message.content);
  }
}
