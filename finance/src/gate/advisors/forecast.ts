// SPDX-License-Identifier: MIT OR Apache-2.0
// ForecastAdvisor: forecasts the principal next payment amount with Chronos-3 and escalates when the amount lies outside the [lo, hi] band.
// Only chronos-3-* model ids are accepted. No older Chronos version, no fallback.
import type { Advice, Advisor, AdvisorContext, AdvisorInstruction, HistoryEntry, Signal } from "./types.ts";

export interface ForecastRequest { model: string; history: number[]; horizon: number; quantiles: number[]; frequency_seconds: number }
export interface ForecastResponse { point: number[]; quantile_levels: number[]; quantiles: number[][] }
export interface ForecastClient { forecast(req: ForecastRequest): Promise<ForecastResponse> }
export interface ForecastOptions { model?: string; lo?: number; hi?: number; min_history?: number; horizon?: number }

export const CHRONOS3 = /^chronos-3-[a-z0-9][a-z0-9-]*$/;
const finite = (x: unknown): x is number => typeof x === "number" && Number.isFinite(x);

/** Band edges for step 0. Layout assumed from the OpenAPI schema: quantiles[level][step]; quantiles[step][level] is accepted when the shape says so. TODO: confirm against a live response. */
export function bandAt(res: ForecastResponse, lo: number, hi: number, horizon: number): { lo: number; hi: number; point: number } {
  const { quantile_levels: lv, quantiles: q, point } = res;
  if (!Array.isArray(lv) || !Array.isArray(q) || !Array.isArray(point) || !finite(point[0])) throw new Error("forecast response malformed");
  const at = (x: number) => lv.findIndex((l) => finite(l) && Math.abs(l - x) < 1e-9);
  const il = at(lo), ih = at(hi);
  if (il < 0 || ih < 0) throw new Error("forecast response lacks the requested quantiles");
  const levelMajor = q.length === lv.length && q.every((r) => Array.isArray(r) && r.length === horizon);
  const stepMajor = q.length === horizon && q.every((r) => Array.isArray(r) && r.length === lv.length);
  const get = (level: number): unknown => levelMajor ? q[level]?.[0] : stepMajor ? q[0]?.[level] : undefined;
  const a = get(il), b = get(ih);
  if (!finite(a) || !finite(b) || a > b) throw new Error("forecast response malformed");
  return { lo: a, hi: b, point: point[0] };
}

export class ForecastAdvisor implements Advisor {
  readonly id = "forecast";
  private readonly model: string; private readonly lo: number; private readonly hi: number; private readonly minHistory: number; private readonly horizon: number;
  private readonly client: ForecastClient;
  constructor(client: ForecastClient, o: ForecastOptions = {}) {
    this.client = client;
    this.model = o.model ?? "chronos-3-small"; this.lo = o.lo ?? 0.05; this.hi = o.hi ?? 0.95; this.minHistory = o.min_history ?? 8; this.horizon = o.horizon ?? 1;
    if (!CHRONOS3.test(this.model)) throw new Error("only chronos-3-* models are allowed, got " + this.model);
    if (!(this.lo > 0 && this.lo < this.hi && this.hi < 1)) throw new Error("band must satisfy 0 < lo < hi < 1");
  }
  async advise(i: AdvisorInstruction, h: readonly HistoryEntry[], _ctx?: AdvisorContext): Promise<Advice> {
    if (h.length < this.minHistory) return { signals: [{ kind: "forecast_insufficient_history", score: 0, reason: "Only " + h.length + " earlier payments; the forecast needs " + this.minHistory + "." }], effect: "none" };
    const series = h.map((e) => Number(e.amount));
    const gaps = series.slice(1).map((_, k) => (h[k + 1]!.at - h[k]!.at) / 1000).filter((g) => g > 0).sort((a, b) => a - b);
    const freq = Math.max(1, Math.round(gaps[gaps.length >> 1] ?? 86400));
    const res = await this.client.forecast({ model: this.model, history: series, horizon: this.horizon, quantiles: [this.lo, 0.5, this.hi], frequency_seconds: freq });
    const band = bandAt(res, this.lo, this.hi, this.horizon);
    const amount = Number(i.amount);
    const width = Math.max(band.hi - band.lo, 1e-9 * Math.max(1, Math.abs(band.hi)));
    const dist = amount > band.hi ? amount - band.hi : amount < band.lo ? band.lo - amount : 0;
    const sig: Signal = dist > 0
      ? { kind: "forecast_out_of_band", score: Math.min(1, 0.5 + 0.5 * Math.min(1, dist / width)), calibrated: false, reason: "Amount " + i.amount + " is " + (amount > band.hi ? "above" : "below") + " the forecast band [" + band.lo.toPrecision(6) + ", " + band.hi.toPrecision(6) + "] (" + this.model + ")." }
      : { kind: "forecast_in_band", score: 0, calibrated: false, reason: "Amount is inside the forecast band." };
    return { signals: [sig], effect: dist > 0 ? "escalate" : "none" };
  }
}
