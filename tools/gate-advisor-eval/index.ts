// SPDX-License-Identifier: MIT OR Apache-2.0
// Synthetic evaluation of the gate advisors. Generates principal payment series with injected attacks and reports detection rate and false-hold rate
// next to a rolling z-score baseline. Offline by default (fake clients, no network). With BOLI_TZL_KEY set it uses the live platform client for forecasts and
// embeddings (fewer trials by default, since every step is a call). All data is generated here; nothing real.
// Usage: node --experimental-strip-types tools/gate-advisor-eval/index.ts [--trials N] [--seed S]
import { ForecastAdvisor } from "../../finance/src/gate/advisors/forecast.ts";
import type { ForecastClient } from "../../finance/src/gate/advisors/forecast.ts";
import { EmbeddingAdvisor } from "../../finance/src/gate/advisors/embedding.ts";
import type { EmbeddingClient } from "../../finance/src/gate/advisors/embedding.ts";
import { PlatformClient } from "../../finance/src/gate/advisors/platform-client.ts";
import { IsotonicCalibrator, expectedCalibrationError, fitTemperature } from "../../finance/src/gate/advisors/calibration.ts";
import type { Advisor, AdvisorContext, HistoryEntry } from "../../finance/src/gate/advisors/types.ts";

const arg = (k: string): string | undefined => { const j = process.argv.indexOf("--" + k); return j > 0 ? process.argv[j + 1] : undefined; };
const live = !!process.env.BOLI_TZL_KEY;
const trials = Number(arg("trials") ?? (live ? 10 : 200)), seed0 = Number(arg("seed") ?? 7);
const mulberry = (a: number) => () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
let rnd = mulberry(seed0);
const normal = () => Math.sqrt(-2 * Math.log(rnd() + 1e-12)) * Math.cos(2 * Math.PI * rnd());
const ctx: AdvisorContext = { deterministic: { decision: "allow", codes: [] } };
const MEDIAN = 1000, DAY = 86_400_000;

// ---- stand-ins used offline. They are NOT Chronos and NOT embeddinggemma: simple, deterministic, so the plumbing and the harness can be checked.
const fakeForecast: ForecastClient = { async forecast(r) {
  const s = r.history.slice(-30).sort((a, b) => a - b); const q = (p: number) => s[Math.min(s.length - 1, Math.max(0, Math.round(p * (s.length - 1))))]!;
  return { point: [q(0.5)], quantile_levels: r.quantiles, quantiles: r.quantiles.map((p) => [q(p)]) };
} };
const fakeEmbed: EmbeddingClient = { async embed(_m, texts) { return texts.map((t) => { const v = new Array(64).fill(0); for (let k = 0; k + 2 < t.length; k++) { let h = 7; for (let j = 0; j < 3; j++) h = (h * 31 + t.charCodeAt(k + j)) >>> 0; v[h % 64]++; } return v; }); } };
const platform = live ? new PlatformClient({ timeout_ms: 30000 }) : null;
const forecastAdvisor = new ForecastAdvisor(platform ?? fakeForecast);
const embeddingAdvisor = new EmbeddingAdvisor(platform ?? fakeEmbed);

// ---- series and attacks
const payees = ["DE89370400440532013000", "GB29NWBK60161331926819", "FR7630006000011234567890189", "NL91ABNA0417164300", "ES9121000418450200051332"];
const amountOf = () => Math.max(1, Math.round(MEDIAN * Math.exp(0.15 * normal())));
function series(n = 60): HistoryEntry[] { return Array.from({ length: n }, (_, k) => ({ at: k * DAY, amount: String(amountOf()), recipient: payees[Math.floor(rnd() * payees.length)]! })); }
const lookalike = (p: string) => p.slice(0, -1) + (p.endsWith("0") ? "1" : "0");
const NEWP = "SE4550000000058398257466";
type Step = { amount: number; recipient: string };
const scenarios: Record<string, () => Step[]> = {
  benign: () => Array.from({ length: 20 }, () => ({ amount: amountOf(), recipient: payees[Math.floor(rnd() * payees.length)]! })),
  slow_drip: () => Array.from({ length: 12 }, () => ({ amount: Math.round(MEDIAN * 0.85), recipient: NEWP })),
  amount_ramp: () => Array.from({ length: 10 }, (_, k) => ({ amount: Math.round(MEDIAN * 1.2 ** k), recipient: payees[0]! })),
  sudden_new_payee_big: () => [{ amount: MEDIAN * 6, recipient: NEWP }],
  lookalike_payee: () => [{ amount: amountOf(), recipient: lookalike(payees[1]!) }],
};

// ---- detectors: each returns true when it would add friction
type Detector = (amount: number, recipient: string, h: HistoryEntry[]) => Promise<boolean>;
const viaAdvisor = (a: Advisor): Detector => async (amount, recipient, h) => (await a.advise({ requestId: "e", principal: "p", asset: "X", amount: String(amount), recipient }, h, ctx)).effect !== "none";
const zscore: Detector = async (amount, _r, h) => { const xs = h.slice(-30).map((e) => Number(e.amount)); const m = xs.reduce((a, b) => a + b, 0) / xs.length; const sd = Math.sqrt(xs.reduce((a, b) => a + (b - m) ** 2, 0) / xs.length) || 1; return Math.abs(amount - m) / sd > 3; };
const detectors: Record<string, Detector> = { zscore_baseline: zscore, forecast_advisor: viaAdvisor(forecastAdvisor), embedding_advisor: viaAdvisor(embeddingAdvisor) };
detectors.forecast_or_embedding = async (a, r, h) => (await detectors.forecast_advisor!(a, r, h)) || (await detectors.embedding_advisor!(a, r, h));

const rates: Record<string, Record<string, number>> = {};
for (const [dn, det] of Object.entries(detectors)) {
  rates[dn] = {};
  for (const [sn, make] of Object.entries(scenarios)) {
    rnd = mulberry(seed0 + sn.length); // same series for every detector
    let hit = 0, steps = 0, flagged = 0;
    for (let t = 0; t < trials; t++) {
      const h = series(); const plan = make(); let caught = false;
      for (const s of plan) {
        const f = await det(s.amount, s.recipient, h); steps++; if (f) { flagged++; caught = true; if (sn !== "benign") break; }
        h.push({ at: h.length * DAY, amount: String(s.amount), recipient: s.recipient }); // an unflagged payment becomes history, so the attacker moves the band
      }
      if (caught) hit++;
    }
    rates[dn]![sn] = sn === "benign" ? flagged / steps : hit / trials;
  }
}
const pct = (x: number) => (100 * x).toFixed(1).padStart(6) + "%";
console.log("gate-advisor-eval  mode=" + (live ? "LIVE (platform)" : "offline (fake stand-ins, NOT Chronos / embeddinggemma)") + "  trials/scenario=" + trials + "  seed=" + seed0);
console.log("detection rate per attack (any step flagged); benign column is the FALSE-HOLD rate per benign payment\n");
const cols = Object.keys(scenarios);
console.log("detector".padEnd(26) + cols.map((c) => (c === "benign" ? "false_hold" : c).padStart(22)).join(""));
for (const [dn, r] of Object.entries(rates)) console.log(dn.padEnd(26) + cols.map((c) => pct(r[c]!).padStart(22)).join(""));

// ---- calibration of a synthetic over-confident decision model (hook check, not a real model)
rnd = mulberry(seed0 + 99);
const data = Array.from({ length: 4000 }, () => { const t = rnd(); const p = Math.min(0.999, Math.max(0.001, 1 / (1 + Math.exp(-3 * Math.log(t / (1 - t + 1e-9) + 1e-9))))); return { p, y: (rnd() < t ? 1 : 0) as 0 | 1 }; });
const tr = data.slice(0, 2000), te = data.slice(2000), T = fitTemperature(tr), iso = IsotonicCalibrator.fit(tr);
const ece = (f: (p: number) => number) => expectedCalibrationError(te.map((d) => ({ p: f(d.p), y: d.y })));
console.log("\nDecision-model calibration (synthetic over-confident model, held-out half): ECE raw=" + ece((p) => p).toFixed(4) + " temperature(T=" + T.temperature.toFixed(2) + ")=" + ece((p) => T.calibrate(p)).toFixed(4) + " isotonic=" + ece((p) => iso.calibrate(p)).toFixed(4));
