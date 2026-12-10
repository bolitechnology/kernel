// SPDX-License-Identifier: MIT OR Apache-2.0
// Calibration hook for decision-model probabilities. Placeholders: fit them on real labelled outcomes before relying on the numbers.
export interface Calibrator { readonly id: string; calibrate(p: number): number }
export const identityCalibrator: Calibrator = { id: "identity", calibrate: (p) => p };
const clip = (p: number) => Math.min(1 - 1e-6, Math.max(1e-6, p));
const logit = (p: number) => Math.log(clip(p) / (1 - clip(p)));
const sigmoid = (z: number) => 1 / (1 + Math.exp(-z));

export class TemperatureCalibrator implements Calibrator {
  readonly id: string;
  readonly temperature: number;
  constructor(temperature: number) { this.temperature = temperature; if (!(temperature > 0) || !Number.isFinite(temperature)) throw new Error("temperature must be positive"); this.id = "temperature-" + temperature.toFixed(3); }
  calibrate(p: number): number { return sigmoid(logit(p) / this.temperature); }
}
export interface Pred { p: number; y: 0 | 1 }
/** Grid search of the temperature that minimises log loss. */
export function fitTemperature(data: Pred[]): TemperatureCalibrator {
  let bestT = 1, best = Infinity;
  for (let t = 0.25; t <= 8; t += 0.05) {
    const c = new TemperatureCalibrator(t);
    const nll = data.reduce((s, d) => { const q = clip(c.calibrate(d.p)); return s - (d.y ? Math.log(q) : Math.log(1 - q)); }, 0);
    if (nll < best) { best = nll; bestT = t; }
  }
  return new TemperatureCalibrator(bestT);
}
/** Isotonic regression (pool adjacent violators), applied by linear interpolation. */
export class IsotonicCalibrator implements Calibrator {
  readonly id = "isotonic";
  private readonly xs: number[]; private readonly ys: number[];
  constructor(xs: number[], ys: number[]) { this.xs = xs; this.ys = ys; }
  static fit(data: Pred[]): IsotonicCalibrator {
    const s = [...data].sort((a, b) => a.p - b.p);
    const blocks = s.map((d) => ({ x: d.p, sum: d.y as number, n: 1 }));
    const out: typeof blocks = [];
    for (const b of blocks) { out.push(b); while (out.length > 1 && out[out.length - 2]!.sum / out[out.length - 2]!.n > out[out.length - 1]!.sum / out[out.length - 1]!.n) { const t = out.pop()!, u = out.pop()!; out.push({ x: u.x, sum: u.sum + t.sum, n: u.n + t.n }); } }
    return new IsotonicCalibrator(out.map((b) => b.x), out.map((b) => b.sum / b.n));
  }
  calibrate(p: number): number {
    const { xs, ys } = this;
    if (!xs.length) return p;
    if (p <= xs[0]!) return ys[0]!;
    for (let k = 1; k < xs.length; k++) if (p <= xs[k]!) { const f = (p - xs[k - 1]!) / (xs[k]! - xs[k - 1]! || 1); return ys[k - 1]! + f * (ys[k]! - ys[k - 1]!); }
    return ys[ys.length - 1]!;
  }
}
/** Expected calibration error with equal-width bins. */
export function expectedCalibrationError(data: Pred[], bins = 10): number {
  if (!data.length) return 0;
  let e = 0;
  for (let b = 0; b < bins; b++) {
    const m = data.filter((d) => Math.min(bins - 1, Math.floor(d.p * bins)) === b);
    if (m.length) e += (m.length / data.length) * Math.abs(m.reduce((s, d) => s + d.p, 0) / m.length - m.reduce((s, d) => s + d.y, 0) / m.length);
  }
  return e;
}
