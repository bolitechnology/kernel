// SPDX-License-Identifier: MIT OR Apache-2.0
// Run-time guard for advisor output. Anything that is not exactly {signals, effect} with effect in none|hold|escalate is rejected whole.
import type { Advice, Advisor, AdvisorContext, AdvisorInstruction, AdvisorRun, HistoryEntry, Signal } from "./types.ts";

const EFFECTS = new Set(["none", "hold", "escalate"]);
const MAX_SIGNALS = 16;
const EMPTY: Advice = Object.freeze({ signals: Object.freeze([]), effect: "none" as const });

const isPlain = (x: unknown): x is Record<string, unknown> => { if (x === null || typeof x !== "object" || Array.isArray(x)) return false; const p = Object.getPrototypeOf(x); return p === Object.prototype || p === null; };
const onlyKeys = (o: object, allowed: string[]): boolean => Object.keys(o).every((k) => allowed.includes(k)) && Object.getOwnPropertySymbols(o).length === 0;
/** Printable text only, bounded. */
export const cleanText = (s: string, max: number): string => s.replace(/[^\x20-\x7E]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);

/** Returns a fresh, frozen copy of valid advice, or null. Unknown keys (an "allow", a "decision", a "payee", an "amount"), a non-finite or out-of-range score, an unknown effect: all null. */
export function sanitizeAdvice(raw: unknown): Advice | null {
  try {
    if (!isPlain(raw) || !onlyKeys(raw, ["signals", "effect"])) return null;
    const { signals, effect } = raw;
    if (typeof effect !== "string" || !EFFECTS.has(effect) || !Array.isArray(signals) || signals.length > MAX_SIGNALS) return null;
    const out: Signal[] = [];
    for (let k = 0; k < signals.length; k++) {
      const s: unknown = signals[k];
      if (!isPlain(s) || !onlyKeys(s, ["kind", "score", "calibrated", "reason"])) return null;
      const { kind, score, calibrated, reason } = s;
      if (typeof kind !== "string" || !/^[a-z0-9_]{1,64}$/.test(kind)) return null;
      if (typeof score !== "number" || !Number.isFinite(score) || score < 0 || score > 1) return null;
      if (calibrated !== undefined && typeof calibrated !== "boolean") return null;
      if (typeof reason !== "string") return null;
      out.push(Object.freeze({ kind, score, ...(calibrated === undefined ? {} : { calibrated }), reason: cleanText(reason, 400) }));
    }
    return Object.freeze({ signals: Object.freeze(out), effect: effect as Advice["effect"] });
  } catch { return null; }
}

const deepFreeze = <T>(x: T): T => { if (x && typeof x === "object") { for (const v of Object.values(x)) deepFreeze(v); Object.freeze(x); } return x; };

/** Runs one advisor on frozen copies, with a timeout. Never throws. Failure, timeout and malformed output come back as a status with empty advice. */
export async function runAdvisor(a: Advisor, i: AdvisorInstruction, h: readonly HistoryEntry[], ctx: AdvisorContext, timeoutMs: number): Promise<AdvisorRun> {
  const critical = a.critical !== false;
  const fail = (status: AdvisorRun["status"]): AdvisorRun => ({ id: a.id, status, critical, advice: EMPTY });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const work = Promise.resolve().then(() => a.advise(deepFreeze({ ...i }), deepFreeze(h.map((e) => ({ ...e }))), deepFreeze({ deterministic: { decision: ctx.deterministic.decision, codes: [...ctx.deterministic.codes] } })));
    work.catch(() => undefined);
    const timeout = new Promise<"timeout">((res) => { timer = setTimeout(() => res("timeout"), timeoutMs); });
    const got = await Promise.race([work, timeout]);
    if (got === "timeout") return fail("timeout");
    const advice = sanitizeAdvice(got);
    return advice ? { id: a.id, status: "ok", critical, advice } : fail("malformed");
  } catch { return fail("error"); } finally { if (timer) clearTimeout(timer); }
}
