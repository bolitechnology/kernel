// SPDX-License-Identifier: MIT OR Apache-2.0
// HttpDecisionClient against a fake fetch only: no network is used.
import assert from "node:assert/strict";
import { test } from "node:test";
import { DecisionAdvisor, NONE_OF_THESE } from "../../finance/src/gate/advisors/decision.ts";
import { DEFAULT_DECISION_URL, HttpDecisionClient } from "../../finance/src/gate/advisors/decision-http.ts";
import { runAdvisor } from "../../finance/src/gate/advisors/guard.ts";
import type { AdvisorContext, AdvisorInstruction, HistoryEntry } from "../../finance/src/gate/advisors/types.ts";

const inst = (amount: string, recipient = "payee-1"): AdvisorInstruction => ({ requestId: "r1", principal: "p", asset: "USDC", amount, recipient });
const hist = (n: number): HistoryEntry[] => Array.from({ length: n }, (_, k) => ({ at: 1_000_000 + k * 86_400_000, amount: String(1000 + (k % 3) * 10), recipient: "payee-1" }));
const ctx = (): AdvisorContext => ({ deterministic: { decision: "allow", codes: [] } });

interface Call { url: string; init: RequestInit }
function fake(answers: unknown, status = 200): { f: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const f = (async (url: string, init: RequestInit) => { calls.push({ url, init }); return { ok: status >= 200 && status < 300, status, json: async () => answers } as Response; }) as unknown as typeof fetch;
  return { f, calls };
}
const good = (yes: number, sev: number) => ({ answers: [
  { id: "needs_review", probabilities: { yes, no: 1 - yes }, argmax: yes >= 0.5 ? "yes" : "no" },
  { id: "tactic", probabilities: { slow_drip: 0.1, new_payee: 0.1, amount_ramp: 0.1, lookalike_payee: 0.5, other: 0.1, [NONE_OF_THESE]: 0.1 }, argmax: "lookalike_payee" },
  { id: "severity", probabilities: { 0: 0.1, 1: 0.1, 2: 0.1, 3: 0.35, 4: 0.35 }, score: sev } ] });

test("decision-http: posts to the default URL, sends facts as state, maps kinds, no none_of_these in tactic options", async () => {
  const { f, calls } = fake(good(0.9, 0.5));
  const adv = new DecisionAdvisor(new HttpDecisionClient({ fetch: f }));
  const out = await adv.advise(inst("1000"), hist(10), ctx());
  assert.equal(calls.length, 1); assert.equal(calls[0]!.url, DEFAULT_DECISION_URL + "/decide"); assert.equal(calls[0]!.init.method, "POST");
  const body = JSON.parse(String(calls[0]!.init.body));
  assert.deepEqual(body.questions.map((q: { id: string; type: string }) => [q.id, q.type]), [["needs_review", "noul"], ["tactic", "choice"], ["severity", "score"]]);
  assert.ok(!body.questions[1].options.includes(NONE_OF_THESE)); assert.equal(typeof body.state.amount_ratio_to_median, "number");
  assert.ok(!JSON.stringify(body).includes("payee-1"));
  assert.equal(out.effect, "hold"); assert.equal(out.signals[0]!.kind, "needs_review");
});
test("decision-http: URL is configurable (trailing slash trimmed) and high severity escalates", async () => {
  const { f, calls } = fake(good(0.2, 0.9));
  const out = await new DecisionAdvisor(new HttpDecisionClient({ fetch: f, url: "http://10.0.0.5:9000/" })).advise(inst("1"), hist(10), ctx());
  assert.equal(calls[0]!.url, "http://10.0.0.5:9000/decide"); assert.equal(out.effect, "escalate");
});
test("decision-http: friction only, a benign answer yields effect none and never a release signal", async () => {
  const out = await new DecisionAdvisor(new HttpDecisionClient({ fetch: fake(good(0.05, 0.1)).f })).advise(inst("1"), hist(10), ctx());
  assert.equal(out.effect, "none"); assert.ok(["none", "hold", "escalate"].includes(out.effect));
});
test("decision-http: HTTP error, network error, timeout and malformed answers all fail the advisor (gate fails closed)", async () => {
  const run = (c: HttpDecisionClient) => runAdvisor(new DecisionAdvisor(c), inst("1"), hist(10), ctx(), 200);
  assert.equal((await run(new HttpDecisionClient({ fetch: fake({}, 503).f }))).status, "error");
  assert.equal((await run(new HttpDecisionClient({ fetch: (async () => { throw new Error("ECONNREFUSED"); }) as unknown as typeof fetch }))).status, "error");
  assert.equal((await run(new HttpDecisionClient({ fetch: fake({ answers: "x" }).f }))).status, "error");
  assert.equal((await run(new HttpDecisionClient({ fetch: fake({ answers: [{ id: "needs_review", probabilities: { yes: "a", no: 1 } }] }).f }))).status, "error");
  const hang = ((_u: string, init: RequestInit) => new Promise((_r, rej) => { init.signal!.addEventListener("abort", () => rej(new Error("aborted"))); })) as unknown as typeof fetch;
  assert.equal((await run(new HttpDecisionClient({ fetch: hang, timeoutMs: 20 }))).status, "error");
});
test("decision-http: a probability outside the asked options or not summing to one is rejected by the advisor", async () => {
  const bad = good(0.9, 0.5); (bad.answers[0] as unknown as { probabilities: Record<string, number> }).probabilities = { yes: 0.9, no: 0.5 };
  assert.equal((await runAdvisor(new DecisionAdvisor(new HttpDecisionClient({ fetch: fake(bad).f })), inst("1"), hist(10), ctx(), 200)).status, "error");
});
