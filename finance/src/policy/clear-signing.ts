// SPDX-License-Identifier: MIT OR Apache-2.0
// Clear signing and simulation. Before anything is authorised, the transaction plan is
// simulated by a hook the platform supplies (one per chain or provider), the effects are
// written in plain language, and the effects are compared with what the agent said it wanted.
// Any effect the intent does not cover blocks the payment. Test mode: the example simulator
// reads the plan and invents no chain.

import { Pain001Reader } from "./pain001.ts";
import type { PaymentRequest, TxPlan } from "./plan.ts";

/** The limits of a set of terms that a simulation is checked against. A policy document satisfies it. */
export interface TermsLimits {
  per_tx_cap?: string;
  allow_recipients?: string[];
  deny_recipients?: string[];
  asset?: string;
}

export type Effect =
  | { type: "transfer"; asset: string; amount: string; from: string; to: string; /** Set when the transfer was read from a bank payment instruction: the fields a person is shown. */ instruction?: Record<string, string> }
  | { type: "approval"; asset: string; spender: string; amount: string }
  | { type: "unknown_call"; target: string; selector: string };

export interface SimulationResult {
  ok: boolean;
  effects: Effect[];
  error?: string;
  /** What a simulation that ran against a node commits to, so a receipt can name exactly what was seen. */
  evidence?: SimulationEvidence;
  /** Set when the result is weaker than a full simulation (for example a call-based preview). */
  label?: string;
}

export interface SimulationEvidence {
  simulator: string;
  method: string;
  block_tag: string;
  /** Host of the node asked, never the full address (it can carry a key). */
  rpc_host: string;
  /** SHA-256 of the canonical JSON of the request and the raw result: `{request, result}`. */
  simulation_sha256: string;
  /** SHA-256 of the canonical JSON of the decoded effects. */
  effects_sha256: string;
  /** Always true: a simulation is not an execution. State, ordering and MEV at inclusion can differ. */
  simulation_is_not_execution: true;
  /** Set when the evidence is weaker than a full simulation, so the receipt says so. */
  label?: string;
  /** Adapter-specific facts committed in the hash (chain id, gas estimate, prior receipt). */
  details?: Record<string, unknown>;
}

/** Implemented by a chain or provider adapter. It must not sign or send anything. */
export interface Simulator {
  readonly id: string;
  simulate(plan: TxPlan): SimulationResult | Promise<SimulationResult>;
}

/** Reads the effects a plan declares. Stands in for a real chain simulator in tests. */
export class PlanSimulator implements Simulator {
  readonly id = "plan-reader";
  simulate(plan: TxPlan): SimulationResult {
    // A plan that carries a bank payment instruction is read from the document, never from its side lists.
    if (plan.pain001 !== undefined) return new Pain001Reader().simulate(plan);
    // A raw EVM call or Solana vault spend is what would be signed; the lists beside it are only claims. This reader cannot decode it, so it must not vouch for it.
    if (plan.evm !== undefined || plan.solanaVault !== undefined) return { ok: false, effects: [], error: "the plan carries a raw chain transaction that this list reader cannot decode; use the matching decoder" };
    const effects: Effect[] = [];
    for (const t of plan.transfers) effects.push({ type: "transfer", asset: t.asset, amount: t.amount.toString(), from: plan.from, to: t.to });
    for (const a of plan.approvals ?? []) effects.push({ type: "approval", asset: a.asset, spender: a.spender, amount: a.amount.toString() });
    return { ok: true, effects };
  }
}

/** Plain-language lines for a person (or an auditor) to read. */
export function renderClearSigning(effects: Effect[]): string[] {
  if (effects.length === 0) return ["This transaction has no visible effect."];
  return effects.map((e) => e.type === "transfer"
    ? e.instruction
      ? `Pay ${e.instruction["amount"]} ${e.instruction["currency"]} to ${e.instruction["creditor_name"]}, account ${e.instruction["creditor_account"]}, from ${e.instruction["debtor_name"]}, account ${e.instruction["debtor_account"]}, on ${e.instruction["requested_date"]}, reference: ${e.instruction["reference"]}.`
      : `Send ${e.amount} ${e.asset} from ${e.from} to ${e.to}.`
    : e.type === "approval" ? `Let ${e.spender} spend up to ${e.amount} ${e.asset} on your behalf.`
    : `Call ${e.target} with function ${e.selector}, which this reader cannot describe.`);
}

/** Reasons the simulated effects do not match the stated intent. Empty means they match exactly. */
export function intentMismatches(request: PaymentRequest, sim: SimulationResult): string[] {
  if (!sim.ok) return [`The simulation failed: ${sim.error ?? "no reason given"}.`];
  const out: string[] = [];
  const transfers = sim.effects.filter((e): e is Extract<Effect, { type: "transfer" }> => e.type === "transfer");
  if (sim.effects.some((e) => e.type === "approval")) out.push("The transaction also grants an approval that was not asked for.");
  if (sim.effects.some((e) => e.type === "unknown_call")) out.push("The transaction calls a function that cannot be read, so it cannot be checked against the intent.");
  if (transfers.length !== 1) out.push(`The transaction makes ${transfers.length} transfers; one was asked for.`);
  for (const t of transfers) {
    if (t.to !== request.recipient) out.push(`A transfer goes to ${t.to}, not to ${request.recipient}.`);
    if (t.asset !== request.asset) out.push(`A transfer moves ${t.asset}, not ${request.asset}.`);
    if (t.amount !== request.amount.toString()) out.push(`A transfer moves ${t.amount}, not ${request.amount}.`);
  }
  return out;
}

/**
 * Reasons the simulated effects break the signed terms, whatever the request said: a transfer
 * of another asset, to a recipient the terms do not allow, or above the per-payment cap, and
 * the total of the transfers of the terms' asset above that cap. Empty means within the terms.
 */
export function termsMismatches(policy: TermsLimits, sim: SimulationResult): string[] {
  if (!sim.ok) return [];
  const out: string[] = [];
  let total = 0n;
  for (const e of sim.effects) {
    if (e.type !== "transfer") continue;
    if (policy.asset && e.asset !== policy.asset) { out.push(`The simulation moves ${e.asset}, but the terms allow only ${policy.asset}.`); continue; }
    if (policy.deny_recipients?.includes(e.to)) out.push(`The simulation pays ${e.to}, who is on the terms' deny list.`);
    if (policy.allow_recipients && !policy.allow_recipients.includes(e.to)) out.push(`The simulation pays ${e.to}, who is not in the terms' allowed recipients.`);
    total += BigInt(e.amount);
  }
  if (policy.per_tx_cap !== undefined && total > BigInt(policy.per_tx_cap)) out.push(`The simulation moves ${total} in total, above the terms' per-payment cap of ${policy.per_tx_cap}.`);
  return out;
}
