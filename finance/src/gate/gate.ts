// SPDX-License-Identifier: MIT OR Apache-2.0
// Pre-execution gate (reference). Sits between a requester and a chain and decides allow, hold or refuse
// BEFORE anything is signed. Pure TypeScript: no network, no wall clock (the clock is injected), deterministic.
// Order of checks: provenance, intent decode, policy, velocity and novelty, then signing request and audit record.

import { canonicalJson, canonicalSha256 } from "../../../common/canonical.ts";
import { auditEntryHash } from "../../../src/pure/audit-chain.ts";
import type { AuditRow } from "../../../src/pure/audit-chain.ts";
import { verifySignature } from "../../../src/signer/schemes.ts";
import { quorumPolicyHash, verifyQuorumOverHash } from "../../../src/signer/quorum/policy.ts";
import type { QuorumPolicy, QuorumSignature } from "../../../src/signer/quorum/policy.ts";
import { intentMismatches, termsMismatches, renderClearSigning } from "../policy/clear-signing.ts";
import type { Simulator } from "../policy/clear-signing.ts";
import type { PaymentRequest } from "../policy/plan.ts";
import { approvalDigest, tierFor, verifyTiered } from "./approver.ts";
import type { Approval, ApprovalPolicy, AttestationVerifier, Tier } from "./approver.ts";
import { MemoryStateStore } from "./state-store.ts";
import type { Hold, StateStore } from "./state-store.ts";
import { runAdvisor } from "./advisors/guard.ts";
import type { AdvisorConfig, AdvisorContext, AdvisorInstruction, AdvisorRun, HoldCode, StoredHistory } from "./advisors/types.ts";

/** Where an instruction came from. Only an authenticated channel can authorise; everything else is data. */
export type SourceLabel =
  | { kind: "channel"; principal: string; channel?: string }
  | { kind: "content"; origin: "email" | "web" | "document" | "agent_tool_output" | "voice" | "chat" | "unknown" };

export interface Instruction {
  request: PaymentRequest;
  source: SourceLabel;
  /** Single-use value; a second instruction with the same nonce from the same principal is a replay. */
  nonce: string;
  /** ISO 8601 UTC. */
  issued_at: string;
  /** Signature by the principal over instructionMessage(instructionDigest(i)). Required for a channel source. */
  signature?: string;
}

export interface Principal { id: string; scheme: string; public_key: string }

export interface Authority {
  id: string;
  principal: string;
  asset: string;
  /** Base units. Above this a single payment is refused. */
  per_tx_cap: string;
  /** Base units, total allowed within window_seconds. Beyond it a payment is held. */
  window_cap: string;
  window_seconds: number;
  /** A payment of at least this much is held. */
  hold_at_or_above: string;
  hold_delay_seconds: number;
  allow_recipients: string[];
  deny_recipients?: string[];
  /** ISO 8601 UTC. */
  expires_at: string;
  /** Approvers for holds. None of them may be the requester. */
  quorum: QuorumPolicy;
  /** Tiered approver binding. When set, a hold is released by approvals over the approval digest and `quorum` is not used. */
  approval?: ApprovalPolicy;
}

export interface GateConfig {
  principals: Principal[];
  authorities: Authority[];
  simulator: Simulator;
  clock: () => number;
  mode?: "sandbox" | "live";
  /** An instruction dated further than this from now is refused. Default 300. */
  max_skew_seconds?: number;
  /** Durable state. Default: in memory. */
  store?: StateStore;
  /** Required for phone-passkey approvals. */
  attestation?: AttestationVerifier;
  /** Optional advisors. They run after the deterministic checks and can only add friction: allow becomes hold, nothing else changes. */
  advisors?: AdvisorConfig;
}

export type Decision = "allow" | "hold" | "refuse";
export interface ReceiptInput {
  instruction_sha256: string;
  request_id: string;
  principal: string | null;
  authority_id: string | null;
  decision: Decision;
  reasons: string[];
  clear_signing: string[];
  simulator: string;
  quorum?: { policy_sha256: string; signed: string[] };
  /** Approvers whose tiered approvals released the hold. */
  approvers?: string[];
  at: string;
}
export interface SigningRequest { instruction_sha256: string; from: string; asset: string; amount: string; recipient: string; clear_signing: string[] }
export interface GateResult {
  decision: Decision;
  reasons: string[];
  receipt_input: ReceiptInput;
  /** Only on allow. The caller hands it to the signer; the gate signs nothing. */
  signing_request?: SigningRequest;
  /** Only on hold. */
  hold?: { id: string; release_not_before: string; needs: string; approval?: { digest: string; expires_at: string; tier: Tier; display: string } };
}

type Extra = { approvers?: string[]; advisors?: unknown[]; hold?: GateResult["hold"]; signing_request?: SigningRequest; authority?: Authority; clear?: string[]; quorum?: ReceiptInput["quorum"] };

const plain = (x: unknown): unknown => typeof x === "bigint" ? x.toString() : Array.isArray(x) ? x.map(plain) : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, plain(v)])) : x;

/** SHA-256 (hex) of the instruction as the principal signs it: request, plan, nonce, issue time. The source label is not part of it. */
export function instructionDigest(i: Instruction): string {
  return canonicalSha256(plain({ v: "boli-gate-instruction-v1", nonce: i.nonce, issued_at: i.issued_at, request: { ...i.request, quorum: undefined, authority: undefined } }));
}
/** The bytes the principal signs. */
export const instructionMessage = (digest: string): Uint8Array => new TextEncoder().encode("boli-gate-instruction-v1\n" + digest);

/** The transaction as canonical bytes: what an approval digest binds to. */
export const txBytes = (i: Instruction): Uint8Array => new TextEncoder().encode(canonicalJson(plain({ asset: i.request.asset, amount: i.request.amount, recipient: i.request.recipient, plan: i.request.plan })));

/** Two different strings a person would take for one: same length and nearly equal, or same start and end. */
export function lookAlike(a: string, b: string): boolean {
  const x = a.replace(/ /g, "").toLowerCase(), y = b.replace(/ /g, "").toLowerCase();
  if (x === y || x.length !== y.length || x.length < 8) return false;
  let diff = 0;
  for (let k = 0; k < x.length; k++) if (x[k] !== y[k]) diff++;
  return diff <= 4 || (x.slice(0, 6) === y.slice(0, 6) && x.slice(-4) === y.slice(-4));
}

export class Gate {
  private readonly store: StateStore;
  private readonly revoked = new Set<string>();
  /** Highest clock reading seen. The clock may not go backwards: a rollback would revive expired authorities and reopen the spend window. */
  private highWater = Number.NEGATIVE_INFINITY;
  private readonly history: StoredHistory[];
  private readonly cfg: GateConfig;
  constructor(cfg: GateConfig) { this.cfg = cfg; this.store = cfg.store ?? new MemoryStateStore(); this.history = [...(cfg.advisors?.history ?? [])]; }
  get audit(): AuditRow[] { return this.store.auditRows() as AuditRow[]; }

  revoke(authorityId: string): void { this.revoked.add(authorityId); }
  pendingHolds(): string[] { return this.store.holdIds(); }

  private iso(): string { return new Date(this.cfg.clock()).toISOString(); }

  private record(actor: unknown, action: string, requestId: string | null, detail: unknown): void {
    const rows = this.store.auditRows();
    const prev = rows.length ? rows[rows.length - 1]! : null;
    const content = { mode: this.cfg.mode ?? "sandbox", actor, action, target_type: "instruction", target_id: requestId, request_id: requestId, detail, previous_hash: prev ? prev.entry_hash : null, at: this.iso() };
    this.store.appendAudit({ ...content, seq: rows.length + 1, entry_hash: auditEntryHash(content), hash_alg: "sha-256" });
  }

  /** Builds the result and appends the audit record. Every decision, refusals included, is recorded. */
  private result(i: Instruction, digest: string, decision: Decision, reasons: string[], x: Extra = {}, actor?: unknown): GateResult {
    const principal = i.source.kind === "channel" ? i.source.principal : null;
    const receipt_input: ReceiptInput = {
      instruction_sha256: digest, request_id: i.request.requestId, principal, authority_id: x.authority?.id ?? null, decision, reasons,
      clear_signing: x.clear ?? [], simulator: this.cfg.simulator.id, ...(x.quorum ? { quorum: x.quorum } : {}), ...(x.approvers ? { approvers: x.approvers } : {}), at: this.iso(),
    };
    this.record(actor ?? principal ?? i.source, "gate." + decision, i.request.requestId, { instruction_sha256: digest, reasons, authority: x.authority?.id ?? null, ...(x.advisors ? { advisors: x.advisors } : {}) });
    return { decision, reasons, receipt_input, ...(x.hold ? { hold: x.hold } : {}), ...(x.signing_request ? { signing_request: x.signing_request } : {}) };
  }

  private remember(i: Instruction, auth: Authority): void {
    this.history.push({ principal: auth.principal, asset: i.request.asset, at: this.cfg.clock(), amount: i.request.amount.toString(), recipient: i.request.recipient });
  }

  /** Runs the advisors and appends hold reasons for friction they ask for. Never removes a reason, never touches the request. */
  private async advise(i: Instruction, auth: Authority, to: string, codes: HoldCode[], holdReasons: string[]): Promise<{ summary?: unknown[]; escalated: boolean }> {
    const c = this.cfg.advisors;
    if (!c || !c.advisors.length) return { escalated: false };
    const view: AdvisorInstruction = { requestId: i.request.requestId, principal: auth.principal, asset: i.request.asset, amount: i.request.amount.toString(), recipient: to };
    const hist = this.history.filter((h) => h.principal === auth.principal && h.asset === i.request.asset).map(({ at, amount, recipient, payee_name }) => ({ at, amount, recipient, ...(payee_name ? { payee_name } : {}) }));
    const ctx: AdvisorContext = { deterministic: { decision: holdReasons.length ? "hold" : "allow", codes } };
    const runs: AdvisorRun[] = await Promise.all(c.advisors.map((a) => runAdvisor(a, view, hist, ctx, c.timeout_ms ?? 2000)));
    const tierCfg = c.fail_closed_at_or_above ?? "0";
    const tier = BigInt(typeof tierCfg === "string" ? tierCfg : tierCfg[i.request.asset] ?? "0");
    const above = i.request.amount >= tier;
    let escalated = false;
    for (const r of runs) {
      if (r.status !== "ok") { if (r.critical && above) holdReasons.push("Advisor " + r.id + " did not give a usable answer (" + r.status + ") and the amount is at or above the advisor value tier, so it is held."); continue; }
      if (r.advice.effect === "none") continue;
      if (r.advice.effect === "escalate") escalated = true;
      holdReasons.push("Advisor " + r.id + " asks for " + (r.advice.effect === "escalate" ? "escalated review" : "a hold") + ": " + r.advice.signals.map((s) => s.reason).filter(Boolean).join(" ").slice(0, 300));
    }
    // Scores are written as fixed-point strings so the audit entry stays exact.
    const summary = runs.map((r) => ({ id: r.id, status: r.status, effect: r.advice.effect, signals: r.advice.signals.map((s) => ({ kind: s.kind, score: s.score.toFixed(4), calibrated: s.calibrated === true })) }));
    return { summary, escalated };
  }

  async evaluate(i: Instruction): Promise<GateResult> {
    const now = this.cfg.clock();
    let digest: string;
    try { digest = instructionDigest(i); } catch { digest = "malformed"; }
    const refuse = (...r: string[]) => this.result(i, digest, "refuse", r);

    // 0. The clock must be a finite number and must not go backwards.
    if (!Number.isFinite(now)) throw new Error("the gate clock is not a finite number");
    if (now < this.highWater) return refuse("The clock went backwards, so no decision can be trusted until it catches up.");
    this.highWater = now;

    // 1. Provenance.
    if (digest === "malformed") return refuse("The instruction is malformed.");
    if (i.source.kind !== "channel") return refuse("The instruction came from " + i.source.origin + " content. Content is data and cannot authorise a payment.");
    if (i.request.untrusted) return refuse("The request was shaped by content read from outside, so it cannot authorise a payment.");
    const pid = i.source.principal;
    const principal = this.cfg.principals.find((p) => p.id === pid);
    if (!principal) return refuse(pid + " is not a known principal.");
    if (typeof i.signature !== "string" || !verifySignature(principal.scheme, principal.public_key, instructionMessage(digest), i.signature)) return refuse("The signature does not verify for this principal, so the channel is not authenticated.");
    const skew = (this.cfg.max_skew_seconds ?? 300) * 1000;
    const issued = Date.parse(i.issued_at);
    if (!Number.isFinite(issued) || Math.abs(now - issued) > skew) return refuse("The instruction is stale or not dated within the allowed window.");
    const nonceKey = principal.id + "|" + i.nonce;
    if (this.store.hasNonce(nonceKey)) return refuse("This instruction was already seen (replay).");
    this.store.addNonce(nonceKey);

    // 2. Intent decode. The amount must be a real bigint: strings, numbers and the like share a digest with the bigint but break arithmetic and comparisons.
    if (typeof i.request.amount !== "bigint") return refuse("The amount is not a whole number of base units.");
    const plan = i.request.plan;
    if (!plan) return refuse("The request carries no plan to simulate, so its effects cannot be checked.");
    const sim = await this.cfg.simulator.simulate(plan);
    const clear = sim.ok ? renderClearSigning(sim.effects) : [];
    const mism = intentMismatches(i.request, sim);
    if (mism.length) return this.result(i, digest, "refuse", mism, { clear });

    // 3. Policy.
    const auth = this.cfg.authorities.find((a) => a.principal === principal.id && a.asset === i.request.asset);
    const deny = (...x: string[]) => this.result(i, digest, "refuse", x, { clear, ...(auth ? { authority: auth } : {}) });
    if (!auth) return deny(principal.id + " holds no authority over " + i.request.asset + ".");
    if (this.revoked.has(auth.id)) return deny("The authority was revoked.");
    if (now >= Date.parse(auth.expires_at)) return deny("The authority has expired.");
    if (i.request.amount <= 0n) return deny("The amount must be positive.");
    const terms = termsMismatches({ per_tx_cap: auth.per_tx_cap, deny_recipients: auth.deny_recipients, asset: auth.asset }, sim);
    if (terms.length) return deny(...terms);

    // 4. Velocity and novelty: anything here is a hold, never an allow.
    const holdReasons: string[] = [];
    const codes: HoldCode[] = [];
    const to = i.request.recipient;
    if (!auth.allow_recipients.includes(to)) {
      const twin = auth.allow_recipients.find((a) => lookAlike(a, to));
      holdReasons.push(twin ? "The beneficiary " + to + " looks like the approved " + twin + " but is not it (possible address poisoning)." : "The beneficiary " + to + " is new.");
      codes.push(twin ? "lookalike_beneficiary" : "new_beneficiary");
    }
    if (i.request.amount >= BigInt(auth.hold_at_or_above)) { holdReasons.push("The amount is at or above the hold threshold."); codes.push("amount_over_hold_threshold"); }
    const since = now - auth.window_seconds * 1000;
    const spent = this.store.spentSince(auth.id, since);
    if (spent + i.request.amount > BigInt(auth.window_cap)) { holdReasons.push("Payments in the last " + auth.window_seconds + " seconds would exceed the window cap."); codes.push("window_cap"); }

    const signing: SigningRequest = { instruction_sha256: digest, from: plan.from, asset: i.request.asset, amount: i.request.amount.toString(), recipient: to, clear_signing: clear };
    // 4b. Advisors. Only after the deterministic checks, and only able to turn an allow into a hold, or lengthen a hold.
    const adv = await this.advise(i, auth, to, codes, holdReasons);
    if (holdReasons.length) {
      const notBefore = now + auth.hold_delay_seconds * 1000 * (adv.escalated ? Math.max(1, this.cfg.advisors?.escalate_delay_factor ?? 2) : 1);
      const id = digest.slice(0, 16);
      const approvalExpiry = notBefore + (auth.approval?.ttl_seconds ?? 0) * 1000;
      const newPayee = !auth.allow_recipients.includes(to);
      this.store.putHold({ id, digest, instruction: i, authority: auth, amount: i.request.amount, notBefore, signing, clear, newPayee, approvalExpiry });
      const hold: NonNullable<GateResult["hold"]> = { id, release_not_before: new Date(notBefore).toISOString(), needs: auth.quorum.k + " approver signatures over the instruction digest, none from the requester" };
      if (auth.approval) {
        const t = tierFor(auth.approval, { amount: i.request.amount, newPayee, policyChange: false });
        const display = clear.join("\n");
        hold.needs = t.min + " " + t.tier + "-tier approval(s) from " + t.allowed.join(" or ") + " over the approval digest, none from the requester";
        hold.approval = { digest: approvalDigest({ txBytes: txBytes(i), nonce: i.nonce, policyId: auth.id, expiryMs: approvalExpiry, displayText: display }), expires_at: new Date(approvalExpiry).toISOString(), tier: t.tier, display };
      }
      return this.result(i, digest, "hold", holdReasons, { clear, authority: auth, hold, ...(adv.summary ? { advisors: adv.summary } : {}) });
    }

    // 5. Allow: the signing request, and the audit record.
    this.store.addSpend({ at: now, authority: auth.id, amount: i.request.amount }); // stored before the allow is recorded and returned
    this.remember(i, auth);
    return this.result(i, digest, "allow", [], { clear, authority: auth, signing_request: signing, ...(adv.summary ? { advisors: adv.summary } : {}) });
  }

  /** Text an approver of a policy change is shown, and the gate binds into the digest. */
  static policyChangeText(next: Authority): string { return "Replace authority " + next.id + " with: " + canonicalJson(plain({ ...next, quorum: undefined, approval: undefined })); }

  /** The digest approvers sign for a change from `cur` to `c.next`. */
  static policyChangeDigest(cur: Authority, c: { next: Authority; nonce: string; expiryMs: number }): string {
    return approvalDigest({ txBytes: new TextEncoder().encode(canonicalJson(plain({ change: c.next, from: cur }))), nonce: c.nonce, policyId: "policy-change:" + cur.id, expiryMs: c.expiryMs, displayText: Gate.policyChangeText(c.next) });
  }

  /**
   * A change to an authority (caps, allow list, approvers) always needs the high tier: two independent approvers on external-clear-signing or hsm.
   * Approvers sign approvalDigest over the change as the gate renders it. Only an authority that has an approval policy can be changed this way.
   */
  applyPolicyChange(c: { next: Authority; nonce: string; expiryMs: number }, approvals: Approval[]): { decision: "allow" | "refuse"; reasons: string[] } {
    const now = this.cfg.clock();
    const idx = this.cfg.authorities.findIndex((a) => a.id === c.next.id);
    const cur = this.cfg.authorities[idx], ap = cur?.approval;
    const done = (decision: "allow" | "refuse", reasons: string[]) => { this.record("policy-change", "gate.policy_change." + decision, c.next.id, { reasons }); return { decision, reasons }; };
    if (!cur || !ap) return done("refuse", ["No authority with an approval policy to change."]);
    const nk = "policy-change|" + c.next.id + "|" + c.nonce;
    if (this.store.hasNonce(nk)) return done("refuse", ["This change was already seen (replay)."]);
    this.store.addNonce(nk);
    const digest = Gate.policyChangeDigest(cur, c);
    const v = verifyTiered(approvals, digest, ap, { amount: 0n, newPayee: false, policyChange: true }, now, c.expiryMs, this.cfg.attestation, []);
    if (!v.ok) return done("refuse", [v.reason]);
    this.cfg.authorities[idx] = c.next;
    return done("allow", []);
  }

  /** Releases a hold after the delay and a quorum of approvers other than the requester. Only this path releases a hold. */
  release(holdId: string, quorum: QuorumSignature | null, approvals: Approval[] = []): GateResult {
    const h = this.store.getHold(holdId);
    if (!h) throw new Error("no such hold");
    const i = h.instruction, now = this.cfg.clock();
    if (!Number.isFinite(now)) throw new Error("the gate clock is not a finite number");
    const requester = (i.source as { principal: string }).principal;
    const policy = h.authority.quorum;
    const rec = (d: Decision, reasons: string[], x: Extra = {}) => this.result(i, h.digest, d, reasons, { clear: h.clear, authority: h.authority, ...x }, { release_of: holdId });
    const holdAgain = (why: string) => rec("hold", [why], { hold: { id: holdId, release_not_before: new Date(h.notBefore).toISOString(), needs: policy.k + " approver signatures" } });
    if (this.revoked.has(h.authority.id) || now >= Date.parse(h.authority.expires_at)) { this.store.deleteHold(holdId); return rec("refuse", ["The authority was revoked or expired while the payment was held."]); }
    const reqKey = this.cfg.principals.find((p) => p.id === requester)?.public_key;
    const ap = h.authority.approval;
    if (ap) {
      const reqKeys = [reqKey];
      if (approvals.some((a) => ap.approvers.find((t) => t.id === a?.approverId)?.keys.some((k) => reqKeys.includes(k.publicKey)))) return rec("refuse", ["The requester cannot approve its own payment."]);
      if (now < h.notBefore) return holdAgain("The hold delay has not passed; earliest release " + new Date(h.notBefore).toISOString() + ".");
      const digest = approvalDigest({ txBytes: txBytes(i), nonce: i.nonce, policyId: h.authority.id, expiryMs: h.approvalExpiry, displayText: h.clear.join("\n") });
      const v = verifyTiered(approvals, digest, ap, { amount: h.amount, newPayee: h.newPayee, policyChange: false }, now, h.approvalExpiry, this.cfg.attestation, [requester]);
      if (!v.ok) return holdAgain("The approvals do not satisfy the " + v.tier + " tier (" + v.reason + ").");
      this.store.addSpend({ at: now, authority: h.authority.id, amount: h.amount });
      this.store.deleteHold(holdId);
      return rec("allow", [], { signing_request: h.signing, approvers: v.approvers });
    }
    if (!quorum) return holdAgain("This authority needs a quorum.");
    const signers = Array.isArray(quorum?.signatures) ? quorum.signatures.map((s) => s.signer) : [];
    if (signers.some((s) => s === requester || policy.signers.find((p) => p.id === s)?.public_key === reqKey)) return rec("refuse", ["The requester cannot approve its own payment."]);
    if (now < this.highWater) return holdAgain("The clock went backwards; release waits until it catches up.");
    this.highWater = now;
    if (now < h.notBefore) return holdAgain("The hold delay has not passed; earliest release " + new Date(h.notBefore).toISOString() + ".");
    if (quorum?.policy_sha256 !== quorumPolicyHash(policy)) return rec("refuse", ["The approvals are for another policy."]);
    const f = verifyQuorumOverHash(policy, h.digest, quorum);
    if (!f.valid) return holdAgain("The approvals do not meet the quorum (" + f.reason + ").");
    this.store.addSpend({ at: now, authority: h.authority.id, amount: h.amount });
    this.store.deleteHold(holdId);
    this.remember(h.instruction, h.authority);
    return rec("allow", [], { signing_request: h.signing, quorum: { policy_sha256: quorum.policy_sha256, signed: f.signed } });
  }
}
