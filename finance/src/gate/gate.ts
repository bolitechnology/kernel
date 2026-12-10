// SPDX-License-Identifier: MIT OR Apache-2.0
// Pre-execution gate (reference). Sits between a requester and a chain and decides allow, hold or refuse
// BEFORE anything is signed. Pure TypeScript: no network, no wall clock (the clock is injected), deterministic.
// Order of checks: provenance, intent decode, policy, velocity and novelty, then signing request and audit record.

import { canonicalSha256 } from "../../../common/canonical.ts";
import { auditEntryHash } from "../../../src/pure/audit-chain.ts";
import type { AuditRow } from "../../../src/pure/audit-chain.ts";
import { verifySignature } from "../../../src/signer/schemes.ts";
import { quorumPolicyHash, verifyQuorumOverHash } from "../../../src/signer/quorum/policy.ts";
import type { QuorumPolicy, QuorumSignature } from "../../../src/signer/quorum/policy.ts";
import { intentMismatches, termsMismatches, renderClearSigning } from "../policy/clear-signing.ts";
import type { Simulator } from "../policy/clear-signing.ts";
import type { PaymentRequest } from "../policy/plan.ts";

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
}

export interface GateConfig {
  principals: Principal[];
  authorities: Authority[];
  simulator: Simulator;
  clock: () => number;
  mode?: "sandbox" | "live";
  /** An instruction dated further than this from now is refused. Default 300. */
  max_skew_seconds?: number;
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
  hold?: { id: string; release_not_before: string; needs: string };
}

interface Hold { id: string; digest: string; instruction: Instruction; authority: Authority; amount: bigint; notBefore: number; signing: SigningRequest; clear: string[] }
type Extra = { hold?: GateResult["hold"]; signing_request?: SigningRequest; authority?: Authority; clear?: string[]; quorum?: ReceiptInput["quorum"] };

const plain = (x: unknown): unknown => typeof x === "bigint" ? x.toString() : Array.isArray(x) ? x.map(plain) : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, plain(v)])) : x;

/** SHA-256 (hex) of the instruction as the principal signs it: request, plan, nonce, issue time. The source label is not part of it. */
export function instructionDigest(i: Instruction): string {
  return canonicalSha256(plain({ v: "boli-gate-instruction-v1", nonce: i.nonce, issued_at: i.issued_at, request: { ...i.request, quorum: undefined, authority: undefined } }));
}
/** The bytes the principal signs. */
export const instructionMessage = (digest: string): Uint8Array => new TextEncoder().encode("boli-gate-instruction-v1\n" + digest);

/** Two different strings a person would take for one: same length and nearly equal, or same start and end. */
export function lookAlike(a: string, b: string): boolean {
  const x = a.replace(/ /g, "").toLowerCase(), y = b.replace(/ /g, "").toLowerCase();
  if (x === y || x.length !== y.length || x.length < 8) return false;
  let diff = 0;
  for (let k = 0; k < x.length; k++) if (x[k] !== y[k]) diff++;
  return diff <= 4 || (x.slice(0, 6) === y.slice(0, 6) && x.slice(-4) === y.slice(-4));
}

export class Gate {
  readonly audit: AuditRow[] = [];
  private readonly nonces = new Set<string>();
  private readonly spend: { at: number; authority: string; amount: bigint }[] = [];
  private readonly holds = new Map<string, Hold>();
  private readonly revoked = new Set<string>();
  /** Highest clock reading seen. The clock may not go backwards: a rollback would revive expired authorities and reopen the spend window. */
  private highWater = Number.NEGATIVE_INFINITY;
  private readonly cfg: GateConfig;
  constructor(cfg: GateConfig) { this.cfg = cfg; }

  revoke(authorityId: string): void { this.revoked.add(authorityId); }
  pendingHolds(): string[] { return [...this.holds.keys()]; }

  private iso(): string { return new Date(this.cfg.clock()).toISOString(); }

  private record(actor: unknown, action: string, requestId: string | null, detail: unknown): void {
    const prev = this.audit.length ? this.audit[this.audit.length - 1]! : null;
    const content = { mode: this.cfg.mode ?? "sandbox", actor, action, target_type: "instruction", target_id: requestId, request_id: requestId, detail, previous_hash: prev ? prev.entry_hash : null, at: this.iso() };
    this.audit.push({ ...content, seq: this.audit.length + 1, entry_hash: auditEntryHash(content), hash_alg: "sha-256" });
  }

  /** Builds the result and appends the audit record. Every decision, refusals included, is recorded. */
  private result(i: Instruction, digest: string, decision: Decision, reasons: string[], x: Extra = {}, actor?: unknown): GateResult {
    const principal = i.source.kind === "channel" ? i.source.principal : null;
    const receipt_input: ReceiptInput = {
      instruction_sha256: digest, request_id: i.request.requestId, principal, authority_id: x.authority?.id ?? null, decision, reasons,
      clear_signing: x.clear ?? [], simulator: this.cfg.simulator.id, ...(x.quorum ? { quorum: x.quorum } : {}), at: this.iso(),
    };
    this.record(actor ?? principal ?? i.source, "gate." + decision, i.request.requestId, { instruction_sha256: digest, reasons, authority: x.authority?.id ?? null });
    return { decision, reasons, receipt_input, ...(x.hold ? { hold: x.hold } : {}), ...(x.signing_request ? { signing_request: x.signing_request } : {}) };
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
    if (this.nonces.has(nonceKey)) return refuse("This instruction was already seen (replay).");
    this.nonces.add(nonceKey);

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
    const to = i.request.recipient;
    if (!auth.allow_recipients.includes(to)) {
      const twin = auth.allow_recipients.find((a) => lookAlike(a, to));
      holdReasons.push(twin ? "The beneficiary " + to + " looks like the approved " + twin + " but is not it (possible address poisoning)." : "The beneficiary " + to + " is new.");
    }
    if (i.request.amount >= BigInt(auth.hold_at_or_above)) holdReasons.push("The amount is at or above the hold threshold.");
    const since = now - auth.window_seconds * 1000;
    const spent = this.spend.filter((s) => s.authority === auth.id && s.at > since).reduce((t, s) => t + s.amount, 0n);
    if (spent + i.request.amount > BigInt(auth.window_cap)) holdReasons.push("Payments in the last " + auth.window_seconds + " seconds would exceed the window cap.");

    const signing: SigningRequest = { instruction_sha256: digest, from: plan.from, asset: i.request.asset, amount: i.request.amount.toString(), recipient: to, clear_signing: clear };
    if (holdReasons.length) {
      const notBefore = now + auth.hold_delay_seconds * 1000;
      const id = digest.slice(0, 16);
      this.holds.set(id, { id, digest, instruction: i, authority: auth, amount: i.request.amount, notBefore, signing, clear });
      const hold = { id, release_not_before: new Date(notBefore).toISOString(), needs: auth.quorum.k + " approver signatures over the instruction digest, none from the requester" };
      return this.result(i, digest, "hold", holdReasons, { clear, authority: auth, hold });
    }

    // 5. Allow: the signing request, and the audit record.
    this.spend.push({ at: now, authority: auth.id, amount: i.request.amount });
    return this.result(i, digest, "allow", [], { clear, authority: auth, signing_request: signing });
  }

  /** Releases a hold after the delay and a quorum of approvers other than the requester. Only this path releases a hold. */
  release(holdId: string, quorum: QuorumSignature): GateResult {
    const h = this.holds.get(holdId);
    if (!h) throw new Error("no such hold");
    const i = h.instruction, now = this.cfg.clock();
    if (!Number.isFinite(now)) throw new Error("the gate clock is not a finite number");
    const requester = (i.source as { principal: string }).principal;
    const policy = h.authority.quorum;
    const rec = (d: Decision, reasons: string[], x: Extra = {}) => this.result(i, h.digest, d, reasons, { clear: h.clear, authority: h.authority, ...x }, { release_of: holdId });
    const holdAgain = (why: string) => rec("hold", [why], { hold: { id: holdId, release_not_before: new Date(h.notBefore).toISOString(), needs: policy.k + " approver signatures" } });
    if (this.revoked.has(h.authority.id) || now >= Date.parse(h.authority.expires_at)) { this.holds.delete(holdId); return rec("refuse", ["The authority was revoked or expired while the payment was held."]); }
    const reqKey = this.cfg.principals.find((p) => p.id === requester)?.public_key;
    const signers = Array.isArray(quorum?.signatures) ? quorum.signatures.map((s) => s.signer) : [];
    if (signers.some((s) => s === requester || policy.signers.find((p) => p.id === s)?.public_key === reqKey)) return rec("refuse", ["The requester cannot approve its own payment."]);
    if (now < this.highWater) return holdAgain("The clock went backwards; release waits until it catches up.");
    this.highWater = now;
    if (now < h.notBefore) return holdAgain("The hold delay has not passed; earliest release " + new Date(h.notBefore).toISOString() + ".");
    if (quorum?.policy_sha256 !== quorumPolicyHash(policy)) return rec("refuse", ["The approvals are for another policy."]);
    const f = verifyQuorumOverHash(policy, h.digest, quorum);
    if (!f.valid) return holdAgain("The approvals do not meet the quorum (" + f.reason + ").");
    this.holds.delete(holdId);
    this.spend.push({ at: now, authority: h.authority.id, amount: h.amount });
    return rec("allow", [], { signing_request: h.signing, quorum: { policy_sha256: quorum.policy_sha256, signed: f.signed } });
  }
}
