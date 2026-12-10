// SPDX-License-Identifier: MIT OR Apache-2.0
// The state ledger for one-time and stateful keys, scheme-agnostic. A key is registered with its scheme and its
// number of uses; an index is reserved for one request before anything is signed; the signed receipt from the
// signer marks it used; revocation burns what remains. Every record is attested (core spec 15) and checked by the
// same rules the conformance vectors pin (src/pure/state-ledger.ts). Test mode: nothing here moves money.
//
// What it guarantees: no index is reserved or used for two requests in any ledger this service holds, and a
// reservation is the precondition for a signature to be accepted. What it cannot know: whether the signer signed
// the same index somewhere else, or restored an older copy of its key. Every receipt this ledger saw is unique.

import { canonicalJson, sha256Hex } from "../../common/canonical.ts";
import { ZERO_HASH, applyRecord, attestationText, emptyProgress, type AttesterKey, type StateKeyRule, type StateProgress, type StateReason, type StateRecord } from "../pure/state-ledger.ts";
import { STATE_REPORT_FORMAT, judgeStateReport, stateLost, stateReportText, type FallbackKey, type LedgerView, type LossReason, type ReportFinding, type StateEvent, type StateReport } from "../pure/state-safety.ts";
import { VERIFIABLE_SCHEMES, verifySignature, type KeyMaterial } from "../signer/schemes.ts";
import authSchemes from "../signer/auth-schemes.json" with { type: "json" };

export const LEDGER_KEY_ID = "ledger";

/** A refusal the ledger makes before writing anything. `reason` is a state reason or one of the extra ones below. */
export class StateRefusal extends Error {
  readonly reason: StateReason | "unknown_key" | "unknown_scheme" | "stateless_scheme" | "exists" | "no_reservation" | "request_mismatch" | "signature" | "exhausted" | "bad_input" | "state_lost" | "no_fallback" | "state_not_lost";
  constructor(reason: StateRefusal["reason"], message: string) { super(message); this.reason = reason; }
}

export interface StateKey {
  id: string; scheme: string; uses: number;
  /** The key the signatures are checked against (the scheme's own text form), when the client registers it. */
  publicKey: string | null;
  signerKey: AttesterKey;
  records: StateRecord[];
  /** A stateless scheme to fall back to when the state of this key is lost. */
  fallback: FallbackKey | null;
  /** Signer reports, a loss of state and uses of the fallback, in order. Only ever added to. */
  events: StateEvent[];
}

interface Held { key: StateKey; progress: StateProgress }
type Descriptor = { state: string; key_uses: { kind: string; uses?: number }; family: string };
const registry = authSchemes as unknown as Record<string, Descriptor>;

export const isStatefulScheme = (id: string): boolean => registry[id] !== undefined && registry[id]!.state !== "none";
export const maxUses = (id: string): number => { const d = registry[id]; return d?.key_uses.kind === "limited" ? d.key_uses.uses! : 4294967296; };

export class StateLedger {
  private readonly keys = new Map<string, Held>();
  private readonly operator: KeyMaterial;
  /** Records written since the last `takeNew`: key id and the records after the ones already stored. */
  private readonly stored = new Map<string, number>();
  private readonly storedEvents = new Map<string, number>();
  private readonly registered = new Set<string>();

  constructor(operator: KeyMaterial) {
    if (operator.schemeId !== "ed25519") throw new Error("the ledger operator key is an ed25519 key");
    this.operator = operator;
  }

  /** The key a verifier needs to check reserved and burned records. */
  get operatorKey(): AttesterKey { return { id: LEDGER_KEY_ID, algorithm: this.operator.schemeId, public_key: this.operator.publicKey }; }

  private attest(body: Omit<StateRecord, "attestation" | "attested_by">): StateRecord {
    const full = { ...body, attested_by: LEDGER_KEY_ID };
    return { ...full, attestation: this.operator.sign(Buffer.from(attestationText(full))) };
  }
  private keysFor(k: StateKey): AttesterKey[] { return [this.operatorKey, k.signerKey]; }
  private rule(k: StateKey): StateKeyRule { return { id: k.id, uses: k.uses, signer_key: k.signerKey.id }; }
  private held(id: string): Held { const h = this.keys.get(id); if (!h) throw new StateRefusal("unknown_key", `No state key ${id}.`); return h; }

  /** Rebuilds a key and its records as the store holds them. The records are checked again. */
  restore(input: Omit<StateKey, "fallback" | "events"> & { fallback?: FallbackKey | null; events?: StateEvent[] }, alreadyStored: number, floor?: { records: number; counter: number }): void {
    // A snapshot older than what was already stored or acknowledged would hand out indices that were signed since: refuse it.
    if (input.records.length < alreadyStored) throw new StateRefusal("rollback", `Restored ${input.id} holds ${input.records.length} records but ${alreadyStored} were stored: the snapshot is older than the store.`);
    if (floor && (input.records.length < floor.records || input.records.reduce((m, r) => Math.max(m, r.counter), 0) < floor.counter)) throw new StateRefusal("rollback", `Restored ${input.id} is behind the high-water mark (${floor.records} records, counter ${floor.counter}).`);
    const key: StateKey = { ...input, fallback: input.fallback ?? null, events: input.events ?? [] };
    this.storedEvents.set(key.id, key.events.length);
    const progress = emptyProgress();
    for (const r of key.records) { const bad = applyRecord(this.rule(key), this.keysFor(key), progress, r); if (bad) throw new Error(`stored state of ${key.id} is not consistent: ${bad}`); }
    this.keys.set(key.id, { key, progress });
    this.stored.set(key.id, alreadyStored);
    this.registered.add(key.id);
  }

  register(input: { id: string; scheme: string; uses?: number; publicKey?: string | null; signerKey: AttesterKey; fallback?: FallbackKey | null }): StateKey {
    if (this.keys.has(input.id)) throw new StateRefusal("exists", `A state key ${input.id} exists.`);
    if (!registry[input.scheme]) throw new StateRefusal("unknown_scheme", `Not a scheme: ${input.scheme}.`);
    if (!isStatefulScheme(input.scheme)) throw new StateRefusal("stateless_scheme", `${input.scheme} keeps no state: a ledger is for one-time and limited-use schemes.`);
    const cap = maxUses(input.scheme);
    const uses = input.uses ?? cap;
    if (!Number.isSafeInteger(uses) || uses < 1 || uses > cap) throw new StateRefusal("bad_input", `uses must be from 1 to ${cap} for ${input.scheme}.`);
    if (input.signerKey.id === LEDGER_KEY_ID) throw new StateRefusal("bad_input", `The signer's attestation key cannot be called ${LEDGER_KEY_ID}.`);
    const fallback = input.fallback ?? null;
    if (fallback !== null) {
      // The fallback must have no state to lose and must not be classical: it stands in for a post-quantum key.
      const d = registry[fallback?.scheme] as (Descriptor & { adversary?: string }) | undefined;
      if (!d || d.state !== "none" || d.adversary === "classical" || !(VERIFIABLE_SCHEMES as readonly string[]).includes(fallback.scheme) || typeof fallback.public_key !== "string" || fallback.public_key === "")
        throw new StateRefusal("bad_input", "The fallback must be a key of a stateless post-quantum scheme this service verifies (for example slh-dsa-sha2-128s).");
    }
    const key: StateKey = { id: input.id, scheme: input.scheme, uses, publicKey: input.publicKey ?? null, signerKey: input.signerKey, records: [], fallback, events: [] };
    this.keys.set(key.id, { key, progress: emptyProgress() });
    return key;
  }

  list(): StateKey[] { return [...this.keys.values()].map((h) => h.key); }
  get(id: string): { key: StateKey; progress: StateProgress } { return this.held(id); }

  /** Index state for a key: how many are free, reserved, used and burned. */
  summary(id: string): { uses: number; reserved: number; used: number; burned: number; free: number; counter: number } {
    const { key, progress } = this.held(id);
    let reserved = 0, used = 0;
    for (const v of progress.seen.values()) v.used ? used++ : reserved++;
    const limit = progress.burnedFrom ?? key.uses;
    const burned = key.uses - limit;
    return { uses: key.uses, reserved, used, burned, free: Math.max(0, limit - progress.seen.size), counter: progress.counter };
  }

  /** The index reserved or used for this request, if any. */
  reservationFor(id: string, requestSha256: string): { index: number; used: boolean } | null {
    const { progress } = this.held(id);
    for (const [index, v] of progress.seen) if (v.hash === requestSha256) return { index, used: v.used };
    return null;
  }

  /**
   * Reserves an index for a request before anything is signed. The same request again gets the same index and writes
   * nothing. A different request for an index already taken is refused: for a one-time key that is every second request.
   */
  /** True once the state of the key was lost: it signs nothing more; only its stateless fallback, if it has one, can stand in. */
  isLost(id: string): boolean { return stateLost(this.held(id).key.events); }

  /** What the ledger knows, as a signer's report is judged against it. */
  view(id: string): LedgerView {
    const { key, progress } = this.held(id);
    const used: number[] = [], reserved: number[] = [];
    for (const [index, v] of progress.seen) (v.used ? used : reserved).push(index);
    const last = key.events.findLast((e) => e.kind === "report" && e.finding.status === "consistent") as Extract<StateEvent, { kind: "report" }> | undefined;
    return { uses: key.uses, used: used.sort((a, b) => a - b), reserved: reserved.sort((a, b) => a - b), counter: progress.counter, last_report: last ? { next_index: last.report.next_index, counter: last.report.counter } : null };
  }

  /**
   * Takes the signer's signed account of its state. A report that agrees with the ledger is kept. One that could hide a
   * reuse (a counter or index that went back, or a signature at an index the ledger never reserved) means the state is
   * lost: every index left is closed and the key signs nothing more.
   */
  reportState(id: string, report: StateReport): { finding: ReportFinding; closed: StateRecord | null } {
    const h = this.held(id);
    if (!report || report.format !== STATE_REPORT_FORMAT || report.key_id !== id || typeof report.at !== "string" || typeof report.attestation !== "string") throw new StateRefusal("malformed", "Not a state report for this key.");
    if (report.attested_by !== h.key.signerKey.id) throw new StateRefusal("attester", "The report is not attested by this key's signer.");
    const { attestation, ...body } = report;
    if (!verifySignature(h.key.signerKey.algorithm, h.key.signerKey.public_key, Buffer.from(stateReportText(body)), attestation)) throw new StateRefusal("attestation", "The report's attestation does not verify under the signer's key.");
    const finding = judgeStateReport(this.view(id), report);
    if (finding.status === "malformed") throw new StateRefusal("malformed", "The report's index or counter is not a whole number within the key's uses.");
    h.key.events.push({ kind: "report", report, finding });
    return { finding, closed: finding.status === "state_lost" ? this.lose(h, finding.reason) : null };
  }

  /** The holder says the state is lost (a device died, a backup was restored): the same end as a report that shows it. */
  declareLost(id: string): StateRecord | null {
    const h = this.held(id);
    if (stateLost(h.key.events)) throw new StateRefusal("state_lost", "The state of this key is already lost.");
    return this.lose(h, "declared");
  }

  private lose(h: Held, reason: LossReason | "declared"): StateRecord | null {
    if (stateLost(h.key.events)) return null;
    // Close every index that has no recorded use, reserved ones included: a reservation may already have been signed.
    let from = 0;
    for (const [index, v] of h.progress.seen) if (v.used && index >= from) from = index + 1;
    let closed: StateRecord | null = null;
    if (from < (h.progress.burnedFrom ?? h.key.uses)) {
      try { closed = this.append(h, { key_id: h.key.id, index: from, request_sha256: ZERO_HASH, status: "burned", counter: h.progress.counter }); }
      catch { /* the record rules do not allow a burn at this index (it is reserved): the loss itself, recorded below, still stops every use */ }
    }
    h.key.events.push({ kind: "state_lost", reason, closed_from: closed ? from : null });
    return closed;
  }

  /**
   * A signature by the key's stateless fallback over a request, accepted only once the state is lost. Nothing is
   * reserved: the fallback scheme has no state.
   */
  fallbackUse(id: string, input: { request: unknown; signature: string }): { request_sha256: string; scheme: string } {
    const h = this.held(id);
    if (!stateLost(h.key.events)) throw new StateRefusal("state_not_lost", "The fallback is for a key whose state is lost; this key's state is intact.");
    if (!h.key.fallback) throw new StateRefusal("no_fallback", "This key was registered without a stateless fallback.");
    const text = canonicalJson(input.request), request_sha256 = sha256Hex(text);
    if (typeof input.signature !== "string" || !verifySignature(h.key.fallback.scheme, h.key.fallback.public_key, Buffer.from(text), input.signature)) throw new StateRefusal("signature", `The signature does not verify under the fallback key (${h.key.fallback.scheme}).`);
    h.key.events.push({ kind: "fallback_use", request_sha256, signature_sha256: sha256Hex(input.signature), scheme: h.key.fallback.scheme });
    return { request_sha256, scheme: h.key.fallback.scheme };
  }

  reserve(id: string, requestSha256: string, index?: number): { record: StateRecord; created: boolean } {
    const h = this.held(id);
    if (stateLost(h.key.events)) throw new StateRefusal("state_lost", "The state of this key is lost: it signs nothing more.");
    if (!/^[0-9a-f]{64}$/.test(requestSha256) || requestSha256 === ZERO_HASH) throw new StateRefusal("bad_input", "request_sha256 must be 64 lowercase hex characters.");
    const mine = this.reservationFor(id, requestSha256);
    if (mine) {
      if (index !== undefined && index !== mine.index) throw new StateRefusal("reuse", `This request already holds index ${mine.index}.`);
      return { record: h.key.records.findLast((r) => r.index === mine.index && r.status === "reserved")!, created: false };
    }
    const limit = h.progress.burnedFrom ?? h.key.uses;
    let at = index;
    if (at === undefined) { at = 0; while (at < limit && h.progress.seen.has(at)) at++; }
    if (index !== undefined && (!Number.isSafeInteger(at) || at < 0 || at >= h.key.uses)) throw new StateRefusal("index_out_of_range", `Index ${at} is outside the key's ${h.key.uses} uses.`);
    if (at! >= limit) {
      if (h.progress.burnedFrom !== null) throw new StateRefusal("use_after_burn", `Every index from ${h.progress.burnedFrom} up is burned and the lower ones are taken.`);
      throw new StateRefusal(h.key.uses === 1 ? "reuse" : "exhausted", h.key.uses === 1 ? "This one-time key is already reserved or used for another request." : "Every index of this key is taken.");
    }
    if (h.progress.seen.has(at!)) throw new StateRefusal("reuse", h.key.uses === 1 ? "This one-time key is already reserved or used for another request." : `Index ${at} is already taken by another request.`);
    return { record: this.append(h, { key_id: id, index: at, request_sha256: requestSha256, status: "reserved", counter: h.progress.seen.size + 1 }), created: true };
  }

  /**
   * Marks a reserved index used from the signer's own receipt: the request (hashed again here), the signature over its
   * canonical text under the key's public key, and the signer's attested record. Nothing is written unless all of it holds.
   */
  markUsed(id: string, input: { request: unknown; signature: string; index: number; counter: number; attestation: string }): StateRecord {
    const h = this.held(id);
    if (stateLost(h.key.events)) throw new StateRefusal("state_lost", "The state of this key is lost: no further use is recorded.");
    const text = canonicalJson(input.request);
    const requestSha256 = sha256Hex(text);
    const res = this.reservationFor(id, requestSha256);
    if (!res) throw new StateRefusal("no_reservation", "No index is reserved for this request: reserve first, then sign.");
    if (res.index !== input.index) throw new StateRefusal("request_mismatch", `The reservation is for index ${res.index}, not ${input.index}.`);
    if (res.used) throw new StateRefusal("status_transition", "This index is already used.");
    if (h.key.publicKey && !verifySignature(h.key.scheme, h.key.publicKey, Buffer.from(text), input.signature)) throw new StateRefusal("signature", `The signature does not verify under the key's public key (${h.key.scheme}).`);
    const record: StateRecord = { key_id: id, index: input.index, request_sha256: requestSha256, status: "used", counter: input.counter, attested_by: h.key.signerKey.id, attestation: input.attestation };
    const bad = applyRecord(this.rule(h.key), this.keysFor(h.key), cloneProgress(h.progress), record);
    if (bad) throw new StateRefusal(bad, `The signer's record is refused: ${bad}.`);
    applyRecord(this.rule(h.key), this.keysFor(h.key), h.progress, record);
    h.key.records.push(record);
    return record;
  }

  /** Burns this index and every higher one: what a revocation does with the rest of a key. Default: the first index nobody holds. */
  burn(id: string, fromIndex?: number): StateRecord {
    const h = this.held(id);
    let at = fromIndex;
    if (at === undefined) { at = 0; while (at < h.key.uses && h.progress.seen.has(at)) at++; }
    if (!Number.isSafeInteger(at) || at < 0 || at >= h.key.uses) throw new StateRefusal("index_out_of_range", "Nothing is left to burn.");
    return this.append(h, { key_id: id, index: at, request_sha256: ZERO_HASH, status: "burned", counter: h.progress.counter });
  }

  private append(h: Held, body: Omit<StateRecord, "attestation" | "attested_by">): StateRecord {
    const record = this.attest(body);
    const bad = applyRecord(this.rule(h.key), this.keysFor(h.key), h.progress, record);
    if (bad) throw new StateRefusal(bad, `The ledger refuses the record: ${bad}.`);
    h.key.records.push(record);
    return record;
  }

  /** What the store does not hold yet: whole new keys, and records past the stored count. */
  takeNew(): { newKeys: StateKey[]; records: { keyId: string; from: number; records: StateRecord[] }[]; events: { keyId: string; from: number; events: StateEvent[] }[] } {
    const newKeys: StateKey[] = [], records: { keyId: string; from: number; records: StateRecord[] }[] = [], events: { keyId: string; from: number; events: StateEvent[] }[] = [];
    for (const { key } of this.keys.values()) {
      if (!this.registered.has(key.id)) { newKeys.push(key); this.registered.add(key.id); }
      const done = this.stored.get(key.id) ?? 0;
      if (key.records.length > done) { records.push({ keyId: key.id, from: done, records: key.records.slice(done) }); this.stored.set(key.id, key.records.length); }
      const doneEvents = this.storedEvents.get(key.id) ?? 0;
      if (key.events.length > doneEvents) { events.push({ keyId: key.id, from: doneEvents, events: key.events.slice(doneEvents) }); this.storedEvents.set(key.id, key.events.length); }
    }
    return { newKeys, records, events };
  }
}

const cloneProgress = (p: StateProgress): StateProgress => ({ seen: new Map([...p.seen].map(([k, v]) => [k, { ...v }])), burnedFrom: p.burnedFrom, counter: p.counter });
