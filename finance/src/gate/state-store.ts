// SPDX-License-Identifier: MIT OR Apache-2.0
// Durable state for the gate: nonces, spend history, holds and the audit chain head.
// Synchronous on purpose: the gate returns allow only after the records behind it are stored.
// Single process, no cross-process locking (see README).

import { closeSync, existsSync, fsyncSync, ftruncateSync, openSync, readFileSync, writeSync } from "node:fs";
import { sha256Hex } from "../../../common/canonical.ts";
import { verifyAuditChain } from "../../../src/pure/audit-chain.ts";
import type { AuditRow } from "../../../src/pure/audit-chain.ts";
import type { Authority, Instruction, SigningRequest } from "./gate.ts";

export interface Hold {
  id: string; digest: string; instruction: Instruction; authority: Authority; amount: bigint; notBefore: number;
  signing: SigningRequest; clear: string[];
  /** The beneficiary was not on the allow list when the hold was made. Drives the approval tier. */
  newPayee: boolean;
  /** Epoch ms after which approvals for this hold are void. Bound into the approval digest. */
  approvalExpiry: number;
}
export interface SpendRow { at: number; authority: string; amount: bigint }
/** What the caller keeps outside the store (another disk, a log service) to detect truncation or rollback. */
export interface HighWater { seq: number; head: string | null }

export interface StateStore {
  hasNonce(key: string): boolean;
  addNonce(key: string): void;
  spentSince(authority: string, sinceMs: number): bigint;
  addSpend(row: SpendRow): void;
  getHold(id: string): Hold | undefined;
  putHold(h: Hold): void;
  deleteHold(id: string): void;
  holdIds(): string[];
  appendAudit(row: AuditRow): void;
  auditRows(): readonly AuditRow[];
  highWater(): HighWater;
}

export type StoreReason = "rollback" | "corrupt" | "chain";
export class StoreRefusal extends Error {
  readonly reason: StoreReason;
  constructor(reason: StoreReason, message: string) { super(message); this.name = "StoreRefusal"; this.reason = reason; }
}

/** The audit head as a high-water mark. */
export function highWaterOf(rows: readonly AuditRow[]): HighWater {
  const last = rows[rows.length - 1];
  return { seq: last ? last.seq : 0, head: last ? last.entry_hash : null };
}

/** Throws if the rows are behind or off the mark: fewer entries than acknowledged, or the entry at the mark has another hash. */
export function checkHighWater(rows: readonly AuditRow[], mark: HighWater): void {
  if (rows.length < mark.seq) throw new StoreRefusal("rollback", `The store holds ${rows.length} audit entries but ${mark.seq} were acknowledged: it was truncated or rolled back.`);
  const at = mark.seq === 0 ? null : rows[mark.seq - 1]!.entry_hash;
  if (at !== mark.head) throw new StoreRefusal("rollback", "The audit chain does not contain the acknowledged head: the store is another history.");
}

export class MemoryStateStore implements StateStore {
  private readonly nonces = new Set<string>();
  private readonly spend: SpendRow[] = [];
  private readonly holds = new Map<string, Hold>();
  private readonly rows: AuditRow[] = [];
  hasNonce(k: string): boolean { return this.nonces.has(k); }
  addNonce(k: string): void { this.nonces.add(k); }
  spentSince(a: string, since: number): bigint { return this.spend.filter((s) => s.authority === a && s.at > since).reduce((t, s) => t + s.amount, 0n); }
  addSpend(r: SpendRow): void { this.spend.push(r); }
  getHold(id: string): Hold | undefined { return this.holds.get(id); }
  putHold(h: Hold): void { this.holds.set(h.id, h); }
  deleteHold(id: string): void { this.holds.delete(id); }
  holdIds(): string[] { return [...this.holds.keys()]; }
  appendAudit(r: AuditRow): void { this.rows.push(r); }
  auditRows(): readonly AuditRow[] { return this.rows; }
  highWater(): HighWater { return highWaterOf(this.rows); }
}

type Rec =
  | { t: "nonce"; k: string }
  | { t: "spend"; row: SpendRow }
  | { t: "hold_put"; hold: Hold }
  | { t: "hold_del"; id: string }
  | { t: "audit"; row: AuditRow };

const enc = (x: unknown): string => JSON.stringify(x, (_k, v) => typeof v === "bigint" ? { $big: v.toString() } : v);
const dec = (s: string): unknown => JSON.parse(s, (_k, v) => v && typeof v === "object" && typeof v.$big === "string" && Object.keys(v).length === 1 ? BigInt(v.$big) : v);

export interface FileStoreOptions {
  /** The mark the caller kept from the last run. null means none is known: rollback to any consistent point is then undetectable. */
  highWater: HighWater | null;
  /** Test hook: called after a record is written and fsynced, before the store method returns. Throwing simulates a crash there. */
  afterAppend?: (rec: { t: string }) => void;
}

/**
 * Append-only journal, one line per record: `<sha256 of body> <body>\n`, body = {s: line number, p: previous line hash, r: record}.
 * Every mutation is written and fsynced before the method returns, so the gate has stored what it is about to acknowledge.
 * A crash after the append and before the gate returns leaves the record: the nonce stays used and the spend stays counted (fail closed).
 */
export class FileStateStore implements StateStore {
  private readonly mem = new MemoryStateStore();
  private readonly fd: number;
  private seq = 0;
  private prev = "";
  private readonly hook?: (rec: { t: string }) => void;
  /** True if an unfinished last line (never acknowledged) was cut off on open. */
  readonly repairedTail: boolean;

  readonly path: string;
  constructor(path: string, opts: FileStoreOptions) {
    this.path = path;
    this.hook = opts.afterAppend;
    const text = existsSync(path) ? readFileSync(path, "utf8") : "";
    const end = text.lastIndexOf("\n") + 1; // bytes up to the last complete line
    const lines = text.slice(0, end).split("\n").slice(0, -1);
    for (const line of lines) {
      const sp = line.indexOf(" ");
      const body = sp < 0 ? "" : line.slice(sp + 1);
      if (sp < 0 || sha256Hex(body) !== line.slice(0, sp)) throw new StoreRefusal("corrupt", `Journal line ${this.seq + 1} fails its hash: the file was altered.`);
      const o = dec(body) as { s: number; p: string; r: Rec };
      if (o.s !== this.seq + 1 || o.p !== this.prev) throw new StoreRefusal("corrupt", `Journal line ${this.seq + 1} does not follow the line before it: a line was removed or reordered.`);
      this.apply(o.r);
      this.seq = o.s; this.prev = line.slice(0, sp);
    }
    this.repairedTail = Buffer.byteLength(text, "utf8") > Buffer.byteLength(text.slice(0, end), "utf8");
    const chain = verifyAuditChain([...this.mem.auditRows()]);
    if (!chain.ok) throw new StoreRefusal("chain", `The audit chain fails at seq ${chain.first_bad_seq} (${chain.reason}).`);
    if (opts.highWater) checkHighWater(this.mem.auditRows(), opts.highWater);
    if (this.repairedTail) {
      // Truncate through a read-write handle: an append-mode handle cannot be truncated on Windows (EPERM).
      const f = openSync(path, "r+");
      try { ftruncateSync(f, Buffer.byteLength(text.slice(0, end), "utf8")); fsyncSync(f); } finally { closeSync(f); }
    }
    this.fd = openSync(path, "a+");
  }

  private apply(r: Rec): void {
    switch (r.t) {
      case "nonce": this.mem.addNonce(r.k); break;
      case "spend": this.mem.addSpend(r.row); break;
      case "hold_put": this.mem.putHold(r.hold); break;
      case "hold_del": this.mem.deleteHold(r.id); break;
      case "audit": this.mem.appendAudit(r.row); break;
    }
  }
  private append(r: Rec): void {
    const body = enc({ s: this.seq + 1, p: this.prev, r });
    const h = sha256Hex(body);
    writeSync(this.fd, h + " " + body + "\n");
    fsyncSync(this.fd); // durable before the in-memory state changes and before anything is returned
    this.seq++; this.prev = h;
    this.apply(r);
    this.hook?.(r);
  }
  close(): void { closeSync(this.fd); }

  hasNonce(k: string): boolean { return this.mem.hasNonce(k); }
  addNonce(k: string): void { this.append({ t: "nonce", k }); }
  spentSince(a: string, since: number): bigint { return this.mem.spentSince(a, since); }
  addSpend(row: SpendRow): void { this.append({ t: "spend", row }); }
  getHold(id: string): Hold | undefined { return this.mem.getHold(id); }
  putHold(hold: Hold): void { this.append({ t: "hold_put", hold }); }
  deleteHold(id: string): void { this.append({ t: "hold_del", id }); }
  holdIds(): string[] { return this.mem.holdIds(); }
  appendAudit(row: AuditRow): void { this.append({ t: "audit", row }); }
  auditRows(): readonly AuditRow[] { return this.mem.auditRows(); }
  highWater(): HighWater { return this.mem.highWater(); }
}
