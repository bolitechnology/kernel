// SPDX-License-Identifier: MIT OR Apache-2.0
// Experimental: threshold ML-DSA-65 with every share holder in its own process.
//
// Each party is one run of the Go program in "party" mode holding one share; the coordinator
// here only carries the three round messages between them over their pipes and asks anyone to
// combine. The coordinator never sees a share after handing it to its party, and a party never
// sees another party's share. This is a local transport for a test of the protocol's shape; a
// deployment needs authenticated channels between machines, which are not built.
// Limits as in threshold-mldsa.ts: trusted dealer, at most 6 parties, unaudited research code.

import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { verifySignature } from "../schemes.ts";
import type { ThresholdSignature } from "./threshold-mldsa.ts";

const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");

/** Answers come as JSON lines; the reference prints its parameter-set name first, so other lines are skipped. */
function lastJson<T>(stdout: string): T {
  const line = stdout.trim().split("\n").filter((l) => l.startsWith("{")).at(-1);
  if (!line) throw new Error("threshold-mldsa: no answer");
  return JSON.parse(line) as T;
}

function once<T>(binary: string, mode: string, input: unknown): T {
  const run = spawnSync(binary, [mode], { input: JSON.stringify(input), encoding: "utf8", timeout: 120_000, maxBuffer: 1 << 22 });
  if (run.error) throw new Error(`threshold-mldsa: ${run.error.message}`);
  if (run.status !== 0) throw new Error(`threshold-mldsa: ${run.stderr.trim() || `exit ${run.status}`}`);
  return lastJson<T>(run.stdout);
}

/** The dealer step: makes n shares and the public key. Share i is for party i only. */
export function thresholdDeal(binary: string, group: { t: number; n: number; seed?: string }): { publicKey: string; shares: string[] } {
  const out = once<{ public_key: string; shares: string[] }>(binary, "deal", { t: group.t, n: group.n, seed: group.seed ?? "" });
  return { publicKey: out.public_key, shares: out.shares };
}

class Party {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly waiting: { resolve(v: Record<string, unknown>): void; reject(e: Error): void }[] = [];
  private readonly arrived: Record<string, unknown>[] = [];
  private stderr = "";
  private closed = false;
  readonly pid: number | undefined;

  constructor(binary: string, init: unknown) {
    this.child = spawn(binary, ["party"]);
    this.pid = this.child.pid;
    this.child.stderr.on("data", (d: Buffer) => { this.stderr += d.toString(); });
    createInterface({ input: this.child.stdout }).on("line", (line) => {
      if (!line.startsWith("{")) return;
      const value = JSON.parse(line) as Record<string, unknown>;
      const next = this.waiting.shift();
      if (next) next.resolve(value);
      else this.arrived.push(value);
    });
    const fail = (e?: Error) => {
      this.closed = true;
      for (const w of this.waiting.splice(0)) w.reject(e ?? new Error(`threshold-mldsa party: ${this.stderr.trim() || "stopped"}`));
    };
    this.child.on("error", fail);
    this.child.on("close", () => fail());
    this.child.stdin.on("error", () => { /* reported through close */ });
    this.child.stdin.write(JSON.stringify(init) + "\n");
  }

  answer(): Promise<Record<string, unknown>> {
    const early = this.arrived.shift();
    if (early) return Promise.resolve(early);
    if (this.closed) return Promise.reject(new Error(`threshold-mldsa party: ${this.stderr.trim() || "stopped"}`));
    return new Promise((resolve, reject) => { this.waiting.push({ resolve, reject }); });
  }

  async step(op: "round1" | "round2" | "round3", msgs?: string[]): Promise<string> {
    const reply = this.answer();
    this.child.stdin.write(JSON.stringify({ op, msgs }) + "\n");
    return String((await reply)["msg"]);
  }

  stop(): void { this.child.stdin.end(); }
}

export interface DistributedRequest {
  t: number;
  n: number;
  /** Which t share holders sign: distinct indexes below n, ascending. */
  signers: number[];
  /** One share for each signer, in the same order, as the dealer gave them. */
  shares: string[];
  publicKey: string;
  message: Uint8Array;
  context?: Uint8Array;
  maxAttempts?: number;
}

/** Runs one signing with one process per share holder. Returns the signature and the process ids that took part. */
export async function thresholdSignDistributed(binary: string, request: DistributedRequest): Promise<ThresholdSignature & { processes: number[] }> {
  const message = b64(request.message), context = b64(request.context ?? new Uint8Array());
  const parties = request.signers.map((_, i) => new Party(binary, { t: request.t, n: request.n, signers: request.signers, share: request.shares[i], message, context }));
  try {
    await Promise.all(parties.map((p) => p.answer())); // each party says it is ready
    for (let attempt = 1; attempt <= (request.maxAttempts ?? 200); attempt++) {
      const hashes = await Promise.all(parties.map((p) => p.step("round1")));
      const commitments = await Promise.all(parties.map((p) => p.step("round2", hashes)));
      const responses = await Promise.all(parties.map((p) => p.step("round3", commitments)));
      const out = once<{ ok: boolean; signature?: string }>(binary, "combine", { t: request.t, n: request.n, public_key: request.publicKey, message, context, commitments, responses });
      if (!out.ok || !out.signature) continue; // a rejected attempt is part of the protocol
      if (!verifySignature("ml-dsa-65", request.publicKey, request.message, out.signature, request.context)) throw new Error("threshold-mldsa: the signature did not verify");
      return { scheme: "ml-dsa-65", t: request.t, n: request.n, signers: request.signers, publicKey: request.publicKey, signature: out.signature, attempts: attempt, processes: parties.map((p) => p.pid ?? -1) };
    }
    throw new Error("threshold-mldsa: no signature within the attempt limit");
  } finally {
    for (const p of parties) p.stop();
  }
}
