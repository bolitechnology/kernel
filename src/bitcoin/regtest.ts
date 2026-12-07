// SPDX-License-Identifier: MIT OR Apache-2.0
// A regtest dry run. Starts a throwaway bitcoind in regtest mode (from PATH, or inside WSL when BOLI_BITCOIND_WSL names
// the binary there), funds a vault output, and asks the node whether the transaction a solver's witness would produce
// is acceptable: fee, size and standardness via testmempoolaccept. Regtest coins only. With a MockSolver this checks the
// shape and the limits of a spend, not any signature scheme.

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import type { SolverPort, SpendTemplate } from "./solver.ts";
import { buildTx, type BuiltTx } from "./tx.ts";

export interface NodeCommand { argv: string[]; kind: "path" | "wsl"; dataDir: (name: string) => string }

/** Finds a bitcoind; returns null when there is none, which is how tests decide to skip. */
export function findBitcoind(): NodeCommand | null {
  const wslBin = process.env["BOLI_BITCOIND_WSL"];
  if (wslBin) {
    try { execFileSync("wsl", ["-d", process.env["BOLI_WSL_DISTRO"] ?? "Ubuntu", "--", wslBin, "--version"], { stdio: "ignore", timeout: 30000 }); return { kind: "wsl", argv: ["wsl", "-d", process.env["BOLI_WSL_DISTRO"] ?? "Ubuntu", "--", wslBin], dataDir: (n) => `/tmp/${n}` }; } catch { return null; }
  }
  try { execFileSync("bitcoind", ["--version"], { stdio: "ignore", timeout: 30000 }); return { kind: "path", argv: ["bitcoind"], dataDir: (n) => mkdtempSync(join(tmpdir(), n + "-")) }; } catch { return null; }
}

export class RegtestNode {
  private child: ChildProcess | null = null;
  private readonly port: number;
  private readonly auth = "Basic " + Buffer.from("boli:boli-regtest-only").toString("base64");
  private id = 0;
  private readonly cmd: NodeCommand;
  constructor(cmd: NodeCommand, port = 18943) { this.cmd = cmd; this.port = port; }

  async start(): Promise<void> {
    const dir = this.cmd.dataDir(`boli-regtest-${process.pid}-${Date.now()}`);
    const args = ["-regtest", "-server=1", "-listen=0", `-datadir=${dir}`, "-rpcuser=boli", "-rpcpassword=boli-regtest-only", `-rpcport=${this.port}`, "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", "-fallbackfee=0.0002", "-printtoconsole=0"];
    // Inside WSL the data directory must exist first: make it, then replace the shell with the node.
    const argv = this.cmd.kind === "wsl" ? [...this.cmd.argv.slice(0, -2), "--exec", "bash", "-c", 'mkdir -p "$0" && exec "$@"', dir, this.cmd.argv.at(-1)!, ...args] : [...this.cmd.argv, ...args];
    this.child = spawn(argv[0]!, argv.slice(1), { stdio: "ignore" });
    for (let i = 0; i < 60; i++) { // bounded startup wait, not a status poll
      try { await this.rpc("getblockchaininfo"); return; } catch { await new Promise((r) => setTimeout(r, 500)); }
    }
    throw new Error("bitcoind did not accept RPC within 30 seconds");
  }
  async stop(): Promise<void> { try { await this.rpc("stop"); } catch { /* already gone */ } this.child?.kill(); }

  async rpc<T = any>(method: string, params: unknown[] = [], wallet?: string): Promise<T> {
    const r = await fetch(`http://127.0.0.1:${this.port}/${wallet ? "wallet/" + wallet : ""}`, { method: "POST", headers: { authorization: this.auth, "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "1.0", id: ++this.id, method, params }), signal: AbortSignal.timeout(20000) });
    const j: any = await r.json();
    if (j.error) throw new Error(`${method}: ${j.error.message}`);
    return j.result as T;
  }
}

export interface DryRunReport { mined?: boolean; blockHash?: string; solverMs?: number; trials?: number; bitLevel?: string; txid: string; vsize: number; weight: number; feeSats: bigint; feeRateSatPerVb: number; allowed: boolean; rejectReason: string | null }

/** Funds `valueSats` to the solver's witness script on regtest, builds the spend its witness would give, and tests acceptance. */
export async function dryRun(node: RegtestNode, solver: SolverPort & { witnessScript(): string }, opts: { valueSats: bigint; feeSats: bigint; bitLevel?: string; mine?: boolean }): Promise<{ report: DryRunReport; tx: BuiltTx; template: SpendTemplate }> {
  await node.rpc("createwallet", ["w"]);
  const mineTo: string = await node.rpc("getnewaddress", [], "w");
  await node.rpc("generatetoaddress", [101, mineTo], "w");
  const vault = await node.rpc("decodescript", [solver.witnessScript()]);
  const btc = (s: bigint) => (Number(s) / 1e8).toFixed(8);
  const fundTxid: string = await node.rpc("sendtoaddress", [vault.segwit.address, btc(opts.valueSats)], "w");
  await node.rpc("generatetoaddress", [1, mineTo], "w");
  const fund = (await node.rpc("gettransaction", [fundTxid, true, true], "w")).decoded;
  const vout = fund.vout.find((o: any) => o.scriptPubKey.hex === vault.segwit.hex).n;
  const dest: string = await node.rpc("getnewaddress", [], "w");
  const destSpk: string = (await node.rpc("getaddressinfo", [dest], "w")).scriptPubKey;
  const template: SpendTemplate = {
    inputs: [{ txid: fundTxid, vout, valueSats: opts.valueSats }],
    outputs: [{ scriptPubKey: destSpk, valueSats: opts.valueSats - opts.feeSats, label: "regtest destination" }],
    feeSats: opts.feeSats,
    // Stand-in digest for the dry run: the mock does not use it as a real sighash.
    sighash: createHash("sha256").update(`${fundTxid}:${vout}`).digest("hex"),
  };
  const res = await solver.solve(template, opts.bitLevel ?? "segwit-88");
  if (!res.ok) throw new Error(`solver failed: ${res.reason}`);
  const tx = buildTx(template, res.witness);
  const [t] = await node.rpc<any[]>("testmempoolaccept", [[tx.hex]]);
  const fee = t.fees ? BigInt(Math.round(t.fees.base * 1e8)) : opts.feeSats;
  const vs = t.vsize ?? tx.vsize;
  let mined: boolean | undefined, blockHash: string | undefined;
  if (opts.mine && t.allowed) {
    const sent: string = await node.rpc("sendrawtransaction", [tx.hex]);
    [blockHash] = await node.rpc<string[]>("generatetoaddress", [1, mineTo], "w");
    const blk = await node.rpc("getblock", [blockHash]);
    mined = blk.tx.includes(sent);
  }
  return { tx, template, report: { mined, blockHash, solverMs: res.solverMs, trials: res.trials, bitLevel: res.bitLevel, txid: tx.txid, vsize: vs, weight: tx.weight, feeSats: fee, feeRateSatPerVb: Number(fee) / vs, allowed: !!t.allowed, rejectReason: t["reject-reason"] ?? null } };
}
