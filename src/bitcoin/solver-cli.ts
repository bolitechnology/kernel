// SPDX-License-Identifier: MIT OR Apache-2.0
// The owned solver as a SolverPort: runs the `boli-solver` binary (solver/ in this repository, a clean-room Rust
// implementation of the P2WSH introspection-signature search) as a child process. The request goes in as a JSON file, the
// witness comes back on stdout, progress is JSON lines on stderr, and cancel is the AbortSignal (a "cancel" line on the
// child's stdin, then a kill). The key file is the customer-side signer's secret: it never reaches Boli's servers.

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { SolverPort, SolverResult, SpendTemplate } from "./solver.ts";

export interface CliSolverOptions {
  /** Path to the boli-solver binary. */
  binary: string;
  /** Path to the vault's key file (made by `boli-solver keygen`). */
  keysFile: string;
  threads?: number;
  seed?: number;
  /** Search on an OpenCL GPU (the binary must be built with `--features gpu`). `device` is the index `boli-solver devices` lists. */
  gpu?: { device?: number; batchLog2?: number; pauseMs?: number };
  /** Called with {trials, elapsed_ms, rate} about every 250 ms while searching. */
  onProgress?: (p: { trials: number; elapsed_ms: number; rate: number }) => void;
  signal?: AbortSignal;
}

export class CliSolver implements SolverPort {
  readonly id = "boli-solver (clean-room, paper-derived)";
  private readonly o: CliSolverOptions;
  constructor(o: CliSolverOptions) { this.o = o; }

  /** The vault's witness script and scriptPubKey, hex. */
  address(): { witnessScript: string; scriptPubKey: string; scriptBytes: number } {
    const r = spawnSync(this.o.binary, ["address", "--keys", this.o.keysFile], { encoding: "utf8" });
    const j = JSON.parse(r.stdout || "{}");
    if (!j.ok) throw new Error(`boli-solver address failed: ${j.reason ?? r.stderr}`);
    return { witnessScript: j.witness_script, scriptPubKey: j.script_pub_key, scriptBytes: j.script_bytes };
  }
  witnessScript(): string { return this.address().witnessScript; }

  solve(t: SpendTemplate, bitLevel: string): Promise<SolverResult> {
    const dir = mkdtempSync(join(tmpdir(), "boli-solver-"));
    const reqPath = join(dir, "request.json");
    writeFileSync(reqPath, JSON.stringify({
      inputs: t.inputs.map((i) => ({ txid: i.txid, vout: i.vout, value_sats: Number(i.valueSats) })),
      outputs: t.outputs.map((o) => ({ script_pub_key: o.scriptPubKey, value_sats: Number(o.valueSats) })),
      fee_sats: Number(t.feeSats), sighash: t.sighash, bit_level: bitLevel,
    }));
    const args = ["solve", "--keys", this.o.keysFile, "--request", reqPath, "--threads", String(this.o.threads ?? 1), "--seed", String(this.o.seed ?? Date.now() % 1_000_000)];
    const g = this.o.gpu;
    if (g) {
      args.push("--gpu", "--gpu-device", String(g.device ?? 0));
      if (g.batchLog2 !== undefined) args.push("--gpu-batch-log2", String(g.batchLog2));
      if (g.pauseMs !== undefined) args.push("--gpu-pause-ms", String(g.pauseMs));
    }
    return new Promise<SolverResult>((resolve) => {
      const child = spawn(this.o.binary, args, { stdio: ["pipe", "pipe", "pipe"] });
      let out = "", err = "";
      const abort = () => { child.stdin.write("cancel\n"); setTimeout(() => child.kill(), 2000).unref(); };
      if (this.o.signal) { if (this.o.signal.aborted) abort(); else this.o.signal.addEventListener("abort", abort, { once: true }); }
      child.stdout.on("data", (d) => { out += d; });
      child.stderr.on("data", (d) => {
        err += d;
        if (this.o.onProgress) for (const line of String(d).split("\n")) { try { const p = JSON.parse(line)?.progress; if (p) this.o.onProgress(p); } catch { /* partial line */ } }
      });
      child.on("close", () => {
        rmSync(dir, { recursive: true, force: true });
        try {
          const j = JSON.parse(out.trim().split("\n").at(-1) ?? "{}");
          if (!j.ok) return resolve({ ok: false, reason: String(j.reason ?? `solver exited without a result: ${err.slice(-200)}`) });
          resolve({ ok: true, witness: { stack: j.witness.stack, tx: j.tx }, bitLevel: j.bit_level, solverMs: j.solver_ms, solverId: j.solver, trials: j.trials });
        } catch { resolve({ ok: false, reason: `unreadable solver output: ${out.slice(0, 200)} ${err.slice(-200)}` }); }
      });
      child.on("error", (e) => resolve({ ok: false, reason: `cannot run the solver: ${e.message}` }));
    });
  }
}
