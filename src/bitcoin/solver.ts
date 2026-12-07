// SPDX-License-Identifier: MIT OR Apache-2.0
// The external solver as a black box. Boli does not provide PQSB or any solver: the solver and the key live with the
// customer-side signer. This port is only the shape of the call, so governance and the dry-run can be tested.

export interface SpendTemplate {
  inputs: { txid: string; vout: number; valueSats: bigint }[];
  /** Exact outputs, in order. `scriptPubKey` is hex. Clear signing shows these to the person. */
  outputs: { scriptPubKey: string; valueSats: bigint; label?: string }[];
  feeSats: bigint;
  /** Hex digest of the transaction the solver must commit to, computed by the transaction builder (not by Boli). */
  sighash: string;
}

export interface SolverWitness {
  /** The witness stack for input 0, last item being the witness script. Hex items. */
  stack: string[];
  /** Transaction fields the solver chose as its search nonce. A solver that searches (not the mock) must set them: the
   *  signature hashes it solved for commit to them, so the spend must carry exactly these values. */
  tx?: { version: number; sequence: number; locktime: number };
}

export type SolverResult =
  | { ok: true; witness: SolverWitness; bitLevel: string; solverMs: number; solverId?: string; trials?: number }
  | { ok: false; reason: string };

export interface SolverPort {
  readonly id: string;
  solve(template: SpendTemplate, bitLevel: string): Promise<SolverResult>;
}

/**
 * MOCK. Deterministic filler with the shape of a witness; it implements no cryptography and proves nothing.
 * The "witness script" is n x OP_DROP followed by OP_1, so a regtest node accepts a spend of an output locked to it.
 */
export class MockSolver implements SolverPort {
  readonly id = "mock-solver (no cryptography, not a PQSB solver)";
  readonly items: number;
  readonly itemBytes: number;
  readonly fail: string | null;
  constructor(opts: { items?: number; itemBytes?: number; fail?: string } = {}) {
    this.items = opts.items ?? 20; this.itemBytes = opts.itemBytes ?? 40; this.fail = opts.fail ?? null;
  }
  /** The locking script (hex) a vault output must use for this mock's witness to satisfy it. */
  witnessScript(): string { return "75".repeat(this.items) + "51"; }
  async solve(t: SpendTemplate, bitLevel: string): Promise<SolverResult> {
    if (this.fail) return { ok: false, reason: this.fail };
    const seed = parseInt(t.sighash.slice(0, 2) || "00", 16);
    const stack = Array.from({ length: this.items }, (_, i) => Buffer.alloc(this.itemBytes, (seed + i) & 0xff).toString("hex"));
    stack.push(this.witnessScript());
    return { ok: true, witness: { stack }, bitLevel, solverMs: 1 };
  }
}
