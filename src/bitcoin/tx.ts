// SPDX-License-Identifier: MIT OR Apache-2.0
// A minimal segwit transaction serializer and the standardness limits that apply to a pay-to-witness-script-hash spend.
// No signing and no cryptography beyond SHA-256 for the transaction ids.

import { createHash } from "node:crypto";
import type { SpendTemplate, SolverWitness } from "./solver.ts";

const sha256d = (b: Buffer): Buffer => createHash("sha256").update(createHash("sha256").update(b).digest()).digest();
const varint = (n: number): Buffer => n < 0xfd ? Buffer.from([n]) : n <= 0xffff ? Buffer.from([0xfd, n & 255, n >> 8]) : Buffer.from([0xfe, n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255]);
const u32 = (n: number): Buffer => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n: bigint): Buffer => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; };
const txidBytes = (hex: string): Buffer => Buffer.from(hex, "hex").reverse();

export interface BuiltTx { hex: string; txid: string; wtxid: string; size: number; weight: number; vsize: number }

/** Serializes the template with `witness` on input 0 (inputs after the first get an empty witness). */
export function buildTx(t: SpendTemplate, witness: SolverWitness): BuiltTx {
  const ins = t.inputs.map((i) => Buffer.concat([txidBytes(i.txid), u32(i.vout), varint(0), u32(witness.tx?.sequence ?? 0xfffffffd)]));
  const outs = t.outputs.map((o) => { const s = Buffer.from(o.scriptPubKey, "hex"); return Buffer.concat([u64(o.valueSats), varint(s.length), s]); });
  const core = (): Buffer[] => [varint(ins.length), ...ins, varint(outs.length), ...outs];
  const wit = t.inputs.map((_, idx) => {
    if (idx > 0) return varint(0);
    const items = witness.stack.map((h) => { const b = Buffer.from(h, "hex"); return Buffer.concat([varint(b.length), b]); });
    return Buffer.concat([varint(items.length), ...items]);
  });
  const version = witness.tx?.version ?? 2, locktime = witness.tx?.locktime ?? 0;
  const stripped = Buffer.concat([u32(version), ...core(), u32(locktime)]);
  const full = Buffer.concat([u32(version), Buffer.from([0, 1]), ...core(), ...wit, u32(locktime)]);
  const weight = stripped.length * 3 + full.length;
  return { hex: full.toString("hex"), txid: sha256d(stripped).reverse().toString("hex"), wtxid: sha256d(full).reverse().toString("hex"), size: full.length, weight, vsize: Math.ceil(weight / 4) };
}

/** Bitcoin Core policy limits for a P2WSH spend (policy.h). Returns the problems found; empty means standard on these counts. */
export const P2WSH_LIMITS = { maxStackItems: 100, maxItemBytes: 80, maxScriptBytes: 3600, maxTxWeight: 400000 } as const;
export function standardnessProblems(tx: BuiltTx, witness: SolverWitness): string[] {
  const p: string[] = [];
  const script = Buffer.from(witness.stack.at(-1) ?? "", "hex");
  const items = witness.stack.slice(0, -1);
  if (items.length > P2WSH_LIMITS.maxStackItems) p.push(`${items.length} witness items exceed ${P2WSH_LIMITS.maxStackItems}`);
  const big = items.filter((h) => h.length / 2 > P2WSH_LIMITS.maxItemBytes).length;
  if (big) p.push(`${big} witness items exceed ${P2WSH_LIMITS.maxItemBytes} bytes`);
  if (script.length > P2WSH_LIMITS.maxScriptBytes) p.push(`witness script of ${script.length} bytes exceeds ${P2WSH_LIMITS.maxScriptBytes}`);
  if (tx.weight > P2WSH_LIMITS.maxTxWeight) p.push(`weight ${tx.weight} exceeds ${P2WSH_LIMITS.maxTxWeight}`);
  return p;
}
