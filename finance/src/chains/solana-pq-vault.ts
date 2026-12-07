// SPDX-License-Identifier: MIT OR Apache-2.0
// Solana binding of the post-quantum signing layer: a vault program (contracts/pq-solana-vault) whose every spend is
// signed with a one-time WOTS+ key (`wots-plus-sha2-256`). This file is the client side: the vault address, the exact
// bytes a spend signature covers, the three instructions, a legacy transaction builder, and a pre-sign simulator.
// The policy, the state ledger and the receipt are the same ones the EVM and Bitcoin bindings use.
// Test mode: local validator and devnet only. Unaudited.

import { createHash, createPrivateKey, createPublicKey, sign as edSign, type KeyObject } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import type { Effect, SimulationResult, Simulator } from "../policy/clear-signing.ts";
import type { TxPlan } from "../policy/plan.ts";
import { canonicalJson, sha256Hex } from "../../../common/canonical.ts";
import registry from "../../../src/signer/auth-schemes.json" with { type: "json" };
import { WOTS_PUBLIC_KEY, WOTS_SIGNATURE } from "../../../src/signer/hashsig.ts";
import { SolanaRpc, base58Decode, base58Encode, type Fetcher } from "../wallet/solana.ts";

/** What this chain verifies and the limits a spend must fit. Policy refuses a scheme the binding cannot verify. */
export const SOLANA_PQ_BINDING = {
  id: "solana-pq-vault",
  venue: "solana-program",
  scheme: "wots-plus-sha2-256",
  limits: { transaction_bytes: 1232, compute_units: 1_400_000, signature_bytes: WOTS_SIGNATURE, signature_chunk_bytes: 800, max_spends_per_vault: 256 },
} as const;
export const bindingVerifies = (scheme: string): boolean =>
  ((registry as Record<string, { verification_venue?: string[] }>)[scheme]?.verification_venue ?? []).includes(SOLANA_PQ_BINDING.venue);

export const VAULT_SEED = "boli-pq-vault";
export const SPEND_DOMAIN = "boli-solana-pq-vault-v1";
export const VAULT_HEADER = 70;
export const CHECKS_PASSED_LOG = "Program log: boli-pq-vault: state checks passed";
export const VAULT_ERRORS: Record<number, string> = { 1: "KeySpent", 2: "KeyNotCurrent", 3: "BadSignature", 4: "NextKeyReused", 5: "VaultExhausted", 6: "InsufficientFunds", 7: "BadAccount", 8: "BadCapacity" };
const SYSTEM_PROGRAM = new Uint8Array(32);
const COMPUTE_BUDGET = base58Decode("ComputeBudget111111111111111111111111111111");

const sha = (...parts: Uint8Array[]): Uint8Array => { const h = createHash("sha256"); for (const p of parts) h.update(p); return new Uint8Array(h.digest()); };
const cat = (...p: Uint8Array[]): Uint8Array => { const o = new Uint8Array(p.reduce((s, x) => s + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
const utf8 = (s: string) => new TextEncoder().encode(s);
const u16le = (n: number) => Uint8Array.of(n & 255, n >> 8);
const u32le = (n: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
const u64le = (n: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, n, true); return b; };
const address = (a: string): Uint8Array => { const b = base58Decode(a); if (b.length !== 32) throw new Error("a Solana address is 32 bytes"); return b; };
const wotsKey = (k: Uint8Array): Uint8Array => { if (k.length !== WOTS_PUBLIC_KEY) throw new Error("a WOTS+ public key is 64 bytes"); return k; };

/** How a key is named on chain: SHA-256 of the 64-byte public key. */
export const vaultKeyId = (publicKey: Uint8Array): Uint8Array => sha(wotsKey(publicKey));

function onCurve(bytes: Uint8Array): boolean { try { ed25519.Point.fromBytes(bytes); return true; } catch { return false; } }

/** The vault address for a first key: seeds `[VAULT_SEED, key id, bump]`, the highest bump whose address is off the curve. */
export function findVaultAddress(programId: string, firstKey: Uint8Array): { address: string; bump: number } {
  const program = address(programId), id = vaultKeyId(firstKey);
  for (let bump = 255; bump >= 0; bump--) {
    const candidate = sha(utf8(VAULT_SEED), id, Uint8Array.of(bump), program, utf8("ProgramDerivedAddress"));
    if (!onCurve(candidate)) return { address: base58Encode(candidate), bump };
  }
  throw new Error("no vault address");
}

export interface VaultSpend { programId: string; vault: string; recipient: string; lamports: bigint; nextKey: Uint8Array }
/** The exact bytes a spend signature covers. The scheme signs SHA-256 of them. */
export function spendMessage(s: VaultSpend): Uint8Array {
  if (s.lamports < 0n || s.lamports >= 1n << 64n) throw new Error("amount out of range");
  return cat(utf8(SPEND_DOMAIN), address(s.programId), address(s.vault), address(s.recipient), u64le(s.lamports), wotsKey(s.nextKey));
}

// ---- transactions ----

export interface AccountMeta { pubkey: Uint8Array; signer: boolean; writable: boolean }
export interface Instruction { programId: Uint8Array; keys: AccountMeta[]; data: Uint8Array }
export interface Ed25519Signer { publicKey: Uint8Array; sign(message: Uint8Array): Uint8Array }

/** A fee payer or buffer key from a 32-byte seed (the first half of a Solana CLI keypair file). */
export function signerFromSeed(seed: Uint8Array): Ed25519Signer {
  const priv: KeyObject = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed.subarray(0, 32)]), format: "der", type: "pkcs8" });
  const publicKey = new Uint8Array(Buffer.from(createPublicKey(priv).export({ format: "jwk" }).x!, "base64url"));
  return { publicKey, sign: (m) => new Uint8Array(edSign(null, m, priv)) };
}

const shortvec = (n: number): Uint8Array => { const o: number[] = []; for (;;) { const b = n & 0x7f; n >>= 7; if (n === 0) { o.push(b); break; } o.push(b | 0x80); } return Uint8Array.from(o); };

/** A legacy message: the payer first, then signers, then the rest; returns the bytes to sign and the signer order. */
export function compileMessage(payer: Uint8Array, instructions: Instruction[], recentBlockhash: string): { message: Uint8Array; signers: Uint8Array[] } {
  const metas = new Map<string, AccountMeta>();
  const add = (m: AccountMeta) => { const k = base58Encode(m.pubkey), e = metas.get(k); if (e) { e.signer ||= m.signer; e.writable ||= m.writable; } else metas.set(k, { ...m }); };
  add({ pubkey: payer, signer: true, writable: true });
  for (const ix of instructions) { for (const k of ix.keys) add(k); add({ pubkey: ix.programId, signer: false, writable: false }); }
  const rank = (m: AccountMeta) => (m.signer ? 0 : 2) + (m.writable ? 0 : 1);
  const ordered = [...metas.values()].map((m, i) => ({ m, i })).sort((a, b) => rank(a.m) - rank(b.m) || a.i - b.i).map((x) => x.m);
  const index = new Map(ordered.map((m, i) => [base58Encode(m.pubkey), i]));
  const signers = ordered.filter((m) => m.signer);
  const header = Uint8Array.of(signers.length, signers.filter((m) => !m.writable).length, ordered.filter((m) => !m.signer && !m.writable).length);
  const body = instructions.map((ix) => cat(Uint8Array.of(index.get(base58Encode(ix.programId))!), shortvec(ix.keys.length), Uint8Array.from(ix.keys.map((k) => index.get(base58Encode(k.pubkey))!)), shortvec(ix.data.length), ix.data));
  const message = cat(header, shortvec(ordered.length), ...ordered.map((m) => m.pubkey), address(recentBlockhash), shortvec(instructions.length), ...body);
  return { message, signers: signers.map((m) => m.pubkey) };
}

/** The wire transaction. Every signer the message names must be given; `null` leaves a zero signature (simulation only). */
export function signTransaction(compiled: { message: Uint8Array; signers: Uint8Array[] }, signers: Ed25519Signer[] | null): Uint8Array {
  const sigs = compiled.signers.map((pk) => {
    if (signers === null) return new Uint8Array(64);
    const s = signers.find((x) => Buffer.from(x.publicKey).equals(Buffer.from(pk)));
    if (!s) throw new Error(`no signer for ${base58Encode(pk)}`);
    return s.sign(compiled.message);
  });
  return cat(shortvec(sigs.length), ...sigs, compiled.message);
}

const meta = (pubkey: Uint8Array, signer: boolean, writable: boolean): AccountMeta => ({ pubkey, signer, writable });

export const computeLimitInstruction = (units: number): Instruction => ({ programId: COMPUTE_BUDGET, keys: [], data: cat(Uint8Array.of(2), u32le(units)) });
/** System Program CreateAccount for the signature buffer: 2,144 bytes owned by the vault program. */
export const createBufferInstruction = (payer: Uint8Array, buffer: Uint8Array, lamports: bigint, programId: string): Instruction =>
  ({ programId: SYSTEM_PROGRAM, keys: [meta(payer, true, true), meta(buffer, true, true)], data: cat(u32le(0), u64le(lamports), u64le(BigInt(WOTS_SIGNATURE)), address(programId)) });
export function initInstruction(programId: string, payer: Uint8Array, firstKey: Uint8Array, capacity: number): Instruction {
  if (!Number.isInteger(capacity) || capacity < 1 || capacity > SOLANA_PQ_BINDING.limits.max_spends_per_vault) throw new Error("capacity must be 1 to 256");
  const v = findVaultAddress(programId, firstKey);
  return { programId: address(programId), keys: [meta(payer, true, true), meta(address(v.address), false, true), meta(SYSTEM_PROGRAM, false, false)], data: cat(Uint8Array.of(0, v.bump), u16le(capacity), wotsKey(firstKey)) };
}
export function writeInstruction(programId: string, buffer: Uint8Array, offset: number, bytes: Uint8Array): Instruction {
  if (offset < 0 || offset + bytes.length > WOTS_SIGNATURE) throw new Error("the piece is outside the signature buffer");
  return { programId: address(programId), keys: [meta(buffer, true, true)], data: cat(Uint8Array.of(1), u16le(offset), bytes) };
}
export const spendInstruction = (s: VaultSpend & { key: Uint8Array; buffer: Uint8Array; refund: Uint8Array }): Instruction => ({
  programId: address(s.programId),
  keys: [meta(address(s.vault), false, true), meta(s.buffer, true, true), meta(address(s.recipient), false, true), meta(s.refund, false, true)],
  data: cat(Uint8Array.of(2), wotsKey(s.key), u64le(s.lamports), wotsKey(s.nextKey)),
});

export interface VaultState { version: number; bump: number; capacity: number; currentKey: Uint8Array; spent: Uint8Array[] }
/** Reads a vault account's data; null unless it has exactly the layout the program writes. */
export function decodeVault(data: Uint8Array): VaultState | null {
  if (data.length < VAULT_HEADER || data[0] !== 1) return null;
  const capacity = data[2]! | (data[3]! << 8), count = data[4]! | (data[5]! << 8);
  if (data.length !== VAULT_HEADER + 32 * capacity || count > capacity) return null;
  return { version: 1, bump: data[1]!, capacity, currentKey: data.slice(6, VAULT_HEADER), spent: Array.from({ length: count }, (_, i) => data.slice(VAULT_HEADER + 32 * i, VAULT_HEADER + 32 * i + 32)) };
}

/** The transactions of one spend: the buffer is created and filled in pieces, and the last piece travels with the spend. */
export function spendTransactions(a: { spend: VaultSpend; key: Uint8Array; signature: Uint8Array; payer: Ed25519Signer; buffer: Ed25519Signer; bufferRent: bigint; recentBlockhash: string }): Uint8Array[] {
  if (a.signature.length !== WOTS_SIGNATURE) throw new Error("a WOTS+ signature is 2144 bytes");
  const chunk = SOLANA_PQ_BINDING.limits.signature_chunk_bytes, program = a.spend.programId;
  const piece = (from: number) => writeInstruction(program, a.buffer.publicKey, from, a.signature.subarray(from, Math.min(from + chunk, WOTS_SIGNATURE)));
  const groups: Instruction[][] = [
    [createBufferInstruction(a.payer.publicKey, a.buffer.publicKey, a.bufferRent, program), piece(0)],
    [piece(chunk)],
    [computeLimitInstruction(SOLANA_PQ_BINDING.limits.compute_units), piece(2 * chunk), spendInstruction({ ...a.spend, key: a.key, buffer: a.buffer.publicKey, refund: a.payer.publicKey })],
  ];
  return groups.map((g) => {
    const tx = signTransaction(compileMessage(a.payer.publicKey, g, a.recentBlockhash), [a.payer, a.buffer]);
    if (tx.length > SOLANA_PQ_BINDING.limits.transaction_bytes) throw new Error(`transaction of ${tx.length} bytes is over the limit`);
    return tx;
  });
}

// ---- pre-sign simulation ----

export interface SolanaVaultSimulatorOptions { rpcUrl: string; fetcher?: Fetcher }

/**
 * Before anything is signed there is no signature to simulate with. The node is asked to run the spend against a new,
 * empty buffer: the program checks the vault, the key, the spent list, the capacity and the balance first and the
 * signature last, so the run is good only if it logs that every state check passed and then fails on the signature
 * check alone. The reported transfer is read from the instruction the node ran, not from a balance change.
 */
export class SolanaVaultSimulator implements Simulator {
  readonly id = "simulateTransaction:solana-pq-vault";
  private readonly rpc: SolanaRpc;
  private readonly host: string;
  constructor(options: SolanaVaultSimulatorOptions) { this.rpc = new SolanaRpc(options.rpcUrl, options.fetcher); this.host = new URL(options.rpcUrl).host; }

  async simulate(plan: TxPlan): Promise<SimulationResult> {
    const fail = (error: string): SimulationResult => ({ ok: false, effects: [], error });
    const v = plan.solanaVault;
    if (!v) return fail("The plan names no Solana vault.");
    if (!bindingVerifies(SOLANA_PQ_BINDING.scheme)) return fail("The Solana binding cannot verify this scheme.");
    if (plan.transfers.length !== 1 || (plan.approvals?.length ?? 0) > 0) return fail("Only one native SOL transfer from a vault can be simulated.");
    const t = plan.transfers[0]!;
    if (t.asset !== "SOL") return fail("Only native SOL leaves a vault.");
    let tx: Uint8Array, instructionIndex: number;
    try {
      const key = new Uint8Array(Buffer.from(v.key, "base64")), nextKey = new Uint8Array(Buffer.from(v.nextKey, "base64"));
      const payer = address(v.payer);
      // An address nobody holds a key for stands in for the buffer; signatures are not checked in a simulation.
      const buffer = sha(utf8("boli-pq-vault simulation buffer"), address(plan.from), key);
      const rent = BigInt(await this.rpc.call<number>("getMinimumBalanceForRentExemption", [WOTS_SIGNATURE]));
      const ixs = [
        computeLimitInstruction(SOLANA_PQ_BINDING.limits.compute_units),
        createBufferInstruction(payer, buffer, rent, v.programId),
        spendInstruction({ programId: v.programId, vault: plan.from, recipient: t.to, lamports: t.amount, nextKey, key, buffer, refund: payer }),
      ];
      instructionIndex = 2;
      tx = signTransaction(compileMessage(payer, ixs, "11111111111111111111111111111111"), null);
    } catch (e) { return fail(`The plan is not a valid vault spend: ${(e as Error).message}.`); }
    const request = { method: "simulateTransaction", params: [Buffer.from(tx).toString("base64"), { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "confirmed" }] };
    let before: any, after: any;
    try {
      before = await this.rpc.call("getAccountInfo", [plan.from, { encoding: "base64", commitment: "confirmed" }]);
      after = await this.rpc.call("simulateTransaction", request.params);
    } catch (e) { return fail(`The node could not be reached: ${(e as Error).message}`); }
    const r = after?.value;
    if (!r) return fail("The node's answer has no result.");
    const err = r.err?.InstructionError;
    const custom = Array.isArray(err) && err[0] === instructionIndex && typeof err[1]?.Custom === "number" ? (err[1].Custom as number) : null;
    if (custom !== 3 || !(r.logs ?? []).includes(CHECKS_PASSED_LOG)) {
      const why = custom !== null && custom !== 3 ? VAULT_ERRORS[custom] ?? `error ${custom}` : JSON.stringify(r.err ?? "no error").slice(0, 120);
      return fail(`The vault would refuse the spend: ${why}.`);
    }
    const effects: Effect[] = [{ type: "transfer", asset: "SOL", amount: t.amount.toString(), from: plan.from, to: t.to }];
    const label = "State checks run by the node up to the signature check; the transfer is read from the instruction, not from a balance change.";
    return {
      ok: true, effects, label,
      evidence: {
        simulator: this.id, method: "simulateTransaction", block_tag: "confirmed", rpc_host: this.host,
        simulation_sha256: sha256Hex(canonicalJson({ request, before, after })), effects_sha256: sha256Hex(canonicalJson(effects)),
        simulation_is_not_execution: true, label,
        details: { binding: SOLANA_PQ_BINDING.id, program_id: v.programId, slot: after?.context?.slot ?? null, units_consumed: r.unitsConsumed ?? null },
      },
    };
  }
}
