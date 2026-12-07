// SPDX-License-Identifier: MIT OR Apache-2.0
// A thin wrapper over the WebAssembly verifier. It adds no verification logic of its own: every
// answer is computed inside the module, which has no imports (no network, clock or file access).

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

interface Exports {
  memory: WebAssembly.Memory;
  pc_alloc(len: number): number;
  pc_free(ptr: number, len: number): void;
  pc_run(kp: number, kl: number, ip: number, il: number): number;
  pc_result_len(ptr: number): number;
}

export interface Verifier {
  /** SHA-256 of the module's bytes, lower-case hex, when the module was loaded from bytes. */
  readonly moduleSha256: string | null;
  /** Runs one operation on JSON text and returns JSON text. */
  runText(kind: string, inputJson: string): string;
  /** Runs one operation on a value. */
  run<T = Json>(kind: string, input: unknown): T;
  verifyBundle(bundle: unknown): Json;
  verifyReceipt(receipt: unknown, keys: unknown): Json;
  verifyExport(exportDoc: unknown, tsaCertificates?: string[]): Json;
  /** Checks an RFC 3161 token (base64) over a SHA-256 (hex). */
  verifyTimestampToken(tokenBase64: string, expectedSha256: string, trustedCertificates?: string[]): Json;
  verifyAuditChain(entries: unknown, previousHead?: string | null): Json;
  verifySignature(alg: string, publicKey: string, data: Uint8Array, signature: string): boolean;
  clearSign(descriptor: unknown, receipt: unknown, keys: unknown, transaction: unknown): ClearSignResult;
  /** The AuthScheme descriptor for a scheme id (spec 14), or `{error:"unknown_scheme"}`. */
  authScheme(id: string): Json;
  /** Checks the ledger of one one-time or stateful key (spec 15). */
  checkState(key: { id: string; uses: number; signer_key: string }, records: unknown, keys: unknown): StateVerdict;
}

export interface StateVerdict {
  ok: boolean;
  records: number;
  first_bad: number | null;
  reason: "malformed" | "wrong_key" | "attester" | "attestation" | "index_out_of_range" | "rollback" | "use_after_burn" | "reuse" | "status_transition" | null;
}

export interface ClearSignResult {
  valid: boolean;
  reason: string | null;
  title?: string;
  lines?: { label: string; value: string }[];
  receipt_id?: string;
  descriptor_sha256?: string;
  transaction_sha256?: string;
  receipt_reason?: string | null;
  field?: string;
}

async function sha256Hex(bytes: BufferSource): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

function toBase64(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

/** Loads the module from its bytes (and records their hash), or from a Response. */
export async function load(source: BufferSource | Response): Promise<Verifier> {
  const bytes: BufferSource = source instanceof Response ? await source.arrayBuffer() : source;
  const moduleSha256 = await sha256Hex(bytes);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  return bind(instance, moduleSha256);
}

/**
 * Loads the module synchronously (Node, workers). The module's hash is not computed here: pass the hash you pinned as
 * `expectedSha256` and compare it yourself with a hash of the bytes you loaded, or leave it null.
 */
export function loadSync(bytes: BufferSource, moduleSha256: string | null = null): Verifier {
  const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes), {});
  return bind(instance, moduleSha256);
}

function bind(instance: WebAssembly.Instance, moduleSha256: string | null): Verifier {
  const x = instance.exports as unknown as Exports;

  const put = (b: Uint8Array): number => {
    const p = x.pc_alloc(b.length);
    new Uint8Array(x.memory.buffer, p, b.length).set(b);
    return p;
  };
  const runText = (kind: string, inputJson: string): string => {
    const k = enc.encode(kind), i = enc.encode(inputJson);
    const kp = put(k), ip = put(i);
    const rp = x.pc_run(kp, k.length, ip, i.length);
    x.pc_free(kp, Math.max(k.length, 1));
    x.pc_free(ip, Math.max(i.length, 1));
    const total = x.pc_result_len(rp);
    const out = dec.decode(new Uint8Array(x.memory.buffer, rp + 4, total - 4).slice());
    x.pc_free(rp, total);
    return out;
  };
  const run = <T = Json>(kind: string, input: unknown): T => JSON.parse(runText(kind, JSON.stringify(input))) as T;
  return {
    moduleSha256, runText, run,
    verifyBundle: (bundle) => run("bundle", { bundle }),
    verifyReceipt: (receipt, keys) => run("receipt", { receipt, keys }),
    verifyExport: (exportDoc, tsaCertificates = []) => run("export", { export: exportDoc, tsa_certificates: tsaCertificates }),
    verifyTimestampToken: (token, expected, roots = []) => run("timestamp_token", { token, expected_sha256: expected, trusted_certificates: roots }),
    verifyAuditChain: (entries, previousHead = null) => run("audit_chain", { entries, previous_head: previousHead }),
    verifySignature: (alg, publicKey, data, signature) => (run<{ valid: boolean }>("signature", { alg, public_key: publicKey, data: toBase64(data), signature })).valid === true,
    clearSign: (descriptor, receipt, keys, transaction) => run<ClearSignResult>("clear_sign", { descriptor, receipt, keys, transaction }),
    authScheme: (id) => run("auth_scheme", { id }),
    checkState: (key, records, keys) => run<StateVerdict>("state_ledger", { key, records, keys }),
  };
}

/** The capabilities this module declares; vectors that require others are skipped. */
export const CAPABILITIES: readonly string[] = ["es256", "clear_sign", "rfc3161"];
