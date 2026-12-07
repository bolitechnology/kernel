// SPDX-License-Identifier: MIT OR Apache-2.0
// Solana: the one transaction shape the threshold wallet signs (a System Program transfer in a
// legacy message), a strict decoder that the service uses to read what it is being asked to sign,
// and a small JSON-RPC client. Anything that is not exactly this shape is refused.

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function base58Encode(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = "";
  while (n > 0n) { out = ALPHABET[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b === 0) out = "1" + out; else break; }
  return out;
}
export function base58Decode(s: string): Uint8Array {
  let n = 0n;
  for (const ch of s) {
    const i = ALPHABET.indexOf(ch);
    if (i < 0) throw new Error("not base58");
    n = n * 58n + BigInt(i);
  }
  const bytes: number[] = [];
  while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  let zeros = 0;
  for (const ch of s) { if (ch === "1") zeros++; else break; }
  return Uint8Array.from([...new Array(zeros).fill(0), ...bytes]);
}

const SYSTEM_PROGRAM = new Uint8Array(32);

export interface Transfer { from: string; to: string; lamports: bigint; recentBlockhash: string }

const u64le = (n: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, n, true); return b; };

/** The message bytes to be signed. */
export function transferMessage(t: Transfer): Uint8Array {
  const from = base58Decode(t.from), to = base58Decode(t.to), bh = base58Decode(t.recentBlockhash);
  if (from.length !== 32 || to.length !== 32 || bh.length !== 32) throw new Error("addresses and blockhash must be 32 bytes");
  if (t.lamports < 0n || t.lamports >= 1n << 64n) throw new Error("amount out of range");
  const data = new Uint8Array(12);
  new DataView(data.buffer).setUint32(0, 2, true); // SystemInstruction::Transfer
  data.set(u64le(t.lamports), 4);
  return Uint8Array.from([1, 0, 1, 3, ...from, ...to, ...SYSTEM_PROGRAM, ...bh, 1, 2, 2, 0, 1, 12, ...data]);
}

/** Reads a message back. Returns null unless it is exactly one System Program transfer by one signer. */
export function decodeTransfer(msg: Uint8Array): Transfer | null {
  if (msg.length !== 3 + 1 + 96 + 32 + 1 + 1 + 1 + 2 + 1 + 12) return null;
  const head = [1, 0, 1, 3];
  for (let i = 0; i < 4; i++) if (msg[i] !== head[i]) return null;
  const from = msg.slice(4, 36), to = msg.slice(36, 68), prog = msg.slice(68, 100), bh = msg.slice(100, 132);
  if (prog.some((b) => b !== 0)) return null;
  const tail = msg.slice(132);
  const expect = [1, 2, 2, 0, 1, 12];
  for (let i = 0; i < 6; i++) if (tail[i] !== expect[i]) return null;
  const dv = new DataView(tail.buffer, tail.byteOffset + 6, 12);
  if (dv.getUint32(0, true) !== 2) return null;
  return { from: base58Encode(from), to: base58Encode(to), lamports: dv.getBigUint64(4, true), recentBlockhash: base58Encode(bh) };
}

/** The wire transaction: one signature, then the message. */
export const serializeTransaction = (sig: Uint8Array, msg: Uint8Array): Uint8Array => Uint8Array.from([1, ...sig, ...msg]);

export type Fetcher = (url: string, init: { method: string; headers: Record<string, string>; body: string }) => Promise<{ ok: boolean; status: number; json(): Promise<any> }>;

/** JSON-RPC over a fetcher. Tests pass recorded answers; a live run passes `fetch`. */
export class SolanaRpc {
  private id = 0;
  readonly url: string;
  private readonly fetcher: Fetcher;
  constructor(url: string, fetcher: Fetcher = fetch as unknown as Fetcher) { this.url = url; this.fetcher = fetcher; }
  async call<T = any>(method: string, params: unknown[]): Promise<T> {
    const body = JSON.stringify({ jsonrpc: "2.0", id: ++this.id, method, params });
    let r = await this.fetcher(this.url, { method: "POST", headers: { "content-type": "application/json" }, body });
    // A public node answers 429 when asked too often: the request was not handled, so it is sent again after a growing wait.
    for (let wait = 1000; r.status === 429 && wait <= 16_000; wait *= 2) {
      await new Promise((done) => setTimeout(done, wait));
      r = await this.fetcher(this.url, { method: "POST", headers: { "content-type": "application/json" }, body });
    }
    if (!r.ok) throw new Error(`rpc ${method}: http ${r.status}`);
    const j = await r.json();
    if (j.error) throw new Error(`rpc ${method}: ${j.error.message ?? "error"}`);
    return j.result as T;
  }
  getLatestBlockhash(): Promise<{ value: { blockhash: string; lastValidBlockHeight: number } }> { return this.call("getLatestBlockhash", [{ commitment: "confirmed" }]); }
  getBalance(address: string): Promise<{ value: number }> { return this.call("getBalance", [address, { commitment: "confirmed" }]); }
  simulate(tx: Uint8Array): Promise<{ value: { err: unknown; logs: string[] | null } }> { return this.call("simulateTransaction", [Buffer.from(tx).toString("base64"), { encoding: "base64", sigVerify: true, commitment: "confirmed" }]); }
  send(tx: Uint8Array): Promise<string> { return this.call("sendTransaction", [Buffer.from(tx).toString("base64"), { encoding: "base64", preflightCommitment: "confirmed" }]); }
  requestAirdrop(address: string, lamports: number): Promise<string> { return this.call("requestAirdrop", [address, lamports]); }
  signatureStatuses(sigs: string[]): Promise<{ value: ({ confirmationStatus?: string; err: unknown } | null)[] }> { return this.call("getSignatureStatuses", [sigs]); }
}
