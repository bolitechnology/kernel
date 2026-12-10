// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//
// Offline classification of Bitcoin outputs by quantum exposure. No network, no dependencies.
import { createHash } from "node:crypto";

export type Kind = "P2PK" | "P2PKH" | "P2WPKH" | "P2SH" | "P2WSH" | "P2TR" | "UNKNOWN";
export type Exposure = "EXPOSED" | "HIDDEN" | "DEPENDS" | "INVALID";
export interface Flags { spentBefore: boolean; boliVault: boolean }
export interface Result { input: string; kind: Kind; exposure: Exposure; flags: Flags; note: string }

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest();

function base58check(s: string): Uint8Array | null {
  let n = 0n;
  for (const c of s) { const i = B58.indexOf(c); if (i < 0) return null; n = n * 58n + BigInt(i); }
  let hex = n.toString(16); if (hex.length % 2) hex = "0" + hex;
  let body = n === 0n ? [] : [...Buffer.from(hex, "hex")];
  for (const c of s) { if (c === "1") body.unshift(0); else break; }
  if (body.length < 5) return null;
  const data = Uint8Array.from(body.slice(0, -4));
  const sum = Buffer.from(sha(sha(data)).subarray(0, 4));
  return sum.equals(Buffer.from(body.slice(-4))) ? data : null;
}

function polymod(v: number[]): number {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let c = 1;
  for (const x of v) { const b = c >>> 25; c = ((c & 0x1ffffff) << 5) ^ x; for (let i = 0; i < 5; i++) if ((b >>> i) & 1) c ^= G[i]; }
  return c >>> 0;
}

/** Decodes bech32/bech32m. Returns witness version and program, or null if the checksum or layout is wrong. */
function segwit(s: string): { hrp: string; version: number; program: Uint8Array } | null {
  if (s !== s.toLowerCase() && s !== s.toUpperCase()) return null;
  s = s.toLowerCase();
  const p = s.lastIndexOf("1");
  if (p < 1 || p + 7 > s.length || s.length > 90) return null;
  const hrp = s.slice(0, p);
  const d: number[] = [];
  for (const c of s.slice(p + 1)) { const i = B32.indexOf(c); if (i < 0) return null; d.push(i); }
  const hv = [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
  const pm = polymod([...hv, ...d]);
  const data = d.slice(0, -6);
  if (data.length < 1) return null;
  const version = data[0];
  if (pm !== (version === 0 ? 1 : 0x2bc830a3)) return null;
  let acc = 0, bits = 0; const out: number[] = [];
  for (const v of data.slice(1)) { acc = (acc << 5) | v; bits += 5; while (bits >= 8) { bits -= 8; out.push((acc >> bits) & 255); } acc &= (1 << bits) - 1; }
  if (bits >= 5 || acc !== 0 || version > 16) return null;
  return { hrp, version, program: Uint8Array.from(out) };
}

function fromScript(hex: string): { kind: Kind } | null {
  const h = hex.toLowerCase();
  if (!/^([0-9a-f]{2})+$/.test(h)) return null;
  if (/^76a914[0-9a-f]{40}88ac$/.test(h)) return { kind: "P2PKH" };
  if (/^0014[0-9a-f]{40}$/.test(h)) return { kind: "P2WPKH" };
  if (/^a914[0-9a-f]{40}87$/.test(h)) return { kind: "P2SH" };
  if (/^0020[0-9a-f]{64}$/.test(h)) return { kind: "P2WSH" };
  if (/^5120[0-9a-f]{64}$/.test(h)) return { kind: "P2TR" };
  if (/^21(02|03)[0-9a-f]{64}ac$/.test(h) || /^4104[0-9a-f]{128}ac$/.test(h)) return { kind: "P2PK" };
  return { kind: "UNKNOWN" };
}

export function classifyKind(s: string): Kind | null {
  const sw = segwit(s);
  if (sw && (sw.hrp === "bc" || sw.hrp === "tb" || sw.hrp === "bcrt")) {
    if (sw.version === 0 && sw.program.length === 20) return "P2WPKH";
    if (sw.version === 0 && sw.program.length === 32) return "P2WSH";
    if (sw.version === 1 && sw.program.length === 32) return "P2TR";
    return "UNKNOWN";
  }
  const b = base58check(s);
  if (b && b.length === 21) {
    if (b[0] === 0x00 || b[0] === 0x6f) return "P2PKH";
    if (b[0] === 0x05 || b[0] === 0xc4) return "P2SH";
  }
  const sc = fromScript(s);
  return sc ? sc.kind : null;
}

export const NOTES: Record<Kind, string> = {
  P2PK: "The public key sits in the output itself, so it is public from the moment of funding. Move these coins to a hash-based or post-quantum output before a quantum attacker exists.",
  P2PKH: "Only a hash of the key is on chain. Safe from key recovery until the first spend, which reveals the key. If any earlier spend from this address exists, the key is already public. Never reuse the address.",
  P2WPKH: "Only a hash of the key is on chain. Safe from key recovery until the first spend, which reveals the key. If any earlier spend from this address exists, the key is already public. Never reuse the address.",
  P2SH: "Depends on the redeem script. The script is hidden until spend; after a spend it is public, and any keys in it are exposed. Address-only analysis cannot tell what the script contains.",
  P2WSH: "Depends on the witness script. The script is hidden until spend; after a spend it is public, and any keys in it are exposed. Address-only analysis cannot tell what the script contains.",
  P2TR: "The output key (the tweaked public key) is in the output by design, so it is public from funding. A quantum attacker could in principle recover the key-path secret; only a script-path-only construction with an unspendable internal key changes this.",
  UNKNOWN: "Not a recognised standard output; no judgement is made.",
};
const VAULT_NOTE = "One-time hash-based vault (Boli form): only a script hash is on chain until the single spend, and the script holds no reusable key. Hash-only until spend. Once spent it is revealed and must never be funded again.";

export function audit(input: string, flags: Partial<Flags> = {}): Result {
  const f: Flags = { spentBefore: !!flags.spentBefore, boliVault: !!flags.boliVault };
  const kind = classifyKind(input);
  if (kind === null) return { input, kind: "UNKNOWN", exposure: "INVALID", flags: f, note: "Not a valid address (checksum or format failed) or script hex." };
  let exposure: Exposure; let note = NOTES[kind];
  switch (kind) {
    case "P2PK": case "P2TR": exposure = "EXPOSED"; break;
    case "P2PKH": case "P2WPKH": exposure = f.spentBefore ? "EXPOSED" : "HIDDEN"; break;
    case "P2SH": case "P2WSH":
      if (kind === "P2WSH" && f.boliVault) { exposure = f.spentBefore ? "EXPOSED" : "HIDDEN"; note = VAULT_NOTE; }
      else exposure = f.spentBefore ? "EXPOSED" : "DEPENDS";
      break;
    default: exposure = "DEPENDS";
  }
  if (f.spentBefore && exposure === "EXPOSED" && (kind === "P2PKH" || kind === "P2WPKH")) note += " (spent_before supplied: treated as exposed.)";
  return { input, kind, exposure, flags: f, note };
}

/** One entry per line: "<address-or-script-hex> [spent_before] [boli_vault]". Blank lines and # comments are skipped. */
export function parseLines(text: string): { input: string; flags: Partial<Flags> }[] {
  const out: { input: string; flags: Partial<Flags> }[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*/, "").trim();
    if (!line) continue;
    const [input, ...rest] = line.split(/[\s,]+/);
    const w = new Set(rest.map((x) => x.toLowerCase()));
    out.push({ input, flags: { spentBefore: w.has("spent_before"), boliVault: w.has("boli_vault") } });
  }
  return out;
}

export function table(rs: Result[]): string {
  const short = (s: string) => (s.length > 44 ? s.slice(0, 20) + ".." + s.slice(-20) : s);
  const rows = [["INPUT", "CLASS", "EXPOSURE", "FLAGS"], ...rs.map((r) => [short(r.input), r.kind, r.exposure, [r.flags.spentBefore && "spent_before", r.flags.boliVault && "boli_vault"].filter(Boolean).join(",") || "-"])];
  const w = rows[0].map((_, i) => Math.max(...rows.map((r) => r[i].length)));
  const t = rows.map((r) => r.map((c, i) => c.padEnd(w[i])).join("  ").trimEnd()).join("\n");
  const seen = new Map<string, string>();
  for (const r of rs) if (r.exposure !== "INVALID") seen.set(r.kind + (r.flags.boliVault && r.kind === "P2WSH" ? " (Boli vault)" : ""), r.note);
  for (const r of rs) if (r.exposure === "INVALID") seen.set("INVALID", r.note);
  return t + "\n\nRisk notes:\n" + [...seen].map(([k, v]) => "- " + k + ": " + v).join("\n") +
    "\n\nLimits: address-only analysis cannot see spend history, and a spend of an exposed or revealed key is open to a mempool race.";
}
