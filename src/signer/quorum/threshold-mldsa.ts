// SPDX-License-Identifier: MIT OR Apache-2.0
// Experimental: threshold ML-DSA-65 on the customer's side. Boli holds no share.
//
// t of n share holders together produce one ordinary FIPS 204 ML-DSA-65 signature, so the
// verifier, the receipt format and the scheme registry are unchanged: the scheme id stays
// "ml-dsa-65". The protocol runs in a separate Go program, which is not in this repository and wraps
// the academic reference of ePrint 2026/013. This file only starts that program, passes the
// request on standard input (never in arguments) and checks the result with the same
// verifySignature every other signature goes through.
//
// Limits, all inherited from the reference: a trusted dealer makes the shares (no distributed
// key generation), at most 6 parties, proof-of-concept code its authors say is not for
// production, no audit. The program runs every party in one process: it shows the protocol and
// the output, it is not a deployment.

import { spawnSync } from "node:child_process";
import { verifySignature } from "../schemes.ts";

export interface ThresholdRequest {
  /** How many share holders must take part (2 or more). */
  t: number;
  /** How many shares exist (at most 6). */
  n: number;
  /** Which t share holders sign: distinct indexes below n, ascending. */
  signers: number[];
  /** 32 bytes of hex the dealer derives the shares from. Random when left out, and then the key cannot be made again. */
  seed?: string;
  message: Uint8Array;
  /** FIPS 204 context string; empty by default, as in the registered scheme. */
  context?: Uint8Array;
}

export interface ThresholdSignature {
  scheme: "ml-dsa-65";
  t: number;
  n: number;
  signers: number[];
  /** Base64, 1952 bytes: an ordinary ML-DSA-65 public key. */
  publicKey: string;
  /** Base64, 3309 bytes: an ordinary ML-DSA-65 signature. */
  signature: string;
  /** Signing attempts used; a rejected attempt is part of the protocol. */
  attempts: number;
}

const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");

/** Runs one threshold signing with the program at `binary`. Throws when the program fails or its signature does not verify. */
export function thresholdSign(binary: string, request: ThresholdRequest): ThresholdSignature {
  const input = JSON.stringify({ t: request.t, n: request.n, signers: request.signers, seed: request.seed ?? "", message: b64(request.message), context: b64(request.context ?? new Uint8Array()) });
  const run = spawnSync(binary, [], { input, encoding: "utf8", timeout: 120_000, maxBuffer: 1 << 20 });
  if (run.error) throw new Error(`threshold-mldsa: ${run.error.message}`);
  if (run.status !== 0) throw new Error(`threshold-mldsa: ${run.stderr.trim() || `exit ${run.status}`}`);
  // The reference prints its parameter-set name first; the answer is the last line.
  const out = JSON.parse(run.stdout.trim().split("\n").at(-1)!) as { scheme: string; t: number; n: number; signers: number[]; public_key: string; signature: string; attempts: number };
  if (out.scheme !== "ml-dsa-65") throw new Error("threshold-mldsa: unexpected scheme");
  if (!verifySignature("ml-dsa-65", out.public_key, request.message, out.signature, request.context)) throw new Error("threshold-mldsa: the signature did not verify");
  return { scheme: "ml-dsa-65", t: out.t, n: out.n, signers: out.signers, publicKey: out.public_key, signature: out.signature, attempts: out.attempts };
}

/**
 * The same thing in the shape of the signer's key material (scheme id, public key, sign), so it can
 * stand where an ml-dsa-65 key stands. The seed stays with the caller: this is the customer's side.
 */
export function thresholdKey(binary: string, group: { t: number; n: number; signers: number[]; seed: string }): { schemeId: "ml-dsa-65"; publicKey: string; sign(data: Uint8Array): string } {
  const sign = (data: Uint8Array) => thresholdSign(binary, { ...group, message: data });
  // The public key is learnt from one signature over a fixed label.
  const publicKey = sign(new TextEncoder().encode("boli-threshold-mldsa-public-key")).publicKey;
  return { schemeId: "ml-dsa-65", publicKey, sign: (data) => sign(data).signature };
}
