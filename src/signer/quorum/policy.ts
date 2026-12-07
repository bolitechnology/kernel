// SPDX-License-Identifier: MIT OR Apache-2.0
// Quorum policy: k of n independent signers must each sign.
//
// This is a policy over several ordinary signatures, NOT threshold cryptography: there is no
// shared key, every signer has its own key under its own scheme, the result is a list of
// signatures (its size grows with k), and anyone reading it sees who signed. It is the sound
// way to require several approvers when a scheme has no practical threshold form, which is the
// case for the hash-based schemes (SLH-DSA, XMSS). It is scheme-agnostic: a signer may use any
// scheme verifySignature knows, and a policy can require signatures under more than one scheme
// so that one broken algorithm is not enough.
//
// What each signer signs binds the policy: the bytes are a label, the SHA-256 of the canonical
// policy and the SHA-256 of the data. A signature made under one policy is useless under
// another, and a quorum can be re-checked from a receipt that carries only the data's hash.
//
// Boli holds none of these keys. No cryptographic primitive is written here.

import { createHash } from "node:crypto";
import { canonicalJson } from "../../../common/canonical.ts";
import { verifySignature } from "../schemes.ts";

export const QUORUM_VERSION = "boli-quorum-v1";

export interface QuorumSigner {
  /** A name unique within the policy. */
  id: string;
  /** A scheme identifier from src/signer/schemes.ts. */
  scheme: string;
  public_key: string;
}

export interface QuorumPolicy {
  version: typeof QUORUM_VERSION;
  /** How many distinct signers must sign. */
  k: number;
  signers: QuorumSigner[];
  /** At least this many different schemes among the signatures that count. Default 1. */
  min_schemes?: number;
}

export interface QuorumSignature {
  policy_sha256: string;
  signatures: { signer: string; signature: string }[];
}

export type QuorumReason = "policy_malformed" | "policy_mismatch" | "signature_malformed" | "unknown_signer" | "duplicate_signer" | "below_quorum" | "too_few_schemes";

export interface QuorumFinding {
  valid: boolean;
  reason: QuorumReason | null;
  /** Signers whose signature verified, in policy order. */
  signed: string[];
  /** Signers who presented a signature that did not verify. */
  rejected: string[];
  /** Schemes among the signatures that verified. */
  schemes: string[];
}

const sha256Hex = (data: Uint8Array | string) => createHash("sha256").update(data).digest("hex");
const HEX64 = /^[0-9a-f]{64}$/;

function wellFormed(p: QuorumPolicy): boolean {
  if (!p || p.version !== QUORUM_VERSION || !Array.isArray(p.signers)) return false;
  const n = p.signers.length;
  if (!Number.isInteger(p.k) || p.k < 1 || p.k > n) return false;
  const min = p.min_schemes ?? 1;
  if (!Number.isInteger(min) || min < 1 || min > p.k) return false;
  for (const s of p.signers) if (!s || typeof s.id !== "string" || s.id === "" || typeof s.scheme !== "string" || typeof s.public_key !== "string") return false;
  // Signers must be independent: one name or one key listed twice would let one party count twice.
  if (new Set(p.signers.map((s) => s.id)).size !== n || new Set(p.signers.map((s) => `${s.scheme}|${s.public_key}`)).size !== n) return false;
  return new Set(p.signers.map((s) => s.scheme)).size >= min;
}

/** SHA-256 of the canonical policy: the policy's identity. */
export function quorumPolicyHash(policy: QuorumPolicy): string {
  return sha256Hex(canonicalJson(policy));
}

/** The bytes every signer signs, from the SHA-256 (hex) of the data. */
export function quorumMessage(policy: QuorumPolicy, dataSha256: string): Uint8Array {
  if (!HEX64.test(dataSha256)) throw new Error("quorum: data hash must be 64 lowercase hex characters");
  return new TextEncoder().encode(`${QUORUM_VERSION}\n${quorumPolicyHash(policy)}\n${dataSha256}`);
}

/** One signer's part. `sign` is the signer's own key; it never comes near Boli. */
export function quorumSign(policy: QuorumPolicy, data: Uint8Array, signerId: string, sign: (bytes: Uint8Array) => string): { signer: string; signature: string } {
  if (!wellFormed(policy) || !policy.signers.some((s) => s.id === signerId)) throw new Error("quorum: signer is not in the policy");
  return { signer: signerId, signature: sign(quorumMessage(policy, sha256Hex(data))) };
}

/** Puts the parts together. It checks nothing: verifyQuorum does. */
export function quorumCombine(policy: QuorumPolicy, parts: { signer: string; signature: string }[]): QuorumSignature {
  return { policy_sha256: quorumPolicyHash(policy), signatures: parts };
}

/** Checks a quorum over data given by its SHA-256 (hex). Never throws. */
export function verifyQuorumOverHash(policy: QuorumPolicy, dataSha256: string, quorum: QuorumSignature): QuorumFinding {
  const finding: QuorumFinding = { valid: false, reason: null, signed: [], rejected: [], schemes: [] };
  const fail = (reason: QuorumReason) => ({ ...finding, reason });
  try {
    if (!wellFormed(policy) || typeof dataSha256 !== "string" || !HEX64.test(dataSha256)) return fail("policy_malformed");
    if (!quorum || !Array.isArray(quorum.signatures) || quorum.signatures.some((s) => !s || typeof s.signer !== "string" || typeof s.signature !== "string")) return fail("signature_malformed");
    if (quorum.policy_sha256 !== quorumPolicyHash(policy)) return fail("policy_mismatch");
    const seen = new Set<string>();
    for (const s of quorum.signatures) {
      if (!policy.signers.some((p) => p.id === s.signer)) return fail("unknown_signer");
      if (seen.has(s.signer)) return fail("duplicate_signer");
      seen.add(s.signer);
    }
    const message = quorumMessage(policy, dataSha256);
    const schemes = new Set<string>();
    for (const signer of policy.signers) {
      const part = quorum.signatures.find((s) => s.signer === signer.id);
      if (!part) continue;
      if (verifySignature(signer.scheme, signer.public_key, message, part.signature)) {
        finding.signed.push(signer.id);
        schemes.add(signer.scheme);
      } else finding.rejected.push(signer.id);
    }
    finding.schemes = [...schemes].sort();
    if (finding.signed.length < policy.k) return fail("below_quorum");
    if (schemes.size < (policy.min_schemes ?? 1)) return fail("too_few_schemes");
    return { ...finding, valid: true };
  } catch {
    return fail("policy_malformed");
  }
}

/** Checks a quorum over the data itself. Never throws. */
export function verifyQuorum(policy: QuorumPolicy, data: Uint8Array, quorum: QuorumSignature): QuorumFinding {
  return verifyQuorumOverHash(policy, sha256Hex(data), quorum);
}

/** What a receipt carries so the quorum can be checked again later, offline, from the receipt alone. */
export interface QuorumEvidence {
  kind: "quorum-policy";
  policy: QuorumPolicy;
  data_sha256: string;
  quorum: QuorumSignature;
}

/** The record to place in a receipt body (for example under `authority_quorum`). Throws if the quorum does not hold. */
export function quorumEvidence(policy: QuorumPolicy, data: Uint8Array, quorum: QuorumSignature): QuorumEvidence {
  const data_sha256 = sha256Hex(data);
  const finding = verifyQuorumOverHash(policy, data_sha256, quorum);
  if (!finding.valid) throw new Error(`quorum: ${finding.reason}`);
  return { kind: "quorum-policy", policy, data_sha256, quorum };
}

/**
 * Re-checks the quorum recorded in a receipt body. The receipt's own signature is checked by the
 * evidence verifier as for any receipt; this checks what is inside. `expectedPolicySha256`
 * pins the policy the authority was given, so a receipt cannot bring a weaker policy of its own.
 */
export function verifyQuorumEvidence(evidence: unknown, expectedPolicySha256: string): QuorumFinding {
  const e = evidence as QuorumEvidence | null;
  const blank: QuorumFinding = { valid: false, reason: "policy_malformed", signed: [], rejected: [], schemes: [] };
  try {
    if (!e || e.kind !== "quorum-policy" || !e.policy || !e.quorum) return blank;
    if (quorumPolicyHash(e.policy) !== expectedPolicySha256) return { ...blank, reason: "policy_mismatch" };
    return verifyQuorumOverHash(e.policy, e.data_sha256, e.quorum);
  } catch {
    return blank;
  }
}
