// SPDX-License-Identifier: MIT OR Apache-2.0
// COSE_Sign1 export of an evidence manifest, shaped as a SCITT Signed Statement (RFC 9943,
// section on Signed Statements) over COSE_Sign1 (RFC 9052). This produces the statement only.
// A transparency service would register it and return a COSE receipt (RFC 9942); no such service
// is reachable from here, so there is no receipt and no claim of registration.
//
// Only EdDSA (COSE alg -8, RFC 9053) is supported: keys of the other schemes are refused rather
// than given an algorithm number this code has not checked against its primary registry entry.

import { canonicalJson } from "../../common/canonical.ts";
import { cborEncode, Tagged } from "../../common/cbor.ts";

export const COSE_ALG_EDDSA = -8;
export const COSE_SIGN1_TAG = 18;
export const STATEMENT_CONTENT_TYPE = "application/vnd.boli.evidence-manifest+json";

/** The bytes a COSE_Sign1 signature covers (RFC 9052 section 4.4), with no external data. */
export function sigStructure(protectedBytes: Uint8Array, payload: Uint8Array): Buffer {
  return cborEncode(["Signature1", protectedBytes, new Uint8Array(0), payload]);
}

export interface StatementInput {
  manifest: unknown;
  keyId: string;
  schemeId: string;
  issuer: string;
  subject: string;
  /** Signs the Sig_structure; returns the raw signature bytes. */
  sign(data: Uint8Array): Uint8Array;
}

export function buildSignedStatement(i: StatementInput): Buffer {
  if (i.schemeId !== "ed25519") throw new Error(`cose: scheme ${i.schemeId} has no COSE algorithm registered in this build`);
  const protectedMap = new Map<number, unknown>([
    [1, COSE_ALG_EDDSA],
    [3, STATEMENT_CONTENT_TYPE],
    [4, Buffer.from(i.keyId, "utf8")],
    [15, new Map<number, unknown>([[1, i.issuer], [2, i.subject]])],
  ]);
  const protectedBytes = cborEncode(protectedMap as never);
  const payload = Buffer.from(canonicalJson(i.manifest), "utf8");
  const signature = i.sign(sigStructure(protectedBytes, payload));
  return cborEncode(new Tagged(COSE_SIGN1_TAG, [protectedBytes, new Map(), payload, signature]));
}
