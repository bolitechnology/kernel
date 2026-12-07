// SPDX-License-Identifier: MIT OR Apache-2.0
// Offline check of a COSE_Sign1 SCITT Signed Statement made by src/evidence/cose.ts: the CBOR
// structure (tag 18, four members), the protected header (alg, kid, content type, CWT claims with
// issuer and subject), the EdDSA signature over the Sig_structure with a key from the bundle, and
// that the payload is the export's manifest. It checks nothing about registration in a
// transparency service: there is none.

import { createPublicKey, verify as edVerify } from "node:crypto";
import { canonicalJson } from "../../common/canonical.ts";
import { cborDecode, Tagged } from "../../common/cbor.ts";
import { COSE_ALG_EDDSA, COSE_SIGN1_TAG, STATEMENT_CONTENT_TYPE, sigStructure } from "../evidence/cose.ts";
import type { EvidenceExport } from "./index.ts";

export interface StatementFinding {
  valid: boolean;
  reasons: string[];
  issuer: string | null;
  subject: string | null;
  key_id: string | null;
}

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function verifyCoseStatement(bytes: Uint8Array, exported: EvidenceExport): StatementFinding {
  const f: StatementFinding = { valid: false, reasons: [], issuer: null, subject: null, key_id: null };
  try {
    const top = cborDecode(bytes);
    if (!(top instanceof Tagged) || top.tag !== COSE_SIGN1_TAG || !Array.isArray(top.value) || top.value.length !== 4) { f.reasons.push("structure"); return f; }
    const [protectedBytes, unprotectedHeader, payload, signature] = top.value as [unknown, unknown, unknown, unknown];
    if (!(protectedBytes instanceof Uint8Array) || !(unprotectedHeader instanceof Map) || !(payload instanceof Uint8Array) || !(signature instanceof Uint8Array)) { f.reasons.push("structure"); return f; }
    const h = cborDecode(protectedBytes);
    if (!(h instanceof Map)) { f.reasons.push("protected_header"); return f; }
    if (h.get(1) !== COSE_ALG_EDDSA) f.reasons.push("alg");
    if (h.get(3) !== STATEMENT_CONTENT_TYPE) f.reasons.push("content_type");
    const claims = h.get(15);
    if (!(claims instanceof Map) || typeof claims.get(1) !== "string" || typeof claims.get(2) !== "string") f.reasons.push("cwt_claims");
    else { f.issuer = claims.get(1) as string; f.subject = claims.get(2) as string; }
    const kid = h.get(4);
    if (!(kid instanceof Uint8Array)) { f.reasons.push("kid"); return f; }
    f.key_id = Buffer.from(kid).toString("utf8");
    const key = exported.bundle.keys.find((k) => k.id === f.key_id);
    if (!key || key.algorithm !== "ed25519" || key.revoked_at !== null) { f.reasons.push("key"); return f; }
    const pub = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(key.public_key, "base64")]), format: "der", type: "spki" });
    if (!edVerify(null, sigStructure(protectedBytes, payload), pub, signature)) f.reasons.push("signature");
    if (Buffer.from(payload).toString("utf8") !== canonicalJson(exported.manifest)) f.reasons.push("payload_is_manifest");
    if (f.subject !== `sha256:${exported.manifest.bundle_sha256}`) f.reasons.push("subject");
    f.valid = f.reasons.length === 0;
  } catch (e) {
    f.reasons.push(`malformed: ${(e as Error).message}`);
  }
  return f;
}
