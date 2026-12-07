// SPDX-License-Identifier: MIT OR Apache-2.0
// Checks a runtime attestation offline: a TPM 2.0 quote over the PCR into which the launcher (measured-runtime) extended the
// measurement of the policy guard component and the verifier module.
//
// What a valid attestation shows: a TPM holding the pinned attestation key signed a quote; the quoted PCR equals the
// replay of the event log; the last event is the measurement of exactly these two modules; and the quote's qualifying
// data is the hash of the stated context. What it does not show is listed in `limits`.

import { createHash, createPublicKey, verify } from "node:crypto";
import { canonicalJson, sha256Hex } from "../common/canonical.ts";

/** The attestation format written today. */
export const RUNTIME_ATTESTATION_FORMAT = "runtime-attestation/2";
/** The frozen identifier of version 1. Read only: documents made under it stay verifiable; nothing new is written with it. */
export const RUNTIME_ATTESTATION_FORMAT_LEGACY_V1 = "boli-runtime-attestation/1";
const MEASUREMENT_PREFIX: Record<string, string> = { [RUNTIME_ATTESTATION_FORMAT]: "runtime-measurement/2", [RUNTIME_ATTESTATION_FORMAT_LEGACY_V1]: "boli-runtime-measurement/1" };

export interface RuntimeAttestation {
  format: typeof RUNTIME_ATTESTATION_FORMAT | typeof RUNTIME_ATTESTATION_FORMAT_LEGACY_V1;
  measurement: { runtime: string; guard_sha256: string; verifier_sha256: string; value: string };
  /** Free-form facts the quote is bound to (service, time, signing key ids). Its canonical JSON is hashed into the quote. */
  context: Record<string, unknown>;
  tpm: { pcr: number; bank: "sha256"; event_log: string[]; pcr_value: string; quote: string; signature: string; signature_format: "ecdsa-der"; ak_public_pem: string; tcti: string };
}

export interface RuntimePolicy {
  /** Attestation keys the verifier trusts (PEM, P-256). The document's own key is used only if it is one of these. */
  trustedAttestationKeys: string[];
  /** When set, the measured modules must be exactly these (SHA-256, hex). */
  guardSha256?: string;
  verifierSha256?: string;
}

export interface RuntimeEvidence {
  valid: boolean;
  reason: string | null;
  /** SHA-256 of the canonical JSON of the attestation: what a receipt refers to. */
  attestation_sha256: string;
  measurement: RuntimeAttestation["measurement"] | null;
  context: Record<string, unknown> | null;
  /** The TPM's reset and restart counters and clock at the quote, from the signed structure. */
  clock: { clock_ms: string; reset_count: number; restart_count: number; safe: boolean } | null;
  limits: string[];
}

export const RUNTIME_LIMITS = [
  "The attestation key is one the operator pinned. Its link to a TPM maker's endorsement certificate is not checked, so the quote shows a TPM the operator named, not a certified chip.",
  "A software TPM (swtpm) gives no hardware protection: its state is a file on the host. Every test here uses one.",
  "The launcher that measures the modules is not itself measured (no measured boot or IMA chain is checked), so a host that replaces the launcher can extend any value.",
  "It shows which modules were loaded, not that every decision or receipt of the service passed through them; the receipt signing key is not held in the TPM.",
];

/** The measured value for two module hashes. `format` selects the version; the default is the current one. */
export const measurementValue = (guardSha256: string, verifierSha256: string, format: string = RUNTIME_ATTESTATION_FORMAT): string => sha256Hex(`${MEASUREMENT_PREFIX[format] ?? MEASUREMENT_PREFIX[RUNTIME_ATTESTATION_FORMAT]}\n${guardSha256}\n${verifierSha256}\n`);

export function replayEventLog(events: string[]): string {
  let v: Buffer = Buffer.alloc(32);
  for (const e of events) {
    if (!/^[0-9a-f]{64}$/.test(e)) throw new Error("event_log_malformed");
    v = createHash("sha256").update(v).update(Buffer.from(e, "hex")).digest();
  }
  return v.toString("hex");
}

const spki = (pem: string): string => createPublicKey(pem).export({ type: "spki", format: "der" }).toString("hex");

/** The fields of a TPMS_ATTEST of type quote (TPM 2.0 Library, Part 2: Structures). */
function parseQuote(q: Buffer): { extraData: Buffer; clock: RuntimeEvidence["clock"]; selections: { hash: number; pcrs: number[] }[]; pcrDigest: Buffer } {
  let at = 0;
  const need = (n: number) => { if (at + n > q.length) throw new Error("quote_truncated"); };
  const u8 = () => { need(1); return q[at++]!; };
  const u16 = () => { need(2); at += 2; return q.readUInt16BE(at - 2); };
  const u32 = () => { need(4); at += 4; return q.readUInt32BE(at - 4); };
  const u64 = () => { need(8); at += 8; return q.readBigUInt64BE(at - 8); };
  const sized = () => { const n = u16(); need(n); at += n; return q.subarray(at - n, at); };
  if (u32() !== 0xff544347) throw new Error("quote_magic");
  if (u16() !== 0x8018) throw new Error("quote_type");
  sized(); // qualifiedSigner
  const extraData = sized();
  const clock = { clock_ms: u64().toString(), reset_count: u32(), restart_count: u32(), safe: u8() === 1 };
  u64(); // firmwareVersion
  const count = u32();
  if (count > 8) throw new Error("quote_selection");
  const selections = [];
  for (let i = 0; i < count; i++) {
    const hash = u16();
    const size = u8();
    need(size);
    const pcrs: number[] = [];
    for (let b = 0; b < size; b++) for (let bit = 0; bit < 8; bit++) if (q[at + b]! & (1 << bit)) pcrs.push(b * 8 + bit);
    at += size;
    selections.push({ hash, pcrs });
  }
  const pcrDigest = sized();
  if (at !== q.length) throw new Error("quote_trailing_bytes");
  return { extraData, clock, selections, pcrDigest };
}

export function runtimeAttestationSha256(doc: unknown): string {
  return sha256Hex(canonicalJson(doc));
}

export function verifyRuntimeAttestation(doc: RuntimeAttestation, policy: RuntimePolicy): RuntimeEvidence {
  const out = (reason: string | null, extra: Partial<RuntimeEvidence> = {}): RuntimeEvidence => ({
    valid: reason === null, reason, attestation_sha256: runtimeAttestationSha256(doc), measurement: null, context: null, clock: null, limits: RUNTIME_LIMITS, ...extra,
  });
  try {
    if ((doc?.format !== RUNTIME_ATTESTATION_FORMAT && doc?.format !== RUNTIME_ATTESTATION_FORMAT_LEGACY_V1) || !doc.tpm || !doc.measurement || typeof doc.context !== "object" || doc.context === null) return out("format");
    const t = doc.tpm, m = doc.measurement;
    if (t.bank !== "sha256" || !Number.isInteger(t.pcr) || t.pcr < 0 || t.pcr > 23 || !Array.isArray(t.event_log) || t.event_log.length === 0 || t.event_log.length > 4096) return out("format");
    // 1. The key is one the verifier already trusts.
    let key: string;
    try { key = spki(t.ak_public_pem); } catch { return out("attestation_key_unreadable"); }
    if (!policy.trustedAttestationKeys.some((k) => spki(k) === key)) return out("attestation_key_not_trusted");
    // 2. The TPM signed this quote.
    const quote = Buffer.from(t.quote, "base64");
    if (!verify("sha256", quote, createPublicKey(t.ak_public_pem), Buffer.from(t.signature, "base64"))) return out("quote_signature");
    const q = parseQuote(quote);
    // 3. The quote covers exactly the one PCR, and its value is the replay of the event log.
    if (q.selections.length !== 1 || q.selections[0]!.hash !== 0x000b || q.selections[0]!.pcrs.length !== 1 || q.selections[0]!.pcrs[0] !== t.pcr) return out("quote_selection");
    const replayed = replayEventLog(t.event_log);
    if (!createHash("sha256").update(Buffer.from(replayed, "hex")).digest().equals(q.pcrDigest)) return out("pcr_mismatch");
    // 4. Every event is the measurement of the stated modules (a restart extends it again); nothing else was extended.
    if (m.value !== measurementValue(m.guard_sha256, m.verifier_sha256, doc.format)) return out("measurement_inconsistent");
    if (t.event_log.some((e) => e !== m.value)) return out("event_log_has_other_measurements");
    if (policy.guardSha256 !== undefined && policy.guardSha256 !== m.guard_sha256) return out("guard_not_expected");
    if (policy.verifierSha256 !== undefined && policy.verifierSha256 !== m.verifier_sha256) return out("verifier_not_expected");
    // 5. The quote is bound to the context.
    if (q.extraData.toString("hex") !== sha256Hex(canonicalJson(doc.context))) return out("context_mismatch");
    return out(null, { measurement: m, context: doc.context, clock: q.clock });
  } catch (e) {
    return out(e instanceof Error && /^[a-z_]+$/.test(e.message) ? e.message : "malformed");
  }
}

/** What a receipt carries to point at the attestation of the runtime that decided. */
export interface RuntimeReference { attestation_sha256: string; measurement: string; guard_sha256: string }

/** Checks that a receipt's `runtime_attestation` names this attestation and that the attestation holds. */
export function verifyReceiptRuntime(receiptBody: Record<string, unknown>, doc: RuntimeAttestation, policy: RuntimePolicy): RuntimeEvidence {
  const evidence = verifyRuntimeAttestation(doc, policy);
  if (!evidence.valid) return evidence;
  const ref = receiptBody["runtime_attestation"] as RuntimeReference | undefined;
  const bad = (reason: string): RuntimeEvidence => ({ ...evidence, valid: false, reason });
  if (!ref || typeof ref !== "object") return bad("receipt_has_no_runtime_attestation");
  if (ref.attestation_sha256 !== evidence.attestation_sha256) return bad("receipt_names_another_attestation");
  if (ref.measurement !== doc.measurement.value || ref.guard_sha256 !== doc.measurement.guard_sha256) return bad("receipt_measurement_mismatch");
  return evidence;
}
