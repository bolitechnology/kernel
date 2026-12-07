// SPDX-License-Identifier: MIT OR Apache-2.0
// Checks hardware attestation reports from confidential virtual machines: AMD SEV-SNP attestation reports and
// Intel TDX quotes. A report says "a guest with this launch measurement, on a genuine processor, put these 64
// bytes in its report". The caller binds something to those bytes (a key, a nonce) and pins the measurement.
//
// Verifier only. This project runs on no SEV-SNP or TDX machine: these checks are tested on the vendors' ecosystem test
// vectors (one recorded report and one recorded quote published in Google's go-sev-guest and go-tdx-guest
// repositories) and on changed copies of them. Not checked: the platform's TCB level against the vendor's
// current requirement, certificate revocation, and for TDX the QE identity and TCB info collateral.

import { createHash, createPublicKey, verify, X509Certificate } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { AttestationError } from "./evidence.ts";
import { AMD_ARK_ROOTS, INTEL_SGX_ROOTS } from "./confidential-roots.ts";

export interface WorkloadEvidence {
  kind: "sev-snp" | "tdx";
  /** Launch measurement, hex: SNP `measurement`, TDX `mrtd`. */
  measurement: string;
  /** The 64 bytes the guest chose, hex. */
  report_data: string;
  /** Report or quote format version. */
  version: number;
  /** True when the guest's policy allows debugging (the host can then read its memory). Only returned when the caller asked to allow it. */
  debug: boolean;
  /** SNP: chip id and reported TCB. TDX: run-time measurement registers and the TEE TCB version. */
  details: Record<string, string | string[]>;
  limits: string[];
}

export interface ReportPolicy {
  /** Time the certificates must be valid at. */
  now: Date;
  /** Hex. When set, the launch measurement must equal it. */
  measurement?: string;
  /** Hex, up to 64 bytes; the report data must equal it, right-padded with zeros. */
  reportData?: string;
  /** Accept a guest whose policy allows debugging. Off by default: such a guest protects nothing from its host. For tests. */
  allowDebug?: boolean;
  /** PEM roots to trust instead of the built-in vendor roots. For tests. */
  roots?: string[];
}

const SNP_LIMITS = [
  "Verifier only: this project has not produced a report on SEV-SNP hardware; tested on a published recorded report.",
  "The reported TCB is returned, not compared with AMD's current minimum; certificate revocation is not checked.",
  "The report shows what was launched, not what the guest did afterwards.",
];
const TDX_LIMITS = [
  "Verifier only: this project has not produced a quote on TDX hardware; tested on a published recorded quote.",
  "The QE identity, TCB info and revocation lists (Intel's collateral) are not checked, so an out-of-date or revoked platform is not detected.",
  "The quote shows what was launched, not what the guest did afterwards.",
];

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const fail = (code: string, detail?: string): never => { throw new AttestationError(code, detail); };

function pems(text: string): X509Certificate[] {
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  try { return blocks.map((b) => new X509Certificate(b)); } catch { return fail("certificate_unreadable"); }
}

/** Leaf first. Every certificate valid at `now`, each signed by the next, the last one a trusted root (by bytes). */
function chainTo(certs: X509Certificate[], roots: string[], now: Date): void {
  if (certs.length < 2) fail("chain_incomplete");
  const at = now.getTime();
  for (const [i, c] of certs.entries()) if (at < Date.parse(c.validFrom) || at > Date.parse(c.validTo)) fail("chain_not_valid_at_time", `certificate ${i}`);
  for (let i = 0; i + 1 < certs.length; i++) if (!certs[i]!.checkIssued(certs[i + 1]!) || !certs[i]!.verify(certs[i + 1]!.publicKey)) fail("chain_signature", `certificate ${i}`);
  const last = certs[certs.length - 1]!;
  if (!last.verify(last.publicKey)) fail("chain_signature", "root");
  if (!roots.flatMap(pems).some((r) => r.raw.equals(last.raw))) fail("chain_untrusted_root");
}

function expectations(policy: ReportPolicy, measurement: Uint8Array, reportData: Uint8Array): void {
  if (policy.measurement !== undefined && policy.measurement.toLowerCase() !== hex(measurement)) fail("measurement_mismatch");
  if (policy.reportData !== undefined) {
    if (!/^([0-9a-fA-F]{2}){0,64}$/.test(policy.reportData)) fail("report_data_expectation_malformed");
    if (policy.reportData.toLowerCase().padEnd(128, "0") !== hex(reportData)) fail("report_data_mismatch");
  }
}

// ---- AMD SEV-SNP (attestation report, SEV-SNP ABI specification; offsets as in the ABI's ATTESTATION_REPORT structure)

const SNP_SIZE = 0x4a0;
const SNP_SIGNED = 0x2a0;

/** Big-endian r||s (48 bytes each) from the report's little-endian, zero-padded 72-byte fields. */
function snpSignature(report: Buffer): Buffer {
  const part = (at: number): Buffer => {
    const le = report.subarray(at, at + 72);
    if (le.subarray(48).some((b) => b !== 0)) fail("report_signature_malformed");
    return Buffer.from(le.subarray(0, 48)).reverse();
  };
  return Buffer.concat([part(SNP_SIGNED), part(SNP_SIGNED + 72)]);
}

/**
 * `report` is the 1184-byte ATTESTATION_REPORT. `vcek` is the chip's VCEK certificate (DER or PEM), `chain` the ASK and ARK (PEM, as AMD's
 * key distribution service returns them).
 */
export function verifySnpReport(report: Uint8Array, vcek: Uint8Array | string, chain: string, policy: ReportPolicy): WorkloadEvidence {
  const r = Buffer.from(report);
  if (r.length !== SNP_SIZE) fail("report_size", `${r.length} bytes`);
  const version = r.readUInt32LE(0);
  if (version < 2 || version > 5) fail("report_version", String(version));
  if (r.readUInt32LE(0x34) !== 1) fail("report_signature_algorithm");
  let leaf: X509Certificate;
  try { leaf = typeof vcek === "string" ? new X509Certificate(vcek) : new X509Certificate(Buffer.from(vcek)); } catch { return fail("certificate_unreadable"); }
  chainTo([leaf, ...pems(chain)], policy.roots ?? AMD_ARK_ROOTS, policy.now);
  if (!verify("sha384", r.subarray(0, SNP_SIGNED), { key: leaf.publicKey, dsaEncoding: "ieee-p1363" }, snpSignature(r))) fail("report_signature");
  const chipId = r.subarray(0x1a0, 0x1e0);
  // The VCEK is issued for one chip: its hwID extension holds the chip id the report names.
  if (!leaf.raw.includes(chipId)) fail("report_chip_mismatch");
  const policyBits = r.readBigUInt64LE(0x08);
  const debug = ((policyBits >> 19n) & 1n) === 1n;
  if (debug && !policy.allowDebug) fail("report_debug_allowed");
  const measurement = r.subarray(0x90, 0xc0);
  const reportData = r.subarray(0x50, 0x90);
  expectations(policy, measurement, reportData);
  return {
    kind: "sev-snp", measurement: hex(measurement), report_data: hex(reportData), version, debug,
    details: { chip_id: hex(chipId), reported_tcb: hex(r.subarray(0x180, 0x188)), guest_policy: `0x${policyBits.toString(16)}`, vmpl: String(r.readUInt32LE(0x30)), host_data: hex(r.subarray(0xc0, 0xe0)) },
    limits: SNP_LIMITS,
  };
}

// ---- Intel TDX (quote version 4, ECDSA P-256 attestation key, certification data type 6 holding the QE report and a type 5 PCK chain)

const TDX_HEADER = 48;
const TDX_BODY = 584;

function p256(raw: Uint8Array): KeyObject {
  if (raw.length !== 64) fail("quote_key_malformed");
  const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
  try { return createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64(raw.subarray(0, 32)), y: b64(raw.subarray(32)) }, format: "jwk" }); } catch { return fail("quote_key_malformed"); }
}

export function verifyTdxQuote(quote: Uint8Array, policy: ReportPolicy): WorkloadEvidence {
  const q = Buffer.from(quote);
  let at = TDX_HEADER + TDX_BODY;
  const take = (n: number): Buffer => {
    if (n < 0 || at + n > q.length) fail("quote_truncated");
    const out = q.subarray(at, at + n);
    at += n;
    return out;
  };
  if (q.length < at + 4) fail("quote_truncated");
  const version = q.readUInt16LE(0);
  if (version !== 4) fail("quote_version", String(version));
  if (q.readUInt16LE(2) !== 2) fail("quote_key_type");
  if (q.readUInt32LE(4) !== 0x81) fail("quote_not_tdx");
  const signedLength = take(4).readUInt32LE(0);
  if (at + signedLength > q.length) fail("quote_truncated");
  const signature = take(64);
  const attestationKey = take(64);
  if (take(2).readUInt16LE(0) !== 6) fail("quote_certification_type");
  take(4);
  const qeReport = take(384);
  const qeSignature = take(64);
  const authData = take(take(2).readUInt16LE(0));
  if (take(2).readUInt16LE(0) !== 5) fail("quote_certification_type");
  const pck = pems(take(take(4).readUInt32LE(0)).toString("latin1"));
  chainTo(pck, policy.roots ?? INTEL_SGX_ROOTS, policy.now);
  // The PCK certificate vouches for the quoting enclave's report; that report commits to the attestation key; the key signs the quote.
  if (!verify("sha256", qeReport, { key: pck[0]!.publicKey, dsaEncoding: "ieee-p1363" }, qeSignature)) fail("quote_qe_report_signature");
  const committed = createHash("sha256").update(attestationKey).update(authData).digest();
  if (!qeReport.subarray(320, 352).equals(committed) || qeReport.subarray(352, 384).some((b) => b !== 0)) fail("quote_attestation_key_not_committed");
  if (!verify("sha256", q.subarray(0, TDX_HEADER + TDX_BODY), { key: p256(attestationKey), dsaEncoding: "ieee-p1363" }, signature)) fail("quote_signature");
  const body = q.subarray(TDX_HEADER, TDX_HEADER + TDX_BODY);
  const debug = (body[120]! & 1) === 1;
  if (debug && !policy.allowDebug) fail("quote_debug");
  const measurement = body.subarray(136, 184);
  const reportData = body.subarray(520, 584);
  expectations(policy, measurement, reportData);
  return {
    kind: "tdx", measurement: hex(measurement), report_data: hex(reportData), version, debug,
    details: {
      tee_tcb_svn: hex(body.subarray(0, 16)), mrseam: hex(body.subarray(16, 64)), td_attributes: hex(body.subarray(120, 128)),
      rtmr: [0, 1, 2, 3].map((i) => hex(body.subarray(328 + 48 * i, 376 + 48 * i))),
    },
    limits: TDX_LIMITS,
  };
}
