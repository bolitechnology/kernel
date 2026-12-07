// SPDX-License-Identifier: MIT OR Apache-2.0
// SEV-SNP report and TDX quote verification, on the vendors' ecosystem test vectors only (see attest/test/fixtures/confidential/README.md).
// No SEV-SNP or TDX hardware was used.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { AttestationError } from "../src/evidence.ts";
import { verifySnpReport, verifyTdxQuote } from "../src/confidential.ts";

const dir = new URL("./fixtures/confidential/", import.meta.url);
const file = (n: string) => readFileSync(new URL(n, dir));
const NOW = new Date("2026-12-07T00:00:00Z");
// The recorded SNP report comes from a guest whose policy allows debugging, so the default policy refuses it (tested below).
const DBG = { now: NOW, allowDebug: true };
const code = (c: string) => (e: unknown) => e instanceof AttestationError && e.code === c;

const report = file("attestation.bin");
const vcek = file("vcek.testcer");
const amdChain = file("ask_ark_milan.pem").toString("utf8");
const quote = file("tdx_prod_quote_SPR_E4.dat");

test("SEV-SNP: the recorded report verifies under its VCEK and AMD's Milan chain", () => {
  const e = verifySnpReport(report, vcek, amdChain, DBG);
  assert.equal(e.kind, "sev-snp");
  assert.equal(e.measurement.length, 96);
  assert.equal(e.report_data.length, 128);
  assert.equal(e.debug, true);
  assert.throws(() => verifySnpReport(report, vcek, amdChain, { now: NOW }), code("report_debug_allowed"));
  assert.ok(e.limits.some((l) => l.startsWith("Verifier only")));
  // Pinned expectations pass when they are the report's own, and fail otherwise.
  verifySnpReport(report, vcek, amdChain, { ...DBG, measurement: e.measurement, reportData: e.report_data });
  assert.throws(() => verifySnpReport(report, vcek, amdChain, { ...DBG, measurement: "00".repeat(48) }), code("measurement_mismatch"));
  assert.throws(() => verifySnpReport(report, vcek, amdChain, { ...DBG, reportData: "ff" }), code("report_data_mismatch"));
});

test("SEV-SNP: any changed byte of the signed part, a changed signature, another root, a wrong time and a wrong size fail", () => {
  for (const at of [0x00, 0x08, 0x50, 0x90, 0xc0, 0x1a0, 0x29f]) {
    const bad = Buffer.from(report); bad[at]! ^= 1;
    assert.throws(() => verifySnpReport(bad, vcek, amdChain, DBG), AttestationError, `byte ${at}`);
  }
  const sig = Buffer.from(report); sig[0x2a0 + 5]! ^= 1;
  assert.throws(() => verifySnpReport(sig, vcek, amdChain, DBG), code("report_signature"));
  assert.throws(() => verifySnpReport(report, vcek, amdChain, { ...DBG, roots: [file("trusted_root.pem").toString("utf8")] }), code("chain_untrusted_root"));
  assert.throws(() => verifySnpReport(report, vcek, amdChain, { now: new Date("2051-01-01T00:00:00Z") }), code("chain_not_valid_at_time"));
  assert.throws(() => verifySnpReport(report.subarray(0, 1000), vcek, amdChain, DBG), code("report_size"));
  // The ASK alone (no ARK) does not anchor.
  const askOnly = amdChain.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)![0];
  assert.throws(() => verifySnpReport(report, vcek, askOnly, DBG), AttestationError);
});

test("TDX: the recorded version 4 quote verifies to Intel's SGX root", () => {
  const e = verifyTdxQuote(quote, { now: NOW });
  assert.equal(e.kind, "tdx");
  assert.equal(e.version, 4);
  assert.equal(e.debug, false);
  assert.equal(e.measurement.length, 96);
  assert.equal((e.details["rtmr"] as string[]).length, 4);
  verifyTdxQuote(quote, { now: NOW, measurement: e.measurement, reportData: e.report_data });
  assert.throws(() => verifyTdxQuote(quote, { now: NOW, measurement: "11".repeat(48) }), code("measurement_mismatch"));
  assert.throws(() => verifyTdxQuote(quote, { now: NOW, reportData: "00".repeat(63) + "01" }), code("report_data_mismatch"));
});

test("TDX: a changed header or body, signature, attestation key, QE report, another root and a cut quote fail", () => {
  const flip = (at: number) => { const b = Buffer.from(quote); b[at]! ^= 1; return b; };
  for (const at of [8, 48, 48 + 136, 48 + 520, 48 + 583]) assert.throws(() => verifyTdxQuote(flip(at), { now: NOW }), code("quote_signature"), `byte ${at}`);
  assert.throws(() => verifyTdxQuote(flip(636 + 3), { now: NOW }), code("quote_signature"));
  assert.throws(() => verifyTdxQuote(flip(636 + 64 + 3), { now: NOW }), AttestationError);
  assert.throws(() => verifyTdxQuote(flip(636 + 128 + 6 + 10), { now: NOW }), code("quote_qe_report_signature"));
  assert.throws(() => verifyTdxQuote(quote, { now: NOW, roots: [amdChain] }), code("chain_untrusted_root"));
  assert.throws(() => verifyTdxQuote(quote.subarray(0, 700), { now: NOW }), AttestationError);
  assert.throws(() => verifyTdxQuote(flip(0), { now: NOW }), code("quote_version"));
});
