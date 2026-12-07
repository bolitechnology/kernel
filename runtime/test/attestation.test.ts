// SPDX-License-Identifier: MIT OR Apache-2.0
// The offline check of a recorded runtime attestation (made with a software TPM; fixtures/README.md), and every
// way of lying about it. Needs nothing but the fixture.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { canonicalJson, sha256Hex } from "../../common/canonical.ts";
import { RUNTIME_ATTESTATION_FORMAT, RUNTIME_ATTESTATION_FORMAT_LEGACY_V1, measurementValue, replayEventLog, verifyReceiptRuntime, verifyRuntimeAttestation, type RuntimeAttestation } from "../attestation.ts";

const recorded = JSON.parse(readFileSync(new URL("./fixtures/attestation-swtpm.json", import.meta.url), "utf8")) as RuntimeAttestation;
const trusted = { trustedAttestationKeys: [recorded.tpm.ak_public_pem] };
const clone = (): RuntimeAttestation => structuredClone(recorded);

test("recorded attestation: the quote verifies, the PCR is the replay of the log, the measurement is that of the named modules", () => {
  const m = recorded.measurement;
  const e = verifyRuntimeAttestation(recorded, { ...trusted, guardSha256: m.guard_sha256, verifierSha256: m.verifier_sha256 });
  assert.equal(e.reason, null);
  assert.equal(e.valid, true);
  assert.equal(e.measurement!.value, measurementValue(m.guard_sha256, m.verifier_sha256));
  assert.equal(replayEventLog(recorded.tpm.event_log), recorded.tpm.pcr_value);
  assert.equal(recorded.tpm.tcti, "swtpm");
  assert.ok(e.limits.some((l) => l.includes("software TPM")));
});

test("recorded attestation: each way of lying about it is refused", () => {
  const cases: [string, (d: RuntimeAttestation) => void, object?][] = [
    ["attestation_key_not_trusted", () => {}, { trustedAttestationKeys: [] }],
    ["quote_signature", (d) => { const q = Buffer.from(d.tpm.quote, "base64"); q[q.length - 1]! ^= 1; d.tpm.quote = q.toString("base64"); }],
    ["quote_signature", (d) => { const s = Buffer.from(d.tpm.signature, "base64"); s[s.length - 1]! ^= 1; d.tpm.signature = s.toString("base64"); }],
    ["pcr_mismatch", (d) => { d.tpm.event_log = [...d.tpm.event_log, d.measurement.value]; }],
    ["pcr_mismatch", (d) => { d.measurement.guard_sha256 = "00".repeat(32); d.measurement.value = measurementValue(d.measurement.guard_sha256, d.measurement.verifier_sha256); d.tpm.event_log = d.tpm.event_log.map(() => d.measurement.value); }],
    ["measurement_inconsistent", (d) => { d.measurement.guard_sha256 = "11".repeat(32); }],
    ["quote_selection", (d) => { d.tpm.pcr = 14; }],
    ["context_mismatch", (d) => { d.context = { ...d.context, service: "another" }; }],
    ["guard_not_expected", () => {}, { ...trusted, guardSha256: "22".repeat(32) }],
    ["verifier_not_expected", () => {}, { ...trusted, verifierSha256: "22".repeat(32) }],
    ["format", (d) => { (d as any).format = "runtime-attestation/9"; }],
    ["format", (d) => { d.tpm.event_log = []; }],
  ];
  for (const [reason, change, policy] of cases) {
    const d = clone(); change(d);
    const e = verifyRuntimeAttestation(d, (policy ?? trusted) as any);
    assert.equal(e.valid, false, reason);
    assert.equal(e.reason, reason);
  }
  // Another key that signs nothing here: generated, trusted, but not the one in the document.
  const other = execFileSync(process.execPath, ["-e", "const{generateKeyPairSync:g}=require('crypto');process.stdout.write(g('ec',{namedCurve:'P-256'}).publicKey.export({type:'spki',format:'pem'}))"], { encoding: "utf8" });
  assert.equal(verifyRuntimeAttestation(recorded, { trustedAttestationKeys: [other] }).reason, "attestation_key_not_trusted");
  const swapped = clone(); swapped.tpm.ak_public_pem = other;
  assert.equal(verifyRuntimeAttestation(swapped, { trustedAttestationKeys: [other] }).reason, "quote_signature");
});

test("a receipt refers to the attestation by hash, and a receipt naming another one is refused", () => {
  const e = verifyRuntimeAttestation(recorded, trusted);
  const ref = { attestation_sha256: e.attestation_sha256, measurement: recorded.measurement.value, guard_sha256: recorded.measurement.guard_sha256 };
  assert.equal(e.attestation_sha256, sha256Hex(canonicalJson(recorded)));
  assert.equal(verifyReceiptRuntime({ runtime_attestation: ref }, recorded, trusted).valid, true);
  assert.equal(verifyReceiptRuntime({}, recorded, trusted).reason, "receipt_has_no_runtime_attestation");
  assert.equal(verifyReceiptRuntime({ runtime_attestation: { ...ref, attestation_sha256: "0".repeat(64) } }, recorded, trusted).reason, "receipt_names_another_attestation");
  assert.equal(verifyReceiptRuntime({ runtime_attestation: { ...ref, measurement: "0".repeat(64) } }, recorded, trusted).reason, "receipt_measurement_mismatch");
});

test("version 1 (frozen): a document made before the neutral identifiers still verifies, and its rules do not mix with version 2", () => {
  const v1 = JSON.parse(readFileSync(new URL("./fixtures/attestation-swtpm-v1.json", import.meta.url), "utf8")) as RuntimeAttestation;
  assert.equal(v1.format, RUNTIME_ATTESTATION_FORMAT_LEGACY_V1);
  assert.equal(recorded.format, RUNTIME_ATTESTATION_FORMAT);
  const m = v1.measurement;
  const policy = { trustedAttestationKeys: [v1.tpm.ak_public_pem], guardSha256: m.guard_sha256, verifierSha256: m.verifier_sha256 };
  assert.equal(verifyRuntimeAttestation(v1, policy).reason, null);
  assert.equal(m.value, measurementValue(m.guard_sha256, m.verifier_sha256, RUNTIME_ATTESTATION_FORMAT_LEGACY_V1));
  assert.notEqual(m.value, measurementValue(m.guard_sha256, m.verifier_sha256));
  // Relabelling a version 1 document as version 2 (or the reverse) changes the measurement rule and is refused.
  const relabelled = structuredClone(v1); (relabelled as any).format = RUNTIME_ATTESTATION_FORMAT;
  assert.equal(verifyRuntimeAttestation(relabelled, policy).reason, "measurement_inconsistent");
  const back = clone(); (back as any).format = RUNTIME_ATTESTATION_FORMAT_LEGACY_V1;
  assert.equal(verifyRuntimeAttestation(back, trusted).reason, "measurement_inconsistent");
});
