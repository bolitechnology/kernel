// SPDX-License-Identifier: MIT OR Apache-2.0
// Apple App Attest verifier against a RECORDED attestation and assertion from a real device (development
// environment, iOS 14.4), published by veehaitch/devicecheck-appattest (Apache-2.0), signed by Apple's CA.
// Real certificates are checked as of the day they were made (their validity is short).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import YAML from "yaml";
import { AttestationError, verifyAppleAssertion, verifyAppleAttestation } from "../src/index.ts";

const docs = YAML.parseAllDocuments(readFileSync(new URL("./fixtures/apple-ios-14.4-development.yaml", import.meta.url), "utf8")).map((d) => d.toJS());
const att = docs.find((d) => d.type === "attestation");
const asr = docs.find((d) => d.type === "assertion");
const appId = `${att.teamIdentifier}.${att.bundleIdentifier}`;
const now = new Date(att.timestamp);
const base = { attestation: Buffer.from(att.attestationBase64, "base64"), clientDataHash: Buffer.from(att.clientDataHashSha256Base64, "base64"), keyId: att.keyIdBase64, appId, environment: "development" as const, now };
const code = (f: () => unknown) => { try { f(); } catch (e) { return e instanceof AttestationError ? e.code : String(e); } return "passed"; };

test("a recorded real attestation verifies and names the key and app", () => {
  const r = verifyAppleAttestation(base);
  assert.equal(r.evidence.platform, "ios");
  assert.equal(r.evidence.secure_hardware, "secure_enclave");
  assert.equal(r.evidence.app_id, appId);
  assert.equal(r.evidence.key_id, att.keyIdBase64);
  assert.ok(r.evidence.limits.some((l) => /not what the person saw/.test(l)));
  assert.ok(r.evidence.limits.some((l) => /real device/.test(l)));
});

test("attestation refusals", () => {
  assert.equal(code(() => verifyAppleAttestation({ ...base, clientDataHash: Buffer.alloc(32) })), "nonce_mismatch");
  assert.equal(code(() => verifyAppleAttestation({ ...base, appId: `${att.teamIdentifier}.com.other.app` })), "app_id_mismatch");
  assert.equal(code(() => verifyAppleAttestation({ ...base, environment: "production" })), "environment_mismatch");
  assert.equal(code(() => verifyAppleAttestation({ ...base, keyId: Buffer.alloc(32, 1).toString("base64") })), "key_id_mismatch");
  assert.equal(code(() => verifyAppleAttestation({ ...base, roots: [] })), "chain_untrusted_root");
  assert.equal(code(() => verifyAppleAttestation({ ...base, now: new Date("2031-01-01") })), "chain_not_valid_at_time");
  const bent = Buffer.from(base.attestation); const at = bent.indexOf(Buffer.from("apple-appattest")) + 2; bent[at] = bent[at]! ^ 1;
  assert.equal(code(() => verifyAppleAttestation({ ...base, attestation: bent })), "wrong_format");
  const flipped = Buffer.from(base.attestation); flipped[300] = flipped[300]! ^ 1; // inside the leaf certificate
  assert.notEqual(code(() => verifyAppleAttestation({ ...base, attestation: flipped })), "passed");
});

test("a recorded real assertion verifies, and a replayed counter does not", () => {
  const ok = verifyAppleAttestation(base);
  const input = { assertion: Buffer.from(asr.assertionBase64, "base64"), clientDataHash: Buffer.from(asr.clientDataHashSha256Base64, "base64"), publicKeyPem: ok.publicKeyPem, appId, keyId: asr.keyIdBase64, previousCounter: 0, now };
  const r = verifyAppleAssertion(input);
  assert.equal(r.counter, asr.counter);
  assert.equal(code(() => verifyAppleAssertion({ ...input, previousCounter: r.counter })), "counter_replay");
  assert.equal(code(() => verifyAppleAssertion({ ...input, clientDataHash: Buffer.alloc(32) })), "signature_invalid");
  assert.equal(code(() => verifyAppleAssertion({ ...input, appId: "X.other" })), "app_id_mismatch");
});
