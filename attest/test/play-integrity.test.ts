// SPDX-License-Identifier: MIT OR Apache-2.0
// Play Integrity verdict checks. The verdicts are written by hand in the shape Google documents for
// decodeIntegrityToken; no real token was available, and decoding is outside this code.

import assert from "node:assert/strict";
import { test } from "node:test";
import { AttestationError, verifyPlayIntegrity, type PlayIntegrityVerdict } from "../src/index.ts";

const now = new Date("2026-12-06T12:00:00Z");
const digestHex = "ab".repeat(32);
const digestB64u = Buffer.from(digestHex, "hex").toString("base64url");
const verdict = (): PlayIntegrityVerdict => ({
  requestDetails: { requestPackageName: "com.example.app", requestHash: "h1", timestampMillis: String(now.getTime() - 5000) },
  appIntegrity: { appRecognitionVerdict: "PLAY_RECOGNIZED", packageName: "com.example.app", certificateSha256Digest: [digestB64u], versionCode: "7" },
  deviceIntegrity: { deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY"] },
  accountDetails: { appLicensingVerdict: "LICENSED" },
});
const input = (v = verdict(), extra: object = {}) => ({ verdict: v, packageName: "com.example.app", requestHash: "h1", signingCertSha256: [digestHex], now, ...extra });
const code = (f: () => unknown) => { try { f(); } catch (e) { return e instanceof AttestationError ? e.code : String(e); } return "passed"; };

test("a good verdict is a signal with no key and no secure hardware claim", () => {
  const e = verifyPlayIntegrity(input());
  assert.equal(e.kind, "play_integrity"); assert.equal(e.secure_hardware, "none");
  assert.ok(e.limits.some((l) => /signal/.test(l)));
});

test("refusals", () => {
  assert.equal(code(() => verifyPlayIntegrity(input(verdict(), { requestHash: "h2" }))), "request_hash_mismatch");
  assert.equal(code(() => verifyPlayIntegrity(input(verdict(), { packageName: "com.other" }))), "package_mismatch");
  assert.equal(code(() => verifyPlayIntegrity(input(verdict(), { now: new Date(now.getTime() + 600_000) }))), "stale_verdict");
  assert.equal(code(() => verifyPlayIntegrity(input(verdict(), { signingCertSha256: ["00".repeat(32)] }))), "signing_certificate_mismatch");
  const v1 = verdict(); v1.appIntegrity!.appRecognitionVerdict = "UNRECOGNIZED_VERSION";
  assert.equal(code(() => verifyPlayIntegrity(input(v1))), "app_not_recognised");
  const v2 = verdict(); v2.deviceIntegrity!.deviceRecognitionVerdict = [];
  assert.equal(code(() => verifyPlayIntegrity(input(v2))), "device_not_acceptable");
  assert.equal(code(() => verifyPlayIntegrity(input({ requestDetails: {} }))), "verdict_incomplete");
});
