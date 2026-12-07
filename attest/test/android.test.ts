// SPDX-License-Identifier: MIT OR Apache-2.0
// Android Key Attestation: two RECORDED chains from a real Pixel 9 (akita, StrongBox RSA and TEE EC) from
// android/keyattestation testdata (Apache-2.0), chained to Google's published roots; and SYNTHETIC chains made
// with a test root (tools/make-attest-fixtures.ts) for the cases real devices in the samples do not show.

import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { AttestationError, verifyKeyAttestation } from "../src/index.ts";

const fx = (n: string) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), "utf8");
const chainOf = (pem: string) => (pem.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) ?? []).map((p) => new X509Certificate(p).raw);
const code = (f: () => unknown) => { try { f(); } catch (e) { return e instanceof AttestationError ? e.code : String(e); } return "passed"; };

const recorded = (name: string) => JSON.parse(fx(`akita-${name}.json`));
const REC_DIGEST = Buffer.from("EDk47kU35Z6O55L2VFBPuDRvxrNG0LvEQV/DOfz8jsE=", "base64").toString("hex");
const REC_PKG = "com.google.wireless.android.security.attestationverifier.collector";
const recNow = new Date(1727389887639 + 60_000);
const rec = (name: string, extra: object = {}) => ({ chain: chainOf(fx(`akita-${name}.pem`)), challenge: Buffer.from("challenge"), packageName: REC_PKG, signingCertSha256: [REC_DIGEST], now: recNow, requireVerifiedBoot: false, ...extra });

test("recorded StrongBox chain verifies and is reported as strongbox", () => {
  assert.equal(recorded("SB_RSA_NONE").attestationSecurityLevel, "STRONG_BOX");
  const r = verifyKeyAttestation(rec("SB_RSA_NONE", { minimumSecurityLevel: "strongbox" }));
  assert.equal(r.evidence.secure_hardware, "strongbox");
  assert.equal(r.evidence.app_id, REC_PKG);
  assert.equal(r.evidence.claims.verified_boot_state, "unverified");
});

test("recorded TEE chain is tee, and fails when StrongBox is demanded", () => {
  assert.equal(verifyKeyAttestation(rec("TEE_EC_NONE")).evidence.secure_hardware, "tee");
  assert.equal(code(() => verifyKeyAttestation(rec("TEE_EC_NONE", { minimumSecurityLevel: "strongbox" }))), "security_level_too_low");
});

test("the recorded devices have an unlocked bootloader, so the default policy refuses them", () => {
  assert.equal(code(() => verifyKeyAttestation(rec("SB_RSA_NONE", { requireVerifiedBoot: true }))), "boot_not_verified");
});

test("recorded chain refusals", () => {
  assert.equal(code(() => verifyKeyAttestation(rec("SB_RSA_NONE", { challenge: Buffer.from("other") }))), "challenge_mismatch");
  assert.equal(code(() => verifyKeyAttestation(rec("SB_RSA_NONE", { packageName: "com.evil" }))), "package_mismatch");
  assert.equal(code(() => verifyKeyAttestation(rec("SB_RSA_NONE", { signingCertSha256: ["00".repeat(32)] }))), "signing_certificate_mismatch");
  assert.equal(code(() => verifyKeyAttestation(rec("SB_RSA_NONE", { roots: [] }))), "chain_untrusted_root");
  const chain = chainOf(fx("akita-SB_RSA_NONE.pem")); chain.splice(1, 1);
  assert.notEqual(code(() => verifyKeyAttestation(rec("SB_RSA_NONE", { chain }))), "passed");
  assert.equal(code(() => verifyKeyAttestation(rec("SB_RSA_NONE", { now: new Date("2090-01-01") }))), "chain_not_valid_at_time");
});

const syn = JSON.parse(fx("synthetic-android.json"));
const sy = (name: string, extra: object = {}) => ({ chain: [new X509Certificate(syn[name]).raw, new X509Certificate(syn.root).raw], challenge: Buffer.from(syn.challenge), packageName: syn.package, signingCertSha256: [syn.signing_sha256], now: new Date("2030-01-01T00:00:00Z"), roots: [syn.root], ...extra });

test("synthetic: verified boot on StrongBox and TEE passes with the default policy", () => {
  assert.equal(verifyKeyAttestation(sy("strongbox-verified", { minimumSecurityLevel: "strongbox" })).evidence.secure_hardware, "strongbox");
  assert.equal(verifyKeyAttestation(sy("tee-verified")).evidence.secure_hardware, "tee");
});

test("synthetic: a software-only key, an unlocked device, and the wrong root are refused", () => {
  assert.equal(code(() => verifyKeyAttestation(sy("software"))), "security_level_too_low");
  assert.equal(code(() => verifyKeyAttestation(sy("tee-unlocked"))), "boot_not_verified");
  assert.equal(code(() => verifyKeyAttestation(sy("tee-verified", { roots: undefined }))), "chain_untrusted_root");
});

// ---- Recorded on an Android emulator (API 35, Play image, 7 Dec 2026) by the Kotlin wrapper's own instrumented test.
// An emulator's Keystore is software: its chain ends in a software attestation root, not one of Google's hardware roots.

const emu = JSON.parse(fx("emulator-api35-keystore.json"));
const emuChain = (emu.chain as string[]).map((p) => new X509Certificate(p).raw);
const emuRoot = emu.chain[emu.chain.length - 1] as string;
const emuInput = (extra: object = {}) => ({ chain: emuChain, challenge: Buffer.from(emu.challenge), packageName: emu.package, signingCertSha256: [emu.signing_sha256], now: EMU_VALID, ...extra });
// The emulator's "Android Keystore Software Attestation Intermediate" certificate expired on 8 Jan 2026, so at the time of
// recording the chain is not even valid in time. The checks below use a time inside its validity, and one test shows the expiry.
const EMU_VALID = new Date("2025-12-01T00:00:00Z");

test("emulator chain: the default policy refuses it (not Google's hardware roots)", () => {
  assert.equal(code(() => verifyKeyAttestation(emuInput())), "chain_untrusted_root");
});

test("emulator chain: at the time it was recorded it is refused under every policy, because its intermediate has expired", () => {
  const recordedAt = new Date(emu.recorded_at_ms);
  assert.equal(code(() => verifyKeyAttestation(emuInput({ now: recordedAt }))), "chain_not_valid_at_time");
  assert.equal(code(() => verifyKeyAttestation(emuInput({ now: recordedAt, testOnlySoftwareKeystore: { trustAnchors: [emuRoot] } }))), "chain_not_valid_at_time");
});

test("emulator chain: its own root passed as an ordinary root is still refused, because the key is software", () => {
  assert.notEqual(code(() => verifyKeyAttestation(emuInput({ roots: [emuRoot] }))), "passed");
});

test("emulator chain: the test-only software policy accepts it and labels the evidence as no secure hardware", () => {
  const { evidence, description } = verifyKeyAttestation(emuInput({ requireVerifiedBoot: false, testOnlySoftwareKeystore: { trustAnchors: [emuRoot] } }));
  assert.equal(evidence.secure_hardware, "none");
  // The emulator does not boot verified: unless the caller also gives that up, it is refused.
  assert.equal(code(() => verifyKeyAttestation(emuInput({ testOnlySoftwareKeystore: { trustAnchors: [emuRoot] } }))), "boot_not_verified");
  assert.equal(description.attestationSecurityLevel, "software");
  assert.ok(evidence.limits.some((l) => l.includes("test-only software keystore policy")));
  // The challenge, the package and the signing certificate are still checked under the test-only policy.
  assert.notEqual(code(() => verifyKeyAttestation(emuInput({ challenge: Buffer.from("another"), requireVerifiedBoot: false, testOnlySoftwareKeystore: { trustAnchors: [emuRoot] } }))), "passed");
  assert.notEqual(code(() => verifyKeyAttestation(emuInput({ packageName: "other.app", requireVerifiedBoot: false, testOnlySoftwareKeystore: { trustAnchors: [emuRoot] } }))), "passed");
  assert.equal(code(() => verifyKeyAttestation(emuInput({ requireVerifiedBoot: false, testOnlySoftwareKeystore: { trustAnchors: [] } }))), "chain_untrusted_root");
});

test("emulator chain: the attested key is the key that signed the view decision on the device", async () => {
  const { createPublicKey, verify } = await import("node:crypto");
  const leaf = new X509Certificate(emu.chain[0]);
  const jwk = leaf.publicKey.export({ format: "jwk" }) as { x: string; y: string };
  const x963 = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
  assert.equal(Buffer.from(emu.decision.public_key, "base64").toString("hex"), x963.toString("hex"));
  assert.equal(verify("sha256", Buffer.from(emu.decision.result_canonical, "utf8"), { key: createPublicKey(leaf.publicKey.export({ type: "spki", format: "pem" }) as string), dsaEncoding: "ieee-p1363" }, Buffer.from(emu.decision.signature, "base64")), true);
  assert.equal(JSON.parse(emu.decision.result_canonical).decision, "approved");
});
