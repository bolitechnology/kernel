// SPDX-License-Identifier: MIT OR Apache-2.0
// WebAuthn packed/none and Apple App Attest verifiers against SYNTHETIC objects. Not output of a real authenticator or device.
import assert from "node:assert/strict";
import { sign as cryptoSign } from "node:crypto";
import { test } from "node:test";
import { AppleAppAttestVerifier, APPLE_EVIDENCE_KIND, checkSignCount, parseAuthenticatorData, WEBAUTHN_EVIDENCE_KIND, WebAuthnAttestationVerifier } from "../../finance/src/gate/attestation/index.ts";
import type { StatusList } from "../../finance/src/gate/attestation/index.ts";
import { enc } from "../../finance/src/gate/attestation/der.ts";
import { approvalDigest } from "../../finance/src/gate/approver.ts";
import type { AttestationEvidence } from "../../finance/src/gate/approver.ts";
import { authData, basicConstraints, cbor, cmap, coseEs256, ecKey, ext, makeCert, makePki, NOW, sha256 } from "./helpers/attest-fixtures.ts";
import type { CborIn } from "./helpers/attest-fixtures.ts";

const DIGEST = approvalDigest({ txBytes: new Uint8Array([9]), nonce: "n", policyId: "p", expiryMs: NOW + 1, displayText: "x" });
const ctx = { challenge: DIGEST, approverId: "a1", deviceId: "d1", now: NOW };
const fresh = (): StatusList => ({ fetchedAt: NOW, entries: {} });
const RP = "pay.example", AAGUID = new Uint8Array(16).fill(0xab);
const bad = (r: { ok: boolean; reasons: string[] }, frag: string) => { assert.equal(r.ok, false); assert.ok(r.reasons.some((x) => x.includes(frag)), frag + " not in " + JSON.stringify(r.reasons)); };
const cdj = (o: Record<string, unknown> = {}) => Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: Buffer.from(DIGEST, "hex").toString("base64url"), origin: "https://pay.example", ...o }));

const pki = makePki();
const attKey = ecKey();
const attCert = (o: { ou?: string; aaguid?: Uint8Array; ca?: boolean } = {}) => makeCert({
  subject: { C: "US", O: "Synthetic Vendor", OU: o.ou ?? "Authenticator Attestation", CN: "Synthetic Authenticator" }, issuerName: { CN: "Synthetic Test Intermediate" },
  key: attKey, signer: pki.inter, serial: 77, extensions: [basicConstraints(o.ca ?? false), ...(o.aaguid ? [ext("1.3.6.1.4.1.45724.1.1.4", enc.octets(o.aaguid))] : [])],
});

interface Spec { flags?: number; counter?: number; fmt?: string; self?: boolean; x5c?: "good" | Uint8Array[]; cert?: Uint8Array; badSig?: boolean; json?: Record<string, unknown>; rp?: string; aaguid?: Uint8Array; alg?: number }
function build(s: Spec = {}) {
  const cred = ecKey();
  const ad = authData({ rpId: s.rp ?? RP, flags: s.flags ?? 0x45, counter: s.counter, aaguid: AAGUID, credId: new Uint8Array(16).fill(5), cose: coseEs256(cred.pub) });
  const cd = cdj(s.json);
  const data = Buffer.concat([ad, sha256(cd)]);
  const sigKey = s.self ? cred : attKey;
  let sig = cryptoSign("sha256", data, sigKey.priv);
  if (s.badSig) sig = Buffer.from(sig.map((b, i) => (i === 10 ? b ^ 1 : b)));
  const fmt = s.fmt ?? "packed";
  const stmt: [string, CborIn][] = fmt === "none" ? [] : [["alg", -7], ["sig", new Uint8Array(sig)]];
  if (fmt === "packed" && !s.self) stmt.push(["x5c", s.x5c && s.x5c !== "good" ? s.x5c : [s.cert ?? attCert({ aaguid: AAGUID }), pki.interDer]]);
  const ao = cbor(cmap([["fmt", fmt], ["attStmt", cmap(stmt)], ["authData", ad]]));
  const ev: AttestationEvidence = { kind: WEBAUTHN_EVIDENCE_KIND, verified: true, claims: { attestationObject: Buffer.from(ao).toString("base64url"), clientDataJSON: cd.toString("base64url") } };
  return { ev, cred };
}
const vf = (o: Record<string, unknown> = {}) => new WebAuthnAttestationVerifier({ rpId: RP, allowedOrigins: ["https://pay.example"], chain: { anchors: [pki.rootDer], revocationList: fresh }, ...o });

test("webauthn packed x5c: good", () => assert.deepEqual(vf().verify(build().ev, ctx), { ok: true, reasons: [] }));
test("webauthn packed x5c: allowed AAGUID list and registered key", () => {
  const { ev, cred } = build();
  assert.equal(vf({ allowedAaguids: ["ab".repeat(16)], registeredKey: () => Buffer.from(cred.spki).toString("base64") }).verify(ev, ctx).ok, true);
  bad(vf({ allowedAaguids: ["00".repeat(16)] }).verify(ev, ctx), "AAGUID is not allowed");
  bad(vf({ registeredKey: () => Buffer.from(ecKey().spki).toString("base64") }).verify(ev, ctx), "registered approver key");
});
test("webauthn packed x5c: wrong challenge, origin, rp, type", () => {
  bad(vf().verify(build({ json: { challenge: "AAAA" } }).ev, ctx), "challenge");
  bad(vf().verify(build({ json: { origin: "https://evil.example" } }).ev, ctx), "origin");
  bad(vf().verify(build({ rp: "evil.example" }).ev, ctx), "rpIdHash");
  bad(vf().verify(build({ json: { type: "webauthn.get" } }).ev, ctx), "type");
});
test("webauthn packed x5c: broken signature, untrusted root, expired anchor chain", () => {
  bad(vf().verify(build({ badSig: true }).ev, ctx), "signature does not verify");
  bad(vf({ chain: { anchors: [makePki().rootDer], revocationList: fresh } }).verify(build().ev, ctx), "pinned trust anchor");
  bad(vf().verify(build({ x5c: [attCert(), makePki().interDer] }).ev, ctx), "does not verify under certificate 1");
});
test("webauthn packed x5c: certificate requirements", () => {
  bad(vf().verify(build({ cert: attCert({ ou: "Wrong" }) }).ev, ctx), "OU");
  bad(vf().verify(build({ cert: attCert({ aaguid: new Uint8Array(16).fill(1) }) }).ev, ctx), "aaguid");
});
test("webauthn: user verification is required unless disabled", () => {
  const { ev } = build({ flags: 0x41 });
  bad(vf().verify(ev, ctx), "user verification");
  assert.equal(vf({ requireUserVerification: false }).verify(ev, ctx).ok, true);
  bad(vf({ requireUserVerification: false }).verify(build({ flags: 0x44 }).ev, ctx), "user presence");
});
test("webauthn: signature counter must increase", () => {
  const { ev } = build({ counter: 5 });
  assert.equal(vf({ lastSignCount: () => 4 }).verify(ev, ctx).ok, true);
  bad(vf({ lastSignCount: () => 5 }).verify(ev, ctx), "counter");
  bad(vf({ lastSignCount: () => 9 }).verify(ev, ctx), "counter");
  assert.equal(checkSignCount(0, 0), true); assert.equal(checkSignCount(undefined, 0), true); assert.equal(checkSignCount(3, 3), false);
});
test("webauthn self attestation: refused by default, good when allowed, bad signature refused", () => {
  const { ev } = build({ self: true });
  bad(vf().verify(ev, ctx), "self attestation is not accepted");
  assert.equal(vf({ allowSelf: true }).verify(ev, ctx).ok, true);
  bad(vf({ allowSelf: true }).verify(build({ self: true, badSig: true }).ev, ctx), "self attestation signature");
});
test("webauthn none: refused by default, accepted only when allowed", () => {
  const { ev } = build({ fmt: "none" });
  bad(vf().verify(ev, ctx), "none is not accepted");
  assert.equal(vf({ allowNone: true }).verify(ev, ctx).ok, true);
  bad(vf({ allowNone: true }).verify(build({ fmt: "none", flags: 0x41 }).ev, ctx), "user verification");
});
test("webauthn: malformed input never throws and is refused", () => {
  const { ev } = build();
  const ao = String(ev.claims.attestationObject);
  for (const cut of [5, 20, ao.length - 10]) bad(vf().verify({ ...ev, claims: { ...ev.claims, attestationObject: ao.slice(0, cut) } }, ctx), "");
  assert.throws(() => parseAuthenticatorData(new Uint8Array(36)));
  assert.throws(() => parseAuthenticatorData(authData({ rpId: RP, flags: 0x01, trailing: Uint8Array.of(1) })));
  bad(vf().verify({ kind: "x", verified: true, claims: {} }, ctx), "kind");
  bad(vf().verify({ ...ev, verified: false }, ctx), "not verified");
  bad(vf().verify(build({ fmt: "android-safetynet" }).ev, ctx), "not supported");
});

// ---- Apple App Attest (synthetic) ----
const APP = "TEAM123456.com.example.pay";
function apple(o: { appId?: string; counter?: number; nonceOverride?: Uint8Array; aaguid?: Uint8Array; keyIdOverride?: Buffer; fmt?: string } = {}) {
  const leafKey = ecKey();
  const point = leafKey.spki.subarray(leafKey.spki.length - 65);
  const keyId = sha256(point);
  const aag = o.aaguid ?? Buffer.concat([Buffer.from("appattest"), Buffer.alloc(7)]);
  const ad = authData({ rpId: o.appId ?? APP, flags: 0x40, counter: o.counter ?? 0, aaguid: aag, credId: keyId, cose: coseEs256(leafKey.pub) });
  const nonce = o.nonceOverride ?? sha256(Buffer.concat([ad, sha256(Buffer.from(DIGEST, "hex"))]));
  const leaf = makeCert({ subject: { CN: "Synthetic App Attest Credential" }, issuerName: { CN: "Synthetic Test Intermediate" }, key: leafKey, signer: pki.inter, serial: 5,
    extensions: [basicConstraints(false), ext("1.2.840.113635.100.8.2", enc.seq(enc.ctx(1, enc.octets(nonce))))] });
  const ao = cbor(cmap([["fmt", o.fmt ?? "apple-appattest"], ["attStmt", cmap([["x5c", [leaf, pki.interDer]], ["receipt", new Uint8Array(4)]])], ["authData", ad]]));
  const ev: AttestationEvidence = { kind: APPLE_EVIDENCE_KIND, verified: true, claims: { attestationObject: Buffer.from(ao).toString("base64"), keyId: (o.keyIdOverride ?? keyId).toString("base64") } };
  return { ev };
}
const av = (o: Record<string, unknown> = {}) => new AppleAppAttestVerifier({ anchors: [pki.rootDer], revocationList: fresh, appId: APP, ...o });

test("apple: good synthetic attestation passes", () => assert.deepEqual(av().verify(apple().ev, ctx), { ok: true, reasons: [] }));
test("apple: wrong challenge, app id, counter, nonce, key id, format, AAGUID", () => {
  bad(av().verify(apple().ev, { ...ctx, challenge: "11".repeat(32) }), "nonce");
  bad(av().verify(apple({ appId: "OTHER.app" }).ev, ctx), "rpIdHash");
  bad(av().verify(apple({ counter: 1 }).ev, ctx), "counter");
  bad(av().verify(apple({ nonceOverride: new Uint8Array(32) }).ev, ctx), "nonce");
  bad(av().verify(apple({ keyIdOverride: Buffer.alloc(32) }).ev, ctx), "keyId");
  bad(av().verify(apple({ fmt: "packed" }).ev, ctx), "fmt");
  const dev = Buffer.from("appattestdevelop");
  bad(av().verify(apple({ aaguid: dev }).ev, ctx), "AAGUID");
  assert.equal(av({ allowDevelopment: true }).verify(apple({ aaguid: dev }).ev, ctx).ok, true);
});
test("apple: untrusted root and truncated object refused", () => {
  bad(av({ anchors: [makePki().rootDer] }).verify(apple().ev, ctx), "pinned trust anchor");
  const { ev } = apple();
  bad(av().verify({ ...ev, claims: { ...ev.claims, attestationObject: String(ev.claims.attestationObject).slice(0, 60) } }, ctx), "");
});
