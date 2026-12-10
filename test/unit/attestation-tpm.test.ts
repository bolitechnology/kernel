// SPDX-License-Identifier: MIT OR Apache-2.0
// WebAuthn "tpm" attestation (section 8.3) against SYNTHETIC TPM structures built here. Not output of a real TPM.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { test } from "node:test";
import { WEBAUTHN_EVIDENCE_KIND, WebAuthnAttestationVerifier, verifyTpmStatement, parsePubArea, parseCertInfo } from "../../finance/src/gate/attestation/index.ts";
import type { StatusList } from "../../finance/src/gate/attestation/index.ts";
import { enc } from "../../finance/src/gate/attestation/der.ts";
import { approvalDigest } from "../../finance/src/gate/approver.ts";
import type { AttestationEvidence } from "../../finance/src/gate/approver.ts";
import { authData, basicConstraints, cbor, cmap, ecKey, ext, makeCert, makePki, NOW, sha256 } from "./helpers/attest-fixtures.ts";
import type { CborIn, Key } from "./helpers/attest-fixtures.ts";

const DIGEST = approvalDigest({ txBytes: new Uint8Array([9]), nonce: "n", policyId: "p", expiryMs: NOW + 1, displayText: "x" });
const ctx = { challenge: DIGEST, approverId: "a1", deviceId: "d1", now: NOW };
const fresh = (): StatusList => ({ fetchedAt: NOW, entries: {} });
const RP = "pay.example", AAGUID = new Uint8Array(16).fill(0xcd);
const bad = (r: { ok: boolean; reasons: string[] }, frag: string) => { assert.equal(r.ok, false); assert.ok(r.reasons.some((x) => x.includes(frag)), frag + " not in " + JSON.stringify(r.reasons)); };
const pki = makePki();

const u16 = (n: number) => Buffer.from([n >> 8, n & 255]);
const u32 = (n: number) => Buffer.from([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const b2 = (b: Uint8Array) => Buffer.concat([u16(b.length), b]);
const cat = (...p: Uint8Array[]) => Buffer.concat(p);

const rsaKey = (): Key => { const k = generateKeyPairSync("rsa", { modulusLength: 2048 }); return { priv: k.privateKey, pub: k.publicKey, spki: k.publicKey.export({ type: "spki", format: "der" }) }; };
const jwk = (k: KeyObject) => k.export({ format: "jwk" }) as Record<string, string>;
const raw = (s: string) => Buffer.from(s, "base64url");

const tpmSan = (): Uint8Array => {
  const atv = (oid: string, v: string) => enc.set(enc.seq(enc.oid(oid), enc.utf8(v)));
  const dirName = enc.ctx(4, enc.seq(atv("2.23.133.2.1", "id:00000000"), atv("2.23.133.2.2", "Synthetic TPM"), atv("2.23.133.2.3", "id:0001")));
  return ext("2.5.29.17", enc.seq(dirName), true);
};
const eku = (oid: string) => ext("2.5.29.37", enc.seq(enc.oid(oid)));
function aikCert(key: Key, o: { subject?: boolean; noEku?: boolean; noSan?: boolean; ca?: boolean; aaguid?: Uint8Array } = {}): Uint8Array {
  return makeCert({
    subject: o.subject ? { CN: "not empty" } : {}, issuerName: { CN: "Synthetic Test Intermediate" }, key, signer: pki.inter, serial: 88,
    extensions: [basicConstraints(o.ca ?? false), ...(o.noSan ? [] : [tpmSan()]), ...(o.noEku ? [] : [eku("2.23.133.8.3")]), ...(o.aaguid ? [ext("1.3.6.1.4.1.45724.1.1.4", enc.octets(o.aaguid))] : [])],
  });
}

interface Spec {
  kind: "rsa" | "ecc"; wrongExtra?: boolean; wrongName?: boolean; otherKey?: boolean; badSig?: boolean; truncate?: "certInfo" | "pubArea" | "sig";
  aik?: Parameters<typeof aikCert>[1]; rawSig?: boolean; magic?: number; type?: number; ver?: string; noX5c?: boolean; untrusted?: boolean; aaguidExt?: Uint8Array;
}
function build(s: Spec) {
  const ecc = s.kind === "ecc";
  const credKey = ecc ? ecKey() : rsaKey();
  const pubKey = s.otherKey ? (ecc ? ecKey() : rsaKey()) : credKey;
  const j = jwk(pubKey.pub);
  const pubArea = ecc
    ? cat(u16(0x23), u16(0x0b), u32(0x00060472), b2(Buffer.alloc(0)), u16(0x10), u16(0x10), u16(3), u16(0x10), b2(raw(j.x!)), b2(raw(j.y!)))
    : cat(u16(1), u16(0x0b), u32(0x00060472), b2(Buffer.alloc(0)), u16(0x10), u16(0x10), u16(2048), u32(0), b2(raw(j.n!)));
  const cj = jwk(credKey.pub);
  const cose: Map<number | string, CborIn> = ecc
    ? cmap([[1, 2], [3, -7], [-1, 1], [-2, raw(cj.x!)], [-3, raw(cj.y!)]])
    : cmap([[1, 3], [3, -257], [-1, raw(cj.n!)], [-2, raw(cj.e!)]]);
  const ad = authData({ rpId: RP, flags: 0x45, aaguid: AAGUID, credId: new Uint8Array(16).fill(5), cose });
  const cd = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: Buffer.from(DIGEST, "hex").toString("base64url"), origin: "https://pay.example" }));
  const cdh = sha256(cd);
  const extra = createHash("sha256").update(cat(ad, cdh)).digest();
  if (s.wrongExtra) extra[0]! ^= 1;
  const name = cat(u16(0x0b), createHash("sha256").update(pubArea).digest());
  if (s.wrongName) name[5]! ^= 1;
  let certInfo = cat(u32(s.magic ?? 0xff544347), u16(s.type ?? 0x8017), b2(Buffer.alloc(34, 1)), b2(extra), Buffer.alloc(17, 2), Buffer.alloc(8, 3), b2(name), b2(Buffer.alloc(34, 4)));
  const aikKey: Key = ecc ? ecKey() : rsaKey();
  let sigRaw: Buffer;
  let sig: Buffer;
  if (ecc) {
    sigRaw = cryptoSign("sha256", certInfo, { key: aikKey.priv, dsaEncoding: "ieee-p1363" });
    sig = cat(u16(0x18), u16(0x0b), b2(sigRaw.subarray(0, 32)), b2(sigRaw.subarray(32)));
    if (s.rawSig) sig = cryptoSign("sha256", certInfo, aikKey.priv);
  } else {
    sigRaw = cryptoSign("sha256", certInfo, aikKey.priv);
    sig = s.rawSig ? sigRaw : cat(u16(0x14), u16(0x0b), b2(sigRaw));
  }
  if (s.badSig) sig[sig.length - 1]! ^= 1;
  let pa: Buffer = pubArea;
  if (s.truncate === "certInfo") certInfo = certInfo.subarray(0, certInfo.length - 5);
  if (s.truncate === "pubArea") pa = pa.subarray(0, 30);
  if (s.truncate === "sig") sig = sig.subarray(0, 10);
  const leaf = aikCert(aikKey, { ...s.aik, aaguid: s.aaguidExt });
  const stmt: [string, CborIn][] = [["ver", s.ver ?? "2.0"], ["alg", ecc ? -7 : -257], ["sig", new Uint8Array(sig)], ...(s.noX5c ? [] : [["x5c", [leaf, pki.interDer]] as [string, CborIn]]), ["certInfo", new Uint8Array(certInfo)], ["pubArea", new Uint8Array(pa)]];
  const attStmt = cmap(stmt) as Map<number | string, never>;
  const credentialPublicKey = cose as Map<number | string, never>;
  const ao = cbor(cmap([["fmt", "tpm"], ["attStmt", cmap(stmt)], ["authData", ad]]));
  const ev: AttestationEvidence = { kind: WEBAUTHN_EVIDENCE_KIND, verified: true, claims: { attestationObject: Buffer.from(ao).toString("base64url"), clientDataJSON: cd.toString("base64url") } };
  const input = { attStmt, authData: ad, clientDataHash: cdh, aaguid: AAGUID, credentialPublicKey, now: NOW, chain: { anchors: [s.untrusted ? makePki().rootDer : pki.rootDer], revocationList: fresh } };
  return { ev, input };
}
const vf = () => new WebAuthnAttestationVerifier({ rpId: RP, allowedOrigins: ["https://pay.example"], chain: { anchors: [pki.rootDer], revocationList: fresh } });
const run = (s: Spec) => verifyTpmStatement(build(s).input);

for (const kind of ["rsa", "ecc"] as const) {
  test("tpm " + kind + ": good, directly and through the WebAuthn verifier", () => {
    const r = run({ kind });
    assert.deepEqual(r.reasons, []); assert.equal(r.signatureOk, true); assert.equal(r.chainOk, true);
    assert.deepEqual(vf().verify(build({ kind }).ev, ctx), { ok: true, reasons: [] });
  });
  test("tpm " + kind + ": raw signature bytes (non TPMT_SIGNATURE) are accepted", () => assert.equal(run({ kind, rawSig: true }).ok, true));
  test("tpm " + kind + ": wrong extraData, wrong name, key mismatch, bad signature", () => {
    bad(run({ kind, wrongExtra: true }), "extraData");
    bad(run({ kind, wrongName: true }), "attested name");
    bad(run({ kind, otherKey: true }), "differs from the credential public key");
    bad(run({ kind, badSig: true }), "does not verify");
  });
  test("tpm " + kind + ": magic, type, ver, missing x5c", () => {
    bad(run({ kind, magic: 0x12345678 }), "magic");
    bad(run({ kind, type: 0x8018 }), "type");
    bad(run({ kind, ver: "1.2" }), "ver");
    bad(run({ kind, noX5c: true }), "x5c");
  });
  test("tpm " + kind + ": truncated structures are rejected without throwing", () => {
    for (const truncate of ["certInfo", "pubArea", "sig"] as const) assert.equal(run({ kind, truncate }).ok, false);
    bad(run({ kind, truncate: "certInfo" }), "truncated");
  });
}
test("tpm: AIK certificate requirements", () => {
  bad(run({ kind: "ecc", aik: { subject: true } }), "subject is not empty");
  bad(run({ kind: "ecc", aik: { noEku: true } }), "Extended Key Usage");
  bad(run({ kind: "ecc", aik: { noSan: true } }), "Subject Alternative Name");
  bad(run({ kind: "ecc", aik: { ca: true } }), "CA=true");
});
test("tpm: aaguid extension must match when present", () => {
  assert.equal(run({ kind: "ecc", aaguidExt: AAGUID }).ok, true);
  bad(run({ kind: "ecc", aaguidExt: new Uint8Array(16).fill(1) }), "aaguid");
});
test("tpm: untrusted chain fails but the signature is still reported ok", () => {
  const r = run({ kind: "rsa", untrusted: true });
  bad(r, "pinned trust anchor"); assert.equal(r.signatureOk, true); assert.equal(r.chainOk, false);
  const e = build({ kind: "rsa" }).input; delete (e as { chain?: unknown }).chain;
  const n = verifyTpmStatement(e); bad(n, "no trust anchors"); assert.equal(n.signatureOk, true);
  bad(new WebAuthnAttestationVerifier({ rpId: RP }).verify(build({ kind: "rsa" }).ev, ctx), "no trust anchors");
});
test("tpm: parsers are strict", () => {
  assert.throws(() => parsePubArea(new Uint8Array(3)));
  assert.throws(() => parseCertInfo(new Uint8Array(10)));
});
