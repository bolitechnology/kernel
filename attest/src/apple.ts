// SPDX-License-Identifier: MIT OR Apache-2.0
// Apple App Attest: verifies an attestation object (first use of a key) and an assertion (later requests),
// following Apple's "Validating apps that connect to your server". The server supplies the challenge it issued.

import { createHash, createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { cborDecode } from "../../common/cbor.ts";
import { AuthenticatorDataError, parseAuthenticatorData, type AuthenticatorData } from "./authdata.ts";
import { certExtensions, children, expect, readDer, UNIVERSAL } from "./der.ts";
import { verifyChain, certOf } from "./chain.ts";
import { APPLE_APP_ATTEST_ROOTS } from "./roots.ts";
import { AttestationError, COMMON_LIMITS, type DeviceEvidence } from "./evidence.ts";

const NONCE_OID = "1.2.840.113635.100.8.2";
const sha256 = (...parts: Uint8Array[]): Buffer => { const h = createHash("sha256"); for (const p of parts) h.update(p); return h.digest(); };
const AAGUID_PRODUCTION = Buffer.from("appattest\0\0\0\0\0\0\0", "latin1");
const AAGUID_DEVELOPMENT = Buffer.from("appattestdevelop", "latin1");

/** Authenticator data (attest/src/authdata.ts), with a failure to parse reported as an attestation error. */
function parseAuthData(b: Buffer): AuthenticatorData {
  try { return parseAuthenticatorData(b, true); } catch (e) { if (e instanceof AuthenticatorDataError) throw new AttestationError("auth_data_short"); throw e; }
}

function asMap(v: unknown, what: string): Map<unknown, unknown> {
  if (!(v instanceof Map)) throw new AttestationError("cbor_shape", what);
  return v;
}
const bytes = (v: unknown, what: string): Buffer => { if (!(v instanceof Uint8Array)) throw new AttestationError("cbor_shape", what); return Buffer.from(v); };

/** X9.62 uncompressed point of an EC key, 65 bytes. */
function uncompressedPoint(key: KeyObject): Buffer {
  const jwk = key.export({ format: "jwk" });
  if (jwk.kty !== "EC" || jwk.crv !== "P-256") throw new AttestationError("key_not_p256");
  return Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]);
}

export interface AppleAttestationInput {
  /** The CBOR attestation object from DCAppAttestService.attestKey. */
  attestation: Uint8Array;
  /** SHA-256 of the challenge the server issued (the clientDataHash passed to attestKey). */
  clientDataHash: Uint8Array;
  /** The key id the app reported (base64 as Apple returns it). */
  keyId: string;
  /** Team id and bundle id, joined with a dot. */
  appId: string;
  /** "production" requires the production aaguid, "development" the sandbox one. */
  environment: "production" | "development";
  now: Date;
  roots?: string[];
}

export interface AppleAttestationResult { evidence: DeviceEvidence; /** SPKI PEM to store for assertions; counter starts at 0. */ publicKeyPem: string; receipt: Buffer | null }

export function verifyAppleAttestation(i: AppleAttestationInput): AppleAttestationResult {
  let top: Map<unknown, unknown>;
  try { top = asMap(cborDecode(i.attestation), "attestation"); } catch (e) { if (e instanceof AttestationError) throw e; throw new AttestationError("cbor_unreadable"); }
  if (top.get("fmt") !== "apple-appattest") throw new AttestationError("wrong_format");
  const stmt = asMap(top.get("attStmt"), "attStmt");
  const x5c = stmt.get("x5c");
  if (!Array.isArray(x5c) || x5c.length < 2) throw new AttestationError("cbor_shape", "x5c");
  const authBytes = bytes(top.get("authData"), "authData");
  const chain = x5c.map((c) => bytes(c, "x5c entry"));
  verifyChain(chain, i.roots ?? APPLE_APP_ATTEST_ROOTS, i.now);
  const leaf = certOf(chain[0]!);

  // nonce = SHA256(authData || clientDataHash), found in the leaf's extension.
  const nonce = sha256(authBytes, i.clientDataHash);
  const ext = certExtensions(leaf.raw).get(NONCE_OID);
  if (!ext) throw new AttestationError("nonce_missing");
  const seq = expect(readDer(ext.value).el, 0, UNIVERSAL.SEQUENCE, "nonce extension");
  const tagged = children(seq)[0];
  const octet = tagged && children(tagged)[0];
  if (!octet || octet.tag !== UNIVERSAL.OCTET_STRING || !octet.body.equals(nonce)) throw new AttestationError("nonce_mismatch");

  const point = uncompressedPoint(leaf.publicKey);
  const keyHash = sha256(point);
  const reported = Buffer.from(i.keyId, "base64");
  if (!keyHash.equals(reported)) throw new AttestationError("key_id_mismatch", "the key id is not the hash of the certified key");
  const auth = parseAuthData(authBytes);
  if (!auth.credentialId || !auth.aaguid) throw new AttestationError("auth_data_short", "no credential data");
  if (!auth.credentialId.equals(keyHash)) throw new AttestationError("credential_id_mismatch");
  if (!auth.rpIdHash.equals(sha256(Buffer.from(i.appId, "utf8")))) throw new AttestationError("app_id_mismatch");
  if (auth.counter !== 0) throw new AttestationError("counter_not_zero");
  if (!auth.aaguid.equals(i.environment === "production" ? AAGUID_PRODUCTION : AAGUID_DEVELOPMENT)) throw new AttestationError("environment_mismatch");

  const receipt = stmt.get("receipt");
  const evidence: DeviceEvidence = {
    platform: "ios", kind: "app_attest_attestation", key_id: reported.toString("base64"), secure_hardware: "secure_enclave",
    app_id: i.appId, verified_at: i.now.toISOString(),
    claims: { environment: i.environment, counter: 0, receipt_present: receipt instanceof Uint8Array },
    limits: [
      ...COMMON_LIMITS,
      "App Attest says a genuine Apple device holds this key for an unmodified copy of this app at attestation time; it does not say the device is uncompromised later.",
      "Apple's fraud-metric receipt is returned undecoded and not checked here.",
      "No certificate revocation status is fetched.",
    ],
  };
  return { evidence, publicKeyPem: leaf.publicKey.export({ type: "spki", format: "pem" }).toString(), receipt: receipt instanceof Uint8Array ? Buffer.from(receipt) : null };
}

export interface AppleAssertionInput {
  assertion: Uint8Array;
  clientDataHash: Uint8Array;
  /** SPKI PEM stored when the key was attested. */
  publicKeyPem: string;
  appId: string;
  keyId: string;
  /** The last counter accepted for this key (0 right after attestation). */
  previousCounter: number;
  now: Date;
}

export function verifyAppleAssertion(i: AppleAssertionInput): { evidence: DeviceEvidence; counter: number } {
  let top: Map<unknown, unknown>;
  try { top = asMap(cborDecode(i.assertion), "assertion"); } catch (e) { if (e instanceof AttestationError) throw e; throw new AttestationError("cbor_unreadable"); }
  const signature = bytes(top.get("signature"), "signature");
  const authBytes = bytes(top.get("authenticatorData"), "authenticatorData");
  const nonce = sha256(authBytes, i.clientDataHash);
  const ok = cryptoVerify("sha256", nonce, createPublicKey(i.publicKeyPem), signature);
  if (!ok) throw new AttestationError("signature_invalid");
  const auth = parseAuthData(authBytes);
  if (!auth.rpIdHash.equals(sha256(Buffer.from(i.appId, "utf8")))) throw new AttestationError("app_id_mismatch");
  if (auth.counter <= i.previousCounter) throw new AttestationError("counter_replay", `${auth.counter} is not above ${i.previousCounter}`);
  return {
    counter: auth.counter,
    evidence: {
      platform: "ios", kind: "app_attest_assertion", key_id: i.keyId, secure_hardware: "secure_enclave", app_id: i.appId, verified_at: i.now.toISOString(),
      claims: { counter: auth.counter },
      limits: [...COMMON_LIMITS, "The assertion binds the request bytes the app hashed, not what was shown to the person."],
    },
  };
}

