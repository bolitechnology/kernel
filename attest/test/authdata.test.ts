// SPDX-License-Identifier: MIT OR Apache-2.0
// Authenticator data: header flags, the attested credential with its COSE key delimited exactly, and what follows.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { cborDecode, cborDecodeFirst, cborEncode } from "../../common/cbor.ts";
import { AuthenticatorDataError, parseAuthenticatorData } from "../src/authdata.ts";

const rp = createHash("sha256").update("example.org").digest();
const header = (flags: number, counter: number): Buffer => { const b = Buffer.alloc(37); rp.copy(b); b[32] = flags; b.writeUInt32BE(counter, 33); return b; };
const cose = cborEncode(new Map<number, number | Uint8Array>([[1, 2], [3, -7], [-1, 1], [-2, new Uint8Array(32).fill(1)], [-3, new Uint8Array(32).fill(2)]]));
const credentialId = Buffer.alloc(20, 7);
const attested = (extensions: Buffer = Buffer.alloc(0), flags = 0x45): Buffer => { const len = Buffer.alloc(2); len.writeUInt16BE(credentialId.length); return Buffer.concat([header(flags, 9), Buffer.alloc(16, 3), len, credentialId, cose, extensions]); };

test("the first CBOR item is decoded and the rest returned; a whole-input decode still refuses trailing bytes", () => {
  const two = Buffer.concat([cose, Buffer.from([0x01, 0x02])]);
  const first = cborDecodeFirst(two);
  assert.deepEqual(first.value, cborDecode(cose));
  assert.deepEqual([...first.rest], [1, 2]);
  assert.equal(cborDecodeFirst(cose).rest.length, 0);
  assert.throws(() => cborDecode(two), /trailing bytes/);
  assert.throws(() => cborDecodeFirst(cose.subarray(0, 10)), /truncated/);
});

test("an assertion has the header only", () => {
  const a = parseAuthenticatorData(header(0x1d, 41));
  assert.deepEqual([a.userPresent, a.userVerified, a.backupEligible, a.backedUp, a.counter], [true, true, true, true, 41]);
  assert.ok(a.rpIdHash.equals(rp));
  assert.deepEqual([a.aaguid, a.credentialId, a.credentialPublicKey, a.coseKey], [null, null, null, null]);
  assert.equal(a.extensions.length, 0);
});

test("a registration carries the credential; the key ends where its CBOR item ends", () => {
  const plain = parseAuthenticatorData(attested());
  assert.ok(plain.credentialId!.equals(credentialId));
  assert.ok(plain.credentialPublicKey!.equals(cose));
  assert.equal(plain.coseKey!.get(3), -7);
  assert.equal(plain.extensions.length, 0);
  const ext = cborEncode(new Map([["credProtect", 2]]));
  const withExt = parseAuthenticatorData(attested(ext, 0xc5));
  assert.ok(withExt.credentialPublicKey!.equals(cose));
  assert.ok(withExt.extensions.equals(ext));
  // A view into a larger buffer parses the same.
  const padded = Buffer.concat([Buffer.alloc(5), attested(ext, 0xc5)]);
  assert.ok(parseAuthenticatorData(padded.subarray(5)).credentialPublicKey!.equals(cose));
});

test("short or malformed data is refused with a code", () => {
  const code = (b: Buffer): string => { try { parseAuthenticatorData(b); return "ok"; } catch (e) { return e instanceof AuthenticatorDataError ? e.code : "other"; } };
  assert.equal(code(Buffer.alloc(36)), "auth_data_short");
  assert.equal(code(header(0x41, 0)), "auth_data_short");
  assert.equal(code(attested().subarray(0, 60)), "auth_data_short");
  assert.equal(code(attested().subarray(0, 37 + 16 + 2 + 20 + 5)), "auth_data_credential");
  assert.equal(code(Buffer.concat([attested().subarray(0, 75), Buffer.from([0x01])])), "auth_data_credential");
});
