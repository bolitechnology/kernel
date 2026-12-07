// SPDX-License-Identifier: MIT OR Apache-2.0
// WebAuthn authenticator data (W3C Web Authentication, "Authenticator Data"): the fixed header and, when the
// attested-credential flag is set, the credential id and its COSE public key. The key is delimited exactly, by
// decoding one CBOR item, so extension data after it is not taken for part of the key.
// Parsing only: no signature, attestation statement or policy is evaluated here.

import { cborDecodeFirst, type CborValue } from "../../common/cbor.ts";

export class AuthenticatorDataError extends Error {
  readonly code: "auth_data_short" | "auth_data_credential";
  constructor(code: "auth_data_short" | "auth_data_credential") { super(code); this.code = code; }
}

export interface AuthenticatorData {
  rpIdHash: Buffer;
  flags: number;
  userPresent: boolean;
  userVerified: boolean;
  backupEligible: boolean;
  backedUp: boolean;
  counter: number;
  aaguid: Buffer | null;
  credentialId: Buffer | null;
  /** The credential public key as the COSE_Key bytes the authenticator sent. */
  credentialPublicKey: Buffer | null;
  /** The same key, decoded. */
  coseKey: Map<CborValue, CborValue> | null;
  /** What follows the header or the attested credential data (extensions); empty when nothing does. */
  extensions: Buffer;
}

const FLAG_ATTESTED = 0x40;

/**
 * `headerOnlyAt37` reads input of exactly 37 bytes as a header whatever its flags say: Apple App Attest assertions
 * are that long and their flag byte does not describe what follows. WebAuthn callers leave it off.
 */
export function parseAuthenticatorData(input: Uint8Array, headerOnlyAt37 = false): AuthenticatorData {
  const b = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  if (b.length < 37) throw new AuthenticatorDataError("auth_data_short");
  const flags = b[32]!;
  const base = { rpIdHash: b.subarray(0, 32), flags, userPresent: !!(flags & 0x01), userVerified: !!(flags & 0x04), backupEligible: !!(flags & 0x08), backedUp: !!(flags & 0x10), counter: b.readUInt32BE(33) };
  if (!(flags & FLAG_ATTESTED) || (headerOnlyAt37 && b.length === 37)) return { ...base, aaguid: null, credentialId: null, credentialPublicKey: null, coseKey: null, extensions: b.subarray(37) };
  if (b.length < 55) throw new AuthenticatorDataError("auth_data_short");
  const len = b.readUInt16BE(53);
  if (b.length < 55 + len) throw new AuthenticatorDataError("auth_data_short");
  const after = b.subarray(55 + len);
  let key: CborValue, rest: Buffer;
  try { ({ value: key, rest } = cborDecodeFirst(after)); } catch { throw new AuthenticatorDataError("auth_data_credential"); }
  if (!(key instanceof Map)) throw new AuthenticatorDataError("auth_data_credential");
  return { ...base, aaguid: b.subarray(37, 53), credentialId: b.subarray(55, 55 + len), credentialPublicKey: after.subarray(0, after.length - rest.length), coseKey: key, extensions: rest };
}
