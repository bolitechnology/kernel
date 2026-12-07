// SPDX-License-Identifier: MIT OR Apache-2.0
// The normalised record every device verifier returns, and the one place that says what it does not prove.

export type SecureHardware = "secure_enclave" | "strongbox" | "tee" | "none";

export interface DeviceEvidence {
  platform: "ios" | "android";
  kind: "app_attest_attestation" | "app_attest_assertion" | "key_attestation" | "play_integrity";
  /** The identifier of the attested key (App Attest key id, base64) or the leaf key fingerprint (Android, hex SHA-256 of the SPKI). Empty for Play Integrity. */
  key_id: string;
  secure_hardware: SecureHardware;
  app_id: string;
  /** The time the verification was made (ISO 8601). */
  verified_at: string;
  claims: Record<string, unknown>;
  /** What this evidence does not prove. Always present, never empty. */
  limits: string[];
}

export class AttestationError extends Error {
  readonly code: string;
  constructor(code: string, detail?: string) { super(detail ? `${code}: ${detail}` : code); this.code = code; }
}

export const COMMON_LIMITS = [
  "It shows key custody and which app asked, not what the person saw or approved on screen.",
  "A compromised operating system or an app that is allowed to call the key is outside what this proves.",
  "Nothing here has been run against a real device by this project; the verifier is tested on recorded samples and on generated test chains only.",
];
