// SPDX-License-Identifier: MIT OR Apache-2.0
// Play Integrity: checks a verdict that Google's decodeIntegrityToken already returned (decoding needs Google's
// servers or the app's decryption keys and is out of scope here). This is a signal about the device and the app
// at one moment, not a proof; the evidence says so.

import { AttestationError, COMMON_LIMITS, type DeviceEvidence } from "./evidence.ts";

export interface PlayIntegrityVerdict {
  requestDetails?: { requestPackageName?: string; requestHash?: string; nonce?: string; timestampMillis?: string | number };
  appIntegrity?: { appRecognitionVerdict?: string; packageName?: string; certificateSha256Digest?: string[]; versionCode?: string | number };
  deviceIntegrity?: { deviceRecognitionVerdict?: string[] };
  accountDetails?: { appLicensingVerdict?: string };
}

export interface PlayIntegrityInput {
  verdict: PlayIntegrityVerdict;
  packageName: string;
  /** The request hash (standard API) or nonce (classic API) the server issued. */
  requestHash: string;
  /** Digests are base64url as Google returns them; hex or base64 of the same bytes are accepted. */
  signingCertSha256: string[];
  /** Verdicts in deviceRecognitionVerdict that are acceptable. Default: MEETS_DEVICE_INTEGRITY or MEETS_STRONG_INTEGRITY. */
  acceptDevice?: string[];
  maxAgeMs?: number;
  now: Date;
}

const norm = (s: string): string => (/^[0-9a-f]{64}$/i.test(s) ? Buffer.from(s, "hex") : Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64")).toString("hex");

export function verifyPlayIntegrity(i: PlayIntegrityInput): DeviceEvidence {
  const v = i.verdict, rd = v.requestDetails, app = v.appIntegrity;
  if (!rd || !app || !v.deviceIntegrity) throw new AttestationError("verdict_incomplete");
  if (rd.requestPackageName !== i.packageName) throw new AttestationError("package_mismatch", "request details");
  if ((rd.requestHash ?? rd.nonce) !== i.requestHash) throw new AttestationError("request_hash_mismatch");
  const ts = Number(rd.timestampMillis);
  const age = i.now.getTime() - ts;
  if (!Number.isFinite(ts) || age > (i.maxAgeMs ?? 120_000) || age < -30_000) throw new AttestationError("stale_verdict", `${age} ms`);
  if (app.appRecognitionVerdict !== "PLAY_RECOGNIZED") throw new AttestationError("app_not_recognised", String(app.appRecognitionVerdict));
  if (app.packageName !== i.packageName) throw new AttestationError("package_mismatch", "app integrity");
  const want = i.signingCertSha256.map(norm);
  const got = (app.certificateSha256Digest ?? []).map(norm);
  if (got.length === 0 || !got.every((g) => want.includes(g))) throw new AttestationError("signing_certificate_mismatch");
  const accept = i.acceptDevice ?? ["MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"];
  const device = v.deviceIntegrity.deviceRecognitionVerdict ?? [];
  if (!device.some((d) => accept.includes(d))) throw new AttestationError("device_not_acceptable", device.join(",") || "none");
  return {
    platform: "android", kind: "play_integrity", key_id: "", secure_hardware: "none", app_id: i.packageName, verified_at: i.now.toISOString(),
    claims: { device_recognition: device, app_recognition: app.appRecognitionVerdict, version_code: app.versionCode ?? null, licensing: v.accountDetails?.appLicensingVerdict ?? null, timestamp_millis: ts },
    limits: [
      ...COMMON_LIMITS,
      "Play Integrity is a signal Google gives about the device and app at one moment, not a proof; it carries no key, so secure_hardware is none.",
      "The verdict is taken as given: decoding the token and Google's signature on it happen outside this code.",
    ],
  };
}
