// SPDX-License-Identifier: MIT OR Apache-2.0
// Android Key Attestation: checks the certificate chain of an Android Keystore key against Google's roots,
// reads the attestation extension (OID 1.3.6.1.4.1.11129.2.1.17, schema version 1 to 400) and applies the
// caller's policy: challenge, security level, verified boot state, package and signing certificate digest.

import { createHash } from "node:crypto";
import { certExtensions, children, derInt, expect, readDer, UNIVERSAL, type Der } from "./der.ts";
import { verifyChain, certOf } from "./chain.ts";
import { GOOGLE_KEY_ATTESTATION_ROOTS } from "./roots.ts";
import { AttestationError, COMMON_LIMITS, type DeviceEvidence, type SecureHardware } from "./evidence.ts";

export const KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17";
const LEVELS = ["software", "trusted_environment", "strongbox"] as const;
const BOOT_STATES = ["verified", "self_signed", "unverified", "failed"] as const;
type Level = (typeof LEVELS)[number];
type BootState = (typeof BOOT_STATES)[number];

export interface KeyDescription {
  attestationVersion: number;
  attestationSecurityLevel: Level;
  keyMintVersion: number;
  keyMintSecurityLevel: Level;
  challenge: Buffer;
  rootOfTrust: { verifiedBootKey: Buffer; deviceLocked: boolean; verifiedBootState: BootState } | null;
  packages: { name: string; version: number }[];
  signatureDigests: Buffer[];
  purposes: number[];
  algorithm: number | null;
  origin: number | null;
}

const level = (el: Der): Level => { const n = Number(derInt(el)); const l = LEVELS[n]; if (!l) throw new AttestationError("extension_shape", "security level"); return l; };

function authList(el: Der): Map<number, Der> {
  const m = new Map<number, Der>();
  for (const f of children(el)) {
    if (f.cls !== 2) continue;
    const inner = children(f)[0];
    if (inner) m.set(f.tag, inner);
  }
  return m;
}

export function parseKeyDescription(ext: Buffer): KeyDescription {
  try {
    const seq = expect(readDer(ext).el, 0, UNIVERSAL.SEQUENCE, "key description");
    const c = children(seq);
    if (c.length < 8) throw new AttestationError("extension_shape", "too few fields");
    const lists = [authList(c[6]!), authList(c[7]!)];
    const find = (tag: number) => lists[1]!.get(tag) ?? lists[0]!.get(tag);
    const rot = lists[1]!.get(704) ?? lists[0]!.get(704);
    let rootOfTrust: KeyDescription["rootOfTrust"] = null;
    if (rot) {
      const r = children(rot);
      const state = BOOT_STATES[Number(derInt(r[2]!))];
      if (!state) throw new AttestationError("extension_shape", "boot state");
      rootOfTrust = { verifiedBootKey: r[0]!.body, deviceLocked: r[1]!.body[0] !== 0, verifiedBootState: state };
    }
    const packages: KeyDescription["packages"] = [];
    const digests: Buffer[] = [];
    const appId = find(709);
    if (appId) {
      const id = expect(readDer(appId.body).el, 0, UNIVERSAL.SEQUENCE, "attestationApplicationId");
      const [pk, sg] = children(id);
      for (const p of children(pk!)) { const [n, v] = children(p); packages.push({ name: n!.body.toString("utf8"), version: Number(derInt(v!)) }); }
      for (const s of children(sg!)) digests.push(s.body);
    }
    const purposeSet = find(1);
    const algo = find(2), origin = find(702);
    return {
      attestationVersion: Number(derInt(c[0]!)), attestationSecurityLevel: level(c[1]!), keyMintVersion: Number(derInt(c[2]!)), keyMintSecurityLevel: level(c[3]!),
      challenge: c[4]!.body, rootOfTrust, packages, signatureDigests: digests,
      purposes: purposeSet ? children(purposeSet).map((p) => Number(derInt(p))) : [], algorithm: algo ? Number(derInt(algo)) : null, origin: origin ? Number(derInt(origin)) : null,
    };
  } catch (e) {
    if (e instanceof AttestationError) throw e;
    throw new AttestationError("extension_unreadable", (e as Error).message);
  }
}

export interface KeyAttestationInput {
  /** DER certificates, leaf first, as the app sends them (KeyStore.getCertificateChain). */
  chain: Uint8Array[];
  /** The challenge the server issued; compared byte for byte. */
  challenge: Uint8Array;
  /** The attested key must be generated in at least this level. Default "trusted_environment"; "strongbox" demands StrongBox. */
  minimumSecurityLevel?: "trusted_environment" | "strongbox";
  /** Require verified boot state "verified" and a locked bootloader. Default true. */
  requireVerifiedBoot?: boolean;
  packageName: string;
  /** SHA-256 digests (hex) of the app signing certificates; the attested set must equal one of them being present. */
  signingCertSha256: string[];
  now: Date;
  roots?: string[];
  /**
   * TEST ONLY, never for production. Accepts a key whose attestation says "software" (an emulator's keystore), and
   * only under the trust anchors named here, which replace `roots`. The evidence then says secure_hardware "none".
   * Without this member a software-level key is always refused, whatever roots are passed.
   */
  testOnlySoftwareKeystore?: { trustAnchors: string[] };
}

export function verifyKeyAttestation(i: KeyAttestationInput): { evidence: DeviceEvidence; description: KeyDescription } {
  const testOnly = i.testOnlySoftwareKeystore;
  verifyChain(i.chain, testOnly ? testOnly.trustAnchors : i.roots ?? GOOGLE_KEY_ATTESTATION_ROOTS, i.now);
  const leaf = certOf(i.chain[0]!);
  const ext = certExtensions(leaf.raw).get(KEY_DESCRIPTION_OID);
  if (!ext) throw new AttestationError("extension_missing");
  const d = parseKeyDescription(ext.value);
  if (!d.challenge.equals(Buffer.from(i.challenge))) throw new AttestationError("challenge_mismatch");
  const need: Level = testOnly ? "software" : i.minimumSecurityLevel ?? "trusted_environment";
  const rank = (l: Level) => LEVELS.indexOf(l);
  if (rank(d.attestationSecurityLevel) < rank(need) || rank(d.keyMintSecurityLevel) < rank(need)) throw new AttestationError("security_level_too_low", `${d.attestationSecurityLevel}/${d.keyMintSecurityLevel}, need ${need}`);
  if (i.requireVerifiedBoot ?? true) {
    if (!d.rootOfTrust) throw new AttestationError("root_of_trust_missing");
    if (d.rootOfTrust.verifiedBootState !== "verified" || !d.rootOfTrust.deviceLocked) throw new AttestationError("boot_not_verified", `${d.rootOfTrust.verifiedBootState}, locked ${d.rootOfTrust.deviceLocked}`);
  }
  if (d.packages.length !== 1 || d.packages[0]!.name !== i.packageName) throw new AttestationError("package_mismatch", d.packages.map((p) => p.name).join(","));
  const have = d.signatureDigests.map((b) => b.toString("hex"));
  if (have.length === 0 || !have.every((h) => i.signingCertSha256.map((s) => s.toLowerCase()).includes(h))) throw new AttestationError("signing_certificate_mismatch");
  const software = d.attestationSecurityLevel === "software" || d.keyMintSecurityLevel === "software";
  const hardware: SecureHardware = software ? "none" : d.attestationSecurityLevel === "strongbox" && d.keyMintSecurityLevel === "strongbox" ? "strongbox" : "tee";
  const evidence: DeviceEvidence = {
    platform: "android", kind: "key_attestation", key_id: createHash("sha256").update(leaf.publicKey.export({ type: "spki", format: "der" })).digest("hex"),
    secure_hardware: hardware, app_id: i.packageName, verified_at: i.now.toISOString(),
    claims: {
      attestation_version: d.attestationVersion, attestation_security_level: d.attestationSecurityLevel, key_mint_security_level: d.keyMintSecurityLevel,
      verified_boot_state: d.rootOfTrust?.verifiedBootState ?? null, device_locked: d.rootOfTrust?.deviceLocked ?? null, origin: d.origin, purposes: d.purposes,
      ...(testOnly ? { test_only_software_keystore_policy: true } : {}),
    },
    limits: [
      ...COMMON_LIMITS,
      "Key attestation says the key was generated in this hardware for this package and signing certificate; it does not say what the key later signed was shown to the person.",
      "No certificate revocation list is fetched: a key from a device whose attestation key was revoked would still pass here.",
      ...(testOnly ? ["Checked under the test-only software keystore policy with trust anchors the caller named: it shows the chain is well formed and carries the challenge, not that any secure hardware holds the key."] : []),
    ],
  };
  return { evidence, description: d };
}
