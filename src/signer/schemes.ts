// SPDX-License-Identifier: MIT OR Apache-2.0
// Signature schemes by identifier. A signature always names its scheme, so a new scheme is a
// new entry here and nothing else changes. Test mode: keys are made in memory.
//
//   ed25519             classical (elliptic curve), from node:crypto
//   ml-dsa-65, ml-dsa-87
//                       NIST FIPS 204 (module lattice), category 3 and 5, from @noble/post-quantum
//                       (open source, not independently audited; see test/unit/mldsa-differential.test.ts)
//   slh-dsa-sha2-128s, slh-dsa-sha2-256s
//                       NIST FIPS 205 (stateless hash-based), category 1 and 5, from @noble/post-quantum
//                       Signing takes seconds, so these are meant for
//                       checkpoints of a log more than for every receipt.
//   hybrids             members joined with "+": every member signs and every member must verify.
//                       Two-way (curve + lattice) and three-way (curve + lattice + hash). Opt-in.
//
// Verify-only schemes (no key is made here; keys are held by the signer, see src/signer/hashsig.ts and src/pq/):
//   xmss-sha2-10-256, wots-plus-sha2-256, ed25519+xmss-sha2-10-256: hash-based with state; one-time or limited use per key.
// The descriptor of every scheme (family, claim, uses, sizes, state) is in src/signer/auth-schemes.json.
//
// No cryptographic primitive is written here: every operation is a call to node:crypto or to
// the library.

import { createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from "node:crypto";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s, slh_dsa_sha2_256s } from "@noble/post-quantum/slh-dsa.js";
import { randomBytes } from "node:crypto";
import { wotsVerify, xmssVerify } from "./hashsig.ts";

/** Library schemes with one key and one signature. `seed` is the number of seed bytes key generation takes. */
const LIBRARY = {
  "ml-dsa-65": { impl: ml_dsa65, seed: 32 },
  "ml-dsa-87": { impl: ml_dsa87, seed: 32 },
  "slh-dsa-sha2-128s": { impl: slh_dsa_sha2_128s, seed: 48 },
  "slh-dsa-sha2-256s": { impl: slh_dsa_sha2_256s, seed: 96 },
} as const;
type LibraryId = keyof typeof LIBRARY;
const isLibrary = (id: string): id is LibraryId => Object.hasOwn(LIBRARY, id);

/** Hybrids this service signs with. The members are the parts of the identifier, in order. */
const HYBRIDS = [
  "ed25519+ml-dsa-65",
  "ed25519+ml-dsa-87",
  "ed25519+ml-dsa-65+slh-dsa-sha2-128s",
  "ed25519+ml-dsa-87+slh-dsa-sha2-256s",
] as const;

/** Schemes this service can make keys for and sign with: stateless, so safe for a log. */
export const SCHEMES = ["ed25519", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "slh-dsa-sha2-256s", ...HYBRIDS] as const;
export type SchemeId = (typeof SCHEMES)[number];
/** Schemes whose signatures this service verifies; the hash-based ones with state are signed by the holder of the key. */
export const VERIFIABLE_SCHEMES = [...SCHEMES, "xmss-sha2-10-256", "wots-plus-sha2-256", "ed25519+xmss-sha2-10-256"] as const;
/** Hybrids with a member this service does not sign with: verified only. */
const VERIFY_ONLY_HYBRIDS = ["ed25519+xmss-sha2-10-256"];

export function isScheme(id: string): id is SchemeId {
  return (SCHEMES as readonly string[]).includes(id);
}

/** The member schemes of a hybrid, or null when `id` is not a hybrid known here. */
export function hybridMembers(id: string): string[] | null {
  return (HYBRIDS as readonly string[]).includes(id) || VERIFY_ONLY_HYBRIDS.includes(id) ? id.split("+") : null;
}

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export interface KeyMaterial {
  schemeId: SchemeId;
  /** Text form of the public key; for a hybrid scheme a JSON object with one member per scheme. */
  publicKey: string;
  sign(data: Uint8Array): string;
}

const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");
const isCanonicalBase64 = (s: unknown): boolean => typeof s === "string" && Buffer.from(s, "base64").toString("base64") === s;
const unb64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

/** Gives 32 bytes for a label. When none is given, keys are random. */
export type SeedSource = (label: string) => Uint8Array;

function ed25519(derive?: SeedSource): KeyMaterial {
  const seed = derive ? derive("ed25519") : randomBytes(32);
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  const pub = createPublicKey(priv).export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
  return { schemeId: "ed25519", publicKey: pub, sign: (data) => edSign(null, data, priv).toString("base64") };
}

/** A seed of the length the scheme takes: one 32-byte block for the label, or as many numbered blocks as are needed. */
function seedFor(id: LibraryId, derive: SeedSource): Uint8Array {
  const n = LIBRARY[id].seed;
  if (n === 32) return derive(id);
  const blocks: Uint8Array[] = [];
  for (let i = 0; i * 32 < n; i++) blocks.push(derive(`${id}/${i}`));
  return new Uint8Array(Buffer.concat(blocks).subarray(0, n));
}

function library(id: LibraryId, derive?: SeedSource): KeyMaterial {
  const { impl } = LIBRARY[id];
  const { secretKey, publicKey } = impl.keygen(derive ? seedFor(id, derive) : undefined);
  return { schemeId: id, publicKey: b64(publicKey), sign: (data) => b64(impl.sign(data, secretKey)) };
}

const single = (id: string, derive?: SeedSource): KeyMaterial => {
  if (id === "ed25519") return ed25519(derive);
  if (isLibrary(id)) return library(id, derive);
  throw new Error(`not a signer scheme: ${id}`);
};

function hybrid(id: (typeof HYBRIDS)[number], derive?: SeedSource): KeyMaterial {
  const members = id.split("+").map((m) => single(m, derive));
  return {
    schemeId: id,
    publicKey: JSON.stringify(Object.fromEntries(members.map((m) => [m.schemeId, m.publicKey]))),
    sign: (data) => JSON.stringify(Object.fromEntries(members.map((m) => [m.schemeId, m.sign(data)]))),
  };
}

/**
 * Makes a key pair under a scheme: random, or from the seeds `derive` gives (so the same
 * secret and label make the same key again after a restart).
 */
export function generateKey(schemeId: SchemeId, derive?: SeedSource): KeyMaterial {
  return (HYBRIDS as readonly string[]).includes(schemeId) ? hybrid(schemeId as (typeof HYBRIDS)[number], derive) : single(schemeId, derive);
}

/** True when `signature` is a valid signature of `data` under `publicKey` for the scheme. Never throws. */
export function verifySignature(schemeId: string, publicKey: string, data: Uint8Array, signature: string, context?: Uint8Array): boolean {
  try {
    const members = hybridMembers(schemeId);
    if (members) {
      const keys = JSON.parse(publicKey) as Record<string, unknown>, sigs = JSON.parse(signature) as Record<string, unknown>;
      // Every member of the scheme must be present and must verify. A member the scheme does not name is ignored
      // (conformance vector sig-hybrid-extra-member): it adds nothing and removes nothing.
      const has = (o: unknown) => typeof o === "object" && o !== null && !Array.isArray(o) && members.every((m) => typeof (o as Record<string, unknown>)[m] === "string");
      if (!has(keys) || !has(sigs)) return false;
      return members.every((m) => verifySignature(m, keys[m] as string, data, sigs[m] as string));
    }
    // Only the canonical base64 text of a signature and key counts: a changed padding bit or a
    // trailing character decodes to the same bytes and would otherwise give a second valid encoding.
    if (!isCanonicalBase64(signature) || !isCanonicalBase64(publicKey)) return false;
    if (schemeId === "ed25519") {
      const key = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKey, "base64")]), format: "der", type: "spki" });
      return edVerify(null, data, key, Buffer.from(signature, "base64"));
    }
    if (isLibrary(schemeId)) return LIBRARY[schemeId].impl.verify(unb64(signature), data, unb64(publicKey), context ? { context } : undefined);
    if (schemeId === "xmss-sha2-10-256") return xmssVerify(unb64(publicKey), data, unb64(signature));
    if (schemeId === "wots-plus-sha2-256") return wotsVerify(unb64(publicKey), data, unb64(signature));
    return false;
  } catch {
    return false;
  }
}
