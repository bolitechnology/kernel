// SPDX-License-Identifier: MIT OR Apache-2.0
// Evidence records: long-term proof that data existed, renewed before an algorithm weakens.
// The structure follows RFC 4998 (Evidence Record Syntax): a sequence of archive timestamp
// chains. Inside a chain every archive timestamp covers the one before it (timestamp renewal);
// a new chain uses a new digest algorithm and covers the data and every earlier chain
// (hash-tree renewal). The encoding here is JSON, not the ASN.1 of RFC 4998, so a record is not
// interchangeable with other ERS tools.
//
// An archive timestamp is attested by an RFC 3161 time-stamp token, by a signature of an
// evidence key (any scheme of the registry: ed25519, ML-DSA-65, the hybrid), or by both. Only a
// token gives a time from a party other than the signer.
//
// This file is the offline check. It needs no database and no network: SHA-2 and SHA-3 from
// node:crypto, the signature schemes of src/signer/schemes.ts and the token check of
// src/evidence/tsa.ts. It is TypeScript in this repository, not part of the WebAssembly
// verifier core.

import { createHash } from "node:crypto";
import { canonicalJson } from "../../common/canonical.ts";
import { verifySignature } from "../signer/schemes.ts";
import { IMPRINT_ALGORITHMS, verifyTimestampToken, type ImprintAlgorithm } from "../evidence/tsa.ts";
import type { EvidenceKey } from "./index.ts";

export const RECORD_FORMAT = "boli-evidence-record-v1";
export const TIMESTAMP_FORMAT = "boli-archive-timestamp-v1";
export type DigestAlg = ImprintAlgorithm;
export const DIGEST_ALGS = Object.keys(IMPRINT_ALGORITHMS) as DigestAlg[];
const isDigestAlg = (v: unknown): v is DigestAlg => typeof v === "string" && Object.hasOwn(IMPRINT_ALGORITHMS, v);

/** One protected data object: a name and its digest under every algorithm a chain may need. */
export interface RecordObject { name: string; digests: Partial<Record<DigestAlg, string>> }

export type Attestation =
  | { type: "rfc3161"; url: string; /** The time-stamp token (CMS, DER), base64. Its imprint is the root. */ token: string }
  | { type: "signature"; alg: string; key_id: string; /** The signer's own clock. */ at: string; signature: string };

export interface ArchiveTimestamp {
  /** The value that was attested: the root of the hash tree, lower-case hex. */
  root: string;
  /** How many leaves the tree had when it was made (a reduced record keeps fewer paths). */
  leaves: number;
  /** For the first timestamp of a chain: per object name, the sibling hashes from its leaf to the root. */
  paths: Record<string, string[]>;
  attestations: Attestation[];
}
export interface ArchiveTimestampChain { digest_alg: DigestAlg; timestamps: ArchiveTimestamp[] }
export interface EvidenceRecord {
  format: typeof RECORD_FORMAT;
  objects: RecordObject[];
  /** The public key records of the signature attestations. */
  keys: EvidenceKey[];
  chains: ArchiveTimestampChain[];
}

// ---- hashing shared by the builder and the check ----

export const digestHex = (alg: DigestAlg, data: Uint8Array | string): string => createHash(alg).update(data).digest("hex");

/** Every digest of one data object. */
export function digestsOf(data: Uint8Array | string, algs: readonly DigestAlg[] = DIGEST_ALGS): Record<string, string> {
  return Object.fromEntries(algs.map((a) => [a, digestHex(a, data)]));
}

/** A node of the tree: the two children in byte order, concatenated and hashed (RFC 4998 section 4.2). */
function node(alg: DigestAlg, a: Buffer, b: Buffer): Buffer {
  return createHash(alg).update(Buffer.compare(a, b) <= 0 ? Buffer.concat([a, b]) : Buffer.concat([b, a])).digest();
}

/** The hash tree over leaves (hex): sorted, duplicates dropped, an odd node carried up. One leaf is its own root. */
export function hashTree(alg: DigestAlg, leavesHex: string[]): { root: string; leaves: number; pathOf(leafHex: string): string[] } {
  const leaves = [...new Set(leavesHex)].sort().map((h) => Buffer.from(h, "hex"));
  if (leaves.length === 0) throw new Error("evidence record: no leaves");
  const levels: Buffer[][] = [leaves];
  while (levels.at(-1)!.length > 1) {
    const cur = levels.at(-1)!, up: Buffer[] = [];
    for (let i = 0; i < cur.length; i += 2) up.push(i + 1 < cur.length ? node(alg, cur[i]!, cur[i + 1]!) : cur[i]!);
    levels.push(up);
  }
  return {
    root: levels.at(-1)![0]!.toString("hex"), leaves: leaves.length,
    pathOf(leafHex) {
      let i = leaves.findIndex((l) => l.toString("hex") === leafHex);
      if (i < 0) throw new Error("evidence record: not a leaf");
      const path: string[] = [];
      for (let l = 0; l < levels.length - 1; l++) {
        const sib = i ^ 1;
        if (sib < levels[l]!.length) path.push(levels[l]![sib]!.toString("hex"));
        i >>= 1;
      }
      return path;
    },
  };
}

function climb(alg: DigestAlg, leafHex: string, path: string[]): string {
  let cur: Buffer = Buffer.from(leafHex, "hex");
  for (const s of path) cur = node(alg, cur, Buffer.from(s, "hex"));
  return cur.toString("hex");
}

/** What a later link covers of an archive timestamp: everything but the paths, so a reduced record hashes the same. */
export const timestampCore = (t: ArchiveTimestamp) => ({ attestations: t.attestations, leaves: t.leaves, root: t.root });
const chainCore = (c: ArchiveTimestampChain) => ({ digest_alg: c.digest_alg, timestamps: c.timestamps.map(timestampCore) });

/** Timestamp renewal: the digest of the timestamp before, which the next one attests. */
export const renewalDigest = (alg: DigestAlg, previous: ArchiveTimestamp): string => digestHex(alg, canonicalJson(timestampCore(previous)));

/** Hash-tree renewal: the digest of every earlier chain, under the new algorithm. */
export const chainsDigest = (alg: DigestAlg, earlier: ArchiveTimestampChain[]): string => digestHex(alg, canonicalJson(earlier.map(chainCore)));

/** Hash-tree renewal: the leaf of one object, H(H(data) || H(earlier chains)). */
export const renewedLeaf = (alg: DigestAlg, objectDigestHex: string, earlierHex: string): string =>
  digestHex(alg, Buffer.concat([Buffer.from(objectDigestHex, "hex"), Buffer.from(earlierHex, "hex")]));

/** The bytes a signature attestation signs. */
export const attestationBytes = (digestAlg: DigestAlg, root: string, at: string): Uint8Array =>
  Buffer.from(canonicalJson({ at, digest_alg: digestAlg, format: TIMESTAMP_FORMAT, root }), "utf8");

// ---- the check ----

export type LinkKind = "initial" | "timestamp_renewal" | "hash_tree_renewal";
export interface AttestationFinding { type: "rfc3161" | "signature"; alg: string; valid: boolean; /** rfc3161 only: chains to a root the caller trusts. */ trusted: boolean; time: string | null; reason: string | null }
export interface LinkFinding { chain: number; index: number; kind: LinkKind; digest_alg: string; time: string | null; time_source: "rfc3161" | "signer" | null; attestations: AttestationFinding[] }
export type RecordReason =
  | "malformed" | "unknown_digest_algorithm" | "hash_tree_renewal_same_algorithm" | "object_digest" | "object_digest_missing" | "path" | "broken_link"
  | "no_attestation" | "attestation" | "untrusted_timestamp" | "time_order" | "renewed_too_late" | "algorithm_weak";
export interface RecordVerdict {
  valid: boolean;
  reason: RecordReason | null;
  /** The first link that failed, counted from 0 across all chains. */
  first_bad: number | null;
  objects: number;
  /** How many objects were hashed again from data the caller supplied. */
  objects_checked: number;
  links: LinkFinding[];
}

export interface RecordVerifyOptions {
  /** The data of objects by name: each is hashed again under every algorithm the record lists for it. */
  objects?: Record<string, Uint8Array | string>;
  /** Key records to check signature attestations against, instead of the ones the record carries. */
  keys?: EvidenceKey[];
  /** PEM text of trusted time-stamp authority roots. */
  tsaCertificates?: string[];
  /** Fail unless every token chains to a trusted root. */
  requireTrustedTimestamps?: boolean;
  /**
   * From when an algorithm no longer counts: a digest algorithm, a signature scheme id (a hybrid counts while any
   * member does), or "rfc3161" for time-stamp tokens. A link must have been renewed while its digest algorithm and at
   * least one of its attestations still counted, and the last link must still count at `now`.
   */
  weakAfter?: Record<string, string>;
  /** ISO 8601. Default: the present. Used only with `weakAfter`. */
  now?: string;
}

const HEX = /^[0-9a-f]+$/;
const isHex = (v: unknown, alg: DigestAlg): v is string => typeof v === "string" && v.length === IMPRINT_ALGORITHMS[alg] * 2 && HEX.test(v);
const isTime = (v: unknown): v is string => typeof v === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(v) && !Number.isNaN(Date.parse(v));

function wellFormed(r: any): r is EvidenceRecord {
  if (r === null || typeof r !== "object" || r.format !== RECORD_FORMAT) return false;
  if (!Array.isArray(r.objects) || r.objects.length === 0 || !Array.isArray(r.keys) || !Array.isArray(r.chains) || r.chains.length === 0) return false;
  const names = new Set<string>();
  for (const o of r.objects) {
    if (o === null || typeof o !== "object" || typeof o.name !== "string" || names.has(o.name) || o.digests === null || typeof o.digests !== "object") return false;
    names.add(o.name);
    for (const [a, h] of Object.entries(o.digests)) if (!isDigestAlg(a) || !isHex(h, a)) return false;
  }
  for (const c of r.chains) {
    if (c === null || typeof c !== "object" || typeof c.digest_alg !== "string" || !Array.isArray(c.timestamps) || c.timestamps.length === 0) return false;
    for (const t of c.timestamps) {
      if (t === null || typeof t !== "object" || typeof t.root !== "string" || !HEX.test(t.root) || !Number.isInteger(t.leaves) || t.leaves < 1) return false;
      if (t.paths === null || typeof t.paths !== "object" || Array.isArray(t.paths) || !Array.isArray(t.attestations)) return false;
      for (const p of Object.values(t.paths)) if (!Array.isArray(p) || p.some((s) => typeof s !== "string" || !HEX.test(s) || s.length !== t.root.length)) return false;
      for (const a of t.attestations) {
        if (a === null || typeof a !== "object") return false;
        if (a.type === "rfc3161") { if (typeof a.token !== "string" || typeof a.url !== "string") return false; }
        else if (a.type === "signature") { if (typeof a.alg !== "string" || typeof a.key_id !== "string" || typeof a.signature !== "string" || !isTime(a.at)) return false; }
        else return false;
      }
    }
  }
  return true;
}

function checkAttestation(a: Attestation, alg: DigestAlg, root: string, keys: EvidenceKey[], o: RecordVerifyOptions): AttestationFinding {
  if (a.type === "rfc3161") {
    const f = verifyTimestampToken(Buffer.from(a.token, "base64"), root, { trustedCertificates: o.tsaCertificates ?? [], imprintAlgorithm: alg });
    return { type: "rfc3161", alg: "rfc3161", valid: f.valid, trusted: f.trusted, time: f.valid ? f.gen_time : null, reason: f.valid ? null : (f.reasons[0] ?? "invalid") };
  }
  const bad = (reason: string): AttestationFinding => ({ type: "signature", alg: a.alg, valid: false, trusted: false, time: null, reason });
  const key = keys.find((k) => k !== null && typeof k === "object" && k.id === a.key_id);
  if (!key) return bad("unknown_key");
  if (key.algorithm !== a.alg) return bad("algorithm_mismatch");
  const at = Date.parse(a.at);
  if (at < Date.parse(key.valid_from) || (key.valid_to && at > Date.parse(key.valid_to)) || (key.revoked_at && at >= Date.parse(key.revoked_at))) return bad("key_not_valid_at_time");
  if (!verifySignature(a.alg, key.public_key, attestationBytes(alg, root, a.at), a.signature)) return bad("signature");
  return { type: "signature", alg: a.alg, valid: true, trusted: false, time: a.at, reason: null };
}

/** Checks an evidence record: the objects, every link of the renewal chain, the order of times and, when asked, that each renewal came in time. Never throws. */
export function verifyEvidenceRecord(record: unknown, options: RecordVerifyOptions = {}): RecordVerdict {
  const out: RecordVerdict = { valid: false, reason: "malformed", first_bad: null, objects: 0, objects_checked: 0, links: [] };
  try {
    if (!wellFormed(record)) return out;
    const r = record;
    out.objects = r.objects.length;
    const fail = (reason: RecordReason, link: number | null): RecordVerdict => { out.reason = reason; out.first_bad = link; return out; };

    for (const o of r.objects) {
      const data = options.objects && Object.hasOwn(options.objects, o.name) ? options.objects[o.name] : undefined;
      if (data === undefined) continue;
      for (const [a, h] of Object.entries(o.digests)) if (digestHex(a as DigestAlg, data) !== h) return fail("object_digest", null);
      out.objects_checked++;
    }

    const keys = options.keys ?? r.keys;
    let n = 0;
    let previousTime: number | null = null;
    for (let c = 0; c < r.chains.length; c++) {
      const chain = r.chains[c]!;
      if (!isDigestAlg(chain.digest_alg)) return fail("unknown_digest_algorithm", n);
      const alg = chain.digest_alg;
      if (c > 0 && r.chains.slice(0, c).some((e) => e.digest_alg === alg)) return fail("hash_tree_renewal_same_algorithm", n);
      const earlier = c > 0 ? chainsDigest(alg, r.chains.slice(0, c)) : null;
      for (let i = 0; i < chain.timestamps.length; i++, n++) {
        const t = chain.timestamps[i]!;
        const kind: LinkKind = i > 0 ? "timestamp_renewal" : c > 0 ? "hash_tree_renewal" : "initial";
        const finding: LinkFinding = { chain: c, index: i, kind, digest_alg: alg, time: null, time_source: null, attestations: [] };
        out.links.push(finding);
        if (!isHex(t.root, alg)) return fail("broken_link", n);
        if (i > 0) {
          if (t.leaves !== 1 || t.root !== renewalDigest(alg, chain.timestamps[i - 1]!)) return fail("broken_link", n);
        } else {
          for (const o of r.objects) {
            const d = o.digests[alg];
            if (d === undefined) return fail("object_digest_missing", n);
            const path = t.paths[o.name];
            if (!path) return fail("path", n);
            const leaf = earlier === null ? d : renewedLeaf(alg, d, earlier);
            if (climb(alg, leaf, path) !== t.root) return fail(earlier === null ? "path" : "broken_link", n);
          }
        }
        if (t.attestations.length === 0) return fail("no_attestation", n);
        finding.attestations = t.attestations.map((a) => checkAttestation(a, alg, t.root, keys, options));
        if (finding.attestations.some((a) => !a.valid)) return fail("attestation", n);
        if (options.requireTrustedTimestamps && finding.attestations.some((a) => a.type === "rfc3161" && !a.trusted)) return fail("untrusted_timestamp", n);
        const tokens = finding.attestations.filter((a) => a.type === "rfc3161");
        const basis = tokens.length > 0 ? tokens : finding.attestations;
        const time = Math.min(...basis.map((a) => Date.parse(a.time!)));
        finding.time = new Date(time).toISOString().replace(".000Z", "Z");
        finding.time_source = tokens.length > 0 ? "rfc3161" : "signer";
        if (previousTime !== null && finding.attestations.some((a) => Date.parse(a.time!) < previousTime!)) return fail("time_order", n);
        previousTime = time;
      }
    }

    if (options.weakAfter) {
      const weak = (name: string, at: number) => { const w = options.weakAfter![name]; return w !== undefined && at >= Date.parse(w); };
      const counts = (a: AttestationFinding, at: number) => a.type === "rfc3161" ? !weak("rfc3161", at) : a.alg.split("+").some((m) => !weak(m, at));
      const now = Date.parse(options.now ?? new Date().toISOString());
      for (let k = 0; k < out.links.length; k++) {
        const last = k === out.links.length - 1;
        const until = last ? now : Date.parse(out.links[k + 1]!.time!);
        if (weak(out.links[k]!.digest_alg, until) || !out.links[k]!.attestations.some((a) => counts(a, until))) return fail(last ? "algorithm_weak" : "renewed_too_late", k);
      }
    }
    out.valid = true; out.reason = null;
    return out;
  } catch {
    out.valid = false; out.reason = "malformed";
    return out;
  }
}
