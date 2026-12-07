// SPDX-License-Identifier: MIT OR Apache-2.0
// RFC 3161 time-stamp anchor. The hash of a checkpoint of the audit chain is sent to a public
// time-stamping authority (TSA); the signed token that comes back says the hash existed no later
// than the TSA's clock time. The claim is exactly that: "existed no later than <time> according
// to <TSA>". It says nothing about whether the content is true.
//
// No cryptographic primitive is written here. This file reads DER (RFC 3161 / RFC 5652 structures)
// and hands every signature and certificate check to node:crypto. Revocation (CRL/OCSP) is not
// checked: the verifier is offline. The caller supplies the trusted root certificates.

import { createHash, randomBytes, verify as nodeVerify, X509Certificate } from "node:crypto";
import { canonicalJson, sha256Hex } from "../../common/canonical.ts";
import type { AnchorReceipt, AsyncAnchor, Checkpoint } from "./anchor-types.ts";

// ---- minimal DER reader and writer ----

interface Node { tag: number; start: number; body: number; end: number }

function readNode(buf: Uint8Array, off: number, limit = buf.length): Node {
  if (off + 2 > limit) throw new Error("der: truncated");
  const tag = buf[off]!;
  let len = buf[off + 1]!;
  let body = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || body + n > limit) throw new Error("der: bad length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[body + i]!;
    body += n;
  }
  if (body + len > limit) throw new Error("der: truncated");
  return { tag, start: off, body, end: body + len };
}

function children(buf: Uint8Array, n: Node): Node[] {
  const out: Node[] = [];
  for (let o = n.body; o < n.end;) { const c = readNode(buf, o, n.end); out.push(c); o = c.end; }
  return out;
}

const raw = (buf: Uint8Array, n: Node) => buf.subarray(n.start, n.end);
const content = (buf: Uint8Array, n: Node) => buf.subarray(n.body, n.end);

function oidOf(buf: Uint8Array, n: Node): string {
  if (n.tag !== 0x06) throw new Error("der: expected OID");
  const b = content(buf, n);
  const parts: number[] = [Math.floor(b[0]! / 40), b[0]! % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i]! & 0x7f); if (!(b[i]! & 0x80)) { parts.push(v); v = 0; } }
  return parts.join(".");
}

function intHex(buf: Uint8Array, n: Node): string {
  let b = Buffer.from(content(buf, n));
  while (b.length > 1 && b[0] === 0) b = b.subarray(1);
  return b.toString("hex");
}

function tlv(tag: number, body: Uint8Array): Buffer {
  const n = body.length;
  const len = n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
}

function encodeOid(oid: string): Buffer {
  const p = oid.split(".").map(Number);
  const out: number[] = [p[0]! * 40 + p[1]!];
  for (const x of p.slice(2)) {
    const stack = [x & 0x7f];
    for (let v = x >> 7; v > 0; v >>= 7) stack.push((v & 0x7f) | 0x80);
    out.push(...stack.reverse());
  }
  return tlv(0x06, Buffer.from(out));
}

const OID = {
  sha256: "2.16.840.1.101.3.4.2.1", sha384: "2.16.840.1.101.3.4.2.2", sha512: "2.16.840.1.101.3.4.2.3",
  "sha3-256": "2.16.840.1.101.3.4.2.8", "sha3-384": "2.16.840.1.101.3.4.2.9", "sha3-512": "2.16.840.1.101.3.4.2.10",
  signedData: "1.2.840.113549.1.7.2", tstInfo: "1.2.840.113549.1.9.16.1.4",
  contentType: "1.2.840.113549.1.9.3", messageDigest: "1.2.840.113549.1.9.4", timeStamping: "1.3.6.1.5.5.7.3.8",
};
const HASH_BY_OID: Record<string, string> = { [OID.sha256]: "sha256", [OID.sha384]: "sha384", [OID.sha512]: "sha512", [OID["sha3-256"]]: "sha3-256", [OID["sha3-384"]]: "sha3-384", [OID["sha3-512"]]: "sha3-512" };
/** The digest algorithms a message imprint may use, with their length in bytes. */
export const IMPRINT_ALGORITHMS = { sha256: 32, sha384: 48, sha512: 64, "sha3-256": 32, "sha3-512": 64 } as const;
export type ImprintAlgorithm = keyof typeof IMPRINT_ALGORITHMS;
// Signature algorithm OID -> hash name; null means "use the signer's digest algorithm" (rsaEncryption, id-ecPublicKey).
const SIG_HASH: Record<string, string | null> = {
  "1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512",
  "1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512",
  "1.2.840.113549.1.1.1": null, "1.2.840.10045.2.1": null,
};

// ---- request and response ----

/** A TimeStampReq (RFC 3161 section 2.4.1) for a digest (SHA-256 unless named), with a random nonce and certReq set. */
export function buildTimestampQuery(sha256: Uint8Array, nonce: Uint8Array = randomBytes(8), algorithm: ImprintAlgorithm = "sha256"): Buffer {
  if (sha256.length !== IMPRINT_ALGORITHMS[algorithm]) throw new Error(`tsa: digest must be ${IMPRINT_ALGORITHMS[algorithm]} bytes`);
  const n = Buffer.from(nonce); n[0] = n[0]! & 0x7f; if (n[0] === 0) n[0] = 1;
  const imprint = tlv(0x30, Buffer.concat([tlv(0x30, Buffer.concat([encodeOid(OID[algorithm]), Buffer.from([5, 0])])), tlv(0x04, sha256)]));
  return tlv(0x30, Buffer.concat([tlv(0x02, Buffer.from([1])), imprint, tlv(0x02, n), tlv(0x01, Buffer.from([0xff]))]));
}

export function queryNonceHex(query: Uint8Array): string {
  const top = readNode(query, 0);
  return intHex(query, children(query, top)[2]!);
}

/** Reads a TimeStampResp. Returns the token (a CMS ContentInfo) when the status is granted. */
export function parseTimestampResponse(resp: Uint8Array): { status: number; token: Uint8Array | null } {
  const top = readNode(resp, 0);
  const [statusInfo, token] = children(resp, top);
  const status = Number(`0x${intHex(resp, children(resp, statusInfo!)[0]!)}`);
  return { status, token: (status === 0 || status === 1) && token ? raw(resp, token) : null };
}

// ---- token verification ----

export interface TimestampFinding {
  valid: boolean;
  /** Chains to a root the caller trusts, with the TSA key usage and validity at the stamped time. */
  trusted: boolean;
  reasons: string[];
  gen_time: string | null;
  serial: string | null;
  policy: string | null;
  imprint_sha256: string | null;
  nonce: string | null;
  tsa: string | null;
  statement: string | null;
}

export interface TimestampOptions {
  /** PEM text of the trusted root (and any intermediate) certificates. Empty: signature and imprint are checked, trust is not. */
  trustedCertificates?: string[];
  /** The nonce hex of the request, when the verifier made it. */
  expectedNonceHex?: string;
  /** The digest algorithm the imprint must use. Default SHA-256. */
  imprintAlgorithm?: ImprintAlgorithm;
}

const BLANK: TimestampFinding = { valid: false, trusted: false, reasons: [], gen_time: null, serial: null, policy: null, imprint_sha256: null, nonce: null, tsa: null, statement: null };

function parseGeneralizedTime(s: string): string {
  const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d+))?Z$/.exec(s);
  if (!m) throw new Error("tsa: bad genTime");
  return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}${m[7] ? `.${m[7]}` : ""}Z`;
}

function certIdentity(der: Uint8Array): { serial: string; issuer: string } {
  const tbs = children(der, readNode(der, 0))[0]!;
  const t = children(der, tbs);
  const i = t[0]!.tag === 0xa0 ? 1 : 0;
  return { serial: intHex(der, t[i]!), issuer: Buffer.from(raw(der, t[i + 2]!)).toString("hex") };
}

function pemToDer(pem: string): Buffer[] {
  return [...pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)].map((m) => Buffer.from(m[1]!.replace(/\s+/g, ""), "base64"));
}

/**
 * Verifies a timestamp token over `expectedSha256` (hex). Checks the TSTInfo imprint, the CMS
 * message digest and signature, the signer certificate's time-stamping key usage and validity at
 * the stamped time, and (when roots are given) the chain. Never throws.
 */
export function verifyTimestampToken(token: Uint8Array, expectedSha256: string, options: TimestampOptions = {}): TimestampFinding {
  const f: TimestampFinding = { ...BLANK, reasons: [] };
  try {
    const ci = readNode(token, 0);
    const [ciType, ciBody] = children(token, ci);
    if (oidOf(token, ciType!) !== OID.signedData) { f.reasons.push("not_signed_data"); return f; }
    const sd = children(token, children(token, ciBody!)[0]!);
    // version, digestAlgorithms, encapContentInfo, [0] certificates?, [1] crls?, signerInfos
    const encap = children(token, sd[2]!);
    if (oidOf(token, encap[0]!) !== OID.tstInfo) { f.reasons.push("not_tstinfo"); return f; }
    const eContentOctets = children(token, encap[1]!)[0]!;
    const eContent = Buffer.from(content(token, eContentOctets));
    const tst = children(eContent, readNode(eContent, 0));
    f.policy = oidOf(eContent, tst[1]!);
    const mi = children(eContent, tst[2]!);
    const miAlg = HASH_BY_OID[oidOf(eContent, children(eContent, mi[0]!)[0]!)];
    const miDigest = Buffer.from(content(eContent, mi[1]!)).toString("hex");
    f.imprint_sha256 = miAlg === "sha256" ? miDigest : null;
    f.serial = intHex(eContent, tst[3]!);
    f.gen_time = parseGeneralizedTime(Buffer.from(content(eContent, tst[4]!)).toString("ascii"));
    for (const x of tst.slice(5)) {
      if (x.tag === 0x02) f.nonce = intHex(eContent, x);
      if (x.tag === 0xa0) { const g = children(eContent, x)[0]; if (g) f.tsa = Buffer.from(content(eContent, g)).toString("latin1").replace(/[^\x20-\x7e]+/g, " ").trim(); }
    }
    if (miAlg !== (options.imprintAlgorithm ?? "sha256")) f.reasons.push("imprint_algorithm");
    else if (miDigest !== expectedSha256.toLowerCase()) f.reasons.push("imprint_mismatch");
    if (options.expectedNonceHex !== undefined && (f.nonce ?? "").replace(/^0+/, "") !== options.expectedNonceHex.replace(/^0+/, "")) f.reasons.push("nonce_mismatch");

    // certificates and signer info
    const certs: X509Certificate[] = [];
    const certIds: { serial: string; issuer: string }[] = [];
    let signerInfos: Node | undefined;
    for (const n of sd.slice(3)) {
      if (n.tag === 0xa0) for (const c of children(token, n)) { const der = Buffer.from(raw(token, c)); certs.push(new X509Certificate(der)); certIds.push(certIdentity(der)); }
      if (n.tag === 0x31) signerInfos = n;
    }
    const si = signerInfos ? children(token, signerInfos) : [];
    if (si.length !== 1) { f.reasons.push("signer_count"); return f; }
    const parts = children(token, si[0]!);
    const sid = parts[1]!;
    const digestAlg = HASH_BY_OID[oidOf(token, children(token, parts[2]!)[0]!)];
    const attrsNode = parts[3]!;
    if (attrsNode.tag !== 0xa0 || !digestAlg) { f.reasons.push("signed_attributes"); return f; }
    const sigAlgOid = oidOf(token, children(token, parts[4]!)[0]!);
    const signature = Buffer.from(content(token, parts[5]!));
    const sigHash = sigAlgOid in SIG_HASH ? (SIG_HASH[sigAlgOid] ?? digestAlg) : null;
    if (!sigHash) { f.reasons.push("signature_algorithm"); return f; }

    // signed attributes: contentType and messageDigest
    let attrDigest = "", attrType = "";
    for (const a of children(token, attrsNode)) {
      const [t, v] = children(token, a);
      const o = oidOf(token, t!);
      const val = children(token, v!)[0]!;
      if (o === OID.messageDigest) attrDigest = Buffer.from(content(token, val)).toString("hex");
      if (o === OID.contentType) attrType = oidOf(token, val);
    }
    if (attrType !== OID.tstInfo) f.reasons.push("content_type_attribute");
    if (attrDigest !== createHash(digestAlg).update(eContent).digest("hex")) f.reasons.push("message_digest");

    // the signer certificate: issuer and serial, or subject key identifier
    let signer: X509Certificate | undefined;
    if (sid.tag === 0x30) {
      const [iss, ser] = children(token, sid);
      const want = { issuer: Buffer.from(raw(token, iss!)).toString("hex"), serial: intHex(token, ser!) };
      const i = certIds.findIndex((c) => c.issuer === want.issuer && c.serial === want.serial);
      signer = i >= 0 ? certs[i] : undefined;
    } else if (sid.tag === 0x80) {
      const ski = Buffer.from(content(token, sid)).toString("hex");
      signer = certs.find((c) => (c as unknown as { subjectKeyIdentifier?: string }).subjectKeyIdentifier?.replace(/:/g, "").toLowerCase() === ski);
    }
    if (!signer) { f.reasons.push("signer_certificate_missing"); return f; }
    f.tsa = signer.subject.replace(/\n/g, ", ");

    // the signature is over the DER of the attributes with the SET tag
    const attrBytes = Buffer.from(raw(token, attrsNode)); attrBytes[0] = 0x31;
    if (!nodeVerify(sigHash, attrBytes, signer.publicKey, signature)) f.reasons.push("signature");

    // key usage and validity at the stamped time
    const at = Date.parse(f.gen_time);
    if (!(signer.keyUsage ?? []).includes(OID.timeStamping)) f.reasons.push("tsa_key_usage");
    if (at < Date.parse(signer.validFrom) || at > Date.parse(signer.validTo)) f.reasons.push("tsa_certificate_validity");

    // chain to a trusted root
    const pool = [...certs, ...(options.trustedCertificates ?? []).flatMap(pemToDer).map((d) => new X509Certificate(d))];
    const roots = (options.trustedCertificates ?? []).flatMap(pemToDer).map((d) => new X509Certificate(d));
    let trusted = false;
    if (roots.length > 0) {
      let cur: X509Certificate = signer;
      for (let depth = 0; depth < 6 && !trusted; depth++) {
        const root = roots.find((r) => cur.checkIssued(r) && cur.verify(r.publicKey));
        if (root) { trusted = at >= Date.parse(root.validFrom) && at <= Date.parse(root.validTo); break; }
        const up = pool.find((p) => p !== cur && cur.checkIssued(p) && cur.verify(p.publicKey));
        if (!up || up.raw.equals(cur.raw)) break;
        cur = up;
      }
      if (!trusted) f.reasons.push("untrusted_chain");
    }
    f.trusted = trusted && f.reasons.length === 0;
    f.valid = f.reasons.filter((r) => r !== "untrusted_chain").length === 0;
    if (f.valid) f.statement = `existed no later than ${f.gen_time} according to ${tsaName(f.tsa)}`;
    return f;
  } catch (e) {
    f.reasons.push(`malformed: ${(e as Error).message}`);
    f.valid = false;
    return f;
  }
}

function tsaName(subject: string | null): string {
  const cn = /CN=([^,]+)/.exec(subject ?? "");
  return cn ? cn[1]!.trim() : (subject ?? "unknown TSA");
}

// ---- the anchor ----

export type TsaPost = (url: string, query: Uint8Array) => Promise<Uint8Array>;

const httpPost: TsaPost = async (url, query) => {
  const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/timestamp-query" }, body: new Uint8Array(query), signal: AbortSignal.timeout(20_000) });
  if (!r.ok) throw new Error(`tsa: http ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
};

export interface Rfc3161Options {
  /** Default: FreeTSA, a free public service (best effort, no SLA, one request per second per IP). */
  url?: string;
  trustedCertificates?: string[];
  post?: TsaPost;
}

export const DEFAULT_TSA_URL = "https://freetsa.org/tsr";

/** Publishes a checkpoint by time-stamping its SHA-256. The receipt keeps the token for offline checking. */
export class Rfc3161Anchor implements AsyncAnchor {
  readonly id = "rfc3161";
  private readonly url: string;
  private readonly post: TsaPost;
  private readonly roots: string[];
  constructor(options: Rfc3161Options = {}) {
    this.url = options.url ?? DEFAULT_TSA_URL;
    this.post = options.post ?? httpPost;
    this.roots = options.trustedCertificates ?? [];
  }

  async publish(checkpoint: Checkpoint): Promise<AnchorReceipt> {
    const sha = sha256Hex(canonicalJson(checkpoint));
    const query = buildTimestampQuery(Buffer.from(sha, "hex"));
    const { status, token } = parseTimestampResponse(await this.post(this.url, query));
    if (!token) throw new Error(`tsa: request refused (status ${status})`);
    const finding = verifyTimestampToken(token, sha, { trustedCertificates: this.roots, expectedNonceHex: queryNonceHex(query) });
    if (!finding.valid) throw new Error(`tsa: token rejected: ${finding.reasons.join(",")}`);
    return {
      anchor_id: this.id, checkpoint, checkpoint_sha256: sha, reference: `rfc3161:${this.url}:${finding.serial}`, independent: true,
      proof: { type: "rfc3161", url: this.url, token: Buffer.from(token).toString("base64"), statement: finding.statement! },
    };
  }

  verify(receipt: AnchorReceipt): boolean {
    if (receipt.anchor_id !== this.id || receipt.proof?.type !== "rfc3161") return false;
    if (sha256Hex(canonicalJson(receipt.checkpoint)) !== receipt.checkpoint_sha256) return false;
    return verifyTimestampToken(Buffer.from(receipt.proof.token, "base64"), receipt.checkpoint_sha256, { trustedCertificates: this.roots }).valid;
  }
}
