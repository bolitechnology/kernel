// SPDX-License-Identifier: MIT OR Apache-2.0
// X.509 chain checking with node:crypto: validity at a given time, each certificate signed by the next,
// issuers marked as CAs, and the last certificate either a trusted root or signed by one. No revocation check
// (statuses are not fetched), which the evidence limits say.

import { X509Certificate } from "node:crypto";
import { certExtensions, children, expect, readDer, UNIVERSAL } from "./der.ts";
import { AttestationError } from "./evidence.ts";

export function certOf(der: Uint8Array): X509Certificate {
  try { return new X509Certificate(Buffer.from(der)); } catch { throw new AttestationError("certificate_unreadable"); }
}

function isCa(cert: X509Certificate): boolean {
  const ext = certExtensions(cert.raw).get("2.5.29.19");
  if (!ext) return false;
  const seq = expect(readDer(ext.value).el, 0, UNIVERSAL.SEQUENCE, "basicConstraints");
  const first = children(seq)[0];
  return first?.tag === UNIVERSAL.BOOLEAN && first.body[0] !== 0;
}

/** `chain` is leaf first. Throws AttestationError("chain_*") when it does not hold. Returns the root that anchored it. */
export function verifyChain(chain: Uint8Array[], rootsPem: string[], now: Date): X509Certificate {
  if (chain.length === 0) throw new AttestationError("chain_empty");
  const certs = chain.map(certOf);
  const roots = rootsPem.map((p) => new X509Certificate(p));
  const at = now.getTime();
  for (const [i, c] of certs.entries()) {
    if (at < Date.parse(c.validFrom) || at > Date.parse(c.validTo)) throw new AttestationError("chain_not_valid_at_time", `certificate ${i}`);
    if (i > 0 && !isCa(c)) throw new AttestationError("chain_issuer_not_ca", `certificate ${i}`);
  }
  for (let i = 0; i + 1 < certs.length; i++) {
    const issuer = certs[i + 1]!;
    if (!certs[i]!.checkIssued(issuer) || !certs[i]!.verify(issuer.publicKey)) throw new AttestationError("chain_signature", `certificate ${i}`);
  }
  const last = certs[certs.length - 1]!;
  const anchor = roots.find((r) => r.raw.equals(last.raw)) ?? roots.find((r) => last.checkIssued(r) && last.verify(r.publicKey));
  if (!anchor) throw new AttestationError("chain_untrusted_root");
  if (at < Date.parse(anchor.validFrom) || at > Date.parse(anchor.validTo)) throw new AttestationError("chain_not_valid_at_time", "root");
  return anchor;
}
