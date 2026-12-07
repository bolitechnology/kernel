// SPDX-License-Identifier: MIT OR Apache-2.0
// What an anchor publishes and returns: a checkpoint of a log, the receipt for it, and the interface of an
// anchor that answers later. The verifier checks these without the service.

export interface Checkpoint {
  log_id: string;
  entries: number;
  head_hash: string | null;
  at: string;
}

export interface AnchorReceipt {
  anchor_id: string;
  checkpoint: Checkpoint;
  checkpoint_sha256: string;
  /** Where the checkpoint was published, in the backend's own terms. */
  reference: string;
  /** False when the anchor is not independent of the party that made the log. */
  independent: boolean;
  /** Backend evidence that an auditor can check without the backend: for rfc3161, the signed token. */
  proof?: AnchorProof;
}

export type AnchorProof = TimestampProof | SignatureProof;

/** A checkpoint signed by the log's checkpoint key: a second signature over the head of the chain, under its own scheme. */
export interface SignatureProof {
  type: "signature";
  /** A key of the bundle with purpose `checkpoint`. */
  key_id: string;
  signature_alg: string;
  /** Signature over the canonical form of the checkpoint. */
  signature: string;
  /** The only claim the signature supports. */
  statement: string;
}

export interface TimestampProof {
  type: "rfc3161";
  url: string;
  /** The timestamp token (a CMS ContentInfo, DER), base64. */
  token: string;
  /** The only claim the token supports. */
  statement: string;
}

/** An anchor that talks to something outside the process, so it answers later. */
export interface AsyncAnchor {
  readonly id: string;
  publish(checkpoint: Checkpoint): Promise<AnchorReceipt>;
  verify(receipt: AnchorReceipt): boolean;
}
