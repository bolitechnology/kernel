// SPDX-License-Identifier: MIT OR Apache-2.0
// Chain adapter seam. The gate decides and the receipt proves; an adapter carries an approved, signed receipt to a rail.
// This file defines the interface and a no-op test adapter only. It makes no network call.
//
// Where real bindings plug in (none are implemented here):
//   Bitcoin: an adapter that turns the receipt into a PSBT or an OP_RETURN commitment to receipt body_sha256 and broadcasts it.
//   EVM:     an adapter that submits the receipt hash to an anchoring contract, or builds the transfer the signing_request describes.
//   Solana:  an adapter that builds the instruction for the vault (see src/chains/solana-pq-vault.ts) and sends it.
// Each adapter MUST verify the receipt offline (verifyReceiptOffline) before it submits, MUST be idempotent on receipt id,
// and MUST NOT sign anything: signing stays with the signer.

import { sha256Hex } from "../../../common/canonical.ts";
import type { EvidenceReceipt } from "../../../src/verifier/index.ts";

/** A reference to the submission on the rail: a transaction id, a message id or similar. */
export type TxRef = string;
export type SignedReceipt = EvidenceReceipt;

export interface ChainAdapter {
  readonly id: string;
  /** Submits a signed receipt. Must return the same TxRef when called again with the same receipt id. */
  submit(receipt: SignedReceipt): Promise<TxRef>;
}

/** Test adapter: records what it was given and returns a deterministic reference. Sends nothing anywhere. */
export class NoopChainAdapter implements ChainAdapter {
  readonly id = "noop";
  readonly submitted: SignedReceipt[] = [];
  private readonly refs = new Map<string, TxRef>();
  async submit(receipt: SignedReceipt): Promise<TxRef> {
    const known = this.refs.get(receipt.id);
    if (known) return known;
    const ref = "noop:" + sha256Hex(receipt.id + "|" + receipt.body_sha256).slice(0, 16);
    this.refs.set(receipt.id, ref);
    this.submitted.push(receipt);
    return ref;
  }
}
