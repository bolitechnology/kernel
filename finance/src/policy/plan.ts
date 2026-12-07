// SPDX-License-Identifier: MIT OR Apache-2.0
// The typed payment request and the transaction plan built for it. Shared by the clear-signing decoders
// and by whatever decides on a request.

/** What a transaction would do, as built by the platform for one chain. The simulator reads it. */
import type { QuorumSignature } from "../../../src/signer/quorum/policy.ts";
export interface TxPlan {
  from: string;
  transfers: { asset: string; amount: bigint; to: string }[];
  approvals?: { asset: string; spender: string; amount: bigint }[];
  /** For an EVM transaction: the raw call the platform built. A calldata reader decodes it instead of trusting the lists above. */
  evm?: { from: string; to: string; data: string; /** Native value sent with the call, in wei. */ value?: bigint; /** EIP-155 chain id. When set, the receipt carries the ERC-7730 reading of the call. */ chainId?: number };
  /** For a spend from a Solana one-time-key vault (src/chains/solana-pq-vault.ts): the program, the fee payer, the key the vault must hold now and the key that follows it (both base64, 64 bytes). `from` is the vault. */
  solanaVault?: { programId: string; payer: string; key: string; nextKey: string };
  /** For a bank payment: the ISO 20022 pain.001 document the firm's payment system produced. The reader (pain001.ts) decodes it instead of trusting the lists above. */
  pain001?: string;
}

export interface PaymentRequest {
  requestId: string;
  agentId: string;
  asset: string;
  /** Whole base units. */
  amount: bigint;
  recipient: string;
  purpose?: string;
  /** ISO 8601 UTC. */
  at: string;
  /** True when the instruction was shaped by content the agent read from outside (a web page, an email, a memo). */
  untrusted?: boolean;
  /** The transaction the platform built for this request; required when the firewall has a simulator. */
  plan?: TxPlan;
  /** A one-time or stateful key the request will be signed with. The firewall's authority gate must find an index for exactly this request. */
  authority?: { keyId: string; requestSha256: string };
  /** Signatures of the terms' quorum signers over this request (quorum-gate.ts). Needed when the terms carry a quorum policy. */
  quorum?: QuorumSignature;
}
