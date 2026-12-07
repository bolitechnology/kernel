// SPDX-License-Identifier: MIT OR Apache-2.0
// The test networks Boli can read and simulate against. Each entry names the chain id the node
// must report, the native symbol, a public RPC address (a suggestion: no node is used unless the
// operator chooses it, because a node sees every transaction it is asked about) and the USDC
// test token from the issuer's own documentation (developers.circle.com, read 6 Dec 2026).

export type ChainKey = "sepolia" | "base-sepolia" | "arbitrum-sepolia" | "optimism-sepolia" | "solana-devnet";

export interface EvmChain { kind: "evm"; key: ChainKey; name: string; chainId: number; nativeSymbol: string; publicRpc: string; usdc: string }
export interface SolanaChain { kind: "solana"; key: ChainKey; name: string; nativeSymbol: string; publicRpc: string; usdcMint: string }
export type Chain = EvmChain | SolanaChain;

export const CHAINS: Record<ChainKey, Chain> = {
  "sepolia": { kind: "evm", key: "sepolia", name: "Ethereum Sepolia", chainId: 11155111, nativeSymbol: "ETH", publicRpc: "https://ethereum-sepolia-rpc.publicnode.com", usdc: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238" },
  "base-sepolia": { kind: "evm", key: "base-sepolia", name: "Base Sepolia", chainId: 84532, nativeSymbol: "ETH", publicRpc: "https://sepolia.base.org", usdc: "0x036CbD53842c5426634e7929541eC2318f3dCF7e" },
  "arbitrum-sepolia": { kind: "evm", key: "arbitrum-sepolia", name: "Arbitrum Sepolia", chainId: 421614, nativeSymbol: "ETH", publicRpc: "https://sepolia-rollup.arbitrum.io/rpc", usdc: "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d" },
  "optimism-sepolia": { kind: "evm", key: "optimism-sepolia", name: "OP Sepolia", chainId: 11155420, nativeSymbol: "ETH", publicRpc: "https://sepolia.optimism.io", usdc: "0x5fd84259d66Cd46123540766Be93DFE6D43130D7" },
  "solana-devnet": { kind: "solana", key: "solana-devnet", name: "Solana Devnet", nativeSymbol: "SOL", publicRpc: "https://api.devnet.solana.com", usdcMint: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU" },
};

export const EVM_CHAINS = Object.values(CHAINS).filter((c): c is EvmChain => c.kind === "evm");

/** The node for a chain: `BOLI_RPC_<KEY>` (key upper-cased, dashes to underscores), or null. The public address is used only when `usePublic` is set. */
export function rpcFor(chain: Chain, env: Record<string, string | undefined> = process.env, usePublic = false): string | null {
  const v = env[`BOLI_RPC_${chain.key.toUpperCase().replace(/-/g, "_")}`];
  if (v) return v;
  return usePublic ? chain.publicRpc : null;
}
