# Compute-unit breakdown of WOTS+ verification (estimates, not measurements)

Measured on devnet (before the xor change below): 396,766 to 449,578 CU per spend. Everything else here is an estimate from the code and the published syscall cost model; re-measure on devnet before relying on it.

## Hash count
Hashing uses the sol_sha256 syscall (solana_program::hash::hashv), not pure Rust. RFC 8391 makes each chain step 3 hashes: two PRF calls (key and bitmask, 96 bytes each) and F (96 bytes). Steps per chain = 15 - digit.
- Worst case (message digest all-zero nibbles, checksum 0x3C0 -> digits 3,12,0): 960 + 30 = 990 steps = 2,970 hashes.
- Average digest (mean digit 7.5): about 67*7.5 = 500 steps = about 1,500 hashes.
- Public-key compression: 66 rand_hash calls (3 PRF + 1 H each, 4 hashes) = 264 hashes, plus one SHA-256 of the message.
Total about 1,800 (typical) to 3,250 (worst) syscalls.

## Estimate
Per hash: syscall base about 85 CU plus about 16 CU per 32-byte slice (3 slices) = about 133 CU. About 1,800 hashes * 133 = about 240k CU in syscalls. The remaining 150k to 200k is VM instructions in the step loop: byte-wise 32-iteration xor (about 200 CU per step, no SIMD on SBF), address set, copies of 32-byte arrays, hashv slice setup (about 6 per step).

## Why not 34.8k
A Winternitz vault (unverified figure) chains plain H(x) with no per-step key or bitmask: 1 hash per step, and typically fewer chains or a different parameter set. RFC 8391 WOTS+ is more conservative: per-step key and bitmask derived from the public seed and address (3x hashes), multi-collision resistance without relying on a random-oracle chain, interop with the XMSS reference vectors, plus the L-tree compression. Roughly 3x hashes per step explains most of the gap; the rest is the bigger parameter set. Changing the scheme is a separate reviewed decision.

## Optimisation applied
xor() now works on four u64 words instead of 32 bytes. Output is bit-identical; all tests pass. Estimated saving 60k to 100k CU (estimate; confirm on devnet). Not possible without changing the scheme: skipping PRF calls (they depend on chain, step and seed only, but they differ per chain/step, so nothing repeats), batching syscalls (hashv already takes multiple slices).
