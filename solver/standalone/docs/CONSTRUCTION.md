# The construction as implemented

This page describes what the code in this repository builds and checks. The design is the PQSB paper's; section
numbers below refer to it. Where this page and the code differ, the code and its tests decide.

## Parameters

| Level | h | N | c | mu | D per position | Forgery target | Expected trials |
|---|---|---|---|---|---|---|---|
| `segwit-80` | 9 | 79 | 4 | 120 | 56, then 8 x 59 | 2^80.09 | 2^31.79 |
| `segwit-88` | 9 | 79 | 4 | 120 | 55, then 8 x 59 | 2^88.09 | 2^39.79 |
| `segwit-91` | 8 | 110 | 4 | 24 | 54, then 7 x 59 | 2^91.42 | 2^42.64 |

- `h`: positions, one revealed secret each.
- `N`: one-time secret scalars committed in the script (the pool).
- `c`: pinned positions, the first `c`.
- `mu`: the largest number of orders in which the script would accept the same revealed set; candidates with more
  are skipped by the search (Section 6.2).
- `D`: the exact byte length the short signature at a position must have. One byte less at the first position is
  8 bits more work for everyone, owner and attacker alike.

`debug-56`, `debug-64` and `debug-72` use the 79-commitment layout with a first `D` of 59, 58 and 57.

`src/params.rs` computes the forgery target and expected trial count from the paper's formulas (Section 6.3);
`tests/core.rs` compares them with the paper's Table 1.

## Keys

`src/keys.rs`. A vault has `N` secret scalars `s_j` and one ordinary secp256k1 key.

- The ECDSA `r` value is fixed for the whole construction: the x-coordinate of `kappa * G` with `kappa = 1/2 mod q`,
  which is 166 bits long and so encodes in 21 bytes (Section 5.2.4).
- The opening of secret `j` is the DER signature `(r, s_j)` followed by the `SIGHASH_ALL` byte. Its commitment is
  `HASH160(opening)`.
- The scalars are sampled so that the acceptance windows around all `+s_j` and `-s_j` are pairwise disjoint
  (Section 5.2.1): the interval `(0, q/2)` is cut into `N` slots, each scalar is uniform in its slot, and the slot
  order is shuffled.

The key file (`boli-solver keygen`) holds the scalars and the ordinary secret key. It is secret until the vault is
spent and is of no use afterwards.

## The locking script

`src/script.rs`. A P2WSH witness script, in this order:

1. `N` pushes of 20-byte commitments (the pool).
2. For each position, selection code: the witness gives an index into the pool; the script rolls that commitment out
   and checks `HASH160(opening)` against it. At the first `c` positions the witness also gives a tag, the SHA-256 of
   another secret's opening; the script rolls a second commitment out of the pool, at a depth tied to the first, and
   checks `RIPEMD160(tag)` against it. A pin uses up a commitment without revealing its secret (Sections 6.1, 6.2).
3. Drops of the unused commitments.
4. For each position, the signature block:

   ```
   OP_OVER OP_3 OP_PICK OP_CHECKSIGVERIFY
   OP_3 OP_PICK OP_SIZE <D> OP_EQUALVERIFY
   OP_OVER OP_CHECKSIGVERIFY
   OP_CODESEPARATOR
   OP_CHECKSIGVERIFY OP_CHECKSIGVERIFY
   ```

   Two checks run before the separator and two after it, so they see consecutive BIP143 script codes and therefore
   consecutive signature hashes `z_(l-1)` and `z_l`.
5. `<ordinary public key> OP_CHECKSIG`.

The stack depths in the selection code are not constants copied from the paper: a small stack model derives them, and
a test compares them with the formulas of the paper's Appendix C. For N=79 the script is 1,985 bytes with 201 counted
operations, the consensus limit; for N=110 it is 2,629 bytes.

## What a position checks

Per position the witness supplies a short signature `T = (r, t)`, the opening `Sigma = (r, s)`, and two public keys
`A` and `B`. The four checks are ECDSA verifications of `T` and `Sigma` under `A` and `B` against `z_(l-1)` and
`z_l`. With `r` fixed they can all hold only when

```
t = distance(±s, d_l)      where d_l = 2 (z_l - z_(l-1)) mod q
```

and the `OP_SIZE` check holds only when the DER encoding of `t` has exactly the length the position's `D` implies.
That is the distance predicate (Section 5.2): the challenge `d_l`, which is a function of the transaction, must lie in
a narrow window next to `+s` or `-s` for one of the committed secrets. Given a transaction that satisfies it, `A` and
`B` follow by ordinary curve arithmetic (`src/witness.rs`), and the witness builder verifies all `4h` relations with
an independent ECDSA check before returning.

## Witness

Bottom to top: the ordinary signature; then positions `h` down to 1, each `[tag] T A Sigma B index` (the tag only at
pinned positions); then the witness script. That is `5h + c + 1` items before the script: 50 for h=9, 45 for h=8.
Every item is at most 80 bytes.

## The search

`src/search.rs`, `src/predicate.rs`, `src/sighash.rs`.

- A trial is one `(nSequence, nLockTime)` pair. `nLockTime` runs over `500,000,000 + [0, 2^30)`, time-based values
  long in the past; `nSequence` over `0x80000000 + [0, 2^31)`, which disables relative lock time (BIP68). The
  transaction is final for every nonce. The spend must be broadcast with the nonce the search returns: the signature
  hashes commit to it.
- Per trial the search computes only `z_0` and `z_1` and tests position 1, the narrowest window (about 2^-24.7 per
  trial at the 80-bit layout), by binary search in the sorted table of the `2N` values `±s_j`. SHA-256 midstates are
  reused, so a trial costs four compressions.
- A position-1 hit triggers the full check: all `h + 1` digests, a distinct secret per position, the pool rule, and
  the arrangement count against `mu`.
- The GPU backend (`src/gpu.rs`, `src/gpu_kernel.cl`) runs the per-trial part on the device with a slightly wide test
  on the top 64 bits. It never misses a hit, and every trial it reports is repeated exactly on the CPU. For one seed
  the GPU search and the one-thread CPU search find the same nonce.

## Vectors

`vectors/lock.json`, checked by `tests/vectors.rs`. For keys generated from seed 1 at every level: the layout, the
witness script's length, counted operations, SHA-256 and scriptPubKey. At `debug-56` and `debug-64`, for the fixed
spend template in the file and the one-thread search from walk seed 1: the nonce found, the trial count, the witness
item count, and the length and SHA-256 of the serialized transaction. An implementation that reproduces the file
builds the same lock and the same spend, byte for byte.

## Limits Bitcoin Core applies

| Rule | Limit | This lock |
|---|---|---|
| Counted operations per script (consensus) | 201 | 201 at N=79 |
| P2WSH witness script size (policy) | 3,600 bytes | 1,985 or 2,629 |
| P2WSH witness stack items (policy) | 100 | 50 or 45 |
| P2WSH witness stack item size (policy) | 80 bytes | at most 80 |
| Transaction weight (policy) | 400,000 WU | about 4,240 or 4,690 |
| Strict DER signatures (BIP66), null-fail | required | met: every check in the script succeeds |
