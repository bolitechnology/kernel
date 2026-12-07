# boli-solver

An independent solver for the P2WSH (SegWit v0) introspection-signature lock described in the published PQSB paper. Clean-room: see `NOTICE`.

Experimental, unaudited, regtest and test mode only. The 80-bit level is an in-flight forgery bound against a classical attacker, not quantum safety and not a vault for value.

## What it does

The lock is a Bitcoin script that checks 4h ECDSA relations on signature hashes of the spending transaction, with `h` positions drawing from `N` committed scalars. A spend is valid only if the transaction's signature hashes fall in narrow windows around the committed scalars (the "distance predicate", paper Section 5.2). The signer finds such a transaction by trying nonces (here nSequence and nLockTime, as in the paper's measured runs), then builds the witness with ordinary curve arithmetic. The solver also holds the one-time scalars and the owner's ordinary ECDSA key, so it is the customer-side signer's component, never run by Boli's servers.

| Level | Forgery target | Layout | Expected nonce trials |
|---|---|---|---|
| `debug-56`, `debug-64`, `debug-72` | 56, 64, 72 | h=9, N=79, c=4, longer first signature | about 2^7.8, 2^15.8, 2^23.8 |
| `segwit-80` | 80.09 | h=9, N=79, c=4, D = 56 then 8 x 59 | about 2^31.8 |
| `segwit-88` | 88.09 | same, D = 55 then 8 x 59 | about 2^39.8 |
| `segwit-91` | 91.42 | h=8, N=110, c=4, D = 54 then 7 x 59 | about 2^42.6 |

The debug levels are the same lock with a longer first signature, each byte adding 8 bits. They exist for tests and for timing distributions. They carry no security value.

## Command line

```
boli-solver keygen  --level segwit-80 --out keys.json [--seed N]     # secret file: one-time scalars + ordinary key
boli-solver address --keys keys.json                                  # witness script, scriptPubKey (P2WSH), size, op count
boli-solver solve   --keys keys.json --request req.json [--threads N] [--seed N]
boli-solver info    --level segwit-80
boli-solver rate    --level segwit-80 --trials 16777216 --threads 1 [--no-midstate] [--no-sorted] [--eager]
boli-solver distribution --level debug-64 --runs 100 --threads 1 --seed 1
```

`solve` reads a request `{inputs:[{txid,vout,value_sats}], outputs:[{script_pub_key,value_sats}], fee_sats, bit_level}` (exactly one input: the lock guards one input), prints one JSON object on stdout (`ok`, `witness.stack`, `bit_level`, `solver_ms`, `trials`, `tx{version,sequence,locktime}`, `tx_hex`) and progress lines `{"progress":{trials,elapsed_ms,rate}}` on stderr. A line `cancel` on stdin stops it. The spend must be built with the returned `tx` fields: the signature hashes commit to them.

## Library

`boli_solver::search::{Job, Options, Template, solve}`: `solve(&job, &options, &cancel_flag, &progress_callback) -> Result<Solved, SolveError>`.

## Tests

`cargo test --release` runs unit, property and paper-table checks. `BOLI_BITCOIN_WSL=/path/in/wsl/bitcoind` (or `BOLI_BITCOIN_DIR`) additionally runs the consensus tests against Bitcoin Core regtest. `tests/vectors.rs` checks the known-answer vectors in `vectors/lock.json`.

## Prior art and attribution

The construction is the work of Espresso Systems: *Practical Quantum Safe Bitcoin. Introspection Signatures: Hash-Based One-Time Signatures for Bitcoin Script*, Espresso Systems, December 2026, at https://github.com/EspressoSystems/PQSB (`Paper/introspection-pqsb.pdf`). The paper introduces the introspection signature, a one-time hash-based signature that a Bitcoin script checks through a puzzle on the transaction's own signature hashes, and builds a legacy-Script instance and the SegWit instance implemented here. It credits the earlier work it builds on: Binohash, QSB and PQB.

This solver is an independent implementation written from the text of the paper, BIP143, BIP66 and Bitcoin Core's documentation. It is not derived from the code in the paper's repository, which carries no licence file; none of that code was read or used. `NOTICE` records what was consulted.

## Stand-alone repository

This crate is also published on its own at https://github.com/bolitechnology/bitcoin-vault. `node tools/make-bitcoin-vault.ts <out-dir>` (from the repository root) writes that tree from this directory and from `standalone/`, which holds its README, documents and scripts.
