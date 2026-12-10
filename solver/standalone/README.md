# Bitcoin one-time vault

A Bitcoin vault whose spend is authorised by hash-based one-time secrets, on the consensus and relay rules Bitcoin
has today: an ordinary P2WSH output, a standard transaction, no soft fork.

This repository is a complete, independent implementation in Rust: the locking script, key generation, the spend
search on CPU and on GPU (OpenCL), the witness builder, known-answer vectors, and tests that have Bitcoin Core
accept and mine the spend on regtest. It needs Bitcoin Core and Rust, nothing else.

**Status:** test mode on regtest; not yet independently audited. Licence: MIT or Apache-2.0, at your option.

## What the construction does

The lock is the SegWit construction of the paper *Practical Quantum Safe Bitcoin* by Espresso Systems (see
[Prior art and attribution](#prior-art-and-attribution)).

- **The vault** is a P2WSH output. Its witness script commits to `N` one-time secret scalars by their HASH160
  commitments, and to the owner's ordinary public key.
- **The spend** reveals `h` of those secrets. The script contains `h` `OP_CODESEPARATOR`s, so the spending
  transaction has `h + 1` different BIP143 signature hashes. At each position the script runs four `OP_CHECKSIG`
  checks that tie two consecutive signature hashes to one revealed secret, and one `OP_SIZE` check that forces a
  signature to be unusually short. Together they hold only if the difference of the two hashes falls in a narrow
  window around the revealed secret.
- **So the transaction has to fit the secrets.** The owner, who knows all `N` secrets, searches nonces (here
  `nSequence` and `nLockTime`) until every position lands in a window of some secret: about 2^32 to 2^43 hash
  trials. Anyone who sees the spend knows only the `h` revealed secrets and must make a different transaction land in
  the windows of exactly those: 2^80 to 2^91 hash trials. That gap is the security level. It rests on SHA-256 and
  RIPEMD-160, not on the hardness of the elliptic-curve discrete logarithm.
- **One vault, one spend.** Every spend reveals secrets, so a vault is funded once and spent once. Larger amounts are
  split across vaults.

The script also requires a signature by the owner's ordinary ECDSA key, so against today's attackers the vault is
never weaker than a normal output. [docs/CONSTRUCTION.md](docs/CONSTRUCTION.md) gives the script, the witness layout
and the search precisely.

## Security levels

| Level | Forgery work | Layout | Owner's expected search | Value cap per vault |
|---|---|---|---|---|
| `segwit-80` | 2^80.09 | h=9, N=79 | 2^31.8 trials | test level: no value |
| `segwit-88` | 2^88.09 | h=9, N=79 | 2^39.8 trials | 3,000 BTC |
| `segwit-91` | 2^91.42 | h=8, N=110 | 2^42.6 trials | 30,000 BTC |

What the numbers mean:

- **Forgery bits apply while a spend is in flight.** Before the spend, the chain shows only hash commitments. Once the
  spend is broadcast, an attacker has until it confirms to find another transaction that the revealed secrets
  authorise. The level is the expected number of hash trials that takes.
- **The bound is classical.** It prices a search on classical hardware. A quantum search of the same space needs
  fewer steps; the levels are stated as classical figures throughout.
- **Value caps follow the paper's economics** (its Section 8.3): a forgery is priced by the mining reward the same
  hash work would earn, about 33,000 BTC at 91 bits and 3,300 BTC at 88 bits. The paper advises at most about
  30,000 BTC per address at 91 bits; the 3,000 BTC cap at 88 bits rounds its figure down. The paper calls this an
  estimate of scale. The caps are data: [`levels.json`](levels.json).
- **80 bits is the test level.** It solves in about a minute on a desktop CPU, which makes it the level for
  development and for reproducing the result below.

Levels `debug-56`, `debug-64` and `debug-72` are the same lock with a longer first signature. They solve in
milliseconds to seconds and exist for tests.

## Reproduce on regtest

You need [Bitcoin Core](https://bitcoincore.org/en/download/) (tested with v32.1) and a Rust toolchain.

```sh
git clone https://github.com/bolitechnology/bitcoin-vault
cd bitcoin-vault
cargo test --release --locked                       # unit, property, paper-table and vector tests

# One vault, one 80-bit spend, judged by Bitcoin Core (about a minute of CPU search, sometimes several):
BITCOIN_BIN=/path/to/bitcoin-32.1/bin scripts/regtest-demo.sh
```

The script starts a throwaway regtest node with `-acceptnonstdtxn=0`, generates the vault's keys, funds the vault,
solves the spend, shows that `testmempoolaccept` allows it and refuses a copy with a changed output, then broadcasts
and mines it:

```
node:     Bitcoin Core daemon version v32.1.0 bitcoind, regtest, -acceptnonstdtxn=0
level:    segwit-80
vault:    bcrt1q...
script:   1985 bytes, 201 counted operations
funding:  <txid>:0 (1000000 sats)
solved:   <n> trials in <ms> ms
accepted: testmempoolaccept allowed
tamper:   output value changed: rejected (mempool-script-verify-flag-failed (...))
mined:    <txid>
size:     3994 bytes, vsize 1060, weight 4240
```

`LEVEL=debug-64 scripts/regtest-demo.sh` runs the same flow in under a second.

The same flow as a test, with three negative cases (payment reduced by one satoshi, one changed byte in a witness
public key, a changed `nLockTime`):

```sh
BOLI_BITCOIN_DIR=/path/to/bitcoin-32.1/bin cargo test --release --locked --test regtest -- --nocapture
```

Step by step, with the command line:

```sh
cargo build --release --locked
target/release/boli-solver keygen  --level segwit-80 --out keys.json     # secret until the vault is spent
target/release/boli-solver address --keys keys.json                      # witness script and P2WSH scriptPubKey
# fund the scriptPubKey, then describe the spend:
#   request.json = {"inputs":[{"txid":"..","vout":0,"value_sats":1000000}],
#                   "outputs":[{"script_pub_key":"0014..","value_sats":997000}],
#                   "fee_sats":3000,"bit_level":"segwit-80"}
target/release/boli-solver solve --keys keys.json --request request.json --threads 16
# prints {"ok":true,"tx_hex":"...","trials":...,"solver_ms":...}; broadcast tx_hex with bitcoin-cli sendrawtransaction
```

### GPU (88 and 91 bits)

The GPU backend needs an OpenCL runtime (the GPU vendor's driver provides one).

```sh
cargo build --release --locked --features gpu
target/release/boli-solver devices                                        # OpenCL GPUs found
cargo test --release --locked --features gpu --test gpu                   # GPU kernel against the CPU path
target/release/boli-solver rate --level segwit-88 --trials 8589934592 --gpu
LEVEL=segwit-88 GPU=1 BITCOIN_BIN=/path/to/bitcoin-32.1/bin scripts/regtest-demo.sh
LEVEL=segwit-91 GPU=1 BITCOIN_BIN=/path/to/bitcoin-32.1/bin scripts/regtest-demo.sh
```

## Results

Measured on one desktop (Intel Core i7-14700F, NVIDIA RTX 5070 Ti), Bitcoin Core v32.1.0. Method, raw data and every
run are in [docs/BENCHMARK.md](docs/BENCHMARK.md).

| Level | Backend | Search rate | Expected search | Measured spend | Network |
|---|---|---|---|---|---|
| `segwit-80` | CPU, 16 threads | 58 M trials/s | about 64 s | mined; five-run mean 82.5 s at 8 threads | regtest |
| `segwit-88` | GPU | 1.92e9 trials/s | about 8 min | mined; one run, 649 s (1.18e12 trials) | regtest |
| `segwit-91` | GPU | 2.37e9 trials/s | about 48 min | mined; one run, 187 s, an early draw at 6% of the expected trials | regtest |
| `segwit-80` | CPU, 24 threads | | | mined; one run, 339 s (1.32e10 trials); tx [18ebe12f...e198](https://mempool.space/testnet4/tx/18ebe12fae0f345ae898efda4c5e69d25508fd37cb6a6703567b9d27fe15e198), block 165802 | testnet4 |
| `segwit-88` | GPU (Windows OpenCL driver) | | | mined; one run, 3.3 s (2.70e9 trials, a very early draw, far below the 1.18e12 expected); tx [d5e18bd0...b9fb5](https://mempool.space/testnet4/tx/d5e18bd09285791c9f499c48570f5db1279a5fc76fe502788bfcf302820b9fb5), block 165802 | testnet4 |

Every mined spend was first allowed by `testmempoolaccept`, and its three changed variants were refused.

The two testnet4 spends were each allowed by `testmempoolaccept`; for them the script tried one changed variant (the output value), which was refused ("Signature must be zero for failed CHECK(MULTI)SIG operation"). Both are public on testnet4 with test funds only. The solve times are single runs and the 88-bit one was a lucky draw, so do not read them as typical.

## Transaction size and standardness

One vault input, one P2WPKH output:

| Level | Witness script | Witness items | Transaction | vsize | Weight |
|---|---|---|---|---|---|
| `segwit-80`, `segwit-88` | 1,985 bytes, 201 counted operations | 50 + script | 3,991 to 3,996 bytes | 1,060 or 1,061 vB | 4,237 to 4,242 WU |
| `segwit-91` | 2,629 bytes | 45 + script | 4,444 bytes | 1,173 vB | 4,690 WU |

The size moves by a few bytes with the lengths of the DER signatures in a given spend; the 91-bit row is one spend.

The spend is a standard transaction under Bitcoin Core's default policy: the witness script is under the 3,600-byte
P2WSH limit, there are fewer than 100 witness stack items, each at most 80 bytes, and the script stays within the
201-operation limit. Bitcoin Core v32.1 accepts it to the mempool with `-acceptnonstdtxn=0` and mines it. At
1,060 vB the spend costs about as much as seven to eight ordinary single-signature payments.

## Prior art and attribution

The construction implemented here is the work of Espresso Systems:

> *Practical Quantum Safe Bitcoin. Introspection Signatures: Hash-Based One-Time Signatures for Bitcoin Script*. Espresso Systems, December 2026.
> Repository: https://github.com/EspressoSystems/PQSB. Paper:
> [`Paper/introspection-pqsb.pdf`](https://github.com/EspressoSystems/PQSB/blob/main/Paper/introspection-pqsb.pdf).

The paper introduces the introspection signature, a one-time hash-based signature that a Bitcoin script checks through
a puzzle on the transaction's own signature hashes, and builds two instances of it: one for legacy Script and
the SegWit construction (PQSB-segwit), whose spends fit the standard P2WSH relay limits. This repository implements
the SegWit construction: the distance predicate (the paper's Section 5.2), the lock (Section 6), and the
parameters and layout figures (Sections 6.3, 8 and Appendix C). The design, the security analysis and the levels are
the paper's.

The paper credits the earlier work it builds on: Binohash and QSB, which showed that existing Script instructions
are enough to make a spend depend on a relation between the transaction digest and authenticated data, and PQB,
which reduces QSB's signing cost and script size.

This repository is an independent implementation written from the text of the paper, from BIP143 and BIP66, and from
Bitcoin Core's documentation. It is not derived from the code in the paper's repository, which carries no
licence file; none of that code was read or used. The script layout, stack depths, parameters and trial structure
were derived from the paper, and tests compare them with the figures the paper publishes: script sizes, operation
counts, stack-depth formulas, Table 1's forgery targets and expected trial counts. [`NOTICE`](NOTICE) records
exactly what was and was not consulted.

What this implementation adds: a second, independently written code base for the construction under a permissive
licence; a CPU search path with each optimisation measured separately; an OpenCL kernel checked trial for trial
against the CPU path; known-answer vectors another implementation can reproduce; and a one-command regtest run.

Elliptic-curve and hash operations are calls into vetted crates (`secp256k1`, `sha2`, `ripemd`). The OpenCL kernel's
SHA-256 compression is written from FIPS 180-4 and every hit it reports is repeated on the CPU.

## Layout

| Path | What |
|---|---|
| `src/script.rs`, `src/keys.rs`, `src/params.rs` | the lock, the vault's keys, the levels |
| `src/sighash.rs`, `src/predicate.rs`, `src/search.rs` | BIP143 digests with midstate reuse, the distance predicate, the CPU search |
| `src/gpu.rs`, `src/gpu_kernel.cl` | the OpenCL backend (feature `gpu`) |
| `src/witness.rs` | the witness, with an independent check of every ECDSA relation before it is returned |
| `src/main.rs` | the `boli-solver` command line |
| `tests/` | paper-table and property tests, GPU-against-CPU tests, known-answer vectors, Bitcoin Core regtest |
| `vectors/lock.json` | known-answer vectors: scripts for every level, full spends at the test levels |
| `scripts/regtest-demo.sh` | one vault and one spend on regtest |
| `bench/`, `docs/BENCHMARK.md` | benchmark scripts, raw results, the write-up |
| `docs/CONSTRUCTION.md` | the script, witness and search as implemented |
| `levels.json` | value caps per level |

## Security

Report vulnerabilities privately to **security@boli.technology**, or through GitHub's private vulnerability
reporting on this repository (Security tab, "Report a vulnerability"). See [SECURITY.md](SECURITY.md).

## Licence

Copyright 2026 Boli and contributors. Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or
the [MIT license](LICENSE-MIT), at your option. Contributions are accepted under the same terms; see
[CONTRIBUTING.md](CONTRIBUTING.md).
