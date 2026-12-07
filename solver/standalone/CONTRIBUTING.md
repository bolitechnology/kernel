# Contributing

## The rule

Bitcoin Core decides. A change to the script, the witness or the search is correct when the tests pass and
Bitcoin Core on regtest still accepts and mines the spend and still refuses the changed variants.

1. If the change alters the lock or the spend, regenerate `vectors/lock.json`
   (`BOLI_WRITE_VECTORS=1 cargo test --release --test vectors`) and say why in the pull request.
2. Update `docs/CONSTRUCTION.md` if the behaviour it describes changes.
3. A performance change comes with before and after rates from `boli-solver rate` on named hardware.

## Checks to run

```sh
cargo test --release --locked                                          # unit, property, paper-table, vectors
BOLI_BITCOIN_DIR=/path/to/bitcoin/bin cargo test --release --locked --test regtest -- --nocapture
cargo test --release --locked --features gpu --test gpu                # if you touched the GPU backend
```

## What fits here

The crate is small on purpose. Elliptic-curve and hash operations are calls into vetted crates; the one exception
is the SHA-256 compression in the OpenCL kernel, which is covered by tests against the CPU path. New dependencies
need a reason and a licence compatible with both MIT and Apache-2.0.

Work on the construction is welcome: other script layouts, Taproot variants, further search backends, runs on
other hardware and on public test networks, and independent review of the parameters.

## Where the source lives

This repository is generated from the `solver/` directory of https://github.com/bolitechnology/kernel by
`tools/make-bitcoin-vault.ts` there. Pull requests are welcome here; accepted changes are applied in the kernel
repository and regenerated, so the two stay identical.

## Licence of contributions

This work is dual licensed, `MIT OR Apache-2.0`. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion by you, as defined in the Apache-2.0 licence, is dual licensed in the
same way, without additional terms. New source files start with:

```
SPDX-License-Identifier: MIT OR Apache-2.0
```

Only submit work you have the right to license. Do not paste code from projects with other licences, and do not
consult the paper's reference repository while writing code for this one: see `NOTICE`.

## Security

Do not report vulnerabilities in issues or pull requests. See `SECURITY.md`.
