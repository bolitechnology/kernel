# Contributing

## The rule

Every implementation must pass every vector. A new behaviour, or a fix, enters the vector suite first:

1. Add or change the case in `vectors/` and list it in `vectors/index.json`.
2. Update `spec/SPEC.md` if the behaviour is normative.
3. Change the verifier until the suite passes.

A change to the verifier without a vector that fails before it and passes after it will not be merged.

## Checks to run

```sh
node tools/check-vectors.mjs                 # the suite is well formed
cargo test --locked -p evidence-verifier-core   # native: every vector, plus robustness
npm ci && npm run typecheck && npm test      # the TypeScript side
```

`release/README.md` describes the reproducible build.

## What fits here

The kernel is small on purpose: pure computation, no network, no clock, no filesystem. Cryptography is always
a call into a vetted library; no primitive is implemented here except where the specification says so and
known-answer tests cover it. New dependencies need a reason and a licence compatible with both MIT and
Apache-2.0.

## Licence of contributions

This work is dual licensed, `MIT OR Apache-2.0`. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion by you, as defined in the Apache-2.0 licence, is dual licensed in the
same way, without additional terms. New source files start with:

```
SPDX-License-Identifier: MIT OR Apache-2.0
```

Only submit work you have the right to license. Do not paste code from projects with other licences.

## Security

Do not report vulnerabilities in issues or pull requests. See `SECURITY.md`.
