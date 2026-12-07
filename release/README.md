# Release: reproducible build, signed bundle, transparency-log entry, verifier

"Who verifies the verifier": a release of the WebAssembly verifier is built the same way by anyone, signed, recorded
in an append-only log, and checked by hash before use.

## Build (`release/build.sh <out dir>`)

A container build (`podman`, or `CONTAINER=docker`) from a clean `git archive` of the committed tree:
base images pinned by digest (`images.env`), the Rust standard library for `wasm32-unknown-unknown` checked against a
pinned tree hash after rustup installs it, `cargo build --locked --offline` after a `cargo fetch --locked`, `npm ci` and `tsc`
for the wrapper, `SOURCE_DATE_EPOCH` from the commit, paths remapped. Output: `verifier.wasm`, `verifier.js`,
`verifier.d.ts`. `CONTAINER_ROOT=dir` keeps images and layers on another disk.

Measured on 6 Dec 2026: three builds (two clone paths, two separate container storages, `--no-cache`) gave the same hashes. A build outside the container (host toolchain) gives a different wasm: only the container build
is the release. Not yet shown: a build on a second machine.

## Bundle (`node release/make-release.mjs <built> <bundle>`)

`release.json` (commit, tree, pinned inputs, lockfile hashes, artifact hashes, spec and vector counts) and `SHA256SUMS`;
refuses a dirty tree. `release/sign.sh` signs `SHA256SUMS` with cosign (`SHA256SUMS.sigstore.json`).

## Transparency log

The recipe was exercised against a Rekor v2 log (tile-backed, `rekor-tiles` v2.4.9, POSIX storage) run
**locally**, with cosign 3.1.6 writing to it through a signing config and verifying the entry (checkpoint
signature and inclusion proof) against a trusted root that names the log key.

No release of this repository has been signed or written to the public Sigstore log yet. The first signed
release will name its signing identity and its log entry here; the verifier and the bundle format do not
change.

To run a local log: `rekor-server-posix serve --signer-filepath log.key --storage-dir DIR --hostname rekor.kernel.local
--http-port 13000 --grpc-port 13001 --http-metrics-port 12112` (ed25519 PKCS#8 key; the trusted root's `logId` is the key hash
the log answers with, SHA-256 over origin, newline, 0x01 and the raw key).

## Verify (`node release/verify-release.mjs <bundle> --key cosign.pub [--wasm file] [--trusted-root json] [--cosign path]`)

Checks every hash in `SHA256SUMS`, that `release.json` agrees, the signature over `SHA256SUMS` (node:crypto), that a given wasm
file is the released one, and the log entry through cosign. Exit 0 only if everything given verifies. The trusted-view demo does
the same comparison in the browser for the module it loaded (`view-demo/`: the view announces its hash; the host page compares it
with `release.json`).
