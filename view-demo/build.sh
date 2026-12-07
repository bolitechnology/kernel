#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copies the build outputs the demo serves: the TypeScript wrapper and the WebAssembly module.
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$here/..
mkdir -p "$here/dist"
# RELEASE_DIR=<bundle> serves the released (container-built, signed) module and its release.json; without it, the local build.
if [ -n "${RELEASE_DIR:-}" ]; then
  cp "$RELEASE_DIR/verifier.js" "$here/dist/verifier.js"; cp "$RELEASE_DIR/verifier.wasm" "$here/dist/verifier.wasm"; cp "$RELEASE_DIR/release.json" "$here/dist/release.json"
else
  cp "$root/verifier-ts/dist/index.js" "$here/dist/verifier.js"
  cp "$root/target/wasm32-unknown-unknown/release/evidence_verifier_core.wasm" "$here/dist/verifier.wasm"
  rm -f "$here/dist/release.json"
fi
node "$here/make-demo-data.mjs" "$here/host/demo-data.json"
