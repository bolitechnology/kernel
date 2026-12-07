#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Builds the launcher (runtime/dist/measured-runtime, static) and the example guard component
# (runtime/dist/example-guard.component.wasm). Needs Rust (stable, targets wasm32-unknown-unknown and
# x86_64-unknown-linux-musl) and wasm-tools. HOST_ONLY=1 skips the example guard.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
export CARGO_INCREMENTAL=0
remap="--remap-path-prefix=$here=/kernel/runtime --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
mkdir -p "$here/dist"
(cd "$here/host" && RUSTFLAGS="$remap" cargo build --locked --release --target x86_64-unknown-linux-musl --quiet)
cp "$here/host/target/x86_64-unknown-linux-musl/release/measured-runtime" "$here/dist/measured-runtime"
if [ "${HOST_ONLY:-}" != 1 ]; then
  (cd "$here/example-guard" && RUSTFLAGS="$remap" cargo build --locked --release --target wasm32-unknown-unknown --quiet)
  wasm-tools component new "$here/example-guard/target/wasm32-unknown-unknown/release/example_guard.wasm" -o "$here/dist/example-guard.component.wasm"
  wasm-tools validate --features component-model "$here/dist/example-guard.component.wasm"
  if wasm-tools component wit "$here/dist/example-guard.component.wasm" | grep -q "^ *import "; then echo "the example guard imports something" >&2; exit 1; fi
fi
sha256sum "$here/dist/measured-runtime" | cut -d" " -f1
