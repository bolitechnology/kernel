#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Builds the verifier in a container and writes verifier.wasm, verifier.js and verifier.d.ts to the directory given.
#   release/build.sh <output directory>
# Needs podman (or set CONTAINER=docker). The build is a function of the source tree and release/images.env.
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$here/..
out=${1:?usage: build.sh <output directory>}
. "$here/images.env"
engine=${CONTAINER:-podman}
# CONTAINER_ROOT keeps images and layers on another disk: podman --root DIR --runroot DIR/run, temporary files in DIR/tmp.
if [ -n "${CONTAINER_ROOT:-}" ]; then mkdir -p "$CONTAINER_ROOT/tmp" "$CONTAINER_ROOT/run"; export TMPDIR=$CONTAINER_ROOT/tmp; engine="$engine --root $CONTAINER_ROOT/storage --runroot $CONTAINER_ROOT/run"; fi
epoch=$(git -C "$root" log -1 --format=%ct)
mkdir -p "$out"
# The context is a clean export of the committed tree, so the build cannot see uncommitted files or build outputs.
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
git -C "$root" archive HEAD Cargo.toml Cargo.lock spec/auth-schemes.json verifier-core verifier-ts/package.json verifier-ts/package-lock.json verifier-ts/tsconfig.json verifier-ts/src | tar x -C "$ctx"
$engine build --network=host --no-cache --layers=false --target out -f "$here/Containerfile" \
  --build-arg RUST_IMAGE="$RUST_IMAGE" --build-arg NODE_IMAGE="$NODE_IMAGE" --build-arg STD_TREE_SHA256="$STD_TREE_SHA256" \
  --build-arg SOURCE_DATE_EPOCH="$epoch" --output "type=local,dest=$out" "$ctx"
( cd "$out" && sha256sum verifier.wasm verifier.js verifier.d.ts )
