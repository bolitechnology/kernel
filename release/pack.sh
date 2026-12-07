#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Packs a release bundle as an npm tarball that other repositories can depend on by file path (not published).
#   release/pack.sh <bundle dir> <output directory>     writes <output>/evidence-verifier-<version>.tgz
# The package name is a working name; the owner decides the published name and scope (see NOTICE).
set -eu
bundle=${1:?usage: pack.sh <bundle dir> <output directory>}; out=${2:?}
version=$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).version)' "$bundle/release.json")
stage=$(mktemp -d); trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/package" "$out"
cp "$bundle/verifier.js" "$bundle/verifier.d.ts" "$bundle/verifier.wasm" "$bundle/release.json" "$bundle/SHA256SUMS" "$stage/package/"
[ -f "$bundle/SHA256SUMS.sigstore.json" ] && cp "$bundle/SHA256SUMS.sigstore.json" "$stage/package/"
cat > "$stage/package/package.json" <<JSON
{
  "name": "evidence-verifier",
  "version": "$version",
  "private": true,
  "description": "Offline evidence verifier (WebAssembly) with a TypeScript wrapper. Working name; not published.",
  "license": "UNLICENSED",
  "type": "module",
  "main": "verifier.js",
  "types": "verifier.d.ts",
  "exports": { ".": { "types": "./verifier.d.ts", "default": "./verifier.js" }, "./verifier.wasm": "./verifier.wasm", "./release.json": "./release.json", "./package.json": "./package.json" },
  "files": ["verifier.js", "verifier.d.ts", "verifier.wasm", "release.json", "SHA256SUMS", "SHA256SUMS.sigstore.json"],
  "sideEffects": false
}
JSON
( cd "$stage/package" && npm pack --silent --pack-destination "$out" >/dev/null )
ls "$out"/evidence-verifier-*.tgz
