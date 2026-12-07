#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Signs SHA256SUMS of a release bundle with cosign and records it in a Rekor v2 transparency log.
#   COSIGN=cosign COSIGN_KEY=cosign.key SIGNING_CONFIG=signing-config.json TRUSTED_ROOT=trusted_root.json \
#     release/sign.sh <bundle dir>
# The signing config names the log to write to; the trusted root names the log key the entry is verified against
# straight after signing. The key's password comes from COSIGN_PASSWORD. Nothing here chooses a log: see release/README.md.
set -eu
dir=${1:?usage: sign.sh <bundle dir>}
: "${COSIGN_KEY:?}" "${SIGNING_CONFIG:?}" "${TRUSTED_ROOT:?}"
cd "$dir"
"${COSIGN:-cosign}" sign-blob --key "$COSIGN_KEY" --signing-config "$SIGNING_CONFIG" --trusted-root "$TRUSTED_ROOT" \
  --bundle SHA256SUMS.sigstore.json --yes SHA256SUMS
