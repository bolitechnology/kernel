#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Fetches the two pinned dependencies of the test suite into lib/ (not committed): forge-std and the ERC-4337 reference
# EntryPoint. Run once; then `forge test`.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p lib
clone() { # name url tag
  if [ ! -d "lib/$1/.git" ]; then git clone --quiet --depth 1 --branch "$3" "$2" "lib/$1"; fi
}
clone forge-std https://github.com/foundry-rs/forge-std v1.9.7
clone account-abstraction https://github.com/eth-infinitism/account-abstraction v0.8.0
clone openzeppelin-contracts https://github.com/OpenZeppelin/openzeppelin-contracts v5.1.0
