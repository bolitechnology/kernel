#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Prints one markdown table of sizes and costs of the WOTS+ one-time signature verification.
# Sizes come from the constants in the Rust verifier; EVM gas from the forge tests; Solana CU is not measured here.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="$HOME/.foundry/bin:$PATH"
wots="$root/contracts/pq-solana-vault/src/wots.rs"
n=$(sed -n 's/^pub const N: usize = \([0-9]*\);/\1/p' "$wots")
len=$(sed -n 's/^pub const LEN: usize = \([0-9]*\);/\1/p' "$wots")
sig=$((n*len)); pk=$((2*n))
if command -v forge >/dev/null && command -v cast >/dev/null; then
  cd "$root/contracts/pq-account"
  [ -d lib/forge-std ] || bash setup.sh >/dev/null 2>&1
  z=0x$(head -c 32 /dev/zero | xxd -p -c 64)
  zs=0x$(head -c "$sig" /dev/zero | xxd -p -c 99999)
  hex=$(cast calldata "verify(bytes32,bytes32,bytes32,bytes)" "$z" "$z" "$z" "$zs" | tr -d '\n')
  cd_len=$(( (${#hex} - 2) / 2 ))
  out=$(forge test --match-test "test_GasOfVerify|test_GasRange" -vv 2>&1)
  g() { echo "$out" | sed -n "s/.*$1: \([0-9]*\)\$/\1/p" | head -1; }
  gmin=$(g 'fewest chain steps (digest 0xff..ff)')
  gref=$(g 'reference digest')
  gmax=$(g 'most chain steps (digest 0x00..00)')
  [ -n "$gmin" ] && [ -n "$gref" ] && [ -n "$gmax" ] || { echo "forge gas lines not found" >&2; exit 1; }
else
  cd_len="not measured"; gmin="not measured"; gref="not measured"; gmax="not measured"
fi
cat <<TABLE
| Metric | WOTS+ (RFC 8391, w=16, n=32, SHA-256, len=$len) | Source |
|---|---|---|
| Signature size | $sig bytes | wots.rs constants N*LEN |
| Public key size (pub_seed + leaf) | $pk bytes | wots.rs PUBLIC_KEY_LEN |
| EVM calldata of verify(pubSeed, leaf, message, sig) | $cd_len bytes | cast calldata, zero-filled |
| EVM gas, fewest chain steps (digest 0xff..ff) | $gmin | forge test_GasRange |
| EVM gas, reference digest | $gref | forge test_GasRange |
| EVM gas, most chain steps (digest 0x00..00) | $gmax | forge test_GasRange |
| Solana compute units per spend | 396,766 to 449,578 (measured on devnet, source: proof page; not reproduced by this harness) | TODO: in-repo measurement via solana-program-test |
TABLE
