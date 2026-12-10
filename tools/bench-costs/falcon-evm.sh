#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# THIRD-PARTY, UNAUDITED: measures EVM gas of the public ZKNOX ETHFALCON Falcon-512 verifiers (MIT licence).
# Nothing from that repo is copied into this repo. Usage: falcon-evm.sh [path-to-ETHFALCON-checkout]
# ML-DSA: the ETHFALCON repo ships no ML-DSA verifier, so ML-DSA gas is NOT MEASURED here.
set -euo pipefail
export PATH="$HOME/.foundry/bin:$PATH"
repo="${1:-$HOME/bv/third-party/ETHFALCON}"
cd "$repo"
git submodule update --init --recursive -q
commit=$(git rev-parse HEAD); cdate=$(git log -1 --format=%cd --date=short)
out=$(forge test --match-path test/Benchmarks.t.sol --match-test "testBenchVerify|testBenchHashToPoint|testBenchFalconCore" -vv 2>&1)
g() { echo "$out" | sed -n "s/^ *$1 *: *\([0-9]*\)\$/\1/p" | head -1; }
kat=$(forge test --match-path "test/*KAT_file.t.sol" --match-test test_verifyAllKATVectors 2>&1 | grep -c '^\[PASS\] test_verifyAllKATVectors' || true)
cat <<TABLE
### Falcon-512 EVM verification gas (THIRD-PARTY, UNAUDITED: ZKNOX ETHFALCON, MIT)
Measured $(date -u +%F) with \`forge test\` (upstream test/Benchmarks.t.sol, gasleft deltas), ETHFALCON commit \`$commit\` (committed $cdate).
Known-answer-test suites passing (test_verifyAllKATVectors, NIST + EVM): $kat of 2.

| Variant | Gas | Upstream benchmark |
|---|---|---|
| Falcon-512 NIST (SHAKE256 hash-to-point), verify | $(g 'Verify NIST cost') | testBenchVerifyNIST |
| Falcon-512 EVM-friendly (Keccak hash-to-point), verify | $(g 'Verify EVM cost') | testBenchVerifyEVM |
| NIST, ERC-7913 verify | $(g 'Verify ERC-7913 NIST cost') | testBenchVerifyERC7913NIST |
| EVM-friendly, ERC-7913 verify | $(g 'Verify ERC-7913 EVM cost') | testBenchVerifyERC7913EVM |
| NIST compliant verify | $(g 'Verify NIST compliant cost') | testBenchVerifyNISTCompliant |
| ML-DSA | not measured (no ML-DSA verifier in ETHFALCON) | n/a |

Compare WOTS+ one-time verify from run.sh (about 250k to 1.29M gas). Falcon is reusable-key; WOTS+ is one-time. Neither is audited here.
TABLE
