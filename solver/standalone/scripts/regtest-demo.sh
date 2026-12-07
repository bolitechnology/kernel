#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright 2026 Boli and contributors.
#
# One vault, one spend, on a throwaway Bitcoin Core regtest chain. Needs only Bitcoin Core and Rust.
#
#   scripts/regtest-demo.sh                      # 80-bit level, CPU, all cores
#   LEVEL=debug-64 scripts/regtest-demo.sh       # a test level that solves in milliseconds
#   LEVEL=segwit-88 GPU=1 scripts/regtest-demo.sh  # OpenCL GPU (build with --features gpu)
#
# BITCOIN_BIN names the directory holding bitcoind and bitcoin-cli when they are not on PATH.
# The node runs with -acceptnonstdtxn=0, so acceptance means the spend is standard, not only valid.
set -euo pipefail

LEVEL="${LEVEL:-segwit-80}"
THREADS="${THREADS:-$(nproc 2>/dev/null || echo 4)}"
GPU="${GPU:-0}"
FEE_SATS="${FEE_SATS:-3000}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${BITCOIN_BIN:+$BITCOIN_BIN/}"
WORK="$(mktemp -d)"
PORT=$((18950 + RANDOM % 400))
CLI=("${BIN}bitcoin-cli" -regtest "-datadir=$WORK/node" "-rpcport=$PORT" -rpcuser=t -rpcpassword=t -rpcwait)

field() { sed -n "s/.*\"$1\": *\"\{0,1\}\([^\",}]*\)\"\{0,1\}.*/\1/p" | head -1; }
cleanup() { "${CLI[@]}" stop >/dev/null 2>&1 || true; wait 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

if [ "$GPU" = 1 ]; then FEATURES=(--features gpu); SOLVE=(--gpu); else FEATURES=(); SOLVE=(--threads "$THREADS"); fi
(cd "$ROOT" && cargo build --release --locked "${FEATURES[@]}")
SOLVER="$ROOT/target/release/boli-solver"

mkdir -p "$WORK/node"
"${BIN}bitcoind" -regtest "-datadir=$WORK/node" "-rpcport=$PORT" -rpcuser=t -rpcpassword=t \
  -listen=0 -fallbackfee=0.0002 -acceptnonstdtxn=0 -printtoconsole=0 &
"${CLI[@]}" createwallet w >/dev/null
MINER="$("${CLI[@]}" -rpcwallet=w getnewaddress)"
"${CLI[@]}" generatetoaddress 101 "$MINER" >/dev/null
echo "node:     $("${BIN}bitcoind" -version | head -1), regtest, -acceptnonstdtxn=0"

# 1. Create the vault: one-time scalars and the owner's key (secret), then the lock they commit to.
"$SOLVER" keygen --level "$LEVEL" --out "$WORK/keys.json" >/dev/null
ADDRESS_JSON="$("$SOLVER" address --keys "$WORK/keys.json")"
WITNESS_SCRIPT="$(echo "$ADDRESS_JSON" | field witness_script)"
SPK="$(echo "$ADDRESS_JSON" | field script_pub_key)"
VAULT="$("${CLI[@]}" decodescript "$WITNESS_SCRIPT" | sed -n '/"segwit"/,$p' | field address)"
echo "level:    $LEVEL"
echo "vault:    $VAULT"
echo "script:   $(echo "$ADDRESS_JSON" | field script_bytes) bytes, $(echo "$ADDRESS_JSON" | field counted_ops) counted operations"

# 2. Fund it with 0.01 BTC and confirm.
VALUE_SATS=1000000
FUND="$("${CLI[@]}" -rpcwallet=w sendtoaddress "$VAULT" 0.01)"
"${CLI[@]}" generatetoaddress 1 "$MINER" >/dev/null
VOUT=0; "${CLI[@]}" gettxout "$FUND" 0 | grep -q "$SPK" || VOUT=1
echo "funding:  $FUND:$VOUT ($VALUE_SATS sats)"

# 3. Spend it: the request names the exact outputs; the solver finds the nonce and builds the witness.
DEST="$("${CLI[@]}" -rpcwallet=w getnewaddress)"
DEST_SPK="$("${CLI[@]}" -rpcwallet=w getaddressinfo "$DEST" | field scriptPubKey)"
cat > "$WORK/request.json" <<EOF
{ "inputs": [{ "txid": "$FUND", "vout": $VOUT, "value_sats": $VALUE_SATS }],
  "outputs": [{ "script_pub_key": "$DEST_SPK", "value_sats": $((VALUE_SATS - FEE_SATS)) }],
  "fee_sats": $FEE_SATS, "bit_level": "$LEVEL" }
EOF
echo "solving:  ${SOLVE[*]} ..."
RESULT="$("$SOLVER" solve --keys "$WORK/keys.json" --request "$WORK/request.json" --quiet "${SOLVE[@]}" </dev/null)"
TX_HEX="$(echo "$RESULT" | field tx_hex)"
[ -n "$TX_HEX" ] || { echo "solver failed: $RESULT" >&2; exit 1; }
echo "solved:   $(echo "$RESULT" | field trials) trials in $(echo "$RESULT" | field solver_ms) ms"

# 4. Bitcoin Core judges it: mempool policy first. The lock binds the outputs, so the same witness with a
#    changed output value is refused.
ACCEPT="$("${CLI[@]}" testmempoolaccept "[\"$TX_HEX\"]")"
echo "$ACCEPT" | grep -q '"allowed": true' || { echo "rejected: $ACCEPT" >&2; exit 1; }
echo "accepted: testmempoolaccept allowed"
OFF=$(( (4 + 2 + 1 + 36 + 1 + 4 + 1) * 2 ))
LESS="${TX_HEX:0:$OFF}$(printf '%02x' $(( (0x${TX_HEX:$OFF:2} + 255) % 256 )))${TX_HEX:$((OFF + 2))}"
REJECT="$("${CLI[@]}" testmempoolaccept "[\"$LESS\"]")"
echo "$REJECT" | grep -q '"allowed": false' || { echo "a changed output was accepted: $REJECT" >&2; exit 1; }
echo "tamper:   output value changed: rejected ($(echo "$REJECT" | field reject-reason))"

# 5. Broadcast and mine.
TXID="$("${CLI[@]}" sendrawtransaction "$TX_HEX")"
"${CLI[@]}" generatetoaddress 1 "$MINER" >/dev/null
BLOCK="$("${CLI[@]}" getbestblockhash)"
INFO="$("${CLI[@]}" getrawtransaction "$TXID" true "$BLOCK")"
echo "mined:    $TXID"
echo "block:    $BLOCK"
echo "size:     $(echo "$INFO" | field size) bytes, vsize $(echo "$INFO" | field vsize), weight $(echo "$INFO" | field weight)"
