# btc-exposure-audit

Offline triage of Bitcoin outputs by quantum exposure. No network, no dependencies (Node 22+).

    node --experimental-strip-types tools/btc-exposure-audit/cli.ts [--json] [file]

Input is stdin or a file, one entry per line: an address or a scriptPubKey in hex, then optional flags
"spent_before" (you know this address or script was spent from before) and "boli_vault" (you know this P2WSH is a
one-time hash-based Boli vault). "#" starts a comment. Exit code 1 if any entry is invalid.

| Class | Exposure | Why |
|---|---|---|
| P2PK | EXPOSED | The public key is in the output. |
| P2PKH, P2WPKH | HIDDEN, or EXPOSED with spent_before | Only a key hash is on chain until the first spend. |
| P2SH, P2WSH | DEPENDS, or EXPOSED with spent_before | Depends on the script, which is hidden until spend. |
| P2TR | EXPOSED | The output key (tweaked public key) is on chain by design. |
| P2WSH with boli_vault | HIDDEN, or EXPOSED with spent_before | One-time hash-based vault: hash only until its single spend. |

--json prints an array of {input, kind, exposure, flags, note}. Run the tests with
node --experimental-strip-types --test tools/btc-exposure-audit/audit.test.ts

## Limits

- Address-only analysis cannot see spend history. HIDDEN means "hidden as far as you told us", not "never spent".
  A reused address that was spent from before is exposed whatever its type; you must supply that fact.
- boli_vault is a claim by the user. An address cannot prove that a P2WSH hides a one-time hash-based script.
- P2SH and P2WSH are never judged from the address. The script behind them decides.
- A mempool-race window exists for any spend of an exposed or revealed key: the spend publishes the key (or script)
  before it confirms, and a capable attacker could race it with a conflicting spend. This tool does not remove that.
- Classification is by output form only. It does not check balances, fees or whether a script is spendable.
