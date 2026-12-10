# Chain onboarding checklist

Owner rule: a chain is `supported` only after all three gates pass. Otherwise it is `planned`. No partial status.

## Gates

1. Conformance vectors pass: the binding has known-answer vectors (valid and invalid) and `npm test` passes with them.
2. Public test-network run with receipts: a real spend on a public test network (not a local node alone), with the
   transaction hash and the Boli receipt, and the receipt verifying offline. Recorded in the README evidence table.
3. Tamper-rejection test: changing one byte of the signature, the sign bytes, the authority hash or the key makes
   verification fail, off chain and (where the chain verifies) on chain.

## Before the gates

- [ ] Binding spec in spec/bindings/ with every unverified fact marked VERIFY
- [ ] Scheme registered with a verification venue in src/signer/auth-schemes.json (and spec/auth-schemes.json)
- [ ] Policy refuses a scheme the binding cannot verify
- [ ] Test mode only, unaudited label, no mainnet keys
- [ ] No README claim beyond what the three gates show

## Status

| Chain | Status | Evidence |
|---|---|---|
| Bitcoin | supported | regtest; testnet4 run pending |
| EVM | supported | Tempo testnet |
| Solana | supported | devnet |
| Cosmos | planned | spec/bindings/cosmos-ml-dsa-65.md |
| Algorand | planned | spec/bindings/algorand-falcon.md |
| Canton | planned | none |
| Sui | planned | none |
| Tron | planned | none |
