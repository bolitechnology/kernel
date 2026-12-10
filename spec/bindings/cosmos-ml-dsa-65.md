# Binding: Cosmos SDK, ML-DSA-65 (planned)

Status: planned. Not supported until the three gates in ONBOARDING.md pass. Offline groundwork only: no network
run, no chain submission. Items marked VERIFY come from search snippets on Cosmos SDK v0.55 and CometBFT v0.40
and have not been checked against source or release notes. Nothing marked VERIFY is relied on by code here.

## 1. Scheme

Boli scheme `ml-dsa-65` (FIPS 204, pure mode, empty context unless stated; public key 1952 bytes, signature 3309
bytes; see `src/signer/auth-schemes.json`). Verification venue today: `offline-verifier`, `native`. A Cosmos
binding adds a venue (proposed id `cosmos-native`) only after the chain verifies the key type itself.

## 2. Key type on chain

- Whether SDK v0.55 ships an ML-DSA-65 `PubKey` type, and its proto type URL: VERIFY.
- Whether it is accepted for account keys, validator consensus keys, or both: VERIFY. Boli needs account keys only.
- Which ML-DSA parameter sets, and whether the context string is empty or chain-defined: VERIFY. If the chain
  fixes a non-empty context, Boli passes it as `context` to `verifySignature` (supported; see vectors/README.md).
- Public key encoding on chain (raw 1952 bytes or wrapped in `Any`): VERIFY.

## 3. Address derivation

Existing SDK rules, for reference (SDK convention, to re-confirm): secp256k1 addresses are the first 20 bytes of
RIPEMD160(SHA256(pubkey)); ed25519 addresses are the first 20 bytes of SHA256(pubkey); bech32 with the chain prefix.
The ML-DSA-65 rule (hash, truncation, any key-type prefix): VERIFY. The binding must not guess it: an address
derived wrongly would receive funds nobody can spend. Until confirmed, the binding refuses to derive an address.

## 4. Sign bytes and signing mode

- The standard path is SIGN_MODE_DIRECT: the signer signs the serialized `SignDoc` (body bytes, auth-info bytes,
  chain id, account number). Whether a post-quantum key may use DIRECT, and whether sign modes changed in v0.55: VERIFY.
- Whether the chain verifies the signature over the SignDoc bytes themselves or over a pre-hash: VERIFY.
- The synthetic envelope in `vectors/chain-bindings/cosmos-ml-dsa-65-signbytes.json` is NOT a SignDoc. It
  exercises the Boli side only: canonical JSON of {chain_id, account_number, sequence, body_sha256,
  authority_sha256}, signed with context `boli-cosmos-signbytes-v1`. Replace it with real SignDoc vectors once the
  format is verified.

## 5. Authority and receipt attachment

- Authority: the signed policy decision (spec/SPEC.md) is hashed (`authority_sha256`) and the hash is carried in
  the transaction memo or a body extension field. Memo size limit, and whether the target chain accepts a
  non-critical extension option: VERIFY.
- Receipt: after inclusion the Boli receipt records chain id, tx hash, height and the sign-bytes digest, and is
  verified offline by the standard receipt verifier. The receipt is not stored on chain.
- Policy refuses a scheme whose venue list lacks `cosmos-native` for this chain (same rule as the Solana binding).

## 6. Verified where

| Check | On chain | Off chain (Boli) |
|---|---|---|
| ML-DSA-65 signature over sign bytes | yes, if the key type is native (VERIFY) | yes, `verifySignature` |
| Account number, sequence, chain id (replay) | yes, ante handler (SDK convention) | pre-sign simulation |
| Authority hash equals the approved action | no (memo is opaque) | yes, receipt verifier |
| Policy limits, quorum, state ledger | no | yes |
| Fee and gas | yes | pre-sign estimate |

## 7. Unknowns (all VERIFY)

SDK v0.55 ML-DSA key type and URL; context string; address derivation; sign mode; pre-hash versus message; memo or
extension limits; per-transaction gas of verification; CometBFT v0.40 impact (none expected for account keys,
unconfirmed); which test network to use.
