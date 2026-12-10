# Binding: Algorand, Falcon (planned)

Status: planned. Offline groundwork only. Every chain fact below is unverified and marked VERIFY; re-check against
Algorand documentation before any code depends on it.

## 1. Scheme

Falcon-1024 (FN-DSA is the standardisation name; final FIPS number: VERIFY). Boli has no Falcon scheme:
`src/signer/schemes.ts` has none and package.json has no vetted Falcon dependency (`@noble/post-quantum` 0.7.1
covers ML-DSA and SLH-DSA, not Falcon).

TODO: add the scheme only through a vetted library or a chain-supplied verifier, with known-answer vectors from the
reference implementation. Do not hand-write Falcon.

## 2. Accounts (VERIFY)

- How a Falcon-signed account is represented (logic signature, rekeyed account, or native key type) and its address
  derivation: VERIFY.
- Falcon-1024 sizes: public key 1793 bytes, signature about 1280 bytes (up to about 1330 padded): VERIFY against the
  encoding the chain uses.
- Whether a signature fits the transaction size limit: VERIFY.

## 3. State proofs (VERIFY)

Algorand state proofs use Falcon-based signatures from participation keys to certify block commitments to other
chains. Boli does not sign state proofs. A receipt could be anchored by a light client that trusts a state proof;
whether that is useful here, and the proof format: VERIFY.

## 4. Sign bytes, authority, receipt

Sign bytes: Algorand signs transaction bytes with a domain prefix; whether a Falcon account uses the same prefix:
VERIFY. Authority hash and receipt attach as in cosmos-ml-dsa-65.md section 5, with the authority hash in the
transaction note field (note size limit: VERIFY).

## 5. Cost data (all unverified, from other work)

| Venue | Figure |
|---|---|
| EVM, Falcon-512 verification in a contract | about 1.4M to 3.8M gas |
| Solana, Falcon as a program | about 184k compute units |
| Algorand | no figure; VERIFY (logic signature opcode budget) |

## 6. Verified where

Signature: on chain if native, and off chain once a Falcon verifier exists. Authority, policy, ledger, receipt: off
chain only.
