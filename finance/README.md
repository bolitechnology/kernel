# finance: Boli's open finance layer

Open under the same terms as the rest of this repository (`MIT OR Apache-2.0`), and separate from the kernel:
the kernel is generic and imports nothing from here; this part builds on it.

| Path | What it is |
|---|---|
| `sdk/` | The evidence SDK: a typed client for the evidence routes of the Boli service, the offline verifier, and the trusted-view helper. Build: `npm run sdk:build` at the repository root. |
| `src/view/descriptors.ts` | Clear-signing descriptors for payments and transfers. |
| `src/policy/` | The decoders behind them (EVM calls, ISO 20022 pain.001) and the request and plan types they read. |
| `src/chains/solana-pq-vault.ts`, `src/wallet/solana.ts` | The Solana binding in TypeScript: vault instructions and addresses, the transaction decoder and base58. The program itself is `contracts/pq-solana-vault/`. |

Paths are the ones these files have in the Boli service repository. The hosted service, its policy engine and
its dashboard are not open and are not here.

## WebAuthn "tpm" attestation

`src/gate/attestation/tpm.ts`, dispatched from `webauthn.ts` for `fmt: "tpm"`. Implements W3C WebAuthn Level 3 section 8.3 (verification procedure)
and section 8.3.1 (AIK certificate requirements); the spec text was read from https://www.w3.org/TR/webauthn-3/ on 2026-12-10.
Trust anchors are configuration only (`chain.anchors`); the repo ships none. A chain is required for "tpm", and a revocation list or
`allowMissingRevocationList` as for the other formats.

Windows Hello TPM attestation chains are expected to end in the "Microsoft TPM Root Certificate Authority 2014" with TPM manufacturer
intermediate CAs (Intel, AMD, Infineon, STMicro, ...) between the AIK certificate and that root. UNVERIFIED: this is from memory, not read from a source;
obtain the actual certificates from Microsoft's published TPM root list and from a captured x5c (see `tools/webauthn-capture`) and pin them yourself.

UNVERIFIED items: TPM structure layouts (TPMS_ATTEST, TPMT_PUBLIC, TPMT_SIGNATURE) were implemented from knowledge of TPM 2.0 Library Part 2, not re-read
here; the verifier accepts `sig` either as a TPMT_SIGNATURE (as the spec says) or as raw signature bytes, because some platforms are reported to emit raw bytes;
nothing has been tested against a real TPM. The SAN check requires the TPM manufacturer, model and version attributes (2.23.133.2.1/2/3) but not their values.
