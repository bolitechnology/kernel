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
