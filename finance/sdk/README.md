# @boli/evidence-sdk (test mode)

A typed TypeScript client for the Boli evidence routes, and the offline verifier for signed receipts, audit logs and exports. It runs on Node 22.14 or later. It has one runtime dependency, `@noble/post-quantum` (ML-DSA; not audited, passes NIST ACVP vectors, differentially tested against OpenSSL 3.5.5 on 5 December 2026). Everything is test mode: nothing moves money.

The package is not on the npm registry yet. Install the tarball the platform serves:

```sh
npm install https://platform.boli.technology/downloads/boli-evidence-sdk.tgz
```

```ts
import { BoliEvidenceClient, verifyEvidenceExport } from "@boli/evidence-sdk";

const client = new BoliEvidenceClient({ baseUrl: "https://api.example.test", apiKey: process.env.BOLI_KEY! });
const log = await client.createLog({ scheme: "ed25519+ml-dsa-65" }); // the hybrid is opt-in; ed25519 is the default and is not post-quantum
await client.issueReceipt(log.id, { decision: "allowed" });
const exported = await client.exportEvidence(log.id);
console.log(verifyEvidenceExport(exported).valid); // offline: no network, no account
```

`examples/quickstart.mjs` makes the first calls with a sandbox key and verifies the export (see the quickstart at https://platform.boli.technology/#/docs). `npx boli-verify export.json` verifies an export or bundle file with no network. `@boli/evidence-sdk/verifier` exports the verifier alone. `examples/verify-demo.mjs` verifies a sample bundle and a tampered copy of it with no network: `node node_modules/@boli/evidence-sdk/examples/verify-demo.mjs`.

- Every client method is one evidence route. A status of 400 or more throws `BoliError` with the problem details.
- Delegation terms, approvals and revokes carry WebAuthn assertions. The SDK does not make them: a real client gets them from the browser or device.
- A valid result means the receipt signatures and the audit chain are intact. It does not mean the content is true, and a time-stamp, where present, only says a checkpoint existed by a time.
- Licence: MIT OR Apache-2.0, at your option (`LICENSE` is the Apache-2.0 text, `LICENSE-MIT` the MIT text).

Building from this repository: `npm run sdk:build` at the repository root (output in `finance/sdk/dist`). The package has not been published to a registry.
