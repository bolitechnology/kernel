// SPDX-License-Identifier: MIT OR Apache-2.0
// Offline verification with the published package: no network, no account.
//   node examples/verify-demo.mjs
import { readFileSync } from "node:fs";
import { verifyEvidenceBundle } from "@boli/evidence-sdk";

const bundle = JSON.parse(readFileSync(new URL("./bundle.json", import.meta.url), "utf8"));
const good = verifyEvidenceBundle(bundle);
console.log(`bundle: ${bundle.receipts.length} receipts, valid=${good.valid}`);

// Change one refused payment into an authorised one: the signature on that receipt must now fail.
const tampered = structuredClone(bundle);
tampered.receipts.find((r) => r.body.outcome === "denied").body.outcome = "authorised";
const bad = verifyEvidenceBundle(tampered);
console.log(`tampered copy: valid=${bad.valid}`);

if (!good.valid || bad.valid) {
  console.error("unexpected result");
  process.exit(1);
}
