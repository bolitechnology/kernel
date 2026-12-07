#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Verifies a signed evidence export or bundle on this machine. No network, no account.
//   npx boli-verify export.json
// Exit 0: every signature and the chain verify. 1: something does not. 2: the file cannot be read.
import { readFileSync } from "node:fs";
import { verifyEvidenceBundle, verifyEvidenceExport } from "../dist/finance/sdk/src/index.js";

const file = process.argv[2];
if (!file || file.startsWith("-")) { console.error("usage: boli-verify <export.json or bundle.json>"); process.exit(2); }
let doc;
try { doc = JSON.parse(readFileSync(file, "utf8")); } catch (e) { console.error(`cannot read ${file}: ${e.message}`); process.exit(2); }
const isExport = doc !== null && typeof doc === "object" && "bundle" in doc;
const verdict = isExport ? verifyEvidenceExport(doc) : verifyEvidenceBundle(doc);
const bundle = isExport ? doc.bundle : doc;
const inner = isExport ? verdict.bundle : verdict;
if (isExport && verdict.reason) console.log(`FAIL ${verdict.reason}`);
if (inner) {
  const bad = inner.receipts.filter((r) => r.valid === false || r.ok === false);
  console.log(`${bad.length === 0 ? "ok  " : "FAIL"} receipt signatures (${inner.receipts.length - bad.length} of ${inner.receipts.length})`);
  for (const r of bad) console.log(`     ${JSON.stringify(r)}`);
  console.log(`${inner.audit.valid === false || inner.audit.ok === false ? "FAIL" : "ok  "} audit chain`);
}
console.log(`${verdict.valid ? "VALID" : "INVALID"}: ${isExport ? "export" : "bundle"} with ${bundle?.receipts?.length ?? 0} receipts and ${bundle?.audit?.length ?? 0} audit entries`);
console.log("A valid result means the signatures and the chain are intact. It does not make the content true.");
process.exit(verdict.valid ? 0 : 1);
