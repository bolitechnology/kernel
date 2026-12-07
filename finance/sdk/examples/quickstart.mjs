// SPDX-License-Identifier: MIT OR Apache-2.0
// First calls with the SDK: open an evidence log, record a signed receipt, optionally ask for a
// decision under your Terms, download the signed export and verify it on this machine.
//
//   BOLI_API_KEY_FILE=./boli.key node node_modules/@boli/evidence-sdk/examples/quickstart.mjs [--terms TERMS_ID]
//
// BOLI_API_KEY_FILE  a file holding your sandbox key (bm_test_...), default ./boli.key
// BOLI_URL           the API, default https://api.boli.technology
// --terms ID         the id of Terms you put in force in the console (Terms page). A request inside
//                    their limits is decided and the decision is a signed receipt in their log.
// Writes export.json (or export-<log id>.json with --terms) next to where you run it. Test mode only.
import { readFileSync, writeFileSync } from "node:fs";
import { BoliEvidenceClient, BoliError, verifyEvidenceExport } from "@boli/evidence-sdk";

const baseUrl = (process.env.BOLI_URL ?? "https://api.boli.technology").replace(/\/+$/, "");
const keyFile = process.env.BOLI_API_KEY_FILE ?? "./boli.key";
let apiKey;
try { apiKey = readFileSync(keyFile, "utf8").trim(); } catch { console.error(`No key file at ${keyFile}. Save your sandbox key there, or set BOLI_API_KEY_FILE.`); process.exit(2); }
if (!apiKey.startsWith("bm_test_")) { console.error(`${keyFile} does not hold a sandbox key (bm_test_...).`); process.exit(2); }
const termsAt = process.argv.indexOf("--terms");
const termsId = termsAt > 0 ? process.argv[termsAt + 1] : undefined;

const status = await fetch(`${baseUrl}/status`, { headers: { authorization: `Bearer ${apiKey}` } }).catch(() => null);
if (!status) { console.error(`${baseUrl} cannot be reached.`); process.exit(1); }
if (status.headers.get("x-boli-mode") !== "test") { console.error("The service did not answer X-Boli-Mode: test. Stopping: this example is for the sandbox."); process.exit(1); }
console.log(`Sandbox at ${baseUrl}: nothing here moves real value.`);

const boli = new BoliEvidenceClient({ baseUrl, apiKey });
try {
  let logId;
  if (termsId) {
    const terms = await boli.getDelegation(termsId);
    logId = terms.log_id;
    const policy = terms.policy;
    const request = {
      request_id: `quickstart_${Date.now()}`, agent_id: terms.agent_id, asset: String(policy.asset ?? "USDX"), amount: "1",
      recipient: String((policy.allow_recipients ?? [])[0] ?? "0xsupplier"), at: new Date().toISOString(),
    };
    const decision = await boli.decide(termsId, request);
    console.log(`1. Terms ${termsId}: ${request.amount} ${request.asset} to ${request.recipient} is ${decision.outcome} (receipt ${decision.receipt.id})`);
  } else {
    const log = await boli.createLog({ scheme: "ed25519" });
    logId = log.id;
    console.log(`1. Evidence log ${log.id} (${log.scheme})`);
  }
  const receipt = await boli.issueReceipt(logId, { kind: "quickstart", note: "hello" });
  console.log(`2. Receipt ${receipt.id}, signed with ${receipt.signature_alg}`);
  const exported = await boli.exportEvidence(logId);
  const file = termsId ? `export-${logId}.json` : "export.json";
  writeFileSync(file, JSON.stringify(exported, null, 2));
  const verdict = verifyEvidenceExport(exported);
  console.log(`3. ${file} written; verified on this machine with no call to the service: valid=${verdict.valid}`);
  console.log(`   Check it again any time: npx boli-verify ${file}`);
  process.exit(verdict.valid ? 0 : 1);
} catch (e) {
  if (e instanceof BoliError) {
    console.error(`The API answered ${e.status} ${e.code}: ${e.message}`);
    if (e.status === 401) console.error("The key is wrong, expired or revoked. Create a new one in the console (API keys).");
    if (e.status === 403) console.error("The key lacks a scope. This example needs evidence:read and evidence:write.");
    if (e.status === 429) console.error("The key is over its limit. Wait for the time in Retry-After.");
    process.exit(1);
  }
  throw e;
}
