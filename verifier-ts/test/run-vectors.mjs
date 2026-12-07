// SPDX-License-Identifier: MIT OR Apache-2.0
// Runs every conformance vector through the WebAssembly module in Node. Same files, same expectations as
// the native test; a vector that requires a capability the module does not declare is skipped and counted.
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { load, CAPABILITIES } from "../dist/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const wasmPath = process.argv[2] ?? join(root, "target", "wasm32-unknown-unknown", "release", "evidence_verifier_core.wasm");
const v = await load(readFileSync(wasmPath));
const dir = join(root, "vectors");
const index = JSON.parse(readFileSync(join(dir, "index.json"), "utf8"));
const norm = (x) => JSON.stringify(sortKeys(x));
const sortKeys = (x) => Array.isArray(x) ? x.map(sortKeys) : x && typeof x === "object" ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, sortKeys(x[k])])) : x;
let ran = 0, skipped = 0; const failed = [];
for (const name of Object.keys(index.files)) {
  const suite = JSON.parse(readFileSync(join(dir, `${name}.json`), "utf8"));
  for (const t of suite.vectors) {
    if ((t.requires ?? []).some((r) => !CAPABILITIES.includes(r))) { skipped++; continue; }
    // The input goes in as text: bundles and exports keep every number exactly as written.
    const got = JSON.parse(v.runText(suite.kind, JSON.stringify(t.input)));
    if (norm(got) === norm(t.expect)) ran++; else failed.push(`${t.id}\n   got      ${norm(got).slice(0, 300)}\n   expected ${norm(t.expect).slice(0, 300)}`);
  }
}
console.log(`wasm ${v.moduleSha256?.slice(0, 16)}: ${ran} passed, ${skipped} skipped, ${failed.length} failed`);
if (failed.length) { console.error(failed.join("\n")); process.exit(1); }
