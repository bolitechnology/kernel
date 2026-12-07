// SPDX-License-Identifier: MIT OR Apache-2.0
// Checks the shape of the conformance suite: index matches files, ids are unique, every vector has
// the required members, categories and capability names are known. Exits 1 on the first problem.
import { readFileSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors");
const CATEGORIES = new Set(["valid", "invalid", "edge", "rotation", "agility", "hostile"]);
const CAPS = new Set(["rfc3161", "es256", "clear_sign"]);
const KINDS = new Set(["canonical", "sha256", "signature", "audit_chain", "receipt", "rotation", "bundle", "export", "timestamp_token", "clear_sign", "auth_scheme", "state_ledger"]);
const fail = (m) => { console.error("FAIL: " + m); process.exit(1); };
const index = JSON.parse(readFileSync(join(DIR, "index.json"), "utf8"));
const files = readdirSync(DIR).filter((f) => f.endsWith(".json") && f !== "index.json").map((f) => f.slice(0, -5)).sort();
if (JSON.stringify(files) !== JSON.stringify(Object.keys(index.files).sort())) fail("index.json does not list the files");
const ids = new Set(); let total = 0; const byCategory = {};
for (const f of files) {
  const s = JSON.parse(readFileSync(join(DIR, f + ".json"), "utf8"));
  if (s.spec !== "1" || s.suite !== f || !KINDS.has(s.kind)) fail(`${f}: header`);
  if (s.vectors.length !== index.files[f]) fail(`${f}: count`);
  for (const v of s.vectors) {
    if (typeof v.id !== "string" || ids.has(v.id)) fail(`${f}: id ${v.id}`);
    ids.add(v.id);
    if (!CATEGORIES.has(v.category)) fail(`${v.id}: category`);
    if (typeof v.description !== "string" || !("input" in v) || !("expect" in v)) fail(`${v.id}: members`);
    for (const r of v.requires ?? []) if (!CAPS.has(r)) fail(`${v.id}: capability ${r}`);
    byCategory[v.category] = (byCategory[v.category] ?? 0) + 1; total++;
  }
}
if (total !== index.total) fail("total");
console.log(JSON.stringify({ ok: true, total, byCategory }));
