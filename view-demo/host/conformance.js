// SPDX-License-Identifier: MIT OR Apache-2.0
// Runs every conformance vector through the WebAssembly module in this browser.
import { load, CAPABILITIES } from "/verifier.js";
const sortKeys = (x) => Array.isArray(x) ? x.map(sortKeys) : x && typeof x === "object" ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, sortKeys(x[k])])) : x;
const norm = (x) => JSON.stringify(sortKeys(x));
const v = await load(await fetch("/verifier.wasm"));
const index = await (await fetch("/vectors/index.json")).json();
let ran = 0, skipped = 0; const failed = [];
for (const name of Object.keys(index.files)) {
  const suite = await (await fetch(`/vectors/${name}.json`)).json();
  for (const t of suite.vectors) {
    if ((t.requires ?? []).some((r) => !CAPABILITIES.includes(r))) { skipped++; continue; }
    const got = JSON.parse(v.runText(suite.kind, JSON.stringify(t.input)));
    if (norm(got) === norm(t.expect)) ran++; else failed.push(t.id);
  }
}
const text = `${ran} passed, ${skipped} skipped, ${failed.length} failed (verifier ${v.moduleSha256.slice(0, 16)})`;
document.getElementById("summary").textContent = text;
document.getElementById("summary").className = "status " + (failed.length ? "bad" : "ok");
document.getElementById("detail").textContent = failed.join("\n");
document.documentElement.dataset.done = failed.length ? "failed" : "passed";
