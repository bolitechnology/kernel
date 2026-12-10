// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//
// Writes the stand-alone Bitcoin tree, published as https://github.com/bolitechnology/bitcoin-vault, from this
// repository. This repository is the source: change the solver or the files under solver/standalone/ here, run
// this tool, and commit the result there. Nothing is edited by hand in the stand-alone repository.
//
//   node tools/make-bitcoin-vault.ts <out-dir>
//
// <out-dir> may be a clone of the stand-alone repository: everything in it except .git is replaced.
//
// What goes in:
//   solver/**                  -> the crate at the root (solver/README.md and solver/standalone/ excepted)
//   solver/standalone/**       -> the root (README, community files, docs/, scripts/)
//   src/bitcoin/levels.json    -> levels.json (value caps per level, as data)
//   LICENSE-MIT, LICENSE-APACHE, CODE_OF_CONDUCT.md -> the root
//
// The tool then refuses to finish if any written file mentions something outside Bitcoin.

import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const out = process.argv[2] ? resolve(process.argv[2]) : "";
if (!out) { console.error("usage: node tools/make-bitcoin-vault.ts <out-dir>"); process.exit(2); }
if (out === root || out.startsWith(root + "/")) { console.error("the output directory must be outside this repository"); process.exit(2); }

const listed = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", "solver"], { cwd: root, encoding: "utf8" })
  .split("\n").filter(Boolean);

const plan = new Map<string, string>(); // destination -> source
for (const f of listed) {
  if (f === "solver/README.md") continue;
  const dest = f.startsWith("solver/standalone/") ? f.slice("solver/standalone/".length) : f.slice("solver/".length);
  if (plan.has(dest)) { console.error(`two sources for ${dest}`); process.exit(1); }
  plan.set(dest, f);
}
for (const [dest, src] of [["LICENSE-MIT", "LICENSE-MIT"], ["LICENSE-APACHE", "LICENSE-APACHE"], ["CODE_OF_CONDUCT.md", "CODE_OF_CONDUCT.md"], ["levels.json", "src/bitcoin/levels.json"]] as [string, string][]) {
  if (plan.has(dest)) { console.error(`two sources for ${dest}`); process.exit(1); }
  plan.set(dest, src);
}

mkdirSync(out, { recursive: true });
for (const entry of readdirSync(out)) if (entry !== ".git") rmSync(join(out, entry), { recursive: true, force: true });
for (const [dest, src] of plan) {
  if (!existsSync(join(root, src))) continue; // deleted in the working tree
  mkdirSync(dirname(join(out, dest)), { recursive: true });
  copyFileSync(join(root, src), join(out, dest));
}

// The stand-alone tree is Bitcoin only.
const outside = /solana|ethereum|\bevm\b|erc-?\d+|stablecoin|\btoken|\btempo\b|anvil|finance|dashboard|hosted service|commercial/i;
const problems: string[] = [];
for (const dest of plan.keys()) {
  if (dest === "LICENSE-APACHE" || dest === "Cargo.lock") continue; // licence text and crate names
  if (!existsSync(join(out, dest))) continue;
  readFileSync(join(out, dest), "utf8").split("\n").forEach((line, i) => { if (outside.test(line)) problems.push(`${dest}:${i + 1}: ${line.trim().slice(0, 120)}`); });
}
if (problems.length) { console.error("outside the Bitcoin scope:\n" + problems.join("\n")); process.exit(1); }
console.log(`${[...plan.keys()].filter((d) => existsSync(join(out, d))).length} files written to ${out}`);
