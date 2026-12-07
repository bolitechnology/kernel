// SPDX-License-Identifier: MIT OR Apache-2.0
// Assembles the release bundle from a build output directory: the artifacts, release.json (what was built, from
// which commit, with which pinned inputs) and SHA256SUMS (the file that is signed).
//   node release/make-release.mjs <built dir> <bundle dir>
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const [built, bundle] = process.argv.slice(2);
if (!built || !bundle) throw new Error("usage: make-release.mjs <built dir> <bundle dir>");
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const git = (...a) => execFileSync("git", ["-C", root, ...a], { encoding: "utf8" }).trim();
const env = Object.fromEntries(readFileSync(join(root, "release", "images.env"), "utf8").split("\n").filter((l) => l.includes("=")).map((l) => l.split("=")));
const version = /^version = "(.+)"$/m.exec(readFileSync(join(root, "verifier-core", "Cargo.toml"), "utf8"))[1];
if (git("status", "--porcelain", "--untracked-files=no") !== "") throw new Error("the working tree has uncommitted changes; a release is made from a commit");

mkdirSync(bundle, { recursive: true });
const artifacts = {};
for (const f of ["verifier.wasm", "verifier.js", "verifier.d.ts"]) {
  copyFileSync(join(built, f), join(bundle, f));
  artifacts[f] = { sha256: sha(join(bundle, f)), bytes: statSync(join(bundle, f)).size };
}
const vindex = join(root, "vectors", "index.json");
const release = {
  format: "verifier-release/2",
  name: "evidence-verifier",
  version,
  source: { repository: "bolitechnology/kernel", commit: git("rev-parse", "HEAD"), tree: git("rev-parse", "HEAD^{tree}") },
  build: {
    recipe: "release/Containerfile built by release/build.sh",
    rust_image: env.RUST_IMAGE, node_image: env.NODE_IMAGE, std_tree_sha256: env.STD_TREE_SHA256,
    source_date_epoch: Number(git("log", "-1", "--format=%ct")),
    recipe_sha256: { Containerfile: sha(join(root, "release", "Containerfile")), "build.sh": sha(join(root, "release", "build.sh")), "images.env": sha(join(root, "release", "images.env")) },
    lockfiles: { "Cargo.lock": sha(join(root, "Cargo.lock")), "verifier-ts/package-lock.json": sha(join(root, "verifier-ts", "package-lock.json")) },
  },
  spec: { version: "1", vectors_index_sha256: sha(vindex), vectors_total: JSON.parse(readFileSync(vindex, "utf8")).total },
  artifacts,
};
writeFileSync(join(bundle, "release.json"), JSON.stringify(release, null, 2) + "\n");
const files = ["release.json", ...Object.keys(artifacts)].sort();
writeFileSync(join(bundle, "SHA256SUMS"), files.map((f) => `${sha(join(bundle, f))}  ${f}`).join("\n") + "\n");
console.log(`bundle ${bundle}: ${files.join(", ")}; wasm ${artifacts["verifier.wasm"].sha256}`);
