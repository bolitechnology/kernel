// SPDX-License-Identifier: MIT OR Apache-2.0
// Checks a release bundle, and optionally a WebAssembly file against it ("who verifies the verifier").
//   node release/verify-release.mjs <bundle dir> --key <cosign.pub> [--wasm <file>] [--trusted-root <json>] [--cosign <path>]
// Checks, in order: every file of SHA256SUMS has the listed hash; release.json agrees with the artifacts; the signature
// over SHA256SUMS verifies under the given public key (node:crypto); the wasm file, when given, is the released one; and
// the transparency-log entry, when a bundle and trusted root are present, through cosign (the log proof is not re-implemented here).
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";

const args = process.argv.slice(2);
const dir = args[0];
const opt = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const keyPath = opt("--key"), wasmPath = opt("--wasm"), rootPath = opt("--trusted-root"), cosign = opt("--cosign") ?? "cosign";
if (!dir || !keyPath) { console.error("usage: verify-release.mjs <bundle dir> --key <cosign.pub> [--wasm file] [--trusted-root json] [--cosign path]"); process.exit(2); }
const sha = (b) => createHash("sha256").update(b).digest("hex");
const problems = [], notes = [];
const fail = (m) => problems.push(m);

const sums = readFileSync(join(dir, "SHA256SUMS"), "utf8").trim().split("\n").map((l) => /^([0-9a-f]{64})  (\S+)$/.exec(l));
if (sums.some((m) => !m)) fail("SHA256SUMS: a line is not `<sha256>  <file>`");
const listed = new Map();
for (const m of sums.filter(Boolean)) {
  if (m[2].includes("/") || m[2].includes("..")) { fail(`SHA256SUMS: unsafe name ${m[2]}`); continue; }
  listed.set(m[2], m[1]);
  const p = join(dir, m[2]);
  if (!existsSync(p)) fail(`${m[2]}: missing`); else if (sha(readFileSync(p)) !== m[1]) fail(`${m[2]}: hash differs from SHA256SUMS`);
}
let release = null;
try { release = JSON.parse(readFileSync(join(dir, "release.json"), "utf8")); } catch { fail("release.json: unreadable"); }
if (release) {
  for (const [f, a] of Object.entries(release.artifacts ?? {})) if (listed.get(f) !== a.sha256) fail(`release.json: ${f} is not the file SHA256SUMS lists`);
  if (!release.artifacts?.["verifier.wasm"]) fail("release.json: no verifier.wasm");
}

// The signature: cosign's bundle holds a base64 signature over the SHA-256 of SHA256SUMS.
const bundlePath = join(dir, "SHA256SUMS.sigstore.json");
let sigOk = false;
try {
  const b = JSON.parse(readFileSync(bundlePath, "utf8"));
  const sig = Buffer.from(b.messageSignature.signature, "base64");
  const pub = createPublicKey(readFileSync(keyPath));
  sigOk = verify("sha256", readFileSync(join(dir, "SHA256SUMS")), pub, sig);
  if (b.messageSignature.messageDigest?.digest && Buffer.from(b.messageSignature.messageDigest.digest, "base64").toString("hex") !== sha(readFileSync(join(dir, "SHA256SUMS")))) { sigOk = false; }
} catch (e) { fail(`signature: ${e.message}`); }
if (!sigOk) fail("signature over SHA256SUMS does not verify under the given key"); else notes.push("signature over SHA256SUMS verifies under the given key");

if (wasmPath) {
  const h = sha(readFileSync(wasmPath));
  if (h === release?.artifacts?.["verifier.wasm"]?.sha256 && h === listed.get("verifier.wasm")) notes.push(`wasm ${h.slice(0, 16)} is the released verifier`);
  else fail(`wasm ${h.slice(0, 16)} is not the released verifier`);
}

if (rootPath) {
  const r = spawnSync(cosign, ["verify-blob", "--key", keyPath, "--bundle", bundlePath, "--trusted-root", rootPath, "--private-infrastructure", join(dir, "SHA256SUMS")], { encoding: "utf8" });
  if (r.error) fail(`transparency log: cosign could not run (${r.error.message})`);
  else if (r.status !== 0) fail(`transparency log: ${(r.stderr || r.stdout).trim().split("\n").pop()}`);
  else notes.push("transparency-log entry verified by cosign against the trusted root");
} else notes.push("transparency log: not checked (no --trusted-root given)");

for (const n of notes) console.log("ok   " + n);
for (const p of problems) console.log("FAIL " + p);
console.log(problems.length ? "RELEASE NOT VERIFIED" : "release verified");
process.exit(problems.length ? 1 : 0);
