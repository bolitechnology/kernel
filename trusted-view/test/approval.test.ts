// SPDX-License-Identifier: MIT OR Apache-2.0
// A view decision as the approval of one held action (spec/TRUSTED-VIEW.md, section 5), and the vendoring tool.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { canonicalJson, sha256Hex } from "../../common/canonical.ts";
import { actionDigest, verifyApproval } from "../host/approval.ts";

const action = { tool: "send_report", args: { to: "team", pages: 3 } };

async function viewAnswer(result: Record<string, unknown>) {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
  const key = Buffer.from(await crypto.subtle.exportKey("raw", pair.publicKey)).toString("base64");
  const canonical = canonicalJson(result);
  const sig = Buffer.from(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, Buffer.from(canonical))).toString("base64");
  return { key, message: { type: "result" as const, result_canonical: canonical, signature: sig, public_key: key } };
}

test("the digest of an action is the hash of its canonical form", async () => {
  assert.equal(await actionDigest(action), sha256Hex(canonicalJson(action)));
  await assert.rejects(actionDigest({ amount: 1.5 }));
});

test("a decision releases a held action only when approved, for this hold and this action", async () => {
  const digest = await actionDigest(action);
  const base = { v: 1, nonce: "hold-1", decision: "approved", reason: null, receipt_id: null, descriptor_sha256: null, transaction_sha256: digest, verifier_sha256: "ab".repeat(32) };
  const good = await viewAnswer(base);
  assert.equal((await verifyApproval(good.message, { nonce: "hold-1", digest })).ok, true);
  assert.equal((await verifyApproval(good.message, { nonce: "hold-1", digest, announcedKey: good.key })).ok, true);
  assert.deepEqual(await verifyApproval(good.message, { nonce: "hold-2", digest }), { ok: false, reason: "nonce" });
  assert.deepEqual(await verifyApproval(good.message, { nonce: "hold-1", digest: await actionDigest({ ...action, tool: "delete_all" }) }), { ok: false, reason: "digest" });
  assert.deepEqual(await verifyApproval(good.message, { nonce: "hold-1", digest: "" }), { ok: false, reason: "digest" });
  assert.deepEqual(await verifyApproval(good.message, { nonce: "hold-1", digest, announcedKey: (await viewAnswer(base)).key }), { ok: false, reason: "key" });
  assert.deepEqual(await verifyApproval({ ...good.message, result_canonical: good.message.result_canonical.replace("hold-1", "hold-9") }, { nonce: "hold-9", digest }), { ok: false, reason: "signature" });
  for (const decision of ["rejected", "invalid"]) {
    const other = await viewAnswer({ ...base, decision });
    assert.deepEqual(await verifyApproval(other.message, { nonce: "hold-1", digest }), { ok: false, reason: "decision" });
  }
  assert.deepEqual(await verifyApproval({} as any, { nonce: "hold-1", digest }), { ok: false, reason: "shape" });
});

test("the vendoring tool copies what a manifest names, writes the lock, and the check sees a changed file", (t) => {
  const tool = fileURLToPath(new URL("../../tools/vendor-kernel.mjs", import.meta.url));
  const root = mkdtempSync(join(tmpdir(), "kernel-consumer-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(root, "kernel.vendor.json"), JSON.stringify({ dir: "third/vendor", paths: ["common/canonical.ts", "trusted-view/host"] }));
  const made = spawnSync(process.execPath, [tool, root], { encoding: "utf8" });
  if (made.status === 1 && made.stderr.includes("uncommitted changes")) return t.skip("the kernel checkout has uncommitted changes");
  assert.equal(made.status, 0, made.stderr);
  const lock = JSON.parse(readFileSync(join(root, "third/vendor/kernel.lock.json"), "utf8")) as { kernel_commit: string; files: Record<string, string> };
  assert.match(lock.kernel_commit, /^[0-9a-f]{40}$/);
  assert.deepEqual(Object.keys(lock.files).sort(), ["kernel/LICENSE-APACHE", "kernel/LICENSE-MIT", "kernel/NOTICE", "kernel/common/canonical.ts", "kernel/tools/vendor-kernel.mjs", "kernel/trusted-view/host/approval.ts", "kernel/trusted-view/host/view.ts"]);
  const vendored = join(root, "third/vendor/kernel/tools/vendor-kernel.mjs");
  const clean = spawnSync(process.execPath, [vendored, "--check", root], { encoding: "utf8" });
  assert.equal(clean.status, 0, clean.stderr);
  assert.match(clean.stdout, /matches kernel.lock.json/);
  writeFileSync(join(root, "third/vendor/kernel/common/canonical.ts"), "// edited\n");
  const bad = spawnSync(process.execPath, [vendored, "--check", root], { encoding: "utf8" });
  if (process.platform !== "win32") {
    const alias = join(root, "check.mjs");
    symlinkSync(vendored, alias);
    const throughAlias = spawnSync(process.execPath, [alias, "--check", root], { encoding: "utf8" });
    assert.equal(throughAlias.status, 1);
    assert.match(throughAlias.stderr, /changed: kernel\/common\/canonical\.ts/);
  }
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /changed: kernel\/common\/canonical\.ts/);
});
