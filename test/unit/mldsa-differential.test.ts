// SPDX-License-Identifier: MIT OR Apache-2.0
// Differential test: ML-DSA from @noble/post-quantum (the library behind the ml-dsa-65 scheme)
// against OpenSSL 3.5 or newer, a separate implementation. Each parameter set: keys from one
// shared seed, many random messages and contexts, noble signs and OpenSSL verifies, OpenSSL
// signs and noble verifies, and a changed message or context must fail in both. Skipped, with a
// printed reason, when the openssl command is missing or has no ML-DSA. node:crypto in the
// installed Node does not expose ML-DSA before Node 24.7, so it is not a second implementation here.

import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const SETS = [
  { name: "ML-DSA-44", lib: ml_dsa44, oid: 0x11, pk: 1312 },
  { name: "ML-DSA-65", lib: ml_dsa65, oid: 0x12, pk: 1952 },
  { name: "ML-DSA-87", lib: ml_dsa87, oid: 0x13, pk: 2592 },
] as const;

const version = spawnSync("openssl", ["version"]);
const algs = version.status === 0 ? spawnSync("openssl", ["list", "-signature-algorithms"]).stdout.toString() : "";
const skip = !/ML-DSA-65/i.test(algs) ? "openssl 3.5+ with ML-DSA not available: differential test skipped" : false;
const MESSAGES = Number(process.env["BOLI_DIFF_MESSAGES"] ?? 25);

let nodeHas = true;
try { generateKeyPairSync("ml-dsa-65" as never); } catch { nodeHas = false; }
if (!skip) console.log(`second implementation: ${version.stdout.toString().trim()}; node:crypto ML-DSA ${nodeHas ? "present" : "absent in " + process.version}`);

const der = (tag: number, body: Buffer) => {
  const n = body.length;
  return Buffer.concat([Buffer.from([tag]), n < 128 ? Buffer.from([n]) : Buffer.from([0x82, n >> 8, n & 255]), body]);
};
const algId = (oidLast: number) => der(0x30, Buffer.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oidLast]));
const spki = (oidLast: number, pk: Uint8Array) => der(0x30, Buffer.concat([algId(oidLast), der(0x03, Buffer.concat([Buffer.from([0]), pk]))]));
// RFC 9881 private key: PKCS#8 holding the 32-byte seed.
const pkcs8Seed = (oidLast: number, seed: Uint8Array) => der(0x30, Buffer.concat([Buffer.from([2, 1, 0]), algId(oidLast), der(0x04, Buffer.concat([Buffer.from([0x80, 0x20]), seed]))]));

test("noble and OpenSSL ML-DSA accept each other's signatures, both directions, and reject changes", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "mldsa-"));
  const ossl = (args: string[]) => spawnSync("openssl", args, { cwd: dir });
  const w = (f: string, b: Uint8Array) => writeFileSync(join(dir, f), b);
  let checks = 0;
  try {
    for (const s of SETS) {
      const seed = randomBytes(32);
      const kp = s.lib.keygen(seed);
      w("sk.der", pkcs8Seed(s.oid, seed));
      w("pk.der", spki(s.oid, kp.publicKey));
      // The same seed must give the same public key in both implementations.
      const derived = ossl(["pkey", "-inform", "DER", "-in", "sk.der", "-pubout", "-outform", "DER"]);
      assert.equal(derived.status, 0, derived.stderr.toString());
      assert.deepEqual(new Uint8Array(derived.stdout.subarray(-s.pk)), kp.publicKey, `${s.name} public key from seed`);
      for (let i = 0; i < MESSAGES; i++) {
        const msg = randomBytes(i === 0 ? 1 : 1 + Math.floor(Math.random() * 600));
        const ctx = (i % 3 === 0 ? "" : `c${i}`);
        w("m", msg);
        const opt = ["-pkeyopt", `context-string:${ctx}`];
        // noble signs, OpenSSL verifies
        const sig = s.lib.sign(msg, kp.secretKey, { context: Buffer.from(ctx) });
        w("sig", sig);
        const verifyArgs = ["pkeyutl", "-verify", "-pubin", "-inkey", "pk.der", "-keyform", "DER", "-rawin", "-in", "m", "-sigfile", "sig"];
        assert.equal(ossl([...verifyArgs, ...opt]).status, 0, `${s.name} noble->openssl #${i}`);
        // OpenSSL signs, noble verifies
        const signed = ossl(["pkeyutl", "-sign", "-inkey", "sk.der", "-keyform", "DER", "-rawin", "-in", "m", "-out", "sig2", ...opt]);
        assert.equal(signed.status, 0, signed.stderr.toString());
        const sig2 = new Uint8Array(readFileSync(join(dir, "sig2")));
        assert.equal(s.lib.verify(sig2, msg, kp.publicKey, { context: Buffer.from(ctx) }), true, `${s.name} openssl->noble #${i}`);
        // changes fail in both
        const bad = Buffer.from(msg); bad[0] = bad[0]! ^ 1; w("bad", bad);
        assert.equal(s.lib.verify(sig2, bad, kp.publicKey, { context: Buffer.from(ctx) }), false);
        assert.notEqual(ossl(["pkeyutl", "-verify", "-pubin", "-inkey", "pk.der", "-keyform", "DER", "-rawin", "-in", "bad", "-sigfile", "sig", ...opt]).status, 0);
        assert.equal(s.lib.verify(sig, msg, kp.publicKey, { context: Buffer.from(ctx + "x") }), false);
        assert.notEqual(ossl([...verifyArgs, "-pkeyopt", `context-string:${ctx}x`]).status, 0);
        checks += 6;
      }
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
  console.log(`differentially tested against ${version.stdout.toString().trim()}: ${SETS.length} parameter sets, ${MESSAGES} random messages each, ${checks} checks`);
});
