// SPDX-License-Identifier: MIT OR Apache-2.0
// The launcher itself, with the example guard (runtime/example-guard) and a built verifier module.
// Skipped unless these are set:
//   RUNTIME_BIN       runtime/dist/measured-runtime                     (runtime/build.sh)
//   RUNTIME_GUARD     runtime/dist/example-guard.component.wasm     (runtime/build.sh)
//   RUNTIME_VERIFIER  the verifier module built for wasm32-unknown-unknown (release/build.sh, or cargo build)
// The attestation test also needs swtpm and tpm2-tools; it never touches a hardware TPM. RUNTIME_TMP names a
// directory for the software TPM's socket where the default temporary directory is not allowed.

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { sha256Hex } from "../../common/canonical.ts";
import { measurementValue, verifyReceiptRuntime, verifyRuntimeAttestation } from "../attestation.ts";
import { attest, Launcher } from "../launcher.ts";

const BIN = process.env.RUNTIME_BIN, GUARD = process.env.RUNTIME_GUARD, VERIFIER = process.env.RUNTIME_VERIFIER;
const have = [BIN, GUARD, VERIFIER].every((p) => p && existsSync(p));
const swtpm = [process.env.SWTPM_BIN, "/usr/bin/swtpm", "/usr/local/bin/swtpm", "/opt/homebrew/bin/swtpm"]
  .find((p): p is string => Boolean(p && existsSync(p)));
const skip = have ? false : "needs RUNTIME_BIN, RUNTIME_GUARD and RUNTIME_VERIFIER";
const skipTpm = have && swtpm ? false : "needs the launcher files and swtpm";
const sha = (path: string) => sha256Hex(readFileSync(path));
const tmp = () => process.env.RUNTIME_TMP ?? tmpdir();

test("launcher: measures both modules and runs each in a fresh sandbox", { skip }, () => {
  const l = new Launcher({ bin: BIN!, guard: GUARD!, verifier: VERIFIER! });
  const m = l.measure();
  assert.deepEqual([m.guard_sha256, m.verifier_sha256], [sha(GUARD!), sha(VERIFIER!)]);
  assert.equal(m.value, measurementValue(sha(GUARD!), sha(VERIFIER!)));
  const about = l.run("guard", "about", {});
  assert.deepEqual(JSON.parse(about.output), { version: "example-guard/0.1.0", kinds: ["about", "echo"] });
  assert.equal(about.measurement, m.value);
  const echo = l.run("guard", "echo", { a: [1, "é"] });
  assert.equal(echo.output, JSON.stringify({ a: [1, "é"] }));
  assert.deepEqual([echo.input_sha256, echo.output_sha256], [sha256Hex(echo.output), sha256Hex(echo.output)]);
  // The verifier module answers in the same sandbox: the canonical form of a small document.
  const canon = JSON.parse(l.run("verifier", "canonical", { json: " { \"b\" : 1, \"a\" : 2 } " }).output) as { canonical: string };
  assert.equal(canon.canonical, "{\"a\":2,\"b\":1}");
  assert.equal(l.reference(), null);
});

test("launcher: a module of the wrong kind, a wrong measurement and a hardware TPM are refused", { skip }, () => {
  const dir = mkdtempSync(join(tmp(), "kernel-rt-"));
  try {
    assert.throws(() => new Launcher({ bin: BIN!, guard: VERIFIER!, verifier: VERIFIER! }).measure(), /not a component/);
    assert.throws(() => new Launcher({ bin: BIN!, guard: GUARD!, verifier: GUARD! }).measure(), /not a module/);
    const changed = join(dir, "guard.wasm");
    copyFileSync(GUARD!, changed);
    writeFileSync(changed, Buffer.concat([readFileSync(changed), Buffer.from([0, 4, 110, 111, 116, 101])])); // a custom section: still valid, another hash
    const good = new Launcher({ bin: BIN!, guard: GUARD!, verifier: VERIFIER! }).measure();
    const pinned = { format: "runtime-attestation/2", measurement: good, context: {}, tpm: {} } as any;
    assert.throws(() => new Launcher({ bin: BIN!, guard: changed, verifier: VERIFIER!, attestation: pinned }).run("guard", "about", {}), /not the expected/);
    assert.throws(() => attest({ bin: BIN!, guard: GUARD!, verifier: VERIFIER!, tcti: "device:/dev/tpm0", state: join(dir, "s"), context: {} }), /hardware TPM/);
    assert.throws(() => attest({ bin: BIN!, guard: GUARD!, verifier: VERIFIER!, tcti: "tabrmd:", state: join(dir, "s"), context: {} }), /hardware TPM/);
    assert.throws(() => attest({ bin: BIN!, guard: GUARD!, verifier: VERIFIER!, tcti: "swtpm:path=/nonexistent", state: join(dir, "s"), context: { "Bad-Name": "x" } }), /lower-case/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

async function withSoftwareTpm<T>(fn: (tcti: string, dir: string) => Promise<T> | T): Promise<T> {
  const dir = mkdtempSync(join(tmp(), "kernel-swtpm-"));
  const sock = join(dir, "sock");
  const tpm = spawn(swtpm!, ["socket", "--tpm2", "--tpmstate", `dir=${dir}`, "--ctrl", `type=unixio,path=${sock}.ctrl`, "--server", `type=unixio,path=${sock}`, "--flags", "startup-clear"], { stdio: "ignore" });
  const closed = new Promise<void>((resolve) => tpm.once("close", () => resolve()));
  try {
    // A socket file can exist while the software TPM is still starting.
    // Probe only this fresh emulator with a read-only capability request.
    const transport = "swtpm:path=" + sock;
    const deadline = Date.now() + 12000;
    let ready = false;
    let lastFailure: unknown;
    while (!ready && tpm.exitCode === null && tpm.signalCode === null && Date.now() < deadline) {
      if (existsSync(sock) && existsSync(sock + ".ctrl")) {
        try {
          execFileSync("tpm2_getcap", ["-T", transport, "properties-fixed"], { stdio: "ignore", timeout: 2500 });
          ready = true;
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code === "ENOENT") throw e;
          lastFailure = e;
        }
      }
      if (!ready) await new Promise((r) => setTimeout(r, 125));
    }
    if (!ready) throw Error("The new software TPM was unavailable for a read-only capability check.", { cause: lastFailure });
    return await fn(transport, dir);
  } finally {
    tpm.kill();
    await closed; // The emulator saves its final state before exiting.
    rmSync(dir, { recursive: true, force: true });
  }
}

test("launcher: attest with a software TPM; a restart does not extend twice; a lost event log is found out", { skip: skipTpm }, async () => {
  await withSoftwareTpm((tcti, dir) => {
    const state = join(dir, "state");
    const files = { bin: BIN!, guard: GUARD!, verifier: VERIFIER! };
    const first = attest({ ...files, tcti, state, context: { service: "kernel.test", made_at: "2026-12-07T10:00:00.000Z" } });
    const pinned = { trustedAttestationKeys: [first.tpm.ak_public_pem], guardSha256: sha(GUARD!), verifierSha256: sha(VERIFIER!) };
    assert.equal(verifyRuntimeAttestation(first, pinned).reason, null);
    assert.equal(first.tpm.event_log.length, 1);
    assert.equal(attest({ ...files, tcti, state, context: { service: "kernel.test" } }).tpm.event_log.length, 1);
    rmSync(join(state, "pcr15.log"));
    const lost = attest({ ...files, tcti, state, context: { service: "kernel.test" } });
    assert.equal(verifyRuntimeAttestation(lost, pinned).reason, "pcr_mismatch", "the TPM remembers the earlier extend although the log does not");
    writeFileSync(join(state, "pcr15.log"), `${first.measurement.value}\n${first.measurement.value}\n`);
    const again = attest({ ...files, tcti, state, context: { service: "kernel.test" } });
    assert.equal(verifyRuntimeAttestation(again, pinned).reason, null);
    // A receipt body that carries the launcher's reference checks against this attestation and no other.
    const l = new Launcher({ ...files, attestation: again });
    assert.equal(verifyReceiptRuntime({ runtime_attestation: l.reference() }, again, pinned).reason, null);
    assert.equal(verifyReceiptRuntime({ runtime_attestation: l.reference() }, first, pinned).reason, "receipt_names_another_attestation");
  });
});
