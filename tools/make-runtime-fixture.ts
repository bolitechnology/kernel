// SPDX-License-Identifier: MIT OR Apache-2.0
// Makes runtime/test/fixtures/attestation-swtpm.json: a runtime attestation of the example guard and a built
// verifier module, quoted by a software TPM started here. Never touches a hardware TPM.
//   RUNTIME_BIN=runtime/dist/measured-runtime RUNTIME_GUARD=runtime/dist/example-guard.component.wasm \
//   RUNTIME_VERIFIER=<verifier.wasm> node --experimental-strip-types tools/make-runtime-fixture.ts
// Needs swtpm and tpm2-tools. RUNTIME_TMP names a directory for the socket where the default one is not allowed.

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyRuntimeAttestation } from "../runtime/attestation.ts";
import { attest } from "../runtime/launcher.ts";

const bin = process.env.RUNTIME_BIN, guard = process.env.RUNTIME_GUARD, verifier = process.env.RUNTIME_VERIFIER;
const swtpm = ["/usr/bin/swtpm", "/usr/local/bin/swtpm"].find((p) => existsSync(p));
if (!bin || !guard || !verifier || !swtpm) { console.error("needs RUNTIME_BIN, RUNTIME_GUARD, RUNTIME_VERIFIER and swtpm"); process.exit(1); }

const dir = mkdtempSync(join(process.env.RUNTIME_TMP ?? tmpdir(), "kernel-fixture-"));
const sock = join(dir, "sock");
const tpm = spawn(swtpm, ["socket", "--tpm2", "--tpmstate", `dir=${dir}`, "--ctrl", `type=unixio,path=${sock}.ctrl`, "--server", `type=unixio,path=${sock}`, "--flags", "startup-clear"], { stdio: "ignore" });
try {
  for (let i = 0; i < 100 && !(existsSync(sock) && existsSync(`${sock}.ctrl`)); i++) await new Promise((r) => setTimeout(r, 50));
  const doc = attest({ bin, guard, verifier, tcti: `swtpm:path=${sock}`, state: join(dir, "state"), context: { service: "kernel.test", made_at: new Date().toISOString() } });
  const check = verifyRuntimeAttestation(doc, { trustedAttestationKeys: [doc.tpm.ak_public_pem] });
  if (!check.valid) throw new Error(`the new attestation does not verify: ${check.reason}`);
  writeFileSync(new URL("../runtime/test/fixtures/attestation-swtpm.json", import.meta.url), JSON.stringify(doc, null, 1) + "\n");
  console.log(`written: ${doc.format}, measurement ${doc.measurement.value}`);
} finally {
  tpm.kill();
  rmSync(dir, { recursive: true, force: true });
}
