// SPDX-License-Identifier: MIT OR Apache-2.0
// Runs every TypeScript test of the kernel packages (common, attest, runtime, trusted-view) with node:test.
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const files = ["common", "attest", "runtime", "trusted-view"]
  .map((d) => join(d, "test"))
  .filter((d) => existsSync(join(root, d)))
  .flatMap((d) => readdirSync(join(root, d)).filter((f) => f.endsWith(".test.ts")).sort().map((f) => join(d, f)));
const r = spawnSync(process.execPath, ["--experimental-strip-types", "--disable-warning=ExperimentalWarning", "--test", ...files], { cwd: root, stdio: "inherit" });
process.exit(r.status ?? 1);
