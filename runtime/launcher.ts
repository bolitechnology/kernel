// SPDX-License-Identifier: MIT OR Apache-2.0
// The client side of the measured runtime: starts the launcher (runtime/host, `measured-runtime`) for one guard
// component and one verifier module, asks for the measurement, runs an operation in a fresh sandbox, and makes
// the attestation. What the guard decides is not this file's business: a guard is any import-free component
// that exports `run(kind, input) -> output` (runtime/wit/guard.wit). Interface: spec/RUNTIME.md.

import { execFileSync } from "node:child_process";
import { runtimeAttestationSha256, type RuntimeAttestation, type RuntimeReference } from "./attestation.ts";

export interface LauncherAnswer { output: string; input_sha256: string; output_sha256: string; measurement: string }

export interface LauncherOptions {
  /** The launcher binary. */
  bin: string;
  /** The guard: a WebAssembly component that imports nothing. */
  guard: string;
  /** The verifier: a core WebAssembly module that imports nothing. */
  verifier: string;
  /** The attestation made for these two modules, if there is one. Runs are then refused unless the measurement is the attested one. */
  attestation?: RuntimeAttestation | null;
}

export class Launcher {
  readonly bin: string;
  readonly guardPath: string;
  readonly verifierPath: string;
  readonly attestation: RuntimeAttestation | null;

  constructor(o: LauncherOptions) {
    this.bin = o.bin;
    this.guardPath = o.guard;
    this.verifierPath = o.verifier;
    this.attestation = o.attestation ?? null;
  }

  private exec(args: string[], input?: string): string {
    return execFileSync(this.bin, [...args, "--guard", this.guardPath, "--verifier", this.verifierPath], { input, encoding: "utf8", timeout: 30_000, maxBuffer: 32 * 1024 * 1024, stdio: ["pipe", "pipe", "pipe"] });
  }

  measure(): RuntimeAttestation["measurement"] {
    return JSON.parse(this.exec(["measure"])) as RuntimeAttestation["measurement"];
  }

  /** Runs one operation in a fresh sandbox. Throws when the launcher refuses (wrong measurement, a trap, a limit). */
  run(target: "guard" | "verifier", kind: string, input: unknown): LauncherAnswer {
    const expect = this.attestation ? ["--expect", this.attestation.measurement.value] : [];
    const line = this.exec(["run", ...expect], JSON.stringify({ target, kind, input: JSON.stringify(input) }) + "\n");
    const answer = JSON.parse(line) as { ok: boolean; error?: string } & LauncherAnswer;
    if (!answer.ok) throw new Error(`The measured runtime refused: ${answer.error}`);
    return answer;
  }

  /** The reference a receipt carries, or null when there is no attestation to point at. */
  reference(): RuntimeReference | null {
    const a = this.attestation;
    return a ? { attestation_sha256: runtimeAttestationSha256(a), measurement: a.measurement.value, guard_sha256: a.measurement.guard_sha256 } : null;
  }
}

/** Runs `attest`: extends the measurement into a PCR and returns the quote over it. A hardware TPM is refused unless allowed. */
export function attest(o: { bin: string; guard: string; verifier: string; tcti: string; state: string; context: Record<string, string>; allowHardwareTpm?: boolean }): RuntimeAttestation {
  for (const [k, v] of Object.entries(o.context)) if (typeof v !== "string" || !/^[a-z_]+$/.test(k)) throw new Error("context values are strings and its names are lower-case words");
  const out = execFileSync(o.bin, ["attest", "--guard", o.guard, "--verifier", o.verifier, "--tcti", o.tcti, "--state", o.state, "--context", JSON.stringify(o.context), ...(o.allowHardwareTpm ? ["--allow-hardware-tpm"] : [])], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  return JSON.parse(out) as RuntimeAttestation;
}
