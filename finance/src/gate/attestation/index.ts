// SPDX-License-Identifier: MIT OR Apache-2.0
import type { AttestationEvidence, AttestationVerifier } from "../approver.ts";

export * from "./android.ts";
export * from "./webauthn.ts";
export * from "./apple.ts";
export * from "./tpm.ts";
export type { ChainOptions, StatusList } from "./chain.ts";

/** Routes evidence to the verifier registered for its `kind`. An unknown kind is refused. */
export class CompositeAttestationVerifier implements AttestationVerifier {
  private readonly m: Map<string, AttestationVerifier>;
  constructor(byKind: Record<string, AttestationVerifier>) { this.m = new Map(Object.entries(byKind)); }
  verify(e: AttestationEvidence, ctx: { challenge: string; approverId: string; deviceId: string; now: number }): { ok: boolean; reasons: string[] } {
    const v = this.m.get(e?.kind);
    return v ? v.verify(e, ctx) : { ok: false, reasons: ["no verifier for attestation kind " + String(e?.kind)] };
  }
}
