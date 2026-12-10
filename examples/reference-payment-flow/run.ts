// SPDX-License-Identifier: MIT OR Apache-2.0
// Reference payment flow. Fixtures only, no network.
//   node --experimental-strip-types --disable-warning=ExperimentalWarning examples/reference-payment-flow/run.ts [file.pain001.xml declared_minor]
// For each pain.001 file: Gate (provenance, simulation diff via Pain001Reader, policy/authority, tiers), then hold,
// two-approver release over the approval digest, a signed hybrid (Ed25519 + ML-DSA-65) receipt, offline verification,
// tamper rejection and replay refusal.

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { canonicalJson, sha256Hex } from "../../common/canonical.ts";
import { Gate, instructionDigest, instructionMessage } from "../../finance/src/gate/gate.ts";
import type { Authority, GateResult, Instruction } from "../../finance/src/gate/gate.ts";
import { approvalMessage } from "../../finance/src/gate/approver.ts";
import type { Approval, ApprovalPolicy, DeviceClass, TrustedApprover } from "../../finance/src/gate/approver.ts";
import { Pain001Reader, readPain001 } from "../../finance/src/policy/pain001.ts";
import { NoopChainAdapter } from "../../finance/src/chains/adapter.ts";
import type { ChainAdapter, SignedReceipt } from "../../finance/src/chains/adapter.ts";
import { generateKey } from "../../src/signer/schemes.ts";
import { verifyReceiptOffline } from "../../src/verifier/index.ts";
import type { EvidenceKey } from "../../src/verifier/index.ts";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const T0 = Date.parse("2026-12-10T12:00:00Z");
const GOOD_IBAN = "DE89370400440532013000"; // the one beneficiary on the allow list
const HYBRID = "ed25519+ml-dsa-65";

export interface FixtureReport {
  file: string;
  decision: "allow" | "hold" | "refuse";
  reasons: string[];
  tier?: string;
  approvalDigest?: string;
  released: boolean;
  receipt?: SignedReceipt;
  txRef?: string;
  verifyOk?: boolean;
  tamperRejected?: { amount: string; rehashed: string };
  replay?: { instruction: string; release: string; submit: string };
}
export interface FlowReport { lines: string[]; fixtures: FixtureReport[] }

type Dev = { id: string; cls: DeviceClass; dev: string; ed: ReturnType<typeof generateKey>; pq: ReturnType<typeof generateKey> };
const mkDev = (id: string, cls: DeviceClass, dev: string): Dev => ({ id, cls, dev, ed: generateKey("ed25519"), pq: generateKey("ml-dsa-65") });
const trusted = (d: Dev): TrustedApprover => ({ id: d.id, deviceClass: d.cls, deviceId: d.dev, keys: [{ alg: "ed25519", publicKey: d.ed.publicKey }, { alg: "ml-dsa-65", publicKey: d.pq.publicKey }] });
function approve(d: Dev, digest: string): Approval {
  const m = approvalMessage(digest);
  return { digest, approverId: d.id, algs: ["ed25519", "ml-dsa-65"], signatures: [d.ed.sign(m), d.pq.sign(m)], deviceClass: d.cls };
}
const short = (h: string) => h.slice(0, 12) + "...";

/** Runs the flow for the given fixtures. Pure apart from reading the fixture files. */
export async function runFlow(fixtures?: { file: string; declared_minor: string }[], adapter: ChainAdapter = new NoopChainAdapter()): Promise<FlowReport> {
  const list = fixtures ?? (JSON.parse(readFileSync(HERE + "fixtures/manifest.json", "utf8")) as { fixtures: { file: string; declared_minor: string }[] }).fixtures;
  const lines: string[] = [];
  const say = (s = "") => { lines.push(s); };
  const clock = { t: T0 };

  // Keys: fixtures generated per run. The requester, the two approvers and the receipt signer all use real signatures.
  const requester = generateKey(HYBRID);
  const hsm = mkDev("bob-hsm", "hsm", "hsm-1"), ext = mkDev("carol-ext", "external-clear-signing", "ext-1");
  const approval: ApprovalPolicy = { approvers: [trusted(hsm), trusted(ext)], high_tier_amount: "200000", ttl_seconds: 3600 };
  const authority: Authority = {
    id: "auth-eur-1", principal: "treasury-agent", asset: "EUR", per_tx_cap: "5000000", window_cap: "10000000", window_seconds: 86400,
    hold_at_or_above: "100000", hold_delay_seconds: 600, allow_recipients: [GOOD_IBAN], expires_at: "2026-12-11T12:00:00Z",
    quorum: { version: "boli-quorum-v1", k: 1, min_schemes: 1, signers: [] }, approval,
  };
  const gate = new Gate({ principals: [{ id: "treasury-agent", scheme: HYBRID, public_key: requester.publicKey }], authorities: [authority], simulator: new Pain001Reader(), clock: () => clock.t });
  const receiptKey = generateKey(HYBRID);
  const evKey: EvidenceKey = { id: "receipt-key-1", purpose: "receipt", algorithm: HYBRID, public_key: receiptKey.publicKey, valid_from: "2026-12-01T00:00:00Z", valid_to: null, revoked_at: null };
  const makeReceipt = (body: Record<string, unknown>): SignedReceipt => {
    const canonical = canonicalJson(body);
    return { id: "rcpt-" + sha256Hex(canonical).slice(0, 12), body, body_sha256: sha256Hex(canonical), signature: receiptKey.sign(new TextEncoder().encode(canonical)), signature_alg: HYBRID, key_id: evKey.id, issued_at: new Date(clock.t).toISOString() };
  };

  say("Reference payment flow (fixtures only, no network, attestation faked, nothing sent to a bank or chain)");
  say("Policy: " + authority.id + ", EUR, allow-list [" + GOOD_IBAN + "], hold at EUR 1000.00, high tier (2 approvers, 2 devices) from EUR 2000.00 or a new payee");
  const reports: FixtureReport[] = [];
  let n = 0;

  for (const f of list) {
    n++;
    const xml = readFileSync(existsSync(f.file) ? f.file : HERE + "fixtures/" + f.file, "utf8");
    const t = readPain001(xml)[0]!;
    say();
    say("== " + f.file + " ==");
    say("document : pay " + t.amount + " " + t.currency + " to " + t.creditor_name + " " + t.creditor_account + " (" + t.reference + ")");
    say("declared : the agent says it is paying " + f.declared_minor + " minor units to " + t.creditor_account);
    const inst: Instruction = {
      request: { requestId: "req-" + n, agentId: "treasury-agent", asset: t.currency, amount: BigInt(f.declared_minor), recipient: t.creditor_account, at: new Date(clock.t).toISOString(), plan: { from: t.debtor_account, transfers: [], pain001: xml } },
      source: { kind: "channel", principal: "treasury-agent" }, nonce: "nonce-" + n, issued_at: new Date(clock.t).toISOString(),
    };
    inst.signature = requester.sign(instructionMessage(instructionDigest(inst)));
    const r: GateResult = await gate.evaluate(inst);
    const rep: FixtureReport = { file: f.file, decision: r.decision, reasons: r.reasons, released: false };
    reports.push(rep);
    say("gate     : " + r.decision.toUpperCase() + (r.reasons.length ? " - " + r.reasons.join(" ") : ""));

    if (r.decision === "refuse") { say("result   : refused before anything was signed; no receipt, no payment"); continue; }
    if (r.decision === "allow") { say("result   : allowed without hold"); continue; }

    const hold = r.hold!;
    rep.tier = hold.approval!.tier; rep.approvalDigest = hold.approval!.digest;
    say("hold     : " + hold.id + ", earliest release " + hold.release_not_before);
    say("needs    : " + hold.needs);
    say("shown    : " + hold.approval!.display);
    say("digest   : " + short(hold.approval!.digest) + " (binds tx bytes, nonce, policy, expiry, displayed text)");
    const flagged = r.reasons.some((x) => /looks like/.test(x));
    const early = gate.release(hold.id, null, [approve(hsm, hold.approval!.digest)]);
    say("early    : one approval before the delay -> " + early.decision.toUpperCase() + " (" + early.reasons[0] + ")");
    clock.t += 601_000;
    const one = gate.release(hold.id, null, [approve(hsm, hold.approval!.digest)]);
    say("one      : delay passed, one approver -> " + one.decision.toUpperCase() + " (" + one.reasons[0] + ")");
    if (flagged) {
      say("result   : look-alike beneficiary; the approvers decline, the hold stays pending, no receipt, no payment");
      continue;
    }
    const done = gate.release(hold.id, null, [approve(hsm, hold.approval!.digest), approve(ext, hold.approval!.digest)]);
    say("two      : bob-hsm + carol-ext over the digest -> " + done.decision.toUpperCase() + ", approvers " + (done.receipt_input.approvers ?? []).join(", "));
    if (done.decision !== "allow") continue;
    rep.released = true;

    const receipt = makeReceipt({ type: "boli-payment-receipt-v1", decision: done.receipt_input, signing_request: done.signing_request, approval_digest: hold.approval!.digest, approval_tier: hold.approval!.tier, instruction_pain001_sha256: sha256Hex(xml) });
    rep.receipt = receipt;
    say("receipt  : " + receipt.id + " signed " + receipt.signature_alg + " (sig " + receipt.signature.length + " chars)");
    const v = verifyReceiptOffline(receipt, [evKey]);
    rep.verifyOk = v.valid;
    say("verify   : offline verifier -> " + (v.valid ? "VALID" : "INVALID " + v.reason));

    const body = JSON.parse(JSON.stringify(receipt.body)) as { signing_request: { amount: string } };
    body.signing_request.amount = "2";
    const t1 = verifyReceiptOffline({ ...receipt, body }, [evKey]);
    const t2 = verifyReceiptOffline({ ...receipt, body, body_sha256: sha256Hex(canonicalJson(body)) }, [evKey]);
    rep.tamperRejected = { amount: String(t1.reason), rehashed: String(t2.reason) };
    say("tamper   : amount edited -> " + (t1.valid ? "ACCEPTED (bad)" : "rejected: " + t1.reason) + "; edited and re-hashed -> " + (t2.valid ? "ACCEPTED (bad)" : "rejected: " + t2.reason));

    // Same nonce, freshly dated and re-signed, so the staleness check cannot be what stops it.
    const resent: Instruction = { ...inst, issued_at: new Date(clock.t).toISOString() };
    resent.signature = requester.sign(instructionMessage(instructionDigest(resent)));
    const again = await gate.evaluate(resent);
    let relAgain = "released twice (bad)";
    try { gate.release(hold.id, null, [approve(hsm, hold.approval!.digest), approve(ext, hold.approval!.digest)]); } catch (e) { relAgain = "refused: " + (e as Error).message; }
    rep.txRef = await adapter.submit(receipt);
    const ref2 = await adapter.submit(receipt);
    rep.replay = { instruction: again.decision + ": " + again.reasons[0], release: relAgain, submit: ref2 === rep.txRef ? "same txRef, no second submission" : "different txRef (bad)" };
    say("replay   : same nonce, fresh date and signature -> " + rep.replay.instruction);
    say("replay   : same hold released again -> " + rep.replay.release);
    say("chain    : adapter " + adapter.id + " submit -> " + rep.txRef + "; resubmit -> " + rep.replay.submit);
  }
  say();
  say("audit    : " + gate.audit.length + " gate records, hash-chained");
  return { lines, fixtures: reports };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [file, declared] = process.argv.slice(2);
  const rep = await runFlow(file && declared ? [{ file, declared_minor: declared }] : undefined);
  console.log(rep.lines.join("\n"));
}
