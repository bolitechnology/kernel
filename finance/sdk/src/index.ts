// SPDX-License-Identifier: MIT OR Apache-2.0
// A typed client for the evidence routes of Boli, and the offline verifier. Test mode:
// nothing moves money. Uses the global fetch of Node 22.

export {
  verifyEvidenceBundle, verifyEvidenceExport, verifyReceiptOffline, keyCommitment,
  type EvidenceBundle, type EvidenceExport, type EvidenceVerdict, type ExportVerdict, type EvidenceKey, type EvidenceReceipt,
} from "../../../src/verifier/index.ts";
import type { EvidenceBundle, EvidenceExport, EvidenceVerdict, ExportVerdict, EvidenceReceipt } from "../../../src/verifier/index.ts";

export type SchemeId = "ed25519" | "ml-dsa-65" | "ml-dsa-87" | "slh-dsa-sha2-128s" | "slh-dsa-sha2-256s" | "ed25519+ml-dsa-65" | "ed25519+ml-dsa-87" | "ed25519+ml-dsa-65+slh-dsa-sha2-128s" | "ed25519+ml-dsa-87+slh-dsa-sha2-256s";
/** Schemes with state: a key is one-time or limited-use and needs a state ledger key. */
export type StatefulSchemeId = "xmss-sha2-10-256" | "wots-plus-sha2-256" | "ed25519+xmss-sha2-10-256";

export interface ClientOptions {
  baseUrl: string;
  /** An API key (`bm_test_...`) or an access token carrying `evidence:read` and `evidence:write`. */
  apiKey: string;
  fetch?: typeof fetch;
}

/** An answer with a status of 400 or more, as problem details. */
export class BoliError extends Error {
  readonly status: number;
  readonly code: string;
  readonly problem: Record<string, unknown>;
  constructor(status: number, problem: Record<string, unknown>) {
    super(String(problem["detail"] ?? problem["title"] ?? `HTTP ${status}`));
    this.status = status;
    this.code = String(problem["code"] ?? "unknown");
    this.problem = problem;
  }
}

export interface SchemeInfo {
  id: SchemeId | StatefulSchemeId | "es256"; classical: boolean; post_quantum: boolean; hybrid: boolean; default: boolean; note: string;
  family: string; state: "none" | "stateful" | "one-time"; key_uses: { kind: "unlimited" | "limited"; uses?: number }; sizes: { public_key: number | null; signature: number | null }; verification_venue: string[]; log_signer: boolean;
}
export interface AttesterKey { id: string; algorithm: string; public_key: string }
export interface StateRecord { key_id: string; index: number; request_sha256: string; status: "reserved" | "used" | "burned"; counter: number; attested_by: string; attestation: string }
export interface StateKeyView { id: string; scheme: string; uses: number; public_key: string | null; signer_key: AttesterKey; reserved: number; used: number; burned: number; free: number; counter: number; descriptor: unknown; test_mode: boolean }
export interface StateKeyDetail extends StateKeyView { records: StateRecord[]; ledger_operator_key: AttesterKey; ledger_check: { ok: boolean; records: number; first_bad: number | null; reason: string | null } }
export interface StateChange { record: StateRecord; receipt: EvidenceReceipt | null; created?: boolean; reserved: number; used: number; burned: number; free: number }
export interface PaymentRequestInput {
  request_id: string; agent_id: string; asset: string; amount: string; recipient: string; purpose?: string; at?: string; untrusted?: boolean;
  plan?: { from: string; transfers: { asset: string; amount: string; to: string }[]; approvals?: { asset: string; spender: string; amount: string }[]; evm?: { from: string; to: string; data: string; value?: string; chain_id?: number } };
  /** A one-time or stateful key the request will be signed with: the policy allows the request only if the state ledger can give it an index. */
  authority_key_id?: string;
}
/** An ERC-7730 clear-signing request: an EVM call or an EIP-712 message, optionally with your own descriptor. */
export interface ClearSignInput {
  kind: "calldata" | "eip712";
  chain_id?: number; to?: string; data?: string; from?: string; value?: string;
  typed_data?: Record<string, unknown>;
  descriptor?: Record<string, unknown>; includes?: Record<string, unknown>;
  tokens?: Record<string, { ticker: string; decimals: number }>; names?: Record<string, string>;
}
/** Either every line, or the reason nothing is shown. Never a guessed line. */
export type ClearSignResult =
  | { clear_signed: true; standard: "erc-7730"; kind: "calldata" | "eip712"; descriptor: { id: string | null; sha256: string; source: string }; context: { chain_id: number; address: string }; owner: string | null; contract_name: string | null; signature: string; intent: string | Record<string, string>; interpolated_intent: string | null; fields: { label: string; value: string }[]; lines: string[]; eip712?: { domain_separator: string; digest: string } }
  | { clear_signed: false; standard: "erc-7730"; reason: string; detail: string; lines: string[] };
export interface DecisionOutcome {
  outcome: "authorised" | "denied" | "needs_approval"; decision: string; rules: string[]; reasons: string[]; receipt: EvidenceReceipt;
  /** With `authority_key_id`: the key, scheme and state index on the receipt, and the canonical request the key signs. */
  authority?: { key_id: string; scheme: string; state_index: number | null; request_sha256: string } | null; signing_request?: Record<string, string>;
}
export interface DelegationView { id: string; log_id: string; agent_id: string; owner_id: string; policy: Record<string, unknown>; revoked: boolean; test_mode: boolean }
export interface InventoryItem { id: string; kind: "wallet" | "account" | "signing_key" | "webhook_key" | "other"; chain?: string; scheme: string; public_key_exposed?: boolean; scheme_changeable?: boolean; weight?: number }

export class BoliEvidenceClient {
  private readonly base: string;
  private readonly key: string;
  private readonly doFetch: typeof fetch;

  constructor(options: ClientOptions) {
    this.base = options.baseUrl.replace(/\/+$/, "");
    this.key = options.apiKey;
    this.doFetch = options.fetch ?? fetch;
  }

  private async call<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await this.doFetch(this.base + path, {
      method, headers: { authorization: `Bearer ${this.key}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    const json = text === "" ? {} : JSON.parse(text);
    if (res.status >= 400) throw new BoliError(res.status, json);
    return json as T;
  }

  listSchemes(): Promise<{ data: SchemeInfo[] }> { return this.call("GET", "/evidence/schemes"); }
  createLog(input: { scheme?: SchemeId; next_scheme?: SchemeId; checkpoint_scheme?: SchemeId } = {}): Promise<{ id: string; scheme: SchemeId; next_scheme: SchemeId | null; checkpoint_scheme: SchemeId | null }> { return this.call("POST", "/evidence/logs", input); }
  append(logId: string, action: string, detail?: unknown): Promise<Record<string, unknown>> { return this.call("POST", `/evidence/logs/${logId}/entries`, { action, detail }); }
  issueReceipt(logId: string, body: Record<string, unknown>): Promise<EvidenceReceipt> { return this.call("POST", `/evidence/logs/${logId}/receipts`, { body }); }
  rotate(logId: string, nextScheme?: SchemeId): Promise<Record<string, unknown>> { return this.call("POST", `/evidence/logs/${logId}/rotate`, nextScheme ? { next_scheme: nextScheme } : {}); }
  bundle(logId: string): Promise<EvidenceBundle> { return this.call("GET", `/evidence/logs/${logId}/bundle`); }
  anchor(logId: string): Promise<Record<string, unknown>> { return this.call("POST", `/evidence/logs/${logId}/anchors`, {}); }
  /** Signs a checkpoint of the log with its checkpoint key; naming a scheme makes or replaces that key. */
  signCheckpoint(logId: string, scheme?: SchemeId): Promise<Record<string, unknown>> { return this.call("POST", `/evidence/logs/${logId}/checkpoints`, scheme ? { scheme } : {}); }
  /** Makes an evidence record (a renewable long-term proof) over the log as it stands. */
  createRecord(logId: string): Promise<{ id: string; log_id: string; links: number; record: Record<string, unknown> }> { return this.call("POST", `/evidence/logs/${logId}/records`, {}); }
  listRecords(logId: string): Promise<{ data: Record<string, unknown>[] }> { return this.call("GET", `/evidence/logs/${logId}/records`); }
  getRecord(recordId: string): Promise<{ id: string; log_id: string; links: number; record: Record<string, unknown>; export: EvidenceExport | null }> { return this.call("GET", `/evidence/records/${recordId}`); }
  /** Adds a link to a record's renewal chain: a timestamp renewal, or a hash-tree renewal under another digest algorithm. */
  renewRecord(recordId: string, input: { kind?: "timestamp" | "hash_tree"; digest_alg?: "sha256" | "sha384" | "sha512" | "sha3-256" | "sha3-512" } = {}): Promise<{ id: string; links: number; record: Record<string, unknown> }> { return this.call("POST", `/evidence/records/${recordId}/renewals`, input); }
  verifyRecord(input: { record: unknown; objects?: Record<string, string>; weak_after?: Record<string, string>; now?: string }): Promise<Record<string, unknown>> { return this.call("POST", "/evidence/verify-record", input); }
  /** Moves a log to another signature scheme, renews its records and returns the signed drill report. */
  swapDrill(logId: string, scheme: SchemeId, nextScheme?: SchemeId): Promise<{ report: EvidenceReceipt; verdict: { valid: boolean; reason: string | null }; record_ids: string[] }> { return this.call("POST", `/evidence/logs/${logId}/swap-drill`, nextScheme ? { scheme, next_scheme: nextScheme } : { scheme }); }
  exportEvidence(logId: string): Promise<EvidenceExport> { return this.call("GET", `/evidence/logs/${logId}/export`); }
  verifyBundle(bundle: EvidenceBundle): Promise<EvidenceVerdict> { return this.call("POST", "/evidence/verify", bundle); }
  verifyExport(e: EvidenceExport): Promise<ExportVerdict> { return this.call("POST", "/evidence/verify-export", e); }
  createDelegation(input: { log_id: string; signed_terms: Record<string, unknown>; simulator?: boolean }): Promise<DelegationView> { return this.call("POST", "/evidence/delegations", input); }
  listDelegations(): Promise<{ data: DelegationView[] }> { return this.call("GET", "/evidence/delegations"); }
  getDelegation(id: string): Promise<DelegationView> { return this.call("GET", `/evidence/delegations/${id}`); }
  decide(delegationId: string, request: PaymentRequestInput): Promise<DecisionOutcome> { return this.call("POST", `/evidence/delegations/${delegationId}/decisions`, request); }
  approve(delegationId: string, requestId: string, assertion: Record<string, unknown>): Promise<DecisionOutcome> { return this.call("POST", `/evidence/delegations/${delegationId}/approvals`, { request_id: requestId, assertion }); }
  revoke(delegationId: string, assertion: Record<string, unknown>): Promise<DelegationView> { return this.call("POST", `/evidence/delegations/${delegationId}/revoke`, { assertion }); }
  checkIntent(request: PaymentRequestInput, plan: NonNullable<PaymentRequestInput["plan"]>): Promise<{ matches: boolean; mismatches: string[]; effects: unknown[]; clear_signing: string[] }> { return this.call("POST", "/evidence/simulations", { request, plan }); }
  clearSign(input: ClearSignInput): Promise<ClearSignResult> { return this.call("POST", "/evidence/clear-signing", input); }
  listClearSigningDescriptors(): Promise<{ data: Record<string, unknown>[]; schema_version: string; pinned_commit: string }> { return this.call("GET", "/evidence/clear-signing/descriptors"); }
  assess(inventory: InventoryItem[]): Promise<{ total: number; classical_only: number; hybrid_or_post_quantum: number; findings: Record<string, unknown>[]; note: string }> { return this.call("POST", "/evidence/assessments", { inventory }); }

  // One-time and stateful keys: the state ledger. Boli holds no secret; the signer keeps the key and attests its own state.
  registerStateKey(input: { key_id: string; scheme: string; uses?: number; public_key?: string; signer_key: AttesterKey }): Promise<StateKeyView> { return this.call("POST", "/evidence/state-keys", input); }
  listStateKeys(): Promise<{ data: StateKeyView[]; ledger_operator_key: AttesterKey }> { return this.call("GET", "/evidence/state-keys"); }
  getStateKey(keyId: string): Promise<StateKeyDetail> { return this.call("GET", `/evidence/state-keys/${keyId}`); }
  /** Reserve an index for a request before signing. The same request again returns the same index. */
  reserveStateIndex(keyId: string, input: { log_id: string; request_sha256: string; index?: number }): Promise<StateChange> { return this.call("POST", `/evidence/state-keys/${keyId}/reservations`, input); }
  /** Mark the index used from the signer's receipt: the request, its signature, and the signer's attested state. */
  recordStateUse(keyId: string, input: { log_id: string; request: Record<string, unknown>; signature: string; index: number; counter: number; attestation: string }): Promise<StateChange> { return this.call("POST", `/evidence/state-keys/${keyId}/uses`, input); }
  burnStateKey(keyId: string, input: { log_id: string; from_index?: number }): Promise<StateChange> { return this.call("POST", `/evidence/state-keys/${keyId}/burn`, input); }
}
