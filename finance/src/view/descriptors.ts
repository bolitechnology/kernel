// SPDX-License-Identifier: MIT OR Apache-2.0
// Descriptors for the trusted view: what a person is shown about a request that needs their decision.
//
// A descriptor lists labelled fields; each field points into the transaction the receipt signed
// (RFC 6901 pointer), so the lines on screen are read from signed bytes, never from the page that
// hosts the view. A receipt names its descriptor by hash. The money descriptors cover exactly what
// the calldata reader (evm-calldata.ts) can decode: an ERC-20 transfer, a transferFrom, and an
// approval. A swap, or any call the reader cannot describe, has no descriptor and is not shown.
// The bank descriptor covers one ISO 20022 credit transfer read from a pain.001 document (pain001.ts).

import type { Descriptor } from "../../../trusted-view/descriptor.ts";
import type { Effect } from "../policy/clear-signing.ts";


export const DESCRIPTORS: Record<string, Descriptor> = {
  "money.transfer.v1": {
    id: "money.transfer.v1", title: "Send payment",
    fields: [
      { label: "Amount", pointer: "/amount", format: "amount", currency_pointer: "/asset" },
      { label: "From", pointer: "/from" },
      { label: "To", pointer: "/to" },
    ],
  },
  "money.approval.v1": {
    id: "money.approval.v1", title: "Let another account spend your funds",
    fields: [
      { label: "Spender", pointer: "/spender" },
      { label: "Up to", pointer: "/amount", format: "amount", currency_pointer: "/asset" },
    ],
  },
  "bank.credit-transfer.v1": {
    id: "bank.credit-transfer.v1", title: "Approve a bank payment",
    fields: [
      { label: "Amount", pointer: "/amount", format: "amount", currency_pointer: "/currency" },
      { label: "Pay to", pointer: "/creditor_name" },
      { label: "Account", pointer: "/creditor_account" },
      { label: "Their bank", pointer: "/creditor_agent" },
      { label: "From", pointer: "/debtor_name" },
      { label: "From account", pointer: "/debtor_account" },
      { label: "Reference", pointer: "/reference" },
      { label: "Pay on", pointer: "/requested_date" },
      { label: "Payment id", pointer: "/end_to_end_id" },
    ],
  },
  "console.key-create.v1": {
    id: "console.key-create.v1", title: "Create an API key",
    fields: [
      { label: "Mode", pointer: "/mode" },
      { label: "Label", pointer: "/label" },
      { label: "Can move money", pointer: "/moves_value" },
      { label: "Permissions", pointer: "/scopes" },
      { label: "Requests a minute", pointer: "/quota_per_minute" },
      { label: "Expires", pointer: "/expires_at" },
    ],
  },
  "console.key-revoke.v1": {
    id: "console.key-revoke.v1", title: "Revoke an API key",
    fields: [
      { label: "Key", pointer: "/key_id" },
      { label: "Label", pointer: "/label" },
      { label: "Mode", pointer: "/mode" },
      { label: "Permissions", pointer: "/scopes" },
    ],
  },
  "console.terms-activate.v1": {
    id: "console.terms-activate.v1", title: "Put Terms in force for an agent",
    fields: [
      { label: "Terms", pointer: "/terms_id" },
      { label: "Agent", pointer: "/agent_id" },
      { label: "Asset", pointer: "/asset" },
      { label: "Largest single payment", pointer: "/per_payment_cap" },
      { label: "Largest total in a window", pointer: "/period_cap" },
      { label: "Needs your approval above", pointer: "/approval_above" },
      { label: "Only these recipients", pointer: "/allowed_recipients" },
      { label: "Never these recipients", pointer: "/denied_recipients" },
      { label: "Ends", pointer: "/expires_at" },
    ],
  },
};


/**
 * The descriptor and transaction for a simulated plan, or null when the plan is not exactly one
 * effect the descriptors cover (no effects, several, or a call the reader cannot describe).
 */
export function moneyStatement(effects: Effect[]): { descriptor: Descriptor; transaction: Record<string, string> } | null {
  if (effects.length !== 1) return null;
  const e = effects[0]!;
  if (e.type === "transfer" && e.instruction) return { descriptor: DESCRIPTORS["bank.credit-transfer.v1"]!, transaction: e.instruction };
  if (e.type === "transfer") return { descriptor: DESCRIPTORS["money.transfer.v1"]!, transaction: { kind: "transfer", asset: e.asset, amount: e.amount, from: e.from, to: e.to } };
  if (e.type === "approval") return { descriptor: DESCRIPTORS["money.approval.v1"]!, transaction: { kind: "approval", asset: e.asset, spender: e.spender, amount: e.amount } };
  return null;
}
