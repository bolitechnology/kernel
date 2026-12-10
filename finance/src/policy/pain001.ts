// SPDX-License-Identifier: MIT OR Apache-2.0
// A reader for ISO 20022 customer credit transfer initiations (pain.001). It turns the instruction
// document a firm's payment system produced into effects, so what is shown and checked is what the
// document says, not what a side list claims. It does NOT talk to a bank and sends nothing: the
// input is the document, the output is effects for the policy, the trusted view and the receipt.
// Test mode.
//
// Scope: one transaction per approval. A document with several transactions yields several
// effects, and the firewall refuses it (one transfer is asked for at a time): split the batch.
// Read: debtor name and account, creditor name and account, creditor agent (BIC) when given,
// instructed amount and currency, end-to-end id, unstructured or creditor reference, requested
// execution date. Anything the reader cannot read with certainty is an error, never a guess.

import { sha256Hex } from "../../../common/canonical.ts";
import type { Effect, SimulationResult, Simulator } from "./clear-signing.ts";
import type { TxPlan } from "./plan.ts";

export class Pain001Error extends Error {}

/** One credit transfer as the document states it. Every value is a string a person can be shown. */
export interface CreditTransfer {
  message_id: string;
  end_to_end_id: string;
  /** The amount exactly as written, for example "1250.00". */
  amount: string;
  currency: string;
  /** The amount in the currency's minor units (ISO 4217 exponent), for limits. */
  amount_minor: string;
  debtor_name: string;
  debtor_account: string;
  creditor_name: string;
  creditor_account: string;
  creditor_agent: string;
  reference: string;
  /** ISO date, YYYY-MM-DD. */
  requested_date: string;
}

const NOT_GIVEN = "not given";
const MAX_BYTES = 256 * 1024;
const MAX_TEXT = 140;

// ---- a small, strict XML reader: elements, text, attributes, the five predefined entities and numeric references.
// No DOCTYPE, no processing instructions other than the XML declaration, no CDATA, no mixed content.

interface Node { name: string; attrs: Record<string, string>; children: Node[]; text: string }

const local = (qname: string): string => qname.slice(qname.indexOf(":") + 1);

function unescape(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|[a-z]+);/g, (_m, e: string) => {
    if (e === "amp") return "&";
    if (e === "lt") return "<";
    if (e === "gt") return ">";
    if (e === "quot") return '"';
    if (e === "apos") return "'";
    if (e[0] === "#") {
      const cp = e[1] === "x" ? Number.parseInt(e.slice(2), 16) : Number.parseInt(e.slice(1), 10);
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) throw new Pain001Error("The document has a character reference outside Unicode.");
      return String.fromCodePoint(cp);
    }
    throw new Pain001Error(`The document uses an entity this reader does not accept (&${e};).`);
  });
}

function parseXml(text: string): Node {
  if (text.length > MAX_BYTES) throw new Pain001Error("The document is larger than this reader accepts.");
  if (/<!DOCTYPE|<!ENTITY|<!\[CDATA\[/i.test(text)) throw new Pain001Error("The document has a DOCTYPE, an entity declaration or a CDATA section, which this reader refuses.");
  let i = 0;
  const src = text.replace(/^\ufeff/, "");
  const decl = /^\s*<\?xml[^?]*\?>/.exec(src);
  if (decl) i = decl[0].length;
  const stack: Node[] = [];
  let root: Node | null = null;
  const tag = /<(\/?)([A-Za-z_][\w.\-]*(?::[A-Za-z_][\w.\-]*)?)((?:\s+[A-Za-z_][\w.\-:]*\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)>/y;
  while (i < src.length) {
    const lt = src.indexOf("<", i);
    const chunk = src.slice(i, lt === -1 ? src.length : lt);
    if (stack.length > 0) stack[stack.length - 1]!.text += unescape(chunk);
    else if (chunk.trim() !== "") throw new Pain001Error("The document has text outside its root element.");
    if (lt === -1) break;
    if (src.startsWith("<!--", lt)) {
      const end = src.indexOf("-->", lt + 4);
      if (end === -1) throw new Pain001Error("The document has a comment that does not end.");
      i = end + 3;
      continue;
    }
    tag.lastIndex = lt;
    const m = tag.exec(src);
    if (!m) throw new Pain001Error("The document is not well-formed XML this reader accepts.");
    i = tag.lastIndex;
    const [, closing, qname, rawAttrs, selfClosing] = m;
    if (closing) {
      const open = stack.pop();
      if (!open || open.name !== local(qname!) || rawAttrs || selfClosing) throw new Pain001Error("The document has a closing tag that does not match.");
      continue;
    }
    if (root && stack.length === 0) throw new Pain001Error("The document has more than one root element.");
    const attrs: Record<string, string> = {};
    for (const a of (rawAttrs ?? "").matchAll(/([A-Za-z_][\w.\-:]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/g)) attrs[a[1]!] = unescape(a[2] ?? a[3] ?? "");
    const node: Node = { name: local(qname!), attrs, children: [], text: "" };
    if (stack.length > 0) stack[stack.length - 1]!.children.push(node);
    else root = node;
    if (!selfClosing) stack.push(node);
    if (stack.length > 32) throw new Pain001Error("The document is nested deeper than this reader accepts.");
  }
  if (stack.length > 0 || !root) throw new Pain001Error("The document ends before its elements are closed.");
  return root;
}

const kids = (n: Node | undefined, name: string): Node[] => (n ? n.children.filter((c) => c.name === name) : []);
function one(n: Node | undefined, name: string): Node | undefined {
  const all = kids(n, name);
  if (all.length > 1) throw new Pain001Error(`The document has ${name} more than once where one is allowed.`);
  return all[0];
}
const path = (n: Node | undefined, ...names: string[]): Node | undefined => names.reduce<Node | undefined>((at, name) => one(at, name), n);

// Characters that can make a line read differently from its bytes: controls, bidirectional overrides and
// isolates, zero-width characters, the byte-order mark, line and paragraph separators.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;

function shown(n: Node | undefined, what: string, required = true): string {
  if (!n || n.children.length > 0) {
    if (!n && !required) return NOT_GIVEN;
    throw new Pain001Error(`The document does not give ${what}.`);
  }
  const raw = n.text;
  if (HIDDEN.test(raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, ""))) throw new Pain001Error(`${what} holds a control, zero-width or text-direction character, which could make it read differently from what is signed.`);
  const v = raw.trim().replace(/[ \t\r\n]+/g, " ");
  if (v === "") {
    if (!required) return NOT_GIVEN;
    throw new Pain001Error(`The document does not give ${what}.`);
  }
  if ([...v].length > MAX_TEXT) throw new Pain001Error(`${what} is longer than ${MAX_TEXT} characters.`);
  return v.normalize("NFC");
}

/** ISO 13616 check: the country code, check digits and account, rearranged, leave remainder 1 modulo 97. */
export function ibanValid(iban: string): boolean {
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(iban)) return false;
  const digits = (iban.slice(4) + iban.slice(0, 4)).replace(/[A-Z]/g, (c) => String(c.charCodeAt(0) - 55));
  let r = 0;
  for (const d of digits) r = (r * 10 + (d.charCodeAt(0) - 48)) % 97;
  return r === 1;
}

function account(n: Node | undefined, what: string): string {
  const id = one(n, "Id");
  const iban = one(id, "IBAN");
  if (iban) {
    const v = shown(iban, what).replace(/ /g, "").replace(/[a-z]/g, (c) => c.toUpperCase());
    if (!ibanValid(v)) throw new Pain001Error(`${what} is not a valid IBAN (its check digits do not match).`);
    return v;
  }
  const other = path(id, "Othr", "Id");
  const v = shown(other, what);
  if (!/^[A-Za-z0-9][A-Za-z0-9 \-/.]{0,33}$/.test(v)) throw new Pain001Error(`${what} has characters an account number does not have.`);
  return v;
}

// ISO 4217 minor units that are not 2. A currency not listed here has two decimal places.
const EXPONENT: Record<string, number> = {
  BIF: 0, CLP: 0, DJF: 0, GNF: 0, ISK: 0, JPY: 0, KMF: 0, KRW: 0, PYG: 0, RWF: 0, UGX: 0, UYI: 0, VND: 0, VUV: 0, XAF: 0, XOF: 0, XPF: 0,
  BHD: 3, IQD: 3, JOD: 3, KWD: 3, LYD: 3, OMR: 3, TND: 3, CLF: 4, UYW: 4,
};

/** The amount in minor units, as a decimal string. More decimal places than the currency has is an error. */
export function minorUnits(amount: string, currency: string): string {
  if (!/^[A-Z]{3}$/.test(currency)) throw new Pain001Error("The currency is not a three-letter ISO 4217 code.");
  const m = /^([0-9]{1,15})(?:\.([0-9]{1,5}))?$/.exec(amount);
  if (!m) throw new Pain001Error("The amount is not a plain decimal number.");
  const exp = EXPONENT[currency] ?? 2;
  const frac = m[2] ?? "";
  if (frac.length > exp && /[1-9]/.test(frac.slice(exp))) throw new Pain001Error(`The amount has more decimal places than ${currency} has.`);
  const minor = BigInt(m[1]! + frac.slice(0, exp).padEnd(exp, "0"));
  if (minor <= 0n) throw new Pain001Error("The amount is not above zero.");
  return minor.toString();
}

function isoDate(n: Node | undefined): string {
  // ReqdExctnDt is a date in versions up to .03 and a choice of Dt or DtTm from .08 on.
  const leaf = n && n.children.length > 0 ? one(n, "Dt") ?? one(n, "DtTm") : n;
  const v = shown(leaf, "the requested execution date");
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T[0-9:.]+(?:Z|[+-][0-9]{2}:[0-9]{2})?)?$/.exec(v);
  if (!m || Number.isNaN(Date.parse(`${m[1]}-${m[2]}-${m[3]}T00:00:00Z`))) throw new Pain001Error("The requested execution date is not a date.");
  return `${m[1]}-${m[2]}-${m[3]}`;
}

/** Reads every credit transfer in a pain.001 document. Throws `Pain001Error` with a plain reason. */
export function readPain001(xml: string): CreditTransfer[] {
  const doc = parseXml(xml);
  if (doc.name !== "Document") throw new Pain001Error("The root element is not Document.");
  const ns = doc.attrs["xmlns"] ?? Object.entries(doc.attrs).find(([k]) => k.startsWith("xmlns:"))?.[1] ?? "";
  if (!/^urn:iso:std:iso:20022:tech:xsd:pain\.001\.001\.(0[3-9]|1[0-2])$/.test(ns)) throw new Pain001Error("The document is not a pain.001.001 customer credit transfer initiation (versions 03 to 12).");
  const init = one(doc, "CstmrCdtTrfInitn");
  if (!init) throw new Pain001Error("The document has no CstmrCdtTrfInitn.");
  const messageId = shown(path(init, "GrpHdr", "MsgId"), "the message id");
  const out: CreditTransfer[] = [];
  for (const pmt of kids(init, "PmtInf")) {
    const debtorName = shown(path(pmt, "Dbtr", "Nm"), "the debtor's name");
    const debtorAccount = account(one(pmt, "DbtrAcct"), "the debtor's account");
    const date = isoDate(one(pmt, "ReqdExctnDt"));
    for (const tx of kids(pmt, "CdtTrfTxInf")) {
      const amt = path(tx, "Amt", "InstdAmt");
      if (!amt) throw new Pain001Error("A transaction has no instructed amount (an equivalent amount is not read).");
      const currency = amt.attrs["Ccy"] ?? "";
      const amount = shown(amt, "the amount");
      const agent = one(tx, "CdtrAgt");
      const bic = path(agent, "FinInstnId", "BICFI") ?? path(agent, "FinInstnId", "BIC");
      const rmt = one(tx, "RmtInf");
      const ustrd = kids(rmt, "Ustrd");
      const ref = ustrd.length > 0 ? ustrd.map((u) => shown(u, "the reference")).join(" ") : shown(path(rmt, "Strd", "CdtrRefInf", "Ref"), "the reference", false);
      if ([...ref].length > MAX_TEXT) throw new Pain001Error(`The reference is longer than ${MAX_TEXT} characters.`);
      const agentText = bic ? shown(bic, "the creditor's bank") : NOT_GIVEN;
      if (bic && !/^[A-Z0-9]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$/.test(agentText)) throw new Pain001Error("The creditor's bank is not a BIC.");
      out.push({
        message_id: messageId,
        end_to_end_id: shown(path(tx, "PmtId", "EndToEndId"), "the end-to-end id"),
        amount, currency, amount_minor: minorUnits(amount, currency),
        debtor_name: debtorName, debtor_account: debtorAccount,
        creditor_name: shown(path(tx, "Cdtr", "Nm"), "the creditor's name"),
        creditor_account: account(one(tx, "CdtrAcct"), "the creditor's account"),
        creditor_agent: agentText,
        reference: ref,
        requested_date: date,
      });
    }
  }
  if (out.length === 0) throw new Pain001Error("The document holds no credit transfer.");
  return out;
}

/** The flat transaction a person is shown for one credit transfer, and that the receipt signs. */
export function creditTransferTransaction(t: CreditTransfer, instructionSha256: string): Record<string, string> {
  return {
    kind: "credit_transfer", amount: t.amount, currency: t.currency,
    creditor_name: t.creditor_name, creditor_account: t.creditor_account, creditor_agent: t.creditor_agent,
    debtor_name: t.debtor_name, debtor_account: t.debtor_account,
    reference: t.reference, requested_date: t.requested_date,
    end_to_end_id: t.end_to_end_id, message_id: t.message_id, instruction_sha256: instructionSha256,
  };
}

/** The reader as a simulator: effects come from the document itself. It makes no network call. */
export class Pain001Reader implements Simulator {
  readonly id = "iso20022-pain001";
  simulate(plan: TxPlan): SimulationResult {
    if (typeof plan.pain001 !== "string") return { ok: false, effects: [], error: "The plan carries no pain.001 document to read" };
    let transfers: CreditTransfer[];
    try { transfers = readPain001(plan.pain001); } catch (e) {
      if (e instanceof Pain001Error) return { ok: false, effects: [], error: e.message.replace(/\.$/, "") };
      throw e;
    }
    const instruction = sha256Hex(plan.pain001);
    const effects: Effect[] = transfers.map((t) => ({
      type: "transfer", asset: t.currency, amount: t.amount_minor, from: t.debtor_account, to: t.creditor_account,
      instruction: creditTransferTransaction(t, instruction),
    }));
    return { ok: true, effects, label: "read from the instruction document; nothing was sent to a bank" };
  }
}
