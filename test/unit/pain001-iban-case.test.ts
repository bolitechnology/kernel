// SPDX-License-Identifier: MIT OR Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { readPain001 } from "../../finance/src/policy/pain001.ts";

const doc = (creditorIban: string) => `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId></GrpHdr>
<PmtInf><Dbtr><Nm>Acme GmbH</Nm></Dbtr><DbtrAcct><Id><IBAN>DE44500105175407324931</IBAN></Id></DbtrAcct>
<ReqdExctnDt><Dt>2026-12-11</Dt></ReqdExctnDt>
<CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt>
<Cdtr><Nm>Supplier</Nm></Cdtr><CdtrAcct><Id><IBAN>${creditorIban}</IBAN></Id></CdtrAcct></CdtTrfTxInf></PmtInf>
</CstmrCdtTrfInitn></Document>`;

test("an IBAN with a non-ASCII letter that upper-cases to an ASCII letter is refused", () => {
  // U+017F (long s) upper-cases to "S"; U+0131 (dotless i) to "I". The text shown differs from the IBAN that would be paid.
  assert.throws(() => readPain001(doc("GB82WEſT12345698765432")));
});

test("plain ASCII lower-case letters are still accepted and normalised", () => {
  const ok = readPain001(doc("GB82WEST12345698765432"));
  const lower = readPain001(doc("gb82west12345698765432"));
  assert.equal(JSON.stringify(lower), JSON.stringify(ok));
});
