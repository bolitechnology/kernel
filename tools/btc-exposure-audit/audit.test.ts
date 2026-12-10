// SPDX-License-Identifier: MIT OR Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { audit, classifyKind, parseLines, table } from "./audit.ts";

// Public vectors: BIP173/BIP350 examples, the genesis coinbase key, widely published example addresses.
const P2PKH = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
const P2SH = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
const P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const P2WSH = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
const P2TR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
const GENESIS = "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac";

test("kinds from addresses", () => {
  assert.equal(classifyKind(P2PKH), "P2PKH");
  assert.equal(classifyKind(P2SH), "P2SH");
  assert.equal(classifyKind(P2WPKH), "P2WPKH");
  assert.equal(classifyKind(P2WSH), "P2WSH");
  assert.equal(classifyKind(P2TR), "P2TR");
  assert.equal(classifyKind(P2WPKH.toUpperCase()), "P2WPKH");
});
test("kinds from scriptPubKey hex", () => {
  assert.equal(classifyKind(GENESIS), "P2PK");
  assert.equal(classifyKind("76a91477bff20c60e522dfaa3350c39b030a5d004e839a88ac"), "P2PKH");
  assert.equal(classifyKind("0014751e76e8199196d454941c45d1b3a323f1433bd6"), "P2WPKH");
  assert.equal(classifyKind("5120" + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), "P2TR");
});
test("P2PK and P2TR are exposed regardless of flags", () => {
  assert.equal(audit(GENESIS).exposure, "EXPOSED");
  assert.equal(audit(P2TR).exposure, "EXPOSED");
});
test("P2PKH and P2WPKH hidden until spent_before", () => {
  for (const a of [P2PKH, P2WPKH]) {
    assert.equal(audit(a).exposure, "HIDDEN");
    assert.equal(audit(a, { spentBefore: true }).exposure, "EXPOSED");
  }
});
test("P2SH and P2WSH depend on the script", () => {
  assert.equal(audit(P2SH).exposure, "DEPENDS");
  assert.equal(audit(P2WSH).exposure, "DEPENDS");
  assert.equal(audit(P2WSH, { spentBefore: true }).exposure, "EXPOSED");
});
test("Boli vault form is hash-only until spend", () => {
  const r = audit(P2WSH, { boliVault: true });
  assert.equal(r.exposure, "HIDDEN");
  assert.match(r.note, /Hash-only until spend/);
  assert.equal(audit(P2WSH, { boliVault: true, spentBefore: true }).exposure, "EXPOSED");
  assert.equal(audit(P2PKH, { boliVault: true }).exposure, "HIDDEN");
});
test("bad checksums and junk are INVALID", () => {
  assert.equal(audit("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").exposure, "INVALID");
  assert.equal(audit("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3").exposure, "INVALID");
  assert.equal(audit("hello").exposure, "INVALID");
  assert.equal(audit("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj1").exposure, "INVALID");
});
test("parser handles comments, flags, blanks", () => {
  const e = parseLines(["# c", "", P2PKH + " spent_before", P2WSH + ", boli_vault # x", ""].join(String.fromCharCode(10)));
  assert.equal(e.length, 2);
  assert.equal(e[0].flags.spentBefore, true);
  assert.equal(e[1].flags.boliVault, true);
});
test("table and JSON output", () => {
  const rs = [audit(P2PKH), audit(GENESIS)];
  const t = table(rs);
  assert.match(t, /Risk notes:/);
  assert.match(t, /mempool race/);
  assert.equal(JSON.parse(JSON.stringify(rs))[1].kind, "P2PK");
});
