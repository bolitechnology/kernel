// SPDX-License-Identifier: MIT OR Apache-2.0
// Vectors for the post-quantum schemes, the AuthScheme registry and the state ledger (spec 14, 15).
//   node tools/gen-pq-vectors.mjs vectors <acvp-dir>
// Known answers are not produced by this crate:
//   xmss-sha2-10-256, wots-plus-sha2-256: tools/pq-kat/*.json, made by tools/pq-kat/kat_*.c linked against
//     github.com/XMSS/xmss-reference at 171ccbd26f098542a67eb5d2b128281c80bd71a6 (CC0).
//   ml-dsa-65, slh-dsa-sha2-128s: NIST ACVP-Server gen-val/json-files (ML-DSA-sigVer-FIPS204,
//     SLH-DSA-sigVer-FIPS205), internalProjection.json, external interface, pure, the tests of that parameter set.
// Rejection, hybrid and state cases are derived from those and signed with node:crypto (OpenSSL) Ed25519.
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const out = process.argv[2] ?? "vectors";
const acvp = process.argv[3];
const here = dirname(fileURLToPath(import.meta.url));
const kat = (f) => JSON.parse(readFileSync(join(here, "pq-kat", f), "utf8"));
const b64 = (b) => Buffer.from(b).toString("base64");
const hex = (h) => Buffer.from(h, "hex");
const clone = (v) => JSON.parse(JSON.stringify(v));
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
const sha = (s) => createHash("sha256").update(s).digest("hex");
// Fixed seed prefix of suite 1. The committed test keys derive from it: changing it regenerates the suite.
const SEED_PREFIX = Buffer.from("70726165636973652d636f72652f70712f", "hex");
const seeded = (l) => createHash("sha256").update(Buffer.concat([SEED_PREFIX, Buffer.from(l)])).digest();
function ed(label) {
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seeded(label)]), format: "der", type: "pkcs8" });
  const pub = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32);
  return { pub: b64(pub), sign: (data) => b64(sign(null, Buffer.from(data), key)) };
}
const suites = [];
const suite = (name, kind, vectors) => { suites.push([name, kind, vectors]); writeFileSync(join(out, name + ".json"), JSON.stringify({ spec: "1", suite: name, kind, vectors }, null, 1) + "\n"); };
const flip = (buf, i, mask = 1) => { const c = Buffer.from(buf); c[i] ^= mask; return c; };

// ---- signatures ----
const V = [];
const sigv = (id, category, description, alg, pk, data, sg, valid, context) => V.push({ id, category, description, input: { alg, public_key: b64(pk), data: b64(data), ...(context !== undefined ? { context: b64(context) } : {}), signature: b64(sg) }, expect: { valid } });

const x = kat("xmss_kat.json"); const xpk = hex(x.pk);
x.sigs.forEach((s, i) => sigv(`xmss-valid-${i}`, "valid", `XMSS-SHA2_10_256 reference signature, index ${i}`, "xmss-sha2-10-256", xpk, Buffer.from(s.message), hex(s.sig), true));
const xs = hex(x.sigs[0].sig), xm = Buffer.from(x.sigs[0].message);
sigv("xmss-wrong-message", "invalid", "message changed", "xmss-sha2-10-256", xpk, Buffer.from("other"), xs, false);
sigv("xmss-flip-randomiser", "invalid", "randomiser r changed", "xmss-sha2-10-256", xpk, xm, flip(xs, 10), false);
sigv("xmss-flip-wots", "invalid", "one WOTS+ chain element changed", "xmss-sha2-10-256", xpk, xm, flip(xs, 36 + 5 * 32 + 3), false);
sigv("xmss-flip-auth", "invalid", "authentication path changed", "xmss-sha2-10-256", xpk, xm, flip(xs, 36 + 67 * 32 + 40), false);
{ const c = Buffer.from(xs); c.writeUInt32BE(1, 0); sigv("xmss-index-changed", "invalid", "leaf index changed to another valid index", "xmss-sha2-10-256", xpk, xm, c, false); }
{ const c = Buffer.from(xs); c.writeUInt32BE(1024, 0); sigv("xmss-index-out-of-range", "invalid", "leaf index 2^h", "xmss-sha2-10-256", xpk, xm, c, false); }
sigv("xmss-truncated", "invalid", "one byte short", "xmss-sha2-10-256", xpk, xm, xs.subarray(0, xs.length - 1), false);
sigv("xmss-extended", "invalid", "one byte too long", "xmss-sha2-10-256", xpk, xm, Buffer.concat([xs, Buffer.from([0])]), false);
sigv("xmss-wrong-oid", "invalid", "public key names another parameter set", "xmss-sha2-10-256", Buffer.concat([Buffer.from([0, 0, 0, 2]), xpk.subarray(4)]), xm, xs, false);
sigv("xmss-wrong-root", "invalid", "public key root changed", "xmss-sha2-10-256", flip(xpk, 10), xm, xs, false);
sigv("xmss-wrong-seed", "invalid", "public seed changed", "xmss-sha2-10-256", flip(xpk, 50), xm, xs, false);
sigv("xmss-short-key", "invalid", "public key without the OID", "xmss-sha2-10-256", xpk.subarray(4), xm, xs, false);

const w = kat("wots_kat.json"); const wpk = Buffer.concat([hex(w.pub_seed), hex(w.leaf)]);
w.sigs.forEach((s, i) => sigv(`wots-valid-${i}`, "valid", `WOTS+ reference signature ${i} (signed value SHA-256 of the message)`, "wots-plus-sha2-256", wpk, Buffer.from(s.message), hex(s.sig), true));
const ws = hex(w.sigs[0].sig), wm = Buffer.from(w.sigs[0].message);
sigv("wots-wrong-message", "invalid", "message changed", "wots-plus-sha2-256", wpk, Buffer.from("other"), ws, false);
sigv("wots-other-message-sig", "invalid", "signature of the other message", "wots-plus-sha2-256", wpk, wm, hex(w.sigs[1].sig), false);
sigv("wots-flip", "invalid", "one chain element changed", "wots-plus-sha2-256", wpk, wm, flip(ws, 1000), false);
sigv("wots-truncated", "invalid", "one byte short", "wots-plus-sha2-256", wpk, wm, ws.subarray(0, ws.length - 1), false);
sigv("wots-wrong-key", "invalid", "compressed public key changed", "wots-plus-sha2-256", flip(wpk, 40), wm, ws, false);
sigv("wots-wrong-seed", "invalid", "public seed changed", "wots-plus-sha2-256", flip(wpk, 3), wm, ws, false);
// The WOTS+ signature is for chain steps on the digest; a signature that raises a chain (forges toward a larger digit) must fail:
// replacing one chain element by its own hash image is a different, unsigned digit pattern.
sigv("wots-zero-signature", "invalid", "all-zero signature", "wots-plus-sha2-256", wpk, wm, Buffer.alloc(2144), false);

// ACVP
if (acvp) {
  const take = (dir, set, scheme, sizeOk) => {
    const j = JSON.parse(readFileSync(join(acvp, dir, "internalProjection.json"), "utf8"));
    for (const g of j.testGroups) {
      if (g.parameterSet !== set || g.signatureInterface !== "external" || g.preHash !== "pure") continue;
      for (const t of g.tests) {
        const pass = t.testPassed === true || t.testPassed === "True";
        sigv(`acvp-${scheme}-tg${g.tgId}-tc${t.tcId}`, pass ? "valid" : "invalid", `NIST ACVP ${dir} tgId ${g.tgId} tcId ${t.tcId}: ${t.reason}`, scheme, hex(t.pk), hex(t.message), hex(t.signature), pass, hex(t.context));
      }
    }
  };
  take("ML-DSA-sigVer-FIPS204", "ML-DSA-65", "ml-dsa-65");
  take("SLH-DSA-sigVer-FIPS205", "SLH-DSA-SHA2-128s", "slh-dsa-sha2-128s");
}

// hybrid: both must verify
const e = ed("hybrid"); const hk = (second) => JSON.stringify({ ed25519: e.pub, "xmss-sha2-10-256": b64(second) });
{
  const h = (edSig, xSig, keys) => JSON.stringify({ ed25519: edSig, "xmss-sha2-10-256": xSig });
  const hpk = (p, s) => JSON.stringify({ ed25519: p, "xmss-sha2-10-256": b64(s) });
  const add = (id, cat, desc, pk, sg, valid, data = xm) => V.push({ id, category: cat, description: desc, input: { alg: "ed25519+xmss-sha2-10-256", public_key: pk, data: b64(data), signature: sg }, expect: { valid } });
  const good = e.sign(xm);
  add("hybrid-xmss-valid", "valid", "both legs valid", hpk(e.pub, xpk), h(good, b64(xs)), true);
  add("hybrid-xmss-bad-ed", "invalid", "classical leg invalid, hash-based leg valid", hpk(e.pub, xpk), h(e.sign(Buffer.from("x")), b64(xs)), false);
  add("hybrid-xmss-bad-xmss", "invalid", "hash-based leg invalid, classical leg valid", hpk(e.pub, xpk), h(good, b64(flip(xs, 10))), false);
  add("hybrid-xmss-missing-xmss", "invalid", "hash-based member missing", hpk(e.pub, xpk), JSON.stringify({ ed25519: good }), false);
  add("hybrid-xmss-missing-ed", "invalid", "classical member missing", hpk(e.pub, xpk), JSON.stringify({ "xmss-sha2-10-256": b64(xs) }), false);
  add("hybrid-xmss-key-missing-xmss", "invalid", "public key lacks the hash-based member", JSON.stringify({ ed25519: e.pub }), h(good, b64(xs)), false);
}
suite("signature-pq", "signature", V);

// ---- AuthScheme registry ----
const reg = JSON.parse(readFileSync(join(here, "..", "spec", "auth-schemes.json"), "utf8"));
const A = Object.keys(reg).map((id) => ({ id: `scheme-${id}`, category: "valid", description: `registry entry ${id}`, input: { id }, expect: reg[id] }));
A.push({ id: "scheme-unknown", category: "invalid", description: "an identifier not in the registry", input: { id: "ML-DSA-65" }, expect: { error: "unknown_scheme" } });
suite("auth-scheme", "auth_scheme", A);

// ---- state ledger ----
const sg = ed("signer-attestation"), lg = ed("ledger-operator");
const keys = [{ id: "signer", algorithm: "ed25519", public_key: sg.pub }, { id: "ledger", algorithm: "ed25519", public_key: lg.pub }];
const zero = "0".repeat(64);
const rh = (n) => sha("request-" + n);
const rec = (index, status, req, counter, by, over = {}) => {
  const body = { key_id: "k1", index, status, request_sha256: status === "burned" ? zero : rh(req), counter, attested_by: by, ...over };
  return { ...body, attestation: (by === "signer" ? sg : lg).sign(canon(body)) };
};
const key1 = { id: "k1", uses: 1, signer_key: "signer" }, keyN = { id: "k1", uses: 1024, signer_key: "signer" };
const S = [];
const st = (id, category, description, key, records, expect) => S.push({ id, category, description, input: { key, records, keys }, expect });
const ok = (n) => ({ ok: true, records: n, first_bad: null, reason: null });
const no = (i, reason) => ({ ok: false, records: i, first_bad: i, reason });
st("ledger-empty", "valid", "no records", key1, [], ok(0));
st("ledger-one-time", "valid", "reserve, then used from the signer's attestation", key1, [rec(0, "reserved", "a", 1, "ledger"), rec(0, "used", "a", 1, "signer")], ok(2));
st("ledger-retry-reserve", "valid", "the same request reserves the same index twice (a retry)", key1, [rec(0, "reserved", "a", 1, "ledger"), rec(0, "reserved", "a", 1, "ledger"), rec(0, "used", "a", 1, "signer")], ok(3));
st("ledger-stateful-sequence", "valid", "three indices of a many-use key, in order", keyN, [0, 1, 2].flatMap((i) => [rec(i, "reserved", "r" + i, i + 1, "ledger"), rec(i, "used", "r" + i, i + 1, "signer")]), ok(6));
st("ledger-burn-remaining", "valid", "burn from index 2 after two uses", keyN, [rec(0, "reserved", "a", 1, "ledger"), rec(0, "used", "a", 1, "signer"), rec(1, "reserved", "b", 2, "ledger"), rec(1, "used", "b", 2, "signer"), rec(2, "burned", "", 2, "ledger")], ok(5));
st("ledger-reserved-only", "valid", "a reservation never used stays reserved", key1, [rec(0, "reserved", "a", 1, "ledger")], ok(1));
st("reuse-after-used", "invalid", "a second request for a used one-time key", key1, [rec(0, "reserved", "a", 1, "ledger"), rec(0, "used", "a", 1, "signer"), rec(0, "reserved", "b", 1, "ledger")], no(2, "reuse"));
st("reuse-while-reserved", "invalid", "a second request for a reserved index", key1, [rec(0, "reserved", "a", 1, "ledger"), rec(0, "reserved", "b", 1, "ledger")], no(1, "reuse"));
st("reuse-signer-two-requests", "invalid", "the signer attests use of one index for two requests", keyN, [rec(3, "reserved", "a", 1, "ledger"), rec(3, "used", "b", 1, "signer")], no(1, "reuse"));
st("used-without-reserve", "invalid", "used with no earlier reservation", key1, [rec(0, "used", "a", 1, "signer")], no(0, "status_transition"));
st("used-twice", "invalid", "the same use recorded twice", key1, [rec(0, "reserved", "a", 1, "ledger"), rec(0, "used", "a", 1, "signer"), rec(0, "used", "a", 1, "signer")], no(2, "status_transition"));
st("reserve-after-burn", "invalid", "reserve an index at or above a burn", keyN, [rec(5, "burned", "", 0, "ledger"), rec(5, "reserved", "a", 1, "ledger")], no(1, "use_after_burn"));
st("reserve-above-burn", "invalid", "reserve an index above a burn", keyN, [rec(5, "burned", "", 0, "ledger"), rec(9, "reserved", "a", 1, "ledger")], no(1, "use_after_burn"));
st("rollback-counter", "invalid", "the signer's counter goes down: its state was restored from a backup", keyN, [rec(0, "reserved", "a", 1, "ledger"), rec(0, "used", "a", 1, "signer"), rec(1, "reserved", "b", 2, "ledger"), rec(1, "used", "b", 2, "signer"), rec(2, "reserved", "c", 1, "ledger")], no(4, "rollback"));
st("rollback-used", "invalid", "a used record with a lower counter than the one before", keyN, [rec(0, "reserved", "a", 2, "ledger"), rec(0, "used", "a", 1, "signer")], no(1, "rollback"));
st("index-out-of-range", "invalid", "index beyond the key's uses", key1, [rec(1, "reserved", "a", 1, "ledger")], no(0, "index_out_of_range"));
st("wrong-key", "invalid", "a record for another key", key1, [rec(0, "reserved", "a", 1, "ledger", { key_id: "k2" })], no(0, "wrong_key"));
st("used-attested-by-ledger", "invalid", "a used record needs the signer's attestation", key1, [rec(0, "reserved", "a", 1, "ledger"), rec(0, "used", "a", 1, "ledger")], no(1, "attester"));
st("unknown-attester", "invalid", "attester not among the keys", key1, [rec(0, "reserved", "a", 1, "nobody")], no(0, "attester"));
{ const r = rec(0, "reserved", "a", 1, "ledger"); r.request_sha256 = rh("tampered"); st("tampered-record", "invalid", "record changed after attestation", key1, [r], no(0, "attestation")); }
{ const r = rec(0, "reserved", "a", 1, "ledger"); r.attestation = lg.sign("something else"); st("wrong-attestation", "invalid", "attestation over other text", key1, [r], no(0, "attestation")); }
{ const r = rec(0, "reserved", "a", 1, "ledger"); delete r.counter; st("missing-counter", "invalid", "a required member missing", key1, [r], no(0, "malformed")); }
st("bad-hash", "invalid", "request hash not 64 lowercase hex", key1, [rec(0, "reserved", "a", 1, "ledger", { request_sha256: "ABC" })], no(0, "malformed"));
st("unknown-status", "invalid", "status not reserved, used or burned", key1, [rec(0, "revoked", "a", 1, "ledger")], no(0, "malformed"));
S.push({ id: "records-not-a-list", category: "hostile", description: "records is not a list", input: { key: key1, records: "x", keys }, expect: no(0, "malformed") });
suite("state-ledger", "state_ledger", S);

// ---- index ----
const idx = JSON.parse(readFileSync(join(out, "index.json"), "utf8"));
for (const [name, , v] of suites) idx.files[name] = v.length;
idx.files = Object.fromEntries(Object.entries(idx.files).sort());
idx.total = Object.values(idx.files).reduce((a, b) => a + b, 0);
writeFileSync(join(out, "index.json"), JSON.stringify(idx, null, 1) + "\n");
console.log(suites.map(([n, , v]) => `${n}: ${v.length}`).join("\n"), "\ntotal", idx.total);
