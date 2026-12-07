// SPDX-License-Identifier: MIT OR Apache-2.0
// Vectors for the category-5 post-quantum schemes and the two-way and three-way hybrids (suite signature-pq-2).
//   node tools/gen-pq2-vectors.mjs vectors <acvp-dir> <directory of @noble/post-quantum>
// Nothing here is produced by the verifier under test:
//   ml-dsa-87, slh-dsa-sha2-256s, slh-dsa-sha2-256f known answers: NIST ACVP-Server gen-val/json-files
//     (ML-DSA-sigVer-FIPS204, SLH-DSA-sigVer-FIPS205), internalProjection.json, external interface, pure.
//   Rejection and hybrid cases are signed with @noble/post-quantum (deterministic signing, seeded keys) and
//     node:crypto (OpenSSL) Ed25519. The suite is additive: no other suite is rewritten.
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [out = "vectors", acvp, noble] = process.argv.slice(2);
if (!acvp || !noble) { console.error("usage: gen-pq2-vectors.mjs <vectors dir> <acvp dir> <@noble/post-quantum dir>"); process.exit(1); }
const { ml_dsa65, ml_dsa87 } = await import(pathToFileURL(join(noble, "ml-dsa.js")).href);
const { slh_dsa_sha2_128s, slh_dsa_sha2_256s, slh_dsa_sha2_256f } = await import(pathToFileURL(join(noble, "slh-dsa.js")).href);
const b64 = (b) => Buffer.from(b).toString("base64");
const hex = (h) => Buffer.from(h, "hex");
const flip = (buf, i, mask = 1) => { const c = Buffer.from(buf); c[i] ^= mask; return c; };
const seeded = (l, n = 32) => { const blocks = []; for (let i = 0; i * 32 < n; i++) blocks.push(createHash("sha256").update(`kernel/pq2/${l}/${i}`).digest()); return Buffer.concat(blocks).subarray(0, n); };

const LIB = {
  "ml-dsa-65": { impl: ml_dsa65, seed: 32 }, "ml-dsa-87": { impl: ml_dsa87, seed: 32 },
  "slh-dsa-sha2-128s": { impl: slh_dsa_sha2_128s, seed: 48 }, "slh-dsa-sha2-256s": { impl: slh_dsa_sha2_256s, seed: 96 }, "slh-dsa-sha2-256f": { impl: slh_dsa_sha2_256f, seed: 96 },
};
function key(scheme, label) {
  if (scheme === "ed25519") {
    const k = createPrivateKey({ key: Buffer.concat([hex("302e020100300506032b657004220420"), seeded(label)]), format: "der", type: "pkcs8" });
    return { pub: createPublicKey(k).export({ format: "der", type: "spki" }).subarray(-32), sign: (d) => sign(null, Buffer.from(d), k) };
  }
  const { impl, seed } = LIB[scheme];
  const { secretKey, publicKey } = impl.keygen(new Uint8Array(seeded(`${label}/${scheme}`, seed)));
  return { pub: Buffer.from(publicKey), sign: (d) => { const s = Buffer.from(impl.sign(new Uint8Array(d), secretKey, { extraEntropy: false })); if (!impl.verify(s, new Uint8Array(d), publicKey)) throw new Error("self-check failed: " + scheme); return s; } };
}

// The suite signature-evidence (from the first implementation) already holds some of the NIST cases: a known answer it
// has is not repeated here. Cases made here carry the prefix pq2- so that no id is used twice across the suites.
const taken = new Set(JSON.parse(readFileSync(join(out, "signature-evidence.json"), "utf8")).vectors.map((v) => v.id));
const V = [];
const sigv = (name, category, description, alg, pk, data, sg, valid, context) => { const id = name.startsWith("acvp-") ? name : "pq2-" + name; if (taken.has(id)) return; V.push({ id, category, description, input: { alg, public_key: typeof pk === "string" ? pk : b64(pk), data: b64(data), ...(context !== undefined ? { context: b64(context) } : {}), signature: typeof sg === "string" ? sg : b64(sg) }, expect: { valid } }); };

// ---- NIST known answers ----
const take = (dir, set, scheme) => {
  const j = JSON.parse(readFileSync(join(acvp, dir, "internalProjection.json"), "utf8"));
  for (const g of j.testGroups) {
    if (g.parameterSet !== set || g.signatureInterface !== "external" || g.preHash !== "pure") continue;
    for (const t of g.tests) {
      const pass = t.testPassed === true || t.testPassed === "True";
      sigv(`acvp-${scheme}-tg${g.tgId}-tc${t.tcId}`, pass ? "valid" : "invalid", `NIST ACVP ${dir} tgId ${g.tgId} tcId ${t.tcId}: ${t.reason}`, scheme, hex(t.pk), hex(t.message), hex(t.signature), pass, hex(t.context));
    }
  }
};
take("ML-DSA-sigVer-FIPS204", "ML-DSA-87", "ml-dsa-87");
take("SLH-DSA-sigVer-FIPS205", "SLH-DSA-SHA2-256s", "slh-dsa-sha2-256s");
take("SLH-DSA-sigVer-FIPS205", "SLH-DSA-SHA2-256f", "slh-dsa-sha2-256f");

// ---- single schemes, empty context, as a receipt or checkpoint is signed ----
const msg = Buffer.from("category 5 vector message");
for (const s of ["ml-dsa-87", "slh-dsa-sha2-256s", "slh-dsa-sha2-256f"]) {
  const k = key(s, "single"), other = key(s, "other"), sg = k.sign(msg);
  sigv(`${s}-valid`, "valid", "valid signature, empty context", s, k.pub, msg, sg, true);
  sigv(`${s}-wrong-message`, "invalid", "another message", s, k.pub, Buffer.from("x"), sg, false);
  sigv(`${s}-wrong-key`, "invalid", "another key of the scheme", s, other.pub, msg, sg, false);
  if (s !== "slh-dsa-sha2-256f") {
    sigv(`${s}-flip`, "invalid", "one bit of the signature changed", s, k.pub, msg, flip(sg, sg.length >> 1), false);
    sigv(`${s}-truncated`, "invalid", "signature one byte short", s, k.pub, msg, sg.subarray(0, sg.length - 1), false);
    sigv(`${s}-extended`, "invalid", "signature one byte long", s, k.pub, msg, Buffer.concat([sg, Buffer.from([0])]), false);
    sigv(`${s}-short-key`, "invalid", "public key one byte short", s, k.pub.subarray(0, k.pub.length - 1), msg, sg, false);
    sigv(`${s}-unpadded-base64`, "hostile", "signature text without its base64 padding or with spare text is not canonical", s, k.pub, msg, b64(sg).replace(/=+$/, "") + (b64(sg).endsWith("=") ? "" : "\n"), false);
  }
}
{ // a signature of one parameter set under the name of another
  const k = key("ml-dsa-65", "single"), sg = k.sign(msg);
  sigv("ml-dsa-65-as-87", "agility", "an ML-DSA-65 key and signature presented as ml-dsa-87", "ml-dsa-87", k.pub, msg, sg, false);
  const h = key("slh-dsa-sha2-128s", "single"), hs = h.sign(msg);
  sigv("slh-128s-as-256s", "agility", "an SLH-DSA-SHA2-128s key and signature presented as slh-dsa-sha2-256s", "slh-dsa-sha2-256s", h.pub, msg, hs, false);
}

// ---- hybrids: every member must be present and must verify ----
const hmsg = Buffer.from("hybrid vector message");
const obj = (members, f) => JSON.stringify(Object.fromEntries(members.map((m) => [m, f(m)])));
function hybrid(id, full) {
  const members = id.split("+"), keys = Object.fromEntries(members.map((m) => [m, key(m, "hybrid")]));
  const sigs = Object.fromEntries(members.map((m) => [m, keys[m].sign(hmsg)]));
  const pk = obj(members, (m) => b64(keys[m].pub)), sg = obj(members, (m) => b64(sigs[m]));
  const short = id.replace(/slh-dsa-sha2-/g, "slh-").replace(/ml-dsa-/g, "ml");
  sigv(`hybrid-${short}-valid`, "valid", `all ${members.length} members valid`, id, pk, hmsg, sg, true);
  for (const bad of full ? members : [members.at(-1)]) {
    sigv(`hybrid-${short}-bad-${bad}`, "invalid", `${bad} member invalid, the others valid`, id, pk, hmsg, obj(members, (m) => b64(m === bad ? flip(sigs[m], 5) : sigs[m])), false);
    sigv(`hybrid-${short}-missing-${bad}`, "invalid", `${bad} signature missing`, id, pk, hmsg, obj(members.filter((m) => m !== bad), (m) => b64(sigs[m])), false);
    if (full) sigv(`hybrid-${short}-key-missing-${bad}`, "invalid", `public key lacks the ${bad} member`, id, obj(members.filter((m) => m !== bad), (m) => b64(keys[m].pub)), hmsg, sg, false);
  }
  if (full) {
    sigv(`hybrid-${short}-wrong-message`, "invalid", "another message", id, pk, Buffer.from("x"), sg, false);
    sigv(`hybrid-${short}-signature-not-json`, "hostile", "signature is not a JSON object", id, pk, hmsg, b64(sigs[members[0]]), false);
    sigv(`hybrid-${short}-extra-member`, "edge", "an extra member in key and signature is ignored: the identifier names the members", id, JSON.stringify({ ...JSON.parse(pk), es256: "AA==" }), hmsg, JSON.stringify({ ...JSON.parse(sg), es256: "AA==" }), true);
  }
  return { members, keys, sigs, pk, sg };
}
const h87 = hybrid("ed25519+ml-dsa-87", true);
hybrid("ed25519+ml-dsa-65+slh-dsa-sha2-128s", true);
const h3 = hybrid("ed25519+ml-dsa-87+slh-dsa-sha2-256s", true);
hybrid("ed25519+ml-dsa-87+slh-dsa-sha2-256f", false);
// Only the listed combinations are schemes.
sigv("hybrid-unlisted-order", "agility", "the members of a listed hybrid in another order are not a scheme", "ml-dsa-87+ed25519", h87.pk, hmsg, h87.sg, false);
sigv("hybrid-unlisted-pair", "agility", "valid members in a combination that is not a scheme", "ed25519+slh-dsa-sha2-256s", obj(["ed25519", "slh-dsa-sha2-256s"], (m) => b64(h3.keys[m].pub)), hmsg, obj(["ed25519", "slh-dsa-sha2-256s"], (m) => b64(h3.sigs[m])), false);
sigv("hybrid-downgrade-name", "agility", "a three-way key and signature under the two-way name verify as the two-way scheme only if those members verify", "ed25519+ml-dsa-87", h3.pk, hmsg, h3.sg, true);
sigv("hybrid-upgrade-name", "agility", "a two-way key and signature under the three-way name", "ed25519+ml-dsa-87+slh-dsa-sha2-256s", h87.pk, hmsg, h87.sg, false);

const ids = new Set(V.map((v) => v.id)); if (ids.size !== V.length) throw new Error("duplicate ids");
writeFileSync(join(out, "signature-pq-2.json"), JSON.stringify({ spec: "1", suite: "signature-pq-2", kind: "signature", vectors: V }, null, 1) + "\n");
const idx = JSON.parse(readFileSync(join(out, "index.json"), "utf8"));
idx.files["signature-pq-2"] = V.length;
idx.files = Object.fromEntries(Object.entries(idx.files).sort());
idx.total = Object.values(idx.files).reduce((a, b) => a + b, 0);
writeFileSync(join(out, "index.json"), JSON.stringify(idx, null, 1) + "\n");
console.log("signature-pq-2:", V.length, "total", idx.total);
