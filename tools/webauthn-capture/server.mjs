// SPDX-License-Identifier: MIT OR Apache-2.0
// Local WebAuthn capture: serves one page, stores ONLY public material (attestationObject, clientDataJSON, credential id) to out/<timestamp>.json,
// and runs the repo's tpm verifier on it. No dependencies. Bind 127.0.0.1:8787; open http://localhost:8787 (rp.id is "localhost").
import { createServer } from "node:http";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeCborExact } from "../../finance/src/gate/attestation/cbor.ts";
import { parseAuthenticatorData } from "../../finance/src/gate/attestation/webauthn.ts";
import { verifyTpmStatement } from "../../finance/src/gate/attestation/tpm.ts";

const here = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(here, "page.html"));
const outDir = join(here, "out");
const PORT = 8787, ORIGIN = "http://localhost:" + PORT;
const u = (s) => new Uint8Array(Buffer.from(s, "base64url"));

function analyse(body) {
  const lines = [];
  const cdBytes = u(body.clientDataJSON);
  const clientDataHash = new Uint8Array(createHashSha256(cdBytes));
  const cd = JSON.parse(Buffer.from(cdBytes).toString("utf8"));
  lines.push("clientData.type=" + cd.type + " origin=" + cd.origin + " challengeMatches=" + (cd.challenge === body.challenge));
  const ao = decodeCborExact(u(body.attestationObject));
  const fmt = ao.get("fmt"), attStmt = ao.get("attStmt"), authData = ao.get("authData");
  lines.push("format=" + fmt);
  if (fmt !== "tpm") { lines.push("not a tpm statement; nothing more verified"); return lines.join("\n"); }
  const ad = parseAuthenticatorData(authData);
  const t = verifyTpmStatement({ attStmt, authData, clientDataHash, aaguid: ad.aaguid, credentialPublicKey: ad.credentialPublicKey, now: Date.now(), chain: { anchors: [] } });
  lines.push("signature verified (certInfo, pubArea binding, AIK cert rules, sig)=" + t.signatureOk);
  lines.push("chain verified against EMPTY trust set=" + t.chainOk + " (expected false)");
  if (t.aik) {
    const cn = (s) => (/^CN=(.*)$/m.exec(s) || [])[1] || "(none)";
    lines.push("AIK issuer CN=" + cn(t.aik.issuer) + " | issuer=" + t.aik.issuer.replace(/\n/g, ", "));
    lines.push("AIK subject=" + (t.aik.subject ? t.aik.subject.replace(/\n/g, ", ") : "(empty)") + " subject CN=" + cn(t.aik.subject));
    lines.push("x5c length=" + attStmt.get("x5c").length);
  }
  lines.push("reasons: " + JSON.stringify(t.reasons));
  return lines.join("\n");
}
import { createHash } from "node:crypto";
function createHashSha256(b) { return createHash("sha256").update(b).digest(); }

createServer((req, res) => {
  const hostOk = req.headers.host === "localhost:" + PORT || req.headers.host === "127.0.0.1:" + PORT;
  if (!hostOk) { res.writeHead(403).end("bad host"); return; }
  if (req.method === "GET" && req.url === "/") { res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(page); return; }
  if (req.method === "POST" && req.url === "/result") {
    if (req.headers.origin !== ORIGIN) { res.writeHead(403).end("bad origin"); return; }
    const chunks = []; let n = 0;
    req.on("data", (c) => { n += c.length; if (n > 200000) req.destroy(); else chunks.push(c); });
    req.on("end", () => {
      try {
        const b = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const pub = { id: b.id, rawId: b.rawId, challenge: b.challenge, attestationObject: b.attestationObject, clientDataJSON: b.clientDataJSON };
        mkdirSync(outDir, { recursive: true });
        const file = join(outDir, new Date().toISOString().replace(/[:.]/g, "-") + ".json");
        writeFileSync(file, JSON.stringify(pub, null, 2));
        const report = analyse(pub) + "\nsaved " + file;
        console.log(report);
        res.writeHead(200, { "content-type": "text/plain; charset=utf-8" }).end(report);
      } catch (e) { console.error("error:", e.message); res.writeHead(400).end("error: " + e.message); }
    });
    return;
  }
  res.writeHead(404).end();
}).listen(PORT, "127.0.0.1", () => console.log("open " + ORIGIN + " (Ctrl+C to stop)"));
