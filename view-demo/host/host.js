// SPDX-License-Identifier: MIT OR Apache-2.0
// The host page. It is not trusted: it can only pass data to the view and read the signed answer.
import { load } from "/verifier.js";

const VIEW_ORIGIN = `${location.protocol}//127.0.0.1:${Number(location.port) + 1}`;
const $ = (id) => document.getElementById(id);
const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (n) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, "0")).join("");
const clone = (v) => JSON.parse(JSON.stringify(v));

const data = await (await fetch("/demo-data.json")).json();
const verifier = await load(await fetch("/verifier.wasm"));
$("tx").textContent = JSON.stringify(data.transaction, null, 2);

const iframe = document.createElement("iframe");
// No allow-same-origin: the view runs in an opaque origin and the host can neither reach into it nor be reached from it.
iframe.setAttribute("sandbox", "allow-scripts");
iframe.setAttribute("title", "Trusted view");
iframe.referrerPolicy = "no-referrer";
iframe.src = `${VIEW_ORIGIN}/`;
$("frame-slot").append(iframe);
$("frame-facts").textContent = `Embedded from ${VIEW_ORIGIN} with sandbox="allow-scripts" (no allow-same-origin).`;

let ready = null, pending = null;
let release = null;
try { const r = await fetch("/release.json"); if (r.ok) release = await r.json(); } catch { /* no release file */ }
const status = (text, cls) => { $("host-status").textContent = text; $("host-status").className = "status " + (cls ?? ""); };

window.addEventListener("message", async (e) => {
  if (e.source !== iframe.contentWindow) return;
  const m = e.data;
  if (m?.type === "ready") {
    ready = m;
    // Who verifies the verifier: the module the view loaded must be the one the release lists.
    const listed = release?.artifacts?.["verifier.wasm"]?.sha256;
    const state = !listed ? "none" : listed === m.verifier_sha256 ? "match" : "mismatch";
    document.documentElement.dataset.release = state;
    $("frame-facts").textContent += state === "match" ? ` The view's verifier (${m.verifier_sha256.slice(0, 12)}) is the one release.json lists (version ${release.version}, commit ${release.source.commit.slice(0, 8)}).` : state === "mismatch" ? " The view's verifier is NOT the one release.json lists." : ` The view's verifier is ${m.verifier_sha256.slice(0, 12)} (no release.json served).`;
    document.documentElement.dataset.ready = "1";
    status("The view is ready. Choose a scenario.");
  } else if (m?.type === "result" && pending) {
    await receive(m, pending);
    pending = null;
  }
});

/** What the host does with the answer: check the signature, the key it announced, and its own nonce. */
async function receive(m, p) {
  let text = m.result_canonical;
  if (p.forge) text = text.replace('"decision":"rejected"', '"decision":"approved"').replace('"decision":"invalid"', '"decision":"approved"');
  const sigOk = verifier.verifySignature("es256", m.public_key, new TextEncoder().encode(text), m.signature);
  const keyOk = m.public_key === ready.public_key;
  let result = null;
  try { result = JSON.parse(text); } catch { /* shown as not parsed */ }
  const nonceOk = result?.nonce === p.nonce;
  const ok = sigOk && keyOk && nonceOk;
  $("host-result").textContent = JSON.stringify({ result, signature_valid: sigOk, key_is_the_one_announced: keyOk, nonce_matches: nonceOk }, null, 2);
  document.documentElement.dataset.outcome = ok ? `accepted:${result.decision}` : "rejected-by-host";
  status(ok ? `Signed answer accepted: ${result.decision}${result.reason ? ` (${result.reason})` : ""}.` : "The answer did not verify and was discarded.", ok ? "ok" : "bad");
}

function send(scenario) {
  if (!ready) return;
  const payload = { type: "verify", nonce: hex(8), descriptor: clone(data.descriptor), bundle: clone(data.bundle), transaction: clone(data.transaction) };
  if (scenario === "markup") { payload.bundle = clone(data.markup.bundle); payload.transaction = clone(data.markup.transaction); }
  if (scenario === "tampered-receipt") payload.bundle.receipts[0].body.transaction.amount = "2.00";
  if (scenario === "altered-amount") payload.transaction.amount = "2500.00";
  pending = { nonce: payload.nonce, forge: scenario === "forge-result" };
  document.documentElement.dataset.outcome = "";
  $("host-result").textContent = "";
  status("Waiting for the person to decide in the trusted view.");
  iframe.contentWindow.postMessage(payload, "*");
}
$("run-good").onclick = () => send("good");
$("run-tampered-receipt").onclick = () => send("tampered-receipt");
$("run-altered-amount").onclick = () => send("altered-amount");
$("run-forge-result").onclick = () => send("forge-result");

window.__send = send;
