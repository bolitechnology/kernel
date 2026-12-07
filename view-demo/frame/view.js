// SPDX-License-Identifier: MIT OR Apache-2.0
// The trusted view. It runs in an opaque origin (sandbox without allow-same-origin) under a strict CSP, loads the
// WebAssembly verifier, checks what the host page sends, shows what was signed, and returns an answer signed with a
// key that only this document holds (generated here, not extractable). Nothing the host sends is rendered as markup.
import { load } from "./verifier.js";

const $ = (id) => document.getElementById(id);
const b64 = (u8) => { let s = ""; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };
const enc = new TextEncoder();
const short = (h) => (h ? h.slice(0, 16) + "…" : "");

const REASONS = {
  transaction_mismatch: "The transaction this page wants to carry out is not the one that was signed.",
  descriptor_hash: "The description of the transaction is not the one the receipt names.",
  descriptor_malformed: "The description of the transaction is unreadable.",
  descriptor_field: "A field of the description is missing from the signed transaction.",
  no_transaction: "The receipt carries no transaction.",
  receipt: "The receipt does not verify.",
};

const verifier = await load(await fetch("./verifier.wasm"));
const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
const publicKey = b64(new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey)));
$("origin").textContent = "isolated";
$("foot").textContent = `verifier ${short(verifier.moduleSha256)}`;

let visible = true, visibilityGated = false;
if ("IntersectionObserver" in window && "isVisible" in IntersectionObserverEntry.prototype) {
  // Chrome's observer v2 tells whether the frame is fully visible and not covered by another element.
  visibilityGated = true;
  new IntersectionObserver((entries) => { visible = entries.at(-1).isVisible; refreshApprove(); }, { threshold: [1.0], trackVisibility: true, delay: 100 }).observe(document.querySelector(".card"));
}
let armedAt = 0, current = null;
function refreshApprove() {
  const b = $("approve");
  if (!current || current.decided) return;
  const ready = performance.now() >= armedAt && (!visibilityGated || visible);
  b.disabled = !ready;
  document.documentElement.dataset.visible = String(visible); document.documentElement.dataset.gated = String(visibilityGated);
  b.title = ready ? "" : "The view must be fully visible for a moment before it can be approved.";
}
setInterval(refreshApprove, 150);

function row(label, value) {
  const tr = document.createElement("tr");
  const a = document.createElement("td"), b = document.createElement("td");
  a.textContent = label; b.textContent = value; // text, never markup
  tr.append(a, b);
  return tr;
}
function section(title, rows) {
  const h = document.createElement("h2"); h.textContent = title;
  const t = document.createElement("table"); rows.forEach((r) => t.append(r));
  $("detail").append(h, t);
}

function render(m) {
  $("lines").replaceChildren(); $("detail").replaceChildren(); $("title").textContent = "";
  const keys = m.bundle?.keys, receipt = m.bundle?.receipts?.[0];
  const bundle = verifier.verifyBundle(m.bundle);
  const clear = verifier.clearSign(m.descriptor, receipt, keys, m.transaction);
  const valid = bundle.valid === true && clear.valid === true;
  let reason = null;
  if (!bundle.valid) reason = "bundle";
  else if (!clear.valid) reason = clear.reason + (clear.receipt_reason ? `:${clear.receipt_reason}` : "");
  const txHash = clear.transaction_sha256 ?? verifier.run("canonical", { json: JSON.stringify(m.transaction ?? null) }).sha256 ?? null;

  const banner = $("banner");
  if (valid) {
    banner.className = "banner ok"; banner.textContent = "Verified offline. Check the details, then decide.";
    $("title").textContent = clear.title;
    clear.lines.forEach((l) => $("lines").append(row(l.label, l.value)));
  } else {
    banner.className = "banner bad";
    banner.textContent = !bundle.valid ? "Do not approve. The receipt bundle does not verify." : `Do not approve. ${REASONS[clear.reason] ?? "The request does not verify."}`;
    $("title").textContent = "Not verified";
    if (!bundle.valid) {
      const bad = (bundle.receipts ?? []).filter((r) => !r.valid).map((r) => `${r.id}: ${r.reason}`);
      if (!bundle.audit?.ok) bad.push(`audit log: ${bundle.audit?.reason}`);
      section("Why", bad.map((t, i) => row(String(i + 1), t)));
    } else if (clear.reason === "transaction_mismatch" && receipt?.body?.transaction) {
      const signed = verifier.clearSign(m.descriptor, receipt, keys, receipt.body.transaction);
      if (signed.valid) section("What was signed", signed.lines.map((l) => row(l.label, l.value)));
      const asked = m.transaction ?? {};
      const diffs = Object.keys({ ...receipt.body.transaction, ...asked }).filter((k) => JSON.stringify(receipt.body.transaction[k]) !== JSON.stringify(asked[k]));
      section("This page asked for something different", diffs.map((k) => row(k, `${typeof asked[k] === "object" ? JSON.stringify(asked[k]) : String(asked[k] ?? "(absent)")}`)));
    } else if (clear.reason === "receipt") {
      section("Why", [row("Receipt", String(clear.receipt_reason))]);
    }
  }
  $("foot").textContent = `verifier ${short(verifier.moduleSha256)} · transaction ${short(txHash)}${clear.descriptor_sha256 ? ` · descriptor ${short(clear.descriptor_sha256)}` : ""}`;
  $("actions").hidden = false;
  $("approve").hidden = !valid; $("reject").hidden = !valid; $("close").hidden = valid;
  $("approve").disabled = true;
  armedAt = performance.now() + 500;
  current = { nonce: m.nonce, valid, reason, clear, txHash, decided: false };
  document.documentElement.dataset.state = valid ? "verified" : "refused";
  refreshApprove();
}

async function decide(decision) {
  if (!current || current.decided) return;
  current.decided = true;
  for (const id of ["approve", "reject", "close"]) $(id).disabled = true;
  const result = {
    v: 1, nonce: current.nonce, decision, reason: decision === "invalid" ? current.reason : null,
    receipt_id: current.clear.receipt_id ?? null, descriptor_sha256: current.clear.descriptor_sha256 ?? null,
    transaction_sha256: current.txHash, verifier_sha256: verifier.moduleSha256,
  };
  const canonical = verifier.run("canonical", { json: JSON.stringify(result) }).canonical;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, enc.encode(canonical)));
  $("banner").className = "banner wait";
  $("banner").textContent = decision === "approved" ? "Approved. The signed answer was returned to the page." : decision === "rejected" ? "Rejected." : "Closed.";
  document.documentElement.dataset.state = "decided:" + decision;
  parent.postMessage({ type: "result", result_canonical: canonical, signature: b64(sig), public_key: publicKey }, "*");
}
$("approve").onclick = () => decide("approved");
$("reject").onclick = () => decide("rejected");
$("close").onclick = () => decide("invalid");

window.addEventListener("message", (e) => {
  if (e.source !== parent) return;
  const m = e.data;
  if (m?.type !== "verify" || typeof m.nonce !== "string") return;
  try { render(m); } catch { $("banner").className = "banner bad"; $("banner").textContent = "Do not approve. The request could not be read."; }
});
parent.postMessage({ type: "ready", public_key: publicKey, verifier_sha256: verifier.moduleSha256 }, "*");
