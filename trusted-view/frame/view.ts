// SPDX-License-Identifier: MIT OR Apache-2.0
// The trusted view. It is served from its own origin and embedded by another page in an iframe.
// It loads the WebAssembly verifier, takes the signing keys from the service's published list (never
// from the page that embeds it), checks what the page sends, shows what the service signed, and
// returns an answer signed with a key that only this document holds (generated here, not extractable).
// Nothing the embedding page sends is rendered as markup. Protocol: spec/TRUSTED-VIEW.md.
// The deployment's config.json names the product (`name`) and the service whose keys are published (`service`).

import { load } from "../../verifier-ts/src/index.ts";
import type { Verifier } from "../../verifier-ts/src/index.ts";

interface Config { keys_url: string; hosts: string[]; view_origin: string; name?: string; service?: string }
interface Key { id: string; purpose: string; algorithm: string; public_key: string; valid_from: string; valid_to: string | null; revoked_at: string | null }
interface Request {
  type: "verify"; v?: number; nonce: string; descriptor: unknown; transaction: unknown;
  /** A signed statement (what the service says the person is about to approve). */
  receipt?: Record<string, any>;
  /** Or an evidence bundle that holds the receipt (a recorded decision); `receipt_id` picks one, the first otherwise. */
  bundle?: Record<string, any>; receipt_id?: string;
}

const $ = (id: string): HTMLElement => document.getElementById(id)!;
const b64 = (u8: Uint8Array): string => { let s = ""; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };
const enc = new TextEncoder();
const short = (h: string | null | undefined): string => (h ? h.slice(0, 16) + "…" : "");

const REASONS: Record<string, string> = {
  transaction_mismatch: "What this page wants to carry out is not what was signed.",
  descriptor_hash: "The description of the request is not the one the signature names.",
  descriptor_malformed: "The description of the request is unreadable.",
  descriptor_field: "A field of the description is missing from what was signed.",
  no_transaction: "The signed statement carries no transaction.",
  receipt: "",
  expired: "This statement has expired. Ask for a new one.",
  not_a_statement: "This is not a statement the view can show.",
  no_receipt: "No signed statement was sent.",
};

/** Messages are accepted only from the page that embeds this view and only from the origins the deployment lists. */
function hostAllowed(config: Config, origin: string): boolean { return config.hosts.includes(origin); }

async function pinnedKeys(config: Config): Promise<Key[]> {
  const keys: Key[] = [];
  let url: string | null = config.keys_url;
  for (let page = 0; url && page < 20; page++) {
    const res: Response = await fetch(url, { credentials: "omit", cache: "no-store" });
    if (!res.ok) throw new Error(`keys ${res.status}`);
    const body = (await res.json()) as { data: Key[]; next_cursor: string | null };
    keys.push(...body.data);
    url = body.next_cursor ? `${config.keys_url}${config.keys_url.includes("?") ? "&" : "?"}cursor=${encodeURIComponent(body.next_cursor)}` : null;
  }
  return keys.filter((k) => k.purpose === "receipt");
}

const config = (await (await fetch("./config.json", { cache: "no-store" })).json()) as Config;
REASONS["receipt"] = `The signature does not verify against ${config.service ? `${config.service}'s` : "the service's"} published keys.`;
if (config.name) { document.title = config.name; $("name").textContent = config.name; }
const verifier: Verifier = await load(await fetch("./verifier.wasm"));
const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
const publicKey = b64(new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey)));
$("origin").textContent = location.host;
$("foot").textContent = `verifier ${short(verifier.moduleSha256)}`;

let keys: Key[] = [], keysError: string | null = null;
// The page's origin must be this view's own: a view with an opaque origin (an embedder's sandbox without
// allow-same-origin) cannot reach the key list, and fails closed.
if (location.origin !== config.view_origin) keysError = "This view is not running on its own origin.";
else { try { keys = await pinnedKeys(config); } catch (e) { keysError = `The signing keys could not be loaded (${(e as Error).message}).`; } }

// Messages go to the page that embeds the view when the browser says which it is, else to every listed host.
const embedder = (location.ancestorOrigins?.[0] as string | undefined) ?? "";
const targets: string[] = config.hosts.includes(embedder) ? [embedder] : config.hosts;

interface Current { nonce: string; origin: string; valid: boolean; reason: string | null; clear: any; txHash: string | null; decided: boolean; expiresAt: number }
let armedAt = 0, current: Current | null = null;
let visible = false;
let observer: IntersectionObserver | undefined;
const visibilityGated = "IntersectionObserver" in window;
if (visibilityGated) {
  // A fractional offset can cost a pixel. The geometry check is required even
  // when the browser also detects a covering element (visibility tracking).
  const tracksOcclusion = "isVisible" in IntersectionObserverEntry.prototype;
  const options = tracksOcclusion ? { trackVisibility: true, delay: 100 } : {};
  observer = new IntersectionObserver((entries) => {
    const entry = entries.at(-1) as (IntersectionObserverEntry & { isVisible?: boolean }) | undefined;
    const next = !!entry && entry.isIntersecting && entry.intersectionRatio >= 0.99 &&
      (!tracksOcclusion || entry.isVisible === true);
    if (next && !visible) armedAt = performance.now() + 500;
    visible = next;
    refreshApprove();
  }, { threshold: [0.99], ...options });
  observer.observe(document.querySelector(".card")!);
}
document.addEventListener("visibilitychange", () => {
  armedAt = performance.now() + 500;
  refreshApprove();
});
// Constrained hosts opt into a fixed viewport. The trusted document alone
// controls the sequence. A short frame cannot skip a field or approve a
// partially obscured page. Changing geometry starts again at the first page.
const paged = new URLSearchParams(location.search).get("layout") === "pages";
const card = document.querySelector<HTMLElement>(".card")!;
const nextPage = $("next") as HTMLButtonElement;
const backPage = $("back") as HTMLButtonElement;
const approveButton = $("approve") as HTMLButtonElement;
let pageNumber = 0;
let groups: HTMLTableRowElement[][] = [];
let fits = true;
let layoutWidth = 0, layoutHeight = 0;
function armPage() {
  visible = false;
  armedAt = performance.now() + 500;
  observer?.takeRecords();
  observer?.disconnect();
  observer?.observe(card);
}
function displayPage(index: number) {
  pageNumber = index;
  const last = index === groups.length - 1;
  groups.forEach((rows, i) => { for (const tr of rows) tr.hidden = i !== index; });
  backPage.hidden = groups.length < 2;
  backPage.disabled = index === 0;
  nextPage.hidden = last;
  nextPage.disabled = true;
  approveButton.hidden = !last;
  approveButton.disabled = true;
  $("progress").hidden = groups.length < 2;
  $("progress").textContent = "Step " + (index + 1) + " of " + groups.length;
  document.documentElement.dataset.page = String(index + 1);
  document.documentElement.dataset.pages = String(groups.length);
  armPage();
  refreshApprove();
}
function layoutPages() {
  if (!paged || !current?.valid || current.decided) return;
  document.documentElement.dataset.layout = "pages";
  layoutWidth = innerWidth;
  layoutHeight = innerHeight;
  const rows = [...document.querySelectorAll<HTMLTableRowElement>("#lines tr")];
  const withinViewport = () => card.getBoundingClientRect().height <= innerHeight - 2 && document.documentElement.scrollWidth <= innerWidth;
  for (const tr of rows) tr.hidden = false;
  nextPage.hidden = true;
  backPage.hidden = true;
  approveButton.hidden = false;
  $("progress").hidden = true;
  $("space").hidden = true;
  fits = true;
  groups = [rows];
  if (!withinViewport()) {
    // Reserve room for the largest set of controls (Back, Approve and Reject).
    $("progress").textContent = "Step " + rows.length + " of " + rows.length;
    $("progress").hidden = false;
    backPage.hidden = false;
    for (const tr of rows) tr.hidden = true;
    const pages: HTMLTableRowElement[][] = [[]];
    if (!rows.length || !withinViewport()) fits = false;
    for (const tr of rows) {
      tr.hidden = false;
      if (!withinViewport()) {
        const previous = pages.at(-1)!;
        if (!previous.length) { fits = false; break; }
        for (const old of previous) old.hidden = true;
        pages.push([]);
        if (!withinViewport()) { fits = false; break; }
      }
      pages.at(-1)!.push(tr);
    }
    if (!fits) {
      for (const tr of rows) tr.hidden = false;
      backPage.hidden = true;
      approveButton.hidden = true;
      approveButton.disabled = true;
      $("progress").hidden = true;
      $("space").hidden = false;
      delete document.documentElement.dataset.page;
      delete document.documentElement.dataset.pages;
      refreshApprove();
      return;
    }
    groups = pages;
  }
  displayPage(0);
}
nextPage.onclick = () => {
  refreshApprove();
  if (!current?.valid || current.decided || nextPage.disabled || pageNumber + 1 >= groups.length) return;
  displayPage(pageNumber + 1);
  $("title").focus({preventScroll: true});
};
backPage.onclick = () => {
  if (!current?.valid || current.decided || pageNumber === 0) return;
  displayPage(pageNumber - 1);
  $("title").focus({preventScroll: true});
};
if (paged) window.addEventListener("resize", layoutPages);
function refreshApprove(): void {
  const b = $("approve") as HTMLButtonElement;
  if (!current || current.decided) return;
  if (current.valid && !(Date.now() < current.expiresAt)) {
    current.valid = false;
    current.reason = "expired";
    document.documentElement.dataset.state = "refused";
    $("banner").className = "banner bad";
    $("banner").textContent = "This review expired. Start again with a fresh request.";
    b.hidden = true;
    nextPage.hidden = true;
    backPage.hidden = true;
    $("progress").hidden = true;
    $("space").hidden = true;
    $("reject").hidden = true;
    $("close").hidden = false;
  }
  const inView = visible && document.visibilityState === "visible";
  const sameSize = !paged || (layoutWidth === innerWidth && layoutHeight === innerHeight &&
    card.getBoundingClientRect().height <= innerHeight && document.documentElement.scrollWidth <= innerWidth);
  const ready = current.valid && inView && performance.now() >= armedAt && fits && sameSize;
  const last = !paged || (groups.length > 0 && pageNumber === groups.length - 1);
  b.disabled = !ready || !last;
  nextPage.disabled = !ready || last;
  document.documentElement.dataset.visible = String(inView);
  document.documentElement.dataset.gated = String(visibilityGated);
  b.title = ready ? "" : "The view must be fully visible for a moment before it can be approved.";
}
setInterval(refreshApprove, 150);

function row(label: string, value: string): HTMLTableRowElement {
  const tr = document.createElement("tr");
  const a = document.createElement("td"), b = document.createElement("td");
  a.textContent = label; b.textContent = value; // text, never markup
  tr.append(a, b);
  return tr;
}
function section(title: string, rows: HTMLTableRowElement[]): void {
  const h = document.createElement("h2"); h.textContent = title;
  const t = document.createElement("table"); rows.forEach((r) => t.append(r));
  $("detail").append(h, t);
}

/** Everything the view decides, with no DOM: what is shown and whether approval is possible. */
function check(m: Request): { valid: boolean; reason: string | null; clear: any; bundle: any; receipt: any } {
  if (keysError) return { valid: false, reason: "keys", clear: { reason: "keys" }, bundle: null, receipt: null };
  let bundle: any = null, receipt = m.receipt;
  if (m.bundle) {
    // The host's own key list is discarded: the receipt must verify against the published keys.
    bundle = verifier.verifyBundle({ ...m.bundle, keys });
    const held = m.bundle.receipts as any[] | undefined;
    receipt = m.receipt_id === undefined ? held?.[0] : held?.find((r) => r?.id === m.receipt_id);
    if (!(bundle as any).valid) return { valid: false, reason: "bundle", clear: { reason: "bundle" }, bundle, receipt };
  }
  if (!receipt) return { valid: false, reason: "no_receipt", clear: { reason: "no_receipt" }, bundle, receipt };
  if (!m.bundle) {
    const body = receipt.body;
    if (body?.kind !== "view_statement") return { valid: false, reason: "not_a_statement", clear: { reason: "not_a_statement" }, bundle, receipt };
  }
  const clear = verifier.clearSign(m.descriptor, receipt, keys, m.transaction);
  if (clear.valid && !m.bundle && !(Date.parse(String(receipt.body?.expires_at)) > Date.now())) return { valid: false, reason: "expired", clear: { reason: "expired" }, bundle, receipt };
  return { valid: clear.valid === true, reason: clear.valid ? null : (clear.reason ?? "receipt") + (clear.receipt_reason ? `:${clear.receipt_reason}` : ""), clear, bundle, receipt };
}

function render(m: Request, origin: string): void {
  $("lines").replaceChildren(); $("detail").replaceChildren(); $("title").textContent = "";
  const r = check(m);
  const clear = r.clear;
  const txHash = clear.transaction_sha256 ?? (verifier.run<{ sha256?: string }>("canonical", { json: JSON.stringify(m.transaction ?? null) }).sha256 ?? null);
  const banner = $("banner");
  if (r.valid) {
    banner.className = "banner ok"; banner.textContent = "Signature checked in this view. Read it, then decide.";
    $("title").textContent = clear.title;
    (clear.lines as { label: string; value: string }[]).forEach((l) => $("lines").append(row(l.label, l.value)));
  } else {
    banner.className = "banner bad";
    $("title").textContent = "Not verified";
    if (r.reason === "keys") banner.textContent = `Do not approve. ${keysError}`;
    else if (r.reason === "bundle") {
      banner.textContent = "Do not approve. The receipt bundle does not verify.";
      const bad = ((r.bundle?.receipts ?? []) as any[]).filter((x) => !x.valid).map((x) => `${x.id}: ${x.reason}`);
      if (!r.bundle?.audit?.ok) bad.push(`audit log: ${r.bundle?.audit?.reason}`);
      section("Why", bad.map((t, i) => row(String(i + 1), t)));
    } else {
      banner.textContent = `Do not approve. ${REASONS[clear.reason] ?? "The request does not verify."}`;
      const signed = r.receipt?.body?.transaction;
      if (clear.reason === "transaction_mismatch" && signed) {
        const shown = verifier.clearSign(m.descriptor, r.receipt, keys, signed);
        if (shown.valid) section("What was signed", shown.lines!.map((l) => row(l.label, l.value)));
        const asked = (m.transaction ?? {}) as Record<string, unknown>;
        const diffs = Object.keys({ ...signed, ...asked }).filter((k) => JSON.stringify(signed[k]) !== JSON.stringify(asked[k]));
        section("This page asked for something different", diffs.map((k) => row(k, typeof asked[k] === "object" ? JSON.stringify(asked[k]) : String(asked[k] ?? "(absent)"))));
      } else if (clear.reason === "receipt") section("Why", [row("Signature", String(clear.receipt_reason))]);
    }
  }
  $("foot").textContent = `verifier ${short(verifier.moduleSha256)} · transaction ${short(txHash)}${clear.descriptor_sha256 ? ` · descriptor ${short(clear.descriptor_sha256)}` : ""}`;
  $("actions").hidden = false;
  $("approve").hidden = !r.valid; $("reject").hidden = !r.valid; $("close").hidden = r.valid;
  ($("approve") as HTMLButtonElement).disabled = true;
  armedAt = performance.now() + 500;
  const expiresAt = r.receipt?.body?.kind === "view_statement"
    ? Date.parse(String(r.receipt.body.expires_at)) : Infinity;
  current = { nonce: m.nonce, origin, valid: r.valid, reason: r.reason, clear, txHash, decided: false, expiresAt };
  document.documentElement.dataset.state = r.valid ? "verified" : "refused";
  layoutPages();
  refreshApprove();
}

async function decide(decision: "approved" | "rejected" | "invalid"): Promise<void> {
  if (!current || current.decided) return;
  refreshApprove(); // Recheck expiry and visibility at the point of approval.
  if (decision === "approved" && (!current.valid || ($("approve") as HTMLButtonElement).disabled)) return;
  if ((decision === "invalid") === current.valid) return;
  current.decided = true;
  for (const id of ["approve", "reject", "close", "back", "next"]) ($(id) as HTMLButtonElement).disabled = true;
  const result = {
    v: 1, nonce: current.nonce, decision, reason: decision === "invalid" ? current.reason : null,
    receipt_id: current.clear.receipt_id ?? null, descriptor_sha256: current.clear.descriptor_sha256 ?? null,
    transaction_sha256: current.txHash, verifier_sha256: verifier.moduleSha256,
  };
  const canonical = verifier.run<{ canonical: string }>("canonical", { json: JSON.stringify(result) }).canonical;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, enc.encode(canonical)));
  $("banner").className = "banner wait";
  $("banner").textContent = decision === "approved" ? "Approved. The signed answer was returned to the page." : decision === "rejected" ? "Rejected." : "Closed.";
  document.documentElement.dataset.state = "decided:" + decision;
  parent.postMessage({ type: "result", result_canonical: canonical, signature: b64(sig), public_key: publicKey }, current.origin);
}
$("approve").onclick = () => void decide("approved");
$("reject").onclick = () => void decide("rejected");
$("close").onclick = () => void decide("invalid");

window.addEventListener("message", (e) => {
  if (e.source !== parent || !hostAllowed(config, e.origin)) return; // the embedder, and only an origin this deployment lists
  const m = e.data as Request;
  // One review per frame. An embedding page cannot replace details once displayed.
  if (current || m?.type !== "verify" || typeof m.nonce !== "string") return;
  try { render(m, e.origin); } catch { $("banner").className = "banner bad"; $("banner").textContent = "Do not approve. The request could not be read."; }
});
// Auto-height hosts size the frame to the card. Fixed hosts never receive size updates.
let lastHeight = 0;
new ResizeObserver(() => {
  const height = Math.ceil(document.querySelector(".card")!.getBoundingClientRect().height);
  if (paged || height === lastHeight) return;
  lastHeight = height;
  for (const h of targets) parent.postMessage({ type: "size", height }, h);
}).observe(document.querySelector(".card")!);
const ready = { type: "ready", public_key: publicKey, verifier_sha256: verifier.moduleSha256, keys_loaded: keys.length, keys_error: keysError };
for (const h of targets) parent.postMessage(ready, h);
