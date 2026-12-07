// SPDX-License-Identifier: MIT OR Apache-2.0
// End-to-end test in a real browser: the host page and the trusted view run in two origins, the view embedded in a
// sandbox without allow-same-origin. Environment: PLAYWRIGHT_BROWSERS_PATH (or CHROME for an installed Chrome),
// SHOTS (directory for screenshots).
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { start, HOST_ORIGIN, VIEW_ORIGIN, EVIL_ORIGIN, VIEW_CSP } from "../server.mjs";

const SHOTS = process.env.SHOTS ?? "view-demo/screenshots";
mkdirSync(SHOTS, { recursive: true });
const server = await start();
const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME, headless: true } : { channel: "chromium", headless: true });
let passed = 0;
const results = [];
async function t(name, fn) {
  const ctx = await browser.newContext({ viewport: { width: 1180, height: 820 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  try { await fn(page); passed++; results.push(`ok   ${name}`); }
  catch (e) { results.push(`FAIL ${name}: ${e.message.split("\n")[0]}`); await page.screenshot({ path: `${SHOTS}/FAIL-${passed}.png` }).catch(() => {}); process.exitCode = 1; }
  await ctx.close();
}
const open = async (page) => {
  await page.goto(HOST_ORIGIN + "/");
  await page.waitForSelector("html[data-ready='1']");
  const frame = page.frames().find((f) => f.url().startsWith(VIEW_ORIGIN));
  assert.ok(frame, "the view frame exists");
  return frame;
};
const outcome = (page) => page.evaluate(() => document.documentElement.dataset.outcome);
const approveEnabled = (frame) => frame.waitForFunction(() => !document.getElementById("approve").disabled, null, { timeout: 8000 });

await t("conformance vectors pass in the browser", async (page) => {
  await page.goto(HOST_ORIGIN + "/conformance.html");
  await page.waitForSelector("html[data-done]", { timeout: 60000 });
  const text = await page.textContent("#summary");
  assert.match(text, /^260 passed, 0 skipped, 0 failed/);
  await page.screenshot({ path: `${SHOTS}/conformance.png` });
});

await t("a good receipt and transaction verify offline, are shown, and the decision comes back signed", async (page) => {
  const frame = await open(page);
  await page.click("#run-good");
  await frame.waitForSelector("html[data-state='verified']");
  const rows = await frame.$$eval("#lines tr", (trs) => trs.map((r) => r.textContent));
  assert.deepEqual(rows, ["Amount250.00 USD", "ToHarbour Supplies Ltd (acct 0041-7782)", "ReferenceInvoice 2291"]);
  assert.match(await frame.textContent("#banner"), /Verified offline/);
  await approveEnabled(frame);
  await page.screenshot({ path: `${SHOTS}/1-verified.png` });
  await frame.click("#approve");
  await page.waitForFunction(() => document.documentElement.dataset.outcome);
  assert.equal(await outcome(page), "accepted:approved");
  const shown = JSON.parse(await page.textContent("#host-result"));
  assert.equal(shown.signature_valid, true); assert.equal(shown.key_is_the_one_announced, true); assert.equal(shown.nonce_matches, true);
  await page.screenshot({ path: `${SHOTS}/2-approved.png` });
});

await t("a rejected decision is also signed", async (page) => {
  const frame = await open(page);
  await page.click("#run-good");
  await frame.waitForSelector("html[data-state='verified']");
  await frame.click("#reject");
  await page.waitForFunction(() => document.documentElement.dataset.outcome);
  assert.equal(await outcome(page), "accepted:rejected");
});

await t("a tampered receipt does not verify and cannot be approved", async (page) => {
  const frame = await open(page);
  await page.click("#run-tampered-receipt");
  await frame.waitForSelector("html[data-state='refused']");
  assert.match(await frame.textContent("#banner"), /Do not approve\. The receipt bundle does not verify/);
  assert.match(await frame.textContent("#detail"), /body_hash/);
  assert.equal(await frame.isVisible("#approve"), false);
  await page.screenshot({ path: `${SHOTS}/3-tampered-receipt.png` });
  await frame.click("#close");
  await page.waitForFunction(() => document.documentElement.dataset.outcome);
  assert.equal(await outcome(page), "accepted:invalid");
  assert.match(await page.textContent("#host-result"), /"reason": "bundle"/);
});

await t("an altered amount fails and the view shows what was signed", async (page) => {
  const frame = await open(page);
  await page.click("#run-altered-amount");
  await frame.waitForSelector("html[data-state='refused']");
  assert.match(await frame.textContent("#banner"), /not the one that was signed/);
  const detail = await frame.textContent("#detail");
  assert.match(detail, /250\.00 USD/); assert.match(detail, /2500\.00/);
  assert.equal(await frame.isVisible("#approve"), false);
  await page.screenshot({ path: `${SHOTS}/4-altered-amount.png` });
  await frame.click("#close");
  await page.waitForFunction(() => document.documentElement.dataset.outcome);
  assert.match(await page.textContent("#host-result"), /"reason": "transaction_mismatch"/);
});

await t("a host that edits the signed answer is caught by the signature check", async (page) => {
  const frame = await open(page);
  await page.click("#run-forge-result");
  await frame.waitForSelector("html[data-state='verified']");
  await frame.click("#reject");
  await page.waitForFunction(() => document.documentElement.dataset.outcome);
  assert.equal(await outcome(page), "rejected-by-host");
  assert.match(await page.textContent("#host-result"), /"signature_valid": false/);
  await page.screenshot({ path: `${SHOTS}/5-forged-decision.png` });
});

await t("markup in signed values is shown as text, not run", async (page) => {
  const frame = await open(page);
  await page.evaluate(() => window.__send("markup"));
  await frame.waitForSelector("html[data-state='verified']");
  assert.equal(await frame.$$eval("img, script:not([src])", (n) => n.length), 0);
  assert.match(await frame.textContent("#lines"), /<img src=x onerror=/);
  assert.notEqual(await page.title(), "pwned"); assert.notEqual(await frame.title(), "pwned");
});

await t("isolation: opaque origin, no host access, strict CSP, no network", async (page) => {
  const frame = await open(page);
  const el = await page.$("iframe");
  const sandbox = await el.getAttribute("sandbox");
  assert.equal(sandbox, "allow-scripts"); assert.ok(!sandbox.includes("allow-same-origin"));
  const host = await page.evaluate(() => {
    const f = document.querySelector("iframe");
    let doc = "readable"; try { doc = f.contentDocument === null ? "null" : "readable"; } catch { doc = "blocked"; }
    let read = "ok"; try { void f.contentWindow.document.body; } catch { read = "SecurityError"; }
    return { doc, read };
  });
  assert.notEqual(host.doc, "readable"); assert.equal(host.read, "SecurityError");
  const inside = await frame.evaluate(async (hostOrigin) => {
    const violations = [];
    document.addEventListener("securitypolicyviolation", (e) => violations.push(e.violatedDirective));
    let parentRead = "ok"; try { void parent.document.body; } catch { parentRead = "SecurityError"; }
    let fetchOther = "ok"; try { await fetch(hostOrigin + "/demo-data.json"); } catch { fetchOther = "blocked"; }
    let inline = "ran"; window.__inline = 0;
    try { const s = document.createElement("script"); s.textContent = "window.__inline = 1"; document.head.append(s); } catch {}
    let storage = "ok"; try { void localStorage.length; } catch { storage = "blocked"; }
    await new Promise((r) => setTimeout(r, 100));
    return { origin: self.origin, secure: isSecureContext, parentRead, fetchOther, inlineRan: window.__inline === 1, storage, violations };
  }, HOST_ORIGIN);
  assert.equal(inside.origin, "null"); assert.equal(inside.secure, true);
  assert.equal(inside.parentRead, "SecurityError"); assert.equal(inside.fetchOther, "blocked");
  assert.equal(inside.inlineRan, false); assert.equal(inside.storage, "blocked");
  assert.ok(inside.violations.includes("script-src-elem") || inside.violations.includes("script-src"), `violations: ${inside.violations}`);
  const res = await page.request.get(VIEW_ORIGIN + "/");
  assert.equal(res.headers()["content-security-policy"], VIEW_CSP);
  assert.equal(res.headers()["x-content-type-options"], "nosniff");
  assert.match(VIEW_CSP, /frame-ancestors http:\/\/localhost:\d+/);
});

await t("only the host may embed the view: another origin that frames it is refused", async (page) => {
  await page.goto(EVIL_ORIGIN + "/");
  await page.waitForTimeout(1500);
  const frame = page.frames().find((f) => f !== page.mainFrame());
  assert.ok(frame, "the other page tried to embed the view");
  assert.ok(frame.url().startsWith("chrome-error://") || frame.url() === "about:blank", `framed url: ${frame.url()}`);
  const text = await frame.content().catch(() => "");
  assert.ok(!text.includes("Trusted view"), "the view did not render in a foreign page");
});

await t("the verifier the view loaded is the one the release lists", async (page) => {
  await open(page);
  const state = await page.evaluate(() => document.documentElement.dataset.release);
  if (process.env.REQUIRE_RELEASE) assert.equal(state, "match");
  else assert.ok(["match", "none"].includes(state), `release state ${state}`);
});

console.log(results.join("\n"));
console.log(`${passed} of ${results.length} passed`);
await browser.close(); server.close();
