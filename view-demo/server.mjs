// SPDX-License-Identifier: MIT OR Apache-2.0
// Serves the demo from two origins: the host page and the trusted view. They differ in host name and port,
// so neither can read the other, and the view is embedded without `allow-same-origin`.
//
//   node view-demo/server.mjs            host http://localhost:8801  view http://127.0.0.1:8802
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const HOST_PORT = Number(process.env.HOST_PORT ?? 8801), VIEW_PORT = Number(process.env.VIEW_PORT ?? 8802);
const EVIL_PORT = VIEW_PORT + 1;
export const HOST_ORIGIN = `http://localhost:${HOST_PORT}`, VIEW_ORIGIN = `http://127.0.0.1:${VIEW_PORT}`, EVIL_ORIGIN = `http://127.0.0.2:${EVIL_PORT}`;
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".wasm": "application/wasm", ".png": "image/png" };

// The view's policy: nothing but its own scripts, styles and module; no network, no images, no frames, no forms,
// no plugins; embeddable only by the host. 'wasm-unsafe-eval' is what compiling a WebAssembly module needs.
export const VIEW_CSP = `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors ${HOST_ORIGIN}`;
export const HOST_CSP = `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-src ${VIEW_ORIGIN}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;

const hostFiles = { "/": "view-demo/host/index.html", "/host.js": "view-demo/host/host.js", "/host.css": "view-demo/host/host.css", "/conformance.html": "view-demo/host/conformance.html", "/conformance.js": "view-demo/host/conformance.js", "/demo-data.json": "view-demo/host/demo-data.json", "/verifier.js": "view-demo/dist/verifier.js", "/verifier.wasm": "view-demo/dist/verifier.wasm", "/release.json": "view-demo/dist/release.json" };
const viewFiles = { "/": "view-demo/frame/index.html", "/view.js": "view-demo/frame/view.js", "/view.css": "view-demo/frame/view.css", "/verifier.js": "view-demo/dist/verifier.js", "/verifier.wasm": "view-demo/dist/verifier.wasm" };

async function send(res, file, headers) {
  try {
    const body = await readFile(join(ROOT, file));
    res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream", "cache-control": "no-store", ...headers });
    res.end(body);
  } catch { res.writeHead(404, { "content-type": "text/plain" }); res.end("not found"); }
}

export function start() {
  const common = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "cross-origin-opener-policy": "same-origin" };
  const host = createServer((req, res) => {
    const path = new URL(req.url, HOST_ORIGIN).pathname;
    if (path.startsWith("/vectors/")) {
      const f = path.slice(1);
      if (!/^vectors\/[a-z0-9-]+\.json$/.test(f)) { res.writeHead(404); return res.end(); }
      return send(res, f, { ...common, "content-security-policy": HOST_CSP });
    }
    const file = hostFiles[path];
    if (!file) { res.writeHead(404); return res.end("not found"); }
    send(res, file, { ...common, "content-security-policy": HOST_CSP });
  });
  const view = createServer((req, res) => {
    const path = new URL(req.url, VIEW_ORIGIN).pathname;
    const file = viewFiles[path];
    if (!file) { res.writeHead(404); return res.end("not found"); }
    // The embedded document has an opaque origin, so its own scripts and module are fetched cross-origin and need CORS.
    send(res, file, { ...common, "content-security-policy": VIEW_CSP, "access-control-allow-origin": "*", "cross-origin-resource-policy": "cross-origin", "permissions-policy": "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=()" });
  });
  // A third origin that tries to embed the view; used by the tests to show the view refuses foreign embedders.
  const evil = createServer((req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end(`<!doctype html><title>other</title><iframe sandbox="allow-scripts" src="${VIEW_ORIGIN}/" width="400" height="300"></iframe>`); });
  return new Promise((resolve) => host.listen(HOST_PORT, "127.0.0.1", () => view.listen(VIEW_PORT, "127.0.0.1", () => evil.listen(EVIL_PORT, "127.0.0.2", () => resolve({ close: () => { host.close(); view.close(); evil.close(); } })))));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) { await start(); console.log(`host ${HOST_ORIGIN}  view ${VIEW_ORIGIN}`); }
