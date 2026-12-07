# Trusted view demo

A host page (`http://localhost:8801`, untrusted) embeds the trusted view (`http://127.0.0.1:8802`) in an iframe with
`sandbox="allow-scripts"` and no `allow-same-origin`. The view runs under a strict CSP (own scripts and module only,
no network beyond its own origin, no frames, no forms, embeddable only by the host), loads the WebAssembly
verifier, and for each request:

1. verifies the receipt bundle offline (receipts, rotations, audit chain);
2. clear-signs: decodes what is shown from the **signed** transaction with a descriptor the receipt names
   by hash, and refuses unless the transaction the host wants to carry out is exactly the signed one;
3. shows the lines as text (never markup), enables Approve only when the frame is fully visible and uncovered
   (IntersectionObserver v2, where supported) for a moment, and
4. returns the decision signed (ES256, a non-extractable key made in the view) over the host's nonce, the receipt id,
   the descriptor hash, the transaction hash and the verifier's hash. The host verifies the signature with the same verifier.

Run: `sh view-demo/build.sh` (needs the wasm and TypeScript builds), `node view-demo/server.mjs`, open the host page.
Test: `cd view-demo && npm install && PLAYWRIGHT_BROWSERS_PATH=... node test/e2e.mjs` (Chromium via playwright-core, or
`CHROME=<path to Chrome>`). 9 tests: the vectors in the browser, a good request, a rejected one, a tampered receipt, an
altered amount, an edited answer, markup in signed values, isolation, and refusal to be embedded by another origin.

## What this does and does not guarantee

- The host cannot read or alter the view's contents, and cannot change the decision after it is signed without the
  signature failing. It cannot make the view show text the receipt does not carry.
- It does **not** prove to a remote party that the answer came from this genuine view: the signing key is made in the
  view at load, and the host announces it. Anchoring that key (an extension page with a persistent key, or an origin
  registration the relying party pins) is the next step and is not built.
- Clickjacking and overlay defences are partial (observer v2 is Chrome only; the 500 ms arming delay is a heuristic).
- It does not protect against a compromised browser or operating system. Only a hardware display does.
- Demo data is invented. The core ships no descriptor for any product.

`screenshots/` holds the recorded runs (Chrome for Testing 159 on Linux; `chrome-windows/` is stable Chrome on Windows).
