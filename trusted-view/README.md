# trusted-view

A page on its own origin that shows a person what a service signed and returns their decision signed.
Protocol: `spec/TRUSTED-VIEW.md`.

| Path | What it is |
|---|---|
| `frame/` | The view itself: `index.html`, `view.css`, `view.ts`. It loads the WebAssembly verifier, reads the service's published keys, checks the request, shows the lines, signs the answer. |
| `host/view.ts` | The host page's side: `openTrustedView` (frame attributes, messages, sizing) and `verifyDecision`. Browser code, no dependencies. |
| `host/approval.ts` | A decision as the approval of one held action at an enforcement point: `actionDigest`, `verifyApproval` (specification section 5). Runs wherever WebCrypto does. |
| `descriptor.ts` | The descriptor shape and its hash. |
| `native/swift`, `native/kotlin` | The same contract for iOS/macOS and Android/JVM, with platform key stores. |
| `native/vectors/` | Cases both native implementations reproduce (`tools/make-native-vectors.ts`). |
| `test/` | Host checks, canonical form, vectors. |

## Deploying a view

A deployment builds `frame/` (TypeScript types stripped, the import of the verifier wrapper pointed at the
built `verifier.js`), adds `verifier.js` and `verifier.wasm` from a kernel release, and writes its own
`config.json` (`keys_url`, `hosts`, `view_origin`, and optionally `name` and `service`). It should serve the
view with a content security policy that allows only its own scripts and styles, `connect-src` to the key
list, and `frame-ancestors` equal to `hosts`.

The kernel ships no descriptor and names no product. `../view/` is the older self-contained demo (keys passed
by the host page, opaque origin, in-browser conformance page); the frame here is the one to deploy.

## Test

`npm test` at the repository root; `npx tsc --noEmit -p trusted-view/frame/tsconfig.json` type-checks the
frame. Native: `swift test` in `native/swift`; `gradle :core:test` in `native/kotlin` (JDK 17).

## Status

Test mode, unaudited. The native package names (`TrustedView`, `trustedview`) are unchanged from
the first implementation. What was run on which device is recorded in the native README files.
