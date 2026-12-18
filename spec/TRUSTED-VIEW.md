# Trusted view

Status: version 1, test mode, unaudited.

A trusted view is a small page served from its own origin and embedded in a frame by another page (the
*host*). It shows a person what a service signed, and returns the person's decision signed. The host cannot
read or change what the view shows, and cannot change the decision after it is signed.

It is generic. What is shown is described by a descriptor; which descriptors exist, and what a decision
authorises, is a product's business. The reference frame is `trusted-view/frame`, the host side is
`trusted-view/host`, the native counterparts are in `trusted-view/native`.

## 1. Deployment configuration

The view reads `./config.json` from its own origin:

```
{ "keys_url": "<where the service's published signing keys are read>",
  "hosts": [ "<origin that may embed the view>", ... ],
  "view_origin": "<the view's own origin>",
  "name": "<product name shown in the view, optional>",
  "service": "<name of the service whose keys are published, optional>" }
```

- The view takes signing keys only from `keys_url` (records with `purpose: "receipt"`), never from the host.
- It accepts messages only from its parent and only from an origin in `hosts`. The same list should be the
  page's `frame-ancestors`.
- If the page's origin is not `view_origin` (for example an opaque origin forced by a host's sandbox), the
  view refuses everything: it cannot reach the key list and fails closed.

## 2. Messages

All messages are `postMessage` between the host page and the frame, each sent to the other's exact origin.

### 2.1 Ready (view to host)

```
{ type: "ready", public_key, verifier_sha256, keys_loaded, keys_error }
```

`public_key` is the raw P-256 point (base64) of a key the view generated when it loaded; the private key is not
extractable. `verifier_sha256` is the hash of the verifier module the view runs.

### 2.2 Request (host to view)

```
{ type: "verify", v: 1, nonce, descriptor, transaction,
  receipt }                      // a statement the service signed (body kind "view_statement"), or
  bundle, receipt_id? }          // an evidence bundle that holds the receipt; receipt_id picks one, the first otherwise
```

- `descriptor`: `{ id, title, fields: [{ label, pointer, format?, currency_pointer? }] }`. `pointer` is an
  RFC 6901 pointer into the signed transaction. `format` is `text` (default) or `amount`. The receipt names
  the descriptor by the SHA-256 of its canonical form (`descriptor_sha256` in the signed body).
- `transaction`: what the host wants carried out. The view refuses unless it equals the transaction inside
  the signed receipt.
- Keys in the request are ignored.
- A statement carries `expires_at`; the view refuses a statement that has expired. A statement issuer should
  set it five minutes after issue.

### 2.3 Answer (view to host)

```
{ type: "result", result_canonical, signature, public_key }
```

`result_canonical` is the canonical JSON of

```
{ v: 1, nonce, decision: "approved" | "rejected" | "invalid", reason,
  receipt_id, descriptor_sha256, transaction_sha256, verifier_sha256 }
```

`signature` is ES256 (P-256, SHA-256, raw r||s, base64) by `public_key`. `invalid` is what a refusal returns;
`reason` names the check that failed: `keys`, `bundle`, `no_receipt`, `not_a_statement`, `expired`, or a
clear-signing reason (`transaction_mismatch`, `descriptor_hash`, `descriptor_malformed`, `descriptor_field`,
`no_transaction`, `receipt` followed by the receipt check that failed).

### 2.4 Size (view to host)

`{ type: "size", height }`: the height of the view's card, so the host can size the frame. Approval needs the
whole card visible, so a frame cut short cannot be approved in.

The host may opt into a fixed height with `fitContainer: true` and an explicitly sized slot. The frame
then opens with `?layout=pages` and sends no size messages. If the whole review would exceed the available
height, the trusted document groups consecutive signed rows into steps. Every step repeats the title,
origin and verification summary. Only the last step offers approval. Back returns to the previous step.
A resize restarts the sequence. A field that cannot fit on a single step prevents approval.

## 3. Rules the view keeps

1. Nothing the host sends is rendered as markup: every value is set as text.
2. The lines shown are produced by the verifier module's clear-signing check from the signed transaction and
   the descriptor the receipt names.
3. Next and Approve require at least 500 ms of visibility on the current step. The observer threshold
   is 99% to allow for rounding at subpixel boundaries. Browsers with visibility tracking must also
   report the card as unobscured. Without IntersectionObserver, approval stays disabled.
4. Each frame accepts one request and returns at most one decision. Clicks before arming are ignored.
5. The view rechecks statement expiry through the final click. An expired request can only be closed.

## 4. Rules the host keeps (`trusted-view/host`, `verifyDecision`)

The host accepts an answer only if

| Check | Reason on failure |
|---|---|
| the message has the three fields, and the result parses with `v: 1` and a known decision | `shape` |
| `public_key` is the key announced in `ready` | `key` |
| the signature verifies over `result_canonical` | `signature` |
| `nonce` is the host's own | `nonce` |
| `transaction_sha256` is the hash of the canonical form of the transaction it asked about | `transaction` |
| `descriptor_sha256` is the hash of the descriptor it sent (not checked for `invalid`) | `descriptor` |

The host creates the frame with `sandbox="allow-scripts allow-same-origin"`, an empty `allow` attribute and
`referrerpolicy="no-referrer"`.

## 5. Use as an approval for an enforcement point

A component that enforces rules on actions (an agent framework's authority, a guard in front of tool calls, a
policy engine) often answers "this needs a person's approval" together with a digest of the action. The
trusted view is the display for that approval, with this binding:

- the action, in canonical form, is the `transaction` of the request, and the enforcement point's digest is
  its SHA-256;
- a decision releases the action only if it passes every host check above, its `decision` is `approved`, and
  its `transaction_sha256` equals the digest.

`trusted-view/host/approval.ts` is this rule in code: `actionDigest(action)` and
`verifyApproval(answer, { nonce, digest, announcedKey? })`. The nonce is the one the enforcement point made for the hold.

The decision alone does not prove which view produced it (section 6), so an enforcement point treats it as the
person's answer on a display the host could not alter, and keeps its own authentication of the person.

## 6. Not guaranteed

- The announced key is not anchored anywhere. A server cannot tell from the answer alone that the genuine
  view made it.
- Visibility checks are partial outside Chromium browsers; the 500 ms delay is a heuristic.
- A compromised browser or operating system can change what is displayed. Only a hardware display protects
  against that.

## 7. Native counterparts

`trusted-view/native/swift` and `trusted-view/native/kotlin` implement the same request, clear-signing lines
and decision encoding, with a decision key held in platform hardware where there is one (Secure Enclave,
Android Keystore or StrongBox). `verifier_sha256` then carries an identifier of the native implementation.
The cases in `trusted-view/native/vectors/view-vectors.json` are the conformance vectors for both.

## 8. Conformance

- `trusted-view/test/host.test.ts`: the host checks and the canonical form.
- `trusted-view/native/vectors/view-vectors.json`: clear-signing cases and canonical samples every
  implementation of the view must reproduce.
- `vectors/clear-sign.json`: the clear-signing check itself.
