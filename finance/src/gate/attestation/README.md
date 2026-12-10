# Offline attestation verifiers

Real verifiers behind the `AttestationVerifier` interface in `../approver.ts`. Dependencies: `node:crypto` only.

| File | What it verifies |
|---|---|
| `android.ts` | Android Key Attestation: chain to pinned roots, validity, caller-supplied revocation list, KeyDescription extension `1.3.6.1.4.1.11129.2.1.17` (attestationVersion, attestation and keymaster security level TEE or StrongBox, challenge, rootOfTrust Verified and locked, osPatchLevel, purpose SIGN, origin GENERATED). Properties are trusted only from `teeEnforced`. |
| `webauthn.ts` | W3C WebAuthn L3 `packed` (x5c and self) and `none`: authenticatorData, rpIdHash, UP and UV flags, AAGUID allow list, clientDataHash, signature counter input, optional registered key binding. |
| `apple.ts` | Apple App Attest (nonce, keyId, appId hash, counter 0, AAGUID, chain). Written from Apple public documentation. |
| `chain.ts`, `der.ts`, `cbor.ts` | Shared chain validation, strict DER reader and CBOR reader. |
| `index.ts` | `CompositeAttestationVerifier` routes by `evidence.kind`. |

Evidence kinds: `android-key-attestation` (`claims.x5c`, base64 DER, leaf first), `webauthn-attestation` (`claims.attestationObject`, `claims.clientDataJSON`, base64url), `apple-app-attest` (`claims.attestationObject`, `claims.keyId`, base64).
The challenge is the approval digest: the 32 raw bytes of the hex digest (Android attestationChallenge, base64url in clientData, SHA-256 input for Apple).

## Trust anchors: NOT bundled

No certificate bytes are in this repository. The caller supplies roots (PEM, DER or `X509Certificate`), for example loaded from a file with `readFileSync`. Obtain them yourself and check them out of band:

- Android: https://developer.android.com/privacy-and-security/security-key-attestation (certificate chain and root certificate sections). Pin ALL current Google hardware attestation roots: the long-standing RSA root, the ECDSA P-384 root, and the new root Google announced for 2026 (the documentation describes the rotation; take the exact certificates and dates from it). A chain that ends in a root you did not pin fails.
- Apple: the Apple App Attestation Root CA, linked from https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
- WebAuthn: per-vendor roots from the FIDO Metadata Service (https://fidoalliance.org/metadata/). Nothing is fetched here.

## Revocation

Caller supplied. Pass `revocationList: () => StatusList` (`entries` keyed by lower-case hex serial without leading zeros, the format of the Google attestation status list at https://android.googleapis.com/attestation/status). The verifier never fetches. A missing list fails closed unless `allowMissingRevocationList` is set. A list older than `revocationMaxAgeMs` (7 days) fails.

## Wiring into the approver tiers

Pass a verifier as `verifier` to `verifyApproval` or `verifyTiered`; only `phone-passkey` approvals consult it (low tier). The high tier allows no phone passkey today. For a passkey high tier build a `WebAuthnAttestationVerifier` with `requireUserVerification: true` (the default) and `allowNone` and `allowSelf` left false.

## Honest status

- SYNTHETIC vectors only. The tests build a test CA, intermediate and leaf with hand-encoded extensions. Nothing was tested against a real device, a real Google, Apple or FIDO root, or real authenticator output. Field layouts follow the public documentation and may differ from real devices in ways the tests cannot show.
- No revocation fetching. No OCSP or CRL.
- Roots are not bundled; the 2026 Google root is documented here, not embedded.
- Chain checks do not cover name constraints, path length, key usage bits or policy constraints. Android: only the leaf extension is read.
- WebAuthn: `tpm`, `android-key`, `android-safetynet`, `apple`, `fido-u2f` formats and ECDAA are refused. Only ES256, EdDSA and RS256 keys. No assertion (get) verification and no metadata statement or authenticator status checks. `none` and self attestation give no hardware proof and are off by default.
- Apple: the receipt is not processed, no fraud metric, development AAGUID off by default.
- A false `verified` hint from the device is always refused; a true one is ignored.
