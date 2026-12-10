# webauthn-capture

Captures a real platform attestation (for example Windows Hello on a TPM 2.0) and runs the repo's "tpm" verifier on it.
Saves only public material to `out/<timestamp>.json` (gitignored via `out/`): attestationObject, clientDataJSON, credential id. No private key ever leaves the authenticator.

Run from the repo root:

    node --experimental-strip-types --disable-warning=ExperimentalWarning tools/webauthn-capture/server.mjs

Then open http://localhost:8787 (not 127.0.0.1: rp.id is "localhost"), press the button and approve the Windows Hello prompt.
The server prints the attestation format, whether the signature verified, whether the chain verified against an empty trust set
(always false by design), and the AIK certificate issuer and subject.
