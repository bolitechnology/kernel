# Runtime attestation fixture

`attestation-swtpm.json`: an attestation (`runtime-attestation/2`) made on 7 Dec 2026 by `measured-runtime attest` (runtime/host)
for the example guard and the verifier module of that day, with a software TPM (swtpm, tpm2-tools) started for the purpose. It is
not from a hardware TPM. Made by `tools/make-runtime-fixture.ts`.

`attestation-swtpm-v1.json`: a version 1 attestation (`boli-runtime-attestation/1`), recorded on 7 Dec 2026 before the identifiers
were made neutral, with a software TPM. Frozen: it shows that version 1 documents still verify. The guard it names is a product
guard that is not in this repository; the verification rules need only its hash, which the document states.
