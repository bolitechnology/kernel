# Confidential-computing test vectors

Vendor-ecosystem test vectors, fetched 7 Dec 2026. None was produced by this project or on its hardware.

- `attestation.bin`, `vcek.testcer`: an AMD SEV-SNP attestation report and the VCEK certificate of its chip, from google/go-sev-guest `verify/testdata` (Apache-2.0).
- `ask_ark_milan.pem`: the Milan ASK and ARK of AMD, from google/go-sev-guest `verify/trust`; byte-identical to the answer of `https://kdsintf.amd.com/vcek/v1/Milan/cert_chain` on 7 Dec 2026.
- `tdx_prod_quote_SPR_E4.dat`: an Intel TDX version 4 quote, from google/go-tdx-guest `testing/testdata` (Apache-2.0).
- `trusted_root.pem`: Intel SGX Root CA, from google/go-tdx-guest `verify`; same SHA-256 fingerprint as the certificate Intel publishes, on 7 Dec 2026.
