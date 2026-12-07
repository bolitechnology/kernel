# Attestation statements

Status: version 1, verifier only, unaudited. Tested on recorded third-party samples, vendor test vectors and
generated chains; not run by this project against a physical device or confidential-computing hardware.

This part of the kernel defines what the verifiers in `attest/` accept and what they return. A verifier is a
pure check: the caller supplies the statement, the challenge it issued, the expected application, the roots it
trusts and the time. A verifier fetches nothing and stores nothing. A refusal is an `AttestationError` with a
stable `code`.

Two families:

- **Device evidence**: a key lives in secure hardware of a phone and a named application may use it.
- **Workload evidence**: a virtual machine was launched with a given measurement on a confidential-computing
  processor.

Runtime attestation by a TPM quote is in `RUNTIME.md`.

## 1. Device evidence

Every device verifier returns

```
{ platform: "ios" | "android",
  kind: "app_attest_attestation" | "app_attest_assertion" | "key_attestation" | "play_integrity",
  key_id, secure_hardware: "secure_enclave" | "strongbox" | "tee" | "none",
  app_id, verified_at, claims: { ... }, limits: [ ... ] }
```

`limits` is never empty: it states what the evidence does not prove.

### 1.1 Apple App Attest (`attest/src/apple.ts`)

Attestation (first use of a key): the CBOR attestation object with format `apple-appattest`; the certificate
chain must end in Apple's App Attestation root; the nonce in the leaf certificate (extension
`1.2.840.113635.100.8.2`) must equal SHA-256(authenticator data || client data hash); the key identifier and
the credential identifier must be SHA-256 of the leaf public key; the relying-party hash must be SHA-256 of the
application identifier (`<team>.<bundle>`); the counter must be zero; the authenticator's AAGUID must be the
one of the environment the caller names (`appattest` for production, `appattestdevelop` for development). The
verifier returns the public key to store.

Assertion (later requests): signature by the stored key over SHA-256(authenticator data || client data hash);
the relying-party hash as above; the counter must be greater than the last one accepted.

### 1.2 Android key attestation (`attest/src/android.ts`)

The certificate chain must end in one of Google's hardware attestation roots (or roots the caller names for
tests). The key description extension (`1.3.6.1.4.1.11129.2.1.17`) of the leaf is parsed; the attestation
challenge must equal the caller's; the attestation and KeyMint security levels must be `TrustedEnvironment` or
`StrongBox` (StrongBox when demanded); by default the device must be locked with verified boot state
`Verified`; the application package and signing-certificate digests must be the expected ones when given.

### 1.3 Play Integrity (`attest/src/play-integrity.ts`)

Input is the verdict already decrypted and decoded by Google's server API. The verifier checks the package
name, the request hash, the age of the timestamp (two minutes unless the caller says otherwise), the application recognition verdict, the signing-certificate
digest and the device integrity labels the caller requires. It is a signal about the device and the
application; it attests no key (`key_id` is empty, `secure_hardware` is `none`).

## 2. Workload evidence (`attest/src/confidential.ts`)

```
{ kind: "sev-snp" | "tdx", measurement, report_data, version, debug, details: { ... }, limits: [ ... ] }
```

Policy given by the caller: the time, and optionally the expected launch measurement, the expected report
data, whether a debuggable guest is accepted (off by default), and test roots.

### 2.1 AMD SEV-SNP

Input: the 1184-byte attestation report (versions 2 to 5), the VCEK certificate, and the ASK and ARK
certificates. The ARK must be AMD's published root for the product line; ARK signs ASK, ASK signs VCEK; the
report signature (ECDSA P-384 with SHA-384 over the first 0x2A0 bytes, r and s little-endian in the report)
must verify under the VCEK; certificates must be valid at the given time. `measurement` is the report's launch
measurement.

### 2.2 Intel TDX

Input: a version 4 quote (ECDSA-256 attestation key type). The quote signature must verify under the
attestation key; the quoting enclave report must bind that key (SHA-256 of attestation key and authentication
data in its report data) and be signed by the PCK leaf; the PCK chain must end in Intel's SGX root.
`measurement` is `MRTD`; the run-time measurement registers are in `details`.

Not checked for either: revocation lists and TCB collateral (the caller must fetch and judge them), and that
the report data was chosen by the party the caller thinks it was.

## 3. Conformance

`attest/test/` holds the cases and `attest/test/fixtures/` the statements, with their provenance in the README
files there. An implementation must accept each recorded statement under the stated inputs and refuse each
listed alteration with the same code.
