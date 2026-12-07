# Attestation fixtures

Recorded (real devices, third-party, Apache-2.0):
- `apple-ios-14.4-development.yaml`: an App Attest attestation and assertion recorded on an iPhone (iOS 14.4, development environment), from veehaitch/devicecheck-appattest `src/test/resources/ios-14.4.yaml`.
- `akita-SB_RSA_NONE.*`, `akita-TEE_EC_NONE.*`: Android key attestation chains from a Pixel 9, from android/keyattestation `testdata/akita/sdk34`. The device had an unlocked bootloader (verified boot state UNVERIFIED).

Published roots, fetched 6 Dec 2026: `apple-app-attestation-root.pem` (Apple), `google-roots.json` (android.googleapis.com/attestation/root).

Synthetic (made here, not from any device): `synthetic-android.json`, from `tools/make-attest-fixtures.ts`, with a test root.

There is no recorded Play Integrity token: its tests use hand-written verdicts.

Recorded by this project on an emulator (not a device): `emulator-api35-keystore.json`, written by the Kotlin wrapper's instrumented test on
7 Dec 2026 on an Android emulator (API 35, Android 15, x86_64 Play image). Software-backed Keystore; the chain ends in the Android
software attestation root and its intermediate expired on 8 Jan 2026. Certificates and a signature only, no private key.
