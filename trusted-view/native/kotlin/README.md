# Trusted view (Kotlin)

The Android and JVM counterpart of the web trusted view: same request and decision JSON, same canonical form, same clear-signing lines, decisions signed ES256 (raw r||s).

| Module | Contents | Status |
| --- | --- | --- |
| `core` (JVM) | canonical JSON, Ed25519 receipt check against pinned keys, clear-signing lines, decision encoding and signing, `SoftwareSigner` | built and tested on a Linux host with JUnit (7 tests, against vectors made by the service's TypeScript in `../vectors/view-vectors.json`) |
| `android` | `KeystoreSigner` (Android Keystore P-256 key, StrongBox when asked, attestation challenge, certificate chain for the server), `PlayIntegrity` (standard API token request bound to the request hash) | compiles against the Android SDK (AGP 9.5.3, compileSdk 37); run on an Android emulator on 7 Dec 2026 (API 35, Android 15, x86_64 Play image, KVM, software rendering): 8 instrumented tests pass (`:android:connectedDebugAndroidTest`): the core contract on the device, a Keystore key made with an attestation challenge, its certificate chain exported, a decision signed for every shared case and verified, StrongBox refused rather than replaced, and the Play Integrity request path. The emulator's Keystore is software-backed. NOT run on a physical device; StrongBox and the TEE were not exercised |

Limits: a signed decision says what the person answered to the lines this code showed; it does not make the screen trustworthy, and a compromised operating system can change what is displayed. StrongBox and key attestation prove key custody and app identity to a server (spec/ATTESTATION.md), not what was shown. There is no silent fallback from StrongBox to the TEE. Play Integrity is a signal. Receipts are read only when signed with Ed25519. Numbers in requests must be integers. `verifier_sha256` in a decision names this code (`trusted-view-kotlin/0.2.0`), not a module hash.

Run: `gradle :core:test` here (JDK 17). The Android module is included when `ANDROID_HOME` is set: `gradle :android:compileReleaseKotlin`.

Found by running on the emulator and fixed: Android has no `SHA256withECDSAinP1363Format` (signatures are now made in DER and
converted), and no `Ed25519` before Android 16 (receipts are now checked by a plain-Kotlin verifier, `Ed25519.kt`, tested on RFC 8032
vectors; not audited). An API 37 image could not be used: its display service crashed under software rendering in this environment.
Play Integrity on the emulator, with no linked project: `StandardIntegrityException errorCode=-15` (Play services out of date). It was
not verified against Google. The emulator's attestation chain ends in the Android software attestation root, whose intermediate
certificate expired on 8 Jan 2026: the service refuses it by default and at the current date under any policy
(`attest/test/android.test.ts`).
