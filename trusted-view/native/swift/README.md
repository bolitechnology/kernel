# TrustedView (Swift)

The native counterpart of the web trusted view: it checks a signed statement against a pinned key list, shows the plain-language lines read from the signed transaction, and returns a decision signed ES256 by a key on the device.

Contract (same JSON as the web view): request `{v:1, nonce, descriptor, receipt, transaction}`; decision `{v:1, nonce, decision: approved|rejected|invalid, reason, receipt_id, descriptor_sha256, transaction_sha256, verifier_sha256}`, canonical JSON (sorted keys), signature raw r||s base64, public key an uncompressed P-256 point. A `keys` member in a request is ignored: keys are the app's own pinned list.

| Part | Where it runs | Status |
| --- | --- | --- |
| Canonical JSON, receipt check (Ed25519), clear-signing lines, decision encoding and signing, `SoftwareSigner` | any platform; swift-crypto on Linux, CryptoKit on Apple | built and tested on Linux (`swift test`, 5 tests on Linux with Swift 6.1.3, 7 on macOS against vectors made by the service's own TypeScript) |
| `SecureEnclaveSigner` (P-256 key in the Secure Enclave, user presence required) | iOS and macOS with a Secure Enclave | built and run on one Mac (Apple silicon, macOS 26.6.2, Swift 6.4.2) on 7 Dec 2026: a Secure Enclave key signed decisions for the shared cases and they verified. That run made the key without the user-presence requirement (`noUserPresence`); the presence-gated default was not exercised. Not run on an iPhone |
| `AppAttest` (DeviceCheck calls) | iOS 14 and later, real device, App Attest entitlement | compiled on macOS; `isSupported` returned false in a macOS command-line test and in the iOS Simulator (as Apple documents), so key generation, attestation and assertion were NOT run: they need a real device and the entitlement |

Limits: this package shows what a signed statement says and signs the person's answer. It does not make the screen trustworthy: a compromised operating system or an overlay can still change what the person sees. App Attest and the Secure Enclave prove key custody and app identity to a server (see spec/ATTESTATION.md), not what was shown. Receipts are read only when signed with Ed25519; any other algorithm is refused. Numbers in requests must be integers (amounts are strings). `verifier_sha256` in a decision names this code (`trusted-view-swift/0.2.0`); it is not the hash of a module.

Test: `swift test` in this folder. Vectors: `../vectors/view-vectors.json`, made by `tools/make-native-vectors.ts`.
