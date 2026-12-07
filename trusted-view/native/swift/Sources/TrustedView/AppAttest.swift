// SPDX-License-Identifier: MIT OR Apache-2.0
#if canImport(DeviceCheck)
import Foundation
import DeviceCheck
import CryptoKit

/// Thin calls to Apple's App Attest service. The relying service verifies the results (attest/src/apple.ts).
/// Only `isSupported` is run by a test (false in a macOS command-line test binary and in the iOS Simulator).
/// Key generation, attestation and assertion need a real device and an app with the App Attest entitlement: not run.
@available(iOS 14.0, macOS 11.0, *)
public struct AppAttest {
    public init() {}

    public var isSupported: Bool { DCAppAttestService.shared.isSupported }

    /// Makes a key and returns its id (base64).
    public func makeKey() async throws -> String { try await DCAppAttestService.shared.generateKey() }

    /// Attests a key. `challenge` is what the server issued; the service receives its SHA-256 as the client data hash.
    public func attest(keyId: String, challenge: Data) async throws -> Data {
        try await DCAppAttestService.shared.attestKey(keyId, clientDataHash: Data(SHA256.hash(data: challenge)))
    }

    /// Asserts over the request bytes the app is about to send; the server checks the counter and signature.
    public func assert(keyId: String, requestBytes: Data) async throws -> Data {
        try await DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: Data(SHA256.hash(data: requestBytes)))
    }
}
#endif
