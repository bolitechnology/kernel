// SPDX-License-Identifier: MIT OR Apache-2.0
#if canImport(CryptoKit) && canImport(Security)
import Foundation
import CryptoKit
import Security

/// A P-256 key made in the Secure Enclave. The private key never leaves it; only an opaque blob that the same
/// device can reload (`dataRepresentation`) is stored. Run on one Mac (Apple silicon) with a key that needs no user
/// presence; the presence-bound default has not been exercised by a test, and no iPhone has run this.
@available(iOS 16.0, macOS 13.0, *)
public struct SecureEnclaveSigner: DecisionSigner {
    private let key: SecureEnclave.P256.Signing.PrivateKey

    /// The default: the device unlocked and the person present (biometry or passcode) for every signature.
    public static let userPresence: SecAccessControlCreateFlags = [.privateKeyUsage, .userPresence]
    /// No prompt: any code that holds the key blob on this device can sign while it is unlocked. For unattended tests
    /// and for apps that gate approval another way; it does not show that a person was there.
    public static let noUserPresence: SecAccessControlCreateFlags = [.privateKeyUsage]

    /// Makes a key. `accessControl` says what each signature needs; the default asks for the person.
    public init(accessControl flags: SecAccessControlCreateFlags = SecureEnclaveSigner.userPresence) throws {
        guard SecureEnclave.isAvailable else { throw SecureEnclaveError.unavailable }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
    }

    public init(dataRepresentation: Data) throws { key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: dataRepresentation) }
    public var dataRepresentation: Data { key.dataRepresentation }
    public var publicKeyX963: Data { key.publicKey.x963Representation }
    public var custody: String { "secure_enclave" }
    public func sign(_ data: Data) throws -> Data { try key.signature(for: data).rawRepresentation }
}

public enum SecureEnclaveError: Error { case unavailable }
#endif
