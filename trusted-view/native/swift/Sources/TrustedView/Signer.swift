// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Signs the canonical decision with P-256 (ES256). The signature is raw r||s, 64 bytes, like WebCrypto's.
public protocol DecisionSigner {
    /// The uncompressed public point, 65 bytes.
    var publicKeyX963: Data { get }
    func sign(_ data: Data) throws -> Data
    /// "secure_enclave" when the private key cannot leave secure hardware, otherwise "software".
    var custody: String { get }
}

/// A key held in memory. For tests and for devices without a Secure Enclave. It is not hardware-backed and says so.
public struct SoftwareSigner: DecisionSigner {
    private let key: P256.Signing.PrivateKey
    public init() { key = P256.Signing.PrivateKey() }
    public var publicKeyX963: Data { key.publicKey.x963Representation }
    public var custody: String { "software" }
    public func sign(_ data: Data) throws -> Data { try key.signature(for: data).rawRepresentation }
}

/// Checks a signed decision the way a host does: signature, then that it carries the nonce it asked with.
public enum DecisionVerifier {
    public static func verify(_ d: SignedDecision, expectedNonce: String) -> Bool {
        guard let pub = Data(base64Encoded: d.publicKey), let sig = Data(base64Encoded: d.signature),
              let key = try? P256.Signing.PublicKey(x963Representation: pub), let sig64 = try? P256.Signing.ECDSASignature(rawRepresentation: sig),
              key.isValidSignature(sig64, for: Data(d.resultCanonical.utf8)),
              let parsed = try? JSONParser.parse(d.resultCanonical), parsed["nonce"]?.stringValue == expectedNonce else { return false }
        return true
    }
}
