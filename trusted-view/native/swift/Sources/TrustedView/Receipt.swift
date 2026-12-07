// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public struct PublicKeyRecord: Equatable {
    public let id: String
    public let purpose: String
    public let algorithm: String
    /// Base64 of the raw 32-byte Ed25519 public key.
    public let publicKey: String
    public let validFrom: Date
    public let validTo: Date?
    public let revokedAt: Date?

    public init(id: String, purpose: String, algorithm: String, publicKey: String, validFrom: Date, validTo: Date?, revokedAt: Date?) {
        self.id = id; self.purpose = purpose; self.algorithm = algorithm; self.publicKey = publicKey
        self.validFrom = validFrom; self.validTo = validTo; self.revokedAt = revokedAt
    }

    /// Reads one entry of the service's signing-keys list.
    public init?(json: JSONValue) {
        guard let id = json["id"]?.stringValue, let purpose = json["purpose"]?.stringValue, let alg = json["algorithm"]?.stringValue,
              let key = json["public_key"]?.stringValue, let from = json["valid_from"]?.stringValue.flatMap(Self.date) else { return nil }
        self.init(id: id, purpose: purpose, algorithm: alg, publicKey: key, validFrom: from,
                  validTo: json["valid_to"]?.stringValue.flatMap(Self.date), revokedAt: json["revoked_at"]?.stringValue.flatMap(Self.date))
    }

    static func date(_ s: String) -> Date? {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: s)
    }
}

public struct ReceiptVerdict: Equatable { public let valid: Bool; public let reason: String? }

/// The receipt checks the service makes, made with the pinned public keys only: body hash, key known, purpose,
/// validity at issue, not revoked, signature. Only Ed25519 is read here; another algorithm is refused, not skipped.
public enum ReceiptVerifier {
    public static func verify(receipt: JSONValue, keys: [PublicKeyRecord]) -> ReceiptVerdict {
        guard let body = receipt["body"], let hash = receipt["body_sha256"]?.stringValue, let sig = receipt["signature"]?.stringValue,
              let alg = receipt["signature_alg"]?.stringValue, let keyId = receipt["key_id"]?.stringValue,
              let issued = receipt["issued_at"]?.stringValue.flatMap(PublicKeyRecord.date) else { return ReceiptVerdict(valid: false, reason: "malformed") }
        let canonical = Canonical.text(body)
        if Canonical.sha256Hex(canonical) != hash { return ReceiptVerdict(valid: false, reason: "body_hash") }
        guard let key = keys.first(where: { $0.id == keyId }) else { return ReceiptVerdict(valid: false, reason: "key_known") }
        if key.purpose != "receipt" { return ReceiptVerdict(valid: false, reason: "key_purpose") }
        if issued < key.validFrom || (key.validTo.map { issued >= $0 } ?? false) { return ReceiptVerdict(valid: false, reason: "key_valid_at_issue") }
        if key.revokedAt != nil { return ReceiptVerdict(valid: false, reason: "key_not_revoked") }
        guard alg == "ed25519", key.algorithm == "ed25519" else { return ReceiptVerdict(valid: false, reason: "signature") }
        guard let raw = Data(base64Encoded: key.publicKey), let signature = Data(base64Encoded: sig),
              let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: raw),
              pub.isValidSignature(signature, for: Data(canonical.utf8)) else { return ReceiptVerdict(valid: false, reason: "signature") }
        return ReceiptVerdict(valid: true, reason: nil)
    }
}
