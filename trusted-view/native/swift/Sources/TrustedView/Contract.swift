// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

/// The same request and decision shapes as the web view: a request {v:1, nonce, descriptor, receipt, transaction},
/// and a decision {v:1, nonce, decision, reason, receipt_id, descriptor_sha256, transaction_sha256, verifier_sha256}
/// written canonically and signed ES256 by a key that stays on the device.
public enum Decision: String { case approved, rejected, invalid }

public struct ViewRequest {
    public let nonce: String
    public let descriptor: JSONValue
    public let receipt: JSONValue
    public let transaction: JSONValue

    public init(nonce: String, descriptor: JSONValue, receipt: JSONValue, transaction: JSONValue) {
        self.nonce = nonce; self.descriptor = descriptor; self.receipt = receipt; self.transaction = transaction
    }

    /// Reads the request JSON. Any `keys` member is ignored: keys come from the app's own pinned list, never from the request.
    public init(json: String) throws {
        let v = try JSONParser.parse(json)
        guard v["v"] == .int(1), let nonce = v["nonce"]?.stringValue, let d = v["descriptor"], let r = v["receipt"], let t = v["transaction"] else { throw JSONError(message: "not a view request") }
        self.init(nonce: nonce, descriptor: d, receipt: r, transaction: t)
    }
}

/// What the app shows before asking the person. `decide` is the only way to a signed answer.
public final class ViewSession {
    public let request: ViewRequest
    public let evaluation: ClearSignResult
    private let signer: DecisionSigner
    private let verifierId: String
    private var decided = false

    public init(request: ViewRequest, pinnedKeys: [PublicKeyRecord], signer: DecisionSigner, verifierId: String = TrustedViewInfo.verifierId) {
        self.request = request
        self.signer = signer
        self.verifierId = verifierId
        self.evaluation = ClearSigning.clearSign(descriptor: request.descriptor, receipt: request.receipt, keys: pinnedKeys, transaction: request.transaction)
    }

    public var canApprove: Bool { evaluation.valid && !decided }

    /// Approve or reject a request that verified; a request that did not can only be acknowledged as `.invalid`.
    public func decide(_ decision: Decision) throws -> SignedDecision {
        guard !decided else { throw ViewError.alreadyDecided }
        if decision != .invalid && !evaluation.valid { throw ViewError.cannotApproveUnverified }
        if decision == .invalid && evaluation.valid { throw ViewError.invalidNeedsRefusal }
        decided = true
        let txHash = evaluation.transactionSha256 ?? Canonical.sha256Hex(Canonical.text(request.transaction))
        let result: [String: JSONValue] = [
            "v": .int(1), "nonce": .string(request.nonce), "decision": .string(decision.rawValue),
            "reason": decision == .invalid ? .string(evaluation.reason ?? "invalid") : .null,
            "receipt_id": evaluation.receiptId.map(JSONValue.string) ?? .null,
            "descriptor_sha256": evaluation.descriptorSha256.map(JSONValue.string) ?? .null,
            "transaction_sha256": .string(txHash),
            "verifier_sha256": .string(Canonical.sha256Hex(verifierId)),
        ]
        let canonical = Canonical.text(.object(result))
        let sig = try signer.sign(Data(canonical.utf8))
        return SignedDecision(resultCanonical: canonical, signature: sig.base64EncodedString(), publicKey: signer.publicKeyX963.base64EncodedString())
    }
}

/// Same envelope the web view posts: result_canonical, signature (raw r||s, base64), public_key (uncompressed point, base64).
public struct SignedDecision: Equatable {
    public let resultCanonical: String
    public let signature: String
    public let publicKey: String
}

public enum ViewError: Error, Equatable { case alreadyDecided, cannotApproveUnverified, invalidNeedsRefusal }

public enum TrustedViewInfo {
    /// Names this implementation in decisions. It identifies the code; the web view's value is a hash of its module.
    public static let verifierId = "trusted-view-swift/0.2.0"
}
