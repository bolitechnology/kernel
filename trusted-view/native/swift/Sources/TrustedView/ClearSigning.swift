// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

/// What the person is shown, read from the signed transaction by the descriptor the receipt names.
public struct ClearSignResult: Equatable {
    public let valid: Bool
    public let reason: String?
    public let receiptReason: String?
    public let title: String?
    public let lines: [(label: String, value: String)]
    public let receiptId: String?
    public let descriptorSha256: String?
    public let transactionSha256: String?

    public static func == (a: ClearSignResult, b: ClearSignResult) -> Bool {
        a.valid == b.valid && a.reason == b.reason && a.title == b.title && a.receiptId == b.receiptId && a.descriptorSha256 == b.descriptorSha256
            && a.transactionSha256 == b.transactionSha256 && a.lines.map { "\($0.label)=\($0.value)" } == b.lines.map { "\($0.label)=\($0.value)" }
    }

    static func invalid(_ reason: String, receiptReason: String? = nil, receiptId: String? = nil, descriptorSha256: String? = nil) -> ClearSignResult {
        ClearSignResult(valid: false, reason: reason, receiptReason: receiptReason, title: nil, lines: [], receiptId: receiptId, descriptorSha256: descriptorSha256, transactionSha256: nil)
    }
}

public enum ClearSigning {
    /// RFC 6901 pointer into a value; only strings, integers and booleans can be shown.
    static func lookup(_ root: JSONValue, _ pointer: String) -> String? {
        if pointer.isEmpty { return nil }
        guard pointer.hasPrefix("/") else { return nil }
        var cur = root
        for raw in pointer.dropFirst().split(separator: "/", omittingEmptySubsequences: false) {
            let key = raw.replacingOccurrences(of: "~1", with: "/").replacingOccurrences(of: "~0", with: "~")
            switch cur {
            case .object(let o): guard let n = o[key] else { return nil }; cur = n
            case .array(let a): guard let idx = Int(key), String(idx) == key, idx >= 0, idx < a.count else { return nil }; cur = a[idx]
            default: return nil
            }
        }
        switch cur {
        case .string(let s): return s
        case .int(let n): return String(n)
        case .bool(let b): return b ? "true" : "false"
        default: return nil
        }
    }

    /// The checks, in the order the specification gives them. `receipt` is the signed receipt; `keys` are the pinned public keys.
    public static func clearSign(descriptor: JSONValue, receipt: JSONValue, keys: [PublicKeyRecord], transaction: JSONValue) -> ClearSignResult {
        guard case .object = descriptor, let title = descriptor["title"]?.stringValue, case .array(let fields)? = descriptor["fields"] else { return .invalid("descriptor_malformed") }
        var specs: [(label: String, pointer: String, format: String, currency: String?)] = []
        for f in fields {
            guard let label = f["label"]?.stringValue, let pointer = f["pointer"]?.stringValue else { return .invalid("descriptor_malformed") }
            let format = f["format"]?.stringValue ?? "text"
            guard format == "text" || format == "amount" else { return .invalid("descriptor_malformed") }
            if format == "amount" && f["currency_pointer"]?.stringValue == nil { return .invalid("descriptor_malformed") }
            specs.append((label, pointer, format, f["currency_pointer"]?.stringValue))
        }
        let receiptId = receipt["id"]?.stringValue
        let verdict = ReceiptVerifier.verify(receipt: receipt, keys: keys)
        if !verdict.valid { return .invalid("receipt", receiptReason: verdict.reason, receiptId: receiptId) }
        let descriptorHash = Canonical.sha256Hex(Canonical.text(descriptor))
        guard let body = receipt["body"] else { return .invalid("receipt", receiptReason: "body_hash", receiptId: receiptId) }
        if body["descriptor_sha256"]?.stringValue != descriptorHash { return .invalid("descriptor_hash", receiptId: receiptId, descriptorSha256: descriptorHash) }
        guard let signed = body["transaction"], signed != .null else { return .invalid("no_transaction", receiptId: receiptId, descriptorSha256: descriptorHash) }
        let txText = Canonical.text(signed)
        if Canonical.text(transaction) != txText { return .invalid("transaction_mismatch", receiptId: receiptId, descriptorSha256: descriptorHash) }
        var lines: [(String, String)] = []
        for s in specs {
            guard var value = lookup(signed, s.pointer) else { return .invalid("descriptor_field", receiptReason: s.label, receiptId: receiptId, descriptorSha256: descriptorHash) }
            if s.format == "amount" {
                guard let cur = lookup(signed, s.currency!) else { return .invalid("descriptor_field", receiptReason: s.label, receiptId: receiptId, descriptorSha256: descriptorHash) }
                value = "\(value) \(cur)"
            }
            lines.append((s.label, value))
        }
        return ClearSignResult(valid: true, reason: nil, receiptReason: nil, title: title, lines: lines, receiptId: receiptId, descriptorSha256: descriptorHash, transactionSha256: Canonical.sha256Hex(txText))
    }
}
