// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import TrustedView

final class TrustedViewTests: XCTestCase {
    // Cases made by the service's own TypeScript (tools/make-native-vectors.ts); native/vectors/view-vectors.json.
    func vectors() throws -> JSONValue {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("vectors/view-vectors.json")
        return try JSONParser.parse(String(contentsOf: url, encoding: .utf8))
    }
    func keys(_ v: JSONValue) -> [PublicKeyRecord] {
        guard case .array(let a)? = v["keys"] else { return [] }
        return a.compactMap(PublicKeyRecord.init(json:))
    }

    func testCanonicalFormMatchesTheServiceByteForByte() throws {
        guard case .array(let samples)? = try vectors()["canonicalSamples"] else { return XCTFail("no samples") }
        XCTAssertEqual(samples.count, 4)
        for s in samples {
            let value = try JSONParser.parse(s["json"]!.stringValue!)
            XCTAssertEqual(Canonical.text(value), s["canonical"]!.stringValue!, s["name"]!.stringValue!)
            XCTAssertEqual(Canonical.sha256Hex(Canonical.text(value)), s["sha256"]!.stringValue!, s["name"]!.stringValue!)
        }
    }

    func testClearSigningCases() throws {
        let v = try vectors()
        guard case .array(let cases)? = v["cases"] else { return XCTFail("no cases") }
        XCTAssertEqual(cases.count, 5)
        for c in cases {
            let name = c["name"]!.stringValue!
            let descriptor = c["descriptor"] ?? v["descriptor"]!
            let r = ClearSigning.clearSign(descriptor: descriptor, receipt: c["receipt"]!, keys: keys(v), transaction: c["transaction"]!)
            let expect = c["expect"]!
            XCTAssertEqual(r.valid, expect["valid"] == .bool(true), name)
            XCTAssertEqual(r.reason, expect["reason"]?.stringValue, name)
            if let rr = expect["receipt_reason"]?.stringValue { XCTAssertEqual(r.receiptReason, rr, name) }
            if case .array(let lines)? = expect["lines"] {
                let want = lines.map { l -> String in if case .array(let p) = l { return "\(p[0].stringValue!)=\(p[1].stringValue!)" } else { return "" } }
                XCTAssertEqual(r.lines.map { "\($0.label)=\($0.value)" }, want, name)
            }
        }
    }

    func session(_ name: String, signer: DecisionSigner = SoftwareSigner()) throws -> (ViewSession, ViewRequest) {
        let v = try vectors()
        guard case .array(let cases)? = v["cases"], let c = cases.first(where: { $0["name"]?.stringValue == name }) else { throw JSONError(message: "no case") }
        let req = ViewRequest(nonce: "n-123", descriptor: c["descriptor"] ?? v["descriptor"]!, receipt: c["receipt"]!, transaction: c["transaction"]!)
        return (ViewSession(request: req, pinnedKeys: keys(v), signer: signer), req)
    }

    func testApprovalIsSignedAndAHostCanVerifyIt() throws {
        let (s, _) = try session("good")
        XCTAssertTrue(s.canApprove)
        let d = try s.decide(.approved)
        XCTAssertTrue(DecisionVerifier.verify(d, expectedNonce: "n-123"))
        XCTAssertFalse(DecisionVerifier.verify(d, expectedNonce: "other"))
        let edited = SignedDecision(resultCanonical: d.resultCanonical.replacingOccurrences(of: "approved", with: "rejected"), signature: d.signature, publicKey: d.publicKey)
        XCTAssertFalse(DecisionVerifier.verify(edited, expectedNonce: "n-123"))
        XCTAssertTrue(d.resultCanonical.hasPrefix("{\"decision\":\"approved\",\"descriptor_sha256\":"))
        XCTAssertThrowsError(try s.decide(.approved)) { XCTAssertEqual($0 as? ViewError, .alreadyDecided) }
    }

    func testUnverifiedRequestsCannotBeApproved() throws {
        for name in ["tampered receipt", "altered amount", "other descriptor", "unknown key"] {
            let (s, _) = try session(name)
            XCTAssertFalse(s.canApprove, name)
            XCTAssertThrowsError(try s.decide(.approved), name) { XCTAssertEqual($0 as? ViewError, .cannotApproveUnverified) }
            let d = try s.decide(.invalid)
            XCTAssertTrue(d.resultCanonical.contains("\"decision\":\"invalid\""), name)
            XCTAssertTrue(DecisionVerifier.verify(d, expectedNonce: "n-123"), name)
        }
    }

    func testRequestJsonIgnoresKeysItCarries() throws {
        let json = "{\"v\":1,\"nonce\":\"x\",\"descriptor\":{},\"receipt\":{},\"transaction\":{},\"keys\":[{\"id\":\"evil\"}]}"
        let r = try ViewRequest(json: json)
        XCTAssertEqual(r.nonce, "x")
        XCTAssertThrowsError(try ViewRequest(json: "{\"v\":2,\"nonce\":\"x\"}"))
        XCTAssertThrowsError(try JSONParser.parse("{\"a\":1.5}"))
        XCTAssertThrowsError(try JSONParser.parse("{\"a\":1,\"a\":2}"))
    }
}
