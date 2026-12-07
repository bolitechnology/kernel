// SPDX-License-Identifier: MIT OR Apache-2.0
#if canImport(CryptoKit) && canImport(Security) && canImport(DeviceCheck)
import XCTest
import CryptoKit
import Security
@testable import TrustedView

/// Tests that need Apple hardware. They are not compiled on Linux, and the Secure Enclave test is skipped where no
/// Enclave key can be made (for example over ssh, outside the desktop session). Set TRUSTED_VIEW_REQUIRE_SECURE_ENCLAVE=1
/// to make that a failure instead of a skip.
extension TrustedViewTests {
    func testSecureEnclaveKeySignsAVerifiableDecision() throws {
        let required = ProcessInfo.processInfo.environment["TRUSTED_VIEW_REQUIRE_SECURE_ENCLAVE"] == "1"
        guard SecureEnclave.isAvailable else {
            if required { XCTFail("SecureEnclave.isAvailable is false") }
            throw XCTSkip("no Secure Enclave on this machine")
        }
        // No user presence: nobody is at the machine during a test run. The presence-bound default is not exercised.
        let signer: SecureEnclaveSigner
        do { signer = try SecureEnclaveSigner(accessControl: SecureEnclaveSigner.noUserPresence) } catch {
            print("SECURE_ENCLAVE key creation failed: \(error)")
            if required { throw error }
            throw XCTSkip("a Secure Enclave key could not be made in this session: \(error)")
        }
        XCTAssertEqual(signer.custody, "secure_enclave")
        XCTAssertEqual(signer.publicKeyX963.count, 65)

        let (s, _) = try session("good", signer: signer)
        XCTAssertTrue(s.canApprove)
        let d = try s.decide(.approved)
        XCTAssertTrue(DecisionVerifier.verify(d, expectedNonce: "n-123"))
        XCTAssertFalse(DecisionVerifier.verify(d, expectedNonce: "other"))
        let edited = SignedDecision(resultCanonical: d.resultCanonical.replacingOccurrences(of: "approved", with: "rejected"), signature: d.signature, publicKey: d.publicKey)
        XCTAssertFalse(DecisionVerifier.verify(edited, expectedNonce: "n-123"))

        // The stored blob reloads to the same key on this device, and signs the refusals too.
        let again = try SecureEnclaveSigner(dataRepresentation: signer.dataRepresentation)
        XCTAssertEqual(again.publicKeyX963, signer.publicKeyX963)
        for name in ["tampered receipt", "altered amount", "other descriptor", "unknown key"] {
            let (v, _) = try session(name, signer: again)
            XCTAssertFalse(v.canApprove, name)
            let inv = try v.decide(.invalid)
            XCTAssertTrue(DecisionVerifier.verify(inv, expectedNonce: "n-123"), name)
        }
        print("SECURE_ENCLAVE signed and verified 5 decisions with a key that needs no user presence")
    }

    /// Records what the platform says. Apple documents App Attest as unavailable outside an app on a real device.
    func testAppAttestSupportIsReported() {
        let supported = AppAttest().isSupported
        print("APP_ATTEST isSupported=\(supported)")
        #if targetEnvironment(simulator)
        XCTAssertFalse(supported, "the iOS Simulator has no App Attest")
        #endif
    }
}
#endif
