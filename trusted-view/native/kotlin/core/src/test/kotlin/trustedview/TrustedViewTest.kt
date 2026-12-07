// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TrustedViewTest {
    // Cases made by the service's own TypeScript (tools/make-native-vectors.ts), shared with the Swift package.
    private val vectors = JsonParser.parse(File(System.getProperty("trustedview.vectors")).readText())
    private val keys = (vectors["keys"] as JsonValue.Arr).v.mapNotNull(PublicKeyRecord::from)
    private val cases = (vectors["cases"] as JsonValue.Arr).v

    @Test fun canonicalFormMatchesTheServiceByteForByte() {
        val samples = (vectors["canonicalSamples"] as JsonValue.Arr).v
        assertEquals(4, samples.size)
        for (s in samples) {
            val v = JsonParser.parse(s["json"]!!.string!!)
            assertEquals(s["canonical"]!!.string, Canonical.text(v), s["name"]!!.string)
            assertEquals(s["sha256"]!!.string, Canonical.sha256Hex(Canonical.text(v)), s["name"]!!.string)
        }
    }

    @Test fun clearSigningCases() {
        assertEquals(5, cases.size)
        for (c in cases) {
            val name = c["name"]!!.string
            val r = ClearSigning.clearSign(c["descriptor"] ?: vectors["descriptor"]!!, c["receipt"]!!, keys, c["transaction"]!!)
            val expect = c["expect"]!!
            assertEquals(expect["valid"] == JsonValue.Bool(true), r.valid, name)
            assertEquals(expect["reason"]?.string, r.reason, name)
            expect["receipt_reason"]?.string?.let { assertEquals(it, r.receiptReason, name) }
            (expect["lines"] as? JsonValue.Arr)?.let { l -> assertEquals(l.v.map { (it as JsonValue.Arr).v.let { p -> p[0].string!! to p[1].string!! } }, r.lines, name) }
        }
    }

    private fun session(name: String, signer: DecisionSigner = SoftwareSigner()): ViewSession {
        val c = cases.first { it["name"]?.string == name }
        return ViewSession(ViewRequest("n-123", c["descriptor"] ?: vectors["descriptor"]!!, c["receipt"]!!, c["transaction"]!!), keys, signer)
    }

    @Test fun approvalIsSignedAndAHostCanVerifyIt() {
        val s = session("good")
        assertTrue(s.canApprove)
        val d = s.decide(Decision.APPROVED)
        assertTrue(DecisionVerifier.verify(d, "n-123"))
        assertFalse(DecisionVerifier.verify(d, "other"))
        assertFalse(DecisionVerifier.verify(d.copy(resultCanonical = d.resultCanonical.replace("approved", "rejected")), "n-123"))
        assertTrue(d.resultCanonical.startsWith("{\"decision\":\"approved\",\"descriptor_sha256\":"))
        assertEquals("already_decided", assertFailsWith<ViewException> { s.decide(Decision.APPROVED) }.code)
    }

    @Test fun unverifiedRequestsCannotBeApproved() {
        for (name in listOf("tampered receipt", "altered amount", "other descriptor", "unknown key")) {
            val s = session(name)
            assertFalse(s.canApprove, name)
            assertEquals("cannot_approve_unverified", assertFailsWith<ViewException> { s.decide(Decision.APPROVED) }.code, name)
            val d = s.decide(Decision.INVALID)
            assertTrue(d.resultCanonical.contains("\"decision\":\"invalid\""), name)
            assertTrue(DecisionVerifier.verify(d, "n-123"), name)
        }
    }

    @Test fun requestJsonIgnoresKeysAndRefusesFractionsAndDuplicates() {
        assertEquals("x", ViewRequest.parse("{\"v\":1,\"nonce\":\"x\",\"descriptor\":{},\"receipt\":{},\"transaction\":{},\"keys\":[{\"id\":\"evil\"}]}").nonce)
        assertFailsWith<JsonException> { ViewRequest.parse("{\"v\":2,\"nonce\":\"x\"}") }
        assertFailsWith<JsonException> { JsonParser.parse("{\"a\":1.5}") }
        assertFailsWith<JsonException> { JsonParser.parse("{\"a\":1,\"a\":2}") }
    }
}
