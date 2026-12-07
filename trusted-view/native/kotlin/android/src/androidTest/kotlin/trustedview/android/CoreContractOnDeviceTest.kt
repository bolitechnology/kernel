// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import trustedview.Canonical
import trustedview.ClearSigning
import trustedview.Decision
import trustedview.DecisionVerifier
import trustedview.JsonParser
import trustedview.JsonValue
import trustedview.SoftwareSigner
import trustedview.ViewException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The `core` contract (the JVM tests in core/src/test) on Android's own runtime and crypto providers. */
@RunWith(AndroidJUnit4::class)
class CoreContractOnDeviceTest {
    @Test fun canonicalFormMatchesTheServiceByteForByte() {
        val samples = (Vectors.root["canonicalSamples"] as JsonValue.Arr).v
        assertEquals(4, samples.size)
        for (s in samples) {
            val v = JsonParser.parse(s["json"]!!.string!!)
            assertEquals(s["name"]!!.string, s["canonical"]!!.string, Canonical.text(v))
            assertEquals(s["name"]!!.string, s["sha256"]!!.string, Canonical.sha256Hex(Canonical.text(v)))
        }
    }

    @Test fun clearSigningCases() {
        assertEquals(5, Vectors.cases.size)
        for (c in Vectors.cases) {
            val name = c["name"]!!.string
            val r = ClearSigning.clearSign(c["descriptor"] ?: Vectors.root["descriptor"]!!, c["receipt"]!!, Vectors.keys, c["transaction"]!!)
            val expect = c["expect"]!!
            assertEquals(name, expect["valid"] == JsonValue.Bool(true), r.valid)
            assertEquals(name, expect["reason"]?.string, r.reason)
            expect["receipt_reason"]?.string?.let { assertEquals(name, it, r.receiptReason) }
            (expect["lines"] as? JsonValue.Arr)?.let { l -> assertEquals(name, l.v.map { (it as JsonValue.Arr).v.let { p -> p[0].string!! to p[1].string!! } }, r.lines) }
        }
    }

    @Test fun softwareSignerApprovalVerifiesAndUnverifiedRequestsCannotBeApproved() {
        val s = Vectors.session("good", SoftwareSigner())
        val d = s.decide(Decision.APPROVED)
        assertTrue(DecisionVerifier.verify(d, "n-123"))
        assertFalse(DecisionVerifier.verify(d, "other"))
        assertEquals("already_decided", assertThrows(ViewException::class.java) { s.decide(Decision.APPROVED) }.code)
        val bad = Vectors.session("altered amount", SoftwareSigner())
        assertEquals("cannot_approve_unverified", assertThrows(ViewException::class.java) { bad.decide(Decision.APPROVED) }.code)
    }
}
