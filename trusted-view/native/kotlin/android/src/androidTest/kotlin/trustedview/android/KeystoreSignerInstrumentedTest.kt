// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview.android

import android.content.pm.PackageManager
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import trustedview.Decision
import trustedview.DecisionVerifier
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey

/**
 * Runs on a device or emulator. The key needs no user presence here: nobody is at the screen during a test run, and
 * a presence-bound key needs a lock screen and a BiometricPrompt. The presence-bound path is not exercised.
 */
@RunWith(AndroidJUnit4::class)
class KeystoreSignerInstrumentedTest {
    private val alias = "trusted-view-test-key"
    private val challenge = "emulator-challenge".toByteArray()

    @After fun removeKey() { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias) }

    private fun signer() = KeystoreSigner.create(alias, challenge, strongBox = false, requireUserPresence = false)

    @Test fun keyIsGeneratedWithAnAttestationChallengeAndTheChainIsExported() {
        val s = signer()
        val chain = s.attestationChain()
        assertTrue("a leaf and at least one issuer", chain.size >= 2)
        val cf = CertificateFactory.getInstance("X.509")
        val certs = chain.map { cf.generateCertificate(ByteArrayInputStream(it)) as X509Certificate }
        // The leaf certifies the key this signer signs with, and carries the key description with our challenge.
        assertArrayEquals(s.publicKeyX963, trustedview.x963Public(certs[0].publicKey as ECPublicKey))
        val ext = certs[0].getExtensionValue("1.3.6.1.4.1.11129.2.1.17")
        assertTrue("key description extension", ext != null && indexOf(ext, challenge) >= 0)
        for (i in 0 until certs.size - 1) certs[i].verify(certs[i + 1].publicKey)
        assertTrue("custody is what the Keystore reports", s.custody in setOf("software", "tee", "strongbox"))

        // A decision signed by the same key, so the service test can tie the attested key to a signature.
        val d = Vectors.session("good", s, nonce = "n-emulator").decide(Decision.APPROVED)
        assertTrue(DecisionVerifier.verify(d, "n-emulator"))

        val ctx = InstrumentationRegistry.getInstrumentation().context
        @Suppress("DEPRECATION")
        val signing = ctx.packageManager.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNATURES).signatures!!
        val digest = MessageDigest.getInstance("SHA-256").digest(signing[0].toByteArray()).joinToString("") { "%02x".format(it) }
        val pem = certs.joinToString(",") { Recorded.q("-----BEGIN CERTIFICATE-----\n" + Base64.encodeToString(it.encoded, Base64.DEFAULT) + "-----END CERTIFICATE-----\n").replace("\n", "\\n") }
        Recorded.write("keystore-attestation.json", "{\"device\":${Recorded.device()},\"recorded_at_ms\":${System.currentTimeMillis()}," +
            "\"challenge\":${Recorded.q(String(challenge))},\"package\":${Recorded.q(ctx.packageName)},\"signing_sha256\":${Recorded.q(digest)}," +
            "\"custody_reported_by_keystore\":${Recorded.q(s.custody)},\"chain\":[$pem]," +
            "\"decision\":{\"nonce\":\"n-emulator\",\"result_canonical\":${Recorded.q(d.resultCanonical)},\"signature\":${Recorded.q(d.signature)},\"public_key\":${Recorded.q(d.publicKey)}}}\n")
    }

    @Test fun signsAViewDecisionForEverySharedCaseAndAHostCanVerifyIt() {
        val s = signer()
        val good = Vectors.session("good", s)
        assertTrue(good.canApprove)
        val d = good.decide(Decision.APPROVED)
        assertEquals(64, Base64.decode(d.signature, Base64.DEFAULT).size)
        assertTrue(DecisionVerifier.verify(d, "n-123"))
        assertFalse(DecisionVerifier.verify(d, "other"))
        assertFalse(DecisionVerifier.verify(d.copy(resultCanonical = d.resultCanonical.replace("approved", "rejected")), "n-123"))
        assertTrue(d.resultCanonical.startsWith("{\"decision\":\"approved\",\"descriptor_sha256\":"))
        for (name in listOf("tampered receipt", "altered amount", "other descriptor", "unknown key")) {
            val v = Vectors.session(name, s)
            assertFalse(name, v.canApprove)
            val inv = v.decide(Decision.INVALID)
            assertTrue(name, inv.resultCanonical.contains("\"decision\":\"invalid\""))
            assertTrue(name, DecisionVerifier.verify(inv, "n-123"))
        }
        val r = Vectors.session("good", KeystoreSigner.open(alias)).decide(Decision.REJECTED)
        assertTrue("a reopened key signs too", DecisionVerifier.verify(r, "n-123"))
    }

    @Test fun strongBoxIsNotSilentlyReplaced() {
        val hasStrongBox = InstrumentationRegistry.getInstrumentation().context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val outcome = try {
            KeystoreSigner.create(alias, challenge, strongBox = true, requireUserPresence = false).custody
        } catch (e: StrongBoxUnavailableException) { "unavailable" }
        Recorded.write("strongbox.txt", "feature=$hasStrongBox outcome=$outcome\n")
        assertEquals(if (hasStrongBox) "strongbox" else "unavailable", outcome)
    }

    private fun indexOf(hay: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..hay.size - needle.size) { for (j in needle.indices) if (hay[i + j] != needle[j]) continue@outer; return i }
        return -1
    }
}
