// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Ed25519Test {
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    // RFC 8032, section 7.1, tests 1 and 2.
    private val pk1 = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    private val sig1 = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    private val pk2 = hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    private val sig2 = hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")

    @Test fun rfc8032Vectors() {
        assertTrue(Ed25519.verify(pk1, ByteArray(0), sig1))
        assertTrue(Ed25519.verify(pk2, hex("72"), sig2))
    }

    @Test fun anythingChangedIsRefused() {
        assertFalse(Ed25519.verify(pk1, hex("00"), sig1))
        assertFalse(Ed25519.verify(pk2, hex("72"), sig1))
        assertFalse(Ed25519.verify(pk1, hex("72"), sig2))
        for (i in listOf(0, 31, 32, 63)) assertFalse(Ed25519.verify(pk2, hex("72"), sig2.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }), "byte $i")
        assertFalse(Ed25519.verify(pk2.copyOf(31), hex("72"), sig2))
        assertFalse(Ed25519.verify(pk2, hex("72"), sig2.copyOf(63)))
        // S plus the group order is the same point but not canonical: refused.
        val l = java.math.BigInteger.TWO.pow(252) + java.math.BigInteger("27742317777372353535851937790883648493")
        val s = java.math.BigInteger(1, sig2.copyOfRange(32, 64).reversedArray()) + l
        val sBytes = s.toByteArray().reversedArray().copyOf(32)
        assertFalse(Ed25519.verify(pk2, hex("72"), sig2.copyOfRange(0, 32) + sBytes))
        // A public key whose y is not below the field prime.
        assertFalse(Ed25519.verify(ByteArray(32) { 0xff.toByte() }, hex("72"), sig2))
    }
}
