// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview.android

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import trustedview.DecisionSigner
import trustedview.x963Public
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * A P-256 key in the Android Keystore, in StrongBox when asked, made with an attestation challenge the server issued.
 * Run on an emulator only (software-backed keystore, instrumented tests in src/androidTest); never on a physical device.
 *
 * There is no silent fallback: with `strongBox = true` a device without StrongBox throws [StrongBoxUnavailableException],
 * and the app decides whether to ask again for the TEE. The server reads the real level from the attestation chain.
 */
class KeystoreSigner private constructor(
    private val alias: String,
    /** Lets the app wrap the signature in a BiometricPrompt CryptoObject when the key needs the person present. */
    private val authenticate: (Signature) -> Signature,
) : DecisionSigner {
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val privateKey: PrivateKey get() = store.getKey(alias, null) as PrivateKey

    override val publicKeyX963: ByteArray get() = x963Public(store.getCertificate(alias).publicKey)

    /**
     * What the Keystore itself reports for this key: "strongbox", "tee" or "software" (an emulator reports what its
     * image implements). It is the device's own statement; the server trusts only the attestation chain.
     * Before API 31 the Keystore only says whether the key is in secure hardware, reported here as "tee".
     */
    override val custody: String get() {
        val key = privateKey
        val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT < 31) {
            @Suppress("DEPRECATION")
            return if (info.isInsideSecureHardware) "tee" else "software"
        }
        return when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "tee"
            else -> "software"
        }
    }

    override fun sign(data: ByteArray): ByteArray {
        val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey) }
        val ready = authenticate(sig)
        ready.update(data)
        return derToRaw(ready.sign())
    }

    /** The certificate chain to send to the server's key attestation verifier (DER), leaf first. */
    fun attestationChain(): List<ByteArray> = store.getCertificateChain(alias).map { it.encoded }

    companion object {
        fun create(
            alias: String, attestationChallenge: ByteArray, strongBox: Boolean, requireUserPresence: Boolean = true,
            authenticate: (Signature) -> Signature = { it },
        ): KeystoreSigner {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(attestationChallenge)
                .setIsStrongBoxBacked(strongBox)
                .setUserAuthenticationRequired(requireUserPresence)
                .apply { if (requireUserPresence) setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL) }
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { initialize(spec) }.generateKeyPair()
            return KeystoreSigner(alias, authenticate)
        }

        fun open(alias: String, authenticate: (Signature) -> Signature = { it }): KeystoreSigner = KeystoreSigner(alias, authenticate)

        /** ECDSA signatures from the Keystore are DER; the contract wants raw r||s. */
        internal fun derToRaw(der: ByteArray): ByteArray {
            var i = 2 + if (der[1].toInt() and 0x80 != 0) (der[1].toInt() and 0x7f) else 0
            fun int(): ByteArray {
                val n = der[i + 1].toInt() and 0xff
                val v = der.copyOfRange(i + 2, i + 2 + n); i += 2 + n
                val t = v.dropWhile { it == 0.toByte() }.toByteArray()
                return ByteArray(32).also { t.copyInto(it, 32 - t.size) }
            }
            val r = int(); val s = int()
            return r + s
        }
    }
}
