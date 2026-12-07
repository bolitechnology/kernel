// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * The same request and decision shapes as the web view: request {v:1, nonce, descriptor, receipt, transaction};
 * decision {v:1, nonce, decision, reason, receipt_id, descriptor_sha256, transaction_sha256, verifier_sha256},
 * canonical JSON, signed ES256 (raw r||s) by a key that stays on the device.
 */
enum class Decision(val wire: String) { APPROVED("approved"), REJECTED("rejected"), INVALID("invalid") }

class ViewRequest(val nonce: String, val descriptor: JsonValue, val receipt: JsonValue, val transaction: JsonValue) {
    companion object {
        /** A `keys` member of the request is ignored: keys are the app's own pinned list. */
        fun parse(json: String): ViewRequest {
            val v = JsonParser.parse(json)
            if (v["v"] != JsonValue.Int64(1)) throw JsonException("not a view request")
            return ViewRequest(v["nonce"]?.string ?: throw JsonException("no nonce"), v["descriptor"] ?: throw JsonException("no descriptor"),
                v["receipt"] ?: throw JsonException("no receipt"), v["transaction"] ?: throw JsonException("no transaction"))
        }
    }
}

interface DecisionSigner {
    /** Uncompressed P-256 point, 65 bytes. */
    val publicKeyX963: ByteArray
    /** Raw r||s, 64 bytes. */
    fun sign(data: ByteArray): ByteArray
    /** "strongbox", "tee" or "software": where the private key lives. */
    val custody: String
}

/** A key in memory, for tests and devices without secure hardware. Not hardware-backed and says so. */
class SoftwareSigner : DecisionSigner {
    private val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    override val publicKeyX963: ByteArray = x963(pair.public as ECPublicKey)
    override val custody = "software"
    override fun sign(data: ByteArray): ByteArray = es256Sign(pair.private, data)
}

internal fun x963(k: ECPublicKey): ByteArray {
    fun fixed(v: java.math.BigInteger) = v.toByteArray().let { b -> ByteArray(32).also { out -> val src = if (b.size > 32) b.copyOfRange(b.size - 32, b.size) else b; src.copyInto(out, 32 - src.size) } }
    return byteArrayOf(4) + fixed(k.w.affineX) + fixed(k.w.affineY)
}

// Android's providers (Conscrypt, AndroidKeyStore) have no "SHA256withECDSAinP1363Format", so signatures are made and
// checked in DER and converted to and from the raw r||s form the contract uses. Found by running on an emulator.
internal fun es256Sign(key: PrivateKey, data: ByteArray): ByteArray =
    derToRaw(Signature.getInstance("SHA256withECDSA").run { initSign(key); update(data); sign() })

/** DER `SEQUENCE { INTEGER r, INTEGER s }` to r||s, 32 bytes each. */
internal fun derToRaw(der: ByteArray): ByteArray {
    var at = 0
    fun len(): Int { val b = der[at++].toInt() and 0xff; if (b < 0x80) return b; var n = 0; repeat(b and 0x7f) { n = (n shl 8) or (der[at++].toInt() and 0xff) }; return n }
    require(der[at++] == 0x30.toByte()) { "not a DER signature" }
    len()
    fun int(): ByteArray {
        require(der[at++] == 0x02.toByte()) { "not a DER signature" }
        val n = len()
        val v = der.copyOfRange(at, at + n).dropWhile { it == 0.toByte() }.toByteArray()
        at += n
        require(v.size <= 32) { "not a P-256 signature" }
        return ByteArray(32 - v.size) + v
    }
    val r = int()
    val s = int()
    require(at == der.size) { "not a DER signature" }
    return r + s
}

/** r||s (64 bytes) to DER. */
internal fun rawToDer(raw: ByteArray): ByteArray {
    require(raw.size == 64) { "not a raw P-256 signature" }
    fun int(v: ByteArray): ByteArray {
        val t = v.dropWhile { it == 0.toByte() }.toByteArray().let { if (it.isEmpty()) byteArrayOf(0) else it }
        val body = if (t[0] < 0) byteArrayOf(0) + t else t
        return byteArrayOf(0x02, body.size.toByte()) + body
    }
    val body = int(raw.copyOfRange(0, 32)) + int(raw.copyOfRange(32, 64))
    return byteArrayOf(0x30, body.size.toByte()) + body
}

class ViewException(val code: String) : Exception(code)

data class SignedDecision(val resultCanonical: String, val signature: String, val publicKey: String)

object TrustedViewInfo {
    /** Names this implementation in decisions. It identifies the code; the web view's value is a hash of its module. */
    const val VERIFIER_ID = "trusted-view-kotlin/0.2.0"
}

class ViewSession(val request: ViewRequest, pinnedKeys: List<PublicKeyRecord>, private val signer: DecisionSigner, private val verifierId: String = TrustedViewInfo.VERIFIER_ID) {
    val evaluation: ClearSignResult = ClearSigning.clearSign(request.descriptor, request.receipt, pinnedKeys, request.transaction)
    private var decided = false
    val canApprove: Boolean get() = evaluation.valid && !decided

    /** Approve or reject a request that verified; one that did not can only be acknowledged as INVALID. */
    fun decide(decision: Decision): SignedDecision {
        if (decided) throw ViewException("already_decided")
        if (decision != Decision.INVALID && !evaluation.valid) throw ViewException("cannot_approve_unverified")
        if (decision == Decision.INVALID && evaluation.valid) throw ViewException("invalid_needs_refusal")
        decided = true
        val txHash = evaluation.transactionSha256 ?: Canonical.sha256Hex(Canonical.text(request.transaction))
        fun s(v: String?): JsonValue = v?.let { JsonValue.Str(it) } ?: JsonValue.Null
        val canonical = Canonical.text(JsonValue.Obj(mapOf(
            "v" to JsonValue.Int64(1), "nonce" to JsonValue.Str(request.nonce), "decision" to JsonValue.Str(decision.wire),
            "reason" to if (decision == Decision.INVALID) JsonValue.Str(evaluation.reason ?: "invalid") else JsonValue.Null,
            "receipt_id" to s(evaluation.receiptId), "descriptor_sha256" to s(evaluation.descriptorSha256),
            "transaction_sha256" to JsonValue.Str(txHash), "verifier_sha256" to JsonValue.Str(Canonical.sha256Hex(verifierId)),
        )))
        val b64 = Base64.getEncoder()
        return SignedDecision(canonical, b64.encodeToString(signer.sign(canonical.toByteArray(Charsets.UTF_8))), b64.encodeToString(signer.publicKeyX963))
    }
}

/** Checks a signed decision the way a host does: the signature, then the nonce it asked with. */
object DecisionVerifier {
    private val P256_SPKI_PREFIX = java.util.HexFormat.of().parseHex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

    fun verify(d: SignedDecision, expectedNonce: String): Boolean = runCatching {
        val dec = Base64.getDecoder()
        val point = dec.decode(d.publicKey)
        if (point.size != 65 || point[0] != 4.toByte()) return false
        val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(P256_SPKI_PREFIX + point))
        val ok = Signature.getInstance("SHA256withECDSA").run { initVerify(pub); update(d.resultCanonical.toByteArray(Charsets.UTF_8)); verify(rawToDer(dec.decode(d.signature))) }
        ok && JsonParser.parse(d.resultCanonical)["nonce"]?.string == expectedNonce
    }.getOrDefault(false)
}

/** The uncompressed point of an EC public key, for callers that hold a JCA key (the Android module). */
fun x963Public(key: java.security.PublicKey): ByteArray = x963(key as ECPublicKey)
