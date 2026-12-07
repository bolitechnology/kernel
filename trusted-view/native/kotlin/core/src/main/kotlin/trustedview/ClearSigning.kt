// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview

import java.time.Instant
import java.util.Base64

data class PublicKeyRecord(
    val id: String, val purpose: String, val algorithm: String,
    /** Base64 of the raw 32-byte Ed25519 public key. */
    val publicKey: String,
    val validFrom: Instant, val validTo: Instant?, val revokedAt: Instant?,
) {
    companion object {
        /** Reads one entry of the service's signing-keys list, or null when it is not one. */
        fun from(j: JsonValue): PublicKeyRecord? = runCatching {
            PublicKeyRecord(
                j["id"]!!.string!!, j["purpose"]!!.string!!, j["algorithm"]!!.string!!, j["public_key"]!!.string!!,
                Instant.parse(j["valid_from"]!!.string!!), j["valid_to"]?.string?.let(Instant::parse), j["revoked_at"]?.string?.let(Instant::parse),
            )
        }.getOrNull()
    }
}

data class ReceiptVerdict(val valid: Boolean, val reason: String?)

/** The receipt checks the service makes, with pinned public keys only. Only Ed25519 is read; another algorithm is refused. */
object ReceiptVerifier {

    fun verify(receipt: JsonValue, keys: List<PublicKeyRecord>): ReceiptVerdict {
        val body = receipt["body"]; val hash = receipt["body_sha256"]?.string; val sig = receipt["signature"]?.string
        val alg = receipt["signature_alg"]?.string; val keyId = receipt["key_id"]?.string
        val issued = runCatching { Instant.parse(receipt["issued_at"]?.string!!) }.getOrNull()
        if (body == null || hash == null || sig == null || alg == null || keyId == null || issued == null) return ReceiptVerdict(false, "malformed")
        val canonical = Canonical.text(body)
        if (Canonical.sha256Hex(canonical) != hash) return ReceiptVerdict(false, "body_hash")
        val key = keys.firstOrNull { it.id == keyId } ?: return ReceiptVerdict(false, "key_known")
        if (key.purpose != "receipt") return ReceiptVerdict(false, "key_purpose")
        if (issued < key.validFrom || (key.validTo != null && issued >= key.validTo)) return ReceiptVerdict(false, "key_valid_at_issue")
        if (key.revokedAt != null) return ReceiptVerdict(false, "key_not_revoked")
        if (alg != "ed25519" || key.algorithm != "ed25519") return ReceiptVerdict(false, "signature")
        val ok = runCatching {
            val raw = Base64.getDecoder().decode(key.publicKey)
            if (raw.size != 32) return@runCatching false
            Ed25519.verify(raw, canonical.toByteArray(Charsets.UTF_8), Base64.getDecoder().decode(sig))
        }.getOrDefault(false)
        return if (ok) ReceiptVerdict(true, null) else ReceiptVerdict(false, "signature")
    }
}

/** What the person is shown, read from the signed transaction by the descriptor the receipt names. */
data class ClearSignResult(
    val valid: Boolean, val reason: String?, val receiptReason: String? = null, val title: String? = null,
    val lines: List<Pair<String, String>> = emptyList(), val receiptId: String? = null, val descriptorSha256: String? = null, val transactionSha256: String? = null,
)

object ClearSigning {
    private fun lookup(root: JsonValue, pointer: String): String? {
        if (!pointer.startsWith("/")) return null
        var cur = root
        for (raw in pointer.substring(1).split("/")) {
            val key = raw.replace("~1", "/").replace("~0", "~")
            cur = when (cur) {
                is JsonValue.Obj -> cur.v[key] ?: return null
                is JsonValue.Arr -> { val idx = key.toIntOrNull(); if (idx == null || idx.toString() != key || idx < 0 || idx >= cur.v.size) return null; cur.v[idx] }
                else -> return null
            }
        }
        return when (cur) { is JsonValue.Str -> cur.v; is JsonValue.Int64 -> cur.v.toString(); is JsonValue.Bool -> cur.v.toString(); else -> null }
    }

    fun clearSign(descriptor: JsonValue, receipt: JsonValue, keys: List<PublicKeyRecord>, transaction: JsonValue): ClearSignResult {
        val title = descriptor["title"]?.string
        val fields = (descriptor["fields"] as? JsonValue.Arr)?.v
        if (descriptor !is JsonValue.Obj || title == null || fields == null) return ClearSignResult(false, "descriptor_malformed")
        class Spec(val label: String, val pointer: String, val amount: Boolean, val currency: String?)
        val specs = fields.map { f ->
            val format = f["format"]?.string ?: "text"
            val label = f["label"]?.string; val pointer = f["pointer"]?.string
            if (label == null || pointer == null || (format != "text" && format != "amount") || (format == "amount" && f["currency_pointer"]?.string == null))
                return ClearSignResult(false, "descriptor_malformed")
            Spec(label, pointer, format == "amount", f["currency_pointer"]?.string)
        }
        val receiptId = receipt["id"]?.string
        val verdict = ReceiptVerifier.verify(receipt, keys)
        if (!verdict.valid) return ClearSignResult(false, "receipt", receiptReason = verdict.reason, receiptId = receiptId)
        val dHash = Canonical.sha256Hex(Canonical.text(descriptor))
        val body = receipt["body"] ?: return ClearSignResult(false, "receipt", receiptReason = "body_hash", receiptId = receiptId)
        if (body["descriptor_sha256"]?.string != dHash) return ClearSignResult(false, "descriptor_hash", receiptId = receiptId, descriptorSha256 = dHash)
        val signed = body["transaction"]
        if (signed == null || signed == JsonValue.Null) return ClearSignResult(false, "no_transaction", receiptId = receiptId, descriptorSha256 = dHash)
        val txText = Canonical.text(signed)
        if (Canonical.text(transaction) != txText) return ClearSignResult(false, "transaction_mismatch", receiptId = receiptId, descriptorSha256 = dHash)
        val lines = specs.map { s ->
            var value = lookup(signed, s.pointer) ?: return ClearSignResult(false, "descriptor_field", receiptReason = s.label, receiptId = receiptId, descriptorSha256 = dHash)
            if (s.amount) value += " " + (lookup(signed, s.currency!!) ?: return ClearSignResult(false, "descriptor_field", receiptReason = s.label, receiptId = receiptId, descriptorSha256 = dHash))
            s.label to value
        }
        return ClearSignResult(true, null, title = title, lines = lines, receiptId = receiptId, descriptorSha256 = dHash, transactionSha256 = Canonical.sha256Hex(txText))
    }
}
