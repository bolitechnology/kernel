// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview

import java.security.MessageDigest

/** Canonical JSON as the verifier writes it: keys sorted by UTF-16 code units, no whitespace, JSON.stringify string escapes. */
object Canonical {
    fun text(v: JsonValue): String = when (v) {
        JsonValue.Null -> "null"
        is JsonValue.Bool -> v.v.toString()
        is JsonValue.Int64 -> v.v.toString()
        is JsonValue.Str -> quote(v.v)
        is JsonValue.Arr -> v.v.joinToString(",", "[", "]") { text(it) }
        is JsonValue.Obj -> v.v.keys.sorted().joinToString(",", "{", "}") { quote(it) + ":" + text(v.v.getValue(it)) }
    }

    fun quote(s: String): String {
        val out = StringBuilder("\"")
        for (c in s) when {
            c == '"' -> out.append("\\\"")
            c == '\\' -> out.append("\\\\")
            c == '\b' -> out.append("\\b")
            c == '\u000c' -> out.append("\\f")
            c == '\n' -> out.append("\\n")
            c == '\r' -> out.append("\\r")
            c == '\t' -> out.append("\\t")
            c.code < 0x20 -> out.append("\\u%04x".format(c.code))
            else -> out.append(c)
        }
        return out.append('"').toString()
    }

    fun sha256Hex(text: String): String = sha256Hex(text.toByteArray(Charsets.UTF_8))
    fun sha256Hex(data: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
}
