// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview

/** A JSON value. Numbers are integers only: the signed formats carry amounts as strings. */
sealed interface JsonValue {
    data object Null : JsonValue
    data class Bool(val v: Boolean) : JsonValue
    data class Int64(val v: Long) : JsonValue
    data class Str(val v: String) : JsonValue
    data class Arr(val v: List<JsonValue>) : JsonValue
    data class Obj(val v: Map<String, JsonValue>) : JsonValue

    operator fun get(key: String): JsonValue? = (this as? Obj)?.v?.get(key)
    val string: String? get() = (this as? Str)?.v
}

class JsonException(message: String) : Exception(message)

object JsonParser {
    fun parse(text: String): JsonValue {
        val p = Cursor(text)
        val v = p.value(0)
        p.skip()
        if (p.i != text.length) throw JsonException("trailing data")
        return v
    }

    private class Cursor(val s: String) {
        var i = 0
        fun skip() { while (i < s.length && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) i++ }
        fun literal(w: String) { if (!s.startsWith(w, i)) throw JsonException("bad literal"); i += w.length }

        fun value(depth: Int): JsonValue {
            if (depth > 64) throw JsonException("too deep")
            skip()
            if (i >= s.length) throw JsonException("unexpected end")
            return when (s[i]) {
                'n' -> { literal("null"); JsonValue.Null }
                't' -> { literal("true"); JsonValue.Bool(true) }
                'f' -> { literal("false"); JsonValue.Bool(false) }
                '"' -> JsonValue.Str(string())
                '[' -> {
                    i++; val out = ArrayList<JsonValue>(); skip()
                    if (i < s.length && s[i] == ']') { i++; return JsonValue.Arr(out) }
                    while (true) {
                        out.add(value(depth + 1)); skip()
                        if (i >= s.length) throw JsonException("unexpected end")
                        when (s[i++]) { ',' -> continue; ']' -> return JsonValue.Arr(out); else -> throw JsonException("bad array") }
                    }
                    @Suppress("UNREACHABLE_CODE") JsonValue.Null
                }
                '{' -> {
                    i++; val out = LinkedHashMap<String, JsonValue>(); skip()
                    if (i < s.length && s[i] == '}') { i++; return JsonValue.Obj(out) }
                    while (true) {
                        skip(); val k = string(); skip()
                        if (i >= s.length || s[i] != ':') throw JsonException("expected :")
                        i++
                        if (out.containsKey(k)) throw JsonException("duplicate key")
                        out[k] = value(depth + 1); skip()
                        if (i >= s.length) throw JsonException("unexpected end")
                        when (s[i++]) { ',' -> continue; '}' -> return JsonValue.Obj(out); else -> throw JsonException("bad object") }
                    }
                    @Suppress("UNREACHABLE_CODE") JsonValue.Null
                }
                else -> number()
            }
        }

        fun number(): JsonValue {
            val start = i
            if (i < s.length && s[i] == '-') i++
            while (i < s.length && s[i] in '0'..'9') i++
            if (i < s.length && (s[i] == '.' || s[i] == 'e' || s[i] == 'E')) throw JsonException("non-integer numbers are not accepted")
            val text = s.substring(start, i)
            val digits = text.removePrefix("-")
            if (digits.isEmpty() || (digits.startsWith("0") && digits.length > 1)) throw JsonException("bad number")
            return JsonValue.Int64(text.toLongOrNull() ?: throw JsonException("bad number"))
        }

        fun string(): String {
            if (i >= s.length || s[i] != '"') throw JsonException("expected string")
            i++
            val out = StringBuilder()
            while (i < s.length) {
                val c = s[i++]
                if (c == '"') { checkSurrogates(out); return out.toString() }
                if (c.code < 0x20) throw JsonException("control character in string")
                if (c != '\\') { out.append(c); continue }
                if (i >= s.length) break
                when (val e = s[i++]) {
                    '"', '\\', '/' -> out.append(e)
                    'b' -> out.append('\b'); 'f' -> out.append('\u000c'); 'n' -> out.append('\n'); 'r' -> out.append('\r'); 't' -> out.append('\t')
                    'u' -> {
                        if (i + 4 > s.length) throw JsonException("bad escape")
                        out.append(s.substring(i, i + 4).toIntOrNull(16)?.toChar() ?: throw JsonException("bad escape")); i += 4
                    }
                    else -> throw JsonException("bad escape")
                }
            }
            throw JsonException("unterminated string")
        }

        fun checkSurrogates(b: CharSequence) {
            var k = 0
            while (k < b.length) {
                val c = b[k]
                if (Character.isHighSurrogate(c)) { if (k + 1 >= b.length || !Character.isLowSurrogate(b[k + 1])) throw JsonException("lone surrogate"); k += 2 }
                else if (Character.isLowSurrogate(c)) throw JsonException("lone surrogate")
                else k++
            }
        }
    }
}
