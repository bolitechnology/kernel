// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Ed25519 signature verification (RFC 8032), in plain Kotlin.
 *
 * The platform's "Ed25519" is missing on Android before 16 (found by running on an API 35 emulator), so the same
 * code runs on the JVM and on Android. Verification only: it handles public data, so nothing here is secret and
 * timing does not matter. Strict: non-canonical points and a scalar not below the group order are refused.
 * Not audited; tested on RFC 8032 vectors and on receipts signed by the service.
 */
internal object Ed25519 {
    private val P = BigInteger.TWO.pow(255) - BigInteger.valueOf(19)
    private val L = BigInteger.TWO.pow(252) + BigInteger("27742317777372353535851937790883648493")
    private val D = (-BigInteger.valueOf(121665) * BigInteger.valueOf(121666).modInverse(P)).mod(P)
    private val SQRT_M1 = BigInteger.TWO.modPow((P - BigInteger.ONE) / BigInteger.valueOf(4), P)

    private class Point(val x: BigInteger, val y: BigInteger)
    private val ZERO = Point(BigInteger.ZERO, BigInteger.ONE)
    private val B = decode(ByteArray(32) { if (it == 0) 0x58 else 0x66 })!!

    private fun le(bytes: ByteArray): BigInteger = BigInteger(1, bytes.reversedArray())

    private fun decode(enc: ByteArray): Point? {
        if (enc.size != 32) return null
        val copy = enc.copyOf()
        val sign = (copy[31].toInt() and 0x80) != 0
        copy[31] = (copy[31].toInt() and 0x7f).toByte()
        val y = le(copy)
        if (y >= P) return null
        val y2 = y * y % P
        val u = (y2 - BigInteger.ONE).mod(P)
        val v = (D * y2 + BigInteger.ONE).mod(P)
        val v3 = v * v % P * v % P
        var x = u * v3 % P * (u * v3 % P * v3 % P * v % P).modPow((P - BigInteger.valueOf(5)) / BigInteger.valueOf(8), P) % P
        val vx2 = v * x % P * x % P
        if (vx2 != u) {
            if (vx2 != (P - u).mod(P)) return null
            x = x * SQRT_M1 % P
        }
        if (x.signum() == 0 && sign) return null
        if (x.testBit(0) != sign) x = P - x
        return Point(x, y)
    }

    private fun add(a: Point, b: Point): Point {
        val t = D * a.x % P * b.x % P * a.y % P * b.y % P
        val x = (a.x * b.y + b.x * a.y).mod(P) * (BigInteger.ONE + t).modInverse(P) % P
        val y = (a.y * b.y + a.x * b.x).mod(P) * (BigInteger.ONE - t).mod(P).modInverse(P) % P
        return Point(x, y)
    }

    private fun mul(k: BigInteger, p: Point): Point {
        var r = ZERO
        for (i in k.bitLength() - 1 downTo 0) {
            r = add(r, r)
            if (k.testBit(i)) r = add(r, p)
        }
        return r
    }

    /** True when `signature` (64 bytes) is a valid Ed25519 signature of `message` under `publicKey` (32 bytes). */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        val a = decode(publicKey) ?: return false
        val rEnc = signature.copyOfRange(0, 32)
        val r = decode(rEnc) ?: return false
        val s = le(signature.copyOfRange(32, 64))
        if (s >= L) return false
        val h = MessageDigest.getInstance("SHA-512").run { update(rEnc); update(publicKey); update(message); digest() }
        val k = le(h).mod(L)
        val left = mul(s, B)
        val right = add(r, mul(k, a))
        return left.x == right.x && left.y == right.y
    }
}
