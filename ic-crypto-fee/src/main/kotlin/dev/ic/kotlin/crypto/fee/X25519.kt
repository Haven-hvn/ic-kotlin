package dev.ic.kotlin.crypto.fee

import java.math.BigInteger

/**
 * X25519 (RFC 7748) ECDH using [BigInteger] field arithmetic.
 *
 * No BouncyCastle dependency is added to the Maven artifacts: [BigInteger] is
 * available on every Android API level and on the JVM, and one scalar
 * multiplication per recipient costs well under a millisecond of wall time
 * relative to network round-trips. Constant-time behaviour is not claimed
 * (big-integer operations are variable-time); X25519 here faces public
 * ephemeral keys and a caller-held static key whose confidentiality relies on
 * the AES unwrap and GCM tag, not on ladder timing.
 */
internal object X25519 {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)
    private val MASK_255: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.ONE)

    /** Computes the X25519 shared secret of [scalar] (32 bytes) and [uCoordinate] (32 bytes). */
    fun scalarMult(scalar: ByteArray, uCoordinate: ByteArray): ByteArray {
        require(scalar.size == 32) { "X25519 scalar must be 32 bytes" }
        require(uCoordinate.size == 32) { "X25519 u-coordinate must be 32 bytes" }
        val k = decodeLittleEndian(clamp(scalar))
        var x1 = decodeLittleEndian(uCoordinate).and(MASK_255)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val kt = if (k.testBit(t)) 1 else 0
            swap = swap xor kt
            // conditional swap on (x2,x3) and (z2,z3)
            if (swap == 1) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = kt
            val a = x2.add(z2).mod(P)
            val aa = square(a)
            val b = x2.subtract(z2).mod(P)
            val bb = square(b)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = fieldMul(d, a)
            val cb = fieldMul(c, b)
            val plus = da.add(cb).mod(P)
            val minus = da.subtract(cb).mod(P)
            x3 = square(plus)
            z3 = fieldMul(x1, square(minus))
            x2 = fieldMul(aa, bb)
            z2 = fieldMul(e, aa.add(A24.multiply(e)))
        }
        if (swap == 1) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        val result = x2.multiply(z2.modInverse(P)).mod(P)
        return encodeLittleEndian(result)
    }

    /** Clamps a copy of [scalar] per RFC 7748 §5; the input array is not mutated. */
    fun clamp(scalar: ByteArray): ByteArray {
        val out = scalar.copyOf()
        out[0] = (out[0].toInt() and 248).toByte()
        out[31] = (out[31].toInt() and 127).toByte()
        out[31] = (out[31].toInt() or 64).toByte()
        return out
    }

    fun decodeLittleEndian(bytes: ByteArray): BigInteger {
        val reversed = ByteArray(bytes.size)
        for (i in bytes.indices) {
            reversed[i] = bytes[bytes.size - 1 - i]
        }
        return BigInteger(1, reversed)
    }

    fun encodeLittleEndian(value: BigInteger): ByteArray {
        val out = ByteArray(32)
        var v = value
        for (i in 0 until 32) {
            out[i] = v.and(BigInteger.valueOf(0xff)).toInt().toByte()
            v = v.shiftRight(8)
        }
        return out
    }

    private fun fieldMul(a: BigInteger, b: BigInteger): BigInteger = a.multiply(b).mod(P)

    private fun square(a: BigInteger): BigInteger = fieldMul(a, a)
}
