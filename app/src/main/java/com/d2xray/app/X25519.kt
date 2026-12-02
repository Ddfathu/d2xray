package com.d2xray.app

import java.math.BigInteger
import java.security.SecureRandom

/**
 * Minimal X25519 (RFC 7748) — ported from x-d24hu's WarpCrypto (same
 * BigInteger Montgomery ladder). Needed by the DNSTT Noise handshake.
 */
object X25519 {

    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)
    private val BASE_POINT: ByteArray = ByteArray(32).apply { this[0] = 9 }

    fun generatePrivateKey(): ByteArray {
        val key = ByteArray(32)
        SecureRandom().nextBytes(key)
        return key
    }

    fun publicKey(privateKey: ByteArray): ByteArray = scalarMult(privateKey, BASE_POINT)

    /** X25519 scalar multiplication per RFC 7748 section 5. */
    fun scalarMult(scalar: ByteArray, uCoordinate: ByteArray): ByteArray {
        require(scalar.size == 32 && uCoordinate.size == 32) { "X25519 inputs must be 32 bytes" }

        val k = scalar.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()
        val e = decodeLittleEndian(k)

        val u = uCoordinate.copyOf()
        u[31] = (u[31].toInt() and 127).toByte()
        val x1 = decodeLittleEndian(u)

        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kT = e.shiftRight(t).and(BigInteger.ONE).toInt()
            swap = swap xor kT
            if (swap == 1) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kT

            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val ee = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            x3 = da.add(cb).mod(P).multiply(da.add(cb).mod(P)).mod(P)
            val daMinusCb = da.subtract(cb).mod(P)
            z3 = x1.multiply(daMinusCb.multiply(daMinusCb).mod(P)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = ee.multiply(aa.add(A24.multiply(ee).mod(P)).mod(P)).mod(P)
        }
        if (swap == 1) {
            val tx = x2; x2 = x3; x3 = tx
            val tz = z2; z2 = z3; z3 = tz
        }

        val result = x2.multiply(z2.modPow(P.subtract(BigInteger.TWO), P)).mod(P)
        return encodeLittleEndian(result)
    }

    private fun decodeLittleEndian(bytes: ByteArray): BigInteger {
        var v = BigInteger.ZERO
        for (i in bytes.indices.reversed()) {
            v = v.shiftLeft(8).or(BigInteger.valueOf(bytes[i].toLong() and 0xff))
        }
        return v
    }

    private fun encodeLittleEndian(value: BigInteger): ByteArray {
        val out = ByteArray(32)
        var v = value
        val mask = BigInteger.valueOf(0xff)
        for (i in 0 until 32) {
            out[i] = v.and(mask).toByte()
            v = v.shiftRight(8)
        }
        return out
    }
}
