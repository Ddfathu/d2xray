package com.d2xray.app

/**
 * BLAKE2s-256 (RFC 7693), HMAC-BLAKE2s and HKDF-BLAKE2s — needed by the
 * Noise layer of the DNSTT client (Noise_NK_25519_ChaChaPoly_BLAKE2s).
 * Pure Kotlin, streaming with snapshot support (Noise's symmetric state
 * hashes incrementally and needs copies).
 */
class Blake2s(private val key: ByteArray = ByteArray(0)) {

    private var h = IV.copyOf()
    private val buf = ByteArray(64)
    private var buflen = 0
    private var compressedBytes = 0L // input bytes already compressed (excl. buf)
    private var keyPending = false

    init {
        require(key.size <= 64) { "BLAKE2s key too long" }
        // Parameter block: digest length 32, key length, fanout 1, depth 1.
        h[0] = h[0] xor (0x01010000 or (key.size shl 8) or 32)
        if (key.isNotEmpty()) {
            key.copyInto(buf)
            buflen = 64
            keyPending = true
        }
    }

    fun copy(): Blake2s {
        val c = Blake2s()
        c.h = h.copyOf()
        buf.copyInto(c.buf)
        c.buflen = buflen
        c.compressedBytes = compressedBytes
        c.keyPending = keyPending
        return c
    }

    fun reset() {
        val fresh = Blake2s(key)
        h = fresh.h
        buf.fill(0)
        fresh.buf.copyInto(buf)
        buflen = fresh.buflen
        compressedBytes = 0
        keyPending = fresh.keyPending
    }

    fun update(data: ByteArray, off: Int = 0, len: Int = data.size - off) {
        var o = off
        var remaining = len
        while (remaining > 0) {
            if (buflen == 64) {
                compress(buf, 64, false)
                buflen = 0
                keyPending = false
            }
            val n = minOf(64 - buflen, remaining)
            data.copyInto(buf, buflen, o, o + n)
            buflen += n
            o += n
            remaining -= n
        }
    }

    fun digest(): ByteArray {
        val lastLen = if (keyPending && buflen == 64) 64 else buflen
        // Zero-pad the tail of the final block before compressing.
        for (i in buflen until 64) buf[i] = 0
        compress(buf, lastLen, true)
        val out = ByteArray(32)
        for (i in 0 until 8) {
            out[i * 4] = (h[i] and 0xff).toByte()
            out[i * 4 + 1] = ((h[i] ushr 8) and 0xff).toByte()
            out[i * 4 + 2] = ((h[i] ushr 16) and 0xff).toByte()
            out[i * 4 + 3] = ((h[i] ushr 24) and 0xff).toByte()
        }
        return out
    }

    private fun compress(block: ByteArray, actualLen: Int, last: Boolean) {
        val m = IntArray(16)
        for (i in 0 until 16) {
            m[i] = (block[i * 4].toInt() and 0xff) or
                ((block[i * 4 + 1].toInt() and 0xff) shl 8) or
                ((block[i * 4 + 2].toInt() and 0xff) shl 16) or
                ((block[i * 4 + 3].toInt() and 0xff) shl 24)
        }
        val v = IntArray(16)
        h.copyInto(v, 0, 0, 8)
        IV.copyInto(v, 8, 0, 8)
        val t = compressedBytes + actualLen
        v[12] = v[12] xor (t and 0xffffffffL).toInt()
        v[13] = v[13] xor ((t ushr 32) and 0xffffffffL).toInt()
        if (last) v[14] = v[14] xor -1
        fun g(a: Int, b: Int, c: Int, d: Int, x: Int, y: Int) {
            v[a] = v[a] + v[b] + x
            v[d] = rotr(v[d] xor v[a], 16)
            v[c] = v[c] + v[d]
            v[b] = rotr(v[b] xor v[c], 12)
            v[a] = v[a] + v[b] + y
            v[d] = rotr(v[d] xor v[a], 8)
            v[c] = v[c] + v[d]
            v[b] = rotr(v[b] xor v[c], 7)
        }
        for (round in 0 until 10) {
            val s = SIGMA[round]
            g(0, 4, 8, 12, m[s[0]], m[s[1]])
            g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]])
            g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]])
            g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]])
            g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for (i in 0 until 8) h[i] = h[i] xor v[i] xor v[i + 8]
        compressedBytes += actualLen
    }

    companion object {
        private val IV = intArrayOf(
            0x6A09E667, 0xBB67AE85.toInt(), 0x3C6EF372, 0xA54FF53A.toInt(),
            0x510E527F, 0x9B05688C.toInt(), 0x1F83D9AB, 0x5BE0CD19
        )
        private val SIGMA = arrayOf(
            intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
            intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
            intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
            intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
            intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
            intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
            intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
            intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
            intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
            intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0)
        )

        private fun rotr(x: Int, n: Int): Int = (x ushr n) or (x shl (32 - n))

        fun hash(data: ByteArray): ByteArray {
            val b = Blake2s()
            b.update(data)
            return b.digest()
        }

        /** HMAC-BLAKE2s (RFC 2104, block size 64). */
        fun hmac(key: ByteArray, msg: ByteArray): ByteArray {
            val k = if (key.size > 64) hash(key) else key
            val padded = ByteArray(64)
            k.copyInto(padded)
            val inner = Blake2s()
            inner.update(ByteArray(64) { (padded[it].toInt() xor 0x36).toByte() })
            inner.update(msg)
            val innerHash = inner.digest()
            val outer = Blake2s()
            outer.update(ByteArray(64) { (padded[it].toInt() xor 0x5c).toByte() })
            outer.update(innerHash)
            return outer.digest()
        }

        /** HKDF extract (RFC 5869) with HMAC-BLAKE2s. */
        fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray = hmac(salt, ikm)

        /** HKDF expand (RFC 5869) with HMAC-BLAKE2s. */
        fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
            val out = ByteArray(length)
            var t = ByteArray(0)
            var pos = 0
            var counter = 1
            while (pos < length) {
                t = hmac(prk, t + info + byteArrayOf(counter.toByte()))
                val n = minOf(32, length - pos)
                t.copyInto(out, pos, 0, n)
                pos += n
                counter++
            }
            return out
        }

        fun hkdf(salt: ByteArray, ikm: ByteArray, info: ByteArray, length: Int): ByteArray =
            hkdfExpand(hkdfExtract(salt, ikm), info, length)
    }
}
