package com.d2xray.app

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.CRC32
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * VMess AEAD cryptography primitives, ported from the reference
 * implementation (Xray-core proxy/vmess/aead + proxy/vmess/encoding, as
 * replicated by the vless-fix gateway):
 *
 *  - cmdKey = MD5(uuidBytes || "c48619fe-8f02-49e0-b9e9-edf763e17e21")
 *  - KDF: level 0 is HMAC-SHA256 keyed with "VMess AEAD KDF"; every further
 *    path element wraps the previous hash function in another HMAC
 *    construction keyed with that element (Go crypto/hmac nesting, where
 *    the inner and outer hash are the SAME object — ported literally via
 *    [GoHmac], including its non-destructive sum() semantics).
 *  - Chunk nonces: the 16-byte body IV with its first two bytes replaced
 *    by a big-endian counter starting at 0 ([VmessNonceCounter]).
 */
internal object VmessCrypto {

    /** A hash object with Go-like semantics: sum() must NOT destroy state. */
    interface HashObj {
        fun write(d: ByteArray)
        fun sum(): ByteArray
        fun reset()
    }

    class Sha256Obj : HashObj {
        private var md: MessageDigest = MessageDigest.getInstance("SHA-256")
        override fun write(d: ByteArray) {
            md.update(d)
        }

        // MessageDigest.digest() resets, so digest a clone (mirrors the
        // reference's hash.copy().digest()).
        override fun sum(): ByteArray = (md.clone() as MessageDigest).digest()
        override fun reset() {
            md = MessageDigest.getInstance("SHA-256")
        }
    }

    /**
     * Literal port of Go's crypto/hmac as used by the VMess KDF: the hash
     * factory may return the same underlying object for inner and outer,
     * and that aliasing is part of the algorithm.
     */
    class GoHmac(newHash: () -> HashObj, key: ByteArray) : HashObj {
        private val outer: HashObj = newHash()
        private val inner: HashObj = newHash()
        private val ipad = ByteArray(64)
        private val opad = ByteArray(64)

        init {
            var k = key
            if (k.size > 64) {
                outer.write(k)
                k = outer.sum()
            }
            for (i in 0 until 64) {
                ipad[i] = 0x36
                opad[i] = 0x5C
            }
            for (i in k.indices) {
                ipad[i] = (ipad[i].toInt() xor k[i].toInt()).toByte()
                opad[i] = (opad[i].toInt() xor k[i].toInt()).toByte()
            }
            inner.write(ipad)
        }

        override fun write(d: ByteArray) {
            inner.write(d)
        }

        override fun sum(): ByteArray {
            val digest = inner.sum()
            outer.reset()
            outer.write(opad)
            outer.write(digest)
            return outer.sum()
        }

        override fun reset() {
            inner.reset()
            inner.write(ipad)
        }
    }

    /** VMess AEAD KDF. Path elements are String (UTF-8) or ByteArray. */
    fun kdf(key: ByteArray, vararg paths: Any): ByteArray {
        var cur: HashObj = GoHmac({ Sha256Obj() }, "VMess AEAD KDF".toByteArray(Charsets.UTF_8))
        for (p in paths) {
            val prev = cur
            val pbuf = when (p) {
                is String -> p.toByteArray(Charsets.UTF_8)
                is ByteArray -> p
                else -> throw IllegalArgumentException("KDF path element must be String or ByteArray")
            }
            var calls = 0
            cur = GoHmac({
                calls++
                if (calls == 1) {
                    object : HashObj {
                        override fun write(d: ByteArray) = prev.write(d)
                        override fun sum(): ByteArray = prev.sum()
                        override fun reset() = prev.reset()
                    }
                } else {
                    prev
                }
            }, pbuf)
        }
        cur.write(key)
        return cur.sum()
    }

    fun kdf16(key: ByteArray, vararg paths: Any): ByteArray = kdf(key, *paths).copyOfRange(0, 16)

    fun cmdKey(uuidBytes: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("MD5")
        md.update(uuidBytes)
        md.update("c48619fe-8f02-49e0-b9e9-edf763e17e21".toByteArray(Charsets.UTF_8))
        return md.digest()
    }

    fun md5(data: ByteArray): ByteArray = MessageDigest.getInstance("MD5").digest(data)

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    /** ChaCha20-Poly1305 key expansion: MD5(k) || MD5(MD5(k)) = 32 bytes. */
    fun chachaKey(key16: ByteArray): ByteArray {
        val a = md5(key16)
        val b = md5(a)
        return a + b
    }

    fun aesEcbEncryptBlock(key: ByteArray, block16: ByteArray): ByteArray {
        require(block16.size == 16) { "AES block must be 16 bytes" }
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(block16)
    }

    /** AEAD seal; output is ciphertext || 16-byte tag (JCE layout). */
    fun aeadSeal(security: Int, key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray?): ByteArray {
        val cipher = when (security) {
            VmessClient.SEC_AES_GCM -> {
                val c = Cipher.getInstance("AES/GCM/NoPadding")
                c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
                c
            }
            VmessClient.SEC_CHACHA -> {
                val c = Cipher.getInstance("ChaCha20-Poly1305")
                c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
                c
            }
            else -> throw IllegalArgumentException("Unsupported VMess security: $security")
        }
        if (aad != null && aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(plain)
    }

    /** AEAD open; input is ciphertext || 16-byte tag. Throws on bad tag. */
    fun aeadOpen(security: Int, key: ByteArray, nonce: ByteArray, sealed: ByteArray, aad: ByteArray?): ByteArray {
        val cipher = when (security) {
            VmessClient.SEC_AES_GCM -> {
                val c = Cipher.getInstance("AES/GCM/NoPadding")
                c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
                c
            }
            VmessClient.SEC_CHACHA -> {
                val c = Cipher.getInstance("ChaCha20-Poly1305")
                c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
                c
            }
            else -> throw IllegalArgumentException("Unsupported VMess security: $security")
        }
        if (aad != null && aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(sealed)
    }

    fun crc32IEEE(data: ByteArray): Long {
        val crc = CRC32()
        crc.update(data)
        return crc.value
    }

    fun fnv1a32(data: ByteArray): Long {
        var h = 0x811c9dc5L
        for (b in data) {
            h = h xor (b.toInt() and 0xFF).toLong()
            h = (h * 0x01000193L) and 0xFFFFFFFFL
        }
        return h
    }
}

/** Chunk nonce source: IV copy with bytes [0..2] = big-endian counter. */
internal class VmessNonceCounter(iv: ByteArray) {
    private val base: ByteArray = iv.copyOf()
    private var count = 0

    fun next(): ByteArray {
        val out = base.copyOf()
        out[0] = ((count ushr 8) and 0xFF).toByte()
        out[1] = (count and 0xFF).toByte()
        count = (count + 1) and 0xFFFF
        return out.copyOfRange(0, 12)
    }
}

/**
 * VMess AEAD client (protocol written from scratch, Xray VMess AEAD format):
 *
 *   request = AuthID(16) | sealedLen(18) | connNonce(8) | sealedHeader
 *   AuthID  = AES-128-ECB( Kdf16(cmdKey, "AES Auth ID Encryption"),
 *                          timestamp(8 BE) | random(4) | CRC32(first 12)(4 BE) )
 *   header payload = version(1)=1 | bodyIV(16) | bodyKey(16) | respByte(1) |
 *                    option(1)=0x01 (chunk stream) | padLen<<4|security(1) |
 *                    reserved(1)=0 | command(1)=1 TCP / 2 UDP | port(2 BE) |
 *                    address | padding(0) | FNV-1a32(4 BE)
 *   body    = chunks of [ size(2 BE) | AEAD(chunk) ] where size counts the
 *             sealed chunk (plaintext + 16-byte tag); a size-16 chunk (sealed
 *             empty) is the end-of-stream terminator. Chunk plaintext is
 *             capped at 8192 bytes.
 *   response header is sealed with keys derived from
 *             SHA256(bodyKey)[0..16] / SHA256(bodyIV)[0..16]; its first
 *             payload byte must echo the respByte sent in the request.
 *
 * Transport is WebSocket only in this stage (WsTransport). TCP is fully
 * implemented; UDP uses the same chunk codec with one datagram per chunk
 * (implemented per spec, not end-to-end tested — this VM blocks UDP).
 */
class VmessClient(private val profile: Profile) {

    private var ws: WsTransport? = null
    private var udpMode = false
    private var security = SEC_AES_GCM

    // Request direction.
    private var reqDataKey: ByteArray? = null
    private var reqNonces: VmessNonceCounter? = null

    // Response direction.
    private var respBodyKey: ByteArray? = null
    private var respBodyIV: ByteArray? = null
    private var respDataKey: ByteArray? = null
    private var respNonces: VmessNonceCounter? = null
    private var respHeaderParsed = false
    private var expectedRespByte: Byte = 0
    private var streamEnded = false

    private var rxBuf = ByteArray(0)
    private val random = SecureRandom()

    fun openTcp(targetHost: String, targetPort: Int, firstPayload: ByteArray = ByteArray(0)) {
        open(command = 1, targetHost = targetHost, targetPort = targetPort, firstPayload = firstPayload)
    }

    fun openUdp(targetHost: String, targetPort: Int) {
        open(command = 2, targetHost = targetHost, targetPort = targetPort, firstPayload = ByteArray(0))
    }

    private fun open(command: Int, targetHost: String, targetPort: Int, firstPayload: ByteArray) {
        check(ws == null) { "VmessClient is already open" }
        if (profile.alterId != 0) {
            throw IllegalArgumentException("Only VMess AEAD (alterId 0) is supported, profile alterId=${profile.alterId}")
        }
        security = when (profile.vmessSecurity.lowercase()) {
            "auto", "" -> SEC_AES_GCM
            "aes-128-gcm" -> SEC_AES_GCM
            "chacha20-poly1305" -> SEC_CHACHA
            else -> throw IllegalArgumentException("Unsupported VMess security '${profile.vmessSecurity}' (use auto, aes-128-gcm or chacha20-poly1305)")
        }
        udpMode = command == 2

        val uuidBytes = VlessClient.uuidToBytes(profile.credential)
        val cmdKey = VmessCrypto.cmdKey(uuidBytes)

        // ---- AuthID ----
        val authPlain = ByteArray(16)
        val ts = System.currentTimeMillis() / 1000
        for (i in 0 until 8) authPlain[i] = ((ts ushr (56 - 8 * i)) and 0xFF).toByte()
        val rnd4 = ByteArray(4)
        random.nextBytes(rnd4)
        rnd4.copyInto(authPlain, 8)
        val crc = VmessCrypto.crc32IEEE(authPlain.copyOfRange(0, 12))
        for (i in 0 until 4) authPlain[12 + i] = ((crc ushr (24 - 8 * i)) and 0xFF).toByte()
        val authID = VmessCrypto.aesEcbEncryptBlock(
            VmessCrypto.kdf16(cmdKey, "AES Auth ID Encryption"), authPlain
        )

        val connNonce = ByteArray(8)
        random.nextBytes(connNonce)
        val bodyIV = ByteArray(16)
        random.nextBytes(bodyIV)
        val bodyKey = ByteArray(16)
        random.nextBytes(bodyKey)
        expectedRespByte = (random.nextInt(256)).toByte()

        // ---- Header payload ----
        val payload = ByteArrayOutputStream()
        payload.write(1) // version
        payload.write(bodyIV)
        payload.write(bodyKey)
        payload.write(expectedRespByte.toInt())
        payload.write(OPTION_CHUNK_STREAM)
        payload.write(security) // paddingLen 0 << 4 | security
        payload.write(0) // reserved
        payload.write(command)
        payload.write((targetPort ushr 8) and 0xFF)
        payload.write(targetPort and 0xFF)
        payload.write(AddrCodec.encodeVless(targetHost))
        val payloadNoChecksum = payload.toByteArray()
        val checksum = VmessCrypto.fnv1a32(payloadNoChecksum)
        payload.write(((checksum ushr 24) and 0xFF).toInt())
        payload.write(((checksum ushr 16) and 0xFF).toInt())
        payload.write(((checksum ushr 8) and 0xFF).toInt())
        payload.write((checksum and 0xFF).toInt())
        val payloadBytes = payload.toByteArray()

        // ---- Seal length + payload (always AES-128-GCM, AAD = authID) ----
        val lenPlain = byteArrayOf(
            ((payloadBytes.size ushr 8) and 0xFF).toByte(),
            (payloadBytes.size and 0xFF).toByte()
        )
        val sealedLen = VmessCrypto.aeadSeal(
            SEC_AES_GCM,
            VmessCrypto.kdf16(cmdKey, "VMess Header AEAD Key_Length", authID, connNonce),
            VmessCrypto.kdf(cmdKey, "VMess Header AEAD Nonce_Length", authID, connNonce).copyOfRange(0, 12),
            lenPlain, authID
        )
        val sealedPayload = VmessCrypto.aeadSeal(
            SEC_AES_GCM,
            VmessCrypto.kdf16(cmdKey, "VMess Header AEAD Key", authID, connNonce),
            VmessCrypto.kdf(cmdKey, "VMess Header AEAD Nonce", authID, connNonce).copyOfRange(0, 12),
            payloadBytes, authID
        )

        // ---- Direction state ----
        reqDataKey = bodyDataKey(security, bodyKey)
        reqNonces = VmessNonceCounter(bodyIV)
        respBodyKey = VmessCrypto.sha256(bodyKey).copyOfRange(0, 16)
        respBodyIV = VmessCrypto.sha256(bodyIV).copyOfRange(0, 16)
        respDataKey = bodyDataKey(security, respBodyKey!!)
        respNonces = VmessNonceCounter(respBodyIV!!)

        val transport = newTransport()
        transport.connect()
        ws = transport
        // Handshake and the first chunk(s) go out as ONE WebSocket message:
        // stream gateways sniff the protocol from the first chunk.
        var first = authID + sealedLen + connNonce + sealedPayload
        if (firstPayload.isNotEmpty()) {
            first += encodeChunks(firstPayload)
        }
        transport.send(first)
    }

    /** TCP mode: send stream bytes (chunked). UDP mode: send one datagram per call. */
    fun send(data: ByteArray) {
        val transport = ws ?: throw IllegalStateException("VmessClient is not open")
        if (data.isEmpty()) return // an empty chunk would be the terminator
        transport.send(encodeChunks(data))
    }

    /**
     * Next plaintext chunk of the response stream (response header parsed
     * lazily on the first call). UDP mode: next datagram. Null = the peer
     * sent the terminator chunk or closed the connection.
     */
    fun receive(): ByteArray? {
        val transport = ws ?: throw IllegalStateException("VmessClient is not open")
        if (streamEnded) return null
        if (!respHeaderParsed) {
            if (!parseResponseHeader(transport)) {
                streamEnded = true
                return null
            }
            respHeaderParsed = true
        }
        while (true) {
            val sizeBytes = readN(transport, 2) ?: run {
                streamEnded = true
                return null
            }
            val size = ((sizeBytes[0].toInt() and 0xFF) shl 8) or (sizeBytes[1].toInt() and 0xFF)
            if (size < 16) throw IOException("VMess chunk size too small: $size")
            val sealed = readN(transport, size) ?: throw EOFException("VMess stream ended mid-chunk")
            val plain = VmessCrypto.aeadOpen(security, respDataKey!!, respNonces!!.next(), sealed, null)
            if (size == 16) { // sealed empty chunk = terminator
                streamEnded = true
                return null
            }
            if (plain.isNotEmpty()) return plain
        }
    }

    fun close() {
        val transport = ws
        if (transport != null && !streamEnded) {
            try {
                transport.send(sealChunk(ByteArray(0)))
            } catch (t: Throwable) { /* best effort */ }
        }
        try { transport?.close() } catch (t: Throwable) { /* ignore */ }
        ws = null
    }

    // ------------------------------------------------------------------

    private fun bodyDataKey(security: Int, bodyKey: ByteArray): ByteArray =
        if (security == SEC_CHACHA) VmessCrypto.chachaKey(bodyKey) else bodyKey

    /** One sealed, size-prefixed chunk. */
    private fun sealChunk(plain: ByteArray): ByteArray {
        val sealed = VmessCrypto.aeadSeal(security, reqDataKey!!, reqNonces!!.next(), plain, null)
        val out = ByteArray(2 + sealed.size)
        out[0] = ((sealed.size ushr 8) and 0xFF).toByte()
        out[1] = (sealed.size and 0xFF).toByte()
        sealed.copyInto(out, 2)
        return out
    }

    private fun encodeChunks(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        if (udpMode) {
            // One datagram per chunk, unsplit.
            out.write(sealChunk(data))
            return out.toByteArray()
        }
        var off = 0
        while (off < data.size) {
            val n = minOf(MAX_CHUNK_PLAIN, data.size - off)
            out.write(sealChunk(data.copyOfRange(off, off + n)))
            off += n
        }
        return out.toByteArray()
    }

    /** Parses the sealed VMess response header. False = EOF before it. */
    private fun parseResponseHeader(transport: WsTransport): Boolean {
        val respKey = respBodyKey!!
        val respIV = respBodyIV!!
        val sealedLen = readN(transport, 18) ?: return false
        val lenPlain = VmessCrypto.aeadOpen(
            SEC_AES_GCM,
            VmessCrypto.kdf16(respKey, "AEAD Resp Header Len Key"),
            VmessCrypto.kdf(respIV, "AEAD Resp Header Len IV").copyOfRange(0, 12),
            sealedLen, null
        )
        val len = ((lenPlain[0].toInt() and 0xFF) shl 8) or (lenPlain[1].toInt() and 0xFF)
        val sealedPayload = readN(transport, len + 16)
            ?: throw EOFException("VMess stream ended inside response header")
        val payload = VmessCrypto.aeadOpen(
            SEC_AES_GCM,
            VmessCrypto.kdf16(respKey, "AEAD Resp Header Key"),
            VmessCrypto.kdf(respIV, "AEAD Resp Header IV").copyOfRange(0, 12),
            sealedPayload, null
        )
        if (payload.isEmpty() || payload[0] != expectedRespByte) {
            throw IOException("VMess response header auth byte mismatch")
        }
        return true
    }

    /**
     * Reads exactly [n] bytes across WebSocket messages. Returns null only
     * when the connection closes before the first byte; throws EOFException
     * on a partial read.
     */
    private fun readN(transport: WsTransport, n: Int): ByteArray? {
        while (rxBuf.size < n) {
            val msg = transport.receive()
            if (msg == null) {
                if (rxBuf.isEmpty()) return null
                throw EOFException("VMess stream ended with ${rxBuf.size} of $n bytes buffered")
            }
            rxBuf += msg
        }
        val out = rxBuf.copyOfRange(0, n)
        rxBuf = rxBuf.copyOfRange(n, rxBuf.size)
        return out
    }

    private fun newTransport(): WsTransport {
        if (profile.network != "ws") {
            throw IllegalArgumentException("d2xray supports WebSocket transport only, profile uses '${profile.network}'")
        }
        if (profile.security == "reality") {
            throw IllegalArgumentException("REALITY is not supported by the from-scratch client")
        }
        return WsTransport(
            host = profile.address,
            port = profile.port,
            useTls = profile.security == "tls",
            path = profile.path.ifBlank { "/" },
            hostHeader = profile.host,
            sni = profile.sni
        )
    }

    companion object {
        const val SEC_AUTO = 2
        const val SEC_AES_GCM = 3
        const val SEC_CHACHA = 4
        const val OPTION_CHUNK_STREAM = 0x01
        const val MAX_CHUNK_PLAIN = 8192
    }
}
