package com.d2xray.app

import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Noise_NK_25519_ChaChaPoly_BLAKE2s, as used by dnstt (bamsoftware noise
 * package semantics):
 *  - protocol name "Noise_NK_25519_ChaChaPoly_BLAKE2s" is 33 bytes, longer
 *    than the 32-byte hash output, so the initial h is BLAKE2s(name).
 *  - prologue "dnstt 2020-04-13" is mixed before the pre-messages.
 *  - NK pre-message: the responder's static public key is hashed.
 *  - handshake messages are framed [uint16 BE len][msg] on the byte stream;
 *    each handshake message is exactly 48 bytes (32 ephemeral + 16 tag,
 *    empty payload). Transport messages are framed the same way, with the
 *    plaintext chunked to at most 4096 bytes per frame.
 *  - AEAD nonce: 4 zero bytes || uint64 little-endian counter.
 */

/** Blocking byte pipe used by the Noise channel framing layer. */
interface BytePipe {
    /** Blocks until at least 1 byte is available; returns count or -1 on EOF. */
    fun read(buf: ByteArray, off: Int, len: Int): Int
    fun write(buf: ByteArray, off: Int, len: Int)
    fun close()
}

object NoiseCrypto {
    fun aeadEncrypt(key: ByteArray, counter: Long, ad: ByteArray, plaintext: ByteArray): ByteArray {
        val nonce = ByteArray(12)
        for (i in 0 until 8) nonce[4 + i] = (counter ushr (8 * i)).toByte()
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        if (ad.isNotEmpty()) cipher.updateAAD(ad)
        return cipher.doFinal(plaintext)
    }

    /** Returns null on authentication failure. */
    fun aeadDecrypt(key: ByteArray, counter: Long, ad: ByteArray, ciphertext: ByteArray): ByteArray? {
        val nonce = ByteArray(12)
        for (i in 0 until 8) nonce[4 + i] = (counter ushr (8 * i)).toByte()
        return try {
            val cipher = Cipher.getInstance("ChaCha20-Poly1305")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
            if (ad.isNotEmpty()) cipher.updateAAD(ad)
            cipher.doFinal(ciphertext)
        } catch (e: GeneralSecurityException) {
            null
        }
    }
}

/** Noise symmetric state for BLAKE2s (hash len 32). */
class NoiseSymmetricState(protocolName: String) {
    var h: ByteArray
        private set
    var ck: ByteArray
        private set
    private var k: ByteArray? = null
    private var n: Long = 0

    init {
        val name = protocolName.toByteArray(Charsets.US_ASCII)
        h = if (name.size <= 32) name.copyOf(32) else Blake2s.hash(name)
        ck = h.copyOf()
    }

    fun mixHash(data: ByteArray) {
        h = Blake2s.hash(h + data)
    }

    private fun hkdf2(ikm: ByteArray): Pair<ByteArray, ByteArray> {
        val tempKey = Blake2s.hmac(ck, ikm)
        val out1 = Blake2s.hmac(tempKey, byteArrayOf(1))
        val out2 = Blake2s.hmac(tempKey, out1 + byteArrayOf(2))
        return out1 to out2
    }

    fun mixKey(ikm: ByteArray) {
        val (newCk, tempK) = hkdf2(ikm)
        ck = newCk
        k = tempK
        n = 0
    }

    fun encryptAndHash(plaintext: ByteArray): ByteArray {
        val key = k
        val ct = if (key != null) NoiseCrypto.aeadEncrypt(key, n++, h, plaintext) else plaintext
        mixHash(ct)
        return ct
    }

    /** Returns null on authentication failure. */
    fun decryptAndHash(ciphertext: ByteArray): ByteArray? {
        val key = k
        val pt = if (key != null) NoiseCrypto.aeadDecrypt(key, n++, h, ciphertext) else ciphertext
        if (pt == null) return null
        mixHash(ciphertext)
        return pt
    }

    fun split(): Pair<ByteArray, ByteArray> = hkdf2(ByteArray(0))

    /** Final handshake hash (for tests/diagnostics). */
    fun handshakeHash(): ByteArray = h.copyOf()
}

private const val NOISE_PROTOCOL_NAME = "Noise_NK_25519_ChaChaPoly_BLAKE2s"
private val DNSTT_PROLOGUE = "dnstt 2020-04-13".toByteArray(Charsets.US_ASCII)

/**
 * One side of the NK handshake. Use [NoiseClientHandshake] /
 * [NoiseServerHandshake]; after both messages are exchanged, [split] yields
 * the transport keys and [handshakeHash] the final h.
 */
abstract class NoiseHandshake protected constructor() {
    protected val state = NoiseSymmetricState(NOISE_PROTOCOL_NAME)
    protected var complete = false

    fun handshakeHash(): ByteArray = state.handshakeHash()

    /** (initiator->responder key, responder->initiator key). */
    fun split(): Pair<ByteArray, ByteArray> {
        check(complete) { "handshake not complete" }
        return state.split()
    }
}

/** NK initiator. Knows the responder's static public key out of band. */
class NoiseClientHandshake(
    private val serverPublicKey: ByteArray,
    private val ephemeralPrivate: ByteArray = X25519.generatePrivateKey(),
) : NoiseHandshake() {

    private val ephemeralPublic: ByteArray = X25519.publicKey(ephemeralPrivate)

    init {
        require(serverPublicKey.size == 32) { "server public key must be 32 bytes" }
        state.mixHash(DNSTT_PROLOGUE)
        // NK pre-message: responder static public key.
        state.mixHash(serverPublicKey)
    }

    /** Message 1: -> e, es, payload(empty). Exactly 48 bytes. */
    fun writeMessage1(): ByteArray {
        state.mixHash(ephemeralPublic)
        state.mixKey(X25519.scalarMult(ephemeralPrivate, serverPublicKey))
        val ct = state.encryptAndHash(ByteArray(0))
        return ephemeralPublic + ct
    }

    /** Message 2: <- e, ee, payload(empty). Returns false on any failure. */
    fun readMessage2(msg: ByteArray): Boolean {
        if (msg.size != 48) return false
        val remoteEphemeral = msg.copyOfRange(0, 32)
        val ct = msg.copyOfRange(32, 48)
        state.mixHash(remoteEphemeral)
        state.mixKey(X25519.scalarMult(ephemeralPrivate, remoteEphemeral))
        val pt = state.decryptAndHash(ct) ?: return false
        if (pt.isNotEmpty()) return false
        complete = true
        return true
    }
}

/** NK responder. Holds the static key pair whose public half the client knows. */
class NoiseServerHandshake(
    private val staticPrivate: ByteArray,
    private val ephemeralPrivate: ByteArray = X25519.generatePrivateKey(),
) : NoiseHandshake() {

    private val staticPublic: ByteArray = X25519.publicKey(staticPrivate)
    private val ephemeralPublic: ByteArray = X25519.publicKey(ephemeralPrivate)

    init {
        state.mixHash(DNSTT_PROLOGUE)
        state.mixHash(staticPublic)
    }

    /** Message 1 from the initiator. Returns false on any failure. */
    fun readMessage1(msg: ByteArray): Boolean {
        if (msg.size != 48) return false
        val remoteEphemeral = msg.copyOfRange(0, 32)
        val ct = msg.copyOfRange(32, 48)
        state.mixHash(remoteEphemeral)
        state.mixKey(X25519.scalarMult(staticPrivate, remoteEphemeral))
        val pt = state.decryptAndHash(ct) ?: return false
        if (pt.isNotEmpty()) return false
        remoteEphemeralPub = remoteEphemeral
        return true
    }

    private var remoteEphemeralPub: ByteArray? = null

    /** Message 2: -> e, ee, payload(empty). Exactly 48 bytes. */
    fun writeMessage2(): ByteArray {
        val remote = checkNotNull(remoteEphemeralPub) { "message 1 not read" }
        state.mixHash(ephemeralPublic)
        state.mixKey(X25519.scalarMult(ephemeralPrivate, remote))
        val ct = state.encryptAndHash(ByteArray(0))
        complete = true
        return ephemeralPublic + ct
    }
}

/**
 * Encrypted transport over a [BytePipe] once the handshake completes.
 * Wire framing for both handshake and transport messages:
 * [uint16 BE length][ciphertext]. Plaintext is chunked at 4096 bytes.
 */
class NoiseChannel(
    private val pipe: BytePipe,
    private val sendKey: ByteArray,
    private val receiveKey: ByteArray,
) {
    private var sendCounter: Long = 0
    private var recvCounter: Long = 0
    private var readBuffer: ByteArray = ByteArray(0)
    private var readPos = 0
    private var failed = false
    private var eof = false

    companion object {
        const val MAX_PLAINTEXT_CHUNK = 4096
        private const val MAX_FRAME = 65535

        /** Runs the client handshake over the pipe, returns the channel. */
        fun client(pipe: BytePipe, serverPublicKey: ByteArray): NoiseChannel? {
            val hs = NoiseClientHandshake(serverPublicKey)
            val msg1 = hs.writeMessage1()
            if (!writeFramed(pipe, msg1)) return null
            val msg2 = readFramed(pipe) ?: return null
            if (!hs.readMessage2(msg2)) return null
            val (k1, k2) = hs.split()
            return NoiseChannel(pipe, sendKey = k1, receiveKey = k2)
        }

        /** Runs the server handshake over the pipe, returns the channel. */
        fun server(pipe: BytePipe, staticPrivateKey: ByteArray): NoiseChannel? {
            val hs = NoiseServerHandshake(staticPrivateKey)
            val msg1 = readFramed(pipe) ?: return null
            if (!hs.readMessage1(msg1)) return null
            val msg2 = hs.writeMessage2()
            if (!writeFramed(pipe, msg2)) return null
            val (k1, k2) = hs.split()
            return NoiseChannel(pipe, sendKey = k2, receiveKey = k1)
        }

        internal fun writeFramed(pipe: BytePipe, msg: ByteArray): Boolean {
            if (msg.size > MAX_FRAME) return false
            val header = byteArrayOf((msg.size ushr 8).toByte(), msg.size.toByte())
            return try {
                pipe.write(header, 0, 2)
                pipe.write(msg, 0, msg.size)
                true
            } catch (e: Exception) {
                false
            }
        }

        internal fun readFramed(pipe: BytePipe): ByteArray? {
            val header = readExact(pipe, 2) ?: return null
            val len = ((header[0].toInt() and 0xFF) shl 8) or (header[1].toInt() and 0xFF)
            if (len == 0) return ByteArray(0)
            return readExact(pipe, len)
        }

        private fun readExact(pipe: BytePipe, n: Int): ByteArray? {
            val out = ByteArray(n)
            var got = 0
            while (got < n) {
                val r = pipe.read(out, got, n - got)
                if (r < 0) return null
                got += r
            }
            return out
        }
    }

    /** Encrypts and writes data, chunked into <=4096-byte plaintext frames. */
    fun write(data: ByteArray, off: Int = 0, len: Int = data.size) {
        check(!failed) { "noise channel failed" }
        var pos = off
        var remaining = len
        while (remaining > 0) {
            val chunkLen = minOf(remaining, MAX_PLAINTEXT_CHUNK)
            val chunk = data.copyOfRange(pos, pos + chunkLen)
            val ct = NoiseCrypto.aeadEncrypt(sendKey, sendCounter++, ByteArray(0), chunk)
            if (!writeFramed(pipe, ct)) {
                failed = true
                throw IllegalStateException("noise channel write failed")
            }
            pos += chunkLen
            remaining -= chunkLen
        }
    }

    /**
     * Stream-style read: returns bytes copied into [buf], or -1 on EOF or
     * authentication failure. Frames are decrypted whole into an internal
     * buffer and drained across calls.
     */
    fun read(buf: ByteArray, off: Int, len: Int): Int {
        if (failed) return -1
        if (readPos >= readBuffer.size) {
            if (eof) return -1
            val frame = readFramed(pipe) ?: run { eof = true; return -1 }
            val pt = NoiseCrypto.aeadDecrypt(receiveKey, recvCounter++, ByteArray(0), frame)
            if (pt == null) {
                failed = true
                return -1
            }
            readBuffer = pt
            readPos = 0
            if (pt.isEmpty()) return read(buf, off, len) // empty frame: fetch next
        }
        val n = minOf(len, readBuffer.size - readPos)
        System.arraycopy(readBuffer, readPos, buf, off, n)
        readPos += n
        return n
    }

    fun close() {
        try { pipe.close() } catch (e: Exception) { /* ignore */ }
    }
}
