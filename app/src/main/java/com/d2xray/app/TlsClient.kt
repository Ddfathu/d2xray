package com.d2xray.app

import java.nio.ByteBuffer
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLException

/**
 * Minimal TLS client layered over a [DuplexStream] via SSLEngine.
 *
 * A proxied TCP stream is raw bytes end-to-end, so an https:// ping
 * target (DarkTunnel's HTTP Ping points at https://dns.google) needs
 * real TLS on top of the tunnel stream — the same thing a browser's
 * HTTPS traffic does through the tunnel. [handshake] runs the client
 * handshake with SNI + hostname verification, [write] encrypts,
 * [read] returns the next decrypted chunk (null = EOF / closed).
 * Every operation blocks on the underlying stream; callers bound
 * them with their own timeout thread, as pingOnce does.
 */
class TlsClient(
    private val stream: DuplexStream,
    host: String,
    port: Int
) {
    private val engine = SSLContext.getInstance("TLS").run {
        init(null, null, null)
        createSSLEngine(host, port)
    }

    /** Encrypted bytes received but not yet unwrapped (write mode). */
    private var netIn = ByteBuffer.allocate(engine.session.packetBufferSize + 8192)

    /** Decrypted bytes not yet consumed (write mode). */
    private var appIn = ByteBuffer.allocate(engine.session.applicationBufferSize + 8192)

    /** Scratch buffer for one wrap (packet sized). */
    private var netOut = ByteBuffer.allocate(engine.session.packetBufferSize + 8192)

    private val empty: ByteBuffer = ByteBuffer.allocate(0)
    private var peerClosed = false

    init {
        engine.useClientMode = true
        val params = engine.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        engine.sslParameters = params
    }

    fun handshake() {
        engine.beginHandshake()
        var status = engine.handshakeStatus
        while (status != SSLEngineResult.HandshakeStatus.FINISHED &&
            status != SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING
        ) {
            status = when (status) {
                SSLEngineResult.HandshakeStatus.NEED_WRAP -> wrapOnce()
                SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> unwrapOnce(forHandshake = true)
                SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                    var task = engine.delegatedTask
                    while (task != null) {
                        task.run()
                        task = engine.delegatedTask
                    }
                    engine.handshakeStatus
                }
                else -> status
            }
        }
    }

    /** Encrypt and send [data]. */
    fun write(data: ByteArray) {
        val src = ByteBuffer.wrap(data)
        while (src.hasRemaining()) {
            netOut.clear()
            val res = engine.wrap(src, netOut)
            if (res.status == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                growNetOut()
                continue
            }
            flushNetOut()
            if (res.status == SSLEngineResult.Status.CLOSED) {
                throw SSLException("TLS ditutup oleh peer")
            }
        }
    }

    /** Next decrypted chunk, or null on EOF / close. */
    fun read(): ByteArray? {
        while (true) {
            if (appIn.position() > 0) {
                appIn.flip()
                val out = ByteArray(appIn.remaining())
                appIn.get(out)
                appIn.compact()
                return out
            }
            if (peerClosed) return null
            val status = unwrapOnce(forHandshake = false)
            if (status == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
                wrapOnce()
            }
        }
    }

    private fun wrapOnce(): SSLEngineResult.HandshakeStatus {
        while (true) {
            netOut.clear()
            val res = engine.wrap(empty, netOut)
            if (res.status == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                growNetOut()
                continue
            }
            flushNetOut()
            if (res.status == SSLEngineResult.Status.CLOSED) {
                throw SSLException("TLS ditutup saat handshake")
            }
            return res.handshakeStatus
        }
    }

    /**
     * Unwrap one record into [appIn]. Loops internally over partial
     * records (BUFFER_UNDERFLOW fetches more bytes) and output growth
     * (BUFFER_OVERFLOW enlarges [appIn]).
     */
    private fun unwrapOnce(forHandshake: Boolean): SSLEngineResult.HandshakeStatus {
        var needMore = netIn.position() == 0
        while (true) {
            if (needMore) {
                if (!fillNetIn()) {
                    peerClosed = true
                    if (forHandshake) throw SSLException("Koneksi ditutup saat handshake TLS")
                    return engine.handshakeStatus
                }
                needMore = false
            }
            netIn.flip()
            val res = try {
                engine.unwrap(netIn, appIn)
            } finally {
                netIn.compact()
            }
            when (res.status) {
                SSLEngineResult.Status.BUFFER_OVERFLOW -> growAppIn()
                SSLEngineResult.Status.BUFFER_UNDERFLOW -> needMore = true
                SSLEngineResult.Status.CLOSED -> {
                    peerClosed = true
                    return res.handshakeStatus
                }
                SSLEngineResult.Status.OK -> return res.handshakeStatus
            }
        }
    }

    /** Pull the next encrypted chunk from the stream. False = EOF. */
    private fun fillNetIn(): Boolean {
        val chunk = stream.receive() ?: return false
        if (netIn.remaining() < chunk.size) {
            val bigger = ByteBuffer.allocate(maxOf(netIn.capacity() * 2, netIn.position() + chunk.size))
            netIn.flip()
            bigger.put(netIn)
            netIn = bigger
        }
        netIn.put(chunk)
        return true
    }

    private fun flushNetOut() {
        netOut.flip()
        if (netOut.hasRemaining()) {
            val bytes = ByteArray(netOut.remaining())
            netOut.get(bytes)
            stream.send(bytes)
        }
    }

    private fun growAppIn() {
        val bigger = ByteBuffer.allocate(appIn.capacity() * 2)
        appIn.flip()
        bigger.put(appIn)
        appIn = bigger
    }

    private fun growNetOut() {
        netOut = ByteBuffer.allocate(netOut.capacity() * 2)
    }
}
