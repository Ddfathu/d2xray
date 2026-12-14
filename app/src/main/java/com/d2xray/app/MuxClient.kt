package com.d2xray.app

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicInteger

/**
 * Xray Mux.Cool client written from scratch to match the framing spoken by
 * Xray-core's common/mux and by the user's Cloudflare Worker script (which
 * accepts VLESS command 0x03 and VMess command 0x03 to v1.mux.cool).
 *
 * The frame codec runs over an abstract duplex byte stream ([DuplexStream]):
 *   - VLESS: one WsTransport connection; the VLESS request header is sent
 *     with command byte 0x03 (Mux) and NO target address after it; the
 *     peer's 2-byte VLESS response header is skipped once, as with plain
 *     VLESS. Construct with MuxClient(profile).
 *   - VMess: a VmessClient after its AEAD handshake with command 0x03 and
 *     no target address; the mux frames ride the decrypted VMess chunk
 *     stream (no extra prefix). Construct with MuxClient.overVmess(profile).
 *   - Trojan: a TrojanClient whose request target is v1.mux.cool:0 with
 *     command TCP — the shape Xray uses, and the one the user's Worker
 *     script routes into its mux router. Trojan has no response header,
 *     so no prefix is stripped. Construct with MuxClient.overTrojan(profile).
 *
 * Wire format (frames, identical for both carriers):
 *   - Every frame: [2B metaLen BE][meta][if option&0x01: 2B dataLen BE][data]
 *     meta = [2B sessionID BE][1B status][1B option]
 *     status: 1 New, 2 Keep, 3 End, 4 KeepAlive. option: 0x01 Data, 0x02 Error.
 *   - A New frame's meta continues with [1B network: 1 TCP / 2 UDP] and the
 *     target in port-first form: [2B port BE][1B addrType][address]
 *     (addrType 1 IPv4, 2 domain len-prefixed, 3 IPv6). No GlobalID is sent.
 *   - TCP data for an existing session: Keep frame, metaLen = 4.
 *   - UDP data (Keep): the meta MUST carry [network=2][port-first target]
 *     after the option byte — the Worker decoder reads the target from Keep
 *     metas with extra bytes, and incoming UDP data is tagged the same way.
 *
 * Usage:
 *   val mux = MuxClient(profile); mux.connect()          // VLESS carrier
 *   val mux = MuxClient.overVmess(profile); mux.connect() // VMess carrier
 *   val s = mux.openStream("example.com", 80)   // MuxStream: send/receive/close
 *   val u = mux.openUdpSession()                // sendTo / receiveFrom / close
 *   mux.close()
 *
 * A single daemon reader thread demultiplexes incoming frames into
 * per-session queues. Session IDs are allocated from 1 upward (uint16).
 */
class MuxClient private constructor(
    private val opener: () -> DuplexStream,
    private val responsePrefixBytes: Int,
    private val log: (String) -> Unit = {}
) {

    /** VLESS carrier: opens the WebSocket and sends the cmd-0x03 header. */
    constructor(profile: Profile, log: (String) -> Unit = {}) :
        this({ vlessByteStream(profile) }, 2, log)

    /** Already-connected byte stream (no response prefix). Used by tests. */
    internal constructor(stream: DuplexStream) : this({ stream }, 0, {})

    /** One UDP datagram with its source, as returned by MuxUdpSession.receiveFrom(). */
    data class UdpPacket(val host: String, val port: Int, val data: ByteArray) {
        override fun equals(other: Any?): Boolean =
            other is UdpPacket && host == other.host && port == other.port && data.contentEquals(other.data)
        override fun hashCode(): Int = 31 * (31 * host.hashCode() + port) + data.contentHashCode()
    }

    private object EofMarker

    internal inner class Session(val id: Int, val udp: Boolean) {
        val queue = LinkedBlockingQueue<Any>()
        @Volatile var ended: Boolean = false
    }

    private var stream: DuplexStream? = null
    @Volatile private var closed = false

    /**
     * Set when the reader thread dies WITHOUT the user closing the client
     * (server EOF / socket error). v0.4.25: before this flag existed, a
     * server-killed session stayed "current" in ProfileDialer — new
     * streams were written into the dead socket and their receive() then
     * blocked forever, wedging the whole tunnel until a manual reconnect
     * (proven in the VPS sustained-load test: one EOF at 17.6 s, then
     * every stream hung for the remaining 160 s).
     */
    @Volatile private var dead = false
    private var readerThread: Thread? = null

    /** True while this session can still carry new streams. */
    fun isAlive(): Boolean = !closed && !dead && stream != null

    private val sessions = ConcurrentHashMap<Int, Session>()
    private val nextSessionId = AtomicInteger(1)

    private val rxLock = Object()
    private var rxBuf = ByteArray(0)
    private var prefixStripped = false

    fun connect() {
        check(stream == null) { "MuxClient is already connected" }
        val s = opener() // performs the carrier handshake (VLESS header / VMess AEAD)
        stream = s
        closed = false
        prefixStripped = responsePrefixBytes == 0
        readerThread = Thread({ readerLoop() }, "d2xray-mux-reader").apply {
            isDaemon = true
            start()
        }
    }

    /** Opens a TCP stream to [targetHost]:[targetPort] over the mux connection. */
    fun openStream(targetHost: String, targetPort: Int): MuxStream {
        ensureConnected()
        if (dead) throw IOException("Mux session dead (server closed the connection)")
        val id = allocateSessionId()
        val session = Session(id, udp = false)
        sessions[id] = session
        sendFrame(id, STATUS_NEW, OPTION_DATA, encodeTargetMeta(NETWORK_TCP, targetHost, targetPort), ByteArray(0))
        return MuxStream(session)
    }

    /** Opens a UDP session; the wire New frame is sent lazily on the first sendTo(). */
    fun openUdpSession(): MuxUdpSession {
        ensureConnected()
        if (dead) throw IOException("Mux session dead (server closed the connection)")
        val id = allocateSessionId()
        val session = Session(id, udp = true)
        sessions[id] = session
        return MuxUdpSession(session)
    }

    fun close() {
        closed = true
        try { stream?.close() } catch (t: Throwable) { /* ignore */ }
        stream = null
        eofAllSessions()
    }

    // ------------------------------------------------------------------
    // Stream / session handles
    // ------------------------------------------------------------------

    inner class MuxStream internal constructor(private val session: Session) {
        val sessionId: Int get() = session.id
        @Volatile private var streamClosed = false

        /** Sends data on this stream, chunked to fit the 2-byte frame length. */
        fun send(data: ByteArray) {
            check(!streamClosed) { "MuxStream is closed" }
            var offset = 0
            while (offset < data.size) {
                val n = minOf(MAX_FRAME_DATA, data.size - offset)
                sendFrame(session.id, STATUS_KEEP, OPTION_DATA, ByteArray(0), data.copyOfRange(offset, offset + n))
                offset += n
            }
            if (data.isEmpty()) {
                sendFrame(session.id, STATUS_KEEP, OPTION_DATA, ByteArray(0), ByteArray(0))
            }
        }

        /** Next chunk of stream data, or null when the peer sent End / the mux closed. */
        fun receive(): ByteArray? {
            while (true) {
                val item = session.queue.take()
                when (item) {
                    EofMarker -> {
                        session.queue.offer(EofMarker) // stay at EOF for later calls
                        return null
                    }
                    is ByteArray -> return item
                    else -> { /* UDP packets never land on a TCP session */ }
                }
            }
        }

        /** Sends End for this session and releases it. */
        fun close() {
            if (streamClosed) return
            streamClosed = true
            try { sendFrame(session.id, STATUS_END, 0, ByteArray(0), null) } catch (t: Throwable) { /* ignore */ }
            sessions.remove(session.id)
            endSession(session)
        }
    }

    inner class MuxUdpSession internal constructor(private val session: Session) {
        val sessionId: Int get() = session.id
        @Volatile private var sessionClosed = false
        @Volatile private var wireOpened = false

        fun sendTo(targetHost: String, targetPort: Int, data: ByteArray) {
            check(!sessionClosed) { "MuxUdpSession is closed" }
            require(data.size <= MAX_FRAME_DATA) { "Datagram too large for one mux frame" }
            val meta = encodeTargetMeta(NETWORK_UDP, targetHost, targetPort)
            if (!wireOpened) {
                // First packet opens the session on the wire with a New frame
                // carrying this packet's real target.
                sendFrame(session.id, STATUS_NEW, OPTION_DATA, meta, data)
                wireOpened = true
            } else {
                // UDP Keep frames must repeat network + target in the meta.
                sendFrame(session.id, STATUS_KEEP, OPTION_DATA, meta, data)
            }
        }

        /** Next received datagram with its source, or null when the session ended. */
        fun receiveFrom(): UdpPacket? {
            while (true) {
                val item = session.queue.take()
                when (item) {
                    EofMarker -> {
                        session.queue.offer(EofMarker)
                        return null
                    }
                    is UdpPacket -> return item
                    else -> { /* raw bytes never land on a UDP session */ }
                }
            }
        }

        fun close() {
            if (sessionClosed) return
            sessionClosed = true
            try { sendFrame(session.id, STATUS_END, 0, ByteArray(0), null) } catch (t: Throwable) { /* ignore */ }
            sessions.remove(session.id)
            endSession(session)
        }
    }

    // ------------------------------------------------------------------
    // Reader thread / demultiplexing
    // ------------------------------------------------------------------

    private fun readerLoop() {
        try {
            while (!closed) {
                val msg = stream?.receive()
                if (msg == null) {
                    // Clean EOF: the peer (server) closed the connection.
                    // Log it — a silent break here EOFs every mux stream
                    // at once with no trace of who closed the session.
                    if (!closed) {
                        log("Mux reader berhenti: koneksi ditutup dari sisi server (EOF bersih) — semua stream mux ditutup")
                    }
                    break
                }
                synchronized(rxLock) {
                    rxBuf += msg
                    drainFrames()
                }
            }
        } catch (t: Throwable) {
            // Socket closed or reset: fall through and EOF every session.
            if (!closed) {
                log("Mux reader berhenti: ${t.javaClass.simpleName}: ${t.message}")
            }
        } finally {
            if (!closed) {
                // Server-side death: mark it and close the transport so
                // pending/future sends fail fast instead of writing into
                // a void socket while their receive() blocks forever.
                dead = true
                try { stream?.close() } catch (t: Throwable) { /* ignore */ }
            }
            eofAllSessions()
        }
    }

    /** Parses and dispatches every complete frame currently in rxBuf. Caller holds rxLock. */
    private fun drainFrames() {
        if (!prefixStripped) {
            if (rxBuf.size < responsePrefixBytes) return
            rxBuf = rxBuf.copyOfRange(responsePrefixBytes, rxBuf.size)
            prefixStripped = true
        }
        while (true) {
            if (rxBuf.size < 2) return
            val metaLen = u16(rxBuf, 0)
            if (metaLen < 4) { // corrupt stream; drop everything
                rxBuf = ByteArray(0)
                return
            }
            if (rxBuf.size < 2 + metaLen) return
            val meta = rxBuf.copyOfRange(2, 2 + metaLen)
            val option = meta[3].toInt() and 0xFF
            var offset = 2 + metaLen
            var data = ByteArray(0)
            if (option and OPTION_DATA != 0) {
                if (rxBuf.size < offset + 2) return
                val dataLen = u16(rxBuf, offset)
                offset += 2
                if (rxBuf.size < offset + dataLen) return
                data = rxBuf.copyOfRange(offset, offset + dataLen)
                offset += dataLen
            }
            rxBuf = rxBuf.copyOfRange(offset, rxBuf.size)
            dispatch(meta, data)
        }
    }

    private fun dispatch(meta: ByteArray, data: ByteArray) {
        val sid = u16(meta, 0)
        val status = meta[2].toInt() and 0xFF
        val option = meta[3].toInt() and 0xFF
        if (status == STATUS_KEEPALIVE) return
        if (option and OPTION_ERROR != 0) {
            sessions[sid]?.let { endSession(it) }
            return
        }
        when (status) {
            STATUS_NEW -> {
                // Server-initiated session (not expected from our peers, but
                // register it so its data is not lost).
                val isUdp = meta.size > 4 && (meta[4].toInt() and 0xFF) == NETWORK_UDP
                val session = sessions.getOrPut(sid) { Session(sid, isUdp) }
                if (data.isNotEmpty()) enqueueData(session, meta, data)
            }
            STATUS_KEEP -> {
                val session = sessions[sid] ?: return
                if (data.isNotEmpty()) enqueueData(session, meta, data)
            }
            STATUS_END -> {
                sessions[sid]?.let { endSession(it) }
            }
        }
    }

    private fun enqueueData(session: Session, meta: ByteArray, data: ByteArray) {
        if (session.udp) {
            var srcHost = ""
            var srcPort = 0
            if (meta.size > 4) {
                val target = parseTargetMeta(meta, 4)
                if (target != null) {
                    srcHost = target.first
                    srcPort = target.second
                }
            }
            session.queue.offer(UdpPacket(srcHost, srcPort, data))
        } else {
            session.queue.offer(data)
        }
    }

    private fun endSession(session: Session) {
        if (!session.ended) {
            session.ended = true
            session.queue.offer(EofMarker)
        }
    }

    private fun eofAllSessions() {
        for (session in sessions.values) endSession(session)
    }

    // ------------------------------------------------------------------
    // Frame encoding
    // ------------------------------------------------------------------

    private fun sendFrame(sid: Int, status: Int, option: Int, metaExtra: ByteArray, data: ByteArray?) {
        if (dead) throw IOException("Mux session dead (server closed the connection)")
        val s = stream ?: throw IllegalStateException("MuxClient is not connected")
        val metaLen = 4 + metaExtra.size
        val out = ByteArrayOutputStream()
        out.write((metaLen ushr 8) and 0xFF)
        out.write(metaLen and 0xFF)
        out.write((sid ushr 8) and 0xFF)
        out.write(sid and 0xFF)
        out.write(status)
        out.write(option)
        out.write(metaExtra)
        if (option and OPTION_DATA != 0) {
            val d = data ?: ByteArray(0)
            out.write((d.size ushr 8) and 0xFF)
            out.write(d.size and 0xFF)
            out.write(d)
        }
        s.send(out.toByteArray())
    }

    /** [network][2B port BE][1B addrType][address] — the mux port-first target block. */
    private fun encodeTargetMeta(network: Int, host: String, port: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(network)
        out.write((port ushr 8) and 0xFF)
        out.write(port and 0xFF)
        when {
            AddrCodec.isIpv4Literal(host) -> { out.write(1); out.write(AddrCodec.ipv4Bytes(host)) }
            AddrCodec.isIpv6Literal(host) -> { out.write(3); out.write(AddrCodec.ipv6Bytes(host)) }
            else -> {
                val b = host.toByteArray(Charsets.UTF_8)
                require(b.size <= 255) { "Domain too long" }
                out.write(2); out.write(b.size); out.write(b)
            }
        }
        return out.toByteArray()
    }

    /** Parses [network][port-first target] starting at [start] in a frame meta. Returns (host, port). */
    private fun parseTargetMeta(meta: ByteArray, start: Int): Pair<String, Int>? {
        if (meta.size < start + 4) return null
        val port = u16(meta, start + 1)
        return when (meta[start + 3].toInt() and 0xFF) {
            1 -> {
                if (meta.size < start + 8) return null
                val host = (0..3).joinToString(".") { (meta[start + 4 + it].toInt() and 0xFF).toString() }
                host to port
            }
            2 -> {
                if (meta.size < start + 5) return null
                val len = meta[start + 4].toInt() and 0xFF
                if (meta.size < start + 5 + len) return null
                String(meta, start + 5, len, Charsets.UTF_8) to port
            }
            3 -> {
                if (meta.size < start + 20) return null
                InetAddress.getByAddress(meta.copyOfRange(start + 4, start + 20)).hostAddress to port
            }
            else -> null
        }
    }

    private fun u16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun allocateSessionId(): Int {
        while (true) {
            val id = nextSessionId.getAndUpdate { if (it >= 0xFFFF) 1 else it + 1 }
            if (id != 0 && !sessions.containsKey(id)) return id
        }
    }

    private fun ensureConnected() {
        if (stream == null) connect()
    }

    companion object {
        private const val STATUS_NEW = 1
        private const val STATUS_KEEP = 2
        private const val STATUS_END = 3
        private const val STATUS_KEEPALIVE = 4
        private const val OPTION_DATA = 0x01
        private const val OPTION_ERROR = 0x02
        private const val NETWORK_TCP = 1
        private const val NETWORK_UDP = 2
        private const val MAX_FRAME_DATA = 16 * 1024

        /**
         * VMess carrier: performs the VMess AEAD handshake with command
         * 0x03 (no target address) and returns the decrypted chunk stream
         * as the mux byte stream. The VMess response header is consumed
         * inside VmessClient, so no prefix is stripped by the mux layer.
         */
        /**
         * Trojan carrier: opens the WebSocket and sends a Trojan request
         * header (command TCP) whose target is v1.mux.cool:0; the mux
         * frames follow on the same stream. No response prefix.
         */
        fun overTrojan(profile: Profile, log: (String) -> Unit = {}): MuxClient =
            MuxClient({
                val client = TrojanClient(profile)
                client.openTcp("v1.mux.cool", 0)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }, 0, log)

        fun overVmess(profile: Profile, log: (String) -> Unit = {}): MuxClient =
            MuxClient({
                val client = VmessClient(profile)
                client.openMux()
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }, 0, log)

        /** VLESS carrier: WS connect + the cmd-0x03 request header. */
        private fun vlessByteStream(profile: Profile): DuplexStream {
            if (profile.network != "ws") {
                throw IllegalArgumentException("d2xray supports WebSocket transport only, profile uses '${profile.network}'")
            }
            if (profile.security == "reality") {
                throw IllegalArgumentException("REALITY is not supported by the from-scratch client")
            }
            val transport = WsTransport(
                host = profile.address,
                port = profile.port,
                useTls = profile.security == "tls",
                path = profile.path.ifBlank { "/" },
                hostHeader = profile.host,
                sni = profile.sni,
                connectTimeoutMs = WsTransport.FRONT_CONNECT_TIMEOUT_MS
            )
            transport.connect()
            // VLESS header with command 0x03 (Mux) and no target after it.
            val header = ByteArrayOutputStream()
            header.write(0) // version
            header.write(VlessClient.uuidToBytes(profile.credential))
            header.write(0) // addon length
            header.write(0x03) // command: Mux
            transport.send(header.toByteArray())
            return object : DuplexStream {
                override fun send(data: ByteArray) = transport.send(data)
                override fun receive(): ByteArray? = transport.receive()
                override fun close() = transport.close()
            }
        }
    }
}
