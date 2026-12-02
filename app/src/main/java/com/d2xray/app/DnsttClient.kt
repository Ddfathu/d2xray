package com.d2xray.app

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocketFactory

/**
 * DNSTT client assembly (Stage E):
 *
 *   DuplexStream (smux stream)
 *     <- smux v2 (SmuxSession)
 *     <- Noise NK channel (NoiseChannel) — only when a server public key is
 *        configured; the target fork's config carries no pubkey, so the
 *        keyless mode (KCP straight to smux) is the default until Stage F
 *        interop resolves how the fork keys its sessions.
 *     <- KCP stream (KcpStreamPipe)
 *     <- turbotunnel packets over DNS (DnsttTunnelConn)
 *     <- DNS message transport: UDP / DNS-over-TCP / DoT / DoH
 *
 * Profile fields (see dnstt-build-log.md, schema pinned 2026-12-01):
 * domain, endpoint (resolver host:port, default 8.8.8.8:53), transport
 * ("udp"|"tcp"|"tls"|"http"), qtype (TXT, or SPF = type 99 with the TXT
 * wire codec). The profile's VLESS port is unrelated to the endpoint port.
 */

// ---------------------------------------------------------------------------
// DNS message transports: one whole DNS message per send/receive.
// ---------------------------------------------------------------------------

interface DnsttDnsTransport {
    fun sendMessage(msg: ByteArray)
    /** Blocks until a response message arrives; null = transport dead. */
    fun receiveMessage(): ByteArray?
    fun close()
}

/** Plain UDP DNS to a resolver endpoint (the phone path). */
class UdpDnsTransport(host: String, port: Int) : DnsttDnsTransport {
    private val socket = DatagramSocket().also {
        // Android's default UDP receive buffer is small; under a burst of
        // DNS responses the kernel silently drops datagrams, and every
        // drop costs a KCP retransmit round-trip. Ask for 1 MB both ways.
        try { it.receiveBufferSize = 1024 * 1024 } catch (e: Exception) { /* best effort */ }
        try { it.sendBufferSize = 1024 * 1024 } catch (e: Exception) { /* best effort */ }
    }
    private val remote = InetSocketAddress(host, port)
    @Volatile private var closed = false

    override fun sendMessage(msg: ByteArray) {
        if (closed) return
        socket.send(DatagramPacket(msg, msg.size, remote))
    }

    override fun receiveMessage(): ByteArray? {
        val buf = ByteArray(65535)
        val packet = DatagramPacket(buf, buf.size)
        return try {
            socket.receive(packet)
            buf.copyOf(packet.length)
        } catch (e: Exception) {
            null
        }
    }

    override fun close() {
        closed = true
        try { socket.close() } catch (e: Exception) { /* ignore */ }
    }
}

/** DNS-over-TCP framing ([uint16 BE len][message]); tls=true gives DoT. */
class TcpDnsTransport(host: String, private val port: Int, private val tls: Boolean) : DnsttDnsTransport {
    private val hostName: String = host
    private var socket: Socket? = null
    private val writeLock = Object()
    @Volatile private var closed = false

    private fun ensureSocket(): Socket? {
        socket?.let { if (it.isConnected && !it.isClosed) return it }
        return try {
            val s = if (tls) {
                SSLSocketFactory.getDefault().createSocket(hostName, port)
            } else {
                Socket(hostName, port)
            }
            s.tcpNoDelay = true
            socket = s
            s
        } catch (e: Exception) {
            null
        }
    }

    override fun sendMessage(msg: ByteArray) {
        synchronized(writeLock) {
            val s = ensureSocket() ?: return
            try {
                val out = s.getOutputStream()
                out.write((msg.size ushr 8) and 0xFF)
                out.write(msg.size and 0xFF)
                out.write(msg)
                out.flush()
            } catch (e: Exception) {
                try { s.close() } catch (ignored: Exception) { /* ignore */ }
                socket = null
            }
        }
    }

    override fun receiveMessage(): ByteArray? {
        val s = ensureSocket() ?: return null
        return try {
            val input = s.getInputStream()
            val lenBuf = ByteArray(2)
            if (!readFully(input, lenBuf)) return null
            val len = ((lenBuf[0].toInt() and 0xFF) shl 8) or (lenBuf[1].toInt() and 0xFF)
            val body = ByteArray(len)
            if (len > 0 && !readFully(input, body)) return null
            body
        } catch (e: Exception) {
            null
        }
    }

    private fun readFully(input: java.io.InputStream, buf: ByteArray): Boolean {
        var got = 0
        while (got < buf.size) {
            val r = input.read(buf, got, buf.size - got)
            if (r < 0) return false
            got += r
        }
        return true
    }

    override fun close() {
        closed = true
        try { socket?.close() } catch (e: Exception) { /* ignore */ }
    }
}

/**
 * DoH (RFC 8484): POST application/dns-message. Sends are queued; each
 * receive performs the POST for the oldest queued query and returns its
 * response body, which keeps request/response pairing exact.
 */
class DohDnsTransport(private val url: String) : DnsttDnsTransport {
    private val pending = LinkedBlockingQueue<ByteArray>()
    @Volatile private var closed = false

    override fun sendMessage(msg: ByteArray) {
        if (!closed) pending.add(msg)
    }

    override fun receiveMessage(): ByteArray? {
        while (!closed) {
            val query = try {
                pending.poll(200, TimeUnit.MILLISECONDS) ?: continue
            } catch (e: InterruptedException) {
                return null
            }
            return try {
                val conn = URL(url).openConnection() as HttpURLConnection
                conn.requestMethod = "POST"
                conn.setRequestProperty("Content-Type", "application/dns-message")
                conn.setRequestProperty("Accept", "application/dns-message")
                conn.connectTimeout = 10_000
                conn.readTimeout = 30_000
                conn.doOutput = true
                conn.outputStream.use { it.write(query) }
                if (conn.responseCode != 200) {
                    ByteArray(0)
                } else {
                    conn.inputStream.use { it.readBytes() }
                }
            } catch (e: Exception) {
                ByteArray(0) // transient failure: engine drops it, KCP retries
            }
        }
        return null
    }

    override fun close() {
        closed = true
    }
}

// ---------------------------------------------------------------------------
// Turbotunnel-over-DNS packet connection (client side).
// ---------------------------------------------------------------------------

/**
 * Carries KCP datagrams as DNS queries to the resolver endpoint and returns
 * downstream datagrams from the responses. One upstream query carries one
 * blob ([ClientID][padding segment][at most one packet]).
 *
 * Pacing mirrors the fork core's own client, measured on the wire
 * (fork-capture/): strictly ONE query in flight, refilled synchronously
 * from the receiver path the moment a response is processed — a queued
 * packet goes next, or a poll if the response carried data. There is no
 * timer in the hot loop; the poll thread is only a watchdog for lost
 * responses and the idle poller (500 ms -> 10 s backoff while nothing
 * flows). d2xray's earlier timer-paced polling (even with a 150 ms hot
 * cap) collapsed to a handful of responses per second whenever its poll
 * chain broke, which was the main speed/stability gap vs DeemXray.
 */
class DnsttTunnelConn(
    private val transport: DnsttDnsTransport,
    val domain: String,
    val qtype: Int = DnsCodec.TYPE_TXT,
) {
    val clientId: ByteArray = ByteArray(8).also { SecureRandom().nextBytes(it) }

    private val downstream = LinkedBlockingQueue<ByteArray>()
    private val outstandingIds = ConcurrentHashMap.newKeySet<Int>()
    private val idCounter = AtomicInteger(SecureRandom().nextInt(65536))
    val queriesSent = AtomicInteger(0)
    val responsesSeen = AtomicInteger(0)
    val downstreamPackets = AtomicInteger(0)
    @Volatile private var closed = false
    @Volatile private var lastSendMs: Long = 0
    @Volatile private var lastDataMs: Long = 0
    @Volatile private var backoffMs: Long = INITIAL_BACKOFF_MS

    // Serial pump state: at most one DNS query is ever in flight.
    private val pendingPackets = LinkedBlockingQueue<ByteArray>()
    private val pumpLock = Object()
    @Volatile private var queryInFlight = false
    @Volatile private var inFlightSinceMs: Long = 0
    @Volatile private var inFlightId: Int = -1

    private var receiverThread: Thread? = null
    private var pollThread: Thread? = null

    companion object {
        const val INITIAL_BACKOFF_MS = 500L
        const val MAX_BACKOFF_MS = 10_000L
        const val HOT_WINDOW_MS = 3_000L
        /** A hot session treats a response missing this long as lost. */
        const val HOT_RESPONSE_TIMEOUT_MS = 1_000L
        const val TYPE_SPF = 99
    }

    fun start() {
        receiverThread = Thread({ receiverLoop() }, "dnstt-dns-recv").apply { isDaemon = true; start() }
        pollThread = Thread({ pollLoop() }, "dnstt-dns-poll").apply { isDaemon = true; start() }
    }

    /** Queues one KCP datagram for the next upstream query. */
    fun sendDatagram(packet: ByteArray) {
        if (closed) return
        pendingPackets.add(packet)
        trySendNext(allowPoll = false)
    }

    /**
     * The serial pump: sends the next query iff none is in flight. Queued
     * packets go first; a poll (null packet) is sent only when [allowPoll]
     * (receiver refill after a data-bearing response, or the watchdog).
     */
    private fun trySendNext(allowPoll: Boolean) {
        synchronized(pumpLock) {
            if (closed || queryInFlight) return
            val pkt = pendingPackets.poll()
            if (pkt == null && !allowPoll) return
            sendQueryRaw(pkt)
        }
    }

    /** Next downstream datagram, blocking; null when closed. */
    fun receiveDatagram(): ByteArray? {
        while (!closed) {
            try {
                val pkt = downstream.poll(200, TimeUnit.MILLISECONDS)
                if (pkt != null) return pkt
            } catch (e: InterruptedException) {
                return null
            }
        }
        return null
    }

    /** Sends one query NOW and marks it in flight. Caller holds pumpLock. */
    private fun sendQueryRaw(packet: ByteArray?) {
        val blob = TurboTunnelBlob.build(clientId, packet)
        val labels = DnsCodec.queryName(domain, blob)
        val id = idCounter.incrementAndGet() and 0xFFFF
        val msg = DnsCodec.buildQuery(id, labels, qtype)
        outstandingIds.add(id)
        lastSendMs = System.currentTimeMillis()
        inFlightSinceMs = lastSendMs
        inFlightId = id
        queryInFlight = true
        queriesSent.incrementAndGet()
        try {
            transport.sendMessage(msg)
        } catch (e: Exception) {
            outstandingIds.remove(id)
            queryInFlight = false
        }
    }

    private fun receiverLoop() {
        while (!closed) {
            val msg = try {
                transport.receiveMessage()
            } catch (e: Exception) {
                null
            } ?: break
            if (msg.isEmpty()) continue
            val parsed = try {
                DnsCodec.parseMessage(msg)
            } catch (e: Exception) {
                continue
            }
            if (!parsed.isResponse) continue
            if (!outstandingIds.remove(parsed.id)) continue
            responsesSeen.incrementAndGet()
            var gotData = false
            for (rr in parsed.answers) {
                if (rr.type != qtype && rr.type != DnsCodec.TYPE_TXT) continue
                val payload = try {
                    DnsCodec.decodeRDataTXT(rr.rdata)
                } catch (e: Exception) {
                    continue
                }
                val packets = try {
                    DnsCodec.unpackDownstream(payload)
                } catch (e: Exception) {
                    continue
                }
                for (pkt in packets) {
                    downstream.add(pkt)
                    downstreamPackets.incrementAndGet()
                    gotData = true
                }
            }
            if (gotData) {
                backoffMs = INITIAL_BACKOFF_MS
                lastDataMs = System.currentTimeMillis()
            }
            // Response-driven refill (the fork client's model): the query
            // slot frees the instant a response is processed, and the next
            // query leaves synchronously from here — a queued packet first,
            // or a poll when this response carried data (the server can
            // only push downstream in response to a query, and a data-
            // bearing response means it likely has more). An empty response
            // with nothing queued hands pacing back to the watchdog/idle
            // poller instead of spinning at RTT speed.
            synchronized(pumpLock) {
                if (parsed.id == inFlightId) queryInFlight = false
            }
            if (!closed && (gotData || !pendingPackets.isEmpty())) {
                try {
                    trySendNext(allowPoll = gotData)
                } catch (e: Exception) { /* transport hiccup: watchdog covers it */ }
            }
        }
    }

    /**
     * Watchdog + idle poller. While data flows, the receiver path drives
     * the pump and this thread stays out of the way. It steps in only when
     * (a) the in-flight query's response is overdue — hot sessions give it
     * [HOT_RESPONSE_TIMEOUT_MS], idle ones the current backoff — in which
     * case the lost query is abandoned and the pump refilled, or (b) the
     * session is fully idle and the next backoff-spaced poll is due.
     */
    private fun pollLoop() {
        while (!closed) {
            try {
                Thread.sleep(50)
            } catch (e: InterruptedException) {
                return
            }
            if (closed) break
            val now = System.currentTimeMillis()
            val hot = now - lastDataMs < HOT_WINDOW_MS
            if (queryInFlight) {
                val timeout = if (hot) HOT_RESPONSE_TIMEOUT_MS else backoffMs
                if (now - inFlightSinceMs >= timeout) {
                    synchronized(pumpLock) {
                        outstandingIds.remove(inFlightId)
                        queryInFlight = false
                    }
                    trySendNext(allowPoll = true)
                }
                continue
            }
            if (!pendingPackets.isEmpty()) {
                trySendNext(allowPoll = false)
                continue
            }
            if (now - lastSendMs >= backoffMs) {
                trySendNext(allowPoll = true)
                backoffMs = minOf(backoffMs * 2, MAX_BACKOFF_MS)
            }
        }
    }

    fun statsLine(): String =
        "query=${queriesSent.get()} respons=${responsesSeen.get()} paket-turun=${downstreamPackets.get()}"

    fun close() {
        closed = true
        try { transport.close() } catch (e: Exception) { /* ignore */ }
    }
}

// ---------------------------------------------------------------------------
// KCP as a blocking byte pipe.
// ---------------------------------------------------------------------------

/**
 * BytePipe over one KCP endpoint. All KCP access is serialized on one lock
 * (KCP is not thread-safe); the owner drives [updateTick] from a timer
 * thread and feeds inbound datagrams via [input].
 */
class KcpStreamPipe(
    conv: Int,
    mtu: Int,
    private val sink: (ByteArray) -> Unit,
) : BytePipe {
    private val kcpLock = Object()
    private val kcp = Kcp(conv, mtu) { pkt -> sink(pkt) }.also {
        // Matches the fork core's own default: its kcpWindow() returns 512
        // unless SLOWDNS_KCP_WINDOW overrides it (valid range 128..512) —
        // proven by disassembling the fork binary from the DeemXray APK.
        // Stock dnstt's 64/64 caps in-flight data hard on a high-RTT path:
        // with ~105-byte upstream segments, window 512 ≈ 53 KB in flight.
        it.setWindowSize(512, 512)
    }
    @Volatile private var closed = false

    private var staging: ByteArray = ByteArray(0)
    private var stagingPos = 0
    private val readNotify = Object()

    fun input(datagram: ByteArray) {
        synchronized(kcpLock) { kcp.input(datagram) }
        synchronized(readNotify) { readNotify.notifyAll() }
    }

    fun updateTick(nowMs: Int) {
        if (closed) return
        synchronized(kcpLock) { kcp.update(nowMs) }
    }

    override fun write(buf: ByteArray, off: Int, len: Int) {
        var pos = off
        var remaining = len
        while (remaining > 0) {
            // Keep each send() far below the 255-segment limit.
            val chunk = minOf(remaining, 8192)
            val piece = if (pos == 0 && chunk == buf.size) buf else buf.copyOfRange(pos, pos + chunk)
            val rc = synchronized(kcpLock) { kcp.send(piece) }
            if (rc < 0) throw IllegalStateException("kcp send failed: $rc")
            pos += chunk
            remaining -= chunk
        }
        // Flush promptly instead of waiting for the next update tick.
        synchronized(kcpLock) { kcp.update(System.currentTimeMillis().toInt()) }
    }

    override fun read(buf: ByteArray, off: Int, len: Int): Int {
        synchronized(readNotify) {
            while (true) {
                if (stagingPos < staging.size) {
                    val n = minOf(len, staging.size - stagingPos)
                    System.arraycopy(staging, stagingPos, buf, off, n)
                    stagingPos += n
                    return n
                }
                val tmp = ByteArray(65536)
                val n = synchronized(kcpLock) { kcp.receive(tmp) }
                if (n > 0) {
                    staging = tmp.copyOf(n)
                    stagingPos = 0
                    continue
                }
                if (closed) return -1
                try {
                    readNotify.wait(100)
                } catch (e: InterruptedException) {
                    return -1
                }
            }
        }
    }

    override fun close() {
        closed = true
        synchronized(readNotify) { readNotify.notifyAll() }
    }
}

/** Adapts a NoiseChannel to the BytePipe shape smux consumes. */
class NoiseBytePipe(private val channel: NoiseChannel) : BytePipe {
    override fun read(buf: ByteArray, off: Int, len: Int): Int = channel.read(buf, off, len)
    override fun write(buf: ByteArray, off: Int, len: Int) = channel.write(buf, off, len)
    override fun close() = channel.close()
}

// ---------------------------------------------------------------------------
// The assembled client.
// ---------------------------------------------------------------------------

class DnsttClient(
    val domain: String,
    val endpoint: String = DEFAULT_ENDPOINT,
    val transportKind: String = "udp",
    val qtype: Int = DnsCodec.TYPE_TXT,
    val serverPublicKey: ByteArray? = null,
    private val transportOverride: DnsttDnsTransport? = null,
    private val log: (String) -> Unit = {},
) {
    companion object {
        const val DEFAULT_ENDPOINT = "8.8.8.8:53"
    }

    private var tunnel: DnsttTunnelConn? = null
    private var kcpPipe: KcpStreamPipe? = null
    private var smux: SmuxSession? = null
    private var engineThread: Thread? = null
    private var feederThread: Thread? = null
    private val streamsOpened = AtomicInteger(0)
    @Volatile private var closed = false
    @Volatile private var connected = false

    private fun buildTransport(): DnsttDnsTransport {
        transportOverride?.let { return it }
        return when (transportKind.lowercase()) {
            "udp" -> {
                val (host, port) = parseHostPort(endpoint, 53)
                UdpDnsTransport(host, port)
            }
            "tcp" -> {
                val (host, port) = parseHostPort(endpoint, 53)
                TcpDnsTransport(host, port, tls = false)
            }
            "tls" -> {
                val (host, port) = parseHostPort(endpoint, 853)
                TcpDnsTransport(host, port, tls = true)
            }
            "http" -> {
                val url = if (endpoint.startsWith("http://") || endpoint.startsWith("https://")) {
                    endpoint
                } else {
                    "https://$endpoint/dns-query"
                }
                DohDnsTransport(url)
            }
            else -> throw IllegalArgumentException("unknown dnstt transport: $transportKind")
        }
    }

    private fun parseHostPort(endpoint: String, defaultPort: Int): Pair<String, Int> {
        val idx = endpoint.lastIndexOf(':')
        return if (idx > 0 && endpoint.indexOf(':') == idx) {
            endpoint.substring(0, idx) to (endpoint.substring(idx + 1).toIntOrNull() ?: defaultPort)
        } else {
            endpoint to defaultPort
        }
    }

    /**
     * Builds the stack (DNS transport -> KCP -> optional Noise -> smux)
     * exactly once. Blocks while the Noise handshake runs (only when a
     * server public key is configured). [openStream] calls this lazily,
     * so Stage E callers that only know openStream() keep working.
     */
    @Synchronized
    fun connect() {
        check(!closed) { "dnstt client closed" }
        if (connected) return
        val qtypeName = if (qtype == DnsttTunnelConn.TYPE_SPF) "SPF" else "TXT"
        log("DNSTT: sesi mulai — domain=$domain resolver=$endpoint transport=$transportKind qtype=$qtypeName mode=${if (serverPublicKey != null) "Noise NK" else "keyless"}")
        val transport = buildTransport()
        val tn = DnsttTunnelConn(transport, domain, qtype)
        tunnel = tn
        tn.start()

        val mtu = minOf(DnsCodec.clientMtu(domain), TurboTunnelBlob.MAX_PACKET)
        val conv = SecureRandom().nextInt()
        val pipe = KcpStreamPipe(conv, mtu) { pkt -> tn.sendDatagram(pkt) }
        kcpPipe = pipe

        feederThread = Thread({
            while (!closed) {
                val pkt = tn.receiveDatagram() ?: break
                pipe.input(pkt)
            }
        }, "dnstt-kcp-feed").apply { isDaemon = true; start() }

        engineThread = Thread({
            while (!closed) {
                pipe.updateTick(System.currentTimeMillis().toInt())
                try {
                    Thread.sleep(5)
                } catch (e: InterruptedException) {
                    break
                }
            }
        }, "dnstt-kcp-update").apply { isDaemon = true; start() }

        val smuxPipe: BytePipe = if (serverPublicKey != null) {
            val channel = NoiseChannel.client(pipe, serverPublicKey)
                ?: throw IllegalStateException("dnstt noise handshake failed")
            log("DNSTT: handshake Noise NK OK")
            NoiseBytePipe(channel)
        } else {
            pipe
        }
        val session = SmuxSession(smuxPipe, client = true)
        smux = session
        // Fork-core session probe (proven against the real xray-custom core
        // on 2026-12-01; see dnstt-interop-vps-report.md): the fork's
        // acceptStreams reads ONE byte from the first smux stream and drops
        // the whole session with "invalid DNSTT probe" unless it is 0x01,
        // then echoes 0x01 back and closes the stream. Stock dnstt has no
        // such probe — without this, every VLESS stream returns 0 bytes.
        try {
            val probeStream = session.openStream()
            try {
                probeStream.send(byteArrayOf(1))
                val echoBox = arrayOfNulls<ByteArray>(1)
                val echoThread = Thread {
                    try { echoBox[0] = probeStream.receive() } catch (e: Exception) { /* timeout path below */ }
                }
                echoThread.isDaemon = true
                echoThread.start()
                echoThread.join(10_000)
                val echo = echoBox[0]
                if (echo != null && echo.isNotEmpty() && echo[0].toInt() == 1) {
                    log("DNSTT: probe sesi OK (0x01 dibalas server)")
                } else {
                    log("DNSTT: probe sesi TANPA balasan 0x01 — sesi mungkin ditolak server")
                }
            } finally {
                try { probeStream.close() } catch (e: Exception) { /* ignore */ }
            }
        } catch (e: Exception) {
            log("DNSTT: probe sesi gagal: ${e.javaClass.simpleName}: ${e.message}")
        }
        connected = true
        log("DNSTT: sesi siap (KCP mtu=$mtu, smux aktif)")
    }

    /** Opens one smux stream on the shared session (connecting lazily). */
    fun openStream(): DuplexStream {
        connect()
        val session = smux ?: throw IllegalStateException("dnstt session not connected")
        val stream = session.openStream()
        val n = streamsOpened.incrementAndGet()
        log("DNSTT: stream smux dibuka (#$n)")
        return stream
    }

    fun statsLine(): String = tunnel?.statsLine() ?: "query=0 respons=0 paket-turun=0"

    fun close() {
        if (connected || tunnel != null) {
            log("DNSTT: sesi ditutup (${statsLine()}, stream dibuka=${streamsOpened.get()})")
        }
        closed = true
        connected = false
        try { smux?.close() } catch (e: Exception) { /* ignore */ }
        try { kcpPipe?.close() } catch (e: Exception) { /* ignore */ }
        try { tunnel?.close() } catch (e: Exception) { /* ignore */ }
    }
}

/** Small helper used by tests and the fake server to build DNS responses. */
internal object DnsResponseBuilder {
    fun build(queryWire: ByteArray, qtype: Int, downstreamPayload: ByteArray): ByteArray {
        val query = DnsCodec.parseMessage(queryWire)
        val question = query.questions.firstOrNull() ?: return ByteArray(0)
        val out = ByteArrayOutputStream()
        // Header: same ID, QR+RD+RA, QD=1, AN=1.
        out.write((query.id ushr 8) and 0xFF)
        out.write(query.id and 0xFF)
        out.write(0x81)
        out.write(0x80)
        out.write(0)
        out.write(1)
        out.write(0)
        out.write(1)
        out.write(0)
        out.write(0)
        out.write(0)
        out.write(0)
        DnsCodec.writeName(out, question.name)
        out.write(0)
        out.write(qtype)
        out.write(0)
        out.write(1)
        // Answer: name pointer to the question, same type/class, TTL 60.
        out.write(0xC0)
        out.write(0x0C)
        out.write(0)
        out.write(qtype)
        out.write(0)
        out.write(1)
        out.write(0)
        out.write(0)
        out.write(0)
        out.write(60)
        val rdata = DnsCodec.encodeRDataTXT(downstreamPayload)
        out.write((rdata.size ushr 8) and 0xFF)
        out.write(rdata.size and 0xFF)
        out.write(rdata)
        return out.toByteArray()
    }
}
