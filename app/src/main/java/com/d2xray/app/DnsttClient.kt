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
 * Pacing (v0.4.35, round-2 fix): the fork client never gates upstream
 * data on responses — stock dnstt's sender emits queued packets as KCP
 * produces them and polls on a 500 ms timer; downstream pull is
 * response-driven. v0.4.34's pipelining pump instead put ALL queries
 * (data included) behind an adaptive in-flight window that started at 1
 * and only grew on data-bearing responses, freeing a slot after a 3 s
 * timeout. On a path where no response ever counted (user log
 * 2026-12-10 20:28, operator resolver, SPF — the same SPF DeemXray runs
 * smoothly on the same account) that starved the session to exactly
 * 1 query / 3 s: 8 queries, 0 responses in 23 s, 52 smux streams opened
 * into a dead pipe. Reproduced in the sim rig: silence + 20 queued
 * packets = 3 queries in 6.5 s.
 *
 * So now: (1) queued data packets are sent immediately, never window-
 * gated (flood cap only); (2) polls fill an adaptive window (initial 4,
 * +1 per data-bearing response to [MAX_IN_FLIGHT], decay on empty,
 * halve on overdue) refilled from the receiver path — the v0.4.34
 * pipelining win at high RTT is kept; (3) slot timeout adapts to
 * measured RTT (1 s before any sample, not 3 s); (4) while no response
 * has EVER arrived, polls keep a 500 ms watchdog cadence instead of
 * backing off to 10 s; (5) DNS IDs are random per query like the fork
 * (ours were sequential +1), and a content-valid response (question or
 * answer name under the tunnel domain) is accepted even if its ID does
 * not match any query we sent — stock dnstt ignores response IDs
 * entirely, so a resolver/proxy that rewrites IDs kills only us. Every
 * datagram is counted (raw / parse-error / rcode / unknown-ID /
 * truncated) and a "DNSTT stat:" line is logged every 10 s, so one
 * on-device log distinguishes silence vs error rcodes vs ID rewriting.
 */
class DnsttTunnelConn(
    private val transport: DnsttDnsTransport,
    val domain: String,
    val qtype: Int = DnsCodec.TYPE_TXT,
    private val log: (String) -> Unit = {},
) {
    val clientId: ByteArray = ByteArray(8).also { SecureRandom().nextBytes(it) }
    private val random = SecureRandom()

    private val downstream = LinkedBlockingQueue<ByteArray>()
    val queriesSent = AtomicInteger(0)
    val dataQueries = AtomicInteger(0)
    val pollQueries = AtomicInteger(0)
    val responsesSeen = AtomicInteger(0)
    val downstreamPackets = AtomicInteger(0)
    val rawDatagrams = AtomicInteger(0)
    val parseErrors = AtomicInteger(0)
    val nonResponses = AtomicInteger(0)
    val unknownIdResponses = AtomicInteger(0)
    val idMismatchAccepted = AtomicInteger(0)
    val emptyResponses = AtomicInteger(0)
    val truncatedResponses = AtomicInteger(0)
    val queryTimeouts = AtomicInteger(0)
    val droppedPending = AtomicInteger(0)
    private val rcodeCounts = ConcurrentHashMap<Int, AtomicInteger>()
    @Volatile private var closed = false
    private val startMs = System.currentTimeMillis()
    @Volatile private var lastSendMs: Long = 0
    @Volatile private var lastDataMs: Long = 0
    @Volatile private var lastResponseMs: Long = 0
    /** queriesSent snapshot at the last counted response (death check). */
    @Volatile private var queriesAtLastResponse: Int = 0
    /** dataQueries snapshot at the last downstream DATA packet
     *  (v0.4.41): empty/error DNS responses must not reset the
     *  direct-airplane failure evidence — only real data does. */
    @Volatile private var dataQueriesAtLastData: Int = 0
    // Token-bucket pacing (v0.4.36): sustained query-rate ceiling.
    // Guarded by pumpLock; refilled lazily inside pump().
    private var rateTokens: Double = RATE_BURST.toDouble()
    private var rateLastRefillMs: Long = startMs
    @Volatile private var backoffMs: Long = INITIAL_BACKOFF_MS
    @Volatile private var srttMs: Long = 0
    @Volatile private var lastRttMs: Long = -1
    private var lastStatLogMs: Long = startMs
    private var firstResponseLogged = false
    private var firstUnknownLogged = false
    private var firstParseErrorLogged = false
    private val loggedRcodes = ConcurrentHashMap.newKeySet<Int>()

    // Pump state. Data packets are never window-gated; polls fill [window].
    private val pendingPackets = LinkedBlockingQueue<ByteArray>()
    private val pumpLock = Object()
    /** id -> send time for queries occupying a slot. Guarded by pumpLock. */
    private val inFlight = HashMap<Int, Long>()
    /** IDs whose late response must still be accepted (timed out of the
     *  window but not forgotten). Guarded by pumpLock. */
    private val knownIds = LinkedHashMap<Int, Long>()
    /** Adaptive poll window (slow-start / AIMD). Guarded by pumpLock. */
    private var window = INITIAL_WINDOW
    private var emptyStreak = 0
    private var maxInFlightSeen = 0

    private var receiverThread: Thread? = null
    private var pollThread: Thread? = null

    companion object {
        const val INITIAL_BACKOFF_MS = 500L
        const val MAX_BACKOFF_MS = 10_000L
        const val HOT_WINDOW_MS = 3_000L
        /** Poll window at session start: enough to bootstrap downstream
         *  pull without bursting a carrier resolver. */
        const val INITIAL_WINDOW = 8
        /** Pipelining ceiling: 128 x ~934 B per RTT of downstream. The
         *  fork client runs ~372 queries/s / 127 outstanding at 300 ms
         *  RTT in capture (2026-12-10 rig), so the carrier path tolerates
         *  far more than our old 32 cap; AIMD still halves on timeouts. */
        const val MAX_IN_FLIGHT = 128
        /** Absolute in-flight flood cap (data + polls). */
        const val MAX_IN_FLIGHT_TOTAL = 128
        /** Bound on queued upstream packets; KCP retransmits what drops. */
        const val MAX_PENDING = 256
        const val TYPE_SPF = 99
        /**
         * Sustained query-rate ceiling (v0.4.36, round-3 fix). The
         * v0.4.35 pump refills the 128 window on every response with no
         * rate limit, so its query rate is window/RTT: measured in the
         * sim rig 852 q/s at 150 ms RTT, 1,679 at 75 ms, 3,044 at
         * 40 ms — 3–8x the fork client's captured cadence (~268 q/s
         * localhost serial-ish, 372 q/s at 300 ms RTT). On-device the
         * session then died after ~5 YouTube Shorts and would not
         * reconnect until an airplane-mode toggle (new IP/NAT flow),
         * while DeemXray on the SAME operator resolver connected
         * immediately — the signature of per-flow/per-port resolver
         * limiting tripped by our burst, not by the resolver choice.
         * 400 q/s sits just above the fork's observed maximum and
         * still allows ~370 KB/s of downstream (400 x 934 B), >2x the
         * 164 KB/s measured at 300 ms RTT in round 2.
         */
        const val MAX_QUERY_RATE_PER_SEC = 400
        /** Token-bucket burst: one full window, so connect/probe and
         *  short bursts are unpaced; only sustained rate is capped. */
        const val RATE_BURST = 128
    }

    fun start() {
        receiverThread = Thread({ receiverLoop() }, "dnstt-dns-recv").apply { isDaemon = true; start() }
        pollThread = Thread({ pollLoop() }, "dnstt-dns-poll").apply { isDaemon = true; start() }
    }

    /** Queues one KCP datagram; the pump sends it immediately. */
    fun sendDatagram(packet: ByteArray) {
        if (closed) return
        pendingPackets.add(packet)
        while (pendingPackets.size > MAX_PENDING) {
            if (pendingPackets.poll() == null) break
            droppedPending.incrementAndGet()
        }
        pump()
    }

    private fun isHot(now: Long): Boolean =
        now - lastDataMs < HOT_WINDOW_MS ||
            (responsesSeen.get() == 0 && now - startMs < 60_000L)

    private fun responseTimeoutMs(): Long =
        if (srttMs <= 0) 1_000L else (srttMs * 5 / 2).coerceIn(600L, 3_000L)

    /**
     * The pump: queued data packets go out immediately (never gated on
     * responses — that was the v0.4.34 starvation); polls then top the
     * in-flight count up to the adaptive window while the session is
     * hot. When idle it sends at most the single backoff-spaced poll
     * the watchdog asks for via [idlePoll].
     */
    /** Refills the pacing bucket. Caller holds pumpLock. */
    private fun refillRateTokens(now: Long) {
        val elapsed = now - rateLastRefillMs
        if (elapsed <= 0) return
        rateLastRefillMs = now
        rateTokens = minOf(
            RATE_BURST.toDouble(),
            rateTokens + elapsed * MAX_QUERY_RATE_PER_SEC / 1000.0,
        )
    }

    private fun pump(idlePoll: Boolean = false) {
        synchronized(pumpLock) {
            if (closed) return
            val now = System.currentTimeMillis()
            refillRateTokens(now)
            while (!pendingPackets.isEmpty() && inFlight.size < MAX_IN_FLIGHT_TOTAL) {
                if (rateTokens < 1.0) break // pacing: pollLoop retries in 25 ms
                val pkt = pendingPackets.poll() ?: break
                if (!sendQueryRaw(pkt)) break
                rateTokens -= 1.0
            }
            if (isHot(now)) {
                while (inFlight.size < window) {
                    if (rateTokens < 1.0) break
                    if (!sendQueryRaw(null)) break
                    rateTokens -= 1.0
                }
            } else if (idlePoll && inFlight.isEmpty()) {
                // Idle watchdog poll is never paced: at most one query
                // per backoff interval, and it is the liveness probe.
                sendQueryRaw(null)
            }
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
    private fun sendQueryRaw(packet: ByteArray?): Boolean {
        val blob = TurboTunnelBlob.build(clientId, packet)
        val labels = DnsCodec.queryName(domain, blob)
        // Random ID per query, like the fork client (capture-verified);
        // ours used to be sequential +1 from a random start.
        var id = random.nextInt(65536)
        var tries = 0
        while ((inFlight.containsKey(id) || knownIds.containsKey(id)) && tries++ < 16) {
            id = random.nextInt(65536)
        }
        val msg = DnsCodec.buildQuery(id, labels, qtype)
        val now = System.currentTimeMillis()
        return try {
            transport.sendMessage(msg)
            inFlight[id] = now
            knownIds[id] = now
            // Bound the late-response memory (IDs are 16-bit and recycle).
            while (knownIds.size > 4096) {
                val eldest = knownIds.keys.firstOrNull() ?: break
                knownIds.remove(eldest)
            }
            if (inFlight.size > maxInFlightSeen) maxInFlightSeen = inFlight.size
            lastSendMs = now
            queriesSent.incrementAndGet()
            if (packet == null) pollQueries.incrementAndGet() else dataQueries.incrementAndGet()
            true
        } catch (e: Exception) {
            false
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
            rawDatagrams.incrementAndGet()
            val parsed = try {
                DnsCodec.parseMessage(msg)
            } catch (e: Exception) {
                parseErrors.incrementAndGet()
                if (!firstParseErrorLogged) {
                    firstParseErrorLogged = true
                    log("DNSTT: datagram DNS tidak bisa diparse (${msg.size}B, ${e.javaClass.simpleName}) — dihitung di stat")
                }
                continue
            }
            if (!parsed.isResponse) {
                nonResponses.incrementAndGet()
                continue
            }
            rcodeCounts.getOrPut(parsed.rcode) { AtomicInteger(0) }.incrementAndGet()
            if (parsed.flags and 0x0200 != 0) truncatedResponses.incrementAndGet()
            // Content validity, fork-style: stock dnstt ignores the DNS ID
            // and accepts by content (QR, rcode, answer under the domain).
            val questionOk = parsed.questions.any { DnsCodec.nameEndsWithDomain(it.name, domain) }
            val answerOk = parsed.answers.any { DnsCodec.nameEndsWithDomain(it.name, domain) }
            val sentAt = synchronized(pumpLock) {
                inFlight.remove(parsed.id)
                knownIds.remove(parsed.id)
            }
            if (sentAt == null) {
                unknownIdResponses.incrementAndGet()
                // A resolver/proxy that rewrites transaction IDs would
                // otherwise kill the session silently (respons=0 while
                // answers are actually arriving). Accept content-valid
                // responses regardless of ID; KCP dedups segments.
                if (!questionOk && !answerOk) continue
                if (parsed.answers.isEmpty() && parsed.rcode == 0) continue
                idMismatchAccepted.incrementAndGet()
                if (!firstUnknownLogged) {
                    firstUnknownLogged = true
                    log("DNSTT: respons DNS ID-nya tidak cocok query manapun tapi isinya valid — diterima (resolver/proxy menulis ulang ID?)")
                }
            } else {
                val rtt = System.currentTimeMillis() - sentAt
                lastRttMs = rtt
                srttMs = if (srttMs <= 0) rtt else (srttMs * 7 + rtt) / 8
            }
            responsesSeen.incrementAndGet()
            lastResponseMs = System.currentTimeMillis()
            queriesAtLastResponse = queriesSent.get()
            var gotData = false
            for (rr in parsed.answers) {
                if (DnsttQTypes.info(rr.type) == null) continue
                if (!questionOk && !DnsCodec.nameEndsWithDomain(rr.name, domain)) continue
                val payload = try {
                    DnsttQTypes.decodeDownstream(msg, rr, domain)
                } catch (e: Exception) {
                    null
                } ?: continue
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
            if (!gotData) emptyResponses.incrementAndGet()
            if (!firstResponseLogged) {
                firstResponseLogged = true
                log(
                    "DNSTT: respons DNS pertama rcode=${parsed.rcode} jawaban=${parsed.answers.size} " +
                        "paket-turun=${downstreamPackets.get()} rtt=${lastRttMs}ms id-cocok=${sentAt != null}"
                )
            }
            if (parsed.rcode != 0 && loggedRcodes.add(parsed.rcode)) {
                log("DNSTT: resolver menjawab rcode=${parsed.rcode} (NXDOMAIN=3 REFUSED=5 SERVFAIL=2) — lihat stat")
            }
            if (gotData) {
                backoffMs = INITIAL_BACKOFF_MS
                lastDataMs = System.currentTimeMillis()
                dataQueriesAtLastData = dataQueries.get()
            }
            // AIMD window + response-driven refill: a data-bearing
            // response proves the path carries another query (slow-start
            // +1); a run of empty responses means the server has nothing
            // more right now, so the window decays back toward 1.
            synchronized(pumpLock) {
                if (gotData) {
                    emptyStreak = 0
                    if (window < MAX_IN_FLIGHT) window++
                } else if (++emptyStreak >= 4) {
                    emptyStreak = 0
                    if (window > 1) window--
                }
            }
            if (!closed) {
                try {
                    pump()
                } catch (e: Exception) { /* transport hiccup: watchdog covers it */ }
            }
        }
    }

    /**
     * Watchdog + idle poller. Frees slots whose responses are overdue
     * (adaptive timeout; the late response itself is still accepted when
     * it lands), keeps the pump fed while hot or while no response has
     * ever arrived (500 ms cadence, no 10 s backoff into silence), and
     * logs a stats line every 10 s.
     */
    private fun pollLoop() {
        while (!closed) {
            try {
                Thread.sleep(25)
            } catch (e: InterruptedException) {
                return
            }
            if (closed) break
            val now = System.currentTimeMillis()
            val timeout = responseTimeoutMs()
            var timedOut = false
            synchronized(pumpLock) {
                val it = inFlight.entries.iterator()
                while (it.hasNext()) {
                    if (now - it.next().value >= timeout) {
                        it.remove()
                        queryTimeouts.incrementAndGet()
                        timedOut = true
                    }
                }
                if (timedOut && window > 2) window = maxOf(2, window / 2)
            }
            if (now - lastStatLogMs >= 10_000L && queriesSent.get() > 0) {
                lastStatLogMs = now
                log("DNSTT stat: ${statsLine()}")
            }
            if (!pendingPackets.isEmpty() || isHot(now)) {
                pump()
                continue
            }
            if (now - lastSendMs >= backoffMs) {
                pump(idlePoll = true)
                // Never back off into total silence: until the first
                // response ever arrives, keep the fork's 500 ms cadence.
                backoffMs = if (responsesSeen.get() == 0) {
                    INITIAL_BACKOFF_MS
                } else {
                    minOf(backoffMs * 2, MAX_BACKOFF_MS)
                }
            }
        }
    }

    fun statsLine(): String {
        val rcodes = rcodeCounts.entries.sortedBy { it.key }
            .joinToString(",") { "${it.key}:${it.value.get()}" }
        val (inFlightNow, windowNow) = synchronized(pumpLock) { inFlight.size to window }
        return "query=${queriesSent.get()} (data=${dataQueries.get()} poll=${pollQueries.get()}) " +
            "respons=${responsesSeen.get()} paket-turun=${downstreamPackets.get()} " +
            "datagram=${rawDatagrams.get()} rcode{$rcodes} kosong=${emptyResponses.get()} " +
            "id-asing=${unknownIdResponses.get()} id-asing-diterima=${idMismatchAccepted.get()} " +
            "parse-gagal=${parseErrors.get()} bukan-respons=${nonResponses.get()} " +
            "truncated=${truncatedResponses.get()} timeout=${queryTimeouts.get()} " +
            "inFlight=$inFlightNow window=$windowNow antre=${pendingPackets.size} " +
            "rtt=${lastRttMs}ms umur=${(System.currentTimeMillis() - startMs) / 1000}dtk"
    }

    fun close() {
        closed = true
        try { transport.close() } catch (e: Exception) { /* ignore */ }
    }

    // --- Health snapshot for the dialer's death watchdog (v0.4.36) ---
    fun sessionStartMs(): Long = startMs
    fun lastResponseAtMs(): Long = lastResponseMs
    /** True once real downstream data has flowed on this session. */
    fun healthyEver(): Boolean = responsesSeen.get() > 0 && downstreamPackets.get() > 0
    /** Queries sent since the last counted response (death evidence). */
    fun queriesSinceLastResponse(): Int =
        if (lastResponseMs == 0L) queriesSent.get()
        else queriesSent.get() - queriesAtLastResponse
    /** When the last downstream DATA packet arrived (0 = never). */
    fun lastDataAtMs(): Long = lastDataMs
    /** Data-bearing queries sent since the last downstream data
     *  packet (v0.4.41 direct-mode failure evidence: user/self-test
     *  traffic is going up, nothing is coming down; idle polls do
     *  not count, so an idle healthy session never trips it). */
    fun dataQueriesSinceLastData(): Int =
        if (lastDataMs == 0L) dataQueries.get()
        else dataQueries.get() - dataQueriesAtLastData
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
    /** True when the fork session probe (0x01 echo) was answered. */
    @Volatile var probeOk: Boolean = false
        private set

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

    // Delegates to DnsDetect.parseEndpoint (v0.4.33): the old hand-rolled
    // split treated a bracketed IPv6 endpoint ("[2001:db8::1]:53") as one
    // hostname and broke; the shared parser handles IPv4, bracketed and
    // bare IPv6, and scoped link-local ("fe80::1%wlan0") endpoints.
    private fun parseHostPort(endpoint: String, defaultPort: Int): Pair<String, Int> =
        DnsDetect.parseEndpoint(endpoint, defaultPort)

    /**
     * Builds the stack (DNS transport -> KCP -> optional Noise -> smux)
     * exactly once. Blocks while the Noise handshake runs (only when a
     * server public key is configured). [openStream] calls this lazily,
     * so Stage E callers that only know openStream() keep working.
     */
    @Synchronized
    fun connect(probeTimeoutMs: Long = 10_000L) {
        check(!closed) { "dnstt client closed" }
        if (connected) return
        val qtypeName = DnsttQTypes.nameFor(qtype)
        log("DNSTT: sesi mulai — domain=$domain resolver=$endpoint transport=$transportKind qtype=$qtypeName mode=${if (serverPublicKey != null) "Noise NK" else "keyless"}")
        val transport = buildTransport()
        val tn = DnsttTunnelConn(transport, domain, qtype, log)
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
                echoThread.join(probeTimeoutMs)
                val echo = echoBox[0]
                if (echo != null && echo.isNotEmpty() && echo[0].toInt() == 1) {
                    probeOk = true
                    log("DNSTT: probe sesi OK (0x01 dibalas server)")
                } else {
                    log("DNSTT: probe sesi TANPA balasan 0x01 — sesi mungkin ditolak server (${tn.statsLine()})")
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

    // --- Health delegates for the dialer's death watchdog (v0.4.36) ---
    fun sessionStartMs(): Long = tunnel?.sessionStartMs() ?: 0L
    fun lastResponseAtMs(): Long = tunnel?.lastResponseAtMs() ?: 0L
    fun healthyEver(): Boolean = tunnel?.healthyEver() ?: false
    fun queriesSinceLastResponse(): Int = tunnel?.queriesSinceLastResponse() ?: 0
    fun lastDataAtMs(): Long = tunnel?.lastDataAtMs() ?: 0L
    fun dataQueriesSinceLastData(): Int = tunnel?.dataQueriesSinceLastData() ?: 0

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
    fun build(queryWire: ByteArray, qtype: Int, downstreamPayload: ByteArray): ByteArray =
        buildWithRData(queryWire, qtype, DnsCodec.encodeRDataTXT(downstreamPayload))

    /** Builds a response whose answer RDATA is produced by the fork-format encoder for [qtype]. */
    fun buildEncoded(queryWire: ByteArray, qtype: Int, downstreamPayload: ByteArray, domain: String): ByteArray {
        val info = DnsttQTypes.info(qtype) ?: return ByteArray(0)
        return buildWithRData(queryWire, qtype, DnsttQTypes.encodeDownstream(info, downstreamPayload, domain))
    }

    fun buildWithRData(queryWire: ByteArray, qtype: Int, rdata: ByteArray): ByteArray {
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
        out.write((qtype ushr 8) and 0xFF)
        out.write(qtype and 0xFF)
        out.write(0)
        out.write(1)
        // Answer: name pointer to the question, same type/class, TTL 60.
        out.write(0xC0)
        out.write(0x0C)
        out.write((qtype ushr 8) and 0xFF)
        out.write(qtype and 0xFF)
        out.write(0)
        out.write(1)
        out.write(0)
        out.write(0)
        out.write(0)
        out.write(60)
        out.write((rdata.size ushr 8) and 0xFF)
        out.write(rdata.size and 0xFF)
        out.write(rdata)
        return out.toByteArray()
    }
}
