package com.d2xray.app

import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Round-robin load balancer over the hosts of a Cloudflare LB profile
 * (protocol "cflb"). Every host runs the same multi-protocol Worker/Pages
 * script (VLESS / VMess AEAD / Trojan auto-detected on one WS endpoint)
 * with the same credential/path, so a concrete per-host profile is the LB
 * profile with its inner protocol (lbProtocol) and the dial/SNI/Host
 * values filled in per the main settings:
 *
 *   address = dialOverride ?: list entry host
 *   port    = dialOverride's port ?: entry's port ?: profile port
 *   sni     = sniOverride ?: the dialed address's host
 *   host    = hostOverride ?: the list entry's host   (WS Host header)
 *
 * The Host default is the point of the feature: with a bug/front host in
 * dialOverride, the TCP+TLS connection goes to the bug (SNI = bug) while
 * the WS Host header still names the rotating Pages server, so the
 * fronting host routes the upgrade to the right backend.
 *
 * Health: a background prober (started on first use, stopped by close())
 * probes every host every [PROBE_INTERVAL_MS]: build the host's concrete
 * profile, complete a WebSocket upgrade handshake (TCP + TLS + HTTP 101)
 * within [PROBE_TIMEOUT_MS], measure the latency, close. Per-host state
 * lives in [HostHealth] (UNKNOWN / ALIVE / DEAD, latency, failure count).
 * Dead hosts are probed too — one successful probe marks them ALIVE again
 * and they rejoin the rotation automatically.
 *
 * Selection: dial order is alive hosts first (rotated round-robin among
 * them), then never-probed/unknown hosts, then dead hosts only as a last
 * resort; on top of that ordering, each dial walks the order and fails
 * over to the next host when a dial throws (marking that host DEAD).
 *
 * Mid-session failover: when an established stream errors, or the shared
 * mux connection dies, the host is marked DEAD immediately (not waiting
 * for the prober) and the NEXT flow lands on the next live host. For mux
 * specifically, the next openTcp transparently rebuilds the mux on a live
 * host (one retry) instead of surfacing the dead connection forever.
 * Switches are reported through [log] in Indonesian.
 *
 * Mux (VLESS and VMess; ignored when the inner protocol is trojan):
 * multiplexing is per-connection, so one MuxClient per host would defeat
 * the sharing. With mux on, the LB dialer pins ONE host per LB-dialer
 * instance (the VPN session): the host is chosen with the same ordered
 * failover, probing by opening the first stream through the candidate's
 * ProfileDialer (which creates its MuxClient lazily — building the dialer
 * itself is cheap). UDP in mux mode rides the same pinned dialer.
 *
 * UDP (non-mux): channels are lazy (a non-mux VLESS channel connects on
 * first send), so there is nothing to probe at open time; all channels go
 * through one "current" inner dialer chosen by the same ordering on first
 * use; a channel error retires that dialer so the next channel re-selects.
 */
class LoadBalanceDialer(
    private val lbProfile: Profile,
    private val servers: List<LbServer>,
    private val innerFactory: (Profile) -> ProxyDialer = { p -> ProfileDialer(p) },
    private val probeFn: (Profile) -> Long = { p -> wsHandshakeProbe(p) },
    private val autoProbe: Boolean = true,
    private val log: (String) -> Unit = {}
) : ProxyDialer {

    /** Per-host health as tracked by the prober and by dial/stream errors. */
    class HostHealth {
        @Volatile var state: Int = STATE_UNKNOWN
        @Volatile var lastLatencyMs: Long = -1
        @Volatile var lastFailureAtMs: Long = 0
        @Volatile var consecutiveFailures: Int = 0

        companion object {
            const val STATE_UNKNOWN = 0
            const val STATE_ALIVE = 1
            const val STATE_DEAD = 2
        }
    }

    private val offset = AtomicInteger(0)
    private val healthMap = ConcurrentHashMap<String, HostHealth>()

    private val sessionLock = Object()
    private var sessionDialer: ProxyDialer? = null // mux mode: pinned host's dialer
    private var sessionServer: LbServer? = null
    private var sessionProbed = false              // a stream/channel succeeded through it
    private var udpDialer: ProxyDialer? = null     // non-mux UDP: the current dialer
    private var udpServer: LbServer? = null

    @Volatile private var pendingSwitchFrom: String? = null
    @Volatile private var closed = false
    @Volatile private var proberThread: Thread? = null

    /** Host of the most recent successful TCP dial (or pinned mux host). */
    @Volatile var lastSuccessfulServer: String? = null
        private set

    fun healthOf(host: String): HostHealth = healthMap.getOrPut(host) { HostHealth() }

    /** Manual mode: the user pinned one server (profile lbEnabled == false). */
    private val manualMode: Boolean get() = !lbProfile.lbEnabled

    /**
     * The pinned server in manual mode: the list entry matching
     * lbManualHost (or a synthesized entry when it is not in the list);
     * null when load balancing is on.
     */
    private fun manualServer(): LbServer? {
        if (!manualMode) return null
        val want = lbProfile.lbManualHost.trim()
        if (want.isBlank()) return servers.firstOrNull()
        return servers.firstOrNull { it.host.equals(want, ignoreCase = true) }
            ?: LbServer(want, 0)
    }

    // ------------------------------------------------------------------
    // Concrete profiles
    // ------------------------------------------------------------------

    /** The LB profile's inner protocol, sanitized. */
    fun effectiveProtocol(): String =
        if (lbProfile.lbProtocol == "vmess" || lbProfile.lbProtocol == "trojan") {
            lbProfile.lbProtocol
        } else {
            "vless"
        }

    /** Mux exists for VLESS and VMess in this app; ignored for trojan. */
    private fun muxEffective(): Boolean =
        lbProfile.mux && (effectiveProtocol() == "vless" || effectiveProtocol() == "vmess")

    /** The concrete per-host profile for one list entry (see class doc). */
    fun concreteProfile(server: LbServer): Profile {
        val dial = if (lbProfile.dialOverride.isNotBlank()) {
            ServerList.parse(lbProfile.dialOverride.trim()).firstOrNull()
        } else {
            null
        }
        val address = dial?.host ?: server.host
        val port = when {
            dial != null && dial.port > 0 -> dial.port
            server.port > 0 -> server.port
            else -> lbProfile.port
        }
        return lbProfile.copy(
            protocol = effectiveProtocol(),
            address = address,
            port = port,
            sni = lbProfile.sniOverride.ifBlank { address },
            host = lbProfile.hostOverride.ifBlank { server.host }
        )
    }

    // ------------------------------------------------------------------
    // Health bookkeeping
    // ------------------------------------------------------------------

    /** Marks a host DEAD right now (dial failure, stream error, mux death). */
    private fun markFailed(host: String) {
        if (manualMode) return
        val h = healthOf(host)
        h.state = HostHealth.STATE_DEAD
        h.lastFailureAtMs = System.currentTimeMillis()
        h.consecutiveFailures++
    }

    /** A successful dial: clears the failure count; a DEAD host revives. */
    private fun markOk(host: String) {
        val h = healthOf(host)
        h.consecutiveFailures = 0
        if (h.state == HostHealth.STATE_DEAD) h.state = HostHealth.STATE_ALIVE
    }

    /** Logs "server X mati, pindah ke Y" once, when traffic lands elsewhere. */
    private fun logSwitchIfPending(newHost: String) {
        val from = pendingSwitchFrom ?: return
        pendingSwitchFrom = null
        if (from != newHost) log("LB: server $from mati, pindah ke $newHost")
    }

    /** A stream/channel belonging to [server] errored: host is dead, effective now. */
    private fun onStreamError(server: LbServer) {
        if (!manualMode) {
            val wasDead = healthOf(server.host).state == HostHealth.STATE_DEAD
            markFailed(server.host)
            if (!wasDead) pendingSwitchFrom = server.host
        }
        synchronized(sessionLock) {
            if (sessionServer?.host == server.host) {
                try { sessionDialer?.close() } catch (t: Throwable) { /* ignore */ }
                sessionDialer = null
                sessionServer = null
                sessionProbed = false
            }
            if (udpServer?.host == server.host) {
                udpDialer = null
                udpServer = null
            }
        }
    }

    // ------------------------------------------------------------------
    // Prober
    // ------------------------------------------------------------------

    private fun ensureProberStarted() {
        if (!autoProbe || closed || manualMode) return
        synchronized(sessionLock) {
            if (proberThread != null || closed) return
            proberThread = Thread({
                while (!closed) {
                    try { probeOnce() } catch (t: Throwable) { /* prober never dies */ }
                    var slept = 0L
                    while (!closed && slept < PROBE_INTERVAL_MS) {
                        try { Thread.sleep(500) } catch (e: InterruptedException) { break }
                        slept += 500
                    }
                }
            }, "d2xray-lb-prober").apply { isDaemon = true; start() }
        }
    }

    /**
     * One synchronous probe round over ALL hosts (dead ones included, so
     * they can recover). Public so tests can drive it without sleeping.
     */
    fun probeOnce() {
        if (closed) return
        for (server in servers) {
            if (closed) return
            val h = healthOf(server.host)
            val was = h.state
            try {
                val ms = probeFn(concreteProfile(server))
                h.lastLatencyMs = ms
                h.consecutiveFailures = 0
                h.state = HostHealth.STATE_ALIVE
                if (was == HostHealth.STATE_DEAD) {
                    log("LB: server ${server.host} hidup lagi (${ms} ms)")
                }
            } catch (t: Throwable) {
                h.state = HostHealth.STATE_DEAD
                h.lastFailureAtMs = System.currentTimeMillis()
                h.consecutiveFailures++
                if (was == HostHealth.STATE_ALIVE) {
                    log("LB: server ${server.host} mati (probe gagal)")
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Selection
    // ------------------------------------------------------------------

    /**
     * Hosts in dial order: rotated round-robin within each health tier —
     * ALIVE first, then UNKNOWN, then DEAD as a last resort.
     */
    private fun orderedCandidates(start: Int): List<LbServer> {
        manualServer()?.let { return listOf(it) }
        if (servers.isEmpty()) return emptyList()
        val n = servers.size
        val s = Math.floorMod(start, n)
        val rotated = (0 until n).map { servers[(s + it) % n] }
        val alive = rotated.filter { healthOf(it.host).state == HostHealth.STATE_ALIVE }
        val unknown = rotated.filter { healthOf(it.host).state == HostHealth.STATE_UNKNOWN }
        val dead = rotated.filter { healthOf(it.host).state == HostHealth.STATE_DEAD }
        return alive + unknown + dead
    }

    // ------------------------------------------------------------------
    // TCP
    // ------------------------------------------------------------------

    override fun openTcp(host: String, port: Int): DuplexStream {
        if (servers.isEmpty()) throw IOException("cflb: server list is empty")
        ensureProberStarted()
        if (muxEffective()) return openTcpMux(host, port)

        val candidates = orderedCandidates(offset.getAndIncrement())
        var last: Throwable? = null
        for (server in candidates) {
            val dialer = innerFactory(concreteProfile(server))
            val started = System.nanoTime()
            try {
                val stream = dialer.openTcp(host, port)
                val ms = (System.nanoTime() - started) / 1_000_000
                log("LB dial ${server.host} -> $host:$port OK ($ms ms)")
                markOk(server.host)
                lastSuccessfulServer = server.host
                logSwitchIfPending(server.host)
                return wrapStream(server, stream)
            } catch (t: Throwable) {
                log("LB dial ${server.host} -> $host:$port GAGAL ${t.javaClass.simpleName}: ${t.message}")
                last = t
                markFailed(server.host)
            }
        }
        throw last ?: IOException("cflb: all ${servers.size} servers failed")
    }

    /** Mux TCP: pin one host per session; rebuild transparently when it dies. */
    private fun openTcpMux(host: String, port: Int): DuplexStream {
        synchronized(sessionLock) {
            val pinned = sessionDialer
            if (pinned != null && sessionProbed) {
                try {
                    val stream = pinned.openTcp(host, port)
                    return wrapStream(sessionServer!!, stream)
                } catch (t: Throwable) {
                    // The shared mux connection is dead: mark the host and
                    // fall through to a rebuild on the next live host.
                    val dead = sessionServer
                    if (dead != null) {
                        markFailed(dead.host)
                        pendingSwitchFrom = dead.host
                    }
                    try { pinned.close() } catch (ignored: Throwable) { /* ignore */ }
                    sessionDialer = null
                    sessionServer = null
                    sessionProbed = false
                }
            }
            val (server, stream) = buildSessionLocked { it.openTcp(host, port) }
            return wrapStream(server, stream)
        }
    }

    /**
     * Chooses a host with the ordered failover and probes it by opening
     * through its inner dialer; on success that dialer becomes the pinned
     * session dialer. Caller must hold sessionLock.
     */
    private fun <T> buildSessionLocked(probe: (ProxyDialer) -> T): Pair<LbServer, T> {
        var last: Throwable? = null
        for (server in orderedCandidates(offset.getAndIncrement())) {
            val dialer = innerFactory(concreteProfile(server))
            val started = System.nanoTime()
            try {
                val result = probe(dialer)
                val ms = (System.nanoTime() - started) / 1_000_000
                log("LB dial (mux) ${server.host} OK ($ms ms)")
                sessionDialer = dialer
                sessionServer = server
                sessionProbed = true
                markOk(server.host)
                lastSuccessfulServer = server.host
                logSwitchIfPending(server.host)
                return server to result
            } catch (t: Throwable) {
                log("LB dial (mux) ${server.host} GAGAL ${t.javaClass.simpleName}: ${t.message}")
                last = t
                markFailed(server.host)
                try { dialer.close() } catch (ignored: Throwable) { /* best effort */ }
            }
        }
        throw last ?: IOException("cflb: all ${servers.size} servers failed (mux)")
    }

    // ------------------------------------------------------------------
    // UDP
    // ------------------------------------------------------------------

    override fun openUdpChannel(): UdpChannel {
        if (servers.isEmpty()) throw IOException("cflb: server list is empty")
        ensureProberStarted()
        if (muxEffective()) {
            synchronized(sessionLock) {
                val pinned = sessionDialer
                if (pinned != null) {
                    try {
                        return wrapChannel(sessionServer!!, pinned.openUdpChannel())
                    } catch (t: Throwable) {
                        val dead = sessionServer
                        if (dead != null) {
                            markFailed(dead.host)
                            pendingSwitchFrom = dead.host
                        }
                        try { pinned.close() } catch (ignored: Throwable) { /* ignore */ }
                        sessionDialer = null
                        sessionServer = null
                        sessionProbed = false
                    }
                }
                val (server, channel) = buildSessionLocked { it.openUdpChannel() }
                return wrapChannel(server, channel)
            }
        }
        // Non-mux: one current inner dialer for all channels (selection by
        // the health ordering on first use). Channel creation is lazy for
        // VLESS, so no probe is possible at open time.
        synchronized(sessionLock) {
            udpDialer?.let { return wrapChannel(udpServer!!, it.openUdpChannel()) }
            val server = orderedCandidates(offset.getAndIncrement()).first()
            val dialer = innerFactory(concreteProfile(server))
            udpDialer = dialer
            udpServer = server
            lastSuccessfulServer = server.host
            logSwitchIfPending(server.host)
            return wrapChannel(server, dialer.openUdpChannel())
        }
    }

    // ------------------------------------------------------------------
    // Stream / channel wrappers: errors mark the host dead immediately
    // ------------------------------------------------------------------

    private fun wrapStream(server: LbServer, delegate: DuplexStream): DuplexStream {
        return object : DuplexStream {
            // A stream that already moved data and then errors was almost
            // certainly torn down by the app itself (RST/FIN on a speculative
            // or finished connection closes the local socket, and the other
            // pump's blocked receive throws "Socket closed"). Marking the
            // host DEAD for that made servers flap mati/hidup every few
            // seconds. Only a stream that dies with ZERO bytes moved is
            // real evidence against the host.
            private var bytesMoved = 0L

            override fun send(data: ByteArray) {
                try {
                    delegate.send(data)
                    bytesMoved += data.size
                } catch (t: Throwable) {
                    if (bytesMoved == 0L) onStreamError(server)
                    throw t
                }
            }

            override fun receive(): ByteArray? {
                try {
                    val chunk = delegate.receive()
                    if (chunk != null) bytesMoved += chunk.size
                    return chunk
                } catch (t: Throwable) {
                    if (bytesMoved == 0L) onStreamError(server)
                    throw t
                }
            }

            override fun close() = delegate.close()
        }
    }

    private fun wrapChannel(server: LbServer, delegate: UdpChannel): UdpChannel {
        return object : UdpChannel {
            private var datagramsMoved = 0L

            override fun sendTo(host: String, port: Int, data: ByteArray) {
                try {
                    delegate.sendTo(host, port, data)
                    datagramsMoved++
                } catch (t: Throwable) {
                    if (datagramsMoved == 0L) onStreamError(server)
                    throw t
                }
            }

            override fun receiveFrom(): UdpDatagram? {
                try {
                    val d = delegate.receiveFrom()
                    if (d != null) datagramsMoved++
                    return d
                } catch (t: Throwable) {
                    if (datagramsMoved == 0L) onStreamError(server)
                    throw t
                }
            }

            override fun close() = delegate.close()
        }
    }

    override fun close() {
        closed = true
        proberThread?.interrupt()
        proberThread = null
        synchronized(sessionLock) {
            try { sessionDialer?.close() } catch (t: Throwable) { /* ignore */ }
            try { udpDialer?.close() } catch (t: Throwable) { /* ignore */ }
            sessionDialer = null
            udpDialer = null
            sessionServer = null
            udpServer = null
            sessionProbed = false
        }
    }

    companion object {
        const val PROBE_INTERVAL_MS = 30_000L
        const val PROBE_TIMEOUT_MS = 6_000

        /**
         * The production probe: TCP connect (+ TLS) and the full WebSocket
         * upgrade handshake against the profile's endpoint; returns the
         * handshake latency in ms, throws on any failure.
         */
        fun wsHandshakeProbe(profile: Profile): Long {
            if (profile.network != "ws") {
                throw IOException("cflb probe: only ws transport is supported")
            }
            val ws = WsTransport(
                host = profile.address,
                port = profile.port,
                useTls = profile.security == "tls",
                path = profile.path.ifBlank { "/" },
                hostHeader = profile.host,
                sni = profile.sni,
                connectTimeoutMs = PROBE_TIMEOUT_MS,
                readTimeoutMs = PROBE_TIMEOUT_MS
            )
            val started = System.nanoTime()
            try {
                ws.connect()
            } catch (t: Throwable) {
                try { ws.close() } catch (ignored: Throwable) { /* ignore */ }
                throw t
            }
            val ms = (System.nanoTime() - started) / 1_000_000
            try { ws.close() } catch (t: Throwable) { /* ignore */ }
            return ms
        }
    }
}
