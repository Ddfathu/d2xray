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
 * Mux (VLESS, VMess and Trojan — Trojan rides a v1.mux.cool target):
 * multiplexing is per-connection, so one MuxClient per host would defeat
 * the sharing. With mux on, the LB dialer pins ONE host per LB-dialer
 * instance (the VPN session): the host is chosen with the same ordered
 * failover, probing by opening the first stream through the candidate's
 * ProfileDialer (which creates its MuxClient lazily — building the dialer
 * itself is cheap). UDP never rides the mux session (see openUdpChannel).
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
    private val log: (String) -> Unit = {},
    /** Hosts known dead from BEFORE this session (host -> failure epoch ms),
     * e.g. restored from SharedPreferences: they start in the DEAD tier so a
     * fresh connect does not re-pay the discovery cost for a host that was
     * already dead minutes ago (the "internet stalls for the first seconds
     * or minutes after connecting" complaint). The prober still probes
     * them and revives them if they recover. */
    private val initialDead: Map<String, Long> = emptyMap(),
    /** Invoked whenever a host is marked DEAD, so the caller can persist it. */
    private val onDeadHost: ((String, Long) -> Unit)? = null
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
    private var muxUdpDialer: ProxyDialer? = null  // mux mode UDP: dedicated NON-mux dialer (mux=false profile)
    private var muxUdpServer: LbServer? = null

    @Volatile private var pendingSwitchFrom: String? = null
    @Volatile private var closed = false
    @Volatile private var proberThread: Thread? = null

    // Mux session liveness (timestamps of the pinned session's traffic,
    // fed by the stream wrappers in openTcpMux): the watchdog below
    // rebuilds the session when downstream dies while uploads are
    // outstanding — the failure mode of a mux session squeezed by a
    // bug front (handshake fine, uploads fine, downstream ~never).
    @Volatile private var muxSessionBuiltMs = 0L
    @Volatile private var muxLastUpMs = 0L
    @Volatile private var muxLastDownMs = 0L
    @Volatile private var muxWatchdogThread: Thread? = null

    /** Host of the most recent successful TCP dial (or pinned mux host). */
    @Volatile var lastSuccessfulServer: String? = null
        private set

    fun healthOf(host: String): HostHealth = healthMap.getOrPut(host) { seededHealth(host) }

    /**
     * A fresh HostHealth, pre-seeded with what earlier sessions learned:
     * the process-wide shared store first (survives VPN reconnects inside
     * this process), then the persisted [initialDead] map (survives app
     * restarts, entries younger than [DEAD_MEMORY_MS]).
     */
    private fun seededHealth(host: String): HostHealth {
        val h = HostHealth()
        synchronized(sharedHealthLock) {
            sharedHealth[host]?.let { (state, failAt) ->
                h.state = state
                h.lastFailureAtMs = failAt
            }
        }
        if (h.state != HostHealth.STATE_DEAD) {
            val ts = initialDead[host]
            if (ts != null && System.currentTimeMillis() - ts < DEAD_MEMORY_MS) {
                h.state = HostHealth.STATE_DEAD
                h.lastFailureAtMs = ts
            }
        }
        return h
    }

    /** Writes this host's current health back to the shared store (and,
     * when it is DEAD, to the caller's persistence callback). */
    private fun rememberHealth(host: String) {
        val h = healthMap[host] ?: return
        synchronized(sharedHealthLock) {
            sharedHealth[host] = h.state to h.lastFailureAtMs
        }
        if (h.state == HostHealth.STATE_DEAD) {
            try { onDeadHost?.invoke(host, h.lastFailureAtMs) } catch (t: Throwable) { /* persistence must never break dialing */ }
        }
    }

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

    /** All three protocols have mux carriers (VLESS cmd 0x03, VMess
     *  cmd 0x03, Trojan via a v1.mux.cool request target). */
    private fun muxEffective(): Boolean = lbProfile.mux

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
            sni = lbProfile.sniOverride.ifBlank { server.host },
            host = lbProfile.hostOverride.ifBlank { server.host }
        )
    }

    // ------------------------------------------------------------------
    // Health bookkeeping
    // ------------------------------------------------------------------

    /** Marks a host DEAD right now (dial failure, stream error, mux death). */
    private fun markFailed(host: String) {
        // Once this dialer is closed (session teardown), failures are OUR
        // OWN doing — force-closed streams, interrupted probes — and must
        // never be recorded: a disconnect used to mark the very hosts the
        // session was using as DEAD and persist that for 24 h, so the NEXT
        // connect (e.g. right after switching profiles) started with a
        // poisoned fleet and stalled while health re-converged.
        if (closed) return
        if (manualMode) return
        val h = healthOf(host)
        h.state = HostHealth.STATE_DEAD
        h.lastFailureAtMs = System.currentTimeMillis()
        h.consecutiveFailures++
        rememberHealth(host)
    }

    /** A successful dial: clears the failure count; a DEAD host revives. */
    private fun markOk(host: String) {
        val h = healthOf(host)
        h.consecutiveFailures = 0
        if (h.state == HostHealth.STATE_DEAD) h.state = HostHealth.STATE_ALIVE
        rememberHealth(host)
    }

    /** Logs "server X mati, pindah ke Y" once, when traffic lands elsewhere. */
    private fun logSwitchIfPending(newHost: String) {
        val from = pendingSwitchFrom ?: return
        pendingSwitchFrom = null
        if (from != newHost) log("LB: server $from mati, pindah ke $newHost")
    }

    /** A stream/channel belonging to [server] errored: host is dead, effective now. */
    private fun onStreamError(server: LbServer) {
        if (closed) return // teardown noise, see markFailed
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
                if (closed) return // probe raced the teardown; not evidence
                h.state = HostHealth.STATE_DEAD
                h.lastFailureAtMs = System.currentTimeMillis()
                h.consecutiveFailures++
                if (was == HostHealth.STATE_ALIVE) {
                    log("LB: server ${server.host} mati (probe gagal)")
                }
            }
            if (closed) return
            rememberHealth(server.host)
        }
    }

    // ------------------------------------------------------------------
    // Selection
    // ------------------------------------------------------------------

    @Volatile private var lastFirstHost: String? = null

    /**
     * Hosts in dial order. The FIRST candidate advances one step per
     * dial through the primary tier (ALIVE hosts; UNKNOWN when none are
     * alive yet), cyclically in server-list order — so concurrent flows
     * spread evenly (50:50, 33:33:33, ...) across the healthy fleet
     * instead of piling onto one host. The remaining hosts follow in
     * tier order as failover candidates; DEAD hosts are last resort.
     */
    private fun orderedCandidates(start: Int): List<LbServer> {
        manualServer()?.let { return listOf(it) }
        if (servers.isEmpty()) return emptyList()
        val alive = servers.filter { healthOf(it.host).state == HostHealth.STATE_ALIVE }
        val unknown = servers.filter { healthOf(it.host).state == HostHealth.STATE_UNKNOWN }
        val dead = servers.filter { healthOf(it.host).state == HostHealth.STATE_DEAD }
        val primary = if (alive.isNotEmpty()) alive else unknown
        if (primary.isEmpty()) {
            val n = servers.size
            val s = Math.floorMod(start, n)
            return (0 until n).map { servers[(s + it) % n] }
        }
        val primaryHosts = primary.map { it.host }.toSet()
        val lastIdx = servers.indexOfFirst { it.host == lastFirstHost }
        var first: LbServer? = null
        for (step in 1..servers.size) {
            val cand = servers[Math.floorMod(lastIdx + step, servers.size)]
            if (cand.host in primaryHosts) { first = cand; break }
        }
        first = first ?: primary[0]
        lastFirstHost = first.host
        val rest = (alive + unknown + dead).filter { it.host != first.host }
        return listOf(first) + rest
    }

    // ------------------------------------------------------------------
    // TCP
    // ------------------------------------------------------------------

    override fun openTcp(host: String, port: Int): DuplexStream = openTcp(host, port, ByteArray(0))

    override fun openTcp(host: String, port: Int, firstPayload: ByteArray): DuplexStream {
        if (servers.isEmpty()) throw IOException("cflb: server list is empty")
        ensureProberStarted()
        if (muxEffective()) return openTcpMux(host, port, firstPayload)

        val candidates = orderedCandidates(offset.getAndIncrement())
        var last: Throwable? = null
        for (server in candidates) {
            val dialer = innerFactory(concreteProfile(server))
            val started = System.nanoTime()
            try {
                val stream = dialer.openTcp(host, port, firstPayload)
                val ms = (System.nanoTime() - started) / 1_000_000
                log("LB dial ${server.host} -> $host:$port OK ($ms ms)")
                markOk(server.host)
                lastSuccessfulServer = server.host
                logSwitchIfPending(server.host)
                return wrapStream(server, stream, firstPayload.size.toLong())
            } catch (t: Throwable) {
                log("LB dial ${server.host} -> $host:$port GAGAL ${t.javaClass.simpleName}: ${t.message}")
                last = t
                markFailed(server.host)
            }
        }
        throw last ?: IOException("cflb: all ${servers.size} servers failed")
    }

    /** Mux TCP: pin one host per session; rebuild transparently when it dies. */
    private fun openTcpMux(host: String, port: Int, firstPayload: ByteArray): DuplexStream {
        ensureMuxWatchdogStarted()
        synchronized(sessionLock) {
            val pinned = sessionDialer
            if (pinned != null && sessionProbed) {
                try {
                    val stream = pinned.openTcp(host, port, firstPayload)
                    return wrapStream(
                        sessionServer!!, stream, firstPayload.size.toLong(),
                        onUp = { muxLastUpMs = System.currentTimeMillis() },
                        onDown = { muxLastDownMs = System.currentTimeMillis() }
                    )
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
            val (server, stream) = buildSessionLocked { candidate ->
                // Prove the candidate session carries DOWNSTREAM before
                // pinning it: a bug front can pass the WS handshake yet
                // freeze the data path, and pinning such a session just
                // moves the stall to the next host (the mod -> mod1 ->
                // n3gy chain of 2026-12-02 13:35). A failed proof throws,
                // so buildSessionLocked marks the host and moves on.
                verifyMuxDownstream(candidate)
                candidate.openTcp(host, port, firstPayload)
            }
            return wrapStream(
                server, stream, firstPayload.size.toLong(),
                onUp = { muxLastUpMs = System.currentTimeMillis() },
                onDown = { muxLastDownMs = System.currentTimeMillis() }
            )
        }
    }

    /** Opens a throwaway stream to gstatic's generate_204 through the
     * candidate session dialer and waits up to 3 s for any downstream
     * byte. Throws when none arrives. (gstatic, not example.com: the
     * fleet kills sessions to example.com specifically.) */
    private fun verifyMuxDownstream(dialer: ProxyDialer) {
        val vs = dialer.openTcp(
            "www.gstatic.com", 80,
            "GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n".toByteArray()
        )
        try {
            val latch = java.util.concurrent.CountDownLatch(1)
            val got = java.util.concurrent.atomic.AtomicBoolean(false)
            val t = Thread {
                try {
                    val chunk = vs.receive()
                    if (chunk != null && chunk.isNotEmpty()) got.set(true)
                } catch (ignored: Throwable) { /* counted as no-downstream */ }
                latch.countDown()
            }
            t.isDaemon = true
            t.start()
            if (!latch.await(3, java.util.concurrent.TimeUnit.SECONDS) || !got.get()) {
                throw IllegalStateException("verifikasi downstream mux gagal: tidak ada data turun dalam 3 dtk")
            }
        } finally {
            try { vs.close() } catch (ignored: Throwable) { /* ignore */ }
        }
    }

    /**
     * Drops the pinned mux session (marking its host DEAD so the rebuild
     * rotates) — the self-healing half of mux mode. Called by the stall
     * watchdog and by the VPN service when its through-the-dialer
     * self-test fails. No-op when no session is pinned. Existing streams
     * EOF as their client closes; the next flow rebuilds on a live host.
     */
    fun resetMuxSession(reason: String) {
        synchronized(sessionLock) {
            val server = sessionServer ?: return
            val dialer = sessionDialer ?: return
            log("LB: sesi mux ke ${server.host} dibangun ulang ($reason)")
            markFailed(server.host)
            pendingSwitchFrom = server.host
            try { dialer.close() } catch (t: Throwable) { /* ignore */ }
            sessionDialer = null
            sessionServer = null
            sessionProbed = false
            muxSessionBuiltMs = 0L
            muxLastUpMs = 0L
            muxLastDownMs = 0L
        }
    }

    /** Stall predicate (session-wide): something was uploaded after the
     * last downstream byte (or after the session was built), and
     * downstream has now been silent for [stallMs]. Session-wide on
     * purpose: with many flows sharing the session, SOME downstream must
     * arrive within the window on a healthy session, while long-poll
     * flows alone never trigger it (their lastUp precedes lastDown). */
    internal fun muxWedged(now: Long, builtAt: Long, lastUp: Long, lastDown: Long, stallMs: Long): Boolean {
        if (builtAt <= 0L) return false
        val downRef = maxOf(lastDown, builtAt)
        return lastUp > downRef && now - downRef >= stallMs
    }

    /** Streak of consecutive slow-but-successful self-tests. A pinned mux
     *  session that merely SLOWS DOWN never trips [muxWedged] (bytes still
     *  trickle in), so the service counts slow tests with this and rotates
     *  the session when [shouldRotateForSlowness] fires. */
    internal fun slowStreakAfter(prevStreak: Int, durationMs: Long): Int =
        if (durationMs > SLOW_TEST_MS) prevStreak + 1 else 0

    internal fun shouldRotateForSlowness(streak: Int): Boolean = streak >= SLOW_STREAK_LIMIT

    private fun ensureMuxWatchdogStarted() {
        if (closed || !muxEffective()) return
        synchronized(sessionLock) {
            if (muxWatchdogThread != null || closed) return
            muxWatchdogThread = Thread({
                while (!closed) {
                    try { Thread.sleep(2_000) } catch (e: InterruptedException) { break }
                    if (closed) break
                    if (sessionDialer != null && sessionProbed &&
                        muxWedged(
                            System.currentTimeMillis(),
                            muxSessionBuiltMs, muxLastUpMs, muxLastDownMs, MUX_STALL_MS
                        )
                    ) {
                        resetMuxSession("download diam >${MUX_STALL_MS / 1000} dtk padahal ada upload — sesi macet")
                    }
                }
            }, "d2xray-mux-watchdog").apply { isDaemon = true; start() }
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
                muxSessionBuiltMs = System.currentTimeMillis()
                muxLastUpMs = muxSessionBuiltMs // the probing stream itself carried a payload
                muxLastDownMs = 0L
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

    /**
     * Chooses the server the session's UDP/DNS channel pins to, by PROBING
     * the candidates in health order and taking the first that answers a
     * real WS handshake. The old behaviour — pin to the first candidate in
     * list order, unprobed — put the channel on cfwv2ray-mod.pages.dev (a
     * zombie that accepts TCP+TLS but fails the WS upgrade) at every cold
     * start, because it is first in the server list; every DNS query then
     * paid a failed handshake plus a TCP fallback until the prober sorted
     * the fleet out minutes later (the "no internet at first, smooth after
     * a few minutes" complaint, worst right after switching profiles).
     * Probing costs one fast handshake per bad candidate, once per session.
     * When every probe fails the first candidate is returned anyway and the
     * channel's own error handling takes over, as before.
     */
    private fun pickUdpServer(): LbServer {
        val candidates = orderedCandidates(offset.getAndIncrement())
        for (server in candidates) {
            if (closed) break
            try {
                val ms = probeFn(concreteProfile(server))
                healthOf(server.host).lastLatencyMs = ms
                markOk(server.host)
                log("LB: server UDP/DNS dipilih lewat probe: ${server.host} ($ms ms)")
                return server
            } catch (t: Throwable) {
                log("LB: probe UDP ke ${server.host} gagal: ${t.javaClass.simpleName}: ${t.message}")
                markFailed(server.host)
            }
        }
        return candidates.first()
    }

    // ------------------------------------------------------------------
    // UDP
    // ------------------------------------------------------------------

    override fun openUdpChannel(): UdpChannel {
        if (servers.isEmpty()) throw IOException("cflb: server list is empty")
        ensureProberStarted()
        if (muxEffective()) {
            // UDP NEVER rides the mux session on this fleet: the Worker's
            // mux-UDP path is a black hole (its UDP relay is dead), while
            // plain VLESS UDP gets the working DoH treatment for port 53.
            // Riding mux made DNS starve ~15 s into every mux session.
            // Use a dedicated inner dialer whose profile has mux disabled
            // (its own WS connection, VLESS cmd-2 UDP). The dialer is
            // stateless for UDP — every channel lazily connects on first
            // send — so it can be cached and shared by all UDP flows.
            synchronized(sessionLock) {
                muxUdpDialer?.let { return wrapChannel(muxUdpServer!!, it.openUdpChannel()) }
            }
            // Probe-pick ONLY when no dialer is cached. (v0.4.3–v0.4.6 ran
            // the pick before this check, so EVERY new UDP flow — every
            // DNS query from a fresh source port — paid a 100–1300 ms
            // probe on the TUN reader thread and the whole connection
            // felt slow. The pick must happen once per dialer lifetime.)
            val picked = pickUdpServer()
            synchronized(sessionLock) {
                muxUdpDialer?.let { return wrapChannel(muxUdpServer!!, it.openUdpChannel()) }
                val server = picked
                val dialer = innerFactory(concreteProfile(server).copy(mux = false))
                muxUdpDialer = dialer
                muxUdpServer = server
                log("LB: UDP/DNS lewat koneksi non-mux ke ${server.host} (mux khusus TCP)")
                return wrapChannel(server, dialer.openUdpChannel())
            }
        }
        // Non-mux: one current inner dialer for all channels, chosen by
        // pickUdpServer() the first time (and again only after a channel
        // error retires it) — never re-probed while a dialer is cached.
        synchronized(sessionLock) {
            udpDialer?.let { return wrapChannel(udpServer!!, it.openUdpChannel()) }
        }
        val picked = pickUdpServer()
        synchronized(sessionLock) {
            udpDialer?.let { return wrapChannel(udpServer!!, it.openUdpChannel()) }
            val server = picked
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

    private fun wrapStream(
        server: LbServer,
        delegate: DuplexStream,
        initialBytes: Long = 0,
        onUp: (() -> Unit)? = null,
        onDown: (() -> Unit)? = null
    ): DuplexStream {
        return object : DuplexStream {
            // A stream that already moved data and then errors was almost
            // certainly torn down by the app itself (RST/FIN on a speculative
            // or finished connection closes the local socket, and the other
            // pump's blocked receive throws "Socket closed"). Marking the
            // host DEAD for that made servers flap mati/hidup every few
            // seconds. Only a stream that dies with ZERO bytes moved is
            // real evidence against the host.
            private var bytesMoved = initialBytes

            override fun send(data: ByteArray) {
                try {
                    delegate.send(data)
                    bytesMoved += data.size
                    onUp?.invoke()
                } catch (t: Throwable) {
                    if (bytesMoved == 0L) onStreamError(server)
                    throw t
                }
            }

            override fun receive(): ByteArray? {
                try {
                    val chunk = delegate.receive()
                    if (chunk != null) {
                        bytesMoved += chunk.size
                        onDown?.invoke()
                    }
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
        muxWatchdogThread?.interrupt()
        muxWatchdogThread = null
        synchronized(sessionLock) {
            try { sessionDialer?.close() } catch (t: Throwable) { /* ignore */ }
            try { udpDialer?.close() } catch (t: Throwable) { /* ignore */ }
            try { muxUdpDialer?.close() } catch (t: Throwable) { /* ignore */ }
            sessionDialer = null
            udpDialer = null
            muxUdpDialer = null
            sessionServer = null
            udpServer = null
            muxUdpServer = null
            sessionProbed = false
        }
    }

    companion object {
        const val PROBE_INTERVAL_MS = 30_000L
        const val MUX_STALL_MS = 8_000L

        /** A self-test slower than this counts as "slow" (healthy fleet
         *  tests land at ~0.1-2.5 s even through the bug front). */
        const val SLOW_TEST_MS = 4_000L

        /** Consecutive slow tests before the pinned session is rotated. */
        const val SLOW_STREAK_LIMIT = 2
        const val PROBE_TIMEOUT_MS = 6_000

        /** How long a persisted dead-host marking stays trusted. */
        const val DEAD_MEMORY_MS = 24 * 3600_000L

        /** Process-wide health memory shared by every dialer instance:
         * host -> (state, lastFailureAtMs). A VPN reconnect creates a new
         * dialer; without this, every connect re-learned from zero which
         * hosts are dead, and the first flows of every session paid for
         * that discovery with stalls. */
        private val sharedHealthLock = Object()
        private val sharedHealth = HashMap<String, Pair<Int, Long>>()

        /** Test-only escape hatch: clears the process-wide health memory
         * so independent test fleets in one process do not poison each
         * other. Production code never calls this. */
        fun resetSharedHealthForTests() {
            synchronized(sharedHealthLock) { sharedHealth.clear() }
        }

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
