package com.d2xray.app

import java.io.IOException
import java.util.TreeMap
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

/**
 * Transport-agnostic proxy plumbing for the TUN forwarder.
 *
 * [DuplexStream] is the byte-stream shape every protocol client in this
 * project already exposes (send / receive(): ByteArray? / close), so the
 * adapters below are one-liners. [UdpChannel] is a datagram channel; for
 * the per-target clients (VLESS / VMess / Trojan without mux) the channel
 * binds to the target of its first sendTo() — the forwarder creates one
 * channel per UDP flow, whose target never changes, so this is exact.
 * With mux, one [MuxClient.MuxUdpSession] is created per channel and
 * sendTo() targets are honored per packet.
 */
interface DuplexStream {
    fun send(data: ByteArray)
    /** Next chunk, blocking; null = EOF / closed. */
    fun receive(): ByteArray?
    fun close()
}

/** One UDP datagram with the endpoint it came from. */
data class UdpDatagram(val host: String, val port: Int, val data: ByteArray) {
    override fun equals(other: Any?): Boolean =
        other is UdpDatagram && host == other.host && port == other.port && data.contentEquals(other.data)
    override fun hashCode(): Int = 31 * (31 * host.hashCode() + port) + data.contentHashCode()
}

interface UdpChannel {
    fun sendTo(host: String, port: Int, data: ByteArray)
    /** Next datagram, blocking; null = closed. */
    fun receiveFrom(): UdpDatagram?
    fun close()
}

interface ProxyDialer {
    /** Opens a proxied TCP stream; throws on failure (the error surfaces). */
    fun openTcp(host: String, port: Int): DuplexStream

    /**
     * Opens a stream and delivers [firstPayload] as the stream's first
     * bytes. Implementations that can fold it into the proxy handshake's
     * first WebSocket message (one round trip less, like Xray) override
     * this; the default opens and sends.
     */
    fun openTcp(host: String, port: Int, firstPayload: ByteArray): DuplexStream {
        val s = openTcp(host, port)
        if (firstPayload.isNotEmpty()) s.send(firstPayload)
        return s
    }
    fun openUdpChannel(): UdpChannel
    /** Releases shared resources (the shared mux connection, if any). */
    fun close()
}

/** Builds the protocol clients for one [Profile]. */
class ProfileDialer(
    private val profile: Profile,
    private val log: (String) -> Unit = {},
    private val dnsttTransportOverride: DnsttDnsTransport? = null,
    /** Test hook (round-3 death rig): builds the DNS transport for a
     *  given resolver endpoint, so resolver rotation is exercisable
     *  in-memory. Null in production. */
    private val dnsttTransportFactory: ((String) -> DnsttDnsTransport)? = null,
    /** v0.4.37: detected operator-DNS endpoints for expanding the
     *  "operator" resolver token (see DnsDetect.OPERATOR_TOKEN).
     *  Supplied by D2VpnService (needs a Context); empty in tests. */
    private val operatorResolvers: () -> List<String> = { emptyList() },
    /** v0.4.38: automatic airplane-mode recovery (root; see
     *  AirplaneRecovery.kt). Null in tests / when not wired. */
    private val airplaneRecovery: AirplaneRecovery? = null,
    /** v0.4.40: airplane trigger mode, read live every watchdog
     *  tick (Settings). RECONNECT_FIRST = v0.4.38/39 behavior
     *  (toggle only after a full failed rebuild cycle); DIRECT =
     *  toggle once the session has been failing for
     *  [airplaneDirectDelaySec] seconds. */
    private val airplaneTriggerMode: () -> AirplaneTriggerMode =
        { AirplaneTriggerMode.RECONNECT_FIRST },
    /** v0.4.40: direct-mode delay in seconds, read live. */
    private val airplaneDirectDelaySec: () -> Int =
        { AirplaneRecovery.DEFAULT_DIRECT_DELAY_SEC },
    /** v0.4.41: direct-mode episode timer, owned by the VPN
     *  supervisor and SHARED across reconnect attempts — a fresh
     *  trigger per attempt meant a connect-die-reconnect loop
     *  restarted the failure episode every attempt and the
     *  configured delay never accumulated. */
    private val airplaneDirectTrigger: AirplaneDirectTrigger =
        AirplaneDirectTrigger(),
    /** v0.4.42: nativeLibraryDir for embedded cloudflared (sshcf). */
    private val nativeLibDir: String = ""
) : ProxyDialer {

    private val muxLock = Object()

    /**
     * v0.4.29: the mux POOL — [MUX_POOL_SIZE] independent slots, each a
     * full session lifecycle of its own (current handle, prewarmed
     * spare, single-flight build, draining retirees), all guarded by
     * muxLock. Before, every flow squeezed through ONE mux WebSocket:
     * on the user's lossy 2 Mbps SIM one hiccup head-of-line-blocked
     * every flow, upload bursts strangled the shared pipe and
     * retransmits piled up (2026-12-08 06:52 log: upload 1.23 MB >
     * download 1005 KB, rates frozen at 26 B/s both ways, flows dying
     * at ~12 s with ~1.5 KB down — while no session died and the
     * self-tests stayed green). New streams are placed on the live
     * session with the fewest active streams (see muxForNewStream),
     * so no single pipe carries — or chokes — everything.
     */
    private val muxSlots = Array(MUX_POOL_SIZE) { MuxSlot(it) }

    private companion object {
        /** Rotate a mux session after this many counted operations (platform cap is 50). */
        const val MUX_OP_BUDGET = 40
        /** Start building the replacement session in the background at this many ops. */
        const val MUX_PREWARM_AT = 20
        /** A retiring mux session is force-closed this long after rotation at the latest. */
        const val MUX_RETIRE_MAX_MS = 600_000L
        /** Max total time a stream waits for the single-flight session build. */
        const val MUX_BUILD_WAIT_MS = 60_000L
        /** v0.4.29: parallel mux sessions in the pool (fixed for this build). */
        const val MUX_POOL_SIZE = 4
        /** v0.4.36 DNSTT death watchdog: response silence that, with
         *  enough unanswered queries, declares a healthy session dead. */
        const val DNSTT_DEATH_SILENCE_MS = 12_000L
        const val DNSTT_DEATH_MIN_QUERIES = 40
        /** Cold session (probe never answered) rotation delay. */
        const val DNSTT_COLD_DEATH_MS = 25_000L
        /** Pause before the watchdog retries after a full failed cycle. */
        const val DNSTT_REBUILD_COOLDOWN_MS = 20_000L
        /** v0.4.40 direct mode: minimum silence + unanswered queries
         *  before a once-healthy session counts as "failing" (the
         *  user-configured delay then paces the toggle itself). */
        const val DNSTT_DIRECT_MIN_SILENCE_MS = 3_000L
        const val DNSTT_DIRECT_MIN_QUERIES = 3
        /** v0.4.41: continuous healthy evidence required before a
         *  direct-mode failure episode (and the recovery bounds)
         *  reset. A momentary probe answer is not enough. */
        const val DNSTT_SUSTAINED_HEALTHY_MS = 4_000L
    }

    @Volatile private var dialerClosed = false
    private val dialOkCount = AtomicInteger(0)

    /**
     * v0.4.31 bug-front failover (see FrontFailover.kt): the candidate
     * dial targets for this profile — dialOverride, address, host, sni
     * deduped. Null when there is only one possible front (nothing to
     * fail over to) or the transport is not WebSocket. Only the dial
     * target changes per candidate; Host header and TLS SNI always
     * stay as the profile says. LB profiles inherit this per pinned
     * host, because their inner dialers ARE ProfileDialers whose
     * concrete profile carries the bug as address/dialOverride and the
     * list entry as host/sni.
     */
    private val frontPicker: FrontPicker? = run {
        if (profile.network == "ws" && profile.security != "reality" &&
            (profile.protocol == "vless" || profile.protocol == "vmess" || profile.protocol == "trojan")
        ) {
            val candidates = FrontCandidates.build(
                profile.dialOverride, profile.address, profile.host, profile.sni
            )
            if (candidates.size > 1) FrontPicker(candidates, log = log) else null
        } else {
            null
        }
    }

    /** The candidate the most recent lazy (UDP) client was built for. */
    @Volatile private var lastFrontCandidate: String = profile.address

    /** Profile copy dialing [candidate] (the profile itself when it IS the address). */
    private fun frontProfileFor(candidate: String): Profile =
        if (candidate == profile.address) profile else profile.copy(address = candidate)

    /** Profile for a lazy client: dials the picker's current best front. */
    private fun frontProfile(): Profile {
        val picker = frontPicker ?: return profile
        val candidate = picker.best()
        lastFrontCandidate = candidate
        return frontProfileFor(candidate)
    }

    /** A lazy (UDP) open failed: blame the front that client was built for. */
    private fun noteFrontFailure() {
        frontPicker?.noteFailure(lastFrontCandidate)
    }

    private val dnsttLock = Object()
    private var dnstt: DnsttClient? = null
    /** Index into [dnsttResolverCandidates] of the live session. */
    private var dnsttResolverIndex = 0
    private var dnsttWatchdog: Thread? = null
    /** Earliest next watchdog rebuild (cooldown after a failed cycle). */
    @Volatile private var dnsttRebuildCooldownUntilMs = 0L
    /** v0.4.41 sustained-health tracking (watchdog thread only):
     *  when the session started looking healthy (probe answered +
     *  no failure evidence), and whether that sustained health has
     *  already reset the direct episode / recovery bounds. */
    private var dnsttHealthySinceMs = 0L
    private var dnsttSustainedNoted = false

    /**
     * One pool slot (v0.4.29): the full per-session lifecycle state
     * that used to live on the dialer for the single session — the
     * current handle, its prewarmed replacement, the ONE synchronous
     * build in flight for this slot (v0.4.26 single-flight, per slot),
     * and the handles draining after rotation. All fields are guarded
     * by the dialer's muxLock. Log lines for a slot are tagged with
     * [tag] ("Mux[s1]" .. "Mux[s4]").
     */
    private class MuxSlot(val index: Int) {
        val tag = "s${index + 1}"
        var handle: MuxHandle? = null
        var prewarmed: MuxHandle? = null
        var prewarming = false
        var buildInFlight: CompletableFuture<MuxHandle>? = null
        val retiring = mutableListOf<MuxHandle>()

        /** Streams still open on this slot (current + draining handles). */
        fun load(): Int {
            var n = handle?.active?.get() ?: 0
            for (h in retiring) n += h.active.get()
            return n
        }
    }

    /**
     * One mux session and its platform-budget bookkeeping.
     *
     * A mux WebSocket is ONE Cloudflare Worker invocation, and an
     * invocation has a LIFETIME budget of 50 subrequests: every
     * sub-stream's connect() and every DNS fetch on the server burns
     * one. At the budget the server starts ENDing every NEW stream
     * while established streams keep flowing — the classic "mux
     * lancar tapi gak awet, lama-lama macet" jam (proven live
     * 2026-12-07: sequential streams #1–#49 OK, #50+ all END/ERR,
     * on both the original fleet script and the muxfix candidate).
     * A mux session is therefore a consumable: after [MUX_OP_BUDGET]
     * operations, NEW streams move to a fresh MuxClient (new WS =
     * new invocation = fresh budget) and the old client drains —
     * it is closed when its last stream ends, hard-capped so a
     * leaked stream cannot pin it forever.
     */
    private class MuxHandle(val client: MuxClient, val slotIndex: Int) {
        val ops = AtomicInteger(0)
        val active = AtomicInteger(0)
        val bornAt = System.currentTimeMillis()
        @Volatile var retiring = false

        /**
         * Atomically claim one op of this session's budget. Returns false
         * (claiming nothing) once [MUX_OP_BUDGET] ops are taken, so [ops]
         * can NEVER pass the budget no matter how many threads race —
         * v0.4.26. Before, the budget check and the increment lived in
         * different places and a burst of simultaneous streams overshot
         * the session past the platform's hard cap of 50 subrequests.
         */
        fun tryReserveOp(): Boolean {
            while (true) {
                val cur = ops.get()
                if (cur >= MUX_OP_BUDGET) return false
                if (ops.compareAndSet(cur, cur + 1)) return true
            }
        }
    }

    /**
     * One mux UDP session bound to the [MuxHandle] that carries it
     * (v0.4.28). A UDP channel outlives individual mux sessions: when
     * its handle's op budget is spent, the channel abandons this slot
     * and opens a fresh one on the replacement handle (see
     * muxUdpChannelAdapter). [retired] tells a receiveFrom() blocked on
     * this session that its EOF is a migration, not a death, so it must
     * follow the channel to the new slot instead of reporting EOF.
     * [doneOnce] guards the handle's active-count release.
     */
    private class MuxUdpSlot(val handle: MuxHandle, val session: MuxClient.MuxUdpSession) {
        @Volatile var retired = false
        val doneOnce = AtomicBoolean(false)
    }

    private fun buildMuxClient(forProfile: Profile): MuxClient =
        when (forProfile.protocol) {
            "vless" -> MuxClient(forProfile, log)
            "vmess" -> MuxClient.overVmess(forProfile, log)
            "trojan" -> MuxClient.overTrojan(forProfile, log)
            else -> throw IllegalArgumentException("Mux is not supported for ${forProfile.protocol}")
        }

    private fun newMuxClient(): MuxClient {
        val picker = frontPicker
        if (picker == null) {
            val m = buildMuxClient(profile)
            m.connect() // throws on failure: surfaced to the caller, no fallback
            return m
        }
        // v0.4.31: a NEW mux session is built on the currently-best
        // front; a front whose connect/handshake fails enters cooldown
        // and the build fails over to the next candidate. Existing
        // healthy sessions are never torn down by this — the picker is
        // only consulted when a session is (re)built.
        return picker.tryWith { candidate ->
            val m = buildMuxClient(frontProfileFor(candidate))
            try {
                m.connect()
            } catch (t: Throwable) {
                try { m.close() } catch (ignored: Throwable) { /* ignore */ }
                throw t
            }
            m
        }
    }

    /** Reap retired handles (all slots) that drained or overstayed. Caller holds muxLock. */
    private fun reapRetiringLocked() {
        val now = System.currentTimeMillis()
        for (slot in muxSlots) {
            val it = slot.retiring.iterator()
            while (it.hasNext()) {
                val h = it.next()
                if (h.active.get() <= 0 || now - h.bornAt > MUX_RETIRE_MAX_MS) {
                    try { h.client.close() } catch (t: Throwable) { /* ignore */ }
                    it.remove()
                }
            }
        }
    }

    /**
     * Retire [slot]'s current handle (budget spent or server-killed),
     * once, with the slot-tagged log line. The handle keeps draining
     * its live streams; new streams move elsewhere. Caller holds
     * muxLock.
     *
     * v0.4.25: a handle the server killed (reader EOF) is retired like
     * a spent one — before, it stayed current and new streams were
     * written into its corpse, so dials failed or hung for minutes
     * ("Terputus — menyambung ulang…" after ~5 min of video,
     * 2026-12-07 20:02 log).
     */
    private fun retireCurrentLocked(slot: MuxSlot) {
        val cur = slot.handle ?: return
        if (!cur.retiring) {
            cur.retiring = true
            slot.retiring.add(cur)
            if (cur.client.isAlive()) {
                log("Mux[${slot.tag}]: sesi mencapai batas operasi (${cur.ops.get()}) — stream baru pindah ke sesi baru, sesi lama dibiarkan menyelesaikan stream-nya")
            } else {
                log("Mux[${slot.tag}]: sesi mati (ditutup server) — stream baru pindah ke sesi baru")
            }
        }
        slot.handle = null
    }

    /** Install [slot]'s prewarmed spare as its current handle if it is
     * still alive. Caller holds muxLock. */
    private fun promotePrewarmedLocked(slot: MuxSlot): Boolean {
        val pw = slot.prewarmed ?: return false
        slot.prewarmed = null
        if (pw.client.isAlive()) {
            slot.handle = pw
            return true
        }
        // Prewarmed session died while idling (server closes
        // stream-less WS): discard it; the caller builds synchronously.
        try { pw.client.close() } catch (t: Throwable) { /* ignore */ }
        return false
    }

    /**
     * Maintenance + placement, caller holds muxLock: retire every
     * slot's spent/dead current handle, promote ready spares, then
     * reserve one op on the best live handle — fewest active streams,
     * tie-break fewest reserved ops, then lowest slot index. Returns
     * null when no slot currently has a reservable handle (every slot
     * is empty or building); the caller then builds or waits.
     */
    private fun pickReservableLocked(): MuxHandle? {
        for (slot in muxSlots) {
            val cur = slot.handle
            if (cur != null && (!cur.client.isAlive() || cur.ops.get() >= MUX_OP_BUDGET)) {
                retireCurrentLocked(slot)
            }
            if (slot.handle == null) promotePrewarmedLocked(slot)
        }
        val candidates = muxSlots
            .mapNotNull { s -> s.handle?.takeIf { it.client.isAlive() }?.let { s to it } }
            .sortedWith(
                compareBy<Pair<MuxSlot, MuxHandle>> { it.second.active.get() }
                    .thenBy { it.second.ops.get() }
                    .thenBy { it.first.index }
            )
        for ((_, h) in candidates) {
            if (h.tryReserveOp()) {
                maybeStartPrewarm(h)
                return h
            }
        }
        return null
    }

    /**
     * The handle a new stream should ride, with one op ALREADY
     * RESERVED on it. Callers must NOT count the op again — reservation
     * is the only counting for stream/session opens, and it is atomic
     * (see [MuxHandle.tryReserveOp]).
     *
     * v0.4.29: PLACEMENT over the pool. The handle comes from the live
     * pool session with the fewest active streams (tie-break: fewest
     * reserved ops), so flows spread over [MUX_POOL_SIZE] independent
     * WebSockets instead of queueing behind one pipe's head-of-line.
     * A stream stays on its session for its whole life; if that
     * session dies, only its own flows see it (v0.4.25 retirement is
     * per slot now). When no session can take the stream, an empty
     * slot is claimed and built in parallel with the other slots'
     * builds (one builder per slot — the v0.4.26 single-flight rule,
     * per slot); only when every slot is already building does a
     * dial wait on an in-flight build.
     *
     * v0.4.26: before, this function only CHECKED `ops < budget` and the
     * call sites incremented afterwards. During a burst (mode switch /
     * cold start: every app reconnects + DNS floods at once) dozens of
     * streams passed the check on the same handle before the increments
     * landed, so a session overshot past the platform's hard cap of 50
     * subrequests (user log 2026-12-07 20:59: a session retired at 53
     * ops; streams #50+ were rejected by the server and hung, retries
     * burned more ops, and rotations stormed — 8 rotations in one
     * second). In steady use streams trickle, so it only ever bit right
     * after a mode switch or cold start. Also v0.4.26: when a
     * replacement must be built synchronously, exactly ONE thread builds
     * it (single-flight via the slot's build future); the others wait
     * for that build instead of building their own and discarding the
     * losers, or piling onto the spent session.
     *
     * v0.4.24: the replacement session is built in the BACKGROUND once
     * the current one passes [MUX_PREWARM_AT] ops, and any synchronous
     * build happens OUTSIDE muxLock. Before, newMuxClient() connected
     * (1+ s on a slow SIM) while holding the lock — at cold start the
     * op budget burned in seconds (every app stream + every DNS
     * datagram counts), so every dial in the app queued behind
     * back-to-back 1-second connects and the whole phone felt frozen
     * until the storm passed.
     */
    private fun muxForNewStream(): MuxHandle {
        var waitDeadlineMs = 0L
        while (true) {
            var awaitFuture: CompletableFuture<MuxHandle>? = null
            var buildSlot: MuxSlot? = null
            var buildFuture: CompletableFuture<MuxHandle>? = null
            synchronized(muxLock) {
                if (dialerClosed) throw IOException("ProfileDialer is closed")
                reapRetiringLocked()
                val pick = pickReservableLocked()
                if (pick != null) return pick
                // No reservable handle anywhere. Prefer claiming an
                // empty slot and building there (builds on distinct
                // slots run in parallel — a burst warms the whole pool
                // at once); wait on an in-flight build only when every
                // empty slot is already building one.
                val empty = muxSlots.filter { it.handle == null && it.buildInFlight == null }
                if (empty.isNotEmpty()) {
                    val s = empty.minWithOrNull(
                        compareBy<MuxSlot> { it.load() }.thenBy { it.index }
                    )!!
                    val f = CompletableFuture<MuxHandle>()
                    s.buildInFlight = f
                    buildSlot = s
                    buildFuture = f
                } else {
                    awaitFuture = muxSlots.firstNotNullOfOrNull { it.buildInFlight }
                }
            }

            val bs = buildSlot
            val bf = buildFuture
            if (bs != null && bf != null) {
                // Single builder for this slot: connect OUTSIDE muxLock
                // so other dials keep flowing, then install as the
                // slot's current handle.
                val client = try {
                    newMuxClient()
                } catch (t: Throwable) {
                    synchronized(muxLock) {
                        if (bs.buildInFlight === bf) bs.buildInFlight = null
                    }
                    bf.completeExceptionally(t)
                    throw t
                }
                val h = MuxHandle(client, bs.index)
                var installed = false
                synchronized(muxLock) {
                    if (bs.buildInFlight === bf) {
                        bs.buildInFlight = null
                        if (!dialerClosed && bs.handle == null) {
                            bs.handle = h
                            installed = true
                        }
                    }
                }
                if (!installed) {
                    // Superseded while building (dialer closed, or a
                    // prewarmed handle was installed meanwhile): discard
                    // our build instead of leaking the connection.
                    try { client.close() } catch (t: Throwable) { /* ignore */ }
                }
                bf.complete(h)
                continue // loop back and reserve an op on a fresh handle
            }

            // Waiter: block until a builder finishes, then loop back
            // and place the stream. If the build failed, the loop makes
            // one of the waiters the next builder. The wait is bounded
            // by MUX_BUILD_WAIT_MS overall, so a wedged builder can
            // never hang a dial forever.
            val af = awaitFuture ?: continue
            if (waitDeadlineMs == 0L) waitDeadlineMs = System.currentTimeMillis() + MUX_BUILD_WAIT_MS
            val remaining = waitDeadlineMs - System.currentTimeMillis()
            if (remaining <= 0) throw IOException("Mux: menunggu sesi baru terlalu lama")
            try {
                af.get(remaining, TimeUnit.MILLISECONDS)
            } catch (e: ExecutionException) {
                // Build failed: loop; one waiter becomes the next builder.
            } catch (e: TimeoutException) {
                // Deadline hit inside get(): loop; the check above throws.
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw IOException("Mux: terinterupsi saat menunggu sesi baru", e)
            }
        }
    }

    /**
     * Kick off the background prewarm once [h] (its slot's current
     * handle) passes [MUX_PREWARM_AT] ops. Called from muxForNewStream
     * (already holding muxLock — synchronized is reentrant) and from
     * the mux UDP channel's per-datagram path (v0.4.28), so a DNS-heavy
     * session also gets its replacement built before the budget runs
     * out. Per slot since v0.4.29.
     */
    private fun maybeStartPrewarm(h: MuxHandle) {
        synchronized(muxLock) {
            val slot = muxSlots[h.slotIndex]
            if (h === slot.handle && h.ops.get() >= MUX_PREWARM_AT && slot.prewarmed == null && !slot.prewarming && slot.buildInFlight == null) {
                slot.prewarming = true
                startMuxPrewarm(slot, h)
            }
        }
    }

    /** Builds the slot's next mux session on a background thread (see muxForNewStream). */
    private fun startMuxPrewarm(slot: MuxSlot, forHandle: MuxHandle) {
        Thread({
            val client = try {
                newMuxClient()
            } catch (t: Throwable) {
                synchronized(muxLock) { slot.prewarming = false }
                return@Thread
            }
            synchronized(muxLock) {
                slot.prewarming = false
                if (slot.handle === forHandle && !forHandle.retiring && forHandle.client.isAlive() && slot.prewarmed == null) {
                    slot.prewarmed = MuxHandle(client, slot.index)
                } else {
                    try { client.close() } catch (t: Throwable) { /* ignore */ }
                }
            }
        }, "d2xray-mux-prewarm-${slot.tag}").apply { isDaemon = true; start() }
    }

    /**
     * v0.4.27: eager mux warmup — build the first mux session in the
     * background the moment the VPN starts, instead of lazily on the
     * first app stream. Before, every stream and DNS query arriving in
     * the first seconds queued behind that one build, i.e. behind the
     * full TCP+TLS+WS+protocol handshake (user log 2026-12-07 21:14:
     * VPN up :00, apps fire SYNs + DNS at :01, but the first Dial OK
     * lands at :03 — 2277 ms and 2080 ms — and the first DNS replies
     * land at :03 too; everything after :03 runs at 97/27 ms).
     * DarkTunnel feels instant on connect because its core establishes
     * the transport eagerly, not on first traffic; this copies that.
     *
     * v0.4.29: the warmup warms the WHOLE pool — one background builder
     * thread per slot (4 independent handshakes in parallel), each
     * reusing its slot's single-flight machinery exactly like
     * [muxForNewStream]: it claims the slot's build future and installs
     * the finished session as the slot's current handle WITHOUT
     * reserving an op (the handle is born with ops == 0). A stream that
     * arrives while a warmup build is in flight waits on that slot's
     * future exactly like a rotation waiter — never a duplicate build,
     * never an op overshoot. A failed slot warmup only logs and leaves
     * the slot clean, so traffic retries through the normal lazy path.
     * The call itself never blocks: TunForwarder.start() returns
     * immediately. Called once from TunForwarder.start().
     */
    fun warmupMuxAsync() {
        if (!profile.mux) return
        if (profile.network == "dnstt") return // DNSTT never touches the mux sessions
        val jobs = mutableListOf<Pair<MuxSlot, CompletableFuture<MuxHandle>>>()
        synchronized(muxLock) {
            if (dialerClosed) return
            for (slot in muxSlots) {
                val cur = slot.handle
                if (cur != null && !cur.client.isAlive()) {
                    // Dead current handle: retire it exactly like
                    // muxForNewStream does, so the warmup build can
                    // take its place instead of being discarded.
                    retireCurrentLocked(slot)
                }
                if (slot.handle != null) continue // a live session already exists
                if (slot.prewarmed != null) continue // a ready spare already exists
                if (slot.buildInFlight != null) continue // a build is already running
                val f = CompletableFuture<MuxHandle>()
                slot.buildInFlight = f
                jobs.add(slot to f)
            }
        }
        for ((slot, future) in jobs) {
            Thread({
                val client = try {
                    newMuxClient()
                } catch (t: Throwable) {
                    synchronized(muxLock) {
                        if (slot.buildInFlight === future) slot.buildInFlight = null
                    }
                    future.completeExceptionally(t)
                    log("Mux[${slot.tag}]: warmup gagal: ${t.javaClass.simpleName}: ${t.message} — sesi dibangun pas stream pertama datang")
                    return@Thread
                }
                val h = MuxHandle(client, slot.index)
                var installed = false
                synchronized(muxLock) {
                    if (slot.buildInFlight === future) {
                        slot.buildInFlight = null
                        if (!dialerClosed && slot.handle == null) {
                            slot.handle = h
                            installed = true
                        }
                    }
                }
                if (installed) {
                    log("Mux[${slot.tag}]: warmup selesai — sesi siap sebelum stream pertama")
                } else {
                    // Superseded while building (dialer closed, or a
                    // handle was installed meanwhile): discard instead
                    // of leaking the connection.
                    try { client.close() } catch (t: Throwable) { /* ignore */ }
                }
                future.complete(h)
            }, "d2xray-mux-warmup-${slot.tag}").apply { isDaemon = true; start() }
        }
    }

    private fun muxStreamDone(h: MuxHandle) {
        if (h.active.decrementAndGet() <= 0 && h.retiring) {
            synchronized(muxLock) {
                if (muxSlots[h.slotIndex].retiring.remove(h)) {
                    try { h.client.close() } catch (t: Throwable) { /* ignore */ }
                }
            }
        }
    }

    private fun muxStreamAdapter(handle: MuxHandle, stream: MuxClient.MuxStream): DuplexStream {
        handle.active.incrementAndGet()
        val done = AtomicBoolean(false)
        fun markDone() { if (done.compareAndSet(false, true)) muxStreamDone(handle) }
        return object : DuplexStream {
            override fun send(data: ByteArray) = stream.send(data)
            override fun receive(): ByteArray? {
                val r = stream.receive()
                if (r == null) markDone()
                return r
            }
            override fun close() {
                try { stream.close() } finally { markDone() }
            }
        }
    }

    /**
     * The mux UDP channel: a sequence of [MuxUdpSlot]s, one per mux
     * session, migrating as sessions rotate.
     *
     * v0.4.28: the server charges ONE subrequest PER DNS QUERY, not per
     * mux UDP session (measured live 2026-12-07, TestMuxKillPoint on the
     * VPS: on one shared mux UDP session, queries die at ~50 — the
     * server does a DoH fetch per query). The pre-v0.4.28 adapter was
     * bound to its birth handle forever: it reserved one op per
     * datagram but IGNORED a failed reservation and kept sending on the
     * spent session ("dropping user DNS would be worse"). So a
     * long-lived DNS channel poured unlimited queries into one session
     * while the client-side count sat at 40 — the server crossed its
     * hard cap of 50, started failing ops per-op on a WS that still
     * looked alive, and the phone's sessions died in a 1–3 s cadence
     * with streams failing and NO "(40)" rotation line ever printed
     * (user log 2026-12-07 21:32) — the channel path never went near
     * muxForNewStream again after creation.
     *
     * Now every datagram reserves an op FIRST, on the handle that will
     * carry it (slot creation reserves one more for the UDP session
     * open itself, matching the server's per-open charge). When the
     * reservation fails — budget spent or session dead — the datagram
     * MIGRATES: the slot is abandoned and a fresh UDP session is opened
     * on the replacement handle, waiting out the single-flight build
     * inside muxForNewStream when one is in flight. Nothing is ever
     * sent on a session whose budget is spent.
     */
    private fun muxUdpChannelAdapter(): UdpChannel {
        return object : UdpChannel {
            private val lock = Object()
            private var slot: MuxUdpSlot? = null // guarded by lock
            private var closedCh = false // guarded by lock

            /** Fresh slot on the current (or a newly built) mux handle. */
            private fun buildSlot(): MuxUdpSlot {
                val handle = muxForNewStream() // reserves 1 op: the UDP session open
                val session = handle.client.openUdpSession()
                handle.active.incrementAndGet()
                return MuxUdpSlot(handle, session)
            }

            private fun releaseSlot(s: MuxUdpSlot) {
                if (s.doneOnce.compareAndSet(false, true)) muxStreamDone(s.handle)
            }

            /** Retire [s]: flag first (so a blocked receiveFrom reads the
             * EOF as a migration, not a death), then close + release. */
            private fun retireSlot(s: MuxUdpSlot) {
                s.retired = true
                try { s.session.close() } catch (t: Throwable) { /* ignore */ }
                releaseSlot(s)
            }

            /** The current slot, building the first one if needed. The
             * build runs OUTSIDE the lock: it can wait out a rotation. */
            private fun currentSlot(): MuxUdpSlot {
                synchronized(lock) {
                    if (closedCh) throw IOException("Mux UDP channel is closed")
                    slot?.let { return it }
                }
                val built = buildSlot()
                synchronized(lock) {
                    if (closedCh) {
                        retireSlot(built)
                        throw IOException("Mux UDP channel is closed")
                    }
                    val existing = slot
                    if (existing != null) {
                        // Defensive: a second sender installed one first
                        // (sends are single-threaded per flow in practice).
                        retireSlot(built)
                        return existing
                    }
                    slot = built
                    lock.notifyAll()
                    return built
                }
            }

            override fun sendTo(host: String, port: Int, data: ByteArray) {
                while (true) {
                    val s = currentSlot()
                    // One server op per datagram (per DNS query): reserve
                    // BEFORE sending, on the carrying handle.
                    if (s.handle.client.isAlive() && s.handle.tryReserveOp()) {
                        maybeStartPrewarm(s.handle)
                        s.session.sendTo(host, port, data)
                        return
                    }
                    // Budget spent (or the session died): abandon the
                    // slot and loop — the fresh slot is built on the
                    // replacement handle. Only the thread that still
                    // sees [s] as current performs the swap.
                    var doomed: MuxUdpSlot? = null
                    synchronized(lock) {
                        if (slot === s) {
                            slot = null
                            doomed = s
                        }
                    }
                    doomed?.let { retireSlot(it) }
                }
            }

            override fun receiveFrom(): UdpDatagram? {
                while (true) {
                    val s: MuxUdpSlot
                    synchronized(lock) {
                        // The first slot is created lazily by the first
                        // sendTo, but the forwarder starts this pump
                        // BEFORE that send — a null here would be read
                        // as EOF and kill the pump (the v0.2.8 DNS
                        // starvation bug). Wait for the slot instead.
                        while (slot == null && !closedCh) {
                            try { lock.wait(100) } catch (e: InterruptedException) { return null }
                        }
                        if (closedCh) return null
                        s = slot ?: return null
                    }
                    val r = s.session.receiveFrom()
                    if (r != null) return UdpDatagram(r.host, r.port, r.data)
                    // This slot's session ended. retireSlot flags the
                    // slot BEFORE closing its session, so a retired slot
                    // means a migration happened under us: follow the
                    // channel to its replacement slot, do NOT report EOF.
                    var genuineDeath = false
                    synchronized(lock) {
                        if (closedCh) return null
                        if (!s.retired) {
                            if (slot === s) slot = null
                            genuineDeath = true
                        }
                    }
                    if (genuineDeath) {
                        // The server EOF'd the mux session itself:
                        // report EOF exactly as before (the flow's DNS
                        // watchdog / teardown takes it from there); the
                        // next send builds a fresh slot.
                        releaseSlot(s)
                        return null
                    }
                    // Migrated: loop back and read from the new slot
                    // (waiting above if its build is still in flight).
                }
            }

            override fun close() {
                var doomed: MuxUdpSlot? = null
                synchronized(lock) {
                    if (closedCh) return
                    closedCh = true
                    doomed = slot
                    slot = null
                    lock.notifyAll()
                }
                doomed?.let { retireSlot(it) }
            }
        }
    }

    // ------------------------------------------------------------------
    // DNSTT (network == "dnstt", VLESS only): one shared DnsttClient
    // session per dialer; every flow is one smux stream on it, and the
    // VLESS handshake runs over that stream. Mirrors the mux lifecycle.
    // ------------------------------------------------------------------

    /**
     * Resolver rotation candidates (v0.4.36): every entry the profile
     * lists (previously only the first was ever used), then — UDP
     * only — public fallbacks. Rotation is a secondary evasion: the
     * primary is the rebuild itself (fresh UDP socket = new source
     * port/NAT flow, fresh ClientID), which is what an airplane-mode
     * toggle was providing by hand. Each candidate is probe-verified
     * on rebuild, so a candidate that cannot reach the tunnel domain
     * (e.g. a public resolver for a direct-IP preset with no DNS
     * delegation) is skipped within one probe timeout.
     */
    private fun dnsttResolverCandidates(): List<String> {
        val listed = DnsDetect.expandResolvers(
            profile.dnsttResolvers,
            try { operatorResolvers() } catch (t: Throwable) { emptyList() }
        )
        val base = listed.ifEmpty { listOf(DnsttClient.DEFAULT_ENDPOINT) }
        if (profile.dnsttTransport.ifBlank { "udp" }.lowercase() != "udp") return base
        return (base + listOf("1.1.1.1:53", "8.8.8.8:53")).distinct()
    }

    /** Builds + connects one DNSTT session on [endpoint]. Caller holds dnsttLock. */
    private fun buildDnsttLocked(endpoint: String, probeTimeoutMs: Long): DnsttClient {
        val pubKey = decodeHexOrNull(profile.dnsttPubKey)
        if (profile.dnsttPubKey.isNotBlank() && pubKey == null) {
            log("DNSTT: pubkey di profil tidak valid (harus 64 hex) — lanjut mode keyless")
        }
        val c = DnsttClient(
            domain = profile.dnsttDomain.ifBlank { profile.address },
            endpoint = endpoint,
            transportKind = profile.dnsttTransport.ifBlank { "udp" },
            qtype = DnsttQTypes.numericFor(profile.dnsttQtype),
            serverPublicKey = pubKey,
            transportOverride = dnsttTransportFactory?.invoke(endpoint) ?: dnsttTransportOverride,
            log = log
        )
        c.connect(probeTimeoutMs) // throws on failure: surfaced, session not cached
        return c
    }

    private fun sharedDnstt(): DnsttClient {
        synchronized(dnsttLock) {
            dnstt?.let { return it }
            val candidates = dnsttResolverCandidates()
            dnsttResolverIndex = 0
            val c = buildDnsttLocked(candidates[0], probeTimeoutMs = 10_000L)
            dnstt = c
            startDnsttWatchdogLocked()
            return c
        }
    }

    /** Test hook (round-3 death rig): the live shared session. */
    internal fun sharedDnsttForTest(): DnsttClient = sharedDnstt()

    /**
     * Death watchdog (v0.4.36, round-3 fix). Before this, a DNSTT
     * session whose path went silent (resolver per-flow limiting
     * after a query burst — on-device: smooth, ~5 Shorts, dead,
     * revived only by airplane toggle) wedged indefinitely:
     * openStream() never throws into a blackholed pipe (writes queue
     * locally), so the rebuild-on-throw path never fired; revival
     * waited for the smux keepalive timeout (120 s) or the VPN
     * self-test escalation (~5 fails x ~32 s, Auto Reconnect only).
     * The fork client self-heals (8 s QTYPE timeout, retry loop);
     * now so do we: a healthy session with >=12 s of response
     * silence while >=40 queries went unanswered, or a cold session
     * whose probe never answered after 25 s, is torn down and
     * rebuilt — fresh socket/source port, fresh ClientID, next
     * resolver candidate, probe-verified, cycling candidates until
     * one answers. Existing streams die with the old session (apps
     * retry, same as an airplane toggle); new flows use the new one.
     */
    private fun startDnsttWatchdogLocked() {
        if (dnsttWatchdog?.isAlive == true) return
        dnsttWatchdog = Thread({
            while (!dialerClosed) {
                try {
                    Thread.sleep(1_000)
                } catch (e: InterruptedException) {
                    return@Thread
                }
                try {
                    dnsttWatchdogTick()
                } catch (t: Throwable) {
                    log("DNSTT watchdog error: ${t.javaClass.simpleName}: ${t.message}")
                }
            }
        }, "dnstt-watchdog").apply { isDaemon = true; start() }
    }

    /**
     * When the current DNSTT failure evidence began (v0.4.40 direct
     * mode; evidence reworked v0.4.41), or null when the session is
     * not failing:
     *  - cold session (probe never answered, never healthy): failing
     *    since the session started;
     *  - otherwise: failing since the last downstream DATA packet,
     *    but only with real evidence — at least
     *    [DNSTT_DIRECT_MIN_SILENCE_MS] without data AND at least
     *    [DNSTT_DIRECT_MIN_QUERIES] data-bearing queries sent since
     *    that data. v0.4.40 keyed this on the last counted DNS
     *    *response*, so sporadic empty/error answers from the
     *    resolver kept pushing the start forward and a session
     *    whose data path was dead never counted as failing; idle
     *    polls do not count as evidence either, so an idle healthy
     *    session never trips the timer. A probe that answered once
     *    but never carried data also counts (lastData = session
     *    start).
     */
    private fun dnsttFailingSinceMs(client: DnsttClient, now: Long): Long? {
        if (dialerClosed) return null
        if (!client.probeOk && !client.healthyEver()) {
            return client.sessionStartMs().takeIf { it > 0 } ?: now
        }
        val lastDataMs = client.lastDataAtMs()
        val silenceStartMs = if (lastDataMs > 0) lastDataMs else client.sessionStartMs()
        if (now - silenceStartMs >= DNSTT_DIRECT_MIN_SILENCE_MS &&
            client.dataQueriesSinceLastData() >= DNSTT_DIRECT_MIN_QUERIES
        ) {
            return silenceStartMs
        }
        return null
    }

    private fun dnsttWatchdogTick() {
        val now = System.currentTimeMillis()
        // No live session object right now (mid-rebuild / between
        // VPN attempts): the direct episode must SURVIVE this gap —
        // resetting here was one of the v0.4.40 loopholes that kept
        // a reconnect loop from ever reaching the threshold.
        val client = synchronized(dnsttLock) { dnstt } ?: return

        // v0.4.40 DIRECT mode ("Langsung Mode Pesawat"): once the
        // session has been failing for the configured seconds,
        // toggle airplane mode straight away — no full rebuild
        // cycle first — then rebuild on the fresh radio/NAT flow.
        // Checked before the rebuild cooldown so a failed cycle's
        // 20 s pause cannot delay the user's chosen trigger. The
        // AirplaneRecovery bounds (1x/5min, max 3 consecutive,
        // restore OFF) apply exactly as in reconnect-first mode;
        // a refused/inert attempt falls through to the normal
        // watchdog below so reconnecting never stalls.
        val triggerMode = try {
            airplaneTriggerMode()
        } catch (t: Throwable) {
            AirplaneTriggerMode.RECONNECT_FIRST
        }
        // v0.4.41 sustained health: probe answered + no failure
        // evidence, continuously for DNSTT_SUSTAINED_HEALTHY_MS.
        // Only this resets the direct episode and the recovery
        // bounds — a momentary probe answer on a rebuild (the old
        // reset point) proves nothing about the data path.
        val failingSinceMs = dnsttFailingSinceMs(client, now)
        val healthyNow = client.probeOk && failingSinceMs == null
        if (healthyNow) {
            if (dnsttHealthySinceMs == 0L) dnsttHealthySinceMs = now
        } else {
            dnsttHealthySinceMs = 0L
            dnsttSustainedNoted = false
        }
        val sustainedHealthy = healthyNow &&
            now - dnsttHealthySinceMs >= DNSTT_SUSTAINED_HEALTHY_MS
        if (sustainedHealthy && !dnsttSustainedNoted) {
            dnsttSustainedNoted = true
            airplaneRecovery?.noteSessionHealthy()
            if (airplaneDirectTrigger.episodeActive()) {
                log("DNSTT: sesi sehat berkelanjutan — episode gagal mode pesawat direset")
            }
        }
        if (triggerMode == AirplaneTriggerMode.DIRECT) {
            val delaySec = AirplaneRecovery.sanitizeDirectDelaySec(
                try { airplaneDirectDelaySec() } catch (t: Throwable) { null }
            )
            val directDue = airplaneDirectTrigger.observe(
                now, failingSinceMs, delaySec,
                cancelled = false, sustainedHealthy = sustainedHealthy
            )
            if (airplaneDirectTrigger.consumeEpisodeStartLog()) {
                log(
                    "DNSTT: mode Langsung Mode Pesawat — sesi terdeteksi gagal, " +
                        "toggle mode pesawat dalam ${delaySec}dtk kalau belum pulih " +
                        "(ambang ${delaySec}dtk, episode dihitung terus walau sambungkan ulang)"
                )
            }
            if (directDue) {
                val failingSec = ((now - (airplaneDirectTrigger.episodeSinceMs() ?: now)) / 1000).coerceAtLeast(0)
                log(
                    "DNSTT: gagal tersambung ${failingSec}dtk (mode Langsung Mode Pesawat, " +
                        "ambang ${delaySec}dtk) — toggle mode pesawat lalu sambungkan ulang. " +
                        "Stat: ${client.statsLine()}"
                )
                val recovery = airplaneRecovery
                val performed = recovery?.tryRecover(
                    isCancelled = { dialerClosed },
                    reason = "gagal tersambung ${failingSec}dtk (mode Langsung Mode Pesawat)",
                ) ?: false
                airplaneDirectTrigger.noteAttemptResult(
                    System.currentTimeMillis(), performed
                )
                if (performed) {
                    if (dialerClosed) return
                    dnsttRebuildCooldownUntilMs = 0L
                    if (rebuildDnstt()) {
                        // Episode/bounds reset only on sustained
                        // health (watchdog ticks), not on this
                        // momentary probe answer.
                        log("DNSTT: sesi dibangun ulang sesudah toggle mode pesawat otomatis (mode Langsung) — menunggu sehat berkelanjutan")
                    } else {
                        log("DNSTT: sesudah toggle mode pesawat pun belum ada resolver yang menjawab — watchdog lanjut seperti biasa")
                    }
                    return
                }
                // Refused/inert (feature off, no root, bounds): the
                // reason was logged by tryRecover; say when the
                // next attempt happens so the log explains itself,
                // then fall through to the normal death watchdog.
                log(
                    "DNSTT: mode Langsung — toggle belum jalan (alasan di atas), " +
                        "dicoba lagi dalam ${AirplaneDirectTrigger.REFUSED_RETRY_MS / 1000}dtk kalau masih gagal"
                )
            }
        } else {
            airplaneDirectTrigger.reset()
        }

        if (now < dnsttRebuildCooldownUntilMs) return
        val ageMs = now - client.sessionStartMs()
        val silenceMs = if (client.lastResponseAtMs() > 0) now - client.lastResponseAtMs() else ageMs
        val deadHealthy = client.healthyEver() &&
            silenceMs >= DNSTT_DEATH_SILENCE_MS &&
            client.queriesSinceLastResponse() >= DNSTT_DEATH_MIN_QUERIES
        val deadCold = !client.probeOk && !client.healthyEver() && ageMs >= DNSTT_COLD_DEATH_MS
        if (!deadHealthy && !deadCold) return
        log(
            "DNSTT: jalur mati terdeteksi (${if (deadHealthy) "sesi sehat lalu hening ${silenceMs / 1000}dtk, ${client.queriesSinceLastResponse()} query tanpa respons" else "probe tidak pernah dijawab dalam ${ageMs / 1000}dtk"}) " +
                "— bangun ulang sesi (socket/port + ClientID baru, resolver digeser). Stat: ${client.statsLine()}"
        )
        if (rebuildDnstt()) {
            // Momentary probe answer only; sustained-health ticks
            // reset the direct episode / bounds (v0.4.41).
            return
        }
        // RECONNECT_FIRST (v0.4.38 LAST resort): the full rebuild
        // cycle (fresh socket/port/ClientID + every resolver
        // candidate, probe-verified) failed. Only now may the
        // airplane toggle fire — the radio reset the user used to
        // do by hand. It runs on this watchdog thread, outside
        // dnsttLock, so flows are not pinned behind the ~10-40 s
        // toggle; user disconnect (dialerClosed) cancels. In
        // DIRECT mode this path is only reached when the direct
        // attempt above was refused/inert.
        val recovery = airplaneRecovery ?: return
        if (recovery.tryRecover(isCancelled = { dialerClosed })) {
            if (dialerClosed) return
            // Fresh radio/NAT flow: rebuild immediately, ignoring the
            // failure cooldown the dead cycle just set.
            dnsttRebuildCooldownUntilMs = 0L
            if (rebuildDnstt()) {
                log("DNSTT: sesi dibangun ulang sesudah toggle mode pesawat otomatis — menunggu sehat berkelanjutan")
            } else {
                log("DNSTT: sesudah toggle mode pesawat pun belum ada resolver yang menjawab — watchdog lanjut seperti biasa")
            }
        }
    }

    /**
     * Tears the session down and rebuilds on the next resolver
     * candidate, cycling until one probe-answers (max one full
     * cycle). If none answers, the last-built session stays (its
     * watchdog retries after a cooldown — the path may recover).
     * Returns true iff a candidate probe-answered (session healthy).
     */
    private fun rebuildDnstt(): Boolean {
        synchronized(dnsttLock) {
            if (dialerClosed) return false
            val candidates = dnsttResolverCandidates()
            try { dnstt?.close() } catch (ignored: Throwable) { /* ignore */ }
            dnstt = null
            var lastBuilt: DnsttClient? = null
            for (step in 1..candidates.size) {
                val idx = (dnsttResolverIndex + step) % candidates.size
                val endpoint = candidates[idx]
                log("DNSTT: coba resolver $endpoint (kandidat ${idx + 1}/${candidates.size})")
                val c = try {
                    buildDnsttLocked(endpoint, probeTimeoutMs = 4_000L)
                } catch (t: Throwable) {
                    log("DNSTT: bangun sesi ke $endpoint gagal (${t.javaClass.simpleName}: ${t.message})")
                    null
                } ?: continue
                lastBuilt = c
                if (c.probeOk) {
                    dnsttResolverIndex = idx
                    dnstt = c
                    log("DNSTT: sesi pulih lewat resolver $endpoint")
                    return true
                }
                log("DNSTT: probe lewat $endpoint tidak dijawab — geser kandidat berikutnya")
                try { c.close() } catch (ignored: Throwable) { /* ignore */ }
                lastBuilt = null
            }
            // No candidate answered: keep a session on the profile's
            // first resolver so flows queue against something and the
            // watchdog can retry after cooldown.
            dnsttResolverIndex = 0
            dnstt = lastBuilt ?: try {
                buildDnsttLocked(candidates[0], probeTimeoutMs = 4_000L)
            } catch (t: Throwable) {
                null
            }
            dnsttRebuildCooldownUntilMs = System.currentTimeMillis() + DNSTT_REBUILD_COOLDOWN_MS
            log("DNSTT: semua kandidat resolver belum menjawab — coba lagi dalam ${DNSTT_REBUILD_COOLDOWN_MS / 1000}dtk")
            return false
        }
    }

    /** One smux stream on the shared DNSTT session; one rebuild retry. */
    private fun dnsttStream(): DuplexStream {
        try {
            return sharedDnstt().openStream()
        } catch (t: Throwable) {
            log("DNSTT: buka stream gagal (${t.javaClass.simpleName}: ${t.message}) — bangun ulang sesi")
            rebuildDnstt()
            return sharedDnstt().openStream()
        }
    }

    private fun decodeHexOrNull(hex: String): ByteArray? {
        val h = hex.trim()
        if (h.length != 64) return null
        return try {
            ByteArray(32) { i -> h.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        } catch (t: Throwable) {
            null
        }
    }

    override fun openTcp(host: String, port: Int): DuplexStream = openTcp(host, port, ByteArray(0))

    override fun openTcp(host: String, port: Int, firstPayload: ByteArray): DuplexStream {
        val started = System.nanoTime()
        try {
            val stream = openTcpInner(host, port, firstPayload)
            val ms = (System.nanoTime() - started) / 1_000_000
            val n = dialOkCount.incrementAndGet()
            if (n <= 3 || n % 50 == 0) {
                val muxNote = if (profile.mux) "+mux" else ""
                val via = frontPicker?.working ?: profile.address
                log("Dial OK: ${profile.protocol}$muxNote ke $host:$port via $via:${profile.port} ($ms ms)")
            }
            return stream
        } catch (t: Throwable) {
            log("Dial GAGAL: ${profile.protocol} ke $host:$port via ${profile.address}:${profile.port} — ${t.javaClass.simpleName}: ${t.message}")
            throw t
        }
    }

    private var sshCf: SshCfSession? = null
    private var sshStunnel: SshStunnelSession? = null
    private fun sshCfSession(): SshCfSession {
        sshCf?.let { return it }
        val s = SshCfSession(profile, nativeLibDir, log)
        sshCf = s
        return s
    }

    private fun openTcpInner(host: String, port: Int, firstPayload: ByteArray): DuplexStream {
        if (profile.protocol == "sshcf") {
            val stream = sshCfSession().openStream(host, port)
            if (firstPayload.isNotEmpty()) stream.send(firstPayload)
            return stream
        }
        if (profile.protocol == "sshstunnel") {
            val session = sshStunnel ?: SshStunnelSession(profile, log).also { sshStunnel = it }
            val stream = session.openStream(host, port)
            if (firstPayload.isNotEmpty()) stream.send(firstPayload)
            return stream
        }
        if (profile.network == "dnstt") {
            if (profile.protocol != "vless") {
                throw IllegalArgumentException("Transport DNSTT hanya didukung untuk VLESS (profil ini ${profile.protocol})")
            }
            val client = VlessClient(profile) { dnsttStream() }
            client.openTcp(host, port, firstPayload)
            return object : DuplexStream {
                override fun send(data: ByteArray) = client.send(data)
                override fun receive(): ByteArray? = client.receive()
                override fun close() = client.close()
            }
        }
        val picker = frontPicker
        if (picker == null || profile.mux) {
            // Mux dials fail over inside newMuxClient() when a session
            // is built; opening a stream on a live session must never
            // trigger front switching.
            return openTcpOn(profile, host, port, firstPayload)
        }
        // v0.4.31: non-mux dials fail over across the front candidates
        // inside this one open — a dead bug IP costs one ~5 s timeout,
        // then the same flow retries on the bug host / server address
        // instead of dying. Candidates in cooldown are skipped by the
        // picker's ordering, so steady-state dials pay nothing.
        return picker.tryWith { candidate ->
            openTcpOn(frontProfileFor(candidate), host, port, firstPayload)
        }
    }

    private fun openTcpOn(dialProfile: Profile, host: String, port: Int, firstPayload: ByteArray): DuplexStream {
        return when (dialProfile.protocol) {
            "vless" -> if (dialProfile.mux) {
                val handle = muxForNewStream() // op already reserved atomically inside
                val stream = handle.client.openStream(host, port)
                if (firstPayload.isNotEmpty()) stream.send(firstPayload)
                muxStreamAdapter(handle, stream)
            } else {
                val client = VlessClient(dialProfile)
                client.openTcp(host, port, firstPayload)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }
            "vmess" -> if (dialProfile.mux) {
                val handle = muxForNewStream() // op already reserved atomically inside
                val stream = handle.client.openStream(host, port)
                if (firstPayload.isNotEmpty()) stream.send(firstPayload)
                muxStreamAdapter(handle, stream)
            } else {
                val client = VmessClient(dialProfile)
                client.openTcp(host, port, firstPayload)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }
            "trojan" -> if (dialProfile.mux) {
                val handle = muxForNewStream() // op already reserved atomically inside
                val stream = handle.client.openStream(host, port)
                if (firstPayload.isNotEmpty()) stream.send(firstPayload)
                muxStreamAdapter(handle, stream)
            } else {
                val client = TrojanClient(dialProfile)
                client.openTcp(host, port, firstPayload)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }
            else -> throw IllegalArgumentException("Unsupported protocol: ${dialProfile.protocol}")
        }
    }

    /**
     * The VLESS UDP channel: one [VlessClient] bound to the target of its
     * first sendTo (the forwarder creates one channel per flow, whose
     * target never changes). [factory] decides the byte-stream transport:
     * WebSocket by default, a DNSTT smux stream for dnstt profiles.
     */
    private fun vlessUdpChannel(factory: () -> VlessClient): UdpChannel =
        object : UdpChannel {
            private var client: VlessClient? = null
            private var boundHost = ""
            private var boundPort = 0
            @Volatile private var channelClosed = false
            override fun sendTo(host: String, port: Int, data: ByteArray) {
                var c = client
                if (c == null) {
                    c = factory()
                    try {
                        c.openUdp(host, port)
                    } catch (t: Throwable) {
                        noteFrontFailure() // v0.4.31: blame the front this client was built for
                        throw t
                    }
                    client = c
                    boundHost = host
                    boundPort = port
                }
                c.send(data)
            }
            override fun receiveFrom(): UdpDatagram? {
                // The forwarder starts its pump thread BEFORE the
                // first sendTo() has connected the client; returning
                // null here would be read as EOF and kill the pump,
                // silently starving every forwarded datagram (this
                // was the "DNS repeats forever, Chrome dead" bug:
                // queries went out, answers were never read). Wait
                // for the first sendTo() to create the client.
                while (client == null) {
                    if (channelClosed) return null
                    try { Thread.sleep(5) } catch (e: InterruptedException) { return null }
                }
                val c = client ?: return null
                val data = c.receive() ?: return null
                return UdpDatagram(boundHost, boundPort, data)
            }
            override fun close() {
                channelClosed = true
                try { client?.close() } catch (t: Throwable) { /* ignore */ }
                client = null
            }
        }

    /**
     * v0.4.44 SSH-mode DNS: SSH direct-tcpip is TCP-only, so UDP:53 is
     * answered with DNS-over-TCP (RFC 1035 length framing) through an SSH
     * channel to the queried resolver (8.8.8.8 fallback). This makes the
     * self-test and the first TUN query succeed directly instead of
     * throwing "UDP tidak didukung" and only recovering via the
     * forwarder's fallback. Non-DNS UDP is dropped silently here; the TUN
     * layer fast-fails it with ICMP for SSH profiles (see D2VpnService),
     * so QUIC apps fall back to TCP without log spam.
     */
    private val sshDnsExecutor = Executors.newFixedThreadPool(8) { r ->
        Thread(r, "d2xray-ssh-dns").apply { isDaemon = true }
    }
    private val sshDnsFailCount = AtomicInteger(0)

    private fun sshDnsUdpChannel(): UdpChannel = object : UdpChannel {
        private val queue = LinkedBlockingQueue<Any>()
        private val streams = ConcurrentHashMap.newKeySet<DuplexStream>()
        @Volatile private var channelClosed = false
        private val eofMarker = Any()

        override fun sendTo(host: String, port: Int, data: ByteArray) {
            if (channelClosed || port != 53 || data.size < 12) return
            val target = host.ifBlank { "8.8.8.8" }
            val query = data.copyOf()
            try {
                sshDnsExecutor.execute {
                    var stream: DuplexStream? = null
                    var done = false
                    try {
                        val framed = ByteArray(2 + query.size)
                        framed[0] = ((query.size ushr 8) and 0xFF).toByte()
                        framed[1] = (query.size and 0xFF).toByte()
                        query.copyInto(framed, 2)
                        stream = openTcpInner(target, 53, framed)
                        streams.add(stream)
                        // Watchdog: DuplexStream.receive() has no timeout.
                        val st = stream
                        Thread({
                            try { Thread.sleep(8_000) } catch (e: InterruptedException) { return@Thread }
                            if (!done) try { st.close() } catch (t: Throwable) {}
                        }, "d2xray-ssh-dns-watchdog").apply { isDaemon = true; start() }
                        var buf = ByteArray(0)
                        while (buf.size < 2) {
                            val chunk = stream.receive()
                                ?: throw IOException("DNS/TCP SSH: tutup sebelum header")
                            buf += chunk
                        }
                        val len = ((buf[0].toInt() and 0xFF) shl 8) or (buf[1].toInt() and 0xFF)
                        if (len <= 0 || len > 65535) throw IOException("DNS/TCP SSH: panjang invalid $len")
                        while (buf.size < 2 + len) {
                            val chunk = stream.receive()
                                ?: throw IOException("DNS/TCP SSH: tutup di tengah jawaban")
                            buf += chunk
                        }
                        if (!channelClosed) {
                            queue.offer(UdpDatagram(host, port, buf.copyOfRange(2, 2 + len)))
                        }
                    } catch (t: Throwable) {
                        val n = sshDnsFailCount.incrementAndGet()
                        if (n <= 3 || n % 20 == 0) {
                            log("DNS SSH gagal ($n) ke $target:53: ${t.javaClass.simpleName}: ${t.message}")
                        }
                    } finally {
                        done = true
                        stream?.let { streams.remove(it); try { it.close() } catch (t: Throwable) {} }
                    }
                }
            } catch (e: RejectedExecutionException) {
                // Executor shutting down (disconnect): drop quietly.
            }
        }

        override fun receiveFrom(): UdpDatagram? {
            val item = try { queue.take() } catch (e: InterruptedException) { return null }
            return item as? UdpDatagram
        }

        override fun close() {
            channelClosed = true
            for (st in streams) try { st.close() } catch (t: Throwable) {}
            streams.clear()
            queue.offer(eofMarker)
        }
    }

    override fun openUdpChannel(): UdpChannel {
        if (profile.protocol == "sshcf" || profile.protocol == "sshstunnel") {
            return sshDnsUdpChannel()
        }
        if (profile.network == "dnstt") {
            if (profile.protocol != "vless") {
                throw IllegalArgumentException("Transport DNSTT hanya didukung untuk VLESS (profil ini ${profile.protocol})")
            }
            // VLESS UDP (cmd 2, length-framed datagrams) over a dedicated
            // smux stream on the shared DNSTT session — same channel
            // shape and pump-race fix as the WebSocket path.
            return vlessUdpChannel { VlessClient(profile) { dnsttStream() } }
        }
        return when (profile.protocol) {
            "vless" -> if (profile.mux) {
                muxUdpChannelAdapter()
            } else {
                vlessUdpChannel { VlessClient(frontProfile()) }
            }
            "vmess" -> if (profile.mux) {
                muxUdpChannelAdapter()
            } else object : UdpChannel {
                private var client: VmessClient? = null
                private var boundHost = ""
                private var boundPort = 0
                @Volatile private var channelClosed = false
                override fun sendTo(host: String, port: Int, data: ByteArray) {
                    var c = client
                    if (c == null) {
                        c = VmessClient(frontProfile())
                        try {
                            c.openUdp(host, port)
                        } catch (t: Throwable) {
                            noteFrontFailure() // v0.4.31
                            throw t
                        }
                        client = c
                        boundHost = host
                        boundPort = port
                    }
                    c.send(data)
                }
                override fun receiveFrom(): UdpDatagram? {
                    // The forwarder starts its pump thread BEFORE the
                    // first sendTo() has connected the client; returning
                    // null here would be read as EOF and kill the pump,
                    // silently starving every forwarded datagram (this
                    // was the "DNS repeats forever, Chrome dead" bug:
                    // queries went out, answers were never read). Wait
                    // for the first sendTo() to create the client.
                    while (client == null) {
                        if (channelClosed) return null
                        try { Thread.sleep(5) } catch (e: InterruptedException) { return null }
                    }
                    val c = client ?: return null
                    val data = c.receive() ?: return null
                    return UdpDatagram(boundHost, boundPort, data)
                    }
                override fun close() {
                    channelClosed = true
                    try { client?.close() } catch (t: Throwable) { /* ignore */ }
                    client = null
                }
            }
            "trojan" -> if (profile.mux) {
                muxUdpChannelAdapter()
            } else object : UdpChannel {
                private var client: TrojanClient? = null
                private var boundHost = ""
                private var boundPort = 0
                @Volatile private var channelClosed = false
                override fun sendTo(host: String, port: Int, data: ByteArray) {
                    var c = client
                    if (c == null) {
                        c = TrojanClient(frontProfile())
                        try {
                            c.openUdp(host, port)
                        } catch (t: Throwable) {
                            noteFrontFailure() // v0.4.31
                            throw t
                        }
                        client = c
                        boundHost = host
                        boundPort = port
                    }
                    c.sendDatagram(data)
                }
                override fun receiveFrom(): UdpDatagram? {
                    // The forwarder starts its pump thread BEFORE the
                    // first sendTo() has connected the client; returning
                    // null here would be read as EOF and kill the pump,
                    // silently starving every forwarded datagram (this
                    // was the "DNS repeats forever, Chrome dead" bug:
                    // queries went out, answers were never read). Wait
                    // for the first sendTo() to create the client.
                    while (client == null) {
                        if (channelClosed) return null
                        try { Thread.sleep(5) } catch (e: InterruptedException) { return null }
                    }
                    val c = client ?: return null
                    val data = c.receiveDatagram() ?: return null
                    return UdpDatagram(boundHost, boundPort, data)
                    }
                override fun close() {
                    channelClosed = true
                    try { client?.close() } catch (t: Throwable) { /* ignore */ }
                    client = null
                }
            }
            else -> throw IllegalArgumentException("Unsupported protocol: ${profile.protocol}")
        }
    }

    override fun close() {
        dialerClosed = true
        try { sshCf?.close() } catch (t: Throwable) {}
        sshCf = null
        try { sshStunnel?.close() } catch (t: Throwable) {}
        sshStunnel = null
        try { sshDnsExecutor.shutdownNow() } catch (t: Throwable) {}
        // NOTE (v0.4.41): the direct episode is NOT reset here.
        // Dialer close also happens on every auto-reconnect attempt
        // teardown, and resetting there was a core loophole. The
        // supervisor resets the shared trigger on user disconnect.
        synchronized(muxLock) {
            // Wake any threads waiting on a slot's single-flight build;
            // they loop, see dialerClosed, and fail instead of hanging.
            for (slot in muxSlots) {
                slot.buildInFlight?.completeExceptionally(IOException("ProfileDialer is closed"))
                slot.buildInFlight = null
                try { slot.handle?.client?.close() } catch (t: Throwable) { /* ignore */ }
                slot.handle = null
                try { slot.prewarmed?.client?.close() } catch (t: Throwable) { /* ignore */ }
                slot.prewarmed = null
                for (h in slot.retiring) {
                    try { h.client.close() } catch (t: Throwable) { /* ignore */ }
                }
                slot.retiring.clear()
            }
        }
        synchronized(dnsttLock) {
            try { dnstt?.close() } catch (t: Throwable) { /* ignore */ }
            dnstt = null
        }
        dnsttWatchdog?.interrupt()
        dnsttWatchdog = null
    }
}

// ---------------------------------------------------------------------------
// TunForwarder: a minimal IPv4 TCP/UDP stack over a ProxyDialer.
//
// Deliberate simplifications (mirroring small Java tun2socks stacks):
//  - IPv4 only. IPv6 packets are dropped.
//  - Downstream (proxy -> app) IS real TCP since v0.4.30: segments are
//    retained until ACKed, the client's advertised window is honored,
//    losses are recovered by fast retransmit (3 duplicate ACKs) and an
//    RTO with exponential backoff. Before v0.4.30 nothing was ever
//    retransmitted — the design assumed TUN writes are always delivered,
//    but the app-side kernel drops TUN-injected packets when its receive
//    buffer overflows, and one dropped segment wedged the flow forever
//    (the app dup-ACKed a hole we never refilled; flows died at the
//    app's own ~12 s timeout with ~1.5 KB down while uploads/retries
//    piled up — the persistent "upload >= download, lancar di awal
//    aja" symptom). Window scaling is deliberately NOT negotiated (our
//    SYN-ACK carries only the MSS option), so every window field is a
//    literal byte count <= 65535 — ample for this local handoff, whose
//    ACK loop is milliseconds; the WAN RTT lives on the separate,
//    reliable proxy connection, not here.
//  - Upstream (app -> proxy) needs no retransmission of our own: the
//    app's kernel retransmits to us over the local TUN; we re-ACK and
//    de-duplicate by sequence number.
//  - Out-of-order client segments are buffered (small, capped) and drained
//    in order; duplicates are trimmed and re-ACKed.
//  - Fragmented IP packets are dropped (TUN MTU keeps them rare).
//  - Incoming checksums are not verified (local, trusted interface).
// ---------------------------------------------------------------------------

private const val PROTO_TCP = 6
private const val PROTO_UDP = 17
private const val PROTO_ICMP = 1

private const val TCP_FIN = 0x01
private const val TCP_SYN = 0x02
private const val TCP_RST = 0x04
private const val TCP_PSH = 0x08
private const val TCP_ACK = 0x10

private const val WINDOW = 65535
private const val MSS = 8460 // TUN MTU 8500 (hev-style): fewer, bigger segments — less per-packet overhead on weak CPUs
private const val UDP_IDLE_MS = 60_000L
private const val FIRST_PAYLOAD_WAIT_MS = 250L
private const val TCP_FIN_GRACE_MS = 10_000L
// v0.4.30 downstream reliability: the retransmit timer protects the LOCAL
// TUN handoff (app <-> stack loop is milliseconds), not the WAN path —
// the proxy connection behind it is already reliable. The floor is
// therefore small and fixed; only the backoff adapts (doubling per
// consecutive timeout, reset on ACK progress). The sweeper tick bounds
// how late an RTO can fire.
private const val TCP_RTO_INITIAL_MS = 300L
private const val TCP_RTO_MAX_MS = 5_000L
private const val SWEEP_TICK_MS = 200L
/** Proxy data buffered per flow while the client's window is closed. */
private const val DOWN_PENDING_CAP_BYTES = 256 * 1024
private const val DNS_PORT = 53
/** A DNS query with no UDP answer for this long is retried over TCP. */
private const val DNS_UDP_TIMEOUT_MS = 5_000L

private fun u16At(b: ByteArray, off: Int): Int =
    ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

private fun u32At(b: ByteArray, off: Int): Int =
    ((b[off].toInt() and 0xFF) shl 24) or ((b[off + 1].toInt() and 0xFF) shl 16) or
        ((b[off + 2].toInt() and 0xFF) shl 8) or (b[off + 3].toInt() and 0xFF)

private fun ipToInt(b: ByteArray, off: Int): Int = u32At(b, off)

private fun ipString(ip: Int): String =
    "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

/** Folding one's-complement sum of 16-bit words over data[offset, offset+length). */
private fun sum16(data: ByteArray, offset: Int, length: Int, initial: Int = 0): Int {
    var sum = initial
    var i = offset
    val end = offset + length
    while (i + 1 < end) {
        sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
        i += 2
    }
    if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
    while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
    return sum
}

private fun checksumOf(sum: Int): Int = sum.inv() and 0xFFFF

private fun put16(b: ByteArray, off: Int, v: Int) {
    b[off] = ((v ushr 8) and 0xFF).toByte()
    b[off + 1] = (v and 0xFF).toByte()
}

private fun put32(b: ByteArray, off: Int, v: Int) {
    b[off] = ((v ushr 24) and 0xFF).toByte()
    b[off + 1] = ((v ushr 16) and 0xFF).toByte()
    b[off + 2] = ((v ushr 8) and 0xFF).toByte()
    b[off + 3] = (v and 0xFF).toByte()
}

private fun pseudoHeaderSum(srcIp: Int, dstIp: Int, protocol: Int, segmentLength: Int): Int {
    var sum = 0
    sum += (srcIp ushr 16) and 0xFFFF
    sum += srcIp and 0xFFFF
    sum += (dstIp ushr 16) and 0xFFFF
    sum += dstIp and 0xFFFF
    sum += protocol
    sum += segmentLength
    while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
    return sum
}

private val ipIdCounter = AtomicInteger(1)

/** Builds a complete IPv4/TCP packet with correct checksums. */
private fun buildTcpPacket(
    srcIp: Int, dstIp: Int, srcPort: Int, dstPort: Int,
    seq: Int, ack: Int, flags: Int, payload: ByteArray,
    options: ByteArray = ByteArray(0)
): ByteArray {
    val tcpHeaderLen = 20 + options.size
    val totalLen = 20 + tcpHeaderLen + payload.size
    val pkt = ByteArray(totalLen)
    // IPv4 header
    pkt[0] = 0x45
    pkt[1] = 0
    put16(pkt, 2, totalLen)
    put16(pkt, 4, ipIdCounter.getAndIncrement() and 0xFFFF)
    put16(pkt, 6, 0x4000) // Don't Fragment
    pkt[8] = 64 // TTL
    pkt[9] = PROTO_TCP.toByte()
    put32(pkt, 12, srcIp)
    put32(pkt, 16, dstIp)
    put16(pkt, 10, checksumOf(sum16(pkt, 0, 20)))
    // TCP header
    val t = 20
    put16(pkt, t, srcPort)
    put16(pkt, t + 2, dstPort)
    put32(pkt, t + 4, seq)
    put32(pkt, t + 8, ack)
    pkt[t + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
    pkt[t + 13] = flags.toByte()
    put16(pkt, t + 14, WINDOW)
    options.copyInto(pkt, t + 20)
    payload.copyInto(pkt, t + tcpHeaderLen)
    val segSum = sum16(pkt, t, tcpHeaderLen + payload.size, pseudoHeaderSum(srcIp, dstIp, PROTO_TCP, tcpHeaderLen + payload.size))
    put16(pkt, t + 16, checksumOf(segSum))
    return pkt
}

/**
 * Builds an ICMP Destination Unreachable (port unreachable) packet quoting
 * the original packet's IP header + first 8 bytes of its payload, addressed
 * back to the original sender as if from the original destination. Used to
 * fast-fail UDP flows whose upstream is a black hole, so apps (Chrome/QUIC)
 * fall back to TCP immediately instead of stalling on silence.
 */
/**
 * Parses a DNS query's first question. Returns (qname, qtype, offset just
 * past the question) or null when the packet is not a plain single-question
 * query (responses, multi-question, compressed or malformed names are left
 * to the normal forwarding path).
 */
private fun parseDnsQuestion(packet: ByteArray): Triple<String, Int, Int>? {
    if (packet.size < 13) return null
    if ((packet[2].toInt() and 0x80) != 0) return null // QR set: not a query
    if (u16At(packet, 4) != 1) return null // QDCOUNT must be exactly 1
    val name = StringBuilder()
    var i = 12
    while (true) {
        if (i >= packet.size) return null
        val len = packet[i].toInt() and 0xFF
        if (len == 0) {
            i++
            break
        }
        if (len > 63 || i + 1 + len > packet.size) return null
        if (name.isNotEmpty()) name.append('.')
        for (j in 0 until len) name.append((packet[i + 1 + j].toInt() and 0xFF).toChar())
        i += 1 + len
    }
    if (i + 4 > packet.size) return null
    return Triple(name.toString(), u16At(packet, i), i + 4)
}

/** Builds an empty NOERROR DNS response (0 answers) for [query]'s question. */
private fun buildEmptyDnsResponse(query: ByteArray, questionEnd: Int): ByteArray {
    val out = ByteArray(questionEnd)
    query.copyInto(out, 0, 0, questionEnd)
    out[2] = (0x80 or (query[2].toInt() and 0x79)).toByte() // QR=1, keep opcode+RD
    out[3] = 0x80.toByte() // RA=1, RCODE=0
    out[6] = 0; out[7] = 0 // ANCOUNT
    out[8] = 0; out[9] = 0 // NSCOUNT
    out[10] = 0; out[11] = 0 // ARCOUNT
    return out
}

/** Formats the 16 IPv6 address bytes at [off] as colon-separated hex groups. */
private fun ipv6String(b: ByteArray, off: Int): String {
    val sb = StringBuilder()
    for (i in 0 until 8) {
        if (i > 0) sb.append(':')
        sb.append(u16At(b, off + i * 2).toString(16))
    }
    return sb.toString()
}

/** Extracts the first A-record answer IP from a DNS response, or null. */
private fun firstAAnswer(dns: ByteArray): String? {
    if (dns.size < 12) return null
    val qd = u16At(dns, 4)
    val an = u16At(dns, 6)
    if (an == 0) return null
    var i = 12
    fun skipName(): Boolean {
        while (true) {
            if (i >= dns.size) return false
            val len = dns[i].toInt() and 0xFF
            if (len == 0) {
                i++
                return true
            }
            if ((len and 0xC0) == 0xC0) {
                i += 2
                return true
            }
            i += 1 + len
        }
    }
    repeat(qd) {
        if (!skipName()) return null
        i += 4
    }
    if (!skipName()) return null
    if (i + 10 > dns.size) return null
    val type = u16At(dns, i)
    val rdlen = u16At(dns, i + 8)
    if (type != 1 || rdlen != 4 || i + 14 > dns.size) return null
    return ipString(ipToInt(dns, i + 10))
}

private fun buildIcmpPortUnreachable(origPacket: ByteArray, ihl: Int, end: Int): ByteArray {
    val quoteLen = minOf(ihl + 8, end)
    val totalLen = 20 + 8 + quoteLen
    val pkt = ByteArray(totalLen)
    pkt[0] = 0x45
    put16(pkt, 2, totalLen)
    put16(pkt, 4, ipIdCounter.getAndIncrement() and 0xFFFF)
    put16(pkt, 6, 0x4000)
    pkt[8] = 64
    pkt[9] = PROTO_ICMP.toByte()
    // src = original destination, dst = original source
    origPacket.copyInto(pkt, 12, 16, 20)
    origPacket.copyInto(pkt, 16, 12, 16)
    put16(pkt, 10, checksumOf(sum16(pkt, 0, 20)))
    // ICMP: type 3 (dest unreachable), code 3 (port unreachable), then 4 unused bytes
    pkt[20] = 3
    pkt[21] = 3
    origPacket.copyInto(pkt, 28, 0, quoteLen)
    put16(pkt, 22, checksumOf(sum16(pkt, 20, totalLen - 20)))
    return pkt
}

/** Our TUN IPv6 address (fd00:d2:2026::1), matching the VpnService Builder. */
private val TUN_IPV6_ADDR = byteArrayOf(
    0xFD.toByte(), 0x00, 0x00, 0xD2.toByte(), 0x20, 0x26, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
)

/**
 * ICMPv6 Destination Unreachable (type 1, code 4 = port unreachable) for
 * an original IPv6 packet, quoting as much of it as fits in 1280 bytes.
 * Source = our TUN address, destination = the original source. The
 * checksum covers the IPv6 pseudo-header (RFC 4443).
 */
private fun buildIcmpv6Unreachable(origPacket: ByteArray): ByteArray? {
    if (origPacket.size < 40) return null
    val quoteLen = minOf(origPacket.size, 1280 - 40 - 8)
    val icmpLen = 8 + quoteLen
    val pkt = ByteArray(40 + icmpLen)
    pkt[0] = 0x60
    put16(pkt, 4, icmpLen)
    pkt[6] = 58 // next header: ICMPv6
    pkt[7] = 64 // hop limit
    TUN_IPV6_ADDR.copyInto(pkt, 8)
    origPacket.copyInto(pkt, 24, 8, 24) // dst = original src
    pkt[40] = 1 // type: destination unreachable
    pkt[41] = 4 // code: port unreachable
    origPacket.copyInto(pkt, 48, 0, quoteLen)
    // Pseudo-header: src(16) dst(16) len(4) zeros(3) next-header(1)=58.
    var sum = sum16(pkt, 8, 32)
    sum += (icmpLen ushr 16) and 0xFFFF
    sum += icmpLen and 0xFFFF
    sum += 58
    while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
    put16(pkt, 42, checksumOf(sum16(pkt, 40, icmpLen, sum)))
    return pkt
}

/** Builds a complete IPv4/UDP packet with correct checksums. */
private fun buildUdpPacket(
    srcIp: Int, dstIp: Int, srcPort: Int, dstPort: Int, payload: ByteArray
): ByteArray {
    val udpLen = 8 + payload.size
    val totalLen = 20 + udpLen
    val pkt = ByteArray(totalLen)
    pkt[0] = 0x45
    pkt[1] = 0
    put16(pkt, 2, totalLen)
    put16(pkt, 4, ipIdCounter.getAndIncrement() and 0xFFFF)
    put16(pkt, 6, 0x4000)
    pkt[8] = 64
    pkt[9] = PROTO_UDP.toByte()
    put32(pkt, 12, srcIp)
    put32(pkt, 16, dstIp)
    put16(pkt, 10, checksumOf(sum16(pkt, 0, 20)))
    val u = 20
    put16(pkt, u, srcPort)
    put16(pkt, u + 2, dstPort)
    put16(pkt, u + 4, udpLen)
    payload.copyInto(pkt, u + 8)
    var csum = checksumOf(sum16(pkt, u, udpLen, pseudoHeaderSum(srcIp, dstIp, PROTO_UDP, udpLen)))
    if (csum == 0) csum = 0xFFFF // a computed zero is transmitted as all-ones
    put16(pkt, u + 6, csum)
    return pkt
}

private data class FlowKey(val srcIp: Int, val srcPort: Int, val dstIp: Int, val dstPort: Int)

/** One sent-but-unacked downstream segment, kept by TcpFlow for retransmission (v0.4.30). */
private class UnackedSeg(val seq: Int, val data: ByteArray)

class TunForwarder(
    private val dialer: ProxyDialer,
    private val emitPacket: (ByteArray) -> Unit,
    private val log: (String) -> Unit = {},
    /**
     * When true, non-DNS UDP is answered with an ICMP port-unreachable
     * instead of being forwarded. For the Cloudflare Worker fleet: its UDP
     * relay is a black hole (verified: STUN gets silence) and only port 53
     * works (via DoH). Fast-failing makes QUIC-first apps fall back to TCP
     * at once instead of stalling.
     */
    private val fastFailNonDnsUdp: Boolean = false,
    /**
     * When true (the default, and a user setting), UDP to port 443 —
     * QUIC — is fast-failed even on profiles whose UDP otherwise flows,
     * so every app uses TCP. Turn it off only for servers that relay
     * UDP natively (e.g. a VPS): the Cloudflare Worker fleet cannot
     * emit UDP at all, so QUIC there dies silently instead.
     */
    private val rejectUdp443: Boolean = true,
    /**
     * TUN MTU (user setting). The TCP stack's MSS follows it (MTU - 40).
     * Default 8500 (fewer, bigger segments); 1500 is the conservative
     * value every inject app uses — big segments can stall some apps
     * on lossy mobile paths.
     */
    private val tunMtu: Int = 8500
) {
    private val mss: Int = (tunMtu - 40).coerceAtLeast(536)
    private val udpBlockLogCount = AtomicInteger(0)
    private val tcpFlows = ConcurrentHashMap<FlowKey, TcpFlow>()
    private val udpFlows = ConcurrentHashMap<FlowKey, UdpFlow>()
    private val running = AtomicBoolean(false)
    private val emitLock = Object()
    private var sweeper: Thread? = null

    // Diagnostics counters (dial failures are logged for the first few,
    // then as throttled summaries — failures must never be silent, but a
    // dead server must not flood the log either).
    private val tcpDialFailureCount = AtomicInteger(0)
    private val traceFlowCount = AtomicInteger(0)

    // DNS state. dnsUdpFailedDests remembers, per DNS destination
    // ("ip:port"), that UDP failed (throw or timeout) so later queries go
    // straight to DNS-over-TCP. It lives on the forwarder instance, i.e.
    // exactly one VPN session — a reconnect starts with a clean slate.
    private val dnsUdpFailedDests = ConcurrentHashMap<String, Boolean>()
    private val dnsQueryLogCount = AtomicInteger(0)
    private val dnsNameLogCount = AtomicInteger(0)
    private val dnsAnswerLogCount = AtomicInteger(0)
    private val ipv6DropCount = AtomicInteger(0)
    private val flowLogCount = AtomicInteger(0)
    private val flowCloseLogCount = AtomicInteger(0)
    private val dnsAaaaLogCount = AtomicInteger(0)
    private val dnsReplyLogCount = AtomicInteger(0)
    private val dnsFailureCount = AtomicInteger(0)

    fun start() {
        if (!running.compareAndSet(false, true)) return
        // v0.4.27: start building the (first) mux session NOW, in the
        // background, so the first app streams and DNS queries don't
        // queue behind the full transport handshake. Plain ProfileDialer
        // only — the LB dialer pins/probes its hosts first and manages
        // its own mux lifecycle.
        (dialer as? ProfileDialer)?.warmupMuxAsync()
        sweeper = Thread({
            while (running.get()) {
                try { Thread.sleep(SWEEP_TICK_MS) } catch (e: InterruptedException) { break }
                sweep()
            }
        }, "d2xray-tun-sweeper").apply { isDaemon = true; start() }
    }

    fun stop() {
        running.set(false)
        sweeper?.interrupt()
        sweeper = null
        // Close the dialer FIRST: force-closing the flows below makes their
        // streams error out, and the LB dialer must already be in its
        // closed state so that teardown noise is not recorded as host
        // failures (it used to poison the next session's server health).
        try { dialer.close() } catch (t: Throwable) { /* ignore */ }
        for (flow in tcpFlows.values) flow.forceClose()
        tcpFlows.clear()
        for (flow in udpFlows.values) flow.forceClose()
        udpFlows.clear()
        try { dialer.close() } catch (t: Throwable) { /* ignore */ }
    }

    private fun sweep() {
        val now = System.currentTimeMillis()
        for ((key, flow) in udpFlows) {
            // DNS-over-TCP watchdog: a DNS query that got no UDP answer in
            // time is re-served over TCP, and the destination is remembered
            // as UDP-broken for the rest of this session.
            if (key.dstPort == DNS_PORT) {
                val expired = flow.expireDnsQueries(now, DNS_UDP_TIMEOUT_MS)
                for (payload in expired) {
                    dnsUdpFailedDests[dnsDestKey(key.dstIp, key.dstPort)] = true
                    noteDnsFailure("timeout UDP ke ${ipString(key.dstIp)}:${key.dstPort} (>5 dtk tanpa jawaban)")
                    log("DNS via TCP (UDP gagal): ${ipString(key.dstIp)}:${key.dstPort}")
                    if (payload.size >= 2) flow.noteTcpAnswered(u16At(payload, 0))
                    serveDnsViaTcp(key, payload)
                }
            }
            if (now - flow.lastActivityMs > UDP_IDLE_MS) {
                if (udpFlows.remove(key, flow)) flow.forceClose()
            }
        }
        for ((key, flow) in tcpFlows) {
            // v0.4.30: RTO retransmission for downstream segments the
            // client never ACKed (dropped on the TUN handoff).
            flow.checkRetransmit(now)
            val finAt = flow.finSentAtMs
            if (finAt > 0 && now - finAt > TCP_FIN_GRACE_MS && !flow.clientFin) {
                if (tcpFlows.remove(key, flow)) flow.forceClose()
                continue
            }
            // Server EOFed but our FIN is still stuck behind unsent /
            // unACKed downstream data for a full grace period: the app
            // is gone or wedged — reap the flow like a sent FIN.
            val eofAt = flow.serverEofAtMs
            if (eofAt > 0 && !flow.serverFinSent && now - eofAt > TCP_FIN_GRACE_MS && !flow.clientFin) {
                if (tcpFlows.remove(key, flow)) flow.forceClose()
            }
        }
    }

    // ------------------------------------------------------------------
    // DNS helpers
    // ------------------------------------------------------------------

    private fun dnsDestKey(dstIp: Int, dstPort: Int): String = "${ipString(dstIp)}:$dstPort"

    /** Counts a DNS failure; logs the first few and a throttled summary after that. */
    private fun noteDnsFailure(detail: String) {
        val n = dnsFailureCount.incrementAndGet()
        if (n <= 5 || n % 10 == 0) log("DNS gagal ($n): $detail")
    }

    private fun logDnsQuery(dstIp: Int, dstPort: Int, viaTcp: Boolean) {
        val n = dnsQueryLogCount.incrementAndGet()
        if (n <= 5) log("DNS query -> ${ipString(dstIp)}:$dstPort via ${if (viaTcp) "TCP" else "UDP"}")
    }

    private fun logDnsReply(srcIp: Int, srcPort: Int, bytes: Int) {
        val n = dnsReplyLogCount.incrementAndGet()
        if (n <= 3) log("DNS reply <- ${ipString(srcIp)}:$srcPort ($bytes byte)")
    }

    /**
     * DNS-over-TCP fallback (RFC 1035 §4.2.2 framing: a 2-byte length
     * prefix in both directions) through the dialer's normal TCP path.
     * The answer is injected back to the client as an ordinary UDP reply
     * packet from the DNS server. Runs on its own thread.
     */
    private fun serveDnsViaTcp(key: FlowKey, query: ByteArray) {
        Thread({
            var stream: DuplexStream? = null
            try {
                stream = dialer.openTcp(ipString(key.dstIp), key.dstPort)
                val framed = ByteArray(2 + query.size)
                framed[0] = ((query.size ushr 8) and 0xFF).toByte()
                framed[1] = (query.size and 0xFF).toByte()
                query.copyInto(framed, 2)
                stream.send(framed)
                var buf = ByteArray(0)
                while (buf.size < 2) {
                    val chunk = stream.receive()
                        ?: throw IOException("DNS/TCP: koneksi tutup sebelum header panjang")
                    buf += chunk
                }
                val len = u16At(buf, 0)
                if (len <= 0) throw IOException("DNS/TCP: panjang jawaban tidak valid ($len)")
                while (buf.size < 2 + len) {
                    val chunk = stream.receive()
                        ?: throw IOException("DNS/TCP: koneksi tutup di tengah jawaban")
                    buf += chunk
                }
                val answer = buf.copyOfRange(2, 2 + len)
                emit(buildUdpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort, answer))
                logDnsReply(key.dstIp, key.dstPort, answer.size)
            } catch (t: Throwable) {
                noteDnsFailure("DNS/TCP ke ${ipString(key.dstIp)}:${key.dstPort}: ${t.javaClass.simpleName}: ${t.message}")
            } finally {
                try { stream?.close() } catch (t: Throwable) { /* ignore */ }
            }
        }, "d2xray-dns-tcp").apply { isDaemon = true; start() }
    }

    private fun emit(packet: ByteArray) {
        synchronized(emitLock) { emitPacket(packet) }
    }

    /** Entry point for one raw packet read from the TUN. Called from the single TUN reader thread. */
    fun onPacket(packet: ByteArray) {
        if (packet.size < 20) return
        if ((packet[0].toInt() ushr 4) == 6) {
            // IPv6 captured by the Builder's ::/0 route: the stack is
            // IPv4-only. Do NOT drop silently — a silently dropped SYN
            // makes the app wait out its full connect timeout before
            // falling back to IPv4 (FB's photo CDN is IPv6-preferred;
            // this stall is what made photos "never load"). Answer with
            // an ICMPv6 Destination Unreachable instead, so the app
            // fails over to IPv4 instantly. No errors about errors:
            // skip ICMPv6 originals and multicast destinations.
            val n = ipv6DropCount.incrementAndGet()
            if (n <= 8 && packet.size >= 40) {
                log("IPv6 masuk TUN (ditolak ICMPv6) #$n: ${ipv6String(packet, 8)} -> ${ipv6String(packet, 24)} nextHdr=${packet[6].toInt() and 0xFF}")
            }
            if (packet.size >= 40 &&
                (packet[6].toInt() and 0xFF) != 58 &&
                (packet[24].toInt() and 0xFF) != 0xFF
            ) {
                buildIcmpv6Unreachable(packet)?.let { emit(it) }
            }
            return
        }
        if ((packet[0].toInt() ushr 4) != 4) return // IPv4 only
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || packet.size < ihl) return
        val totalLen = u16At(packet, 2)
        val end = if (totalLen in ihl..packet.size) totalLen else packet.size
        val frag = u16At(packet, 6)
        if ((frag and 0x1FFF) != 0 || (frag and 0x2000) != 0) return // fragmented: dropped
        val srcIp = ipToInt(packet, 12)
        val dstIp = ipToInt(packet, 16)
        when (packet[9].toInt() and 0xFF) {
            PROTO_TCP -> handleTcp(packet, ihl, end, srcIp, dstIp)
            PROTO_UDP -> handleUdp(packet, ihl, end, srcIp, dstIp)
            else -> { /* ICMP and everything else: ignored */ }
        }
    }

    // ------------------------------------------------------------------
    // TCP
    // ------------------------------------------------------------------

    private fun handleTcp(packet: ByteArray, ihl: Int, end: Int, srcIp: Int, dstIp: Int) {
        if (end - ihl < 20) return
        val srcPort = u16At(packet, ihl)
        val dstPort = u16At(packet, ihl + 2)
        val seq = u32At(packet, ihl + 4)
        val ack = u32At(packet, ihl + 8)
        val tcpHdrLen = ((packet[ihl + 12].toInt() and 0xFF) ushr 4) * 4
        if (tcpHdrLen < 20 || ihl + tcpHdrLen > end) return
        val flags = packet[ihl + 13].toInt() and 0xFF
        // The client's advertised receive window (bytes 14-15 of the TCP
        // header). Literal bytes: our SYN-ACK offers no window-scale
        // option, so the client must not scale (RFC 7323). Before
        // v0.4.30 this field was never even read — downstream data was
        // blasted at the app regardless of its buffer space.
        val win = u16At(packet, ihl + 14)
        val payload = packet.copyOfRange(ihl + tcpHdrLen, end)
        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)

        if (flags and TCP_SYN != 0 && flags and TCP_ACK == 0) {
            val existing = tcpFlows[key]
            if (existing != null) {
                // SYN retransmission (same ISN): re-send our SYN-ACK.
                if (existing.clientIsn == seq && !existing.closed) existing.sendSynAck()
                return
            }
            val flow = TcpFlow(key, seq, win, parseSynMss(packet, ihl, tcpHdrLen))
            tcpFlows[key] = flow
            flow.trace("SYN isn=$seq")
            if (flow.traceId > 10) {
                val fn = flowLogCount.incrementAndGet()
                if (fn <= 40) log("FLOW TCP baru: ${ipString(dstIp)}:$dstPort")
            }
            flow.sendSynAck()
            flow.startSession()
            return
        }

        val flow = tcpFlows[key]
        if (flow == null) {
            // No state: answer with RST (unless the packet is itself a RST).
            if (flags and TCP_RST == 0) sendStrayRst(srcIp, srcPort, dstIp, dstPort, seq, ack, flags, payload.size)
            return
        }
        flow.onSegment(seq, ack, flags, payload, win)
    }

    /** The MSS option of a SYN's TCP options, or null when absent/malformed. */
    private fun parseSynMss(packet: ByteArray, ihl: Int, tcpHdrLen: Int): Int? {
        if (tcpHdrLen <= 20) return null
        var p = ihl + 20
        val optEnd = ihl + tcpHdrLen
        while (p < optEnd) {
            val kind = packet[p].toInt() and 0xFF
            if (kind == 0) break // EOL
            if (kind == 1) { p++; continue } // NOP
            if (p + 1 >= optEnd) break
            val len = packet[p + 1].toInt() and 0xFF
            if (len < 2 || p + len > optEnd) break
            if (kind == 2 && len == 4) return u16At(packet, p + 2)
            p += len
        }
        return null
    }

    private fun sendStrayRst(srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, seq: Int, ack: Int, flags: Int, payloadLen: Int) {
        val rst = if (flags and TCP_ACK != 0) {
            buildTcpPacket(dstIp, srcIp, dstPort, srcPort, ack, 0, TCP_RST, ByteArray(0))
        } else {
            var ackVal = seq + payloadLen
            if (flags and TCP_SYN != 0) ackVal += 1
            if (flags and TCP_FIN != 0) ackVal += 1
            buildTcpPacket(dstIp, srcIp, dstPort, srcPort, 0, ackVal, TCP_RST or TCP_ACK, ByteArray(0))
        }
        emit(rst)
    }

    private inner class TcpFlow(
        val key: FlowKey,
        val clientIsn: Int,
        initialWindow: Int,
        clientMss: Int?
    ) {
        // v0.2.3 diagnostics: trace the first flows end-to-end (handshake,
        // per-segment disposition, pump totals, close reason) so an on-device
        // log shows exactly where a flow dies.
        val traceId: Int = traceFlowCount.incrementAndGet()
        val tracing: Boolean = traceId <= 10
        var segCount = 0
        var upBytes = 0
        var downBytes = 0
        fun trace(msg: String) {
            if (tracing) log("TRACE#$traceId ${ipString(key.dstIp)}:${key.dstPort} $msg")
        }
        val lock = Object()
        var clientNext: Int = clientIsn + 1 // next seq expected from the client (guarded by lock)
        val ourIsn: Int = Random.nextInt()
        var ourNext: Int = ourIsn + 1 // next seq we will send (guarded by lock)
        var established = false
        var clientFin = false
        var serverEof = false
        var serverEofAtMs: Long = 0
        var serverFinSent = false
        var finSentAtMs: Long = 0
        @Volatile var closed = false
        @Volatile var stream: DuplexStream? = null
        private val sendQueue = LinkedBlockingQueue<ByteArray>()
        private val pending = TreeMap<Int, ByteArray>() // out-of-order segments by seq (guarded by lock)
        private var pendingBytes = 0

        private val closeMarker = ByteArray(0)

        // ---- v0.4.30 downstream reliability (all guarded by lock) ----
        // The client's last advertised receive window (literal bytes —
        // no scaling is negotiated, see handleTcp). Data is only put on
        // the TUN while it fits this window; everything else waits in
        // downPending, and everything sent waits in unacked until the
        // client's ACK covers it, so a segment the kernel dropped on
        // the TUN handoff can be retransmitted instead of wedging the
        // flow forever (the pre-v0.4.30 behavior).
        private var clientWindow: Int = initialWindow
        /** Segment size for downstream packets: our MSS clamped by the client's SYN MSS. */
        private val effMss: Int = minOf(mss, clientMss ?: mss).coerceAtLeast(536)
        /** Oldest sequence number not yet ACKed by the client. */
        private var sndUna: Int = ourIsn + 1
        /** Proxy data received but not yet sent (window closed). FIFO of chunks. */
        private val downPending = java.util.ArrayDeque<ByteArray>()
        private var downPendingBytes = 0
        /** Sent segments in send order (head = oldest = sndUna). */
        private val unacked = java.util.ArrayDeque<UnackedSeg>()
        private var unackedBytes = 0
        /** When the oldest unacked segment was last (re)transmitted; 0 = timer disarmed. */
        private var oldestUnackedSentAtMs: Long = 0
        /** Consecutive duplicate ACKs for sndUna (fast-retransmit trigger). */
        private var dupAckCount = 0
        /** Current retransmission timeout; doubles per timeout, reset on ACK progress. */
        private var rtoMs: Long = TCP_RTO_INITIAL_MS
        /** Sequence number of our FIN once emitted (for FIN retransmission). */
        private var finSeq: Int = 0

        fun sendSynAck() {
            val mssOption = byteArrayOf(2, 4, ((mss ushr 8) and 0xFF).toByte(), (mss and 0xFF).toByte())
            emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                ourIsn, clientNext, TCP_SYN or TCP_ACK, ByteArray(0), mssOption))
        }

        private fun sendAckLocked() {
            emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                ourNext, clientNext, TCP_ACK, ByteArray(0)))
        }

        /** Emits our FIN at the current ourNext and records it for retransmission. */
        private fun emitFinLocked() {
            if (serverFinSent) return
            serverFinSent = true
            finSentAtMs = System.currentTimeMillis()
            finSeq = ourNext
            emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                ourNext, clientNext, TCP_FIN or TCP_ACK, ByteArray(0)))
            ourNext += 1
        }

        /**
         * v0.4.30: move downstream data from downPending onto the TUN,
         * bounded by the client's advertised window (in-flight bytes =
         * ourNext - sndUna must never exceed it). Every emitted segment
         * is retained in unacked until the client's ACK covers it.
         * When the pending queue is empty and the server has EOFed,
         * emit the deferred FIN (and finish the close if the client
         * already FINed). Caller holds lock.
         */
        private fun trySendDownLocked() {
            while (true) {
                val head = downPending.peekFirst() ?: break
                val inFlight = ourNext - sndUna
                val avail = clientWindow - inFlight
                if (avail <= 0) break
                val n = minOf(effMss, avail, head.size)
                val part = if (n == head.size) {
                    downPending.pollFirst()
                    head
                } else {
                    downPending.pollFirst()
                    downPending.addFirst(head.copyOfRange(n, head.size))
                    head.copyOfRange(0, n)
                }
                downPendingBytes -= n
                if (unacked.isEmpty()) oldestUnackedSentAtMs = System.currentTimeMillis()
                unacked.addLast(UnackedSeg(ourNext, part))
                unackedBytes += n
                emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                    ourNext, clientNext, TCP_PSH or TCP_ACK, part))
                ourNext += n
            }
            if (serverEof && downPending.isEmpty() && !serverFinSent) {
                emitFinLocked()
                if (clientFin) finalizeCloseLocked()
            }
            // Wake a down-pump parked on the pending cap (it re-checks).
            lock.notifyAll()
        }

        /**
         * Drop retained segments the client's cumulative ACK now covers
         * (splitting the head segment on a partial ACK) and move sndUna.
         * Caller holds lock; [ack] is already known to be > sndUna.
         */
        private fun advanceUnackedLocked(ack: Int) {
            while (true) {
                val head = unacked.peekFirst() ?: break
                val segEnd = head.seq + head.data.size
                when {
                    ack - segEnd >= 0 -> {
                        unacked.pollFirst()
                        unackedBytes -= head.data.size
                    }
                    ack - head.seq > 0 -> {
                        val cut = ack - head.seq
                        unacked.pollFirst()
                        unacked.addFirst(UnackedSeg(ack, head.data.copyOfRange(cut, head.data.size)))
                        unackedBytes -= cut
                        break
                    }
                    else -> break
                }
            }
            sndUna = ack
            dupAckCount = 0
            rtoMs = TCP_RTO_INITIAL_MS // ACK progress: reset the backoff
            oldestUnackedSentAtMs = if (unacked.isEmpty()) 0 else System.currentTimeMillis()
        }

        /** Re-emit the oldest unacked segment (or the FIN if only it is unacked). Caller holds lock. */
        private fun retransmitOldestLocked(reason: String) {
            val head = unacked.peekFirst()
            if (head != null) {
                trace("retx ($reason): seqRel=${head.seq - ourIsn} len=${head.data.size} unacked=$unackedBytes")
                emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                    head.seq, clientNext, TCP_PSH or TCP_ACK, head.data))
                oldestUnackedSentAtMs = System.currentTimeMillis()
            } else if (serverFinSent && (finSeq + 1 - sndUna) > 0) {
                trace("retx ($reason): FIN")
                emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                    finSeq, clientNext, TCP_FIN or TCP_ACK, ByteArray(0)))
                finSentAtMs = System.currentTimeMillis()
            }
        }

        /**
         * Sweeper hook (v0.4.30): if the oldest unacked downstream
         * segment (or an unacked FIN) has waited at least rtoMs, resend
         * it and back the RTO off exponentially. This is the ONLY
         * recovery a tail loss has — no later data exists to trigger
         * duplicate ACKs — and before v0.4.30 it did not exist at all.
         */
        fun checkRetransmit(nowMs: Long) {
            synchronized(lock) {
                if (closed) return
                val dataWaiting = !unacked.isEmpty() && oldestUnackedSentAtMs > 0 &&
                    nowMs - oldestUnackedSentAtMs >= rtoMs
                val finWaiting = unacked.isEmpty() && serverFinSent &&
                    (finSeq + 1 - sndUna) > 0 && finSentAtMs > 0 &&
                    nowMs - finSentAtMs >= rtoMs
                if (dataWaiting || finWaiting) {
                    retransmitOldestLocked("RTO ${rtoMs}ms")
                    rtoMs = minOf(rtoMs * 2, TCP_RTO_MAX_MS)
                }
            }
        }

        private fun sendRstLocked() {
            emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                ourNext, clientNext, TCP_RST or TCP_ACK, ByteArray(0)))
        }

        /** Starts the connect + up-pump thread; the down-pump spawns once connected. */
        fun startSession() {
            Thread({
                // Give the client's first payload (e.g. a TLS ClientHello) a
                // short window to arrive so it rides WITH the proxy header in
                // the first WebSocket message, like Xray sends it — one round
                // trip less per flow. Server-speaks-first flows (SSH) just
                // pay this small delay once at connect time.
                val first = try {
                    sendQueue.poll(FIRST_PAYLOAD_WAIT_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
                } catch (e: InterruptedException) {
                    null
                }
                if (first === closeMarker) {
                    onServerEof()
                    return@Thread
                }
                val firstPayload = first ?: ByteArray(0)
                val s = try {
                    dialer.openTcp(ipString(key.dstIp), key.dstPort, firstPayload)
                } catch (t: Throwable) {
                    val n = tcpDialFailureCount.incrementAndGet()
                    if (n <= 5 || n % 20 == 0) {
                        log("d2xray: TCP ${ipString(key.dstIp)}:${key.dstPort} dial failed ($n): ${t.javaClass.simpleName}: ${t.message}")
                    }
                    synchronized(lock) {
                        if (!closed) sendRstLocked()
                    }
                    forceClose()
                    return@Thread
                }
                stream = s
                if (closed) {
                    try { s.close() } catch (t: Throwable) { /* ignore */ }
                    return@Thread
                }
                Thread({ downPump(s) }, "d2xray-tcp-down").apply { isDaemon = true; start() }
                upPump(s)
            }, "d2xray-tcp-up").apply { isDaemon = true; start() }
        }

        private val createdAtMs = System.currentTimeMillis()
        @Volatile private var closeReason = ""
        @Volatile private var streamClosedByUs = false
        private fun noteCloseReason(reason: String) {
            if (closeReason.isEmpty()) closeReason = reason
        }

        /** Client payload (queued by onSegment) -> proxy stream. */
        private fun upPump(s: DuplexStream) {
            try {
                while (true) {
                    val item = sendQueue.take()
                    if (item === closeMarker) { trace("up-pump: closeMarker (client FIN) -> closing stream"); break }
                    s.send(item)
                    upBytes += item.size
                }
            } catch (t: Throwable) {
                if (!closed && !streamClosedByUs) {
                    noteCloseReason("error kirim ke server: ${t.javaClass.simpleName}: ${t.message}")
                    log("d2xray: TCP ${ipString(key.dstIp)}:${key.dstPort} up-pump error: ${t.javaClass.simpleName}: ${t.message}")
                }
            } finally {
                try { s.close() } catch (t: Throwable) { /* ignore */ }
                onServerEof()
            }
        }

        /** Proxy stream -> TUN packets. */
        private fun downPump(s: DuplexStream) {
            try {
                var chunkNo = 0
                while (true) {
                    val chunk = s.receive()
                    if (chunk == null) { noteCloseReason("server nutup (EOF)"); trace("down-pump: receive()=null (peer closed) downBytes=$downBytes"); break }
                    if (chunk.isEmpty()) continue
                    chunkNo++
                    downBytes += chunk.size
                    if (chunkNo <= 6) trace("down chunk#$chunkNo ${chunk.size}B total=$downBytes")
                    // v0.4.30: do NOT blast the chunk at the app and
                    // forget it (the pre-fix behavior — a kernel-side
                    // drop was unrecoverable). Queue it; trySendDownLocked
                    // emits only what fits the client's window and keeps
                    // every segment until it is ACKed. If the client
                    // stalls, the backlog parks HERE and backpressure
                    // propagates to the proxy stream (bounded by
                    // DOWN_PENDING_CAP_BYTES) instead of becoming loss.
                    synchronized(lock) {
                        if (closed) return
                        downPending.addLast(chunk)
                        downPendingBytes += chunk.size
                        trySendDownLocked()
                        while (downPendingBytes > DOWN_PENDING_CAP_BYTES && !closed) {
                            try { lock.wait(200) } catch (e: InterruptedException) { return }
                            trySendDownLocked()
                        }
                    }
                }
            } catch (t: Throwable) {
                // Stream read failed: treat as EOF. When WE closed the
                // stream (client FIN/RST teardown), the blocked read throws
                // "Socket closed" as a pure echo — that is a normal close,
                // not an error, and must not be logged as one.
                if (!closed && !streamClosedByUs) {
                    noteCloseReason("error dari server: ${t.javaClass.simpleName}: ${t.message}")
                    log("d2xray: TCP ${ipString(key.dstIp)}:${key.dstPort} down-pump error: ${t.javaClass.simpleName}: ${t.message}")
                }
            } finally {
                onServerEof()
            }
        }

        /** The proxy side is done (EOF or error): send our FIN and maybe finish. */
        private fun onServerEof() {
            synchronized(lock) {
                if (closed) return
                if (!serverEof) serverEofAtMs = System.currentTimeMillis()
                serverEof = true
                noteCloseReason(if (clientFin) "tutup normal (FIN dua arah)" else "server nutup duluan (EOF)")
                // v0.4.30: the FIN is emitted by trySendDownLocked once
                // the downstream queue has drained (its sequence number
                // must follow the last data byte actually sent, not the
                // last byte received from the proxy). When the queue is
                // already empty this emits immediately, as before.
                trySendDownLocked()
            }
        }

        fun onSegment(seq: Int, ack: Int, flags: Int, payload: ByteArray, win: Int) {
            synchronized(lock) {
                if (closed) return
                if (segCount < 16) {
                    segCount++
                    val fl = StringBuilder()
                    if (flags and TCP_SYN != 0) fl.append('S')
                    if (flags and TCP_ACK != 0) fl.append('A')
                    if (flags and TCP_PSH != 0) fl.append('P')
                    if (flags and TCP_FIN != 0) fl.append('F')
                    if (flags and TCP_RST != 0) fl.append('R')
                    trace("seg#$segCount flags=$fl seqRel=${seq - clientIsn} ackRel=${ack - ourIsn} len=${payload.size} diff=${seq - clientNext} est=$established")
                }
                if (flags and TCP_RST != 0) {
                    trace("RST from client -> finalizeClose")
                    noteCloseReason("RST dari app")
                
                    finalizeCloseLocked()
                    return
                }
                if (payload.isEmpty() && established && seq - clientNext < 0) {
                    // TCP keepalive probe (seq below the next expected
                    // byte): answer with an ACK, otherwise the peer keeps
                    // probing and may eventually abandon the flow.
                    sendAckLocked()
                }
                if (!established && flags and TCP_ACK != 0 && ack - (ourIsn + 1) >= 0) {
                    // Any ACK covering our SYN-ACK establishes the flow
                    // (before v0.4.30 this required ack == ourNext, which
                    // server-speaks-first data could push past the
                    // handshake ACK, leaving the flow "unestablished").
                    established = true
                }
                var consumedPayload = 0
                if (payload.isNotEmpty()) {
                    consumedPayload = handlePayloadLocked(seq, payload)
                }
                // v0.4.30: track the client's window and process its ACKs
                // of OUR downstream data. Before, the ack field was read
                // for the handshake check only and then thrown away —
                // nothing was ever retransmitted, so a single segment
                // dropped by the client's kernel wedged the flow.
                val prevWindow = clientWindow
                clientWindow = win
                if (flags and TCP_ACK != 0) {
                    val ackDiff = ack - sndUna
                    if (ackDiff > 0 && ack - ourNext <= 0) {
                        advanceUnackedLocked(ack)
                    } else if (ackDiff == 0 && payload.isEmpty() && seq == clientNext && !unacked.isEmpty()) {
                        if (win != prevWindow) {
                            dupAckCount = 0 // window update, not a duplicate ACK
                        } else {
                            dupAckCount++
                            if (dupAckCount >= 3) {
                                retransmitOldestLocked("3 dup ACK")
                                dupAckCount = 0
                            }
                        }
                    }
                    trySendDownLocked() // the window may have opened
                }
                if (flags and TCP_FIN != 0) {
                    val finSeq = seq + consumedPayload
                    if (finSeq == clientNext && !clientFin) {
                        clientFin = true
                        noteCloseReason("app nutup (FIN)")
                        trace("client FIN accepted (finSeq ok)")
                        clientNext += 1
                        sendAckLocked()
                        if (serverFinSent) {
                            // Our FIN is out; both sides done.
                            finalizeCloseLocked()
                        } else if (serverEof) {
                            // Server EOFed but our FIN is still queued
                            // behind downstream data: trySendDownLocked
                            // emits it (and finalizes) once drained.
                            trySendDownLocked()
                        } else {
                            // Close the stream: the down-pump sees EOF and
                            // sends our FIN (see onServerEof).
                            sendQueue.offer(closeMarker)
                            streamClosedByUs = true
                            try { stream?.close() } catch (t: Throwable) { /* ignore */ }
                        }
                    } else if (!clientFin) {
                        sendAckLocked() // duplicate / early FIN: just re-ACK
                    }
                }
            }
        }

        /** Returns how many of [payload]'s bytes were positioned at seq (for FIN accounting). */
        private fun handlePayloadLocked(seq: Int, payload: ByteArray): Int {
            val diff = seq - clientNext
            when {
                diff == 0 -> {
                    deliverLocked(payload)
                    drainPendingLocked()
                    sendAckLocked()
                }
                diff > 0 -> {
                    if (pendingBytes + payload.size <= 64 * 1024 && !pending.containsKey(seq)) {
                        pending[seq] = payload
                        pendingBytes += payload.size
                    }
                    sendAckLocked() // duplicate ACK: signals the gap
                }
                else -> {
                    val overlap = -diff
                    if (overlap < payload.size) {
                        deliverLocked(payload.copyOfRange(overlap, payload.size))
                        drainPendingLocked()
                    }
                    sendAckLocked()
                }
            }
            return payload.size
        }

        private fun deliverLocked(data: ByteArray) {
            clientNext += data.size
            sendQueue.offer(data)
        }

        private fun drainPendingLocked() {
            while (true) {
                val seg = pending.remove(clientNext) ?: break
                pendingBytes -= seg.size
                deliverLocked(seg)
            }
            // Trim/drop segments that are now fully in the past.
            val it = pending.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (e.key - clientNext < 0) {
                    pendingBytes -= e.value.size
                    it.remove()
                }
            }
        }

        private fun finalizeCloseLocked() {
            if (closed) return
            closed = true
            streamClosedByUs = true
            val fc = flowCloseLogCount.incrementAndGet()
            if (fc <= 120) {
                log("FLOW tutup: ${ipString(key.dstIp)}:${key.dstPort} (${closeReason.ifEmpty { "tidak tercatat" }}, up=${upBytes}B, down=${downBytes}B, umur=${(System.currentTimeMillis() - createdAtMs) / 1000}s)")
            }
            tcpFlows.remove(key, this)
            try { stream?.close() } catch (t: Throwable) { /* ignore */ }
            sendQueue.offer(closeMarker)
            lock.notifyAll() // wake a down-pump parked on the pending cap
        }

        fun forceClose() {
            noteCloseReason("dipaksa tutup (VPN berhenti/sweeper)")
            synchronized(lock) { finalizeCloseLocked() }
        }
    }

    // ------------------------------------------------------------------
    // UDP
    // ------------------------------------------------------------------

    private fun handleUdp(packet: ByteArray, ihl: Int, end: Int, srcIp: Int, dstIp: Int) {
        if (end - ihl < 8) return
        val srcPort = u16At(packet, ihl)
        val dstPort = u16At(packet, ihl + 2)
        val udpLen = u16At(packet, ihl + 4)
        val payloadEnd = if (udpLen in 8..(end - ihl)) ihl + udpLen else end
        val payload = packet.copyOfRange(ihl + 8, payloadEnd)
        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)
        val isDns = dstPort == DNS_PORT

        if (isDns) {
            val question = parseDnsQuestion(payload)
            if (question != null) {
                val (qname, qtype, qEnd) = question
                if (qtype == 28) {
                    // AAAA (IPv6) query: this TUN is IPv4-only, so a real
                    // AAAA answer would send apps (Chrome above all) chasing
                    // IPv6 addresses that can never be routed here. Answer
                    // locally with an empty NOERROR so the app uses A.
                    val n = dnsAaaaLogCount.incrementAndGet()
                    if (n <= 5) log("DNS $qname AAAA -> dijawab kosong lokal (TUN IPv4-only)")
                    emit(buildUdpPacket(dstIp, srcIp, dstPort, srcPort, buildEmptyDnsResponse(payload, qEnd)))
                    return
                }
                val n = dnsNameLogCount.incrementAndGet()
                if (n <= 80) log("DNS tanya: $qname (type $qtype)")
            }
        }

        if (!isDns && (fastFailNonDnsUdp || (rejectUdp443 && dstPort == 443))) {
            val n = udpBlockLogCount.incrementAndGet()
            if (n <= 5) {
                if (dstPort == 443 && !fastFailNonDnsUdp) {
                    log("UDP 443 (QUIC) ditolak (fast-fail ICMP): ${ipString(dstIp)}:443 — pengaturan Reject UDP 443 aktif, app fallback TCP")
                } else {
                    log("UDP non-DNS diblokir (fast-fail ICMP): ${ipString(dstIp)}:$dstPort — app dipaksa fallback TCP")
                }
            }
            emit(buildIcmpPortUnreachable(packet, ihl, end))
            return
        }

        // DNS destination already known to be UDP-broken this session:
        // straight to DNS-over-TCP, no UDP attempt.
        if (isDns && dnsUdpFailedDests.containsKey(dnsDestKey(dstIp, dstPort))) {
            logDnsQuery(dstIp, dstPort, viaTcp = true)
            serveDnsViaTcp(key, payload)
            return
        }
        if (isDns) logDnsQuery(dstIp, dstPort, viaTcp = false)

        var flow = udpFlows[key]
        if (flow == null) {
            // Creating the flow is now cheap: the channel (and its blocking
            // WebSocket connect) happens on the flow's own sender thread,
            // NEVER here — this runs on the single TUN reader thread, and
            // every millisecond spent connecting here freezes ALL apps'
            // packets (the cold-start "internet nunggu lama baru ngalir").
            val created = UdpFlow(key)
            val prev = udpFlows.putIfAbsent(key, created)
            if (prev != null) {
                flow = prev
            } else {
                flow = created
                created.start()
            }
        }
        flow.lastActivityMs = System.currentTimeMillis()
        if (isDns) flow.trackDnsQuery(payload)
        flow.enqueueSend(ipString(dstIp), dstPort, payload)
    }

    private class PendingDnsQuery(val payload: ByteArray, val sentAtMs: Long)

    private inner class UdpFlow(val key: FlowKey) {
        // v0.4.24: the channel is created and connected on this flow's
        // SENDER thread, not in the constructor. The constructor runs on
        // the TUN reader thread; a non-mux channel's first sendTo() (and a
        // mux channel's session build) blocks on a full WS connect, and
        // every block there froze every app's traffic — the cold-start
        // stall in both modes. Sends are queued here and drained by the
        // sender thread once the channel exists.
        @Volatile var channel: UdpChannel? = null
        @Volatile var lastActivityMs: Long = System.currentTimeMillis()
        @Volatile var closed = false
        private val sendQueue = LinkedBlockingQueue<UdpDatagram>()
        @Volatile private var senderThread: Thread? = null
        @Volatile private var pumpThread: Thread? = null

        /** Queue one datagram for the sender thread; never blocks the caller. */
        fun enqueueSend(host: String, port: Int, data: ByteArray) {
            if (!closed) sendQueue.offer(UdpDatagram(host, port, data))
        }

        /** Sender thread body: connect the channel, then drain the queue in order. */
        private fun senderLoop() {
            val ch = try {
                dialer.openUdpChannel()
            } catch (t: Throwable) {
                onChannelDead(t, null)
                return
            }
            channel = ch
            if (closed) {
                try { ch.close() } catch (t: Throwable) { /* ignore */ }
                return
            }
            while (!closed) {
                val d = try {
                    sendQueue.take()
                } catch (e: InterruptedException) {
                    break
                }
                try {
                    ch.sendTo(d.host, d.port, d.data)
                } catch (t: Throwable) {
                    onChannelDead(t, d)
                    break
                }
            }
        }

        /**
         * The channel could not be opened or a send failed: same handling
         * the reader thread used to do inline — DNS falls back to
         * DNS-over-TCP (the failed datagram AND everything still queued),
         * other UDP just drops the flow so the next packet rebuilds it.
         */
        private fun onChannelDead(t: Throwable, failed: UdpDatagram?) {
            if (closed) return
            if (key.dstPort == DNS_PORT) {
                noteDnsFailure("channel UDP ke ${ipString(key.dstIp)}:${key.dstPort}: ${t.javaClass.simpleName}: ${t.message}")
                dnsUdpFailedDests[dnsDestKey(key.dstIp, key.dstPort)] = true
                log("DNS via TCP (UDP gagal): ${ipString(key.dstIp)}:${key.dstPort}")
                if (udpFlows.remove(key, this)) forceClose()
                val stranded = mutableListOf<ByteArray>()
                if (failed != null) stranded.add(failed.data)
                while (true) {
                    val d = sendQueue.poll() ?: break
                    stranded.add(d.data)
                }
                for (payload in stranded) {
                    if (payload.size >= 2) noteTcpAnswered(u16At(payload, 0))
                    serveDnsViaTcp(key, payload)
                }
            } else {
                log("d2xray: UDP ${ipString(key.dstIp)}:${key.dstPort} send failed: ${t.javaClass.simpleName}: ${t.message}")
                if (udpFlows.remove(key, this)) forceClose()
            }
        }

        // DNS bookkeeping (only used when key.dstPort == DNS_PORT): queries
        // awaiting a UDP answer, by DNS transaction ID, and IDs already
        // answered via the TCP fallback (late UDP duplicates get dropped).
        private val pendingDns = ConcurrentHashMap<Int, PendingDnsQuery>()
        private val tcpAnsweredDns = ConcurrentHashMap<Int, Long>()

        fun trackDnsQuery(payload: ByteArray) {
            if (key.dstPort != DNS_PORT || payload.size < 2) return
            pendingDns[u16At(payload, 0)] = PendingDnsQuery(payload, System.currentTimeMillis())
        }

        fun noteTcpAnswered(dnsId: Int) {
            tcpAnsweredDns[dnsId] = System.currentTimeMillis()
        }

        /** Removes and returns the payloads of DNS queries unanswered for > [timeoutMs]. */
        fun expireDnsQueries(nowMs: Long, timeoutMs: Long): List<ByteArray> {
            if (key.dstPort != DNS_PORT || pendingDns.isEmpty()) return emptyList()
            val out = mutableListOf<ByteArray>()
            val it = pendingDns.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (nowMs - e.value.sentAtMs > timeoutMs) {
                    out.add(e.value.payload)
                    it.remove()
                }
            }
            return out
        }

        fun start() {
            senderThread = Thread({ senderLoop() }, "d2xray-udp-send").apply { isDaemon = true; start() }
            pumpThread = Thread({
                // Wait for the sender thread to connect the channel; a
                // null here is NOT EOF (that mixup starved DNS in v0.2.8).
                while (!closed && channel == null) {
                    try { Thread.sleep(5) } catch (e: InterruptedException) { break }
                }
                val ch = channel
                if (ch == null) {
                    udpFlows.remove(key, this)
                    return@Thread
                }
                try {
                    while (!closed) {
                        val datagram = ch.receiveFrom() ?: break
                        lastActivityMs = System.currentTimeMillis()
                        // Replies are addressed from the flow's target back
                        // to the client; per-flow channels only ever carry
                        // this target's traffic. If the channel reports an
                        // IP-literal source (mux), prefer it.
                        var srcIp = key.dstIp
                        var srcPort = key.dstPort
                        if (datagram.port > 0 && AddrCodec.isIpv4Literal(datagram.host)) {
                            srcIp = AddrCodec.ipv4Bytes(datagram.host)
                                .fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }
                            srcPort = datagram.port
                        }
                        if (key.dstPort == DNS_PORT && datagram.data.size >= 2) {
                            val dnsId = u16At(datagram.data, 0)
                            if (tcpAnsweredDns.remove(dnsId) != null) {
                                // Late duplicate: the TCP fallback already
                                // answered this query; don't inject it twice.
                                continue
                            }
                            pendingDns.remove(dnsId)
                            logDnsReply(srcIp, srcPort, datagram.data.size)
                            val an = dnsAnswerLogCount.incrementAndGet()
                            if (an <= 20) {
                                val a = firstAAnswer(datagram.data)
                                if (a != null) log("DNS jawab A: $a")
                            }
                        }
                        emit(buildUdpPacket(srcIp, key.srcIp, srcPort, key.srcPort, datagram.data))
                    }
                } catch (t: Throwable) {
                    // Channel failed: session over.
                    if (!closed) {
                        if (key.dstPort == DNS_PORT) {
                            noteDnsFailure("channel UDP dari ${ipString(key.dstIp)}:${key.dstPort}: ${t.javaClass.simpleName}: ${t.message}")
                        } else {
                            log("d2xray: UDP ${ipString(key.dstIp)}:${key.dstPort} pump error: ${t.javaClass.simpleName}: ${t.message}")
                        }
                    }
                } finally {
                    udpFlows.remove(key, this)
                }
            }, "d2xray-udp-pump").apply { isDaemon = true; start() }
        }

        fun forceClose() {
            closed = true
            try { channel?.close() } catch (t: Throwable) { /* ignore */ }
            try { senderThread?.interrupt() } catch (t: Throwable) { /* ignore */ }
        }
    }
}
