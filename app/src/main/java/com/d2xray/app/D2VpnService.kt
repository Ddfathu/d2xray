package com.d2xray.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import org.json.JSONArray
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** In-memory log shared by the service and the UI (capped, newest last).
 *  v0.4.31: every line passes through [LogFilter] first — repeated
 *  failure lines (Dial GAGAL / DNS gagal / TRACE …) collapse into a
 *  periodic count instead of flooding the log while a front is dead. */
object D2Log {
    private val buffer = mutableListOf<String>()
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)
    private val filter = LogFilter()

    private fun appendLocked(line: String) {
        buffer.add("${timeFmt.format(Date())}  $line")
        while (buffer.size > 1500) buffer.removeAt(0)
    }

    fun add(line: String) {
        val out = filter.offer(line)
        if (out.isEmpty()) return
        synchronized(buffer) { for (l in out) appendLocked(l) }
    }

    /** Tell the log filter whether the session has connected yet —
     *  while it has not, connect-path failures summarise as one
     *  "Masih menghubungkan: …" line per window instead of per-key
     *  repeat counts. Called by the self-test loop. */
    fun setConnected(value: Boolean) {
        val out = filter.setConnected(value)
        if (out.isEmpty()) return
        synchronized(buffer) { for (l in out) appendLocked(l) }
    }

    fun lines(): List<String> = synchronized(buffer) { buffer.toList() }

    fun clear() {
        filter.reset()
        synchronized(buffer) { buffer.clear() }
    }
}

class D2VpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.d2xray.app.action.START"
        const val ACTION_STOP = "com.d2xray.app.action.STOP"
        const val PREFS = "d2xray"
        const val KEY_PROFILES = "profiles"
        const val KEY_SELECTED = "selected_index"

        private const val CHANNEL_ID = "d2xray"
        private const val NOTIFICATION_ID = 1

        private const val SELF_TEST_TCP_TIMEOUT_MS = 6_000L
        private const val SELF_TEST_DNS_TIMEOUT_MS = 6_000L
        private const val SELF_TEST_INTERVAL_MS = 20_000L

        /** Consecutive failed self-tests before the connection is declared dead. */
        private const val DEAD_TEST_STREAK = 5
        private const val PING_STREAK_LIMIT = 2

        /** Cold start (never healthy yet): escalate and retest much faster —
         *  with the steady-state values a dead first attempt ate minutes
         *  before the first rebuild (5 cycles x test time + 20 s waits,
         *  then a growing supervisor backoff on top). */
        private const val COLD_DEAD_STREAK = 2
        private const val COLD_TEST_INTERVAL_MS = 3_000L

        @Volatile
        var isRunning: Boolean = false
            private set

        /** True while a connect is in flight or the tunnel is up (worker alive). */
        @Volatile
        var isActive: Boolean = false
            private set

        /**
         * Honest status, in Indonesian. "Terhubung" is only reported after
         * the connectivity self-test passes; a TUN that is up while every
         * flow fails reads "Terhubung, tidak ada internet" (or "Terhubung,
         * DNS gagal" when only DNS is broken) instead of a bare "Connected".
         */
        @Volatile
        var statusText: String = "Berhenti"
            private set

        @Volatile
        var lastError: String? = null
            private set

        /** Live traffic counters for the current session (TUN-level bytes). */
        @Volatile
        var totalUp: Long = 0

        @Volatile
        var totalDown: Long = 0

        /** The dialer of the running session, for the UI ping test. */
        @Volatile
        var activeDialer: ProxyDialer? = null
            internal set

        @Volatile
        var pingResult: String? = null
            internal set

        /** Latest ping in ms for the home-screen colour code:
         *  -1 = timeout, -2 = no result yet. Set by Auto Ping and
         *  by the manual TES PING (its 3-round average). */
        @Volatile
        var lastPingMs: Long = -2L
            internal set

        /** Raw ping probe URL from settings (the service refreshes
         *  it from D2Settings; the UI sets it before a manual ping).
         *  Parsed per probe by pingOnce. */
        @Volatile
        var pingUrl: String = "http://www.gstatic.com/generate_204"

        @Volatile
        private var pingInFlight: Boolean = false

        /**
         * Ping test through the ACTIVE tunnel: 3 rounds of
         * dial + GET gstatic/generate_204, timed until the first response
         * byte — the same path user traffic takes. Result lands in
         * [pingResult] (and the log) for the UI to pick up.
         */
        fun requestPing() {
            val dialer = activeDialer
            if (dialer == null || !isActive) {
                pingResult = "Ping: belum terhubung"
                return
            }
            if (pingInFlight) return
            pingInFlight = true
            pingResult = "Ping: mengukur…"
            Thread({
                try {
                    val times = mutableListOf<Long>()
                    val parts = mutableListOf<String>()
                    repeat(3) {
                        val ms = pingOnce(dialer)
                        if (ms >= 0) {
                            times.add(ms)
                            parts.add("$ms ms")
                        } else {
                            parts.add("timeout")
                        }
                    }
                    val avg = if (times.isNotEmpty()) {
                        " — rata-rata ${times.sum() / times.size} ms"
                    } else {
                        ""
                    }
                    pingResult = "Ping: " + parts.joinToString(", ") + avg
                    lastPingMs = if (times.isNotEmpty()) times.sum() / times.size else -1L
                    D2Log.add(pingResult!!)
                } finally {
                    pingInFlight = false
                }
            }, "d2xray-ping").apply { isDaemon = true; start() }
        }

        /** One ping round: milliseconds until the first response byte, or -1.
         *  (URL parsing lives in WarmPing.kt: [parsePingUrl].) */
        private fun pingOnce(dialer: ProxyDialer): Long {
            val started = System.nanoTime()
            var stream: DuplexStream? = null
            try {
                val target = parsePingUrl(pingUrl)
                stream = dialer.openTcp(target.host, target.port)
                val s = stream ?: return -1L
                val hostHeader = if (target.port == 80 || target.port == 443) {
                    target.host
                } else {
                    "${target.host}:${target.port}"
                }
                val request = "GET ${target.path} HTTP/1.1\r\nHost: $hostHeader\r\nConnection: close\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII)
                val holder = arrayOfNulls<ByteArray>(1)
                val reader = Thread({
                    try {
                        holder[0] = if (target.tls) {
                            val tls = TlsClient(s, target.host, target.port)
                            tls.handshake()
                            tls.write(request)
                            tls.read()
                        } else {
                            s.send(request)
                            s.receive()
                        }
                    } catch (t: Throwable) { /* closed on timeout */ }
                }).apply { isDaemon = true; start() }
                reader.join(6_000)
                val first = holder[0]
                return if (first != null && first.isNotEmpty()) {
                    (System.nanoTime() - started) / 1_000_000
                } else {
                    -1
                }
            } catch (t: Throwable) {
                return -1
            } finally {
                try { stream?.close() } catch (t: Throwable) { /* ignore */ }
            }
        }

        /** Fresh full probe (dial + TLS handshake on the first round
         *  for https targets) that on success hands back a reusable
         *  [WarmPing] for later Auto Ping rounds. Returns (first-byte
         *  ms or -1, warm session or null). */
        private fun pingFreshWarm(
            dialer: ProxyDialer,
            target: PingUrlParts,
            key: String
        ): Pair<Long, WarmPing?> {
            var stream: DuplexStream? = null
            return try {
                stream = dialer.openTcp(target.host, target.port)
                val s = stream ?: return Pair(-1L, null)
                val tls = if (target.tls) TlsClient(s, target.host, target.port) else null
                val warm = WarmPing(key, s, tls, target)
                val ms = warm.round()
                when {
                    ms < 0 -> Pair(-1L, null)
                    warm.reusable -> Pair(ms, warm)
                    else -> Pair(ms, null)
                }
            } catch (t: Throwable) {
                try { stream?.close() } catch (t2: Throwable) { /* ignore */ }
                Pair(-1L, null)
            }
        }

        // Built-in preset: the user's own fork DNSTT server (v0.4.32;
        // domain/resolver corrected in v0.4.37). The server now has a
        // real NS delegation (slow.dfathu.com -> ns1.dfathu.com ->
        // 52.63.177.154, created 2026-12-10), so queries go to the
        // OPERATOR resolver (token expanded at connect time) and
        // recurse to the server — direct UDP 53 to the server IP is
        // carrier-blocked, which is why the v0.4.32 direct-IP preset
        // never connected from the phone. Seeded ONCE via a marker
        // pref: it appears on fresh installs and on install-over
        // alike, is never duplicated, and if the user deletes it the
        // marker keeps it from coming back.
        private const val KEY_PRESET_SEEDED = "preset_dnstt_seeded_v1"
        private const val KEY_PRESET_MIGRATED_V2 = "preset_dnstt_migrated_v2"
        private const val PRESET_UUID = "6c4e4c39-5c9b-4ac9-8a19-02c71feffa40"
        private const val PRESET_OLD_DOMAIN = "slow.dfathu1.web.id"
        private const val PRESET_OLD_RESOLVER = "52.63.177.154:53"
        private const val PRESET_DOMAIN = "slow.dfathu.com"

        private const val KEY_PRESET_SSHCF_SEEDED = "preset_sshcf_seeded_v1"
        fun presetSshCfProfile(): Profile = Profile(
            name = "SSH Cloudflare (Altare)",
            protocol = "sshcf",
            address = "ssh-tcp.dfathu.com",
            port = 443,
            credential = "dd",
            sshUser = "dd",
            network = "tcp",
            security = "tls",
            sni = "ssh-tcp.dfathu.com"
        )

        private const val KEY_PRESET_SSHSTUNNEL_SEEDED = "preset_sshstunnel_seeded_v1"
        fun presetSshStunnelProfile(): Profile = Profile(
            name = "SSH Stunnel Altare",
            protocol = "sshstunnel",
            address = "sg-sgp06.altare.global",
            port = 25529,
            credential = "dd",
            sshUser = "dd",
            network = "tcp",
            security = "tls",
            sni = "sg-sgp06.altare.global"
        )

        fun presetDnsttProfile(): Profile = Profile(
            name = "DNSTT Server Sendiri",
            protocol = "vless",
            address = PRESET_DOMAIN,
            port = 53,
            credential = PRESET_UUID,
            network = "dnstt",
            security = "none",
            dnsttDomain = PRESET_DOMAIN,
            dnsttResolvers = DnsDetect.OPERATOR_TOKEN,
            dnsttTransport = "udp",
            dnsttQtype = "TXT",
            dnsttPubKey = ""
        )

        /**
         * v0.4.37 preset migration (pure, harness-tested): rewrite
         * the already-seeded preset's stale fields to the delegated
         * domain + operator resolver. Only fields still holding the
         * exact v0.4.32 seed values are touched — user edits (qtype,
         * a resolver they picked themselves, ...) survive. A deleted
         * preset stays deleted: no profile with the preset UUID =
         * nothing to migrate, nothing resurrected. Returns true when
         * anything changed (caller persists).
         */
        fun migratePresetV2(list: List<Profile>): Boolean {
            val p = list.firstOrNull { it.credential.equals(PRESET_UUID, ignoreCase = true) }
                ?: return false
            var changed = false
            if (p.address.equals(PRESET_OLD_DOMAIN, ignoreCase = true)) {
                p.address = PRESET_DOMAIN; changed = true
            }
            if (p.dnsttDomain.equals(PRESET_OLD_DOMAIN, ignoreCase = true)) {
                p.dnsttDomain = PRESET_DOMAIN; changed = true
            }
            if (p.dnsttResolvers.trim().equals(PRESET_OLD_RESOLVER, ignoreCase = true)) {
                p.dnsttResolvers = DnsDetect.OPERATOR_TOKEN; changed = true
            }
            return changed
        }

        /** Profiles are stored as a JSON array of Profile.toJson() in SharedPreferences. */
        fun loadProfiles(context: Context): MutableList<Profile> {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val raw = prefs.getString(KEY_PROFILES, null)
            val list = try {
                if (raw == null) {
                    mutableListOf()
                } else {
                    val arr = JSONArray(raw)
                    val parsed = mutableListOf<Profile>()
                    for (i in 0 until arr.length()) parsed.add(Profile.fromJson(arr.getJSONObject(i)))
                    parsed
                }
            } catch (t: Throwable) {
                mutableListOf()
            }
            // Seed-once migration for the built-in DNSTT preset.
            try {
                val alreadyHave = list.any { it.credential.equals(PRESET_UUID, ignoreCase = true) }
                if (alreadyHave) {
                    if (!prefs.getBoolean(KEY_PRESET_SEEDED, false)) {
                        prefs.edit().putBoolean(KEY_PRESET_SEEDED, true).apply()
                    }
                } else if (!prefs.getBoolean(KEY_PRESET_SEEDED, false)) {
                    list.add(presetDnsttProfile())
                    prefs.edit()
                        .putBoolean(KEY_PRESET_SEEDED, true)
                        .putBoolean(KEY_PRESET_MIGRATED_V2, true)
                        .apply()
                    saveProfiles(context, list)
                }
                // v0.4.37: one-shot correction of the seeded preset
                // (delegated domain + operator resolver). Runs even
                // when the preset was deleted (no-op then), so the
                // marker settles and it never resurrects.
                if (!prefs.getBoolean(KEY_PRESET_MIGRATED_V2, false)) {
                    if (migratePresetV2(list)) saveProfiles(context, list)
                    prefs.edit().putBoolean(KEY_PRESET_MIGRATED_V2, true).apply()
                }
                if (!prefs.getBoolean(KEY_PRESET_SSHCF_SEEDED, false)) {
                    if (list.none { it.protocol == "sshcf" }) {
                        list.add(presetSshCfProfile())
                        saveProfiles(context, list)
                    }
                    prefs.edit().putBoolean(KEY_PRESET_SSHCF_SEEDED, true).apply()
                }
                if (!prefs.getBoolean(KEY_PRESET_SSHSTUNNEL_SEEDED, false)) {
                    if (list.none { it.protocol == "sshstunnel" }) {
                        list.add(presetSshStunnelProfile())
                        saveProfiles(context, list)
                    }
                    prefs.edit().putBoolean(KEY_PRESET_SSHSTUNNEL_SEEDED, true).apply()
                }
            } catch (t: Throwable) {
                // Seeding must never break profile loading.
            }
            return list
        }

        fun saveProfiles(context: Context, profiles: List<Profile>) {
            val arr = JSONArray()
            profiles.forEach { arr.put(it.toJson()) }
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(KEY_PROFILES, arr.toString()).apply()
        }

        fun loadSelectedIndex(context: Context): Int =
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_SELECTED, 0)

        fun saveSelectedIndex(context: Context, index: Int) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putInt(KEY_SELECTED, index).apply()
        }
    }

    @Volatile
    private var stopRequested = false

    /** Set by the self-test when the connection is provably dead: closing
     *  the TUN then ends the attempt and the supervisor rebuilds it. */
    @Volatile
    private var rebuildRequested = false

    /** Set by the self-test on the first passing TCP test of an attempt;
     *  the supervisor resets its backoff once a connection proved healthy. */
    @Volatile
    private var healthyOnce = false

    /** Set when an attempt failed in a way retrying cannot fix
     *  (VPN permission/establish refused, no profile): the supervisor
     *  must stop instead of retrying every 5 s forever (v0.4.38
     *  connect-failure audit — "gk konek kadang error"). */
    @Volatile
    private var fatalError = false
    private var worker: Thread? = null

    // Foreground-notification traffic updater state (last samples for
    // the per-second rates shown in the notification).
    private var notifUpdater: Thread? = null
    private var lastNotifUp = 0L
    private var lastNotifDown = 0L
    private var lastNotifAtMs = 0L
    private var tunInterface: ParcelFileDescriptor? = null
    private var forwarder: TunForwarder? = null
    private var selfTest: Thread? = null
    private var autoPingThread: Thread? = null

    /** Latest Auto Ping outcome for the notification line ("Ping 123 ms"). */
    @Volatile
    private var lastPingText: String? = null
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onCreate() {
        super.onCreate()
        // Every socket the protocol clients open (inside WsTransport) must
        // bypass this VPN, or the proxy would try to tunnel itself.
        WsTransport.socketProtector = { s -> protect(s) }
        WsTransport.onProtectFailure = {
            D2Log.add("protect() ditolak sistem — lanjut tanpa protect (app sudah di-exclude dari TUN)")
        }
        WsTransport.onResolved = { host, addr ->
            D2Log.add("DNS $host -> ${addr.hostAddress}")
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel("diminta pengguna")
            stopSelf()
            return START_NOT_STICKY
        }
        if (worker?.isAlive == true) return START_STICKY
        stopRequested = false
        fatalError = false
        isActive = true
        statusText = "Menghubungkan…"
        // Foreground NOW, on the main thread: startForegroundService
        // gives ~5 s before the system kills the app with
        // ForegroundServiceDidNotStartInTime, and the worker's first
        // steps (profile load, LB list fetch) must not race that.
        try {
            startForegroundNotification(statusText)
        } catch (t: Throwable) {
            D2Log.add("startForeground gagal: ${t.javaClass.simpleName}: ${t.message}")
        }
        worker = Thread({ runTunnel() }, "d2xray-vpn").apply {
            isDaemon = true
            start()
        }
        startNotificationUpdater()
        return START_STICKY
    }

    /** Connection supervisor: runs one connection attempt; when it dies
     *  on its own (fatal error, dead TUN, or the self-test declaring it
     *  dead) and Auto Reconnect is on, waits with a growing backoff and
     *  runs the next attempt — no manual CONNECT press needed. */
    private fun runTunnel() {
        var attempt = 0
        var everHealthy = false
        var retries = 0
        // v0.4.41: ONE airplane recovery + direct-episode trigger for
        // the whole supervisor lifetime, shared across reconnect
        // attempts. Per-attempt instances reset the failure episode
        // AND the toggle bounds on every rebuild, so a
        // connect-die-reconnect loop never accumulated the direct
        // delay and never toggled (user report 2026-12-11).
        val airplaneRecovery = AirplaneRecovery(
            shell = SuShell(),
            log = { line -> D2Log.add(line) },
            enabled = { D2Settings.airplaneRecovery(this@D2VpnService) },
            networkBack = { DnsDetect.detect(this@D2VpnService).isNotEmpty() }
        )
        val airplaneDirectTrigger = AirplaneDirectTrigger()
        while (!stopRequested) {
            rebuildRequested = false
            healthyOnce = false
            D2Log.setConnected(false) // v0.4.31: a fresh attempt is "Menghubungkan…" again for the log filter
            val died = runTunnelOnce(airplaneRecovery, airplaneDirectTrigger)
            if (stopRequested || !died) break
            if (fatalError) {
                D2Log.add("Auto Reconnect berhenti: error ini butuh tindakan pengguna, bukan coba lagi")
                break
            }
            if (!D2Settings.autoReconnect(this)) break
            if (healthyOnce) {
                everHealthy = true
                attempt = 0
            }
            // The growing backoff is for connections that worked and
            // died. Before the first success ever, retry flat and fast —
            // climbing the ladder on a cold start just adds minutes.
            val delayS = if (!everHealthy) {
                5L
            } else {
                attempt++
                minOf(5L * (1L shl minOf(attempt - 1, 4)), 60L)
            }
            retries++
            statusText = if (everHealthy) "Terputus — menyambung ulang…" else "Menghubungkan…"
            startForegroundNotification(statusText)
            D2Log.add("Auto Reconnect: menyambung ulang dalam $delayS dtk (percobaan ke-$retries)")
            var waitedMs = 0L
            while (!stopRequested && waitedMs < delayS * 1000) {
                try { Thread.sleep(1_000) } catch (e: InterruptedException) { break }
                waitedMs += 1_000
            }
        }
        // Supervisor over (user disconnect / fatal / auto-reconnect
        // off): a pending direct episode must not leak into the
        // next manual CONNECT.
        airplaneDirectTrigger.reset()
        // isActive spans the whole supervisor lifetime (including
        // auto-reconnect backoff): clearing it per attempt made the
        // UI show CONNECT during backoff, and pressing it did nothing
        // (worker alive) — user could not stop a reconnecting VPN.
        isActive = false
        if (stopRequested) statusText = "Berhenti"
        if (!stopRequested) stopSelf()
    }

    /** One connection attempt. Returns true when it ended abnormally
     *  (error or a rebuild request), false on a user-requested stop. */
    private fun runTunnelOnce(
        airplaneRecovery: AirplaneRecovery,
        airplaneDirectTrigger: AirplaneDirectTrigger
    ): Boolean {
        var tunIn: FileInputStream? = null
        var tunOut: FileOutputStream? = null
        var dialerRef: ProxyDialer? = null
        try {
            statusText = "Menghubungkan…"
            startForegroundNotification(statusText)
            val profiles = loadProfiles(this)
            val profile = profiles.getOrNull(loadSelectedIndex(this))
            if (profile == null) {
                fatalError = true
                throw IllegalStateException("Tidak ada profil terpilih — impor/pilih profil dulu")
            }
            lastError = null
            if (profile.isCloudflareLb()) {
                D2Log.add("Menghubungkan: ${profile.displayName()} (cflb/${profile.lbProtocol}, list ${profile.listUrl}${if (profile.mux) ", mux" else ""}${if (!profile.lbEnabled) ", LB MATI — server manual: ${profile.lbManualHost.ifBlank { "(server pertama)" }}" else ""})")
            } else {
                D2Log.add("Menghubungkan: ${profile.displayName()} (${profile.protocol} ${profile.address}:${profile.port}${if (profile.mux) ", mux" else ""})")
            }

            // Cloudflare LB: fetch the server list first (this thread is the
            // VPN worker thread); a failed fetch falls back to the cache and
            // only aborts the connect when there is no cache either.
            // v0.4.41: log the effective airplane settings every
            // attempt, read from prefs — if the user's mode choice
            // never got saved, the log says so plainly instead of
            // the feature silently doing nothing.
            if (profile.network == "dnstt") {
                val mode = D2Settings.airplaneTriggerMode(this@D2VpnService)
                D2Log.add(
                    "Mode pesawat otomatis: " +
                        (if (D2Settings.airplaneRecovery(this@D2VpnService)) "AKTIF" else "NONAKTIF") +
                        ", pemicu ${mode.label}" +
                        (if (mode == AirplaneTriggerMode.DIRECT) {
                            ", ambang ${D2Settings.airplaneDirectDelaySec(this@D2VpnService)}dtk"
                        } else {
                            ""
                        })
                )
            }
            val dialer: ProxyDialer = if (profile.isCloudflareLb()) {
                val url = profile.listUrl.ifBlank { ServerList.DEFAULT_LIST_URL }
                D2Log.add("Mengambil daftar server LB: $url")
                val result = try {
                    ServerList.fetchList(this, url)
                } catch (t: Throwable) {
                    // Cold start (no cache yet) on a network where the list
                    // URL is unreachable until the tunnel is up (bug-quota
                    // SIMs): use the list bundled in the APK so the first
                    // connect is instant too, and seed the cache with it —
                    // from the next connect on, the cache-first path and
                    // its background refresh take over.
                    val bundled = try {
                        assets.open("server-fallback.txt").bufferedReader().readText()
                    } catch (ignored: Throwable) { "" }
                    val servers = ServerList.parse(bundled)
                    if (servers.isEmpty()) throw t
                    D2Log.add("LB: unduh daftar gagal (${t.message}) — pakai daftar bawaan APK (${servers.size} server)")
                    try { ServerList.saveCache(this, url, servers) } catch (ignored: Throwable) { /* best-effort */ }
                    ServerList.Result(servers, fromCache = true)
                }
                D2Log.add("LB: ${result.servers.size} server (${if (result.fromCache) "cache" else "fresh"})")
                result.servers.forEach { D2Log.add("LB server: ${it.toLine()}") }
                // Dead-host memory: hosts marked dead in earlier sessions
                // start in the DEAD tier instead of being rediscovered by
                // the first flows of every connect (the startup stall).
                val lbPrefs = getSharedPreferences("d2xray_lb", android.content.Context.MODE_PRIVATE)
                val nowMs = System.currentTimeMillis()
                val initialDead = (lbPrefs.getStringSet("dead_hosts", emptySet()) ?: emptySet()).mapNotNull { entry ->
                    val parts = entry.split("|")
                    val ts = parts.getOrNull(1)?.toLongOrNull() ?: return@mapNotNull null
                    if (nowMs - ts > LoadBalanceDialer.DEAD_MEMORY_MS) null else parts[0] to ts
                }.toMap()
                if (initialDead.isNotEmpty()) {
                    D2Log.add("LB: ingatan sesi lalu — server mati: ${initialDead.keys.joinToString(", ")}")
                }
                LoadBalanceDialer(
                    profile, result.servers,
                    // v0.4.31: inner dialers get the log too, so their
                    // bug-front failover lines ("Pintu depan … pindah",
                    // "Pintu yang jalan: …") reach the user-visible log.
                    innerFactory = { p -> ProfileDialer(p, log = { line -> D2Log.add(line) }, operatorResolvers = { DnsDetect.detect(this@D2VpnService).map { it.endpoint } }, airplaneRecovery = airplaneRecovery, airplaneTriggerMode = { D2Settings.airplaneTriggerMode(this@D2VpnService) }, airplaneDirectDelaySec = { D2Settings.airplaneDirectDelaySec(this@D2VpnService) }, airplaneDirectTrigger = airplaneDirectTrigger, nativeLibDir = applicationInfo.nativeLibraryDir) },
                    log = { line -> D2Log.add(line) },
                    initialDead = initialDead,
                    onDeadHost = { host, ts ->
                        val cur = (lbPrefs.getStringSet("dead_hosts", emptySet()) ?: emptySet()).toMutableSet()
                        cur.removeAll { it.startsWith("$host|") }
                        cur.add("$host|$ts")
                        lbPrefs.edit().putStringSet("dead_hosts", cur).apply()
                    }
                )
            } else {
                ProfileDialer(profile, log = { line -> D2Log.add(line) }, operatorResolvers = { DnsDetect.detect(this@D2VpnService).map { it.endpoint } }, airplaneRecovery = airplaneRecovery, airplaneTriggerMode = { D2Settings.airplaneTriggerMode(this@D2VpnService) }, airplaneDirectDelaySec = { D2Settings.airplaneDirectDelaySec(this@D2VpnService) }, airplaneDirectTrigger = airplaneDirectTrigger, nativeLibDir = applicationInfo.nativeLibraryDir)
            }

            dialerRef = dialer
            if (stopRequested) {
                // User pressed PUTUSKAN while we were still preparing
                // (e.g. LB list fetch): do not raise the TUN at all.
                D2Log.add("Konek dibatalkan pengguna sebelum TUN naik")
                return false
            }
            val (dns1, dns2) = D2Settings.dnsServers(this)
            val pfd = Builder()
                .setSession("d2xray")
                .addAddress("198.18.0.1", 30)
                .addRoute("0.0.0.0", 0)
                // IPv6 capture (debug + anti-leak): without an IPv6 route,
                // apps' IPv6 traffic silently bypasses the VPN on the real
                // network. With it, IPv6 packets enter the TUN where the
                // (IPv4-only) forwarder counts, logs and drops them, so
                // IPv6-happy apps fall back to IPv4 instead of hanging.
                .addAddress("fd00:d2:2026::1", 64)
                .addRoute("::", 0)
                .addDnsServer(dns1)
                .addDnsServer(dns2)
                .setMtu(D2Settings.tunMtu(this@D2VpnService))
                .setBlocking(true)
                .addDisallowedApplication(packageName)
                .establish()
            if (pfd == null) {
                // Permission revoked / another VPN holds the slot:
                // retrying cannot fix this, it needs the user.
                fatalError = true
                throw IllegalStateException(
                    "Sistem menolak membuat VPN (izin dicabut atau VPN lain masih aktif) — " +
                        "putuskan VPN lain / izinkan lagi, lalu CONNECT"
                )
            }
            tunInterface = pfd
            tunIn = FileInputStream(pfd.fileDescriptor)
            tunOut = FileOutputStream(pfd.fileDescriptor)
            val out = tunOut
            val outLock = Object()

            val fwd = TunForwarder(
                dialer = dialer,
                // LB profiles: the Worker's non-DNS UDP is a black hole.
                // DNSTT profiles: UDP works but is far too slow for QUIC —
                // YouTube stalls on UDP/443 instead of falling back. Either
                // way, non-DNS UDP gets an instant ICMP unreachable so apps
                // fall back to the proven TCP path.
                fastFailNonDnsUdp = profile.isCloudflareLb() || profile.network == "dnstt" || profile.protocol == "sshcf" || profile.protocol == "sshstunnel",
                rejectUdp443 = D2Settings.rejectUdp443(this@D2VpnService),
                tunMtu = D2Settings.tunMtu(this@D2VpnService),
                emitPacket = { packet ->
                    totalDown += packet.size
                    synchronized(outLock) {
                        out.write(packet)
                        out.flush()
                    }
                },
                log = { line -> D2Log.add(line) }
            )
            forwarder = fwd
            fwd.start()
            // Hold a partial WakeLock while connected: without it HyperOS
            // dozes the process when the screen is off and sockets get
            // frozen/killed, which apps surface as random reconnects every
            // few minutes. Released in the finally block below.
            try {
                val pm = getSystemService(POWER_SERVICE) as PowerManager
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "d2xray:vpn").apply {
                    setReferenceCounted(false)
                    acquire()
                }
                D2Log.add("WakeLock aktif (anti-tidur selama VPN jalan)")
            } catch (t: Throwable) {
                D2Log.add("WakeLock gagal: ${t.javaClass.simpleName}: ${t.message}")
            }
            isRunning = true
            totalUp = 0
            totalDown = 0
            pingResult = null
            lastPingMs = -2L
            pingUrl = D2Settings.pingUrl(this@D2VpnService)
            activeDialer = dialer
            statusText = "Menghubungkan…"
            startForegroundNotification(statusText)
            D2Log.add("VPN up (198.18.0.1/30, mtu ${D2Settings.tunMtu(this@D2VpnService)}, DNS $dns1 + $dns2) — menjalankan tes koneksi…")

            // Honest status: only the self-test (through the SAME dialer
            // user traffic takes) may promote the status to "Terhubung".
            selfTest = Thread({ selfTestLoop(dialer) }, "d2xray-selftest").apply {
                isDaemon = true
                start()
            }
            autoPingThread = Thread({ autoPingLoop(dialer) }, "d2xray-autoping").apply {
                isDaemon = true
                start()
            }

            val buf = ByteArray(32768)
            while (!stopRequested) {
                val n = tunIn.read(buf)
                if (n < 0) break
                if (n == 0) continue
                totalUp += n
                fwd.onPacket(buf.copyOf(n))
            }
            if (!stopRequested) {
                lastError = "TUN reader berakhir (EOF)"
                D2Log.add("VPN error: $lastError")
            }
        } catch (t: Throwable) {
            if (!stopRequested) {
                lastError = "${t.javaClass.simpleName}: ${t.message}"
                D2Log.add("VPN error: $lastError")
            }
        } finally {
            selfTest?.interrupt()
            selfTest = null
            autoPingThread?.interrupt()
            autoPingThread = null
            lastPingText = null
            try { if (wakeLock?.isHeld == true) wakeLock?.release() } catch (t: Throwable) { /* ignore */ }
            wakeLock = null
            try { forwarder?.stop() } catch (t: Throwable) { /* ignore */ }
            forwarder = null
            // If the attempt died before the forwarder existed, its
            // stop() never closed the dialer — a DNSTT watchdog/session
            // would leak (and could even fire airplane recovery after
            // the user disconnected). Close unconditionally; dialer
            // close is idempotent by design.
            try { dialerRef?.close() } catch (t: Throwable) { /* ignore */ }
            dialerRef = null
            try { tunIn?.close() } catch (t: Throwable) { /* ignore */ }
            try { tunOut?.close() } catch (t: Throwable) { /* ignore */ }
            try { tunInterface?.close() } catch (t: Throwable) { /* ignore */ }
            tunInterface = null
            activeDialer = null
            isRunning = false
            // isActive is cleared by the supervisor when it exits, not
            // per attempt (see runTunnel). Status likewise stays in
            // "reconnecting" form while a retry is coming, instead of
            // flashing "Gagal: …" between attempts.
            statusText = when {
                stopRequested -> "Berhenti"
                fatalError && lastError != null -> "Gagal: $lastError"
                rebuildRequested || lastError != null ->
                    if (D2Settings.autoReconnect(this)) "Terputus — menyambung ulang…"
                    else "Gagal: ${lastError ?: "koneksi mati"}"
                else -> "Berhenti"
            }
        }
        return !stopRequested && (lastError != null || rebuildRequested)
    }

    // ------------------------------------------------------------------
    // Connectivity self-test (through the active dialer, NOT the TUN —
    // the app is excluded from its own VPN, and the dialer path is the
    // exact path user flows take). A failed test never tears the VPN
    // down; it only keeps the status honest and keeps retrying.
    // ------------------------------------------------------------------

    private fun selfTestLoop(dialer: ProxyDialer) {
        var slowStreak = 0
        var failStreak = 0
        while (!stopRequested && isRunning) {
          try {
            val tcpMs = tcpSelfTest(dialer)
            val tcpOk = tcpMs >= 0
            if (tcpOk) {
                if (!healthyOnce) D2Log.setConnected(true) // v0.4.31: log filter leaves "Masih menghubungkan" mode
                healthyOnce = true
                failStreak = 0
                // A session that merely SLOWS DOWN never trips the mux
                // watchdog (bytes still trickle in): count slow tests and
                // rotate the pinned session at the streak limit.
                val lb = dialer as? LoadBalanceDialer
                if (lb != null) {
                    slowStreak = lb.slowStreakAfter(slowStreak, tcpMs)
                    if (lb.shouldRotateForSlowness(slowStreak)) {
                        lb.resetMuxSession("sesi melambat — tes koneksi $tcpMs ms, $slowStreak kali berturut-turut")
                        slowStreak = 0
                    }
                }
            } else {
                slowStreak = 0
                failStreak++
                // A failed test through a pinned mux session means the
                // session itself stopped carrying downstream: drop it so
                // the next flows rebuild on another host instead of
                // piling onto a wedged connection until the user notices.
                (dialer as? LoadBalanceDialer)?.resetMuxSession("tes koneksi TCP gagal")
                // Escalation: a long unbroken run of failures means the
                // whole connection is dead, not just one session — close
                // the TUN so the supervisor rebuilds it (Auto Reconnect).
                // Before the first success ever, escalate after
                // COLD_DEAD_STREAK instead: a dead first host must not
                // hold the user for minutes.
                val deadStreakNeeded = if (healthyOnce) DEAD_TEST_STREAK else COLD_DEAD_STREAK
                if (failStreak >= deadStreakNeeded && !rebuildRequested &&
                    D2Settings.autoReconnect(this@D2VpnService)
                ) {
                    D2Log.add("Tes koneksi gagal $failStreak kali berturut-turut — koneksi dianggap mati, dibangun ulang (Auto Reconnect)")
                    rebuildRequested = true
                    try { tunInterface?.close() } catch (t: Throwable) { /* ignore */ }
                }
            }
            val dnsOk = dnsSelfTest(dialer)
            if (!stopRequested && isRunning) {
                // Honest status (user rule): if data is not flowing, the
                // status must NOT claim "Terhubung" in any form — before
                // the first success it stays "Menghubungkan…", after a
                // working connection dies it reads as reconnecting. The
                // ping display follows the same rule: a failed test
                // forces it to the timeout (red) state instead of leaving
                // a stale green value from the last good measurement.
                if (!tcpOk) {
                    lastPingMs = -1L
                    pingResult = "Ping: timeout"
                    lastPingText = null
                }
                val newStatus = when {
                    tcpOk && dnsOk -> "Terhubung"
                    tcpOk -> "Terhubung, DNS gagal"
                    healthyOnce -> "Terputus — menyambung ulang…"
                    else -> "Menghubungkan…"
                }
                if (newStatus != statusText) {
                    statusText = newStatus
                    startForegroundNotification(newStatus)
                }
            }
          } catch (t: Throwable) {
            // A dead self-test thread = status stuck on
            // "Menghubungkan…" forever with no escalation. Never die.
            if (t is InterruptedException) return
            D2Log.add("Self-test error (lanjut): ${t.javaClass.simpleName}: ${t.message}")
          }
            val intervalMs = if (healthyOnce) SELF_TEST_INTERVAL_MS else COLD_TEST_INTERVAL_MS
            var waited = 0L
            while (!stopRequested && isRunning && waited < intervalMs) {
                try {
                    Thread.sleep(1_000)
                } catch (e: InterruptedException) {
                    return
                }
                waited += 1_000
            }
        }
    }

    /**
     * Auto Ping (DarkTunnel-style keepalive): every user-set interval
     * (default 10 s; the toggle and the interval are re-read from
     * settings each round, so changes apply live) send one small ping
     * THROUGH the tunnel to the user's ping URL over a kept-alive
     * [WarmPing] connection — so the pinned mux
     * session and the bug-front path never go cold. The latency lands
     * in the notification and in [pingResult] for the home screen.
     * Two failures in a row, or two slow pings in a row (the
     * self-test's own >4 s streak rule), rotate the pinned mux
     * session immediately instead of waiting for the 20 s self-test;
     * whole-connection escalation stays with the self-test's
     * dead-streak + Auto Reconnect.
     */
    private fun autoPingLoop(dialer: ProxyDialer) {
        var failStreak = 0
        var slowStreak = 0
        var announced = false
        var warm: WarmPing? = null
        while (!stopRequested && isRunning) {
            val intervalMs = D2Settings.autoPingIntervalSec(this@D2VpnService) * 1000L
            var waited = 0L
            while (!stopRequested && isRunning && waited < intervalMs) {
                try {
                    Thread.sleep(1_000)
                } catch (e: InterruptedException) {
                    return
                }
                waited += 1_000
            }
            if (stopRequested || !isRunning) {
                warm?.close()
                return
            }
          try {
            if (!D2Settings.autoPing(this@D2VpnService)) {
                failStreak = 0
                slowStreak = 0
                lastPingText = null
                continue
            }
            // Never compete with the first connect, or with a rebuild
            // the supervisor is already running.
            if (!healthyOnce || rebuildRequested) continue
            pingUrl = D2Settings.pingUrl(this@D2VpnService)
            val target = parsePingUrl(pingUrl)
            val targetKey = "${target.host}:${target.port}${target.path}:${target.tls}"
            var ms = -1L
            val w = warm
            if (w != null && w.key == targetKey) {
                ms = w.round()
                if (ms < 0) warm = null
            }
            if (ms < 0) {
                val fresh = pingFreshWarm(dialer, target, targetKey)
                ms = fresh.first
                warm = fresh.second
            }
            if (ms >= 0) {
                lastPingText = "Ping $ms ms"
                pingResult = "Ping: $ms ms"
                lastPingMs = ms
                failStreak = 0
                if (!announced) {
                    D2Log.add("Auto Ping aktif — interval ${intervalMs / 1000} dtk, ping pertama $ms ms")
                    announced = true
                }
                val lb = dialer as? LoadBalanceDialer
                if (lb != null) {
                    slowStreak = lb.slowStreakAfter(slowStreak, ms)
                    if (lb.shouldRotateForSlowness(slowStreak)) {
                        lb.resetMuxSession("auto-ping lambat — $ms ms, $slowStreak kali berturut-turut")
                        slowStreak = 0
                    }
                } else if (ms > 4_000L) {
                    D2Log.add("Auto Ping: lambat ($ms ms)")
                }
            } else {
                lastPingText = "Ping timeout"
                pingResult = "Ping: timeout"
                lastPingMs = -1L
                slowStreak = 0
                failStreak++
                D2Log.add("Auto Ping: GAGAL — tidak ada respons ($failStreak kali berturut-turut)")
                if (failStreak >= PING_STREAK_LIMIT) {
                    (dialer as? LoadBalanceDialer)
                        ?.resetMuxSession("auto-ping gagal $failStreak kali berturut-turut")
                    failStreak = 0
                }
            }
          } catch (t: Throwable) {
            if (t is InterruptedException) return
            D2Log.add("Auto Ping error (lanjut): ${t.javaClass.simpleName}: ${t.message}")
            warm = null
          }
        }
    }

    /** TCP leg: GET www.gstatic.com/generate_204 through the dialer; any bytes back = pass.
     *  (example.com:80 is NOT used: the Cloudflare Worker fleet kills sessions to that
     *  target specifically — even real Xray gets zero bytes back from it.) */
    /** Returns the round-trip ms on success, -1 on failure. */
    private fun tcpSelfTest(dialer: ProxyDialer): Long {
        val started = System.nanoTime()
        var stream: DuplexStream? = null
        try {
            stream = dialer.openTcp("www.gstatic.com", 80)
            stream.send(
                "GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII)
            )
            val first = receiveWithTimeout(stream, SELF_TEST_TCP_TIMEOUT_MS)
            val ms = (System.nanoTime() - started) / 1_000_000
            val via = (dialer as? LoadBalanceDialer)?.lastSuccessfulServer
                ?.let { " via LB $it" } ?: ""
            return if (first != null && first.isNotEmpty()) {
                D2Log.add("Tes koneksi TCP: OK ($ms ms$via, respons ${first.size} byte)")
                ms
            } else {
                D2Log.add("Tes koneksi TCP: GAGAL — tidak ada respons dalam ${SELF_TEST_TCP_TIMEOUT_MS / 1000} dtk$via")
                -1L
            }
        } catch (t: Throwable) {
            D2Log.add("Tes koneksi TCP: GAGAL — ${t.javaClass.simpleName}: ${t.message}")
            return -1L
        } finally {
            try { stream?.close() } catch (t: Throwable) { /* ignore */ }
        }
    }

    /** DNS leg: a real A query for example.com via the dialer's UDP channel to 1.1.1.1:53. */
    private fun dnsSelfTest(dialer: ProxyDialer): Boolean {
        val started = System.nanoTime()
        var channel: UdpChannel? = null
        try {
            val query = buildDnsQuery("example.com")
            channel = dialer.openUdpChannel()
            channel.sendTo("1.1.1.1", 53, query)
            val resp = receiveFromWithTimeout(channel, SELF_TEST_DNS_TIMEOUT_MS)
            val ms = (System.nanoTime() - started) / 1_000_000
            return if (resp != null && isValidDnsResponse(query, resp.data)) {
                D2Log.add("Tes DNS: OK ($ms ms, via UDP)")
                true
            } else {
                D2Log.add("Tes DNS: GAGAL — tidak ada jawaban DNS valid dalam ${SELF_TEST_DNS_TIMEOUT_MS / 1000} dtk")
                false
            }
        } catch (t: Throwable) {
            D2Log.add("Tes DNS: GAGAL — ${t.javaClass.simpleName}: ${t.message}")
            return false
        } finally {
            try { channel?.close() } catch (t: Throwable) { /* ignore */ }
        }
    }

    /** Hand-built DNS wire-format query (type A, RD set) for [domain]. */
    private fun buildDnsQuery(domain: String): ByteArray {
        val id = (System.nanoTime() and 0xFFFF).toInt()
        val out = ByteArrayOutputStream()
        out.write((id ushr 8) and 0xFF)
        out.write(id and 0xFF)
        out.write(0x01) // flags: RD
        out.write(0x00)
        out.write(0); out.write(1) // QDCOUNT
        out.write(0); out.write(0) // ANCOUNT
        out.write(0); out.write(0) // NSCOUNT
        out.write(0); out.write(0) // ARCOUNT
        for (label in domain.split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0)
        out.write(0); out.write(1) // QTYPE A
        out.write(0); out.write(1) // QCLASS IN
        return out.toByteArray()
    }

    /** Parseable = at least a header, matching transaction ID, QR bit set. */
    private fun isValidDnsResponse(query: ByteArray, resp: ByteArray): Boolean {
        if (resp.size < 12) return false
        if (resp[0] != query[0] || resp[1] != query[1]) return false
        return (resp[2].toInt() and 0x80) != 0
    }

    private sealed interface ReadOutcome {
        class Data(val bytes: ByteArray?) : ReadOutcome
        class Error(val error: Throwable) : ReadOutcome
    }

    /** stream.receive() with a hard timeout (closing the stream unblocks the reader). */
    private fun receiveWithTimeout(stream: DuplexStream, timeoutMs: Long): ByteArray? {
        val latch = CountDownLatch(1)
        val holder = arrayOfNulls<ReadOutcome>(1)
        val th = Thread({
            holder[0] = try {
                ReadOutcome.Data(stream.receive())
            } catch (t: Throwable) {
                ReadOutcome.Error(t)
            }
            latch.countDown()
        }, "d2xray-selftest-read")
        th.isDaemon = true
        th.start()
        if (!latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
            try { stream.close() } catch (t: Throwable) { /* ignore */ }
            return null
        }
        val outcome = holder[0]
        if (outcome is ReadOutcome.Error) throw outcome.error
        return (outcome as? ReadOutcome.Data)?.bytes
    }

    /** channel.receiveFrom() with a hard timeout (closing the channel unblocks the reader). */
    private fun receiveFromWithTimeout(channel: UdpChannel, timeoutMs: Long): UdpDatagram? {
        val latch = CountDownLatch(1)
        val holder = arrayOfNulls<Any>(1)
        val th = Thread({
            holder[0] = try {
                channel.receiveFrom() ?: EofMarker
            } catch (t: Throwable) {
                t
            }
            latch.countDown()
        }, "d2xray-selftest-dns-read")
        th.isDaemon = true
        th.start()
        if (!latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
            try { channel.close() } catch (t: Throwable) { /* ignore */ }
            return null
        }
        val outcome = holder[0]
        if (outcome is Throwable) throw outcome
        @Suppress("UNCHECKED_CAST")
        return outcome as? UdpDatagram
    }

    private object EofMarker

    private fun stopTunnel(reason: String) {
        stopRequested = true
        notifUpdater?.interrupt()
        notifUpdater = null
        selfTest?.interrupt()
        try { forwarder?.stop() } catch (t: Throwable) { /* ignore */ }
        // Closing the TUN fd unblocks the reader thread.
        try { tunInterface?.close() } catch (t: Throwable) { /* ignore */ }
        D2Log.add("VPN berhenti: $reason")
    }

    override fun onRevoke() {
        stopTunnel("izin VPN dicabut sistem")
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel("service dihancurkan")
        WsTransport.socketProtector = null
        WsTransport.onResolved = null
        super.onDestroy()
    }

    /** Same byte format as the home screen's traffic line. */
    private fun fmtBytes(n: Long): String = when {
        n < 1024 -> "$n B"
        n < 1024 * 1024 -> String.format("%.1f KB", n / 1024.0)
        n < 1024 * 1024 * 1024 -> String.format("%.2f MB", n / (1024.0 * 1024.0))
        else -> String.format("%.2f GB", n / (1024.0 * 1024.0 * 1024.0))
    }

    private fun buildNotification(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "d2xray VPN", NotificationManager.IMPORTANCE_LOW)
            )
        }
        // Tap → open the app.
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        // PUTUSKAN action → same ACTION_STOP the home button sends.
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, D2VpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("d2xray")
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentIntent(openIntent)
            .addAction(0, "PUTUSKAN", stopIntent)
            .setOngoing(true)
            .build()
    }

    private fun startForegroundNotification(text: String) {
        startForeground(NOTIFICATION_ID, buildNotification(text))
    }

    /**
     * Refreshes the foreground notification every ~2 s with the live
     * session totals and per-second rates, replacing it in place (same
     * channel/ID). Runs only while the tunnel is up; stopped by
     * stopTunnel via interrupt + the stopRequested check.
     */
    private fun startNotificationUpdater() {
        if (notifUpdater?.isAlive == true) return
        lastNotifUp = totalUp
        lastNotifDown = totalDown
        lastNotifAtMs = System.currentTimeMillis()
        notifUpdater = Thread({
            while (!stopRequested) {
                try {
                    Thread.sleep(2_000)
                } catch (e: InterruptedException) {
                    break
                }
                if (stopRequested) break
                val now = System.currentTimeMillis()
                val up = totalUp
                val down = totalDown
                val dtSec = (now - lastNotifAtMs) / 1000.0
                val upRate = if (dtSec > 0 && up >= lastNotifUp) ((up - lastNotifUp) / dtSec).toLong() else 0L
                val downRate = if (dtSec > 0 && down >= lastNotifDown) ((down - lastNotifDown) / dtSec).toLong() else 0L
                lastNotifUp = up
                lastNotifDown = down
                lastNotifAtMs = now
                val pingPart = lastPingText?.let { " • $it" } ?: ""
                val text = "$statusText • ↑ ${fmtBytes(up)} ↓ ${fmtBytes(down)}" +
                    " • ↑ ${fmtBytes(upRate)}/s ↓ ${fmtBytes(downRate)}/s" + pingPart
                try {
                    getSystemService(NotificationManager::class.java)
                        .notify(NOTIFICATION_ID, buildNotification(text))
                } catch (t: Throwable) { /* notification is best-effort */ }
            }
        }, "d2xray-notif").apply {
            isDaemon = true
            start()
        }
    }
}
