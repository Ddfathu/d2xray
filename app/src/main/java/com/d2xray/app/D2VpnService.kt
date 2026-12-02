package com.d2xray.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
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

/** In-memory log shared by the service and the UI (capped, newest last). */
object D2Log {
    private val buffer = mutableListOf<String>()
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun add(line: String) {
        synchronized(buffer) {
            buffer.add("${timeFmt.format(Date())}  $line")
            while (buffer.size > 1500) buffer.removeAt(0)
        }
    }

    fun lines(): List<String> = synchronized(buffer) { buffer.toList() }

    fun clear() = synchronized(buffer) { buffer.clear() }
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

        private const val SELF_TEST_TCP_TIMEOUT_MS = 8_000L
        private const val SELF_TEST_DNS_TIMEOUT_MS = 6_000L
        private const val SELF_TEST_INTERVAL_MS = 45_000L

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
                    D2Log.add(pingResult!!)
                } finally {
                    pingInFlight = false
                }
            }, "d2xray-ping").apply { isDaemon = true; start() }
        }

        /** One ping round: milliseconds until the first response byte, or -1. */
        private fun pingOnce(dialer: ProxyDialer): Long {
            val started = System.nanoTime()
            var stream: DuplexStream? = null
            try {
                stream = dialer.openTcp("www.gstatic.com", 80)
                stream.send(
                    "GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n"
                        .toByteArray(Charsets.US_ASCII)
                )
                val holder = arrayOfNulls<ByteArray>(1)
                val reader = Thread({
                    try {
                        holder[0] = stream.receive()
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

        /** Profiles are stored as a JSON array of Profile.toJson() in SharedPreferences. */
        fun loadProfiles(context: Context): MutableList<Profile> {
            val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_PROFILES, null) ?: return mutableListOf()
            return try {
                val arr = JSONArray(raw)
                val list = mutableListOf<Profile>()
                for (i in 0 until arr.length()) list.add(Profile.fromJson(arr.getJSONObject(i)))
                list
            } catch (t: Throwable) {
                mutableListOf()
            }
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
    private var worker: Thread? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var forwarder: TunForwarder? = null
    private var selfTest: Thread? = null
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onCreate() {
        super.onCreate()
        // Every socket the protocol clients open (inside WsTransport) must
        // bypass this VPN, or the proxy would try to tunnel itself.
        WsTransport.socketProtector = { s -> protect(s) }
        WsTransport.onProtectFailure = {
            D2Log.add("protect() ditolak sistem — lanjut tanpa protect (app sudah di-exclude dari TUN)")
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
        isActive = true
        statusText = "Menghubungkan…"
        worker = Thread({ runTunnel() }, "d2xray-vpn").apply {
            isDaemon = true
            start()
        }
        return START_STICKY
    }

    private fun runTunnel() {
        var tunIn: FileInputStream? = null
        var tunOut: FileOutputStream? = null
        try {
            statusText = "Menghubungkan…"
            startForegroundNotification(statusText)
            val profiles = loadProfiles(this)
            val profile = profiles.getOrNull(loadSelectedIndex(this))
                ?: throw IllegalStateException("No profile selected")
            lastError = null
            if (profile.isCloudflareLb()) {
                D2Log.add("Menghubungkan: ${profile.displayName()} (cflb/${profile.lbProtocol}, list ${profile.listUrl}${if (profile.mux && (profile.lbProtocol == "vless" || profile.lbProtocol == "vmess")) ", mux" else ""}${if (!profile.lbEnabled) ", LB MATI — server manual: ${profile.lbManualHost.ifBlank { "(server pertama)" }}" else ""})")
            } else {
                D2Log.add("Menghubungkan: ${profile.displayName()} (${profile.protocol} ${profile.address}:${profile.port}${if (profile.mux) ", mux" else ""})")
            }

            // Cloudflare LB: fetch the server list first (this thread is the
            // VPN worker thread); a failed fetch falls back to the cache and
            // only aborts the connect when there is no cache either.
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
                ProfileDialer(profile, log = { line -> D2Log.add(line) })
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
                .setMtu(8500)
                .setBlocking(true)
                .addDisallowedApplication(packageName)
                .establish()
                ?: throw IllegalStateException("VpnService establish() returned null")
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
                fastFailNonDnsUdp = profile.isCloudflareLb() || profile.network == "dnstt",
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
            activeDialer = dialer
            statusText = "Menghubungkan…"
            startForegroundNotification(statusText)
            D2Log.add("VPN up (198.18.0.1/30, mtu 8500, DNS $dns1 + $dns2) — menjalankan tes koneksi…")

            // Honest status: only the self-test (through the SAME dialer
            // user traffic takes) may promote the status to "Terhubung".
            selfTest = Thread({ selfTestLoop(dialer) }, "d2xray-selftest").apply {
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
            try { if (wakeLock?.isHeld == true) wakeLock?.release() } catch (t: Throwable) { /* ignore */ }
            wakeLock = null
            try { forwarder?.stop() } catch (t: Throwable) { /* ignore */ }
            forwarder = null
            try { tunIn?.close() } catch (t: Throwable) { /* ignore */ }
            try { tunOut?.close() } catch (t: Throwable) { /* ignore */ }
            try { tunInterface?.close() } catch (t: Throwable) { /* ignore */ }
            tunInterface = null
            activeDialer = null
            isRunning = false
            isActive = false
            statusText = when {
                stopRequested -> "Berhenti"
                lastError != null -> "Gagal: $lastError"
                else -> "Berhenti"
            }
            if (!stopRequested) stopSelf()
        }
    }

    // ------------------------------------------------------------------
    // Connectivity self-test (through the active dialer, NOT the TUN —
    // the app is excluded from its own VPN, and the dialer path is the
    // exact path user flows take). A failed test never tears the VPN
    // down; it only keeps the status honest and keeps retrying.
    // ------------------------------------------------------------------

    private fun selfTestLoop(dialer: ProxyDialer) {
        while (!stopRequested && isRunning) {
            val tcpOk = tcpSelfTest(dialer)
            if (!tcpOk) {
                // A failed test through a pinned mux session means the
                // session itself stopped carrying downstream: drop it so
                // the next flows rebuild on another host instead of
                // piling onto a wedged connection until the user notices.
                (dialer as? LoadBalanceDialer)?.resetMuxSession("tes koneksi TCP gagal")
            }
            val dnsOk = dnsSelfTest(dialer)
            if (!stopRequested && isRunning) {
                val newStatus = when {
                    tcpOk && dnsOk -> "Terhubung"
                    tcpOk -> "Terhubung, DNS gagal"
                    else -> "Terhubung, tidak ada internet"
                }
                if (newStatus != statusText) {
                    statusText = newStatus
                    startForegroundNotification(newStatus)
                }
            }
            var waited = 0L
            while (!stopRequested && isRunning && waited < SELF_TEST_INTERVAL_MS) {
                try {
                    Thread.sleep(1_000)
                } catch (e: InterruptedException) {
                    return
                }
                waited += 1_000
            }
        }
    }

    /** TCP leg: GET www.gstatic.com/generate_204 through the dialer; any bytes back = pass.
     *  (example.com:80 is NOT used: the Cloudflare Worker fleet kills sessions to that
     *  target specifically — even real Xray gets zero bytes back from it.) */
    private fun tcpSelfTest(dialer: ProxyDialer): Boolean {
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
                true
            } else {
                D2Log.add("Tes koneksi TCP: GAGAL — tidak ada respons dalam ${SELF_TEST_TCP_TIMEOUT_MS / 1000} dtk$via")
                false
            }
        } catch (t: Throwable) {
            D2Log.add("Tes koneksi TCP: GAGAL — ${t.javaClass.simpleName}: ${t.message}")
            return false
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
        super.onDestroy()
    }

    private fun startForegroundNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "d2xray VPN", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("d2xray")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setOngoing(true)
            .build()
        startForeground(NOTIFICATION_ID, notification)
    }
}
