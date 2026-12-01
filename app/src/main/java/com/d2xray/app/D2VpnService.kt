package com.d2xray.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import org.json.JSONArray
import java.io.FileInputStream
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** In-memory log shared by the service and the UI (capped, newest last). */
object D2Log {
    private val buffer = mutableListOf<String>()
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun add(line: String) {
        synchronized(buffer) {
            buffer.add("${timeFmt.format(Date())}  $line")
            while (buffer.size > 200) buffer.removeAt(0)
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

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var statusText: String = "Stopped"
            private set

        @Volatile
        var lastError: String? = null
            private set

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

    override fun onCreate() {
        super.onCreate()
        // Every socket the protocol clients open (inside WsTransport) must
        // bypass this VPN, or the proxy would try to tunnel itself.
        WsTransport.socketProtector = { s -> protect(s) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        if (worker?.isAlive == true) return START_STICKY
        stopRequested = false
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
            startForegroundNotification("Connecting…")
            val profiles = loadProfiles(this)
            val profile = profiles.getOrNull(loadSelectedIndex(this))
                ?: throw IllegalStateException("No profile selected")
            lastError = null
            if (profile.isCloudflareLb()) {
                D2Log.add("Connecting: ${profile.displayName()} (cflb/${profile.lbProtocol}, list ${profile.listUrl}${if (profile.mux && profile.lbProtocol == "vless") ", mux" else ""})")
            } else {
                D2Log.add("Connecting: ${profile.displayName()} (${profile.protocol} ${profile.address}:${profile.port}${if (profile.mux) ", mux" else ""})")
            }

            // Cloudflare LB: fetch the server list first (this thread is the
            // VPN worker thread); a failed fetch falls back to the cache and
            // only aborts the connect when there is no cache either.
            val dialer: ProxyDialer = if (profile.isCloudflareLb()) {
                val url = profile.listUrl.ifBlank { ServerList.DEFAULT_LIST_URL }
                statusText = "Fetching server list…"
                startForegroundNotification(statusText)
                val result = ServerList.fetchList(this, url)
                D2Log.add("LB: ${result.servers.size} server (${if (result.fromCache) "cache" else "fresh"})")
                result.servers.forEach { D2Log.add("LB server: ${it.toLine()}") }
                LoadBalanceDialer(profile, result.servers, log = { line -> D2Log.add(line) })
            } else {
                ProfileDialer(profile)
            }

            val pfd = Builder()
                .setSession("d2xray")
                .addAddress("198.18.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .setMtu(1500)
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
                emitPacket = { packet ->
                    synchronized(outLock) {
                        out.write(packet)
                        out.flush()
                    }
                },
                log = { line -> D2Log.add(line) }
            )
            forwarder = fwd
            fwd.start()
            isRunning = true
            statusText = "Connected: ${profile.displayName()}"
            startForegroundNotification(statusText)
            D2Log.add("VPN up (198.18.0.1/30, mtu 1500)")

            val buf = ByteArray(32768)
            while (!stopRequested) {
                val n = tunIn.read(buf)
                if (n < 0) break
                if (n == 0) continue
                fwd.onPacket(buf.copyOf(n))
            }
        } catch (t: Throwable) {
            if (!stopRequested) {
                lastError = "${t.javaClass.simpleName}: ${t.message}"
                D2Log.add("VPN error: $lastError")
            }
        } finally {
            try { forwarder?.stop() } catch (t: Throwable) { /* ignore */ }
            forwarder = null
            try { tunIn?.close() } catch (t: Throwable) { /* ignore */ }
            try { tunOut?.close() } catch (t: Throwable) { /* ignore */ }
            try { tunInterface?.close() } catch (t: Throwable) { /* ignore */ }
            tunInterface = null
            isRunning = false
            statusText = "Stopped"
            if (!stopRequested) stopSelf()
        }
    }

    private fun stopTunnel() {
        stopRequested = true
        try { forwarder?.stop() } catch (t: Throwable) { /* ignore */ }
        // Closing the TUN fd unblocks the reader thread.
        try { tunInterface?.close() } catch (t: Throwable) { /* ignore */ }
        D2Log.add("VPN stopped")
    }

    override fun onRevoke() {
        stopTunnel()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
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
