package com.d2xray.app

import android.app.Activity
import android.content.Context
import android.os.Bundle
import android.os.PowerManager
import android.text.InputType
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/**
 * Global app settings (SharedPreferences "d2xray_settings"), reached
 * from the PENGATURAN button in the bottom bar next to CONNECT:
 * the DNS servers handed to the TUN (DarkTunnel-style custom DNS).
 *
 * This screen used to also hold the Mihomo engine switch and its config
 * sources (v0.4.0–v0.4.5). The user retired the Mihomo binary in v0.4.6
 * — on his fleet it behaved the same as the hand-rolled engine, which
 * stays the only engine — so those controls are gone.
 */
object D2Settings {
    private const val PREFS = "d2xray_settings"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** DNS servers handed to the TUN (DarkTunnel-style custom DNS).
     * Defaults are Cloudflare + Quad9; invalid entries fall back per slot. */
    fun dnsServers(ctx: Context): Pair<String, String> {
        val p = prefs(ctx)
        val d1 = p.getString("dns1", "1.1.1.1") ?: "1.1.1.1"
        val d2 = p.getString("dns2", "9.9.9.9") ?: "9.9.9.9"
        return (if (isIpv4(d1)) d1 else "1.1.1.1") to (if (isIpv4(d2)) d2 else "9.9.9.9")
    }

    private fun isIpv4(s: String): Boolean {
        val parts = s.trim().split(".")
        return parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }
    }

    /** Reject UDP/443 (QUIC) so apps fall back to TCP. Default ON: the
     * Cloudflare fleet cannot carry UDP; turn OFF only for direct
     * profiles to UDP-capable servers (e.g. a VPS). */
    fun rejectUdp443(ctx: Context): Boolean = prefs(ctx).getBoolean("reject_udp_443", true)

    /** Rebuild a dead connection on its own instead of staying down
     *  until the user presses CONNECT again. Default ON. */
    fun autoReconnect(ctx: Context): Boolean = prefs(ctx).getBoolean("auto_reconnect", true)

    /** Auto Ping keepalive through the tunnel (DarkTunnel-style).
     *  Default ON. Read live by the VPN service every round, so
     *  toggling applies without reconnecting. */
    fun autoPing(ctx: Context): Boolean = prefs(ctx).getBoolean("auto_ping", true)

    /** Auto Ping interval in seconds. Default 10; anything outside
     *  5..300 falls back to the default. */
    fun autoPingIntervalSec(ctx: Context): Int {
        val raw = prefs(ctx).getString("auto_ping_interval", "")?.trim()?.toIntOrNull()
        return if (raw != null && raw in 5..300) raw else 10
    }

    /** Ping probe URL (DarkTunnel-style custom ping address), used
     *  by Auto Ping and the manual TES PING button. Default is the
     *  gstatic generate_204 endpoint; blank falls back to it, and
     *  unparseable values fall back at probe time. */
    fun pingUrl(ctx: Context): String {
        val raw = prefs(ctx).getString("ping_url", "")?.trim().orEmpty()
        return if (raw.isNotEmpty()) raw else "http://www.gstatic.com/generate_204"
    }

    /** TUN MTU (user setting). Default 8500; inject apps generally use
     * 1500. Anything outside 576..9000 falls back to the default. */
    fun tunMtu(ctx: Context): Int {
        val raw = prefs(ctx).getString("tun_mtu", "")?.trim()?.toIntOrNull()
        return if (raw != null && raw in 576..9000) raw else 8500
    }

    /** Automatic airplane-mode recovery (v0.4.38): when a DNSTT/
     *  SlowDNS session dies and the full rebuild cycle (fresh
     *  socket/port/ClientID + resolver rotation) still fails, toggle
     *  airplane mode via root as the LAST resort — the radio reset
     *  that revives a carrier-blackholed path. Default ON; inert
     *  without root (no su prompt until the moment it would fire,
     *  denial cached). Read live at trigger time. */
    fun airplaneRecovery(ctx: Context): Boolean = prefs(ctx).getBoolean("airplane_recovery", true)

    /** Airplane trigger mode (v0.4.40): "Sambungkan Ulang Dulu"
     *  (default; toggle only after a full failed rebuild cycle) vs
     *  "Langsung Mode Pesawat" (toggle once the session has been
     *  failing for [airplaneDirectDelaySec] seconds). Read live by
     *  the DNSTT watchdog every tick, so a saved change applies
     *  without reconnecting. */
    fun airplaneTriggerMode(ctx: Context): AirplaneTriggerMode =
        AirplaneTriggerMode.fromPref(prefs(ctx).getString("airplane_trigger_mode", null))

    /** Direct-mode delay in seconds (v0.4.40). Default 8; anything
     *  outside 3..60 falls back to the default. Read live. */
    fun airplaneDirectDelaySec(ctx: Context): Int =
        AirplaneRecovery.sanitizeDirectDelaySec(
            prefs(ctx).getString("airplane_direct_delay_sec", "")?.trim()?.toIntOrNull()
        )

    /** Last root status observed via the Settings "Cek Root" /
     *  "Tes Mode Pesawat" buttons (v0.4.39), shown on open WITHOUT
     *  re-running su — no Magisk prompt until the user taps. Null
     *  when never checked. Stored as the [RootStatus] name. */
    fun lastRootStatus(ctx: Context): RootStatus? =
        prefs(ctx).getString("root_status", null)?.let { name ->
            RootStatus.values().firstOrNull { it.name == name }
        }

    /** Persist ONLY the airplane controls (v0.4.41): tapping the
     *  AKTIF/mode buttons or the delay stepper saves immediately.
     *  Before, they only saved via the SIMPAN button at the very
     *  bottom, so a mode choice could look selected yet never
     *  reach the watchdog. */
    fun saveAirplane(
        ctx: Context,
        enabled: Boolean,
        mode: AirplaneTriggerMode,
        delaySecText: String
    ) {
        prefs(ctx).edit()
            .putBoolean("airplane_recovery", enabled)
            .putString("airplane_trigger_mode", mode.prefValue)
            .putString(
                "airplane_direct_delay_sec",
                AirplaneRecovery.sanitizeDirectDelaySec(
                    delaySecText.trim().toIntOrNull()
                ).toString()
            )
            .apply()
    }

    fun saveRootStatus(ctx: Context, status: RootStatus) {
        prefs(ctx).edit().putString("root_status", status.name).apply()
    }

    fun save(ctx: Context, dns1: String, dns2: String, rejectUdp443: Boolean, tunMtu: String, autoReconnect: Boolean, autoPing: Boolean, autoPingInterval: String, pingUrl: String, airplaneRecovery: Boolean, airplaneTriggerMode: AirplaneTriggerMode = AirplaneTriggerMode.RECONNECT_FIRST, airplaneDirectDelaySec: String = "") {
        prefs(ctx).edit()
            .putString("dns1", dns1.trim())
            .putString("dns2", dns2.trim())
            .putBoolean("reject_udp_443", rejectUdp443)
            .putString("tun_mtu", tunMtu.trim())
            .putBoolean("auto_reconnect", autoReconnect)
            .putBoolean("auto_ping", autoPing)
            .putString("auto_ping_interval", autoPingInterval.trim())
            .putString("ping_url", pingUrl.trim())
            .putBoolean("airplane_recovery", airplaneRecovery)
            .putString("airplane_trigger_mode", airplaneTriggerMode.prefValue)
            .putString(
                "airplane_direct_delay_sec",
                AirplaneRecovery.sanitizeDirectDelaySec(
                    airplaneDirectDelaySec.trim().toIntOrNull()
                ).toString()
            )
            .apply()
    }
}

class SettingsActivity : Activity() {

    private var batteryStatusView: TextView? = null

    override fun onResume() {
        super.onResume()
        refreshBatteryStatus()
    }

    private fun refreshBatteryStatus() {
        val view = batteryStatusView ?: return
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        view.text = if (pm.isIgnoringBatteryOptimizations(packageName)) {
            "Status: sudah dikecualikan ✓ — sistem nggak boleh membekukan d2xray."
        } else {
            "Status: BELUM dikecualikan — sistem boleh membekukan d2xray."
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        val scroll = ScrollView(this)
        scroll.addView(column)
        setContentView(scroll)

        column.addView(TextView(this).apply {
            text = "Pengaturan"
            textSize = 20f
            setPadding(0, 0, 0, dp(8))
        })

        fun label(text: String) {
            column.addView(TextView(this).apply {
                this.text = text
                textSize = 12f
                setPadding(0, dp(14), 0, 0)
            })
        }

        label("DNS utama (dipakai di dalam tunnel)")
        val dns1Field = EditText(this).apply {
            setText(D2Settings.dnsServers(this@SettingsActivity).first)
            inputType = InputType.TYPE_CLASS_TEXT
            setSingleLine(true)
        }
        column.addView(
            dns1Field,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )

        label("DNS cadangan")
        val dns2Field = EditText(this).apply {
            setText(D2Settings.dnsServers(this@SettingsActivity).second)
            inputType = InputType.TYPE_CLASS_TEXT
            setSingleLine(true)
        }
        column.addView(
            dns2Field,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )

        column.addView(TextView(this).apply {
            text = "DNS ini yang diumumkan ke semua aplikasi selama VPN jalan. " +
                "Kosongkan / isi asal untuk kembali ke bawaan (1.1.1.1 + 9.9.9.9). " +
                "Berlaku mulai konek berikutnya."
            textSize = 12f
            setPadding(0, dp(12), 0, 0)
        })

        label("MTU TUN")
        val mtuField = EditText(this).apply {
            setText(D2Settings.tunMtu(this@SettingsActivity).toString())
            inputType = InputType.TYPE_CLASS_NUMBER
            setSingleLine(true)
        }
        column.addView(
            mtuField,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        column.addView(TextView(this).apply {
            text = "Bawaan 8500 (segmen besar, irit prosesor). APK injek umumnya 1500 — " +
                "kalau ada aplikasi yang ngelag, coba ganti ke 1500. " +
                "Isi di luar 576–9000 dianggap 8500. Berlaku mulai konek berikutnya."
            textSize = 12f
            setPadding(0, dp(4), 0, 0)
        })

        val rejectQuicBox = android.widget.CheckBox(this).apply {
            text = "Reject UDP 443 (QUIC)"
            isChecked = D2Settings.rejectUdp443(this@SettingsActivity)
            textSize = 15f
            setPadding(0, dp(16), 0, 0)
        }
        column.addView(rejectQuicBox)
        column.addView(TextView(this).apply {
            text = "Aktif: QUIC ditolak, semua aplikasi dipaksa pakai TCP — " +
                "cocok untuk fleet Cloudflare yang servernya tidak bisa UDP. " +
                "Matikan hanya untuk profil server langsung yang mendukung UDP " +
                "(misalnya VPS), supaya QUIC bisa lewat. Berlaku mulai konek berikutnya."
            textSize = 12f
            setPadding(0, dp(4), 0, 0)
        })

        val autoReconnectBox = android.widget.CheckBox(this).apply {
            text = "Auto Reconnect"
            isChecked = D2Settings.autoReconnect(this@SettingsActivity)
        }
        column.addView(autoReconnectBox)
        column.addView(TextView(this).apply {
            text = "Kalau koneksi putus atau mati total, d2xray menyambung ulang sendiri " +
                "dengan jeda yang membesar (5–60 detik) — nggak usah pencet CONNECT lagi. " +
                "Berlaku mulai konek berikutnya."
            textSize = 12f
            setPadding(0, 0, 0, dp(8))
        })

        val autoPingBox = android.widget.CheckBox(this).apply {
            text = "Auto Ping"
            isChecked = D2Settings.autoPing(this@SettingsActivity)
        }
        column.addView(autoPingBox)
        column.addView(TextView(this).apply {
            text = "Ping kecil lewat tunnel berkala (jalur yang sama dengan traffic kamu) " +
                "supaya sesi nggak dingin: sesi yang melambat atau mati langsung dirotasi. " +
                "Angka ping tampil di notifikasi dan di layar utama. " +
                "Berlaku langsung, nggak usah konek ulang."
            textSize = 12f
            setPadding(0, dp(4), 0, 0)
        })

        label("Interval Auto Ping (detik)")
        val autoPingIntervalField = EditText(this).apply {
            setText(D2Settings.autoPingIntervalSec(this@SettingsActivity).toString())
            inputType = InputType.TYPE_CLASS_NUMBER
            setSingleLine(true)
        }
        column.addView(
            autoPingIntervalField,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        column.addView(TextView(this).apply {
            text = "Bawaan 10 detik. Isi di luar 5\u2013300 dianggap 10."
            textSize = 12f
            setPadding(0, dp(4), 0, dp(8))
        })

        label("URL Tes Ping")
        val pingUrlField = EditText(this).apply {
            setText(D2Settings.pingUrl(this@SettingsActivity))
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine(true)
        }
        column.addView(
            pingUrlField,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        column.addView(TextView(this).apply {
            text = "Alamat yang diping Auto Ping dan tombol TES PING. https juga bisa " +
                "(TLS beneran lewat tunnel) — misalnya bawaan DarkTunnel " +
                "https://dns.google. Contoh http lain: " +
                "http://cp.cloudflare.com/generate_204. Kosongkan untuk kembali ke " +
                "bawaan gstatic. Berlaku langsung."
            textSize = 12f
            setPadding(0, dp(4), 0, dp(8))
        })

        // v0.4.39: button-shaped toggle (user: "tombol jangan centang
        // tapi bentuk tombol") + root status check + manual airplane
        // test ("klo diklik jadi mode pesawat berarti tembus").
        label("Mode Pesawat Otomatis (root)")
        var airplaneEnabled = D2Settings.airplaneRecovery(this@SettingsActivity)
        val airplaneToggle = Button(this).apply {
            textSize = 15f
            setPadding(0, dp(10), 0, dp(10))
        }
        fun renderAirplaneToggle() {
            airplaneToggle.text =
                if (airplaneEnabled) "Mode Pesawat Otomatis: AKTIF ✓"
                else "Mode Pesawat Otomatis: NONAKTIF"
            airplaneToggle.setBackgroundColor(
                if (airplaneEnabled) android.graphics.Color.rgb(27, 122, 67)
                else android.graphics.Color.rgb(85, 85, 85)
            )
            airplaneToggle.setTextColor(android.graphics.Color.WHITE)
        }
        renderAirplaneToggle()
        airplaneToggle.setOnClickListener {
            airplaneEnabled = !airplaneEnabled
            renderAirplaneToggle()
            D2Settings.saveAirplane(
                this@SettingsActivity, airplaneEnabled,
                D2Settings.airplaneTriggerMode(this@SettingsActivity),
                D2Settings.airplaneDirectDelaySec(this@SettingsActivity).toString()
            )
            Toast.makeText(
                this@SettingsActivity,
                if (airplaneEnabled) "Mode pesawat otomatis AKTIF (tersimpan)"
                else "Mode pesawat otomatis NONAKTIF (tersimpan)",
                Toast.LENGTH_SHORT
            ).show()
        }
        column.addView(
            airplaneToggle,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4) }
        )
        column.addView(TextView(this).apply {
            text = "Khusus DNSTT/SlowDNS: kalau sesi mati/gagal tersambung, d2xray toggle " +
                "mode pesawat sendiri lewat root — reset radio yang biasa menyembuhkan " +
                "jalur yang di-blackhole operator. Maksimal 1x per 5 menit, maksimal " +
                "3x berturut-turut lalu istirahat 30 menit, dan mode pesawat selalu " +
                "dimatikan lagi otomatis. Tanpa root fitur ini diam saja. " +
                "Pencet tombol di atas untuk AKTIF/NONAKTIF dan atur pemicunya di " +
                "bawah — langsung tersimpan dan berlaku, nggak usah SIMPAN/konek ulang."
            textSize = 12f
            setPadding(0, dp(4), 0, dp(8))
        })

        // v0.4.40: trigger mode + direct-mode delay (user: "adain
        // fitur sambungkan ulang dulu bru mode pesawat atau langsung
        // mode pesawat saat gagal terhubung bbrp detik ... kita yg
        // nentuin brp detik defaultnya 8 detik"). Button-shaped
        // selector, like the toggle above — no checkbox/radio.
        label("Cara pemicu mode pesawat")
        var airplaneMode = D2Settings.airplaneTriggerMode(this@SettingsActivity)
        val reconnectFirstButton = Button(this).apply { textSize = 14f }
        val directButton = Button(this).apply { textSize = 14f }
        fun renderAirplaneMode() {
            reconnectFirstButton.text =
                if (airplaneMode == AirplaneTriggerMode.RECONNECT_FIRST) {
                    "Sambungkan Ulang Dulu ✓"
                } else {
                    "Sambungkan Ulang Dulu"
                }
            directButton.text =
                if (airplaneMode == AirplaneTriggerMode.DIRECT) {
                    "Langsung Mode Pesawat ✓"
                } else {
                    "Langsung Mode Pesawat"
                }
            reconnectFirstButton.setBackgroundColor(
                if (airplaneMode == AirplaneTriggerMode.RECONNECT_FIRST) {
                    android.graphics.Color.rgb(27, 122, 67)
                } else {
                    android.graphics.Color.rgb(85, 85, 85)
                }
            )
            directButton.setBackgroundColor(
                if (airplaneMode == AirplaneTriggerMode.DIRECT) {
                    android.graphics.Color.rgb(27, 122, 67)
                } else {
                    android.graphics.Color.rgb(85, 85, 85)
                }
            )
            reconnectFirstButton.setTextColor(android.graphics.Color.WHITE)
            directButton.setTextColor(android.graphics.Color.WHITE)
        }
        renderAirplaneMode()
        fun persistAirplaneMode() {
            D2Settings.saveAirplane(
                this@SettingsActivity, airplaneEnabled, airplaneMode,
                D2Settings.airplaneDirectDelaySec(this@SettingsActivity).toString()
            )
            Toast.makeText(
                this@SettingsActivity,
                "Pemicu: ${airplaneMode.label} (tersimpan, berlaku langsung)",
                Toast.LENGTH_SHORT
            ).show()
        }
        reconnectFirstButton.setOnClickListener {
            airplaneMode = AirplaneTriggerMode.RECONNECT_FIRST
            renderAirplaneMode()
            persistAirplaneMode()
        }
        directButton.setOnClickListener {
            airplaneMode = AirplaneTriggerMode.DIRECT
            renderAirplaneMode()
            persistAirplaneMode()
        }
        column.addView(
            reconnectFirstButton,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4) }
        )
        column.addView(
            directButton,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
        )
        column.addView(TextView(this).apply {
            text = "Sambungkan Ulang Dulu: sesi dibangun ulang penuh dulu (socket/port " +
                "baru + ganti resolver); mode pesawat cuma jalan kalau itu tetap gagal. " +
                "Langsung Mode Pesawat: begitu sesi gagal tersambung selama detik di " +
                "bawah ini, langsung toggle mode pesawat lalu sambungkan ulang."
            textSize = 12f
            setPadding(0, dp(4), 0, dp(8))
        })

        label("Detik sebelum mode pesawat")
        val directDelayField = EditText(this).apply {
            setText(D2Settings.airplaneDirectDelaySec(this@SettingsActivity).toString())
            inputType = InputType.TYPE_CLASS_NUMBER
            setSingleLine(true)
            gravity = android.view.Gravity.CENTER
            textSize = 16f
        }
        fun stepDirectDelay(delta: Int) {
            val current = AirplaneRecovery.sanitizeDirectDelaySec(
                directDelayField.text.toString().trim().toIntOrNull()
            )
            val next = (current + delta).coerceIn(
                AirplaneRecovery.MIN_DIRECT_DELAY_SEC,
                AirplaneRecovery.MAX_DIRECT_DELAY_SEC
            )
            directDelayField.setText(next.toString())
            D2Settings.saveAirplane(
                this@SettingsActivity, airplaneEnabled, airplaneMode,
                next.toString()
            )
        }
        val directDelayMinus = Button(this).apply {
            text = "−"
            textSize = 16f
            setOnClickListener { stepDirectDelay(-1) }
        }
        val directDelayPlus = Button(this).apply {
            text = "+"
            textSize = 16f
            setOnClickListener { stepDirectDelay(1) }
        }
        column.addView(
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(
                    directDelayMinus,
                    LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                )
                addView(
                    directDelayField,
                    LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 2f)
                        .apply { leftMargin = dp(8); rightMargin = dp(8) }
                )
                addView(
                    directDelayPlus,
                    LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                )
            },
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4) }
        )
        column.addView(TextView(this).apply {
            text = "Dipakai mode Langsung Mode Pesawat: gagal tersambung selama ini " +
                "langsung toggle. Bawaan 8 detik, boleh diatur 3–60 detik " +
                "(tombol −/+ atau ketik angkanya). Di luar itu dianggap 8."
            textSize = 12f
            setPadding(0, dp(4), 0, dp(8))
        })

        val rootStatusView = TextView(this).apply {
            textSize = 14f
            text = D2Settings.lastRootStatus(this@SettingsActivity)?.let {
                "${it.label} (terakhir dicek — pencet Cek Root untuk memastikan)"
            } ?: "Root: belum dicek — pencet Cek Root"
        }
        column.addView(rootStatusView)
        val airplaneTestStatusView = TextView(this).apply {
            textSize = 13f
            setPadding(0, dp(4), 0, 0)
        }
        // Manual root/airplane tester; shares the process-wide toggle
        // lock with the VPN service's recovery instance, so a test
        // can never fight an in-progress automatic toggle.
        val airplaneTester = AirplaneRecovery(
            shell = SuShell(),
            log = { line -> D2Log.add(line) },
            enabled = { true },
            networkBack = { DnsDetect.detect(this@SettingsActivity).isNotEmpty() },
            networkWaitMs = 20_000L
        )
        val cekRootButton = Button(this).apply { text = "Cek Root" }
        val tesPesawatButton = Button(this).apply { text = "Tes Mode Pesawat" }
        fun setRootButtonsEnabled(enabled: Boolean) {
            cekRootButton.isEnabled = enabled
            tesPesawatButton.isEnabled = enabled
        }
        cekRootButton.setOnClickListener {
            setRootButtonsEnabled(false)
            rootStatusView.text = "Root: mengecek… (izinkan prompt root kalau muncul)"
            Thread {
                val result = airplaneTester.checkRoot()
                D2Settings.saveRootStatus(this@SettingsActivity, result.status)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    rootStatusView.text = result.status.label
                    setRootButtonsEnabled(true)
                    Toast.makeText(this@SettingsActivity, result.status.label, Toast.LENGTH_SHORT).show()
                }
            }.apply { isDaemon = true; name = "cek-root"; start() }
        }
        tesPesawatButton.setOnClickListener {
            setRootButtonsEnabled(false)
            airplaneTestStatusView.text =
                "Tes mode pesawat berjalan… radio mati ~4 detik lalu nyala lagi sendiri."
            Thread {
                val result = airplaneTester.testToggle()
                D2Settings.saveRootStatus(
                    this@SettingsActivity, airplaneTester.lastKnownRootStatus()
                )
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    airplaneTestStatusView.text = result.message
                    rootStatusView.text = airplaneTester.lastKnownRootStatus().label
                    setRootButtonsEnabled(true)
                    Toast.makeText(this@SettingsActivity, result.message, Toast.LENGTH_LONG).show()
                }
            }.apply { isDaemon = true; name = "tes-mode-pesawat"; start() }
        }
        column.addView(
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(cekRootButton, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                addView(tesPesawatButton, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    leftMargin = dp(8)
                })
            },
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4) }
        )
        column.addView(airplaneTestStatusView)
        column.addView(TextView(this).apply {
            text = "Cek Root memastikan izin root beneran tembus. Tes Mode Pesawat " +
                "menyalakan mode pesawat ~4 detik lalu mematikannya lagi sendiri — " +
                "kalau HP masuk mode pesawat, berarti root tembus dan fitur otomatisnya " +
                "bakal jalan. Tes ini jalan walau tombol di atas NONAKTIF."
            textSize = 12f
            setPadding(0, dp(4), 0, dp(8))
        })

        label("Baterai")
        batteryStatusView = TextView(this).apply { textSize = 13f }
        column.addView(batteryStatusView)
        val batteryButton = Button(this).apply {
            text = "Kecualikan dari Optimasi Baterai"
            setOnClickListener {
                try {
                    startActivity(
                        android.content.Intent(
                            android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                            android.net.Uri.parse("package:" + packageName)
                        )
                    )
                } catch (t: Throwable) {
                    try {
                        startActivity(android.content.Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                    } catch (ignored: Throwable) { /* no settings page — nothing to do */ }
                }
            }
        }
        column.addView(batteryButton)
        column.addView(TextView(this).apply {
            text = "HyperOS bisa membekukan aplikasi yang nggak dikecualikan pas layar mati lama — " +
                "koneksi jadi merayap. Kalau sesudah dikecualikan masih dibekukan, atur manual: " +
                "Info aplikasi d2xray → Baterai → Tidak dibatasi."
            textSize = 12f
            setPadding(0, dp(4), 0, dp(8))
        })
        refreshBatteryStatus()

        val save = Button(this).apply {
            text = "SIMPAN"
            setOnClickListener {
                D2Settings.save(
                    this@SettingsActivity,
                    dns1 = dns1Field.text.toString(),
                    dns2 = dns2Field.text.toString(),
                    rejectUdp443 = rejectQuicBox.isChecked,
                    tunMtu = mtuField.text.toString(),
                    autoReconnect = autoReconnectBox.isChecked,
                    autoPing = autoPingBox.isChecked,
                    autoPingInterval = autoPingIntervalField.text.toString(),
                    pingUrl = pingUrlField.text.toString(),
                    airplaneRecovery = airplaneEnabled,
                    airplaneTriggerMode = airplaneMode,
                    airplaneDirectDelaySec = directDelayField.text.toString()
                )
                Toast.makeText(this@SettingsActivity, "Pengaturan disimpan", Toast.LENGTH_SHORT).show()
                finish()
            }
        }
        column.addView(
            save,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(20) }
        )
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}
