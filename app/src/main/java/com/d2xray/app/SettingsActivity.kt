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

    fun save(ctx: Context, dns1: String, dns2: String, rejectUdp443: Boolean, tunMtu: String, autoReconnect: Boolean, autoPing: Boolean, autoPingInterval: String, pingUrl: String) {
        prefs(ctx).edit()
            .putString("dns1", dns1.trim())
            .putString("dns2", dns2.trim())
            .putBoolean("reject_udp_443", rejectUdp443)
            .putString("tun_mtu", tunMtu.trim())
            .putBoolean("auto_reconnect", autoReconnect)
            .putBoolean("auto_ping", autoPing)
            .putString("auto_ping_interval", autoPingInterval.trim())
            .putString("ping_url", pingUrl.trim())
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
                    pingUrl = pingUrlField.text.toString()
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
