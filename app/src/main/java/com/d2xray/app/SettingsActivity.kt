package com.d2xray.app

import android.app.Activity
import android.content.Context
import android.os.Bundle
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

    fun save(ctx: Context, dns1: String, dns2: String) {
        prefs(ctx).edit()
            .putString("dns1", dns1.trim())
            .putString("dns2", dns2.trim())
            .apply()
    }
}

class SettingsActivity : Activity() {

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

        val save = Button(this).apply {
            text = "SIMPAN"
            setOnClickListener {
                D2Settings.save(
                    this@SettingsActivity,
                    dns1 = dns1Field.text.toString(),
                    dns2 = dns2Field.text.toString()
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
