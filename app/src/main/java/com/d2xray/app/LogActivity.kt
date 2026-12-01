package com.d2xray.app

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/**
 * Dedicated log/debug screen: shows the shared [D2Log] buffer (service +
 * dialers + forwarder all write here), auto-refreshing every second, with
 * copy and clear actions — so a failed connection can actually be diagnosed
 * and the log pasted back for support.
 */
class LogActivity : Activity() {

    private lateinit var logView: TextView
    private lateinit var scroll: ScrollView

    private val handler = Handler(Looper.getMainLooper())
    private val ticker = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 1_000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        setContentView(root)

        root.addView(TextView(this).apply {
            text = "Log / Debug"
            textSize = 20f
            setTypeface(typeface, Typeface.BOLD)
        })

        val row1 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(8), 0, 0)
        }
        row1.addView(Button(this).apply {
            text = "SALIN LOG"
            setOnClickListener {
                val cm = getSystemService(ClipboardManager::class.java)
                cm.setPrimaryClip(ClipData.newPlainText("log d2xray", logView.text))
                Toast.makeText(this@LogActivity, "Log disalin", Toast.LENGTH_SHORT).show()
            }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row1.addView(Button(this).apply {
            text = "HAPUS LOG"
            setOnClickListener {
                D2Log.clear()
                refresh()
                Toast.makeText(this@LogActivity, "Log dihapus", Toast.LENGTH_SHORT).show()
            }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(row1)

        val row2 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, 0, 0, dp(8))
        }
        row2.addView(Button(this).apply {
            text = "REFRESH"
            setOnClickListener { refresh() }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row2.addView(Button(this).apply {
            text = "KE BAWAH"
            setOnClickListener { scroll.fullScroll(View.FOCUS_DOWN) }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(row2)

        logView = TextView(this).apply {
            textSize = 11f
            typeface = Typeface.MONOSPACE
        }
        scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
            )
            addView(logView)
        }
        root.addView(scroll)

        refresh()
    }

    override fun onResume() {
        super.onResume()
        handler.post(ticker)
    }

    override fun onPause() {
        handler.removeCallbacks(ticker)
        super.onPause()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun refresh() {
        val lines = D2Log.lines()
        val error = D2VpnService.lastError
        val sb = StringBuilder()
        sb.append("Status: ").append(D2VpnService.statusText).append("\n")
        if (error != null && !D2VpnService.isActive) {
            sb.append("Error terakhir: ").append(error).append("\n")
        }
        sb.append("\n")
        sb.append(if (lines.isEmpty()) "(log kosong)" else lines.joinToString("\n"))
        logView.text = sb.toString()
        scroll.post { scroll.fullScroll(View.FOCUS_DOWN) }
    }
}
