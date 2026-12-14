package com.d2xray.app

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Typeface
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.AdapterView
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/**
 * Main screen with a modern bottom-navigation bar: BERANDA (status,
 * connect/disconnect, profile list, import), LOG (the shared [D2Log]
 * buffer, auto-refreshing while visible, copy/clear), and TENTANG
 * (app info). ALL field editing lives in [ProfileEditActivity]
 * (v2rayNG-style form) — tapping a profile selects it for connecting;
 * EDIT PROFIL (or a long-press) opens the form.
 */
class MainActivity : Activity() {

    private lateinit var statusView: TextView
    private lateinit var trafficView: TextView
    private lateinit var pingView: TextView
    private lateinit var connectButton: Button
    private var lastUpSample: Long = -1
    private var lastDownSample: Long = -1
    private var lastSampleMs: Long = 0
    private lateinit var profileList: ListView
    private lateinit var importField: EditText
    private lateinit var contentFrame: FrameLayout
    private lateinit var logView: TextView
    private lateinit var logScroll: ScrollView

    /** LOG tab filter: false = all lines, true = Load Balance lines only. */
    private var logFilterLb: Boolean = false

    private val pages = mutableMapOf<Int, View>()
    private val tabIndicators = mutableMapOf<Int, View>()
    private val tabLabels = mutableMapOf<Int, TextView>()
    private var currentTab = TAB_HOME

    private var profiles: MutableList<Profile> = mutableListOf()
    private var selectedIndex: Int = -1
    private val refreshHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private val statusTicker = object : Runnable {
        override fun run() {
            refreshStatus()
            refreshHandler.postDelayed(this, 1_500)
        }
    }
    private val logTicker = object : Runnable {
        override fun run() {
            refreshLog()
            refreshHandler.postDelayed(this, 1_000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Android 13+: without the runtime POST_NOTIFICATIONS grant the
        // VPN foreground notification is silently hidden. Ask once per
        // launch until granted (the system only shows the dialog while
        // the permission is still askable).
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 1001)
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(COLOR_BG)
        }
        setContentView(root)

        contentFrame = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
            )
        }
        root.addView(contentFrame)

        pages[TAB_HOME] = buildHomePage()
        pages[TAB_LOG] = buildLogPage()
        pages[TAB_ABOUT] = buildAboutPage()
        for ((_, page) in pages) {
            page.visibility = View.GONE
            contentFrame.addView(page)
        }

        root.addView(buildBottomBar())
        showTab(TAB_HOME)

        reloadProfiles()
    }

    // ------------------------------------------------------------------
    // Pages
    // ------------------------------------------------------------------

    private fun buildHomePage(): View {
        // Fixed header (status, traffic, config icons, ping) stays visible
        // at the top; only the profile/import section below scrolls. The
        // CONNECT button lives in the center of the bottom bar.
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(10))
        }
        page.addView(header)

        header.addView(TextView(this).apply {
            text = "d2xray"
            textSize = 22f
            setTextColor(COLOR_TEXT)
            setTypeface(typeface, Typeface.BOLD)
        })
        header.addView(TextView(this).apply {
            text = "Klien Xray murni Kotlin — support DNSTT VLESS (SlowDNS), VLESS / VMess / Trojan via WebSocket"
            textSize = 13f
            setTextColor(COLOR_MUTED)
        })

        statusView = TextView(this).apply {
            textSize = 15f
            setTextColor(COLOR_TEXT)
            setPadding(0, dp(10), 0, dp(2))
        }
        header.addView(statusView)

        trafficView = TextView(this).apply {
            text = "↑ 0 B   ↓ 0 B"
            textSize = 15f
            setTextColor(COLOR_ACCENT)
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(2), 0, dp(8))
        }
        header.addView(trafficView)

        // Config actions live in the fixed header (small centered icons):
        // they never scroll away; only the config list below scrolls. The
        // CONNECT button itself moved to the center of the bottom bar.
        val iconRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(0, dp(2), 0, dp(8))
        }
        iconRow.addView(iconButton("ic_add.png", "Tambah profil manual") { addManualProfile() })
        iconRow.addView(iconButton("ic_cloud.png", "Tambah Cloudflare LB") { addCloudflareLb() })
        iconRow.addView(iconButton("ic_clipboard.png", "Paste dari clipboard") { pasteFromClipboard() })
        header.addView(iconRow)

        val pingButton = Button(this).apply {
            text = "TES PING"
            setOnClickListener {
                if (!D2VpnService.isActive) {
                    Toast.makeText(this@MainActivity, "Konek dulu baru tes ping", Toast.LENGTH_SHORT).show()
                } else {
                    D2VpnService.pingUrl = D2Settings.pingUrl(this@MainActivity)
                    D2VpnService.requestPing()
                    refreshStatus()
                }
            }
        }
        header.addView(pingButton, matchWidth())
        pingView = TextView(this).apply {
            textSize = 13f
            setTextColor(COLOR_MUTED)
            setPadding(0, dp(4), 0, 0)
        }
        header.addView(pingView)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), 0, dp(16), dp(16))
        }
        page.addView(
            ScrollView(this).apply { addView(root) },
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
            )
        )

        root.addView(TextView(this).apply {
            text = "Profil (ketuk = pilih, tahan = edit)"
            textSize = 14f
            setTextColor(COLOR_TEXT)
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(14), 0, dp(4))
        })

        profileList = ListView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(200)
            )
            onItemClickListener = AdapterView.OnItemClickListener { _, _, position, _ ->
                selectProfile(position)
            }
            onItemLongClickListener = AdapterView.OnItemLongClickListener { _, _, position, _ ->
                openEditor(position)
                true
            }
        }
        root.addView(profileList)

        root.addView(TextView(this).apply {
            text = "Impor dari link (vless:// / vmess:// / trojan://)"
            textSize = 14f
            setTextColor(COLOR_TEXT)
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(14), 0, dp(4))
        })
        importField = EditText(this).apply {
            hint = "tempel link di sini"
            maxLines = 3
        }
        root.addView(importField, matchWidth())
        val importButton = Button(this).apply {
            text = "IMPOR LINK"
            setOnClickListener { importFromField() }
        }
        root.addView(importButton, matchWidth())

        return page
    }

    private val bitmapCache = HashMap<String, Bitmap?>()

    /**
     * Asset icon decoded AND explicitly scaled to [sizeDp] — the bitmap is
     * pre-sized so no ImageView scaling quirk can blow it up (the first
     * version shipped 192px PNGs that rendered huge in list rows).
     */
    private fun assetBitmap(name: String, sizeDp: Int): Bitmap? {
        val key = "$name@$sizeDp"
        if (bitmapCache.containsKey(key)) return bitmapCache[key]
        val bmp = try {
            val raw = assets.open(name).use { BitmapFactory.decodeStream(it) }
            if (raw == null) null
            else Bitmap.createScaledBitmap(raw, dp(sizeDp), dp(sizeDp), true)
        } catch (t: Throwable) {
            null
        }
        bitmapCache[key] = bmp
        return bmp
    }

    /** A small 46dp square icon button with a soft surface background. */
    private fun iconButton(asset: String, label: String, action: () -> Unit): ImageButton =
        ImageButton(this).apply {
            assetBitmap(asset, 24)?.let { setImageBitmap(it) }
            contentDescription = label
            setBackgroundColor(COLOR_SURFACE)
            setPadding(dp(11), dp(11), dp(11), dp(11))
            scaleType = ImageView.ScaleType.FIT_CENTER
            layoutParams = LinearLayout.LayoutParams(dp(46), dp(46)).apply {
                setMargins(dp(6), 0, dp(6), 0)
            }
            setOnClickListener { action() }
            setOnLongClickListener {
                Toast.makeText(this@MainActivity, label, Toast.LENGTH_SHORT).show()
                true
            }
        }

    /**
     * Profile list rows, v2rayNG style: name on the left (tap the row to
     * select, long-press to edit) with per-profile pencil and trash icons
     * pinned to the right edge of each row.
     */
    private inner class ProfileAdapter : BaseAdapter() {
        override fun getCount(): Int = profiles.size
        override fun getItem(position: Int): Any = profiles[position]
        override fun getItemId(position: Int): Long = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val p = profiles[position]
            val rowLayout = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(8), dp(6), dp(4), dp(6))
                // Rows carry clickable icon buttons; a focusable child
                // makes ListView swallow the row's item-click entirely
                // (profiles could no longer be selected by tapping). So
                // the row handles selection itself, explicitly.
                isClickable = true
                setOnClickListener { selectProfile(position) }
                setOnLongClickListener {
                    openEditor(position)
                    true
                }
            }
            rowLayout.addView(TextView(this@MainActivity).apply {
                text = (if (position == selectedIndex) "●  " else "○  ") + p.displayName()
                textSize = 16f
                setTextColor(COLOR_TEXT)
            }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            rowLayout.addView(ImageButton(this@MainActivity).apply {
                assetBitmap("ic_edit.png", 20)?.let { setImageBitmap(it) }
                contentDescription = "Edit ${p.displayName()}"
                isFocusable = false
                isFocusableInTouchMode = false
                setBackgroundColor(Color.TRANSPARENT)
                scaleType = ImageView.ScaleType.FIT_CENTER
                setPadding(dp(9), dp(9), dp(9), dp(9))
                layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
                setOnClickListener { openEditor(position) }
            })
            rowLayout.addView(ImageButton(this@MainActivity).apply {
                assetBitmap("ic_copy.png", 20)?.let { setImageBitmap(it) }
                contentDescription = "Duplikat ${p.displayName()}"
                isFocusable = false
                isFocusableInTouchMode = false
                setBackgroundColor(Color.TRANSPARENT)
                scaleType = ImageView.ScaleType.FIT_CENTER
                setPadding(dp(9), dp(9), dp(9), dp(9))
                layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
                setOnClickListener { duplicateProfile(position) }
            })
            rowLayout.addView(ImageButton(this@MainActivity).apply {
                assetBitmap("ic_delete.png", 20)?.let { setImageBitmap(it) }
                contentDescription = "Hapus ${p.displayName()}"
                isFocusable = false
                isFocusableInTouchMode = false
                setBackgroundColor(Color.TRANSPARENT)
                scaleType = ImageView.ScaleType.FIT_CENTER
                setPadding(dp(9), dp(9), dp(9), dp(9))
                layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
                setOnClickListener { deleteAt(position) }
            })
            return rowLayout
        }
    }

    private fun buildLogPage(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(8))
        }

        root.addView(TextView(this).apply {
            text = "Log / Debug"
            textSize = 20f
            setTextColor(COLOR_TEXT)
            setTypeface(typeface, Typeface.BOLD)
        })

        // Filter row: SEMUA shows the whole log; LB shows only the Load
        // Balance dialer's lines, so the LB's picks/failovers/session
        // rebuilds can be watched on their own.
        val filterRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(8), 0, 0)
        }
        lateinit var allBtn: Button
        lateinit var lbBtn: Button
        fun styleFilterButtons() {
            allBtn.alpha = if (logFilterLb) 0.5f else 1f
            lbBtn.alpha = if (logFilterLb) 1f else 0.5f
        }
        allBtn = Button(this).apply {
            text = "SEMUA"
            setOnClickListener {
                logFilterLb = false
                styleFilterButtons()
                refreshLog(force = true)
            }
        }
        filterRow.addView(allBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        lbBtn = Button(this).apply {
            text = "LB"
            setOnClickListener {
                logFilterLb = true
                styleFilterButtons()
                refreshLog(force = true)
            }
        }
        filterRow.addView(lbBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        styleFilterButtons()
        root.addView(filterRow)

        val row1 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(8), 0, 0)
        }
        row1.addView(Button(this).apply {
            text = "SALIN LOG"
            setOnClickListener {
                val cm = getSystemService(ClipboardManager::class.java)
                cm.setPrimaryClip(ClipData.newPlainText("log d2xray", logView.text))
                Toast.makeText(this@MainActivity, "Log disalin", Toast.LENGTH_SHORT).show()
            }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row1.addView(Button(this).apply {
            text = "HAPUS LOG"
            setOnClickListener {
                D2Log.clear()
                refreshLog(force = true)
                Toast.makeText(this@MainActivity, "Log dihapus", Toast.LENGTH_SHORT).show()
            }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(row1)

        val row2 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, 0, 0, dp(8))
        }
        row2.addView(Button(this).apply {
            text = "REFRESH"
            setOnClickListener { refreshLog(force = true) }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row2.addView(Button(this).apply {
            text = "KE BAWAH"
            setOnClickListener { logScroll.fullScroll(View.FOCUS_DOWN) }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(row2)

        logView = TextView(this).apply {
            textSize = 11f
            setTextColor(COLOR_TEXT)
            typeface = Typeface.MONOSPACE
            // v0.4.30: let the user long-press and drag the selection
            // handles to copy PART of the log (SALIN LOG copies all of
            // it, which is too long to paste comfortably). refreshLog()
            // protects an active selection from the 1 s auto-refresh.
            setTextIsSelectable(true)
        }
        logScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
            )
            addView(logView)
        }
        root.addView(logScroll)

        return root
    }

    private fun buildAboutPage(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        val version = try {
            packageManager.getPackageInfo(packageName, 0).versionName ?: "?"
        } catch (t: Throwable) {
            "?"
        }
        root.addView(TextView(this).apply {
            text = "d2xray v$version"
            textSize = 20f
            setTextColor(COLOR_TEXT)
            setTypeface(typeface, Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            text = """
                Klien Xray yang ditulis ulang dari nol, murni Kotlin —
                tanpa binary native, tanpa dependensi eksternal.

                Protokol: VLESS, VMess AEAD (AES-GCM / ChaCha20), Trojan
                Transport: WebSocket + TLS, Mux.Cool
                Support DNSTT VLESS (SlowDNS) — network "dnstt" di profil VLESS
                Ekstra: Cloudflare LB (failover otomatis / mode manual),
                DNS mandiri + fallback TCP, WakeLock anti-tidur,
                monitor trafik ↑/↓ real-time, tes ping lewat tunnel,
                log debug per-flow.
            """.trimIndent()
            textSize = 14f
            setTextColor(COLOR_MUTED)
            setPadding(0, dp(10), 0, 0)
        })
        return ScrollView(this).apply { addView(root) }
    }

    // ------------------------------------------------------------------
    // Bottom navigation
    // ------------------------------------------------------------------

    private fun buildBottomBar(): View {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(COLOR_SURFACE)
        }
        bar.addView(View(this).apply {
            setBackgroundColor(COLOR_DIVIDER)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1)
            )
        })
        val tabs = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        tabs.addView(makeTab(TAB_HOME, "BERANDA"))
        // PENGATURAN sits in the bottom bar right beside CONNECT (the
        // user's placement): it opens SettingsActivity (custom DNS)
        // instead of switching tabs.
        val settingsCell = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, dp(60), 1f)
            setPadding(0, 0, 0, dp(4))
            setOnClickListener {
                startActivity(android.content.Intent(this@MainActivity, SettingsActivity::class.java))
            }
        }
        settingsCell.addView(View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(3))
            setBackgroundColor(Color.TRANSPARENT)
        })
        settingsCell.addView(TextView(this).apply {
            text = "PENGATURAN"
            textSize = 13f
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, 0)
            setTextColor(COLOR_MUTED)
        })
        tabs.addView(settingsCell)
        // CONNECT sits in the middle of the bottom bar (the LOG tab moved
        // one slot right to make room) — always reachable, never scrolls.
        connectButton = Button(this).apply {
            text = "CONNECT"
            textSize = 15f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.rgb(10, 26, 18))
            setBackgroundColor(COLOR_ACCENT)
            setOnClickListener { onConnectClicked() }
        }
        tabs.addView(
            connectButton,
            LinearLayout.LayoutParams(0, dp(44), 1.15f).apply {
                setMargins(dp(4), dp(8), dp(4), dp(8))
            }
        )
        tabs.addView(makeTab(TAB_LOG, "LOG"))
        tabs.addView(makeTab(TAB_ABOUT, "TENTANG"))
        bar.addView(tabs)
        return bar
    }

    private fun makeTab(tab: Int, label: String): View {
        val cell = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(0, dp(60), 1f)
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, dp(4))
            setOnClickListener { showTab(tab) }
        }
        val indicator = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(3))
            setBackgroundColor(Color.TRANSPARENT)
        }
        val text = TextView(this).apply {
            text = label
            textSize = 15f
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, 0)
            setTextColor(COLOR_MUTED)
        }
        tabIndicators[tab] = indicator
        tabLabels[tab] = text
        cell.addView(indicator)
        cell.addView(text)
        return cell
    }

    private fun showTab(tab: Int) {
        currentTab = tab
        for ((id, page) in pages) {
            page.visibility = if (id == tab) View.VISIBLE else View.GONE
        }
        for ((id, indicator) in tabIndicators) {
            indicator.setBackgroundColor(if (id == tab) COLOR_ACCENT else Color.TRANSPARENT)
        }
        for ((id, label) in tabLabels) {
            val active = id == tab
            label.setTextColor(if (active) COLOR_ACCENT else COLOR_MUTED)
            label.setTypeface(label.typeface, if (active) Typeface.BOLD else Typeface.NORMAL)
        }
        refreshHandler.removeCallbacks(logTicker)
        if (tab == TAB_LOG) {
            refreshLog()
            refreshHandler.post(logTicker)
        }
    }

    /**
     * Repaints the LOG page. [force] is for explicit user actions
     * (filter buttons, HAPUS, REFRESH); the periodic ticker calls with
     * force=false and is then subject to two v0.4.30 guards:
     *  - an active text selection is never disturbed (replacing the
     *    text would clear it, and the user is mid-copy), and
     *  - auto-scroll to the newest line happens only when the user is
     *    already at (or near) the bottom — a user who scrolled up to
     *    read older lines keeps their position while new lines append
     *    (before, every tick yanked the view back to the bottom, so
     *    the log could not be scrolled up at all).
     */
    private fun refreshLog(force: Boolean = false) {
        if (!::logView.isInitialized) return
        if (!force && logView.hasSelection()) return
        val allLines = D2Log.lines()
        val lines = if (logFilterLb) {
            allLines.filter {
                it.contains("LB:") || it.contains("LB dial") ||
                    it.contains("sesi mux") || it.contains("LoadBalance")
            }
        } else {
            allLines
        }
        val error = D2VpnService.lastError
        val sb = StringBuilder()
        sb.append("Status: ").append(D2VpnService.statusText).append("\n")
        if (error != null && !D2VpnService.isActive) {
            sb.append("Error terakhir: ").append(error).append("\n")
        }
        if (logFilterLb) {
            sb.append("(filter: Load Balance saja)\n")
        }
        sb.append("\n")
        sb.append(
            if (lines.isEmpty()) {
                if (logFilterLb) "(tidak ada baris LB)" else "(log kosong)"
            } else {
                lines.joinToString("\n")
            }
        )
        val newText = sb.toString()
        // Nothing changed since the last paint: touching the TextView
        // anyway would clear an in-progress selection for no gain.
        if (newText == logView.text.toString()) return
        // Decide BEFORE the text grows whether the user is following
        // the tail. Scrolled-up readers keep their position; only
        // tail-followers get the auto-scroll to the newest line.
        val contentH = logView.height
        val atBottom = contentH <= logScroll.height ||
            logScroll.scrollY + logScroll.height >= contentH - dp(64)
        logView.text = newText
        if (atBottom) {
            logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
        }
    }

    override fun onResume() {
        super.onResume()
        reloadProfiles()
        refreshHandler.post(statusTicker)
        if (currentTab == TAB_LOG) {
            refreshHandler.removeCallbacks(logTicker)
            refreshHandler.post(logTicker)
        }
    }

    override fun onPause() {
        refreshHandler.removeCallbacks(statusTicker)
        refreshHandler.removeCallbacks(logTicker)
        super.onPause()
    }

    // ------------------------------------------------------------------

    private fun reloadProfiles() {
        profiles = D2VpnService.loadProfiles(this)
        selectedIndex = D2VpnService.loadSelectedIndex(this)
        if (selectedIndex !in profiles.indices) {
            selectedIndex = if (profiles.isEmpty()) -1 else 0
        }
        refreshList()
        refreshStatus()
    }

    private fun refreshList() {
        profileList.adapter = ProfileAdapter()
        // The ListView sits inside the page's ScrollView, so a fixed-height
        // list hides every profile past the first few behind its own tiny
        // internal scroll. Size it to fit ALL rows instead.
        profileList.layoutParams = profileList.layoutParams.apply {
            height = (dp(58) * profiles.size).coerceAtLeast(dp(58))
        }
        profileList.requestLayout()
    }

    private fun refreshStatus() {
        if (!::statusView.isInitialized) return
        val sel = profiles.getOrNull(selectedIndex)
        val svc = D2VpnService.statusText
        val sb = StringBuilder("Status: ").append(svc)
        if (sel != null) {
            sb.append("\nProfil: ").append(sel.displayName())
            if (sel.isCloudflareLb()) {
                sb.append("  [Cloudflare LB / ").append(sel.lbProtocol).append("]")
            }
            if (sel.mux) sb.append("  [Mux]")
        }
        val err = D2VpnService.lastError
        if (err != null && !D2VpnService.isActive) {
            sb.append("\nError: ").append(err)
        }
        statusView.text = sb.toString()
        if (D2VpnService.isActive) {
            connectButton.text = "PUTUSKAN"
            connectButton.setBackgroundColor(Color.rgb(176, 74, 74))
            connectButton.setTextColor(Color.WHITE)
        } else {
            connectButton.text = "CONNECT"
            connectButton.setBackgroundColor(COLOR_ACCENT)
            connectButton.setTextColor(Color.rgb(10, 26, 18))
        }
        refreshTraffic()
        if (::pingView.isInitialized) {
            pingView.text = D2VpnService.pingResult ?: ""
            // DarkTunnel-style colour code: green = fast, yellow =
            // medium, red = slow or timeout, grey = no result yet.
            val pms = D2VpnService.lastPingMs
            pingView.setTextColor(
                when {
                    pms == -1L || pms > 200L -> Color.rgb(244, 67, 54)
                    pms in 0L..150L -> Color.rgb(76, 175, 80)
                    pms in 151L..200L -> Color.rgb(255, 193, 7)
                    else -> Color.rgb(160, 160, 160)
                }
            )
        }
    }

    /** Live ↑/↓ totals + current speed, sampled against the previous refresh. */
    private fun refreshTraffic() {
        if (!::trafficView.isInitialized) return
        val up = D2VpnService.totalUp
        val down = D2VpnService.totalDown
        val now = System.currentTimeMillis()
        var speed = ""
        if (D2VpnService.isActive && lastUpSample >= 0 && now > lastSampleMs) {
            val dt = (now - lastSampleMs) / 1000.0
            val upRate = ((up - lastUpSample) / dt).toLong()
            val downRate = ((down - lastDownSample) / dt).toLong()
            speed = "   •   ↑ ${formatBytes(upRate)}/s   ↓ ${formatBytes(downRate)}/s"
        }
        lastUpSample = up
        lastDownSample = down
        lastSampleMs = now
        trafficView.text = "↑ ${formatBytes(up)}   ↓ ${formatBytes(down)}$speed"
    }

    private fun formatBytes(n: Long): String = when {
        n < 1024 -> "$n B"
        n < 1024 * 1024 -> String.format("%.1f KB", n / 1024.0)
        n < 1024 * 1024 * 1024 -> String.format("%.2f MB", n / (1024.0 * 1024.0))
        else -> String.format("%.2f GB", n / (1024.0 * 1024.0 * 1024.0))
    }

    private fun onConnectClicked() {
        if (D2VpnService.isActive) {
            val intent = Intent(this, D2VpnService::class.java).apply {
                action = D2VpnService.ACTION_STOP
            }
            startService(intent)
            Toast.makeText(this, "Memutuskan…", Toast.LENGTH_SHORT).show()
            refreshHandler.postDelayed({ refreshStatus() }, 400)
            return
        }
        if (selectedIndex !in profiles.indices) {
            Toast.makeText(this, "Impor atau tambah profil dulu", Toast.LENGTH_SHORT).show()
            return
        }
        D2VpnService.saveSelectedIndex(this, selectedIndex)
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            startActivityForResult(prepare, REQ_VPN_PERMISSION)
        } else {
            startVpn()
        }
    }

    private fun startVpn() {
        // Foreground service (minSdk 26): a plain startService can be
        // killed / refused startForeground on Android 12+ once the
        // app leaves the foreground — one of the intermittent
        // connect errors. The service calls startForeground at once.
        startForegroundService(Intent(this, D2VpnService::class.java))
        refreshHandler.postDelayed({ refreshStatus() }, 400)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PERMISSION) {
            if (resultCode == RESULT_OK) startVpn()
            else Toast.makeText(this, "Izin VPN ditolak", Toast.LENGTH_SHORT).show()
        }
    }

    private fun openEditor(index: Int) {
        if (index !in profiles.indices) return
        val intent = Intent(this, ProfileEditActivity::class.java).apply {
            putExtra(ProfileEditActivity.EXTRA_INDEX, index)
        }
        startActivity(intent)
    }

    private fun importFromField() {
        val link = importField.text.toString().trim()
        if (link.isEmpty()) {
            Toast.makeText(this, "Tempel link dulu", Toast.LENGTH_SHORT).show()
            return
        }
        val profile = try {
            LinkParser.parseLink(link)
        } catch (t: Throwable) {
            null
        }
        if (profile == null) {
            Toast.makeText(this, "Link tidak valid", Toast.LENGTH_LONG).show()
            return
        }
        profiles.add(profile)
        selectedIndex = profiles.lastIndex
        D2VpnService.saveProfiles(this, profiles)
        D2VpnService.saveSelectedIndex(this, selectedIndex)
        importField.text.clear()
        D2Log.add("Profil diimpor: ${profile.displayName()}")
        refreshList()
        refreshStatus()
        Toast.makeText(this, "Diimpor: ${profile.displayName()}", Toast.LENGTH_SHORT).show()
    }

    private fun pasteFromClipboard() {
        val clipboard = getSystemService(CLIPBOARD_SERVICE) as? ClipboardManager
        val text = clipboard?.primaryClip
            ?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
        if (text.isEmpty()) {
            Toast.makeText(this, "Clipboard kosong", Toast.LENGTH_SHORT).show()
            return
        }
        // Find the first share link anywhere in the clipboard text.
        var start = -1
        for (scheme in listOf("vless://", "vmess://", "trojan://")) {
            val i = text.indexOf(scheme)
            if (i >= 0 && (start < 0 || i < start)) start = i
        }
        if (start < 0) {
            Toast.makeText(this, "Clipboard nggak ada link vless/vmess/trojan", Toast.LENGTH_LONG).show()
            return
        }
        val link = text.substring(start).takeWhile { !it.isWhitespace() }
        val profile = try {
            LinkParser.parseLink(link)
        } catch (t: Throwable) {
            null
        }
        if (profile == null) {
            Toast.makeText(this, "Link di clipboard tidak valid", Toast.LENGTH_LONG).show()
            return
        }
        profiles.add(profile)
        selectedIndex = profiles.lastIndex
        D2VpnService.saveProfiles(this, profiles)
        D2VpnService.saveSelectedIndex(this, selectedIndex)
        D2Log.add("Profil ditempel dari clipboard: ${profile.displayName()}")
        refreshList()
        refreshStatus()
        Toast.makeText(this, "Diimpor: ${profile.displayName()}", Toast.LENGTH_SHORT).show()
    }

    private fun addManualProfile() {
        val profile = Profile(
            name = "Profil baru",
            protocol = "vless",
            port = 443,
            path = "/",
            security = "tls",
            network = "ws"
        )
        profiles.add(profile)
        selectedIndex = profiles.lastIndex
        D2VpnService.saveProfiles(this, profiles)
        D2VpnService.saveSelectedIndex(this, selectedIndex)
        D2Log.add("Profil manual kosong ditambahkan (atur lewat ikon pensil)")
        refreshList()
        refreshStatus()
        // Straight into the editor form so the user can fill it in.
        openEditor(selectedIndex)
    }

    private fun addCloudflareLb() {
        val profile = Profile(
            name = "Cloudflare LB",
            protocol = "cflb",
            credential = ServerList.DEFAULT_UUID,
            listUrl = ServerList.DEFAULT_LIST_URL,
            lbProtocol = "vless",
            port = 443,
            path = "/",
            security = "tls",
            network = "ws"
        )
        profiles.add(profile)
        selectedIndex = profiles.lastIndex
        D2VpnService.saveProfiles(this, profiles)
        D2VpnService.saveSelectedIndex(this, selectedIndex)
        D2Log.add("Profil Cloudflare LB ditambahkan (atur lewat ikon pensil)")
        refreshList()
        refreshStatus()
        // Straight into the Pengaturan Utama form so the user can fill it in.
        openEditor(selectedIndex)
    }

    private fun selectProfile(position: Int) {
        if (position !in profiles.indices) return
        selectedIndex = position
        D2VpnService.saveSelectedIndex(this, position)
        refreshList()
        refreshStatus()
    }

    private fun duplicateProfile(index: Int) {
        if (index !in profiles.indices) return
        val orig = profiles[index]
        val copy = orig.copy(name = orig.displayName() + " (kopi)")
        profiles.add(index + 1, copy)
        D2VpnService.saveProfiles(this, profiles)
        D2Log.add("Profil diduplikat: ${copy.displayName()}")
        refreshList()
        Toast.makeText(this, "Profil diduplikat", Toast.LENGTH_SHORT).show()
    }

    private fun deleteAt(index: Int) {
        if (index !in profiles.indices) return
        val removed = profiles.removeAt(index)
        if (index < selectedIndex) selectedIndex--
        if (selectedIndex >= profiles.size) selectedIndex = profiles.size - 1
        D2VpnService.saveProfiles(this, profiles)
        D2VpnService.saveSelectedIndex(this, selectedIndex)
        D2Log.add("Profil dihapus: ${removed.displayName()}")
        refreshList()
        refreshStatus()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun matchWidth() = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    )

    companion object {
        private const val REQ_VPN_PERMISSION = 42
        private const val TAB_HOME = 0
        private const val TAB_LOG = 1
        private const val TAB_ABOUT = 2
        private val COLOR_BG = Color.rgb(15, 17, 19)
        private val COLOR_SURFACE = Color.rgb(26, 29, 33)
        private val COLOR_DIVIDER = Color.rgb(45, 49, 54)
        private val COLOR_TEXT = Color.rgb(235, 238, 240)
        private val COLOR_MUTED = Color.rgb(148, 155, 164)
        private val COLOR_ACCENT = Color.rgb(76, 195, 138)
    }
}
