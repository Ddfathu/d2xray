package com.d2xray.app

import android.app.Activity
import android.content.Intent
import android.graphics.Typeface
import android.net.VpnService
import android.os.Bundle
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/**
 * Main screen, kept deliberately simple: profile list, honest status,
 * connect/disconnect, a prominent LIHAT LOG button, and add buttons (link
 * import, Cloudflare LB). ALL field editing lives in [ProfileEditActivity]
 * (v2rayNG-style form) — tapping a profile selects it for connecting;
 * EDIT PROFIL (or a long-press) opens the form.
 */
class MainActivity : Activity() {

    private lateinit var statusView: TextView
    private lateinit var connectButton: Button
    private lateinit var profileList: ListView
    private lateinit var importField: EditText

    private var profiles: MutableList<Profile> = mutableListOf()
    private var selectedIndex: Int = -1
    private val refreshHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private val statusTicker = object : Runnable {
        override fun run() {
            refreshStatus()
            refreshHandler.postDelayed(this, 1_500)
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
            text = "d2xray"
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            text = "Klien Xray murni Kotlin — VLESS / VMess / Trojan via WebSocket"
            textSize = 13f
        })

        statusView = TextView(this).apply {
            textSize = 15f
            setPadding(0, dp(10), 0, dp(2))
        }
        root.addView(statusView)

        connectButton = Button(this).apply {
            text = "CONNECT"
            setOnClickListener { onConnectClicked() }
        }
        root.addView(connectButton, matchWidth())

        val logButton = Button(this).apply {
            text = "LIHAT LOG"
            setOnClickListener {
                startActivity(Intent(this@MainActivity, LogActivity::class.java))
            }
        }
        root.addView(logButton, matchWidth())

        root.addView(TextView(this).apply {
            text = "Profil (ketuk = pilih, tahan = edit)"
            textSize = 14f
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, dp(14), 0, dp(4))
        })
        profileList = ListView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(200)
            )
            onItemClickListener = AdapterView.OnItemClickListener { _, _, position, _ ->
                selectedIndex = position
                D2VpnService.saveSelectedIndex(this@MainActivity, position)
                refreshList()
                refreshStatus()
            }
            onItemLongClickListener = AdapterView.OnItemLongClickListener { _, _, position, _ ->
                openEditor(position)
                true
            }
        }
        root.addView(profileList)

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(Button(this).apply {
            text = "EDIT PROFIL"
            setOnClickListener {
                if (selectedIndex in profiles.indices) openEditor(selectedIndex)
                else Toast.makeText(this@MainActivity, "Pilih profil dulu", Toast.LENGTH_SHORT).show()
            }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row.addView(Button(this).apply {
            text = "HAPUS"
            setOnClickListener { deleteSelected() }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(row)

        root.addView(TextView(this).apply {
            text = "Impor dari link (vless:// / vmess:// / trojan://)"
            textSize = 14f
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

        val lbButton = Button(this).apply {
            text = "+ TAMBAH CLOUDFLARE LB"
            setOnClickListener { addCloudflareLb() }
        }
        root.addView(lbButton, matchWidth())

        // The root is tall; wrap it in a scroll view.
        val parent = root.parent as? ViewGroup
        parent?.removeView(root)
        setContentView(ScrollView(this).apply { addView(root) })

        reloadProfiles()
    }

    override fun onResume() {
        super.onResume()
        reloadProfiles()
        refreshHandler.post(statusTicker)
    }

    override fun onPause() {
        refreshHandler.removeCallbacks(statusTicker)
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
        val labels = profiles.mapIndexed { idx, p ->
            val prefix = if (idx == selectedIndex) "● " else "○ "
            prefix + p.displayName()
        }
        profileList.adapter = ArrayAdapter(
            this, android.R.layout.simple_list_item_1, labels
        )
    }

    private fun refreshStatus() {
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
        connectButton.text = if (D2VpnService.isActive) "PUTUSKAN" else "CONNECT"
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
        startService(Intent(this, D2VpnService::class.java))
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
        D2Log.add("Profil Cloudflare LB ditambahkan (atur di EDIT PROFIL)")
        refreshList()
        refreshStatus()
        // Straight into the Pengaturan Utama form so the user can fill it in.
        openEditor(selectedIndex)
    }

    private fun deleteSelected() {
        if (selectedIndex !in profiles.indices) return
        val removed = profiles.removeAt(selectedIndex)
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
    }
}
