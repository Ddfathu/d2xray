package com.d2xray.app

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.AdapterView
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast

/**
 * Main UI: profile list + import + mux toggle + connect, all programmatic
 * (no AndroidX, no layout XML — x-d24hu style). Profiles live in
 * SharedPreferences as a JSON array (see D2VpnService.loadProfiles).
 */
class MainActivity : Activity() {

    private lateinit var statusView: TextView
    private lateinit var connectButton: Button
    private lateinit var profileList: ListView
    private lateinit var importEdit: EditText
    private lateinit var muxCheck: CheckBox
    private lateinit var lbSection: LinearLayout
    private lateinit var lbProtocolSpinner: Spinner
    private lateinit var lbUrlEdit: EditText
    private lateinit var lbUuidEdit: EditText
    private lateinit var lbDialEdit: EditText
    private lateinit var lbSniEdit: EditText
    private lateinit var lbHostEdit: EditText
    private lateinit var lbPortEdit: EditText
    private lateinit var lbPathEdit: EditText
    private lateinit var logView: TextView
    private lateinit var logScroll: ScrollView
    private lateinit var adapter: ArrayAdapter<String>

    private var profiles: MutableList<Profile> = mutableListOf()
    private var selectedIndex: Int = -1

    private val handler = Handler(Looper.getMainLooper())
    private val poller = object : Runnable {
        override fun run() {
            refreshStatus()
            handler.postDelayed(this, 1_000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }

        val title = TextView(this).apply {
            text = "d2xray"
            textSize = 22f
        }
        root.addView(title)

        statusView = TextView(this).apply {
            textSize = 14f
            setPadding(0, 12, 0, 4)
        }
        root.addView(statusView)

        connectButton = Button(this).apply {
            text = "Connect"
            setOnClickListener { onConnectClicked() }
        }
        root.addView(connectButton, matchWrap())

        muxCheck = CheckBox(this).apply {
            text = "Mux (VLESS / Cloudflare LB — one shared connection for all flows)"
            setOnCheckedChangeListener { _, checked -> onMuxToggled(checked) }
        }
        root.addView(muxCheck, matchWrap())

        // Pengaturan Utama (Cloudflare LB main settings): visible only while
        // a cflb profile is selected.
        lbSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = android.view.View.GONE
        }
        val lbLabel = TextView(this).apply {
            text = "Pengaturan Utama (Cloudflare LB)"
            textSize = 14f
            setPadding(0, 8, 0, 4)
        }
        lbSection.addView(lbLabel)
        lbProtocolSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@MainActivity,
                android.R.layout.simple_spinner_dropdown_item,
                listOf("VLESS", "VMess", "Trojan")
            )
            onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(
                    parent: AdapterView<*>?, view: android.view.View?, position: Int, id: Long
                ) {
                    onLbProtocolSelected(position)
                }

                override fun onNothingSelected(parent: AdapterView<*>?) {}
            }
        }
        lbSection.addView(lbProtocolSpinner, matchWrap())
        lbUrlEdit = EditText(this).apply {
            hint = "URL daftar server (server.txt)"
            maxLines = 2
        }
        lbSection.addView(lbUrlEdit, matchWrap())
        lbUuidEdit = EditText(this).apply {
            hint = "UUID / password (dipakai semua server di daftar)"
            maxLines = 1
        }
        lbSection.addView(lbUuidEdit, matchWrap())
        lbDialEdit = EditText(this).apply {
            hint = "URL server / alamat dial (boleh diisi bug, kosong = server dari daftar)"
            maxLines = 1
        }
        lbSection.addView(lbDialEdit, matchWrap())
        lbSniEdit = EditText(this).apply {
            hint = "SNI (kosong = host yang di-dial)"
            maxLines = 1
        }
        lbSection.addView(lbSniEdit, matchWrap())
        lbHostEdit = EditText(this).apply {
            hint = "Host header WS (kosong = server dari daftar, bergantian)"
            maxLines = 1
        }
        lbSection.addView(lbHostEdit, matchWrap())
        val lbPortPathRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        lbPortEdit = EditText(this).apply {
            hint = "Port"
            maxLines = 1
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
        }
        lbPathEdit = EditText(this).apply {
            hint = "Path WS"
            maxLines = 1
        }
        lbPortPathRow.addView(lbPortEdit, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        lbPortPathRow.addView(lbPathEdit, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 2f))
        lbSection.addView(lbPortPathRow, matchWrap())
        val lbSaveButton = Button(this).apply {
            text = "Simpan Pengaturan Utama"
            setOnClickListener { saveLbSettings() }
        }
        lbSection.addView(lbSaveButton, matchWrap())
        root.addView(lbSection, matchWrap())

        val listLabel = TextView(this).apply {
            text = "Profiles (tap to select)"
            textSize = 14f
            setPadding(0, 16, 0, 4)
        }
        root.addView(listLabel)

        adapter = ArrayAdapter(this, android.R.layout.simple_list_item_single_choice, mutableListOf<String>())
        profileList = ListView(this).apply {
            choiceMode = ListView.CHOICE_MODE_SINGLE
            adapter = this@MainActivity.adapter
            setOnItemClickListener { _, _, position, _ -> selectProfile(position) }
        }
        root.addView(profileList, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        val deleteButton = Button(this).apply {
            text = "Delete selected"
            setOnClickListener { deleteSelected() }
        }
        root.addView(deleteButton, matchWrap())

        val addLbButton = Button(this).apply {
            text = "Tambah Server Cloudflare (LB)"
            setOnClickListener { addCloudflareLbProfile() }
        }
        root.addView(addLbButton, matchWrap())

        importEdit = EditText(this).apply {
            hint = "Paste vless:// / vmess:// / trojan:// link(s)"
            maxLines = 3
        }
        root.addView(importEdit, matchWrap())

        val importRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val importButton = Button(this).apply {
            text = "Import"
            setOnClickListener { importFromText(importEdit.text.toString()) }
        }
        val clipboardButton = Button(this).apply {
            text = "Import from clipboard"
            setOnClickListener { importFromClipboard() }
        }
        importRow.addView(importButton, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        importRow.addView(clipboardButton, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(importRow, matchWrap())

        val logLabel = TextView(this).apply {
            text = "Log"
            textSize = 14f
            setPadding(0, 16, 0, 4)
        }
        root.addView(logLabel)

        logView = TextView(this).apply {
            textSize = 11f
            typeface = android.graphics.Typeface.MONOSPACE
        }
        logScroll = ScrollView(this).apply { addView(logView) }
        root.addView(logScroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, (180 * resources.displayMetrics.density).toInt()))

        setContentView(root)

        profiles = D2VpnService.loadProfiles(this)
        selectedIndex = D2VpnService.loadSelectedIndex(this)
        if (selectedIndex >= profiles.size) selectedIndex = if (profiles.isEmpty()) -1 else 0
        refreshList()
        refreshStatus()
    }

    override fun onResume() {
        super.onResume()
        handler.post(poller)
    }

    override fun onPause() {
        handler.removeCallbacks(poller)
        super.onPause()
    }

    private fun matchWrap() = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)

    // ------------------------------------------------------------------
    // Profile management
    // ------------------------------------------------------------------

    private fun refreshList() {
        adapter.clear()
        profiles.forEach { p ->
            val where = if (p.isCloudflareLb()) "LB ${p.listUrl.substringAfterLast('/')}" else "${p.address}:${p.port}"
            adapter.add("${p.displayName()}  —  ${p.protocol} $where${if (p.mux) " [mux]" else ""}")
        }
        adapter.notifyDataSetChanged()
        if (selectedIndex in profiles.indices) {
            profileList.setItemChecked(selectedIndex, true)
        }
        updateMuxCheck()
        updateLbSection()
    }

    private fun persist() {
        D2VpnService.saveProfiles(this, profiles)
        D2VpnService.saveSelectedIndex(this, if (selectedIndex >= 0) selectedIndex else 0)
    }

    private fun selectProfile(position: Int) {
        selectedIndex = position
        persist()
        updateMuxCheck()
        updateLbSection()
        refreshStatus()
    }

    private fun selectedProfile(): Profile? = profiles.getOrNull(selectedIndex)

    /** Mux exists only for VLESS (plain profiles and cflb with LB protocol vless). */
    private fun muxApplicable(p: Profile?): Boolean =
        p != null && (p.protocol == "vless" || (p.isCloudflareLb() && p.lbProtocol == "vless"))

    private fun updateMuxCheck() {
        val p = selectedProfile()
        muxCheck.setOnCheckedChangeListener(null)
        muxCheck.isChecked = p?.mux == true && muxApplicable(p)
        muxCheck.isEnabled = muxApplicable(p)
        muxCheck.setOnCheckedChangeListener { _, checked -> onMuxToggled(checked) }
    }

    private fun onMuxToggled(checked: Boolean) {
        val p = selectedProfile() ?: return
        if (!muxApplicable(p)) {
            if (checked) {
                toast("Mux is only available for VLESS profiles")
                updateMuxCheck()
            }
            return
        }
        p.mux = checked
        persist()
        refreshList()
        D2Log.add("Mux ${if (checked) "ON" else "OFF"} for ${p.displayName()}")
    }

    // ------------------------------------------------------------------
    // Cloudflare LB profiles
    // ------------------------------------------------------------------

    private fun addCloudflareLbProfile() {
        val p = Profile(
            name = "Cloudflare LB",
            protocol = "cflb",
            address = "",
            port = 443,
            credential = ServerList.DEFAULT_UUID,
            network = "ws",
            security = "tls",
            path = "/",
            listUrl = ServerList.DEFAULT_LIST_URL
        )
        profiles.add(p)
        selectedIndex = profiles.size - 1
        persist()
        refreshList()
        toast("Cloudflare LB profile added")
        D2Log.add("Added Cloudflare LB profile (list: ${p.listUrl})")
    }

    private fun onLbProtocolSelected(position: Int) {
        val p = selectedProfile() ?: return
        if (!p.isCloudflareLb()) return
        val proto = LB_PROTOCOLS.getOrNull(position) ?: return
        if (p.lbProtocol != proto) {
            p.lbProtocol = proto
            persist()
            updateMuxCheck()
            D2Log.add("LB protocol: $proto for ${p.displayName()}")
        }
    }

    /** Shows/hides the Pengaturan Utama editors and (re)fills them from the selected profile. */
    private fun updateLbSection() {
        val p = selectedProfile()
        if (p != null && p.isCloudflareLb()) {
            lbSection.visibility = android.view.View.VISIBLE
            val protoIndex = LB_PROTOCOLS.indexOf(p.lbProtocol).coerceAtLeast(0)
            if (lbProtocolSpinner.selectedItemPosition != protoIndex) {
                lbProtocolSpinner.setSelection(protoIndex)
            }
            if (lbUrlEdit.text.toString() != p.listUrl) lbUrlEdit.setText(p.listUrl)
            if (lbUuidEdit.text.toString() != p.credential) lbUuidEdit.setText(p.credential)
            if (lbDialEdit.text.toString() != p.dialOverride) lbDialEdit.setText(p.dialOverride)
            if (lbSniEdit.text.toString() != p.sniOverride) lbSniEdit.setText(p.sniOverride)
            if (lbHostEdit.text.toString() != p.hostOverride) lbHostEdit.setText(p.hostOverride)
            val portText = p.port.toString()
            if (lbPortEdit.text.toString() != portText) lbPortEdit.setText(portText)
            if (lbPathEdit.text.toString() != p.path) lbPathEdit.setText(p.path)
        } else {
            lbSection.visibility = android.view.View.GONE
        }
    }

    private fun saveLbSettings() {
        val p = selectedProfile() ?: return
        if (!p.isCloudflareLb()) return
        val url = lbUrlEdit.text.toString().trim()
        val uuid = lbUuidEdit.text.toString().trim()
        if (url.isEmpty()) {
            toast("URL daftar server tidak boleh kosong")
            return
        }
        if (uuid.isEmpty()) {
            toast("UUID/password tidak boleh kosong")
            return
        }
        val port = lbPortEdit.text.toString().trim().toIntOrNull()
        if (port == null || port !in 1..65535) {
            toast("Port tidak valid")
            return
        }
        p.listUrl = url
        p.credential = uuid
        p.dialOverride = lbDialEdit.text.toString().trim()
        p.sniOverride = lbSniEdit.text.toString().trim()
        p.hostOverride = lbHostEdit.text.toString().trim()
        p.port = port
        p.path = lbPathEdit.text.toString().trim().ifEmpty { "/" }
        persist()
        refreshList()
        toast("Pengaturan Utama tersimpan")
        D2Log.add("Pengaturan Utama saved for ${p.displayName()}: proto=${p.lbProtocol} list=$url dial=${p.dialOverride.ifEmpty { "-" }}")
    }

    private fun deleteSelected() {
        val p = selectedProfile() ?: run {
            toast("No profile selected")
            return
        }
        profiles.removeAt(selectedIndex)
        if (selectedIndex >= profiles.size) selectedIndex = profiles.size - 1
        persist()
        refreshList()
        D2Log.add("Deleted profile ${p.displayName()}")
    }

    private fun importFromText(text: String) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            toast("Nothing to import")
            return
        }
        val added = mutableListOf<Profile>()
        val single = LinkParser.parseLink(trimmed)
        if (single != null) {
            added.add(single)
        } else {
            // Multi-link paste or a base64 subscription body.
            for (line in trimmed.lines()) {
                LinkParser.parseLink(line.trim())?.let { added.add(it) }
            }
            if (added.isEmpty()) {
                added.addAll(LinkParser.parseSubscriptionBody(trimmed))
            }
        }
        if (added.isEmpty()) {
            toast("No valid link found")
            D2Log.add("Import failed: no valid link")
            return
        }
        profiles.addAll(added)
        selectedIndex = profiles.size - added.size
        persist()
        refreshList()
        importEdit.text.clear()
        toast("Imported ${added.size} profile(s)")
        D2Log.add("Imported ${added.size} profile(s): ${added.joinToString { it.displayName() }}")
    }

    private fun importFromClipboard() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip: ClipData? = cm.primaryClip
        val text = clip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
        if (text.isBlank()) {
            toast("Clipboard is empty")
            return
        }
        importFromText(text)
    }

    // ------------------------------------------------------------------
    // Connect / disconnect
    // ------------------------------------------------------------------

    private fun onConnectClicked() {
        if (D2VpnService.isRunning) {
            startService(Intent(this, D2VpnService::class.java).setAction(D2VpnService.ACTION_STOP))
            return
        }
        if (selectedProfile() == null) {
            toast("Import and select a profile first")
            return
        }
        persist()
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(prepareIntent, REQUEST_VPN)
        } else {
            startVpn()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN) {
            if (resultCode == RESULT_OK) {
                startVpn()
            } else {
                toast("VPN permission denied")
                D2Log.add("VPN permission denied")
            }
        }
    }

    private fun startVpn() {
        startService(Intent(this, D2VpnService::class.java).setAction(D2VpnService.ACTION_START))
    }

    // ------------------------------------------------------------------
    // Status / log polling
    // ------------------------------------------------------------------

    private fun refreshStatus() {
        val p = selectedProfile()
        val err = D2VpnService.lastError
        statusView.text = buildString {
            append("Status: ").append(D2VpnService.statusText)
            if (p != null && !D2VpnService.isRunning) {
                append("\nSelected: ").append(p.displayName())
                    .append(" (").append(p.protocol).append(" ")
                if (p.isCloudflareLb()) {
                    append("list: ").append(p.listUrl).append(")")
                } else {
                    append(p.address).append(":").append(p.port).append(")")
                }
            }
            if (err != null && !D2VpnService.isRunning) {
                append("\nLast error: ").append(err)
            }
        }
        connectButton.text = if (D2VpnService.isRunning) "Disconnect" else "Connect"
        val lines = D2Log.lines()
        val newText = lines.joinToString("\n")
        if (logView.text.toString() != newText) {
            logView.text = newText
            logScroll.post { logScroll.fullScroll(ScrollView.FOCUS_DOWN) }
        }
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }

    companion object {
        private const val REQUEST_VPN = 100
        private val LB_PROTOCOLS = listOf("vless", "vmess", "trojan")
    }
}
