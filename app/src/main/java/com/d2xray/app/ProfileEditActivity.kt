package com.d2xray.app

import android.app.Activity
import android.graphics.Typeface
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast

/**
 * v2rayNG-style profile editor: one labeled form field per setting, grouped
 * in sections, instead of cramming everything onto the main screen.
 *
 * Regular profiles (vless/vmess/trojan) get the protocol form; Cloudflare
 * LB profiles get the "Pengaturan Utama" form (protocol selector, server
 * list URL, shared credential, dial/SNI/Host overrides). Saving writes the
 * edited copy back into the shared profile store, so the service dials
 * exactly what this form shows.
 */
class ProfileEditActivity : Activity() {

    private var index: Int = -1
    private lateinit var profile: Profile

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        index = intent.getIntExtra(EXTRA_INDEX, -1)
        val profiles = D2VpnService.loadProfiles(this)
        val src = profiles.getOrNull(index)
        if (src == null) {
            Toast.makeText(this, "Profil tidak ditemukan", Toast.LENGTH_SHORT).show()
            finish()
            return
        }
        profile = src.copy()
        if (profile.isCloudflareLb()) buildLbForm() else buildProtocolForm()
    }

    // ------------------------------------------------------------------
    // Regular protocol form (vless / vmess / trojan)
    // ------------------------------------------------------------------

    private fun buildProtocolForm() {
        val p = profile
        val form = Form(this, "Edit Profil — ${p.protocol.uppercase()}")

        val name = form.field("Keterangan (nama)", p.name)
        val address = form.field("Alamat (address)", p.address)
        val port = form.field("Port", p.port.toString(), number = true)
        val credentialLabel = if (p.protocol == "trojan") "Password" else "UUID"
        val credential = form.field(credentialLabel, p.credential)

        // The engine switch + Mihomo config source live in the global
        // Settings (PENGATURAN in the bottom bar) since v0.4.2 — they
        // used to sit here, where the LB form never rendered them.

        var alterId: EditText? = null
        var vmessSecurity: Spinner? = null
        var flow: EditText? = null
        if (p.protocol == "vmess") {
            form.section("VMess")
            alterId = form.field("AlterID", p.alterId.toString(), number = true)
            vmessSecurity = form.spinner(
                "Security",
                VMESS_SECURITIES,
                VMESS_SECURITIES.indexOf(p.vmessSecurity).coerceAtLeast(0)
            )
        }
        if (p.protocol == "vless") {
            form.section("VLESS")
            val enc = form.field("Enkripsi", "none")
            enc.isEnabled = false // VLESS encryption is always "none" in this client
            flow = form.field("Flow (kosong = tanpa flow)", p.flow)
        }

        form.section("Transport")
        var networkSpinner: Spinner? = null
        var dnsttDomain: EditText? = null
        var dnsttResolvers: EditText? = null
        var dnsttTransport: Spinner? = null
        var dnsttQtype: Spinner? = null
        var dnsttPubKey: EditText? = null
        if (p.protocol == "vless") {
            networkSpinner = form.spinner(
                "Network",
                VLESS_NETWORKS,
                VLESS_NETWORKS.indexOf(p.network).coerceAtLeast(0)
            )
            val dnsttBox = form.group()
            form.sectionInto(dnsttBox, "DNSTT (SlowDNS)")
            dnsttDomain = form.fieldInto(dnsttBox, "Domain NS (kosong = alamat)", p.dnsttDomain.ifBlank { p.address })
            // DNS picker (v0.4.33): detected operator/WiFi DNS + public
            // presets write into the resolvers text field below; the text
            // field stays the single source of truth (the last entry,
            // "Custom", leaves it untouched for manual typing). Detection
            // excludes VPN networks, so opening this editor while the
            // tunnel is up still finds the underlying operator DNS.
            var detectedDns = DnsDetect.detect(this)
            var pickerOptions = detectedDns + DnsDetect.presets()
            val pickerLabels = { pickerOptions.map { it.label } + CUSTOM_LABEL }
            val resolverSpinner = form.spinnerInto(
                dnsttBox, "Pilih DNS (operator terdeteksi / publik / custom)",
                pickerLabels(),
                DnsDetect.matchIndex(pickerOptions, p.dnsttResolvers)
                    .let { if (it >= 0) it else pickerOptions.size }
            )
            if (detectedDns.isEmpty()) {
                form.noteInto(dnsttBox, "Tidak ada DNS jaringan terdeteksi — pakai preset publik atau Custom.")
            }
            dnsttResolvers = form.fieldInto(dnsttBox, "Resolvers / endpoint DNS (tempat query dikirim)", p.dnsttResolvers)
            val resolversField = dnsttResolvers!!
            resolverSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                    // Custom (last entry) or an out-of-range index leaves
                    // the text alone; a real entry rewrites only the FIRST
                    // resolver, keeping any comma-separated rest intact.
                    // Applying the already-matching entry is a no-op, so
                    // the spinner's initial selection event is harmless.
                    val entry = pickerOptions.getOrNull(position) ?: return
                    val updated = DnsDetect.applyPick(resolversField.text.toString(), entry.endpoint)
                    if (updated != resolversField.text.toString()) {
                        resolversField.setText(updated)
                    }
                }

                override fun onNothingSelected(parent: AdapterView<*>?) {}
            }
            form.buttonInto(dnsttBox, "SEGARKAN DETEKSI DNS") {
                detectedDns = DnsDetect.detect(this)
                pickerOptions = detectedDns + DnsDetect.presets()
                resolverSpinner.adapter = ArrayAdapter(
                    this, android.R.layout.simple_spinner_dropdown_item, pickerLabels()
                )
                val idx = DnsDetect.matchIndex(pickerOptions, resolversField.text.toString())
                resolverSpinner.setSelection(if (idx >= 0) idx else pickerOptions.size)
                toast("Deteksi DNS disegarkan: ${detectedDns.size} DNS terdeteksi")
            }
            dnsttTransport = form.spinnerInto(
                dnsttBox, "Transport DNS", DNSTT_TRANSPORTS,
                DNSTT_TRANSPORTS.indexOf(p.dnsttTransport).coerceAtLeast(0)
            )
            dnsttQtype = form.spinnerInto(
                dnsttBox, "QType", DNSTT_QTYPES,
                DNSTT_QTYPES.indexOf(p.dnsttQtype.uppercase()).coerceAtLeast(0)
            )
            dnsttPubKey = form.fieldInto(dnsttBox, "PubKey server (opsional, 64 hex — kosong = keyless)", p.dnsttPubKey)
            fun refreshDnsttVisibility() {
                val net = VLESS_NETWORKS.getOrElse(networkSpinner.selectedItemPosition) { "ws" }
                dnsttBox.visibility = if (net == "dnstt") View.VISIBLE else View.GONE
            }
            networkSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                    refreshDnsttVisibility()
                }

                override fun onNothingSelected(parent: AdapterView<*>?) {}
            }
            refreshDnsttVisibility()
        } else {
            form.fixedValue("Network", "ws (WebSocket)")
        }
        val host = form.field("Host (header WS)", p.host)
        val path = form.field("Path", p.path)

        form.section("Keamanan")
        val tls = form.check("TLS aktif", p.security == "tls")
        val sni = form.field("SNI (kosong = alamat)", p.sni)
        val alpn = form.field("ALPN (kosong = http/1.1)", p.alpn)

        form.section("Mux")
        val mux = form.check("Mux (VLESS/VMess/Trojan — satu koneksi bersama untuk semua flow)", p.mux)

        form.saveButton("SIMPAN") {
            val portNum = port.text.toString().trim().toIntOrNull()
            if (portNum == null || portNum !in 1..65535) {
                toast("Port tidak valid")
                return@saveButton
            }
            val cred = credential.text.toString().trim()
            if (p.protocol == "vless" || p.protocol == "vmess") {
                if (!isValidUuid(cred)) {
                    toast("UUID tidak valid")
                    return@saveButton
                }
            } else if (cred.isEmpty()) {
                toast("Password tidak boleh kosong")
                return@saveButton
            }
            val addr = address.text.toString().trim()
            if (addr.isEmpty()) {
                toast("Alamat tidak boleh kosong")
                return@saveButton
            }
            p.name = name.text.toString().trim()
            p.address = addr
            p.port = portNum
            p.credential = cred

            val net = if (p.protocol == "vless" && networkSpinner != null) {
                VLESS_NETWORKS.getOrElse(networkSpinner.selectedItemPosition) { "ws" }
            } else {
                "ws"
            }
            p.network = net
            if (net == "dnstt") {
                p.dnsttDomain = dnsttDomain?.text.toString().trim()
                p.dnsttResolvers = dnsttResolvers?.text.toString().trim().ifEmpty { "8.8.8.8:53" }
                p.dnsttTransport = DNSTT_TRANSPORTS.getOrElse(dnsttTransport?.selectedItemPosition ?: 0) { "udp" }
                p.dnsttQtype = DNSTT_QTYPES.getOrElse(dnsttQtype?.selectedItemPosition ?: 0) { "TXT" }
                p.dnsttPubKey = dnsttPubKey?.text.toString().trim()
            }
            if (p.protocol == "vmess") {
                p.alterId = alterId?.text.toString().trim().toIntOrNull() ?: 0
                p.vmessSecurity = VMESS_SECURITIES.getOrElse(vmessSecurity?.selectedItemPosition ?: 0) { "auto" }
            }
            if (p.protocol == "vless") {
                p.flow = flow?.text.toString().trim()
            }
            p.host = host.text.toString().trim()
            p.path = path.text.toString().trim().ifEmpty { "/" }
            // DNSTT carries no TLS layer of its own here (Deem configs use
            // security "none"); the WS TLS toggle only applies to ws.
            p.security = if (net == "dnstt") "none" else if (tls.isChecked) "tls" else "none"
            p.sni = sni.text.toString().trim()
            p.alpn = alpn.text.toString().trim()
            p.mux = mux.isChecked
            saveAndFinish("Profil tersimpan: ${p.displayName()}")
        }
        setContentView(form.rootView())
    }

    // ------------------------------------------------------------------
    // Cloudflare LB form (Pengaturan Utama)
    // ------------------------------------------------------------------

    private fun buildLbForm() {
        val p = profile
        val form = Form(this, "Pengaturan Utama — Cloudflare LB")

        val name = form.field("Keterangan (nama)", p.name)
        val protocol = form.spinner(
            "Protokol",
            LB_PROTOCOL_LABELS,
            LB_PROTOCOLS.indexOf(p.lbProtocol).coerceAtLeast(0)
        )
        val listUrl = form.field("URL daftar server (server.txt)", p.listUrl, maxLines = 2)
        // Manual refresh of the server list: the list is downloaded once
        // (first connect) and then ONLY here, on demand — connecting never
        // downloads it (see ServerList.fetchList). The result is saved to
        // the same local cache the VPN service reads.
        form.saveButton("UPDATE SERVER (unduh & simpan daftar terbaru)") {
            val url = listUrl.text.toString().trim().ifBlank { ServerList.DEFAULT_LIST_URL }
            toast("Mengunduh daftar server…")
            Thread {
                try {
                    val servers = ServerList.fetchRemote(url)
                    ServerList.saveCache(this, url, servers)
                    D2Log.add("LB: daftar server diperbarui manual — ${servers.size} server tersimpan")
                    runOnUiThread { toast("Daftar server diperbarui: ${servers.size} server tersimpan") }
                } catch (t: Throwable) {
                    runOnUiThread { toast("Gagal update server: ${t.message}") }
                }
            }.start()
        }
        val credential = form.field("UUID / Password (dipakai semua server di daftar)", p.credential)
        val dial = form.field("Alamat dial / bug (kosong = server dari daftar)", p.dialOverride)
        val sni = form.field("SNI (kosong = host server dari daftar)", p.sniOverride)
        val host = form.field("Host header WS (kosong = server dari daftar, bergantian)", p.hostOverride)
        val port = form.field("Port", p.port.toString(), number = true)
        val path = form.field("Path", p.path)

        form.section("Mode Server")
        val lbOn = form.check("Load balancing aktif (otomatis pindah server kalau mati)", p.lbEnabled)
        val manualInitial = listOf(p.lbManualHost.ifBlank { "(memuat daftar server…)" })
        val manual = form.spinner("Server manual (dipakai kalau LB mati)", manualInitial, 0)
        fun refreshManualEnabled() { manual.isEnabled = !lbOn.isChecked }
        lbOn.setOnCheckedChangeListener { _, _ -> refreshManualEnabled() }
        refreshManualEnabled()
        // Fill the manual-server spinner from the (cached/fetched) list.
        Thread {
            try {
                val url = p.listUrl.ifBlank { ServerList.DEFAULT_LIST_URL }
                val hosts = ServerList.fetchList(this, url).servers.map { it.host }
                if (hosts.isNotEmpty()) {
                    runOnUiThread {
                        manual.adapter = ArrayAdapter(
                            this, android.R.layout.simple_spinner_dropdown_item, hosts
                        )
                        val sel = hosts.indexOf(p.lbManualHost).coerceAtLeast(0)
                        manual.setSelection(sel)
                    }
                }
            } catch (t: Throwable) { /* keep the placeholder entry */ }
        }.start()

        form.section("Mux")
        val mux = form.check("Mux (VLESS/VMess/Trojan — satu koneksi bersama untuk semua flow)", p.mux)
        fun refreshMuxEnabled() {
            // Mux is supported for every LB protocol, Trojan included
            // (Trojan mux rides a v1.mux.cool request target).
            mux.isEnabled = true
        }
        protocol.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                refreshMuxEnabled()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
        refreshMuxEnabled()

        form.saveButton("SIMPAN PENGATURAN UTAMA") {
            val url = listUrl.text.toString().trim()
            if (url.isEmpty()) {
                toast("URL daftar server tidak boleh kosong")
                return@saveButton
            }
            val proto = LB_PROTOCOLS.getOrElse(protocol.selectedItemPosition) { "vless" }
            val cred = credential.text.toString().trim()
            if (cred.isEmpty()) {
                toast("UUID/password tidak boleh kosong")
                return@saveButton
            }
            if (proto != "trojan" && !isValidUuid(cred)) {
                toast("UUID tidak valid")
                return@saveButton
            }
            val portNum = port.text.toString().trim().toIntOrNull()
            if (portNum == null || portNum !in 1..65535) {
                toast("Port tidak valid")
                return@saveButton
            }
            p.name = name.text.toString().trim()
            p.lbProtocol = proto
            p.listUrl = url
            p.credential = cred
            p.dialOverride = dial.text.toString().trim()
            p.sniOverride = sni.text.toString().trim()
            p.hostOverride = host.text.toString().trim()
            p.port = portNum
            p.lbEnabled = lbOn.isChecked
            if (!lbOn.isChecked) {
                val picked = manual.selectedItem?.toString().orEmpty()
                if (picked.isNotBlank() && !picked.startsWith("(")) p.lbManualHost = picked
            }
            p.path = path.text.toString().trim().ifEmpty { "/" }
            p.network = "ws"
            p.security = "tls"
            p.mux = mux.isChecked
            saveAndFinish("Pengaturan Utama tersimpan: ${p.displayName()} (proto=$proto, dial=${p.dialOverride.ifEmpty { "-" }})")
        }
        setContentView(form.rootView())
    }

    // ------------------------------------------------------------------

    private fun isValidUuid(s: String): Boolean =
        try {
            VlessClient.uuidToBytes(s)
            true
        } catch (t: Throwable) {
            false
        }

    private fun saveAndFinish(logLine: String) {
        val profiles = D2VpnService.loadProfiles(this)
        if (index !in profiles.indices) {
            toast("Profil tidak ditemukan lagi")
            finish()
            return
        }
        // The form edited fields directly; the stored rawLink no longer
        // describes this profile, so drop it (dialers never read rawLink).
        profile.rawLink = ""
        profiles[index] = profile
        D2VpnService.saveProfiles(this, profiles)
        D2Log.add(logLine)
        toast("Tersimpan")
        finish()
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }

    /** Tiny programmatic form builder (labels above fields, v2rayNG-style). */
    private class Form(activity: Activity, title: String) {
        private val column = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 32, 40, 32)
        }
        private val scroll = ScrollView(activity).apply { addView(column) }

        init {
            column.addView(TextView(activity).apply {
                text = title
                textSize = 20f
                setTypeface(typeface, Typeface.BOLD)
                setPadding(0, 0, 0, 16)
            })
        }

        fun rootView(): View = scroll

        fun section(label: String) = sectionInto(column, label)

        fun sectionInto(parent: LinearLayout, label: String) {
            parent.addView(TextView(column.context).apply {
                text = label
                textSize = 15f
                setTypeface(typeface, Typeface.BOLD)
                setPadding(0, 28, 0, 4)
            })
        }

        /** An empty vertical container appended to the form (for toggleable sections). */
        fun group(): LinearLayout {
            val box = LinearLayout(column.context).apply {
                orientation = LinearLayout.VERTICAL
            }
            column.addView(
                box,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
            return box
        }

        fun field(label: String, initial: String, number: Boolean = false, maxLines: Int = 1): EditText =
            fieldInto(column, label, initial, number, maxLines)

        fun fieldInto(parent: LinearLayout, label: String, initial: String, number: Boolean = false, maxLines: Int = 1): EditText {
            parent.addView(TextView(column.context).apply {
                text = label
                textSize = 12f
                setPadding(0, 14, 0, 0)
            })
            val edit = EditText(column.context).apply {
                setText(initial)
                this.maxLines = maxLines
                if (number) inputType = InputType.TYPE_CLASS_NUMBER
            }
            parent.addView(
                edit,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
            return edit
        }

        fun fixedValue(label: String, value: String) {
            column.addView(TextView(column.context).apply {
                text = label
                textSize = 12f
                setPadding(0, 14, 0, 0)
            })
            column.addView(TextView(column.context).apply {
                text = value
                textSize = 16f
            })
        }

        fun spinner(label: String, items: List<String>, selected: Int): Spinner =
            spinnerInto(column, label, items, selected)

        fun spinnerInto(parent: LinearLayout, label: String, items: List<String>, selected: Int): Spinner {
            parent.addView(TextView(column.context).apply {
                text = label
                textSize = 12f
                setPadding(0, 14, 0, 0)
            })
            val spinner = Spinner(column.context).apply {
                adapter = ArrayAdapter(
                    column.context,
                    android.R.layout.simple_spinner_dropdown_item,
                    items
                )
                setSelection(selected)
            }
            parent.addView(
                spinner,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
            return spinner
        }

        fun check(label: String, checked: Boolean): CheckBox {
            val box = CheckBox(column.context).apply {
                text = label
                isChecked = checked
            }
            column.addView(
                box,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
            return box
        }

        fun noteInto(parent: LinearLayout, text: String) {
            parent.addView(TextView(column.context).apply {
                this.text = text
                textSize = 12f
                setPadding(0, 6, 0, 0)
            })
        }

        fun buttonInto(parent: LinearLayout, label: String, onClick: () -> Unit) {
            val button = Button(column.context).apply {
                text = label
                setOnClickListener { onClick() }
            }
            val params = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = 12 }
            parent.addView(button, params)
        }

        fun saveButton(label: String, onClick: () -> Unit) {
            val button = Button(column.context).apply {
                text = label
                setOnClickListener { onClick() }
            }
            val params = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = 32 }
            column.addView(button, params)
        }
    }

    companion object {
        const val EXTRA_INDEX = "index"
        private val VMESS_SECURITIES = listOf("auto", "aes-128-gcm", "chacha20-poly1305")
        private val VLESS_NETWORKS = listOf("ws", "dnstt")
        private val DNSTT_TRANSPORTS = listOf("udp", "tcp", "tls", "http")
        private val DNSTT_QTYPES = DnsttQTypes.NAMES
        private const val CUSTOM_LABEL = "Custom (isi manual di bawah)"
        private val LB_PROTOCOLS = listOf("vless", "vmess", "trojan")
        private val LB_PROTOCOL_LABELS = listOf("VLESS", "VMess", "Trojan")
    }
}
