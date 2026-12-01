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
        form.fixedValue("Network", "ws (WebSocket)")
        val host = form.field("Host (header WS)", p.host)
        val path = form.field("Path", p.path)

        form.section("Keamanan")
        val tls = form.check("TLS aktif", p.security == "tls")
        val sni = form.field("SNI (kosong = alamat)", p.sni)
        val alpn = form.field("ALPN (kosong = http/1.1)", p.alpn)

        form.section("Mux")
        val mux = form.check("Mux (VLESS/VMess — satu koneksi bersama untuk semua flow)", p.mux)
        if (p.protocol == "trojan") {
            mux.isChecked = false
            mux.isEnabled = false
        }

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
            p.network = "ws"
            if (p.protocol == "vmess") {
                p.alterId = alterId?.text.toString().trim().toIntOrNull() ?: 0
                p.vmessSecurity = VMESS_SECURITIES.getOrElse(vmessSecurity?.selectedItemPosition ?: 0) { "auto" }
            }
            if (p.protocol == "vless") {
                p.flow = flow?.text.toString().trim()
            }
            p.host = host.text.toString().trim()
            p.path = path.text.toString().trim().ifEmpty { "/" }
            p.security = if (tls.isChecked) "tls" else "none"
            p.sni = sni.text.toString().trim()
            p.alpn = alpn.text.toString().trim()
            p.mux = mux.isChecked && p.protocol != "trojan"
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
        val credential = form.field("UUID / Password (dipakai semua server di daftar)", p.credential)
        val dial = form.field("Alamat dial / bug (kosong = server dari daftar)", p.dialOverride)
        val sni = form.field("SNI (kosong = host yang di-dial)", p.sniOverride)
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
        val mux = form.check("Mux (VLESS/VMess — satu koneksi bersama untuk semua flow)", p.mux)
        fun refreshMuxEnabled() {
            val proto = LB_PROTOCOLS.getOrElse(protocol.selectedItemPosition) { "vless" }
            val ok = proto != "trojan"
            mux.isEnabled = ok
            if (!ok) mux.isChecked = false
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
            p.mux = mux.isChecked && proto != "trojan"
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

        fun section(label: String) {
            column.addView(TextView(column.context).apply {
                text = label
                textSize = 15f
                setTypeface(typeface, Typeface.BOLD)
                setPadding(0, 28, 0, 4)
            })
        }

        fun field(label: String, initial: String, number: Boolean = false, maxLines: Int = 1): EditText {
            column.addView(TextView(column.context).apply {
                text = label
                textSize = 12f
                setPadding(0, 14, 0, 0)
            })
            val edit = EditText(column.context).apply {
                setText(initial)
                this.maxLines = maxLines
                if (number) inputType = InputType.TYPE_CLASS_NUMBER
            }
            column.addView(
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

        fun spinner(label: String, items: List<String>, selected: Int): Spinner {
            column.addView(TextView(column.context).apply {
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
            column.addView(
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
        private val LB_PROTOCOLS = listOf("vless", "vmess", "trojan")
        private val LB_PROTOCOL_LABELS = listOf("VLESS", "VMess", "Trojan")
    }
}
