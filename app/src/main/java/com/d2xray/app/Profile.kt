package com.d2xray.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** One proxy server profile (VLESS / VMess / Trojan / Cloudflare LB). */
data class Profile(
    var name: String = "",
    var protocol: String = "vless", // vless | vmess | trojan | cflb
    var address: String = "",
    var port: Int = 443,
    var credential: String = "", // uuid for vless/vmess, password for trojan
    var alterId: Int = 0, // vmess only
    var vmessSecurity: String = "auto", // vmess only
    var flow: String = "", // vless only
    var network: String = "ws", // ws | httpupgrade | xhttp | grpc | tcp
    var security: String = "tls", // tls | none | reality
    var sni: String = "",
    var host: String = "", // Host header / authority for ws, httpupgrade, xhttp
    var path: String = "/", // path for ws/httpupgrade/xhttp, serviceName for grpc
    var alpn: String = "", // comma separated, empty = transport default
    var fingerprint: String = "chrome",
    var realityPublicKey: String = "",
    var realityShortId: String = "",
    var realitySpiderX: String = "",
    var xhttpMode: String = "stream-one",
    var mux: Boolean = false, // vless only: route flows over one shared MuxClient connection
    var listUrl: String = "", // cflb only: URL of the plain-text server list
    var lbProtocol: String = "vless", // cflb only: inner protocol — vless | vmess | trojan
    var dialOverride: String = "", // cflb only ("URL server"): dial this host[:port] instead of the list entry's host; blank = dial the entry itself
    var sniOverride: String = "", // cflb only: TLS SNI for all hosts; blank = the dialed address's host
    var hostOverride: String = "", // cflb only: WS Host header for all hosts; blank = the current list entry's host
    var lbEnabled: Boolean = true, // cflb only: true = load balancing (auto-switch); false = manual mode, always dial lbManualHost
    var lbManualHost: String = "", // cflb only: pinned server host used when lbEnabled == false; blank = first list entry
    var dnsttDomain: String = "", // network == "dnstt" (vless): tunnel NS domain; blank = profile address
    var dnsttResolvers: String = "8.8.8.8:53", // dnstt: resolver endpoint(s) the DNS queries are sent to (first entry used)
    var dnsttTransport: String = "udp", // dnstt: udp | tcp | tls | http — how queries reach the resolver
    var dnsttQtype: String = "TXT", // dnstt: any of the 40 fork QTypes (see DnsttQTypes; name string)
    var dnsttPubKey: String = "", // dnstt: server Noise pubkey, 64 hex chars; blank = keyless mode
    var sshUser: String = "dd", // sshstunnel only: SSH username (credential = password)
    var engine: String = "kotlin", // RETIRED (v0.4.6 removed the Mihomo binary): kept only so old profile JSON still parses
    var mihomoConfig: String = "", // RETIRED with the Mihomo engine; unused, kept for JSON compat
    var rawLink: String = ""
) {
    fun displayName(): String =
        if (name.isNotBlank()) name else "$protocol://$address:$port"

    /** True for the Cloudflare Load Balance pseudo-profile (protocol "cflb"). */
    fun isCloudflareLb(): Boolean = protocol == "cflb"

    fun toJson(): JSONObject {
        val o = JSONObject()
        o.put("name", name)
        o.put("protocol", protocol)
        o.put("address", address)
        o.put("port", port)
        o.put("credential", credential)
        o.put("alterId", alterId)
        o.put("vmessSecurity", vmessSecurity)
        o.put("flow", flow)
        o.put("network", network)
        o.put("security", security)
        o.put("sni", sni)
        o.put("host", host)
        o.put("path", path)
        o.put("alpn", alpn)
        o.put("fingerprint", fingerprint)
        o.put("realityPublicKey", realityPublicKey)
        o.put("realityShortId", realityShortId)
        o.put("realitySpiderX", realitySpiderX)
        o.put("xhttpMode", xhttpMode)
        o.put("mux", mux)
        o.put("listUrl", listUrl)
        o.put("lbProtocol", lbProtocol)
        o.put("dialOverride", dialOverride)
        o.put("sniOverride", sniOverride)
        o.put("hostOverride", hostOverride)
        o.put("lbEnabled", lbEnabled)
        o.put("lbManualHost", lbManualHost)
        o.put("dnsttDomain", dnsttDomain)
        o.put("dnsttResolvers", dnsttResolvers)
        o.put("dnsttTransport", dnsttTransport)
        o.put("dnsttQtype", dnsttQtype)
        o.put("dnsttPubKey", dnsttPubKey)
        o.put("sshUser", sshUser)
        o.put("engine", engine)
        o.put("mihomoConfig", mihomoConfig)
        o.put("rawLink", rawLink)
        return o
    }

    companion object {
        fun fromJson(o: JSONObject): Profile = Profile(
            name = o.optString("name"),
            protocol = o.optString("protocol", "vless"),
            address = o.optString("address"),
            port = o.optInt("port", 443),
            credential = o.optString("credential"),
            alterId = o.optInt("alterId", 0),
            vmessSecurity = o.optString("vmessSecurity", "auto"),
            flow = o.optString("flow"),
            network = o.optString("network", "ws"),
            security = o.optString("security", "tls"),
            sni = o.optString("sni"),
            host = o.optString("host"),
            path = o.optString("path", "/"),
            alpn = o.optString("alpn"),
            fingerprint = o.optString("fingerprint", "chrome"),
            realityPublicKey = o.optString("realityPublicKey"),
            realityShortId = o.optString("realityShortId"),
            realitySpiderX = o.optString("realitySpiderX"),
            xhttpMode = o.optString("xhttpMode", "stream-one"),
            mux = o.optBoolean("mux", false),
            listUrl = o.optString("listUrl"),
            lbProtocol = o.optString("lbProtocol", "vless"),
            dialOverride = o.optString("dialOverride"),
            sniOverride = o.optString("sniOverride"),
            hostOverride = o.optString("hostOverride"),
            lbEnabled = o.optBoolean("lbEnabled", true),
            lbManualHost = o.optString("lbManualHost"),
            dnsttDomain = o.optString("dnsttDomain"),
            dnsttResolvers = o.optString("dnsttResolvers", "8.8.8.8:53"),
            dnsttTransport = o.optString("dnsttTransport", "udp"),
            dnsttQtype = o.optString("dnsttQtype", "TXT"),
            dnsttPubKey = o.optString("dnsttPubKey"),
            sshUser = o.optString("sshUser", "dd"),
            engine = o.optString("engine", "kotlin"),
            mihomoConfig = o.optString("mihomoConfig"),
            rawLink = o.optString("rawLink")
        )
    }
}

object ProfileStore {
    private const val FILE_NAME = "profiles.json"

    fun load(context: Context): MutableList<Profile> {
        val file = File(context.filesDir, FILE_NAME)
        if (!file.exists()) return mutableListOf()
        return try {
            val arr = JSONArray(file.readText())
            val list = mutableListOf<Profile>()
            for (i in 0 until arr.length()) {
                list.add(Profile.fromJson(arr.getJSONObject(i)))
            }
            list
        } catch (t: Throwable) {
            mutableListOf()
        }
    }

    fun save(context: Context, profiles: List<Profile>) {
        val arr = JSONArray()
        profiles.forEach { arr.put(it.toJson()) }
        File(context.filesDir, FILE_NAME).writeText(arr.toString())
    }
}
