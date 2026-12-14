package com.d2xray.app

import org.json.JSONObject
import java.net.URLDecoder
import java.util.Base64

/** Parses vless://, vmess:// and trojan:// share links and subscription bodies. */
object LinkParser {

    fun parseLink(raw: String): Profile? {
        val link = raw.trim()
        return try {
            when {
                link.startsWith("vless://") -> parseVlessOrTrojan(link, "vless")
                link.startsWith("trojan://") -> parseVlessOrTrojan(link, "trojan")
                link.startsWith("vmess://") -> parseVmess(link)
                else -> null
            }
        } catch (t: Throwable) {
            null
        }
    }

    /** A subscription body is either base64 of newline-separated links or plain links. */
    fun parseSubscriptionBody(body: String): List<Profile> {
        val text = decodeBase64IfNeeded(body)
        return text.lines().mapNotNull { parseLink(it) }
    }

    private fun decodeBase64IfNeeded(body: String): String {
        val trimmed = body.trim()
        if (trimmed.contains("://")) return trimmed
        return try {
            val decoded = String(base64Decode(trimmed), Charsets.UTF_8)
            if (decoded.contains("://")) decoded else trimmed
        } catch (t: Throwable) {
            trimmed
        }
    }

    private fun base64Decode(text: String): ByteArray {
        val cleaned = text.replace("\n", "").replace("\r", "").replace(" ", "").trim()
        val padded = cleaned + "=".repeat((4 - cleaned.length % 4) % 4)
        return try {
            Base64.getUrlDecoder().decode(padded)
        } catch (e: Exception) {
            Base64.getDecoder().decode(padded)
        }
    }

    private fun urlDecode(s: String): String =
        try {
            URLDecoder.decode(s, "UTF-8")
        } catch (t: Throwable) {
            s
        }

    private fun parseQuery(query: String): Map<String, String> {
        if (query.isBlank()) return emptyMap()
        val map = mutableMapOf<String, String>()
        for (pair in query.split("&")) {
            if (pair.isBlank()) continue
            val idx = pair.indexOf('=')
            if (idx < 0) {
                map[urlDecode(pair)] = ""
            } else {
                map[urlDecode(pair.substring(0, idx))] = urlDecode(pair.substring(idx + 1))
            }
        }
        return map
    }

    private fun normalizeNetwork(type: String?): String = when (type?.lowercase()) {
        "ws", "websocket" -> "ws"
        "dnstt" -> "dnstt"
        "httpupgrade" -> "httpupgrade"
        "xhttp", "splithttp" -> "xhttp"
        "grpc" -> "grpc"
        "tcp", "raw" -> "tcp"
        // Legacy HTTP/2 transport links: the servers in this ecosystem speak
        // XHTTP, so treat h2 links as xhttp (auto mode).
        "h2", "http" -> "xhttp"
        else -> "ws"
    }

    private fun parseVlessOrTrojan(link: String, protocol: String): Profile? {
        val noScheme = link.substringAfter("://")
        val name = urlDecode(noScheme.substringAfter("#", ""))
        val main = noScheme.substringBefore("#")
        val queryPart = main.substringAfter("?", "")
        val authority = main.substringBefore("?").substringBefore("/")
        if (!authority.contains("@")) return null
        val credential = urlDecode(authority.substringBeforeLast("@"))
        val hostPort = authority.substringAfterLast("@")
        val host: String
        val port: Int
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close < 0) return null
            host = hostPort.substring(1, close)
            port = hostPort.substringAfter("]:", "").toIntOrNull() ?: 443
        } else {
            host = hostPort.substringBeforeLast(":")
            port = hostPort.substringAfterLast(":", "").toIntOrNull() ?: 443
        }
        if (host.isBlank() || credential.isBlank()) return null

        val q = parseQuery(queryPart)
        val security = q["security"] ?: if (protocol == "trojan") "tls" else "none"
        val network = normalizeNetwork(q["type"])
        val path = if (network == "grpc") {
            (q["serviceName"] ?: q["path"] ?: "").removePrefix("/")
        } else {
            q["path"] ?: "/"
        }
        // DNSTT (type=dnstt, v2rayNG-style): the link address IS the NS
        // domain; dnsttSettings travel as extra query params when present.
        // Anything missing keeps the profile defaults (resolvers
        // 8.8.8.8:53, transport udp, qtype TXT, keyless).
        val isDnstt = network == "dnstt"
        val dnsttTransportParam = (q["transport"] ?: "").lowercase()
        return Profile(
            name = name,
            protocol = protocol,
            address = host,
            port = port,
            credential = credential,
            flow = q["flow"] ?: "",
            network = network,
            security = security.lowercase(),
            sni = q["sni"] ?: q["peer"] ?: "",
            host = q["host"] ?: "",
            path = path,
            alpn = q["alpn"] ?: "",
            fingerprint = q["fp"] ?: "chrome",
            realityPublicKey = q["pbk"] ?: "",
            realityShortId = q["sid"] ?: "",
            realitySpiderX = q["spx"] ?: "",
            xhttpMode = q["mode"] ?: "stream-one",
            dnsttDomain = if (isDnstt) (q["domain"] ?: q["dnsttDomain"] ?: host) else "",
            dnsttResolvers = if (isDnstt) {
                q["resolvers"] ?: q["resolver"] ?: q["endpoint"] ?: q["dns"] ?: "8.8.8.8:53"
            } else {
                "8.8.8.8:53"
            },
            dnsttTransport = if (isDnstt && dnsttTransportParam in listOf("udp", "tcp", "tls", "http")) {
                dnsttTransportParam
            } else {
                "udp"
            },
            dnsttQtype = if (isDnstt) {
                (q["qtype"] ?: q["qType"] ?: "TXT").uppercase()
                    .let { if (DnsttQTypes.info(it) != null) it else "TXT" }
            } else {
                "TXT"
            },
            dnsttPubKey = if (isDnstt) (q["pubkey"] ?: q["pubKey"] ?: "") else "",
            rawLink = link
        )
    }

    private fun parseVmess(link: String): Profile? {
        val decoded = String(base64Decode(link.removePrefix("vmess://")), Charsets.UTF_8)
        val o = JSONObject(decoded)
        val address = o.optString("add")
        val credential = o.optString("id")
        if (address.isBlank() || credential.isBlank()) return null
        val network = normalizeNetwork(o.optString("net", "ws"))
        val tls = o.optString("tls")
        val security = when {
            tls.equals("tls", ignoreCase = true) -> "tls"
            tls.equals("reality", ignoreCase = true) -> "reality"
            else -> "none"
        }
        val path = if (network == "grpc") {
            o.optString("path").removePrefix("/")
        } else {
            o.optString("path", "/").ifBlank { "/" }
        }
        return Profile(
            name = o.optString("ps"),
            protocol = "vmess",
            address = address,
            port = o.optString("port").toIntOrNull() ?: 443,
            credential = credential,
            alterId = o.optString("aid").toIntOrNull() ?: 0,
            vmessSecurity = o.optString("scy", "auto").ifBlank { "auto" },
            network = network,
            security = security,
            sni = o.optString("sni"),
            host = o.optString("host"),
            path = path,
            alpn = o.optString("alpn"),
            fingerprint = o.optString("fp", "chrome").ifBlank { "chrome" },
            rawLink = link
        )
    }
}
