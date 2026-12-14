package com.d2xray.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * Operator/public DNS detection + resolver-endpoint helpers for the DNSTT
 * profile editor (v0.4.33).
 *
 * Two layers:
 *  - PURE LOGIC (no Android calls at runtime, unit-tested in the JVM
 *    harness): entry building/dedup/labelling, endpoint format + parse
 *    (IPv4, IPv6 bracketed/bare, scoped link-local), preset list,
 *    current-value matching and pick application.
 *  - ANDROID ADAPTER ([detect]): a thin ConnectivityManager walk that
 *    feeds raw per-network DNS server lists into the pure layer.
 *
 * Detection walks ALL networks (not just the default) and SKIPS any
 * network whose capabilities include TRANSPORT_VPN — when d2xray itself
 * is connected, the "active network" is our own tunnel, and its DNS is
 * the tunnel's, not the operator's.
 */
object DnsDetect {

    /** One raw network's DNS servers, as reported by the adapter. */
    data class RawNetworkDns(
        val transportKey: String,   // "cellular" | "wifi" | "ethernet" | "other"
        val sourceLabel: String,    // "Operator (Seluler)" | "WiFi" | ...
        val interfaceName: String,
        val dnsServers: List<String>, // host strings; IPv6 may carry a %scope suffix
    )

    /** One selectable DNS choice. [endpoint] is the value stored in the profile. */
    data class DnsEntry(
        val label: String,       // "Operator (Seluler) — 112.215.198.248"
        val address: String,     // host as detected (may include %scope)
        val endpoint: String,    // resolver endpoint, e.g. "1.2.3.4:53" / "[2001:db8::1]:53"
        val sourceLabel: String, // network label, "" for presets
        val isIpv6: Boolean,
    )

    const val DEFAULT_PORT = 53

    // ------------------------------------------------------------------
    // Endpoint format / parse (shared with DnsttClient.parseHostPort)
    // ------------------------------------------------------------------

    fun isIpv6Host(host: String): Boolean = host.count { it == ':' } >= 2 || host.contains('%') && host.contains(':')

    /** Format host+port as a resolver endpoint: IPv6 hosts get brackets. */
    fun endpointFor(host: String, port: Int = DEFAULT_PORT): String {
        val h = host.trim()
        return if (h.startsWith("[") && h.endsWith("]")) "$h:$port"
        else if (isIpv6Host(h)) "[$h]:$port"
        else "$h:$port"
    }

    /**
     * Parse a resolver endpoint into host/port. Handles:
     *  - "8.8.8.8:53", "8.8.8.8" (default port)
     *  - "[2001:db8::1]:53", "[2001:db8::1]" (default port)
     *  - "2001:db8::1" bare IPv6 (whole string is the host, default port —
     *    a trailing ":NNNN" on a bare IPv6 literal is part of the address,
     *    never a port)
     *  - "fe80::1%wlan0", "[fe80::1%wlan0]:53" (scoped link-local)
     *  - "host:abc" (non-numeric port -> default port, host kept whole)
     */
    fun parseEndpoint(endpoint: String, defaultPort: Int = DEFAULT_PORT): Pair<String, Int> {
        val e = endpoint.trim()
        if (e.startsWith("[")) {
            val close = e.indexOf(']')
            if (close > 0) {
                val host = e.substring(1, close)
                val rest = e.substring(close + 1)
                val port = if (rest.startsWith(":")) {
                    rest.substring(1).toIntOrNull() ?: defaultPort
                } else {
                    defaultPort
                }
                return host to port
            }
        }
        val firstColon = e.indexOf(':')
        if (firstColon < 0) return e to defaultPort
        if (firstColon != e.lastIndexOf(':')) {
            // More than one colon and no brackets: a bare IPv6 literal.
            return e to defaultPort
        }
        val host = e.substring(0, firstColon)
        val port = e.substring(firstColon + 1).toIntOrNull() ?: defaultPort
        return host to port
    }

    /** Canonical "host:port" (bracketed for IPv6) form of any endpoint string. */
    fun normalizeEndpoint(raw: String, defaultPort: Int = DEFAULT_PORT): String {
        val e = raw.trim()
        if (e.isEmpty() || e.contains("://")) return e // DoH URLs pass through untouched
        val (host, port) = parseEndpoint(e, defaultPort)
        return endpointFor(host, port)
    }

    /**
     * Resolver token meaning "the operator DNS detected at connect
     * time" (v0.4.37). The built-in own-server preset stores this
     * instead of a fixed IP: direct UDP 53 to arbitrary IPs is
     * carrier-blocked, so queries must go to the operator's own
     * resolver and recurse through the NS delegation. Expanded by
     * [expandResolvers] in the dialer; the profile editor shows it
     * as Custom and leaves the text untouched.
     */
    const val OPERATOR_TOKEN = "operator"

    /**
     * Expand a profile resolver string into endpoint candidates:
     * the [OPERATOR_TOKEN] entry is replaced in place by the
     * detected operator endpoints (cellular first, as [detect]
     * orders them); other entries pass through verbatim. When
     * detection found nothing the token contributes no candidate
     * (the dialer's public fallbacks then take over).
     */
    fun expandResolvers(resolvers: String, detectedEndpoints: List<String>): List<String> {
        val out = ArrayList<String>()
        for (entry in resolvers.split(',', ' ', ';').map { it.trim() }.filter { it.isNotBlank() }) {
            if (entry.equals(OPERATOR_TOKEN, ignoreCase = true)) {
                out.addAll(detectedEndpoints)
            } else {
                out.add(entry)
            }
        }
        return out.distinct()
    }

    /** First resolver entry of a profile's resolver string (mirrors TunForwarder's split). */
    fun firstEndpoint(resolvers: String): String =
        resolvers.split(',', ' ', ';').firstOrNull { it.isNotBlank() }?.trim().orEmpty()

    /**
     * Apply a picked endpoint to a resolver string: replaces the FIRST
     * entry and keeps any remaining comma-separated entries intact.
     */
    fun applyPick(currentResolvers: String, pickedEndpoint: String): String {
        val picked = normalizeEndpoint(pickedEndpoint)
        val rest = currentResolvers.split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .drop(1)
        return if (rest.isEmpty()) picked else (listOf(picked) + rest).joinToString(", ")
    }

    // ------------------------------------------------------------------
    // Entry building / presets / matching
    // ------------------------------------------------------------------

    /**
     * Build the deduplicated picker list from raw per-network data.
     * Networks are ordered cellular -> wifi -> ethernet -> other (the
     * operator DNS is what users hunt for); every server of every network
     * is listed individually; duplicates (same normalized endpoint) keep
     * the first occurrence's label.
     */
    fun buildEntries(raw: List<RawNetworkDns>): List<DnsEntry> {
        val order = mapOf("cellular" to 0, "wifi" to 1, "ethernet" to 2)
        val sorted = raw.sortedBy { order[it.transportKey] ?: 3 }
        val seen = LinkedHashMap<String, DnsEntry>()
        for (net in sorted) {
            for (server in net.dnsServers) {
                val host = server.trim()
                if (host.isEmpty()) continue
                val endpoint = endpointFor(host)
                if (seen.containsKey(endpoint)) continue
                seen[endpoint] = DnsEntry(
                    label = "${net.sourceLabel} — $host",
                    address = host,
                    endpoint = endpoint,
                    sourceLabel = net.sourceLabel,
                    isIpv6 = isIpv6Host(host),
                )
            }
        }
        return seen.values.toList()
    }

    /** Well-known public resolvers, always offered alongside detected ones. */
    fun presets(): List<DnsEntry> = listOf(
        preset("Google", "8.8.8.8"),
        preset("Google", "8.8.4.4"),
        preset("Cloudflare", "1.1.1.1"),
        preset("Cloudflare", "1.0.0.1"),
        preset("Quad9", "9.9.9.9"),
    )

    private fun preset(name: String, host: String): DnsEntry = DnsEntry(
        label = "$name — $host",
        address = host,
        endpoint = endpointFor(host),
        sourceLabel = name,
        isIpv6 = false,
    )

    /**
     * Index of the option whose endpoint matches the profile's current
     * first resolver entry, or -1 (= Custom) when nothing matches.
     * Comparison is on normalized endpoints, so "8.8.8.8" in a profile
     * matches the "8.8.8.8:53" preset.
     */
    fun matchIndex(options: List<DnsEntry>, currentResolvers: String): Int {
        val current = firstEndpoint(currentResolvers)
        if (current.isEmpty() || current.contains("://")) return -1
        val normalized = normalizeEndpoint(current)
        return options.indexOfFirst { it.endpoint == normalized }
    }

    // ------------------------------------------------------------------
    // Android adapter: enumerate underlying networks' DNS servers
    // ------------------------------------------------------------------

    /**
     * Detect the DNS servers of every underlying network. VPN-transport
     * networks are excluded so a running d2xray tunnel never reports its
     * own DNS as "operator DNS". Returns an empty list when the framework
     * gives us nothing (the picker then shows presets + Custom only).
     */
    fun detect(context: Context): List<DnsEntry> {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return emptyList()
        val raws = ArrayList<RawNetworkDns>()
        try {
            for (network in cm.allNetworks) {
                val caps = try {
                    cm.getNetworkCapabilities(network)
                } catch (t: Throwable) {
                    null
                } ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                val lp = try {
                    cm.getLinkProperties(network)
                } catch (t: Throwable) {
                    null
                } ?: continue
                val servers = lp.dnsServers.mapNotNull { formatAddress(it) }
                if (servers.isEmpty()) continue
                val (key, label) = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular" to "Operator (Seluler)"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi" to "WiFi"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet" to "Ethernet"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> "other" to "Bluetooth"
                    else -> "other" to "Jaringan"
                }
                // Mark the default-route network: when the same resolver
                // IP appears on several networks (e.g. 8.8.8.8 handed out
                // by WiFi DHCP and by the carrier), the picker must show
                // which network actually carries traffic right now.
                val active = try { cm.activeNetwork == network } catch (t: Throwable) { false }
                raws += RawNetworkDns(key, if (active) "$label • aktif" else label, lp.interfaceName.orEmpty(), servers)
            }
        } catch (t: Throwable) {
            // Detection is best-effort: any framework surprise degrades to
            // whatever was collected (possibly presets-only in the UI).
        }
        return buildEntries(raws)
    }

    /**
     * Host string for a DNS server address. Link-local IPv6 servers need
     * their scope (interface) to be routable; Android usually embeds it
     * in the host address already — if not, append the interface name
     * resolved from the scope id.
     */
    private fun formatAddress(addr: InetAddress): String? {
        val host = addr.hostAddress?.trim().orEmpty()
        if (host.isEmpty()) return null
        if (addr is Inet6Address && addr.isLinkLocalAddress && !host.contains('%')) {
            val scope = addr.scopeId
            if (scope > 0) {
                val ifName = try {
                    NetworkInterface.getByIndex(scope)?.name
                } catch (t: Throwable) {
                    null
                }
                if (!ifName.isNullOrEmpty()) return "$host%$ifName"
            }
        }
        return host
    }
}
