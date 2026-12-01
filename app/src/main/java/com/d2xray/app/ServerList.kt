package com.d2xray.app

import android.content.Context
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/** One entry of a Cloudflare-LB server list. [port] 0 = use the profile's port. */
data class LbServer(val host: String, val port: Int = 0) {
    /** Canonical "host" / "host:port" line, as stored in the cache. */
    fun toLine(): String = if (port > 0) "$host:$port" else host
}

/**
 * Fetches and parses the plain-text server list for Cloudflare Load Balance
 * profiles: one entry per line, "host" or "host:port", blank lines and
 * lines starting with '#' are skipped, duplicates removed (order kept).
 *
 * The last successfully fetched list is cached in SharedPreferences (keyed
 * by list URL); [fetchList] returns the cache when a fresh fetch fails and
 * throws only when both the fetch and the cache are empty.
 */
object ServerList {

    const val DEFAULT_LIST_URL =
        "https://raw.githubusercontent.com/Ddfathu/cfwv2ray-mod/refs/heads/main/server.txt"

    /** The user's Cloudflare Worker script accepts this UUID by default. */
    const val DEFAULT_UUID = "965ef141-21c6-4b93-bcbd-f22adfbcca85"

    private const val TIMEOUT_MS = 8_000
    private const val CACHE_KEY_PREFIX = "lb_serverlist_"

    /** Must match D2VpnService.PREFS (kept literal so this file has no Android-service dependency). */
    private const val PREFS_NAME = "d2xray"

    data class Result(val servers: List<LbServer>, val fromCache: Boolean)

    /** Parses list text into entries. Pure function (JVM-testable). */
    fun parse(text: String): List<LbServer> {
        val seen = LinkedHashSet<LbServer>()
        for (rawLine in text.lines()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val entry = parseLine(line) ?: continue
            seen.add(entry)
        }
        return seen.toList()
    }

    private fun parseLine(line: String): LbServer? {
        val colon = line.lastIndexOf(':')
        if (colon > 0) {
            val tail = line.substring(colon + 1)
            if (tail.isNotEmpty() && tail.all { it.isDigit() }) {
                val port = tail.toIntOrNull() ?: return null
                if (port !in 1..65535) return null
                val host = line.substring(0, colon).trim()
                return if (host.isEmpty()) null else LbServer(host, port)
            }
        }
        return LbServer(line)
    }

    /** Downloads the list at [url] and parses it. Throws on any failure. */
    fun fetchRemote(url: String): List<LbServer> {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = TIMEOUT_MS
            conn.readTimeout = TIMEOUT_MS
            conn.instanceFollowRedirects = true
            conn.requestMethod = "GET"
            conn.setRequestProperty("User-Agent", "d2xray/0.1")
            val code = conn.responseCode
            if (code !in 200..299) throw IOException("Server list HTTP $code for $url")
            val text = conn.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
            val servers = parse(text)
            if (servers.isEmpty()) throw IOException("Server list at $url parsed to zero entries")
            return servers
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Fresh fetch with cache fallback. [loadCache] / [saveCache] abstract the
     * storage so the fallback logic itself is JVM-testable; the Context
     * overload below wires them to SharedPreferences.
     */
    fun fetchList(
        url: String,
        loadCache: () -> List<LbServer>,
        saveCache: (List<LbServer>) -> Unit
    ): Result {
        try {
            val fresh = fetchRemote(url)
            try { saveCache(fresh) } catch (t: Throwable) { /* cache write is best-effort */ }
            return Result(fresh, fromCache = false)
        } catch (t: Throwable) {
            val cached = try { loadCache() } catch (ignored: Throwable) { emptyList() }
            if (cached.isNotEmpty()) return Result(cached, fromCache = true)
            throw IOException("Server list fetch failed and no cache for $url: ${t.message}", t)
        }
    }

    /** Context overload: cache lives in the app's SharedPreferences, keyed per URL. */
    fun fetchList(context: Context, url: String): Result {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val key = CACHE_KEY_PREFIX + cacheKeySuffix(url)
        return fetchList(
            url = url,
            loadCache = {
                val raw = prefs.getString(key, null)
                if (raw.isNullOrBlank()) emptyList() else parse(raw)
            },
            saveCache = { servers ->
                prefs.edit().putString(key, servers.joinToString("\n") { it.toLine() }).apply()
            }
        )
    }

    private fun cacheKeySuffix(url: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(url.toByteArray(Charsets.UTF_8))
        return digest.take(12).joinToString("") { "%02x".format(it) }
    }
}
