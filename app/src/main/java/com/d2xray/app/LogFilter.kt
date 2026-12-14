package com.d2xray.app

/**
 * v0.4.31 log anti-flood.
 *
 * The user's 2026-12-08 11:34–11:35 log: while the status sat at
 * "Menghubungkan…" and EVERY dial to the bug front (104.18.17.214)
 * timed out, the log still printed hundreds of near-identical lines —
 * "Dial GAGAL … Read timed out", "DNS via TCP (UDP gagal)", "DNS
 * gagal (N)" with N past 260 in ~90 s. The useful signal (nothing
 * works, the front is dead) drowned in repetition, and copying the
 * log meant copying a flood.
 *
 * This filter sits inside D2Log.add (the one sink every log call in
 * the app funnels through) and collapses repeats:
 *
 *  - A line's KEY is its template: digit runs are normalised away, so
 *    "DNS gagal (41)" and "DNS gagal (237)" share a key, as do all
 *    "TRACE#n <dst> seg#…" lines for one destination.
 *  - The FIRST occurrence of a key in a window is printed. Repeats
 *    inside the window are counted, not printed.
 *  - When the window closes, ONE summary line is emitted:
 *    "… (diulang Nx dalam 30 dtk terakhir)".
 *  - While the VPN has never connected in this session (or is
 *    reconnecting), connect-path failures (dial / DNS / UDP) are
 *    summarised together instead, at most once per window:
 *    "Masih menghubungkan: … Dial GAGAL xN, DNS gagal xN …".
 *
 * Success lines, state changes and mux rotation lines are unique
 * enough to pass through untouched (they only collapse if literally
 * repeated within the window). Pure Kotlin with an injectable clock
 * so the JVM harness can test the behaviour deterministically.
 */
class LogFilter(
    private val windowMs: Long = 30_000L,
    private val clock: () -> Long = { System.currentTimeMillis() }
) {
    private enum class Kind { DIAL, DNS_FAIL, DNS_TCP, UDP_FAIL, TRACE, OTHER }

    private class Entry(
        var windowStart: Long,
        var suppressed: Int = 0,
        var sample: String = ""
    )

    private val entries = LinkedHashMap<String, Entry>()
    private val kindOf = HashMap<String, Kind>()

    /** Aggregate connect-path suppression while not connected. */
    private var aggStart = -1L
    private val aggCounts = HashMap<Kind, Int>()
    private var aggFront: String? = null

    @Volatile
    var connected: Boolean = false
        private set

    private fun kind(line: String): Kind = when {
        line.startsWith("Dial GAGAL") -> Kind.DIAL
        line.startsWith("DNS gagal") -> Kind.DNS_FAIL
        line.startsWith("DNS via TCP") -> Kind.DNS_TCP
        line.contains("send failed") -> Kind.UDP_FAIL
        line.startsWith("TRACE") -> Kind.TRACE
        else -> Kind.OTHER
    }

    private fun isConnectKind(k: Kind): Boolean =
        k == Kind.DIAL || k == Kind.DNS_FAIL || k == Kind.DNS_TCP || k == Kind.UDP_FAIL

    /** Template key: digit runs collapse; TRACE keys per destination. */
    private fun keyOf(line: String, k: Kind): String {
        if (k == Kind.TRACE) {
            val dst = line.split(' ').getOrNull(1) ?: ""
            return "TRACE $dst"
        }
        val sb = StringBuilder(line.length)
        var inDigits = false
        for (ch in line) {
            if (ch.isDigit()) {
                if (!inDigits) {
                    sb.append('#')
                    inDigits = true
                }
            } else {
                sb.append(ch)
                inDigits = false
            }
        }
        return sb.toString()
    }

    /** The "via X:Y" front of a Dial GAGAL sample, for the summary. */
    private fun frontOf(sample: String): String? =
        sample.substringAfter(" via ", "").substringBefore(" — ").ifBlank { null }

    @Synchronized
    fun reset() {
        entries.clear()
        kindOf.clear()
        aggStart = -1L
        aggCounts.clear()
        aggFront = null
        connected = false
    }

    /**
     * Mark the session connected (or not). On the transition to
     * connected, any pending "Masih menghubungkan" aggregate is flushed
     * as one final summary so the counts are not lost.
     */
    @Synchronized
    fun setConnected(value: Boolean): List<String> {
        if (value == connected) return emptyList()
        connected = value
        return if (value) flushAggregateLocked(final = true) else emptyList()
    }

    private fun aggSummaryLocked(final: Boolean): String {
        val parts = mutableListOf<String>()
        aggCounts[Kind.DIAL]?.let { parts.add("Dial GAGAL x$it") }
        aggCounts[Kind.DNS_FAIL]?.let { parts.add("DNS gagal x$it") }
        aggCounts[Kind.DNS_TCP]?.let { parts.add("DNS via TCP x$it") }
        aggCounts[Kind.UDP_FAIL]?.let { parts.add("UDP send failed x$it") }
        val front = aggFront
        val head = if (final) "Selama menghubungkan" else "Masih menghubungkan"
        val frontNote = if (front != null) ": dial ke $front timeout/gagal terus" else ""
        return "$head$frontNote — ${parts.joinToString(", ")} (${windowMs / 1000} dtk terakhir)"
    }

    private fun flushAggregateLocked(final: Boolean): List<String> {
        if (aggCounts.isEmpty()) return emptyList()
        val line = aggSummaryLocked(final)
        aggCounts.clear()
        aggStart = -1L
        aggFront = null
        return listOf(line)
    }

    /**
     * Offer one raw log line; returns the lines that should actually be
     * stored (0, 1, or a flushed summary followed by the line itself).
     */
    @Synchronized
    fun offer(line: String): List<String> {
        val now = clock()
        val out = mutableListOf<String>()

        // Window rollover for the not-connected aggregate.
        if (aggStart >= 0 && now - aggStart >= windowMs) {
            out.addAll(flushAggregateLocked(final = false))
        }
        // Window rollover for per-key summaries.
        val iter = entries.entries.iterator()
        while (iter.hasNext()) {
            val (key, e) = iter.next()
            if (now - e.windowStart >= windowMs) {
                if (e.suppressed > 0 && !(!connected && isConnectKind(kindOf[key] ?: Kind.OTHER))) {
                    out.add("${e.sample} (diulang ${e.suppressed}x dalam ${windowMs / 1000} dtk terakhir)")
                }
                iter.remove()
                kindOf.remove(key)
            }
        }

        // DNSTT periodic stats are intentional low-frequency diagnostics
        // (one line / 10 s); collapsing them would hide exactly the
        // interval counters needed to read a carrier-path failure.
        if (line.startsWith("DNSTT stat")) {
            out.add(line)
            return out
        }
        val k = kind(line)
        val key = keyOf(line, k)
        val existing = entries[key]
        if (existing == null) {
            entries[key] = Entry(windowStart = now, sample = line)
            kindOf[key] = k
            if (entries.size > 200) {
                // Bound memory: drop the oldest key (its count is lost,
                // which beats an unbounded map on a days-long session).
                val eldest = entries.keys.first()
                entries.remove(eldest)
                kindOf.remove(eldest)
            }
            out.add(line)
            return out
        }
        // Repeat inside the window: count, don't print.
        existing.suppressed++
        if (!connected && isConnectKind(k)) {
            if (aggStart < 0) aggStart = now
            aggCounts[k] = (aggCounts[k] ?: 0) + 1
            if (k == Kind.DIAL) frontOf(line)?.let { aggFront = it }
        }
        return out
    }
}
