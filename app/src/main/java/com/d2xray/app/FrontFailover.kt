package com.d2xray.app

/**
 * v0.4.31 bug-front failover.
 *
 * The user's bug front is unreliable in a ROTATING way: on 2026-12-07
 * the bug HOST did not work, on 2026-12-08 the bug IP 104.18.17.214
 * accepted nothing (every dial read-timeout, zero bytes back, the
 * gstatic self-test included) while the same profile had worked hours
 * earlier. Before v0.4.31 a profile had exactly ONE dial target —
 * profile.address — so a dead front meant a dead VPN until the user
 * hand-edited the profile.
 *
 * Now a WS profile has a candidate list of front endpoints, in order:
 *   1. dialOverride (the LB "URL server" bug, when set)
 *   2. profile.address (the bug IP for bug profiles, else the server)
 *   3. profile.host (the bug host / Host-header override)
 *   4. profile.sni (the SNI override)
 * deduped. Only the DIAL TARGET changes per candidate: the Host
 * header and TLS SNI stay exactly as the profile says, which is what
 * makes a bug front a bug front. Domain candidates are resolved by
 * WsTransport through the existing session DNS cache.
 *
 * [FrontPicker] tracks per-candidate health: a candidate whose
 * connect/handshake fails goes into a ~60 s cooldown and new dials
 * move to the next candidate; one clear log line per switch
 * ("Pintu depan <X> timeout/gagal — pindah ke <Y>") and one when a
 * candidate proves itself ("Pintu yang jalan: <Y>"). When every
 * candidate is cooling down, the one expiring soonest is used —
 * failover must never deadlock the dialer. A success clears the
 * candidate's failure state. Pure Kotlin with an injectable clock
 * for JVM tests.
 */
object FrontCandidates {
    fun build(dialOverride: String, address: String, host: String, sni: String): List<String> {
        val out = LinkedHashSet<String>()
        fun add(raw: String) {
            val trimmed = raw.trim()
            if (trimmed.isBlank()) return
            // Strip a single ":port" suffix; leave IPv6 literals (many
            // colons) and plain hosts/IPs untouched.
            val v = if (trimmed.count { it == ':' } == 1) trimmed.substringBefore(':') else trimmed
            if (v.isNotBlank()) out.add(v)
        }
        add(dialOverride)
        add(address)
        add(host)
        add(sni)
        return out.toList()
    }
}

class FrontPicker(
    val candidates: List<String>,
    private val cooldownMs: Long = 60_000L,
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val log: (String) -> Unit = {}
) {
    private val cooldownUntil = HashMap<String, Long>()

    /** The last candidate that carried a successful connection. */
    @Volatile
    var working: String? = null
        private set

    /**
     * Dial order right now: ready candidates first (the working one
     * ahead of the rest, original order otherwise), then cooling-down
     * candidates by soonest expiry — the fallback that keeps dials
     * moving when every front is in cooldown.
     */
    @Synchronized
    fun order(): List<String> {
        val now = clock()
        val ready = candidates.filter { (cooldownUntil[it] ?: 0L) <= now }
        val cooling = candidates
            .filter { (cooldownUntil[it] ?: 0L) > now }
            .sortedBy { cooldownUntil[it] ?: 0L }
        val w = working
        val readyOrdered = if (w != null && w in ready) {
            listOf(w) + ready.filter { it != w }
        } else {
            ready
        }
        return readyOrdered + cooling
    }

    /** The candidate a lazy open (e.g. a UDP channel) should try first. */
    @Synchronized
    fun best(): String = order().first()

    @Synchronized
    fun noteSuccess(candidate: String) {
        cooldownUntil.remove(candidate)
        val changed = working != candidate
        working = candidate
        if (changed && candidates.size > 1) {
            log("Pintu yang jalan: $candidate")
        }
    }

    @Synchronized
    fun noteFailure(candidate: String) {
        val now = clock()
        val alreadyCooling = (cooldownUntil[candidate] ?: 0L) > now
        cooldownUntil[candidate] = now + cooldownMs
        if (working == candidate) working = null
        if (!alreadyCooling && candidates.size > 1) {
            val next = order().firstOrNull { it != candidate }
            if (next != null) {
                log("Pintu depan $candidate timeout/gagal — pindah ke $next")
            }
        }
    }

    /**
     * Run [block] against candidates in current order, failing over on
     * any exception: the failed candidate enters cooldown and the next
     * one is tried. Returns the first success; rethrows the last error
     * when every candidate failed.
     */
    fun <T> tryWith(block: (String) -> T): T {
        var last: Throwable? = null
        for (candidate in order()) {
            try {
                val result = block(candidate)
                noteSuccess(candidate)
                return result
            } catch (t: Throwable) {
                last = t
                noteFailure(candidate)
            }
        }
        throw last ?: IllegalStateException("Tidak ada kandidat pintu depan")
    }
}
