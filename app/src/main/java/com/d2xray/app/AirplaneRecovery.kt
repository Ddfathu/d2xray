package com.d2xray.app

import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Automatic airplane-mode recovery (v0.4.38) — LAST resort for a dead
 * DNSTT/SlowDNS path, at the user's request (2026-12-10: "slow emang
 * wajib mode pesawat klo udah gk konek", phone rooted).
 *
 * Why it exists: some carrier states (per-flow resolver limiting /
 * stale NAT mapping) survive every in-app remedy — fresh socket, new
 * source port, new ClientID, resolver rotation (the v0.4.36 death
 * watchdog) — and only a radio reset revives the path. That is what
 * the user was doing by hand; this automates exactly that toggle.
 *
 * Contract (enforced here, exercised by jvmtest/TestAirplane.kt):
 *  - Trigger mode is user-configured (v0.4.40, see
 *    [AirplaneTriggerMode]): RECONNECT_FIRST (default, the
 *    v0.4.38/39 behavior) calls [tryRecover] only after a FULL
 *    rebuild cycle (all resolver candidates, probe-verified) has
 *    failed; DIRECT calls it once the session has been failing
 *    for the configured seconds (default 8, [AirplaneDirectTrigger]
 *    owns that timer). Bounds below apply in both modes.
 *  - Root via `su`. Preferred command `cmd connectivity
 *    airplane-mode enable|disable` (Android 12+ shell API); fallback
 *    `settings put global airplane_mode_on 1|0` + AIRPLANE_MODE
 *    broadcast (older / OEM shells). The method that actually worked
 *    is cached for the disable half and later toggles.
 *  - Sequence: airplane ON -> hold ~4 s -> airplane OFF -> wait for
 *    the underlying network / operator DNS to return. The caller
 *    then rebuilds the DNSTT session.
 *  - NEVER leave the phone in airplane mode: OFF runs in a finally
 *    block (with retries, and the fallback method as belt-and-braces
 *    if the primary disable fails), plus a delayed-restore guard
 *    thread that force-disables if this sequence somehow wedges with
 *    airplane still on past its deadline.
 *  - Bounds: at most one toggle per [MIN_INTERVAL_MS] (5 min); at
 *    most [MAX_CONSECUTIVE] consecutive toggles without a healthy
 *    session in between, then a long pause ([LONG_PAUSE_MS]).
 *    [noteSessionHealthy] resets the consecutive counter.
 *  - User disconnect cancels: [tryRecover] polls the caller's
 *    cancelled flag; cancelling before ON aborts without toggling,
 *    cancelling during the ON hold still restores OFF immediately.
 *  - No root / root denied: inert. The denial is cached for
 *    [ROOT_DENIED_CACHE_MS] so a refused Magisk prompt is not
 *    re-shown every rebuild cycle; existing watchdog behavior is
 *    unchanged.
 *
 * This file is deliberately Android-free (shell, clock, sleeper and
 * network-wait are injected) so the state machine is unit-tested in
 * the JVM harness with a mocked shell.
 */

/** One root-shell command result. */
data class ShellResult(val exitCode: Int, val output: String) {
    val ok: Boolean get() = exitCode == 0
}

/** Runs one command as root; implementations must never throw. */
interface RootShell {
    fun exec(command: String): ShellResult
}

/**
 * Root status for the Settings UI (v0.4.39): the user asked for a
 * visible root check ("ada pengecekan status root") and a manual
 * airplane-mode test ("klo diklik jadi mode pesawat berarti tembus").
 * [label] is the exact Indonesian status text shown in Pengaturan.
 */
enum class RootStatus(val label: String) {
    GRANTED("Root: izin diberikan ✓"),
    DENIED("Root: ditolak"),
    NOT_DETECTED("Root: tidak terdeteksi"),
    UNKNOWN("Root: belum dicek"),
}

/** Result of one on-demand root check. */
data class RootCheckResult(val status: RootStatus, val detail: String)

/** Result of one manual airplane-mode test toggle (Settings button). */
data class AirplaneTestResult(val success: Boolean, val message: String)

/**
 * How the automatic airplane toggle is triggered (v0.4.40, user:
 * "adain fitur sambungkan ulang dulu bru mode pesawat atau langsung
 * mode pesawat saat gagal terhubung bbrp detik ... defaultnya 8
 * detik").
 *
 * [RECONNECT_FIRST] is the v0.4.38/39 behavior: the DNSTT death
 * watchdog rebuilds the session through every resolver candidate
 * first, and the airplane toggle fires only after that full cycle
 * fails. [DIRECT] skips the full-cycle requirement: once the
 * session has been failing for the user-configured number of
 * seconds (default [AirplaneRecovery.DEFAULT_DIRECT_DELAY_SEC]),
 * the toggle fires straight away and the session is rebuilt after
 * it. The safety bounds (1 toggle / 5 min, max 3 consecutive then
 * a 30 min rest, never leave airplane mode on) apply in BOTH modes.
 */
enum class AirplaneTriggerMode(val prefValue: String, val label: String) {
    RECONNECT_FIRST("reconnect_first", "Sambungkan Ulang Dulu"),
    DIRECT("direct", "Langsung Mode Pesawat");

    companion object {
        fun fromPref(value: String?): AirplaneTriggerMode =
            values().firstOrNull { it.prefValue == value } ?: RECONNECT_FIRST
    }
}

/**
 * Pure timer state machine for [AirplaneTriggerMode.DIRECT]
 * (v0.4.40; episode semantics reworked v0.4.41 after the user's
 * "sudah Langsung Mode Pesawat tapi menghubungkan ulang mulu, nggak
 * mode pesawat" report), exercised by jvmtest/TestAirplane.kt with
 * a fake clock.
 *
 * The v0.4.40 episode was keyed on the exact failing-since
 * timestamp the watchdog fed in, so every session rebuild / VPN
 * reconnect attempt (new session start, new last-response) started
 * a brand-new episode and the configured delay never accumulated
 * across a connect-die-reconnect loop. Now the episode begins at
 * the first failing observation (backdated to the failing-since
 * the watchdog reports, so a cold 10 s probe still counts) and is
 * NOT moved by later failing-since values. It ends only on:
 *  - sustained health ([observe] sustainedHealthy=true — the
 *    watchdog defines that as probe answered + no failure evidence
 *    continuously for a few seconds; a momentary probe answer or
 *    a sporadic empty DNS response does not end the episode), or
 *  - cancel (user disconnect / mode switched away).
 * Firing additionally requires the session to be failing at the
 * moment the delay elapses: if it recovered (but has not yet
 * proven sustained health) the attempt is held, not fired, and
 * resumes the instant failure evidence returns — by then the
 * episode is already past the delay, so it fires immediately.
 *
 * The caller reports each attempt outcome via [noteAttemptResult],
 * which schedules the next attempt — [AirplaneRecovery
 * .MIN_INTERVAL_MS] after a performed toggle (the recovery bounds
 * would refuse anything sooner anyway), or [REFUSED_RETRY_MS]
 * after a refused/inert attempt (feature off, no root, bounds) so
 * the log is not spammed every tick.
 *
 * One instance is shared across VPN reconnect attempts (owned by
 * the supervisor in D2VpnService), so the episode — like the
 * recovery bounds — survives attempt teardown.
 */
class AirplaneDirectTrigger {
    private var episodeSinceMs: Long? = null
    private var nextAttemptAtMs: Long = 0L
    private var attemptPending = false
    private var episodeStartLogPending = false

    fun observe(
        nowMs: Long,
        failingSinceMs: Long?,
        delaySec: Int,
        cancelled: Boolean = false,
        sustainedHealthy: Boolean = false,
    ): Boolean {
        if (cancelled || sustainedHealthy) {
            reset()
            return false
        }
        if (failingSinceMs != null && episodeSinceMs == null) {
            episodeSinceMs = minOf(failingSinceMs, nowMs)
            episodeStartLogPending = true
        }
        val episode = episodeSinceMs ?: return false
        if (attemptPending) return false
        // Hold fire while not currently failing (recovered but not
        // yet sustained-healthy): the episode stays armed and fires
        // immediately if failure evidence returns past the delay.
        if (failingSinceMs == null) return false
        val dueMs = maxOf(
            episode + AirplaneRecovery.sanitizeDirectDelaySec(delaySec) * 1_000L,
            nextAttemptAtMs,
        )
        if (nowMs < dueMs) return false
        attemptPending = true
        return true
    }

    /** Caller reports the toggle attempt [observe] just authorized. */
    fun noteAttemptResult(nowMs: Long, performed: Boolean) {
        attemptPending = false
        nextAttemptAtMs = nowMs + if (performed) {
            AirplaneRecovery.MIN_INTERVAL_MS
        } else {
            REFUSED_RETRY_MS
        }
    }

    /** True while a failure episode is accumulating. */
    fun episodeActive(): Boolean = episodeSinceMs != null

    /** Episode start (for logs), or null when no episode. */
    fun episodeSinceMs(): Long? = episodeSinceMs

    /** True exactly once per episode, for the "toggle dalam Xdtk"
     *  heads-up log line. */
    fun consumeEpisodeStartLog(): Boolean {
        val pending = episodeStartLogPending
        episodeStartLogPending = false
        return pending
    }

    /** Sustained health / user disconnect / mode switched away. */
    fun reset() {
        episodeSinceMs = null
        nextAttemptAtMs = 0L
        attemptPending = false
        episodeStartLogPending = false
    }

    companion object {
        /** Retry spacing after a refused/inert direct attempt. */
        const val REFUSED_RETRY_MS = 60_000L
    }
}

/**
 * Production shell: `su -c <command>` with a hard timeout so a hung
 * Magisk prompt or wedged shell can never pin the watchdog thread
 * (or, worse, pin the phone in airplane mode — the restore guard in
 * [AirplaneRecovery] is the second line of defence).
 */
class SuShell(private val timeoutMs: Long = 15_000L) : RootShell {
    override fun exec(command: String): ShellResult {
        var proc: Process? = null
        return try {
            proc = ProcessBuilder("su", "-c", command)
                .redirectErrorStream(true)
                .start()
            val out = StringBuilder()
            val reader = Thread {
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).useLines { lines ->
                        lines.forEach { synchronized(out) { out.append(it).append('\n') } }
                    }
                } catch (ignored: Throwable) { /* stream closed on kill */ }
            }.apply { isDaemon = true; start() }
            if (!proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                try { proc.destroyForcibly() } catch (ignored: Throwable) { /* ignore */ }
                return ShellResult(-1, "timeout ${timeoutMs}ms: $command")
            }
            reader.join(1_000)
            ShellResult(proc.exitValue(), synchronized(out) { out.toString() }.trim())
        } catch (t: Throwable) {
            // No su binary at all (unrooted) lands here: IOException.
            ShellResult(-1, "${t.javaClass.simpleName}: ${t.message}")
        } finally {
            try { proc?.destroy() } catch (ignored: Throwable) { /* ignore */ }
        }
    }
}

class AirplaneRecovery(
    private val shell: RootShell,
    private val log: (String) -> Unit = {},
    /** Feature switch, read live (Settings). Default decided by caller. */
    private val enabled: () -> Boolean = { true },
    /** True once the underlying network + operator DNS are back. */
    private val networkBack: () -> Boolean = { true },
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val sleeper: (Long) -> Unit = { Thread.sleep(it) },
    /** How long airplane mode stays ON (radio fully drops). */
    private val onHoldMs: Long = 4_000L,
    /** Max wait for the network to return after OFF. */
    private val networkWaitMs: Long = 30_000L,
    /** Restore-guard deadline after ON if the sequence wedges. */
    private val restoreGuardMs: Long = 20_000L,
) {
    companion object {
        /** At most one toggle per 5 minutes. */
        const val MIN_INTERVAL_MS = 5 * 60_000L
        /** Max consecutive toggles without a healthy session between. */
        const val MAX_CONSECUTIVE = 3
        /** Long pause after [MAX_CONSECUTIVE] unproductive toggles. */
        const val LONG_PAUSE_MS = 30 * 60_000L
        /** Don't re-prompt for root for this long after a denial. */
        const val ROOT_DENIED_CACHE_MS = 30 * 60_000L

        /** Direct-mode delay (v0.4.40): seconds of failing before
         *  the toggle fires. User-configured, default 8. */
        const val DEFAULT_DIRECT_DELAY_SEC = 8
        const val MIN_DIRECT_DELAY_SEC = 3
        const val MAX_DIRECT_DELAY_SEC = 60

        /** Clamp a configured direct-mode delay into sane bounds;
         *  null/invalid falls back to the default. */
        fun sanitizeDirectDelaySec(value: Int?): Int =
            if (value != null && value in MIN_DIRECT_DELAY_SEC..MAX_DIRECT_DELAY_SEC) {
                value
            } else {
                DEFAULT_DIRECT_DELAY_SEC
            }

        const val CMD_ENABLE = "cmd connectivity airplane-mode enable"
        const val CMD_DISABLE = "cmd connectivity airplane-mode disable"
        const val SETTINGS_ENABLE =
            "settings put global airplane_mode_on 1; " +
                "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state true"
        const val SETTINGS_DISABLE =
            "settings put global airplane_mode_on 0; " +
                "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state false"

        /**
         * Process-wide toggle lock (v0.4.39): the Settings test button
         * runs on its own [AirplaneRecovery] instance while the VPN
         * service holds another — the lock must be shared so a manual
         * test can never fight an in-progress recovery toggle (and
         * vice versa).
         */
        private val sharedInProgress = AtomicBoolean(false)
    }

    private enum class Method { CMD, SETTINGS }

    private val inProgress: AtomicBoolean get() = sharedInProgress
    @Volatile private var lastToggleAtMs = 0L
    @Volatile private var consecutiveToggles = 0
    @Volatile private var rootGranted: Boolean? = null
    @Volatile private var rootDeniedUntilMs = 0L
    @Volatile private var lastRootStatus: RootStatus = RootStatus.UNKNOWN
    @Volatile private var method: Method? = null
    /** True between a successful ON and its OFF (restore guard watches). */
    @Volatile private var airplaneOn = false
    @Volatile private var airplaneOnSinceMs = 0L

    /** A DNSTT session probe-answered / flowed again: reset bounds. */
    fun noteSessionHealthy() {
        consecutiveToggles = 0
    }

    /**
     * Attempt one airplane toggle. Returns true iff the toggle was
     * performed and airplane mode was restored OFF (caller should
     * rebuild the session); false when inert/blocked/cancelled —
     * in which case nothing was changed on the phone.
     */
    fun tryRecover(
        isCancelled: () -> Boolean = { false },
        reason: String = "semua resolver mati sesudah bangun ulang penuh",
    ): Boolean {
        if (!enabled()) {
            log("Mode pesawat otomatis: nonaktif di Pengaturan — dilewati")
            return false
        }
        if (!inProgress.compareAndSet(false, true)) {
            log("Mode pesawat otomatis: toggle lain masih jalan — dilewati")
            return false
        }
        try {
            val now = clock()
            if (lastToggleAtMs > 0 && now - lastToggleAtMs < MIN_INTERVAL_MS) {
                val waitSec = (MIN_INTERVAL_MS - (now - lastToggleAtMs)) / 1000
                log("Mode pesawat otomatis: baru toggle ${((now - lastToggleAtMs) / 1000)}dtk lalu — tunggu ${waitSec}dtk lagi (batas 1x/5mnt)")
                return false
            }
            if (consecutiveToggles >= MAX_CONSECUTIVE &&
                lastToggleAtMs > 0 && now - lastToggleAtMs < LONG_PAUSE_MS
            ) {
                log("Mode pesawat otomatis: sudah $MAX_CONSECUTIVE x toggle berturut-turut tanpa sesi sehat — istirahat panjang dulu")
                return false
            }
            if (isCancelled()) {
                log("Mode pesawat otomatis: dibatalkan (user disconnect) sebelum toggle")
                return false
            }
            if (!ensureRoot(now)) return false
            if (isCancelled()) {
                log("Mode pesawat otomatis: dibatalkan (user disconnect) sebelum toggle")
                return false
            }

            log("Mode pesawat otomatis: $reason — toggle mode pesawat (root)")
            val outcome = performToggle(
                prefix = "Mode pesawat otomatis",
                countTowardBounds = true,
                isCancelled = isCancelled,
            )
            if (!outcome.performed) {
                log("Mode pesawat otomatis: perintah ON gagal di kedua metode — HP tidak diubah")
                return false
            }
            return true
        } finally {
            inProgress.set(false)
        }
    }

    /**
     * On-demand root check for the Settings "Cek Root" button
     * (v0.4.39). User-initiated, so it ALWAYS actually runs `su`
     * (a Magisk prompt here is expected) — the denial cache that
     * keeps the automatic path quiet never blocks a manual check.
     * The result also refreshes the caches the automatic path uses.
     */
    fun checkRoot(): RootCheckResult {
        val result = probeRoot()
        log("Cek root: ${result.status.label} (${result.detail})")
        return result
    }

    /** Last root status this instance observed (UNKNOWN if never). */
    fun lastKnownRootStatus(): RootStatus = lastRootStatus

    /**
     * Manual airplane-mode test for the Settings "Tes Mode Pesawat"
     * button (v0.4.39): one full toggle cycle with the exact same
     * commands and restore guarantees as the recovery path, so
     * "diklik jadi mode pesawat" really proves root tembus.
     *
     * Differences from [tryRecover]: user-initiated, so it ignores
     * the enabled switch and the automatic bounds (cooldown /
     * consecutive cap) and does not consume them either — a manual
     * test must not suppress a later real recovery. It DOES share
     * the process-wide toggle lock, so it never fights an
     * in-progress recovery toggle.
     */
    fun testToggle(isCancelled: () -> Boolean = { false }): AirplaneTestResult {
        if (!inProgress.compareAndSet(false, true)) {
            val msg = "Tes mode pesawat: toggle lain masih jalan — tunggu sebentar lalu coba lagi"
            log(msg)
            return AirplaneTestResult(false, msg)
        }
        try {
            log("Tes mode pesawat: mulai — cek root dulu")
            val root = probeRoot()
            log("Tes mode pesawat: ${root.status.label} (${root.detail})")
            if (root.status != RootStatus.GRANTED) {
                val msg = "Tes mode pesawat GAGAL: ${root.status.label} — mode pesawat tidak bisa ditoggle tanpa izin root"
                log(msg)
                return AirplaneTestResult(false, msg)
            }
            val outcome = performToggle(
                prefix = "Tes mode pesawat",
                countTowardBounds = false,
                isCancelled = isCancelled,
            )
            val result = when {
                !outcome.performed ->
                    AirplaneTestResult(false, "Tes mode pesawat GAGAL: perintah ON gagal di kedua metode — HP tidak diubah")
                !outcome.restoredOff ->
                    AirplaneTestResult(false, "Tes mode pesawat: ON berhasil tapi OFF gagal — matikan mode pesawat manual dari panel cepat!")
                outcome.networkBack ->
                    AirplaneTestResult(true, "Tes mode pesawat BERHASIL ✓ — root tembus, radio mati lalu nyala lagi dan jaringan kembali")
                else ->
                    AirplaneTestResult(true, "Tes mode pesawat BERHASIL ✓ — root tembus, mode pesawat ON lalu OFF lagi (jaringan belum terdeteksi kembali, tunggu sebentar)")
            }
            log(result.message)
            return result
        } finally {
            inProgress.set(false)
        }
    }

    private data class ToggleOutcome(
        val performed: Boolean,
        val restoredOff: Boolean,
        val networkBack: Boolean,
    )

    /**
     * The shared toggle sequence: ON -> hold (cancellable in slices)
     * -> OFF in finally (retries + restore guard) -> wait for the
     * network to return. Caller must hold [inProgress] and have
     * verified root. [countTowardBounds] is true only for the
     * automatic recovery path.
     */
    private fun performToggle(
        prefix: String,
        countTowardBounds: Boolean,
        isCancelled: () -> Boolean,
    ): ToggleOutcome {
        val usedMethod = enableAirplane(prefix) ?: return ToggleOutcome(false, true, false)
        // Count the attempt only once the radio actually dropped.
        if (countTowardBounds) {
            lastToggleAtMs = clock()
            consecutiveToggles++
        }
        airplaneOn = true
        airplaneOnSinceMs = clock()
        startRestoreGuard(usedMethod, prefix)
        var restoredOff = false
        try {
            // Hold ON in slices so a user disconnect restores OFF
            // immediately instead of after the full hold.
            var held = 0L
            while (held < onHoldMs) {
                if (isCancelled()) {
                    log("$prefix: user disconnect saat mode pesawat ON — langsung dimatikan lagi")
                    break
                }
                val slice = minOf(250L, onHoldMs - held)
                sleeper(slice)
                held += slice
            }
        } finally {
            restoredOff = disableAirplane(usedMethod, prefix)
            airplaneOn = false
        }
        if (isCancelled()) return ToggleOutcome(true, restoredOff, false)

        // Wait for the underlying network / operator DNS to return
        // so the caller's rebuild probes a live path, not a radio
        // that is still re-registering.
        val deadline = clock() + networkWaitMs
        var back = false
        while (clock() < deadline) {
            if (isCancelled()) break
            if (try { networkBack() } catch (t: Throwable) { false }) { back = true; break }
            sleeper(500)
        }
        log(
            if (back) "$prefix: jaringan + DNS operator kembali${if (countTowardBounds) " — bangun ulang sesi DNSTT" else ""}"
            else "$prefix: jaringan belum terdeteksi kembali dalam ${networkWaitMs / 1000}dtk${if (countTowardBounds) " — bangun ulang sesi tetap dicoba" else ""}"
        )
        return ToggleOutcome(true, restoredOff, back)
    }

    /** Root check (`id -u` == 0), cached; denial cached with TTL. */
    private fun ensureRoot(now: Long): Boolean {
        if (rootGranted == true) return true
        if (now < rootDeniedUntilMs) {
            log("Mode pesawat otomatis: root sebelumnya ditolak/tidak ada — fitur diam (cek lagi nanti)")
            return false
        }
        val result = probeRoot()
        if (result.status == RootStatus.GRANTED) {
            log("Mode pesawat otomatis: root OK (uid 0)")
            return true
        }
        log("Mode pesawat otomatis: root tidak tersedia/ditolak (${result.detail}) — fitur diam, watchdog biasa tetap jalan")
        return false
    }

    /**
     * Actually run `su -c id -u` and classify the outcome; refreshes
     * [rootGranted] / [rootDeniedUntilMs] / [lastRootStatus].
     * No su binary at all surfaces as an IOException from the shell
     * layer (NOT_DETECTED); su present but refused (Magisk deny /
     * prompt timeout / non-zero uid) is DENIED.
     */
    private fun probeRoot(): RootCheckResult {
        val r = shell.exec("id -u")
        val uid = r.output.trim().lines().lastOrNull()?.trim()
        val result = when {
            r.ok && uid == "0" ->
                RootCheckResult(RootStatus.GRANTED, "uid 0")
            r.exitCode == -1 && (r.output.contains("IOException") ||
                r.output.contains("No such file", ignoreCase = true) ||
                r.output.contains("not found", ignoreCase = true)) ->
                RootCheckResult(RootStatus.NOT_DETECTED, "su tidak ditemukan: ${r.output.take(120)}")
            r.exitCode == -1 && r.output.startsWith("timeout") ->
                RootCheckResult(RootStatus.DENIED, "timeout menunggu izin root")
            else ->
                RootCheckResult(RootStatus.DENIED, "exit=${r.exitCode}, out=${r.output.take(120)}")
        }
        lastRootStatus = result.status
        if (result.status == RootStatus.GRANTED) {
            rootGranted = true
            rootDeniedUntilMs = 0L
        } else {
            rootGranted = false
            rootDeniedUntilMs = clock() + ROOT_DENIED_CACHE_MS
        }
        return result
    }

    /** Airplane ON; returns the method that worked, or null. */
    private fun enableAirplane(prefix: String): Method? {
        val order = when (method) {
            Method.SETTINGS -> listOf(Method.SETTINGS, Method.CMD)
            else -> listOf(Method.CMD, Method.SETTINGS)
        }
        for (m in order) {
            val cmd = if (m == Method.CMD) CMD_ENABLE else SETTINGS_ENABLE
            val r = shell.exec(cmd)
            log("$prefix: ON via ${m.name.lowercase()} `$cmd` -> exit=${r.exitCode}${if (r.output.isNotBlank()) " (${r.output.take(120)})" else ""}")
            if (r.ok) {
                method = m
                return m
            }
        }
        return null
    }

    /**
     * Airplane OFF with retries; if the primary method keeps failing,
     * the other method is tried too. This must succeed — leaving the
     * phone in airplane mode is the one unforgivable outcome.
     */
    /** Returns true iff an OFF command succeeded. */
    private fun disableAirplane(primary: Method, prefix: String): Boolean {
        val order = listOf(primary, if (primary == Method.CMD) Method.SETTINGS else Method.CMD)
        for (attempt in 1..3) {
            for (m in order) {
                val cmd = if (m == Method.CMD) CMD_DISABLE else SETTINGS_DISABLE
                val r = shell.exec(cmd)
                log("$prefix: OFF via ${m.name.lowercase()} `$cmd` -> exit=${r.exitCode}${if (r.output.isNotBlank()) " (${r.output.take(120)})" else ""}")
                if (r.ok) {
                    method = m
                    return true
                }
            }
            if (attempt < 3) sleeper(1_000)
        }
        log("$prefix: PERINGATAN — perintah OFF gagal terus; matikan mode pesawat manual dari panel cepat!")
        return false
    }

    /**
     * Delayed-restore safeguard: if the main sequence wedges (hung
     * shell, killed thread) with airplane still ON past the guard
     * deadline, force OFF from this thread.
     */
    private fun startRestoreGuard(usedMethod: Method, prefix: String) {
        Thread {
            val deadline = airplaneOnSinceMs + restoreGuardMs
            while (airplaneOn && clock() < deadline) {
                try { Thread.sleep(500) } catch (ignored: InterruptedException) { return@Thread }
            }
            if (airplaneOn) {
                log("$prefix: penjaga restore — mode pesawat masih ON lewat ${restoreGuardMs / 1000}dtk, paksa OFF")
                disableAirplane(usedMethod, prefix)
                airplaneOn = false
            }
        }.apply { isDaemon = true; name = "airplane-restore-guard"; start() }
    }
}
