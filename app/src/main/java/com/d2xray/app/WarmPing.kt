package com.d2xray.app

/** Parsed ping probe target (see [parsePingUrl]). */
internal class PingUrlParts(val host: String, val port: Int, val path: String, val tls: Boolean)

/**
 * Parse the user's ping URL into host/port/path/scheme. https
 * targets (e.g. DarkTunnel's https://dns.google) run a real TLS
 * handshake + encrypted GET over the tunnel stream via [TlsClient];
 * http targets use a plain GET. Anything unparseable falls back to
 * the gstatic default.
 */
internal fun parsePingUrl(raw: String): PingUrlParts {
    val fallback = PingUrlParts("www.gstatic.com", 80, "/generate_204", false)
    return try {
        var s = raw.trim()
        if (s.isEmpty()) return fallback
        var tls = false
        when {
            s.startsWith("https://", ignoreCase = true) -> tls = true
            s.startsWith("http://", ignoreCase = true) -> Unit
            !s.contains("://") -> s = "http://$s"
            else -> return fallback
        }
        val uri = java.net.URI(s)
        val host = uri.host ?: return fallback
        val port = if (uri.port > 0) uri.port else if (tls) 443 else 80
        var path = uri.rawPath ?: ""
        if (path.isEmpty()) path = "/"
        if (!uri.rawQuery.isNullOrEmpty()) path += "?" + uri.rawQuery
        PingUrlParts(host, port, path, tls)
    } catch (t: Throwable) {
        fallback
    }
}

/** Growable byte buffer with a read cursor, for HTTP framing. */
private class ByteQueue {
    private var buf = ByteArray(0)
    private var pos = 0

    fun feed(chunk: ByteArray) {
        if (chunk.isNotEmpty()) buf = buf + chunk
    }

    fun available(): Int = buf.size - pos

    /** Offset (relative to the cursor) of the CRLFCRLF header end, or -1. */
    fun indexOfHeaderEnd(): Int {
        if (buf.size - pos < 4) return -1
        for (i in pos..buf.size - 4) {
            if (buf[i] == 13.toByte() && buf[i + 1] == 10.toByte() &&
                buf[i + 2] == 13.toByte() && buf[i + 3] == 10.toByte()
            ) {
                return i - pos
            }
        }
        return -1
    }

    fun take(n: Int): ByteArray {
        val out = buf.copyOfRange(pos, pos + n)
        pos += n
        return out
    }

    /** Next CRLF-terminated line without the CRLF, or null if incomplete. */
    fun readLine(): String? {
        for (i in pos until buf.size - 1) {
            if (buf[i] == 13.toByte() && buf[i + 1] == 10.toByte()) {
                val line = String(buf, pos, i - pos, Charsets.US_ASCII)
                pos = i + 2
                return line
            }
        }
        return null
    }

    fun leftover(): ByteArray =
        if (pos < buf.size) buf.copyOfRange(pos, buf.size) else ByteArray(0)
}

/**
 * A kept-alive ping connection (Auto Ping only): one tunnel stream —
 * plus its TLS layer for https targets — reused across rounds, so
 * the recurring number is a single round trip like DarkTunnel's,
 * not a fresh dial + handshake every time. [round] performs the TLS
 * handshake on first use (inside its timeout-bounded worker), sends
 * one GET and consumes the WHOLE response (headers + body per
 * Content-Length / chunked framing) so the stream stays in sync for
 * the next round. It returns the ms until the first response byte,
 * or -1 on failure; a round that produced bytes is never a failure,
 * and anything unparsable simply drops the connection so the caller
 * falls back to a fresh probe.
 */
internal class WarmPing(
    val key: String,
    val stream: DuplexStream,
    val tls: TlsClient?,
    val target: PingUrlParts
) {
    private var pending = ByteArray(0)
    private var handshaken = false

    var reusable = true
        private set

    @Volatile
    private var closedFlag = false

    fun close() {
        closedFlag = true
        try { stream.close() } catch (t: Throwable) { /* ignore */ }
    }

    private fun readChunk(): ByteArray? = tls?.read() ?: stream.receive()

    private fun writeAll(data: ByteArray) {
        if (tls != null) tls.write(data) else stream.send(data)
    }

    /** One keep-alive round; -1 on failure (connection dropped). */
    fun round(): Long {
        val holder = arrayOfNulls<Any>(1)
        val worker = Thread({
            holder[0] = try {
                roundInternal()
            } catch (t: Throwable) {
                null
            }
        }).apply { isDaemon = true; start() }
        worker.join(6_000)
        val ms = holder[0] as? Long
        if (ms == null) {
            close()
            return -1L
        }
        if (!reusable || closedFlag) close()
        return ms
    }

    private fun roundInternal(): Long? {
        if (closedFlag) return null
        val started = System.nanoTime()
        if (tls != null && !handshaken) {
            tls.handshake()
            handshaken = true
        }
        val hostHeader = if (target.port == 80 || target.port == 443) {
            target.host
        } else {
            "${target.host}:${target.port}"
        }
        writeAll(
            "GET ${target.path} HTTP/1.1\r\nHost: $hostHeader\r\nConnection: keep-alive\r\n\r\n"
                .toByteArray(Charsets.US_ASCII)
        )
        val q = ByteQueue()
        if (pending.isNotEmpty()) {
            q.feed(pending)
            pending = ByteArray(0)
        }
        var firstMs = -1L

        fun pull(): Boolean {
            val chunk = readChunk() ?: return false
            if (firstMs < 0) firstMs = (System.nanoTime() - started) / 1_000_000
            q.feed(chunk)
            return true
        }

        fun lineOrPull(): String? {
            while (true) {
                val line = q.readLine()
                if (line != null) return line
                if (!pull()) return null
            }
        }

        /** Give up parsing: success if any byte arrived, else failure. */
        fun giveUp(): Long? {
            reusable = false
            return if (firstMs >= 0) firstMs else null
        }

        // --- headers ---
        var headerEnd = q.indexOfHeaderEnd()
        while (headerEnd < 0) {
            if (q.available() > 64 * 1024) return giveUp()
            if (!pull()) return giveUp()
            headerEnd = q.indexOfHeaderEnd()
        }
        if (firstMs < 0) firstMs = (System.nanoTime() - started) / 1_000_000
        val headerText = String(q.take(headerEnd + 4), Charsets.US_ASCII)
        val lines = headerText.split("\r\n")
        if (lines.isEmpty() || !lines[0].startsWith("HTTP/")) return giveUp()
        var contentLength = -1L
        var chunked = false
        var connClose = false
        for (line in lines.drop(1)) {
            val lower = line.lowercase()
            when {
                lower.startsWith("content-length:") ->
                    contentLength = lower.substringAfter(':').trim().toLongOrNull() ?: -1L
                lower.startsWith("transfer-encoding:") && lower.contains("chunked") ->
                    chunked = true
                lower.startsWith("connection:") && lower.contains("close") ->
                    connClose = true
            }
        }
        if (connClose) reusable = false

        // --- body ---
        when {
            chunked -> {
                while (true) {
                    val sizeLine = lineOrPull() ?: return giveUp()
                    val size = sizeLine.trim().substringBefore(';').trim().toIntOrNull(16)
                        ?: return giveUp()
                    if (size == 0) {
                        var trailer = lineOrPull()
                        while (trailer != null && trailer.isNotEmpty()) {
                            trailer = lineOrPull()
                        }
                        if (trailer == null) reusable = false
                        break
                    }
                    var remaining = size + 2 // chunk data + trailing CRLF
                    while (remaining > 0) {
                        val takeN = minOf(remaining, q.available())
                        if (takeN > 0) {
                            q.take(takeN)
                            remaining -= takeN
                        } else if (!pull()) {
                            return giveUp()
                        }
                    }
                }
            }
            contentLength >= 0 -> {
                var remaining = contentLength
                while (remaining > 0) {
                    val takeN = minOf(remaining, q.available().toLong())
                    if (takeN > 0) {
                        q.take(takeN.toInt())
                        remaining -= takeN
                    } else if (!pull()) {
                        return giveUp()
                    }
                }
            }
            else -> {
                // No framing info: the round counts by its first
                // byte, but the stream cannot be reused safely.
                return giveUp()
            }
        }
        pending = q.leftover()
        return firstMs
    }
}
