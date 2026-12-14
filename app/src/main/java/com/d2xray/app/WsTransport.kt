package com.d2xray.app

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Minimal RFC 6455 WebSocket client written by hand over a plain socket
 * (or an SSLSocket for wss). No libraries: the HTTP Upgrade handshake,
 * client frame masking, fragmentation reassembly, ping->pong and close
 * handling are all implemented here.
 *
 * Blocking, stream-like API:
 *   val ws = WsTransport(...); ws.connect()
 *   ws.send(bytes)                 // one binary message
 *   val msg = ws.receive()         // one complete message, or null on close/EOF
 *   ws.close()
 *
 * One receive() call returns exactly one complete (reassembled) message.
 */
class WsTransport(
    val host: String,
    val port: Int,
    val useTls: Boolean = false,
    val path: String = "/",
    /** Value for the Host header; empty = host:port of the connection. */
    val hostHeader: String = "",
    /** TLS SNI override; empty = hostHeader if set, else the connect host. */
    val sni: String = "",
    val userAgent: String = "d2xray/0.1",
    val extraHeaders: Map<String, String> = emptyMap(),
    val connectTimeoutMs: Int = 10_000,
    /** Socket read timeout; 0 = block forever. */
    val readTimeoutMs: Int = 0
) {
    private var socket: Socket? = null
    private var input: InputStream? = null
    private var output: OutputStream? = null
    private val sendLock = Object()
    private val random = SecureRandom()

    @Volatile
    var isOpen: Boolean = false
        private set

    private var closedByPeer = false

    fun connect() {
        // Resolve ALL addresses and try IPv4 FIRST (Happy-Eyeballs-lite).
        // On the user's carrier the bug front (e.g. api.quipper.com) also
        // resolves to IPv6 (Cloudflare 2606:4700:: / NAT64 64:ff9b::) and
        // those paths are stone dead: the old single-shot
        // InetSocketAddress(host, port) let the resolver pick one, and
        // whenever it picked IPv6 the dial burned the FULL 10 s timeout
        // before failing — per flow, since non-mux opens a WS per flow.
        // IPv4-first with a shorter per-address cap turns a dead family
        // into a fast fall-through to the working one.
        val resolved = resolveCached(host)
        val ordered = resolved.sortedBy { if (it is Inet4Address) 0 else 1 }
        val perAddressTimeout = if (ordered.size > 1) 5_000 else connectTimeoutMs
        var connected: Socket? = null
        var lastError: Exception? = null
        for (addr in ordered) {
            val candidate = Socket()
            // TCP_NODELAY: without it, Nagle holds every small WebSocket
            // frame (the proxy header, TLS records) up to ~200 ms waiting
            // to batch — handshakes turned into multi-second crawls.
            // Xray sets this too.
            candidate.tcpNoDelay = true
            // Loop-safety hook for the VPN service: protect() must run
            // BEFORE connect() so the proxy's own traffic never enters
            // its own TUN. A protect() refusal is NOT fatal here: the
            // VPN Builder already excludes this app itself
            // (addDisallowedApplication), so our own sockets can never
            // enter the TUN anyway — some ROMs (HyperOS) refuse
            // protect() for exactly that reason. Log once and continue.
            val protector = socketProtector
            if (protector != null && !protector(candidate)) {
                if (protectFailureLogged.compareAndSet(false, true)) {
                    try { onProtectFailure?.invoke() } catch (t: Throwable) { /* ignore */ }
                }
            }
            try {
                candidate.connect(InetSocketAddress(addr, port), perAddressTimeout)
                connected = candidate
                noteConnected(host, addr)
                break
            } catch (e: Exception) {
                lastError = e
                try { candidate.close() } catch (t: Throwable) { /* ignore */ }
            }
        }
        val plain = connected ?: throw lastError ?: IOException("cannot resolve $host")
        val sock: Socket = if (useTls) wrapTls(plain) else plain
        // The WS upgrade read is part of SETUP: bound it by the connect
        // timeout, not by the data-phase read timeout. With the old code
        // (readTimeoutMs = 0 here) a host that accepted TCP+TLS but then
        // stalled the upgrade blocked the dial FOREVER — the LB failover
        // loop only advances when a dial throws, so one hung candidate
        // froze the flow (and, at connect time, half the app's flows)
        // for minutes. The data-phase timeout applies only once the
        // tunnel is actually established.
        sock.soTimeout = connectTimeoutMs
        socket = sock
        input = sock.getInputStream()
        output = sock.getOutputStream()
        handshake()
        sock.soTimeout = readTimeoutMs
        isOpen = true
    }

    private fun wrapTls(plain: Socket): SSLSocket {
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val ssl = factory.createSocket(plain, host, port, true) as SSLSocket
        val sniName = when {
            sni.isNotBlank() -> sni
            hostHeader.isNotBlank() -> hostHeader.substringBefore(':')
            else -> host
        }
        val params = ssl.sslParameters
        // SNI only accepts host names, not IP literals.
        if (!isIpLiteral(sniName)) {
            params.serverNames = listOf(SNIHostName(sniName))
        }
        params.applicationProtocols = arrayOf("http/1.1")
        ssl.sslParameters = params
        // Bound the TLS handshake itself: before this, the socket had no
        // read timeout during startHandshake(), so a peer that accepted
        // TCP but stalled TLS hung connect() indefinitely (see connect()).
        ssl.soTimeout = connectTimeoutMs
        ssl.startHandshake()
        return ssl
    }

    private fun isIpLiteral(name: String): Boolean {
        if (name.contains(':')) return true // IPv6
        return name.isNotEmpty() && name.all { it.isDigit() || it == '.' }
    }

    private fun handshake() {
        val keyBytes = ByteArray(16)
        random.nextBytes(keyBytes)
        val key = Base64.getEncoder().encodeToString(keyBytes)

        val hostValue = when {
            hostHeader.isNotBlank() -> hostHeader
            port == 443 || port == 80 -> host
            else -> "$host:$port"
        }
        val wsPath = if (path.isBlank()) "/" else if (path.startsWith("/")) path else "/$path"

        val sb = StringBuilder()
        sb.append("GET ").append(wsPath).append(" HTTP/1.1\r\n")
        sb.append("Host: ").append(hostValue).append("\r\n")
        sb.append("Upgrade: websocket\r\n")
        sb.append("Connection: Upgrade\r\n")
        sb.append("Sec-WebSocket-Key: ").append(key).append("\r\n")
        sb.append("Sec-WebSocket-Version: 13\r\n")
        if (userAgent.isNotBlank()) sb.append("User-Agent: ").append(userAgent).append("\r\n")
        for ((k, v) in extraHeaders) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        output!!.write(sb.toString().toByteArray(Charsets.US_ASCII))
        output!!.flush()

        val responseHead = readHttpHead()
        val lines = responseHead.split("\r\n")
        val statusLine = lines.firstOrNull() ?: throw IOException("Empty WebSocket handshake response")
        val status = statusLine.split(" ").getOrNull(1)?.toIntOrNull()
            ?: throw IOException("Bad WebSocket handshake status line: $statusLine")
        if (status != 101) {
            throw IOException("WebSocket upgrade rejected: $statusLine")
        }
        // Verify Sec-WebSocket-Accept when the server sends it.
        val accept = lines.firstOrNull { it.startsWith("Sec-WebSocket-Accept:", ignoreCase = true) }
            ?.substringAfter(':')?.trim()
        if (accept != null) {
            val expected = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1")
                    .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.US_ASCII))
            )
            if (accept != expected) throw IOException("Bad Sec-WebSocket-Accept from server")
        }
    }

    /** Reads one byte at a time up to the blank line, so no frame bytes are swallowed. */
    private fun readHttpHead(): String {
        val buf = ByteArrayOutputStream()
        var matched = 0 // progress through "\r\n\r\n"
        val terminator = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
        while (matched < 4) {
            val b = input!!.read()
            if (b < 0) throw EOFException("Connection closed during WebSocket handshake")
            buf.write(b)
            matched = if (b.toByte() == terminator[matched]) matched + 1 else if (b.toByte() == terminator[0]) 1 else 0
            if (buf.size() > 64 * 1024) throw IOException("WebSocket handshake response too large")
        }
        return buf.toString(Charsets.US_ASCII.name())
    }

    /** Sends one binary message (single frame; client frames are always masked). */
    fun send(data: ByteArray) {
        synchronized(sendLock) {
            writeFrame(0x2, data)
        }
    }

    private fun sendControl(opcode: Int, payload: ByteArray) {
        synchronized(sendLock) {
            writeFrame(opcode, payload)
        }
    }

    private fun writeFrame(opcode: Int, payload: ByteArray) {
        val out = output ?: throw IOException("WebSocket is not connected")
        val header = ByteArrayOutputStream()
        header.write(0x80 or opcode) // FIN + opcode
        val maskBit = 0x80
        when {
            payload.size < 126 -> header.write(maskBit or payload.size)
            payload.size <= 0xFFFF -> {
                header.write(maskBit or 126)
                header.write((payload.size ushr 8) and 0xFF)
                header.write(payload.size and 0xFF)
            }
            else -> {
                header.write(maskBit or 127)
                val len = payload.size.toLong()
                for (shift in 56 downTo 0 step 8) {
                    header.write(((len ushr shift) and 0xFF).toInt())
                }
            }
        }
        val mask = ByteArray(4)
        random.nextBytes(mask)
        header.write(mask)
        out.write(header.toByteArray())
        if (payload.isNotEmpty()) {
            val masked = ByteArray(payload.size)
            for (i in payload.indices) {
                masked[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
            }
            out.write(masked)
        }
        out.flush()
    }

    /**
     * Returns the next complete message (fragments reassembled), or null when
     * the connection is closed (close frame, EOF, or after close()).
     * Control frames are handled internally: ping is answered with pong.
     */
    fun receive(): ByteArray? {
        if (closedByPeer) return null
        val message = ByteArrayOutputStream()
        var started = false
        while (true) {
            val frame = readFrame() ?: run {
                closedByPeer = true
                return null
            }
            when (frame.opcode) {
                0x0, 0x1, 0x2 -> { // continuation / text / binary
                    started = true
                    message.write(frame.payload)
                    if (frame.fin) return message.toByteArray()
                }
                0x8 -> { // close
                    closedByPeer = true
                    try { sendControl(0x8, frame.payload) } catch (t: Throwable) { /* best effort */ }
                    closeSocket()
                    return null
                }
                0x9 -> { // ping -> pong with identical payload
                    try { sendControl(0xA, frame.payload) } catch (t: Throwable) { /* ignore */ }
                    if (started && !frame.fin) continue
                }
                0xA -> { /* pong: ignore */ }
                else -> { /* unknown opcode: ignore */ }
            }
        }
    }

    private class Frame(val fin: Boolean, val opcode: Int, val payload: ByteArray)

    private fun readFrame(): Frame? {
        val inp = input ?: return null
        val b0 = inp.read()
        if (b0 < 0) return null
        val b1 = inp.read()
        if (b1 < 0) return null
        val fin = (b0 and 0x80) != 0
        val opcode = b0 and 0x0F
        val masked = (b1 and 0x80) != 0
        var len = (b1 and 0x7F).toLong()
        when (len) {
            126L -> len = ((readByteOrEof(inp) shl 8) or readByteOrEof(inp)).toLong()
            127L -> {
                len = 0
                repeat(8) { len = (len shl 8) or readByteOrEof(inp).toLong() }
            }
        }
        if (len < 0 || len > 64 * 1024 * 1024) throw IOException("WebSocket frame too large: $len")
        val mask = if (masked) readFully(inp, 4) else null
        val payload = readFully(inp, len.toInt())
        if (mask != null) {
            for (i in payload.indices) {
                payload[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
            }
        }
        return Frame(fin, opcode, payload)
    }

    private fun readByteOrEof(inp: InputStream): Int {
        val b = inp.read()
        if (b < 0) throw EOFException("Connection closed inside WebSocket frame")
        return b
    }

    private fun readFully(inp: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(buf, off, n - off)
            if (r < 0) throw EOFException("Connection closed inside WebSocket frame payload")
            off += r
        }
        return buf
    }

    fun close() {
        if (isOpen) {
            try { sendControl(0x8, byteArrayOf()) } catch (t: Throwable) { /* best effort */ }
        }
        isOpen = false
        closedByPeer = true
        closeSocket()
    }

    private fun closeSocket() {
        try { socket?.close() } catch (t: Throwable) { /* ignore */ }
        socket = null
    }

    companion object {
        /**
         * v0.4.31: connect/handshake budget for proxy front connections.
         * It was effectively ~10 s (the WsTransport default), so a dead
         * bug front burned a full flow lifetime before the dial failed
         * (the user's flows died at umur=10s). 5 s makes front failover
         * (FrontFailover.kt) fast. This bounds ONLY connect + TLS + the
         * WS upgrade read — WsTransport restores the data-phase read
         * timeout once the tunnel is established.
         */
        const val FRONT_CONNECT_TIMEOUT_MS = 5_000

        /**
         * Optional hook invoked on every new plain socket BEFORE connect()
         * (for TLS sockets this is the underlying socket of the SSLSocket).
         * D2VpnService installs VpnService.protect() here; null on the JVM
         * test harness and everywhere else.
         */
        @Volatile
        var socketProtector: ((Socket) -> Boolean)? = null

        /** One-time log guard for the protect()-refused fallback above. */
        val protectFailureLogged = java.util.concurrent.atomic.AtomicBoolean(false)

        /**
         * Invoked once when protect() refuses a socket (see connect()).
         * D2VpnService installs the D2Log line here; a callback (rather
         * than a direct D2Log reference) keeps WsTransport free of any
         * Android/service dependency for the JVM harness.
         */
        @Volatile
        var onProtectFailure: (() -> Unit)? = null

        /**
         * Fired when a dial connects on an address that differs from the
         * last one reported for that host. D2VpnService turns it into a
         * "DNS host -> ip" log line, so a bug-domain profile shows exactly
         * which IP the resolver landed on (an IP-literal profile never
         * changes, so it stays silent).
         */
        @Volatile
        var onResolved: ((String, InetAddress) -> Unit)? = null

        // ---- Session DNS cache -------------------------------------------
        // A domain dial target (a bug front like api.quipper.com) used to
        // be re-resolved on EVERY dial: every mux rotation, every LB
        // probe, every reconnect called InetAddress.getAllByName again —
        // unbounded, on whatever resolver path the phone hands the app
        // once the TUN is up. When that path stalls, the dial hangs
        // forever with no error and no log: the VPN looks connected, the
        // ping (an already-open path) stays green, and no new flow ever
        // establishes — exactly the user's "konek, ping ijo, gak bisa
        // internetan" with a domain bug, while an IP bug (no resolution
        // at all) ran fine. Now: resolve ONCE, cache for 5 minutes,
        // bound every fresh lookup to 6 s, and fall back to the stale
        // answer when a refresh fails.
        private val dnsCache = java.util.concurrent.ConcurrentHashMap<String, Pair<List<InetAddress>, Long>>()
        private val lastConnectedByHost = java.util.concurrent.ConcurrentHashMap<String, String>()
        private val resolveExecutor = java.util.concurrent.Executors.newCachedThreadPool { r ->
            Thread(r, "d2-dns").apply { isDaemon = true }
        }
        private const val DNS_TTL_MS = 300_000L
        private const val DNS_TIMEOUT_MS = 6_000L

        internal fun resolveCached(host: String): List<InetAddress> {
            val now = System.currentTimeMillis()
            val hit = dnsCache[host]
            if (hit != null && now - hit.second < DNS_TTL_MS) return hit.first
            val fresh = try {
                resolveExecutor.submit<List<InetAddress>> {
                    InetAddress.getAllByName(host).toList()
                }.get(DNS_TIMEOUT_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
            } catch (t: Throwable) {
                null
            }
            if (!fresh.isNullOrEmpty()) {
                dnsCache[host] = fresh to now
                return fresh
            }
            if (hit != null) return hit.first // a stale answer beats a hang
            throw IOException("cannot resolve $host")
        }

        internal fun noteConnected(host: String, addr: InetAddress) {
            val text = addr.hostAddress ?: return
            if (lastConnectedByHost.put(host, text) != text) {
                try { onResolved?.invoke(host, addr) } catch (t: Throwable) { /* ignore */ }
            }
        }
    }
}
