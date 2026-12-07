package com.d2xray.app

import java.io.IOException
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

/**
 * Transport-agnostic proxy plumbing for the TUN forwarder.
 *
 * [DuplexStream] is the byte-stream shape every protocol client in this
 * project already exposes (send / receive(): ByteArray? / close), so the
 * adapters below are one-liners. [UdpChannel] is a datagram channel; for
 * the per-target clients (VLESS / VMess / Trojan without mux) the channel
 * binds to the target of its first sendTo() — the forwarder creates one
 * channel per UDP flow, whose target never changes, so this is exact.
 * With mux, one [MuxClient.MuxUdpSession] is created per channel and
 * sendTo() targets are honored per packet.
 */
interface DuplexStream {
    fun send(data: ByteArray)
    /** Next chunk, blocking; null = EOF / closed. */
    fun receive(): ByteArray?
    fun close()
}

/** One UDP datagram with the endpoint it came from. */
data class UdpDatagram(val host: String, val port: Int, val data: ByteArray) {
    override fun equals(other: Any?): Boolean =
        other is UdpDatagram && host == other.host && port == other.port && data.contentEquals(other.data)
    override fun hashCode(): Int = 31 * (31 * host.hashCode() + port) + data.contentHashCode()
}

interface UdpChannel {
    fun sendTo(host: String, port: Int, data: ByteArray)
    /** Next datagram, blocking; null = closed. */
    fun receiveFrom(): UdpDatagram?
    fun close()
}

interface ProxyDialer {
    /** Opens a proxied TCP stream; throws on failure (the error surfaces). */
    fun openTcp(host: String, port: Int): DuplexStream

    /**
     * Opens a stream and delivers [firstPayload] as the stream's first
     * bytes. Implementations that can fold it into the proxy handshake's
     * first WebSocket message (one round trip less, like Xray) override
     * this; the default opens and sends.
     */
    fun openTcp(host: String, port: Int, firstPayload: ByteArray): DuplexStream {
        val s = openTcp(host, port)
        if (firstPayload.isNotEmpty()) s.send(firstPayload)
        return s
    }
    fun openUdpChannel(): UdpChannel
    /** Releases shared resources (the shared mux connection, if any). */
    fun close()
}

/** Builds the protocol clients for one [Profile]. */
class ProfileDialer(
    private val profile: Profile,
    private val log: (String) -> Unit = {},
    private val dnsttTransportOverride: DnsttDnsTransport? = null
) : ProxyDialer {

    private val muxLock = Object()
    private var muxHandle: MuxHandle? = null
    private val retiringMuxes = mutableListOf<MuxHandle>()

    private companion object {
        /** Rotate a mux session after this many counted operations (platform cap is 50). */
        const val MUX_OP_BUDGET = 40
        /** A retiring mux session is force-closed this long after rotation at the latest. */
        const val MUX_RETIRE_MAX_MS = 600_000L
    }
    private val dialOkCount = AtomicInteger(0)

    private val dnsttLock = Object()
    private var dnstt: DnsttClient? = null

    /**
     * One mux session and its platform-budget bookkeeping.
     *
     * A mux WebSocket is ONE Cloudflare Worker invocation, and an
     * invocation has a LIFETIME budget of 50 subrequests: every
     * sub-stream's connect() and every DNS fetch on the server burns
     * one. At the budget the server starts ENDing every NEW stream
     * while established streams keep flowing — the classic "mux
     * lancar tapi gak awet, lama-lama macet" jam (proven live
     * 2026-12-07: sequential streams #1–#49 OK, #50+ all END/ERR,
     * on both the original fleet script and the muxfix candidate).
     * A mux session is therefore a consumable: after [MUX_OP_BUDGET]
     * operations, NEW streams move to a fresh MuxClient (new WS =
     * new invocation = fresh budget) and the old client drains —
     * it is closed when its last stream ends, hard-capped so a
     * leaked stream cannot pin it forever.
     */
    private class MuxHandle(val client: MuxClient) {
        val ops = AtomicInteger(0)
        val active = AtomicInteger(0)
        val bornAt = System.currentTimeMillis()
        @Volatile var retiring = false
    }

    private fun newMuxClient(): MuxClient {
        val m = when (profile.protocol) {
            "vless" -> MuxClient(profile, log)
            "vmess" -> MuxClient.overVmess(profile, log)
            "trojan" -> MuxClient.overTrojan(profile, log)
            else -> throw IllegalArgumentException("Mux is not supported for ${profile.protocol}")
        }
        m.connect() // throws on failure: surfaced to the caller, no fallback
        return m
    }

    /** The handle new streams should use; rotates when the op budget is spent. */
    private fun muxForNewStream(): MuxHandle {
        synchronized(muxLock) {
            // Reap retired handles that fully drained or overstayed.
            val now = System.currentTimeMillis()
            val it = retiringMuxes.iterator()
            while (it.hasNext()) {
                val h = it.next()
                if (h.active.get() <= 0 || now - h.bornAt > MUX_RETIRE_MAX_MS) {
                    try { h.client.close() } catch (t: Throwable) { /* ignore */ }
                    it.remove()
                }
            }
            val cur = muxHandle
            if (cur != null && cur.ops.get() < MUX_OP_BUDGET) return cur
            if (cur != null) {
                cur.retiring = true
                retiringMuxes.add(cur)
                log("Mux: sesi mencapai batas operasi (${cur.ops.get()}) — stream baru pindah ke sesi baru, sesi lama dibiarkan menyelesaikan stream-nya")
            }
            val h = MuxHandle(newMuxClient())
            muxHandle = h
            return h
        }
    }

    private fun muxStreamDone(h: MuxHandle) {
        if (h.active.decrementAndGet() <= 0 && h.retiring) {
            synchronized(muxLock) {
                if (retiringMuxes.remove(h)) {
                    try { h.client.close() } catch (t: Throwable) { /* ignore */ }
                }
            }
        }
    }

    private fun muxStreamAdapter(handle: MuxHandle, stream: MuxClient.MuxStream): DuplexStream {
        handle.active.incrementAndGet()
        val done = AtomicBoolean(false)
        fun markDone() { if (done.compareAndSet(false, true)) muxStreamDone(handle) }
        return object : DuplexStream {
            override fun send(data: ByteArray) = stream.send(data)
            override fun receive(): ByteArray? {
                val r = stream.receive()
                if (r == null) markDone()
                return r
            }
            override fun close() {
                try { stream.close() } finally { markDone() }
            }
        }
    }

    private fun muxUdpChannelAdapter(): UdpChannel {
        val handle = muxForNewStream()
        val session = handle.client.openUdpSession()
        handle.active.incrementAndGet()
        val done = AtomicBoolean(false)
        fun markDone() { if (done.compareAndSet(false, true)) muxStreamDone(handle) }
        return object : UdpChannel {
            override fun sendTo(host: String, port: Int, data: ByteArray) {
                // Every datagram can cost the server a subrequest (a DNS
                // fetch); count them all — overcounting only rotates a
                // little earlier, which is the safe direction.
                handle.ops.incrementAndGet()
                session.sendTo(host, port, data)
            }
            override fun receiveFrom(): UdpDatagram? {
                val r = session.receiveFrom()
                if (r == null) markDone()
                return r?.let { UdpDatagram(it.host, it.port, it.data) }
            }
            override fun close() {
                try { session.close() } finally { markDone() }
            }
        }
    }

    // ------------------------------------------------------------------
    // DNSTT (network == "dnstt", VLESS only): one shared DnsttClient
    // session per dialer; every flow is one smux stream on it, and the
    // VLESS handshake runs over that stream. Mirrors the mux lifecycle.
    // ------------------------------------------------------------------

    private fun sharedDnstt(): DnsttClient {
        synchronized(dnsttLock) {
            dnstt?.let { return it }
            val pubKey = decodeHexOrNull(profile.dnsttPubKey)
            if (profile.dnsttPubKey.isNotBlank() && pubKey == null) {
                log("DNSTT: pubkey di profil tidak valid (harus 64 hex) — lanjut mode keyless")
            }
            val endpoint = profile.dnsttResolvers
                .split(',', ' ', ';')
                .firstOrNull { it.isNotBlank() }
                ?.trim()
                ?: DnsttClient.DEFAULT_ENDPOINT
            val c = DnsttClient(
                domain = profile.dnsttDomain.ifBlank { profile.address },
                endpoint = endpoint,
                transportKind = profile.dnsttTransport.ifBlank { "udp" },
                qtype = if (profile.dnsttQtype.equals("SPF", ignoreCase = true)) {
                    DnsttTunnelConn.TYPE_SPF
                } else {
                    DnsCodec.TYPE_TXT
                },
                serverPublicKey = pubKey,
                transportOverride = dnsttTransportOverride,
                log = log
            )
            c.connect() // throws on failure: surfaced, session not cached
            dnstt = c
            return c
        }
    }

    /** One smux stream on the shared DNSTT session; one rebuild retry. */
    private fun dnsttStream(): DuplexStream {
        try {
            return sharedDnstt().openStream()
        } catch (t: Throwable) {
            log("DNSTT: buka stream gagal (${t.javaClass.simpleName}: ${t.message}) — bangun ulang sesi")
            synchronized(dnsttLock) {
                try { dnstt?.close() } catch (ignored: Throwable) { /* ignore */ }
                dnstt = null
            }
            return sharedDnstt().openStream()
        }
    }

    private fun decodeHexOrNull(hex: String): ByteArray? {
        val h = hex.trim()
        if (h.length != 64) return null
        return try {
            ByteArray(32) { i -> h.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        } catch (t: Throwable) {
            null
        }
    }

    override fun openTcp(host: String, port: Int): DuplexStream = openTcp(host, port, ByteArray(0))

    override fun openTcp(host: String, port: Int, firstPayload: ByteArray): DuplexStream {
        val started = System.nanoTime()
        try {
            val stream = openTcpInner(host, port, firstPayload)
            val ms = (System.nanoTime() - started) / 1_000_000
            val n = dialOkCount.incrementAndGet()
            if (n <= 3 || n % 50 == 0) {
                val muxNote = if (profile.mux) "+mux" else ""
                log("Dial OK: ${profile.protocol}$muxNote ke $host:$port via ${profile.address}:${profile.port} ($ms ms)")
            }
            return stream
        } catch (t: Throwable) {
            log("Dial GAGAL: ${profile.protocol} ke $host:$port via ${profile.address}:${profile.port} — ${t.javaClass.simpleName}: ${t.message}")
            throw t
        }
    }

    private fun openTcpInner(host: String, port: Int, firstPayload: ByteArray): DuplexStream {
        if (profile.network == "dnstt") {
            if (profile.protocol != "vless") {
                throw IllegalArgumentException("Transport DNSTT hanya didukung untuk VLESS (profil ini ${profile.protocol})")
            }
            val client = VlessClient(profile) { dnsttStream() }
            client.openTcp(host, port, firstPayload)
            return object : DuplexStream {
                override fun send(data: ByteArray) = client.send(data)
                override fun receive(): ByteArray? = client.receive()
                override fun close() = client.close()
            }
        }
        return when (profile.protocol) {
            "vless" -> if (profile.mux) {
                val handle = muxForNewStream()
                handle.ops.incrementAndGet()
                val stream = handle.client.openStream(host, port)
                if (firstPayload.isNotEmpty()) stream.send(firstPayload)
                muxStreamAdapter(handle, stream)
            } else {
                val client = VlessClient(profile)
                client.openTcp(host, port, firstPayload)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }
            "vmess" -> if (profile.mux) {
                val handle = muxForNewStream()
                handle.ops.incrementAndGet()
                val stream = handle.client.openStream(host, port)
                if (firstPayload.isNotEmpty()) stream.send(firstPayload)
                muxStreamAdapter(handle, stream)
            } else {
                val client = VmessClient(profile)
                client.openTcp(host, port, firstPayload)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }
            "trojan" -> if (profile.mux) {
                val handle = muxForNewStream()
                handle.ops.incrementAndGet()
                val stream = handle.client.openStream(host, port)
                if (firstPayload.isNotEmpty()) stream.send(firstPayload)
                muxStreamAdapter(handle, stream)
            } else {
                val client = TrojanClient(profile)
                client.openTcp(host, port, firstPayload)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }
            else -> throw IllegalArgumentException("Unsupported protocol: ${profile.protocol}")
        }
    }

    /**
     * The VLESS UDP channel: one [VlessClient] bound to the target of its
     * first sendTo (the forwarder creates one channel per flow, whose
     * target never changes). [factory] decides the byte-stream transport:
     * WebSocket by default, a DNSTT smux stream for dnstt profiles.
     */
    private fun vlessUdpChannel(factory: () -> VlessClient): UdpChannel =
        object : UdpChannel {
            private var client: VlessClient? = null
            private var boundHost = ""
            private var boundPort = 0
            @Volatile private var channelClosed = false
            override fun sendTo(host: String, port: Int, data: ByteArray) {
                var c = client
                if (c == null) {
                    c = factory()
                    c.openUdp(host, port)
                    client = c
                    boundHost = host
                    boundPort = port
                }
                c.send(data)
            }
            override fun receiveFrom(): UdpDatagram? {
                // The forwarder starts its pump thread BEFORE the
                // first sendTo() has connected the client; returning
                // null here would be read as EOF and kill the pump,
                // silently starving every forwarded datagram (this
                // was the "DNS repeats forever, Chrome dead" bug:
                // queries went out, answers were never read). Wait
                // for the first sendTo() to create the client.
                while (client == null) {
                    if (channelClosed) return null
                    try { Thread.sleep(5) } catch (e: InterruptedException) { return null }
                }
                val c = client ?: return null
                val data = c.receive() ?: return null
                return UdpDatagram(boundHost, boundPort, data)
            }
            override fun close() {
                channelClosed = true
                try { client?.close() } catch (t: Throwable) { /* ignore */ }
                client = null
            }
        }

    override fun openUdpChannel(): UdpChannel {
        if (profile.network == "dnstt") {
            if (profile.protocol != "vless") {
                throw IllegalArgumentException("Transport DNSTT hanya didukung untuk VLESS (profil ini ${profile.protocol})")
            }
            // VLESS UDP (cmd 2, length-framed datagrams) over a dedicated
            // smux stream on the shared DNSTT session — same channel
            // shape and pump-race fix as the WebSocket path.
            return vlessUdpChannel { VlessClient(profile) { dnsttStream() } }
        }
        return when (profile.protocol) {
            "vless" -> if (profile.mux) {
                muxUdpChannelAdapter()
            } else {
                vlessUdpChannel { VlessClient(profile) }
            }
            "vmess" -> if (profile.mux) {
                muxUdpChannelAdapter()
            } else object : UdpChannel {
                private var client: VmessClient? = null
                private var boundHost = ""
                private var boundPort = 0
                @Volatile private var channelClosed = false
                override fun sendTo(host: String, port: Int, data: ByteArray) {
                    var c = client
                    if (c == null) {
                        c = VmessClient(profile)
                        c.openUdp(host, port)
                        client = c
                        boundHost = host
                        boundPort = port
                    }
                    c.send(data)
                }
                override fun receiveFrom(): UdpDatagram? {
                    // The forwarder starts its pump thread BEFORE the
                    // first sendTo() has connected the client; returning
                    // null here would be read as EOF and kill the pump,
                    // silently starving every forwarded datagram (this
                    // was the "DNS repeats forever, Chrome dead" bug:
                    // queries went out, answers were never read). Wait
                    // for the first sendTo() to create the client.
                    while (client == null) {
                        if (channelClosed) return null
                        try { Thread.sleep(5) } catch (e: InterruptedException) { return null }
                    }
                    val c = client ?: return null
                    val data = c.receive() ?: return null
                    return UdpDatagram(boundHost, boundPort, data)
                    }
                override fun close() {
                    channelClosed = true
                    try { client?.close() } catch (t: Throwable) { /* ignore */ }
                    client = null
                }
            }
            "trojan" -> if (profile.mux) {
                muxUdpChannelAdapter()
            } else object : UdpChannel {
                private var client: TrojanClient? = null
                private var boundHost = ""
                private var boundPort = 0
                @Volatile private var channelClosed = false
                override fun sendTo(host: String, port: Int, data: ByteArray) {
                    var c = client
                    if (c == null) {
                        c = TrojanClient(profile)
                        c.openUdp(host, port)
                        client = c
                        boundHost = host
                        boundPort = port
                    }
                    c.sendDatagram(data)
                }
                override fun receiveFrom(): UdpDatagram? {
                    // The forwarder starts its pump thread BEFORE the
                    // first sendTo() has connected the client; returning
                    // null here would be read as EOF and kill the pump,
                    // silently starving every forwarded datagram (this
                    // was the "DNS repeats forever, Chrome dead" bug:
                    // queries went out, answers were never read). Wait
                    // for the first sendTo() to create the client.
                    while (client == null) {
                        if (channelClosed) return null
                        try { Thread.sleep(5) } catch (e: InterruptedException) { return null }
                    }
                    val c = client ?: return null
                    val data = c.receiveDatagram() ?: return null
                    return UdpDatagram(boundHost, boundPort, data)
                    }
                override fun close() {
                    channelClosed = true
                    try { client?.close() } catch (t: Throwable) { /* ignore */ }
                    client = null
                }
            }
            else -> throw IllegalArgumentException("Unsupported protocol: ${profile.protocol}")
        }
    }

    override fun close() {
        synchronized(muxLock) {
            try { muxHandle?.client?.close() } catch (t: Throwable) { /* ignore */ }
            muxHandle = null
            for (h in retiringMuxes) {
                try { h.client.close() } catch (t: Throwable) { /* ignore */ }
            }
            retiringMuxes.clear()
        }
        synchronized(dnsttLock) {
            try { dnstt?.close() } catch (t: Throwable) { /* ignore */ }
            dnstt = null
        }
    }
}

// ---------------------------------------------------------------------------
// TunForwarder: a minimal IPv4 TCP/UDP stack over a ProxyDialer.
//
// Deliberate simplifications (mirroring small Java tun2socks stacks):
//  - IPv4 only. IPv6 packets are dropped.
//  - No retransmission of our own segments: the TUN is a local virtual
//    interface, packets written to it are delivered reliably; if the peer
//    re-sends, we re-ACK and de-duplicate by sequence number.
//  - Out-of-order client segments are buffered (small, capped) and drained
//    in order; duplicates are trimmed and re-ACKed.
//  - Fragmented IP packets are dropped (TUN MTU keeps them rare).
//  - Incoming checksums are not verified (local, trusted interface).
// ---------------------------------------------------------------------------

private const val PROTO_TCP = 6
private const val PROTO_UDP = 17
private const val PROTO_ICMP = 1

private const val TCP_FIN = 0x01
private const val TCP_SYN = 0x02
private const val TCP_RST = 0x04
private const val TCP_PSH = 0x08
private const val TCP_ACK = 0x10

private const val WINDOW = 65535
private const val MSS = 8460 // TUN MTU 8500 (hev-style): fewer, bigger segments — less per-packet overhead on weak CPUs
private const val UDP_IDLE_MS = 60_000L
private const val FIRST_PAYLOAD_WAIT_MS = 250L
private const val TCP_FIN_GRACE_MS = 10_000L
private const val DNS_PORT = 53
/** A DNS query with no UDP answer for this long is retried over TCP. */
private const val DNS_UDP_TIMEOUT_MS = 5_000L

private fun u16At(b: ByteArray, off: Int): Int =
    ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

private fun u32At(b: ByteArray, off: Int): Int =
    ((b[off].toInt() and 0xFF) shl 24) or ((b[off + 1].toInt() and 0xFF) shl 16) or
        ((b[off + 2].toInt() and 0xFF) shl 8) or (b[off + 3].toInt() and 0xFF)

private fun ipToInt(b: ByteArray, off: Int): Int = u32At(b, off)

private fun ipString(ip: Int): String =
    "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

/** Folding one's-complement sum of 16-bit words over data[offset, offset+length). */
private fun sum16(data: ByteArray, offset: Int, length: Int, initial: Int = 0): Int {
    var sum = initial
    var i = offset
    val end = offset + length
    while (i + 1 < end) {
        sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
        i += 2
    }
    if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
    while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
    return sum
}

private fun checksumOf(sum: Int): Int = sum.inv() and 0xFFFF

private fun put16(b: ByteArray, off: Int, v: Int) {
    b[off] = ((v ushr 8) and 0xFF).toByte()
    b[off + 1] = (v and 0xFF).toByte()
}

private fun put32(b: ByteArray, off: Int, v: Int) {
    b[off] = ((v ushr 24) and 0xFF).toByte()
    b[off + 1] = ((v ushr 16) and 0xFF).toByte()
    b[off + 2] = ((v ushr 8) and 0xFF).toByte()
    b[off + 3] = (v and 0xFF).toByte()
}

private fun pseudoHeaderSum(srcIp: Int, dstIp: Int, protocol: Int, segmentLength: Int): Int {
    var sum = 0
    sum += (srcIp ushr 16) and 0xFFFF
    sum += srcIp and 0xFFFF
    sum += (dstIp ushr 16) and 0xFFFF
    sum += dstIp and 0xFFFF
    sum += protocol
    sum += segmentLength
    while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
    return sum
}

private val ipIdCounter = AtomicInteger(1)

/** Builds a complete IPv4/TCP packet with correct checksums. */
private fun buildTcpPacket(
    srcIp: Int, dstIp: Int, srcPort: Int, dstPort: Int,
    seq: Int, ack: Int, flags: Int, payload: ByteArray,
    options: ByteArray = ByteArray(0)
): ByteArray {
    val tcpHeaderLen = 20 + options.size
    val totalLen = 20 + tcpHeaderLen + payload.size
    val pkt = ByteArray(totalLen)
    // IPv4 header
    pkt[0] = 0x45
    pkt[1] = 0
    put16(pkt, 2, totalLen)
    put16(pkt, 4, ipIdCounter.getAndIncrement() and 0xFFFF)
    put16(pkt, 6, 0x4000) // Don't Fragment
    pkt[8] = 64 // TTL
    pkt[9] = PROTO_TCP.toByte()
    put32(pkt, 12, srcIp)
    put32(pkt, 16, dstIp)
    put16(pkt, 10, checksumOf(sum16(pkt, 0, 20)))
    // TCP header
    val t = 20
    put16(pkt, t, srcPort)
    put16(pkt, t + 2, dstPort)
    put32(pkt, t + 4, seq)
    put32(pkt, t + 8, ack)
    pkt[t + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
    pkt[t + 13] = flags.toByte()
    put16(pkt, t + 14, WINDOW)
    options.copyInto(pkt, t + 20)
    payload.copyInto(pkt, t + tcpHeaderLen)
    val segSum = sum16(pkt, t, tcpHeaderLen + payload.size, pseudoHeaderSum(srcIp, dstIp, PROTO_TCP, tcpHeaderLen + payload.size))
    put16(pkt, t + 16, checksumOf(segSum))
    return pkt
}

/**
 * Builds an ICMP Destination Unreachable (port unreachable) packet quoting
 * the original packet's IP header + first 8 bytes of its payload, addressed
 * back to the original sender as if from the original destination. Used to
 * fast-fail UDP flows whose upstream is a black hole, so apps (Chrome/QUIC)
 * fall back to TCP immediately instead of stalling on silence.
 */
/**
 * Parses a DNS query's first question. Returns (qname, qtype, offset just
 * past the question) or null when the packet is not a plain single-question
 * query (responses, multi-question, compressed or malformed names are left
 * to the normal forwarding path).
 */
private fun parseDnsQuestion(packet: ByteArray): Triple<String, Int, Int>? {
    if (packet.size < 13) return null
    if ((packet[2].toInt() and 0x80) != 0) return null // QR set: not a query
    if (u16At(packet, 4) != 1) return null // QDCOUNT must be exactly 1
    val name = StringBuilder()
    var i = 12
    while (true) {
        if (i >= packet.size) return null
        val len = packet[i].toInt() and 0xFF
        if (len == 0) {
            i++
            break
        }
        if (len > 63 || i + 1 + len > packet.size) return null
        if (name.isNotEmpty()) name.append('.')
        for (j in 0 until len) name.append((packet[i + 1 + j].toInt() and 0xFF).toChar())
        i += 1 + len
    }
    if (i + 4 > packet.size) return null
    return Triple(name.toString(), u16At(packet, i), i + 4)
}

/** Builds an empty NOERROR DNS response (0 answers) for [query]'s question. */
private fun buildEmptyDnsResponse(query: ByteArray, questionEnd: Int): ByteArray {
    val out = ByteArray(questionEnd)
    query.copyInto(out, 0, 0, questionEnd)
    out[2] = (0x80 or (query[2].toInt() and 0x79)).toByte() // QR=1, keep opcode+RD
    out[3] = 0x80.toByte() // RA=1, RCODE=0
    out[6] = 0; out[7] = 0 // ANCOUNT
    out[8] = 0; out[9] = 0 // NSCOUNT
    out[10] = 0; out[11] = 0 // ARCOUNT
    return out
}

/** Formats the 16 IPv6 address bytes at [off] as colon-separated hex groups. */
private fun ipv6String(b: ByteArray, off: Int): String {
    val sb = StringBuilder()
    for (i in 0 until 8) {
        if (i > 0) sb.append(':')
        sb.append(u16At(b, off + i * 2).toString(16))
    }
    return sb.toString()
}

/** Extracts the first A-record answer IP from a DNS response, or null. */
private fun firstAAnswer(dns: ByteArray): String? {
    if (dns.size < 12) return null
    val qd = u16At(dns, 4)
    val an = u16At(dns, 6)
    if (an == 0) return null
    var i = 12
    fun skipName(): Boolean {
        while (true) {
            if (i >= dns.size) return false
            val len = dns[i].toInt() and 0xFF
            if (len == 0) {
                i++
                return true
            }
            if ((len and 0xC0) == 0xC0) {
                i += 2
                return true
            }
            i += 1 + len
        }
    }
    repeat(qd) {
        if (!skipName()) return null
        i += 4
    }
    if (!skipName()) return null
    if (i + 10 > dns.size) return null
    val type = u16At(dns, i)
    val rdlen = u16At(dns, i + 8)
    if (type != 1 || rdlen != 4 || i + 14 > dns.size) return null
    return ipString(ipToInt(dns, i + 10))
}

private fun buildIcmpPortUnreachable(origPacket: ByteArray, ihl: Int, end: Int): ByteArray {
    val quoteLen = minOf(ihl + 8, end)
    val totalLen = 20 + 8 + quoteLen
    val pkt = ByteArray(totalLen)
    pkt[0] = 0x45
    put16(pkt, 2, totalLen)
    put16(pkt, 4, ipIdCounter.getAndIncrement() and 0xFFFF)
    put16(pkt, 6, 0x4000)
    pkt[8] = 64
    pkt[9] = PROTO_ICMP.toByte()
    // src = original destination, dst = original source
    origPacket.copyInto(pkt, 12, 16, 20)
    origPacket.copyInto(pkt, 16, 12, 16)
    put16(pkt, 10, checksumOf(sum16(pkt, 0, 20)))
    // ICMP: type 3 (dest unreachable), code 3 (port unreachable), then 4 unused bytes
    pkt[20] = 3
    pkt[21] = 3
    origPacket.copyInto(pkt, 28, 0, quoteLen)
    put16(pkt, 22, checksumOf(sum16(pkt, 20, totalLen - 20)))
    return pkt
}

/** Our TUN IPv6 address (fd00:d2:2026::1), matching the VpnService Builder. */
private val TUN_IPV6_ADDR = byteArrayOf(
    0xFD.toByte(), 0x00, 0x00, 0xD2.toByte(), 0x20, 0x26, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
)

/**
 * ICMPv6 Destination Unreachable (type 1, code 4 = port unreachable) for
 * an original IPv6 packet, quoting as much of it as fits in 1280 bytes.
 * Source = our TUN address, destination = the original source. The
 * checksum covers the IPv6 pseudo-header (RFC 4443).
 */
private fun buildIcmpv6Unreachable(origPacket: ByteArray): ByteArray? {
    if (origPacket.size < 40) return null
    val quoteLen = minOf(origPacket.size, 1280 - 40 - 8)
    val icmpLen = 8 + quoteLen
    val pkt = ByteArray(40 + icmpLen)
    pkt[0] = 0x60
    put16(pkt, 4, icmpLen)
    pkt[6] = 58 // next header: ICMPv6
    pkt[7] = 64 // hop limit
    TUN_IPV6_ADDR.copyInto(pkt, 8)
    origPacket.copyInto(pkt, 24, 8, 24) // dst = original src
    pkt[40] = 1 // type: destination unreachable
    pkt[41] = 4 // code: port unreachable
    origPacket.copyInto(pkt, 48, 0, quoteLen)
    // Pseudo-header: src(16) dst(16) len(4) zeros(3) next-header(1)=58.
    var sum = sum16(pkt, 8, 32)
    sum += (icmpLen ushr 16) and 0xFFFF
    sum += icmpLen and 0xFFFF
    sum += 58
    while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
    put16(pkt, 42, checksumOf(sum16(pkt, 40, icmpLen, sum)))
    return pkt
}

/** Builds a complete IPv4/UDP packet with correct checksums. */
private fun buildUdpPacket(
    srcIp: Int, dstIp: Int, srcPort: Int, dstPort: Int, payload: ByteArray
): ByteArray {
    val udpLen = 8 + payload.size
    val totalLen = 20 + udpLen
    val pkt = ByteArray(totalLen)
    pkt[0] = 0x45
    pkt[1] = 0
    put16(pkt, 2, totalLen)
    put16(pkt, 4, ipIdCounter.getAndIncrement() and 0xFFFF)
    put16(pkt, 6, 0x4000)
    pkt[8] = 64
    pkt[9] = PROTO_UDP.toByte()
    put32(pkt, 12, srcIp)
    put32(pkt, 16, dstIp)
    put16(pkt, 10, checksumOf(sum16(pkt, 0, 20)))
    val u = 20
    put16(pkt, u, srcPort)
    put16(pkt, u + 2, dstPort)
    put16(pkt, u + 4, udpLen)
    payload.copyInto(pkt, u + 8)
    var csum = checksumOf(sum16(pkt, u, udpLen, pseudoHeaderSum(srcIp, dstIp, PROTO_UDP, udpLen)))
    if (csum == 0) csum = 0xFFFF // a computed zero is transmitted as all-ones
    put16(pkt, u + 6, csum)
    return pkt
}

private data class FlowKey(val srcIp: Int, val srcPort: Int, val dstIp: Int, val dstPort: Int)

class TunForwarder(
    private val dialer: ProxyDialer,
    private val emitPacket: (ByteArray) -> Unit,
    private val log: (String) -> Unit = {},
    /**
     * When true, non-DNS UDP is answered with an ICMP port-unreachable
     * instead of being forwarded. For the Cloudflare Worker fleet: its UDP
     * relay is a black hole (verified: STUN gets silence) and only port 53
     * works (via DoH). Fast-failing makes QUIC-first apps fall back to TCP
     * at once instead of stalling.
     */
    private val fastFailNonDnsUdp: Boolean = false,
    /**
     * When true (the default, and a user setting), UDP to port 443 —
     * QUIC — is fast-failed even on profiles whose UDP otherwise flows,
     * so every app uses TCP. Turn it off only for servers that relay
     * UDP natively (e.g. a VPS): the Cloudflare Worker fleet cannot
     * emit UDP at all, so QUIC there dies silently instead.
     */
    private val rejectUdp443: Boolean = true,
    /**
     * TUN MTU (user setting). The TCP stack's MSS follows it (MTU - 40).
     * Default 8500 (fewer, bigger segments); 1500 is the conservative
     * value every inject app uses — big segments can stall some apps
     * on lossy mobile paths.
     */
    private val tunMtu: Int = 8500
) {
    private val mss: Int = (tunMtu - 40).coerceAtLeast(536)
    private val udpBlockLogCount = AtomicInteger(0)
    private val tcpFlows = ConcurrentHashMap<FlowKey, TcpFlow>()
    private val udpFlows = ConcurrentHashMap<FlowKey, UdpFlow>()
    private val running = AtomicBoolean(false)
    private val emitLock = Object()
    private var sweeper: Thread? = null

    // Diagnostics counters (dial failures are logged for the first few,
    // then as throttled summaries — failures must never be silent, but a
    // dead server must not flood the log either).
    private val tcpDialFailureCount = AtomicInteger(0)
    private val traceFlowCount = AtomicInteger(0)

    // DNS state. dnsUdpFailedDests remembers, per DNS destination
    // ("ip:port"), that UDP failed (throw or timeout) so later queries go
    // straight to DNS-over-TCP. It lives on the forwarder instance, i.e.
    // exactly one VPN session — a reconnect starts with a clean slate.
    private val dnsUdpFailedDests = ConcurrentHashMap<String, Boolean>()
    private val dnsQueryLogCount = AtomicInteger(0)
    private val dnsNameLogCount = AtomicInteger(0)
    private val dnsAnswerLogCount = AtomicInteger(0)
    private val ipv6DropCount = AtomicInteger(0)
    private val flowLogCount = AtomicInteger(0)
    private val flowCloseLogCount = AtomicInteger(0)
    private val dnsAaaaLogCount = AtomicInteger(0)
    private val dnsReplyLogCount = AtomicInteger(0)
    private val dnsFailureCount = AtomicInteger(0)

    fun start() {
        if (!running.compareAndSet(false, true)) return
        sweeper = Thread({
            while (running.get()) {
                try { Thread.sleep(1_000) } catch (e: InterruptedException) { break }
                sweep()
            }
        }, "d2xray-tun-sweeper").apply { isDaemon = true; start() }
    }

    fun stop() {
        running.set(false)
        sweeper?.interrupt()
        sweeper = null
        // Close the dialer FIRST: force-closing the flows below makes their
        // streams error out, and the LB dialer must already be in its
        // closed state so that teardown noise is not recorded as host
        // failures (it used to poison the next session's server health).
        try { dialer.close() } catch (t: Throwable) { /* ignore */ }
        for (flow in tcpFlows.values) flow.forceClose()
        tcpFlows.clear()
        for (flow in udpFlows.values) flow.forceClose()
        udpFlows.clear()
        try { dialer.close() } catch (t: Throwable) { /* ignore */ }
    }

    private fun sweep() {
        val now = System.currentTimeMillis()
        for ((key, flow) in udpFlows) {
            // DNS-over-TCP watchdog: a DNS query that got no UDP answer in
            // time is re-served over TCP, and the destination is remembered
            // as UDP-broken for the rest of this session.
            if (key.dstPort == DNS_PORT) {
                val expired = flow.expireDnsQueries(now, DNS_UDP_TIMEOUT_MS)
                for (payload in expired) {
                    dnsUdpFailedDests[dnsDestKey(key.dstIp, key.dstPort)] = true
                    noteDnsFailure("timeout UDP ke ${ipString(key.dstIp)}:${key.dstPort} (>5 dtk tanpa jawaban)")
                    log("DNS via TCP (UDP gagal): ${ipString(key.dstIp)}:${key.dstPort}")
                    if (payload.size >= 2) flow.noteTcpAnswered(u16At(payload, 0))
                    serveDnsViaTcp(key, payload)
                }
            }
            if (now - flow.lastActivityMs > UDP_IDLE_MS) {
                if (udpFlows.remove(key, flow)) flow.forceClose()
            }
        }
        for ((key, flow) in tcpFlows) {
            val finAt = flow.finSentAtMs
            if (finAt > 0 && now - finAt > TCP_FIN_GRACE_MS && !flow.clientFin) {
                if (tcpFlows.remove(key, flow)) flow.forceClose()
            }
        }
    }

    // ------------------------------------------------------------------
    // DNS helpers
    // ------------------------------------------------------------------

    private fun dnsDestKey(dstIp: Int, dstPort: Int): String = "${ipString(dstIp)}:$dstPort"

    /** Counts a DNS failure; logs the first few and a throttled summary after that. */
    private fun noteDnsFailure(detail: String) {
        val n = dnsFailureCount.incrementAndGet()
        if (n <= 5 || n % 10 == 0) log("DNS gagal ($n): $detail")
    }

    private fun logDnsQuery(dstIp: Int, dstPort: Int, viaTcp: Boolean) {
        val n = dnsQueryLogCount.incrementAndGet()
        if (n <= 5) log("DNS query -> ${ipString(dstIp)}:$dstPort via ${if (viaTcp) "TCP" else "UDP"}")
    }

    private fun logDnsReply(srcIp: Int, srcPort: Int, bytes: Int) {
        val n = dnsReplyLogCount.incrementAndGet()
        if (n <= 3) log("DNS reply <- ${ipString(srcIp)}:$srcPort ($bytes byte)")
    }

    /**
     * DNS-over-TCP fallback (RFC 1035 §4.2.2 framing: a 2-byte length
     * prefix in both directions) through the dialer's normal TCP path.
     * The answer is injected back to the client as an ordinary UDP reply
     * packet from the DNS server. Runs on its own thread.
     */
    private fun serveDnsViaTcp(key: FlowKey, query: ByteArray) {
        Thread({
            var stream: DuplexStream? = null
            try {
                stream = dialer.openTcp(ipString(key.dstIp), key.dstPort)
                val framed = ByteArray(2 + query.size)
                framed[0] = ((query.size ushr 8) and 0xFF).toByte()
                framed[1] = (query.size and 0xFF).toByte()
                query.copyInto(framed, 2)
                stream.send(framed)
                var buf = ByteArray(0)
                while (buf.size < 2) {
                    val chunk = stream.receive()
                        ?: throw IOException("DNS/TCP: koneksi tutup sebelum header panjang")
                    buf += chunk
                }
                val len = u16At(buf, 0)
                if (len <= 0) throw IOException("DNS/TCP: panjang jawaban tidak valid ($len)")
                while (buf.size < 2 + len) {
                    val chunk = stream.receive()
                        ?: throw IOException("DNS/TCP: koneksi tutup di tengah jawaban")
                    buf += chunk
                }
                val answer = buf.copyOfRange(2, 2 + len)
                emit(buildUdpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort, answer))
                logDnsReply(key.dstIp, key.dstPort, answer.size)
            } catch (t: Throwable) {
                noteDnsFailure("DNS/TCP ke ${ipString(key.dstIp)}:${key.dstPort}: ${t.javaClass.simpleName}: ${t.message}")
            } finally {
                try { stream?.close() } catch (t: Throwable) { /* ignore */ }
            }
        }, "d2xray-dns-tcp").apply { isDaemon = true; start() }
    }

    private fun emit(packet: ByteArray) {
        synchronized(emitLock) { emitPacket(packet) }
    }

    /** Entry point for one raw packet read from the TUN. Called from the single TUN reader thread. */
    fun onPacket(packet: ByteArray) {
        if (packet.size < 20) return
        if ((packet[0].toInt() ushr 4) == 6) {
            // IPv6 captured by the Builder's ::/0 route: the stack is
            // IPv4-only. Do NOT drop silently — a silently dropped SYN
            // makes the app wait out its full connect timeout before
            // falling back to IPv4 (FB's photo CDN is IPv6-preferred;
            // this stall is what made photos "never load"). Answer with
            // an ICMPv6 Destination Unreachable instead, so the app
            // fails over to IPv4 instantly. No errors about errors:
            // skip ICMPv6 originals and multicast destinations.
            val n = ipv6DropCount.incrementAndGet()
            if (n <= 8 && packet.size >= 40) {
                log("IPv6 masuk TUN (ditolak ICMPv6) #$n: ${ipv6String(packet, 8)} -> ${ipv6String(packet, 24)} nextHdr=${packet[6].toInt() and 0xFF}")
            }
            if (packet.size >= 40 &&
                (packet[6].toInt() and 0xFF) != 58 &&
                (packet[24].toInt() and 0xFF) != 0xFF
            ) {
                buildIcmpv6Unreachable(packet)?.let { emit(it) }
            }
            return
        }
        if ((packet[0].toInt() ushr 4) != 4) return // IPv4 only
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || packet.size < ihl) return
        val totalLen = u16At(packet, 2)
        val end = if (totalLen in ihl..packet.size) totalLen else packet.size
        val frag = u16At(packet, 6)
        if ((frag and 0x1FFF) != 0 || (frag and 0x2000) != 0) return // fragmented: dropped
        val srcIp = ipToInt(packet, 12)
        val dstIp = ipToInt(packet, 16)
        when (packet[9].toInt() and 0xFF) {
            PROTO_TCP -> handleTcp(packet, ihl, end, srcIp, dstIp)
            PROTO_UDP -> handleUdp(packet, ihl, end, srcIp, dstIp)
            else -> { /* ICMP and everything else: ignored */ }
        }
    }

    // ------------------------------------------------------------------
    // TCP
    // ------------------------------------------------------------------

    private fun handleTcp(packet: ByteArray, ihl: Int, end: Int, srcIp: Int, dstIp: Int) {
        if (end - ihl < 20) return
        val srcPort = u16At(packet, ihl)
        val dstPort = u16At(packet, ihl + 2)
        val seq = u32At(packet, ihl + 4)
        val ack = u32At(packet, ihl + 8)
        val tcpHdrLen = ((packet[ihl + 12].toInt() and 0xFF) ushr 4) * 4
        if (tcpHdrLen < 20 || ihl + tcpHdrLen > end) return
        val flags = packet[ihl + 13].toInt() and 0xFF
        val payload = packet.copyOfRange(ihl + tcpHdrLen, end)
        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)

        if (flags and TCP_SYN != 0 && flags and TCP_ACK == 0) {
            val existing = tcpFlows[key]
            if (existing != null) {
                // SYN retransmission (same ISN): re-send our SYN-ACK.
                if (existing.clientIsn == seq && !existing.closed) existing.sendSynAck()
                return
            }
            val flow = TcpFlow(key, seq)
            tcpFlows[key] = flow
            flow.trace("SYN isn=$seq")
            if (flow.traceId > 10) {
                val fn = flowLogCount.incrementAndGet()
                if (fn <= 40) log("FLOW TCP baru: ${ipString(dstIp)}:$dstPort")
            }
            flow.sendSynAck()
            flow.startSession()
            return
        }

        val flow = tcpFlows[key]
        if (flow == null) {
            // No state: answer with RST (unless the packet is itself a RST).
            if (flags and TCP_RST == 0) sendStrayRst(srcIp, srcPort, dstIp, dstPort, seq, ack, flags, payload.size)
            return
        }
        flow.onSegment(seq, ack, flags, payload)
    }

    private fun sendStrayRst(srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, seq: Int, ack: Int, flags: Int, payloadLen: Int) {
        val rst = if (flags and TCP_ACK != 0) {
            buildTcpPacket(dstIp, srcIp, dstPort, srcPort, ack, 0, TCP_RST, ByteArray(0))
        } else {
            var ackVal = seq + payloadLen
            if (flags and TCP_SYN != 0) ackVal += 1
            if (flags and TCP_FIN != 0) ackVal += 1
            buildTcpPacket(dstIp, srcIp, dstPort, srcPort, 0, ackVal, TCP_RST or TCP_ACK, ByteArray(0))
        }
        emit(rst)
    }

    private inner class TcpFlow(val key: FlowKey, val clientIsn: Int) {
        // v0.2.3 diagnostics: trace the first flows end-to-end (handshake,
        // per-segment disposition, pump totals, close reason) so an on-device
        // log shows exactly where a flow dies.
        val traceId: Int = traceFlowCount.incrementAndGet()
        val tracing: Boolean = traceId <= 10
        var segCount = 0
        var upBytes = 0
        var downBytes = 0
        fun trace(msg: String) {
            if (tracing) log("TRACE#$traceId ${ipString(key.dstIp)}:${key.dstPort} $msg")
        }
        val lock = Object()
        var clientNext: Int = clientIsn + 1 // next seq expected from the client (guarded by lock)
        val ourIsn: Int = Random.nextInt()
        var ourNext: Int = ourIsn + 1 // next seq we will send (guarded by lock)
        var established = false
        var clientFin = false
        var serverEof = false
        var serverFinSent = false
        var finSentAtMs: Long = 0
        @Volatile var closed = false
        @Volatile var stream: DuplexStream? = null
        private val sendQueue = LinkedBlockingQueue<ByteArray>()
        private val pending = TreeMap<Int, ByteArray>() // out-of-order segments by seq (guarded by lock)
        private var pendingBytes = 0

        private val closeMarker = ByteArray(0)

        fun sendSynAck() {
            val mssOption = byteArrayOf(2, 4, ((mss ushr 8) and 0xFF).toByte(), (mss and 0xFF).toByte())
            emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                ourIsn, clientNext, TCP_SYN or TCP_ACK, ByteArray(0), mssOption))
        }

        private fun sendAckLocked() {
            emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                ourNext, clientNext, TCP_ACK, ByteArray(0)))
        }

        private fun sendFinLocked() {
            if (serverFinSent) return
            serverFinSent = true
            finSentAtMs = System.currentTimeMillis()
            emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                ourNext, clientNext, TCP_FIN or TCP_ACK, ByteArray(0)))
            ourNext += 1
        }

        private fun sendRstLocked() {
            emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                ourNext, clientNext, TCP_RST or TCP_ACK, ByteArray(0)))
        }

        /** Starts the connect + up-pump thread; the down-pump spawns once connected. */
        fun startSession() {
            Thread({
                // Give the client's first payload (e.g. a TLS ClientHello) a
                // short window to arrive so it rides WITH the proxy header in
                // the first WebSocket message, like Xray sends it — one round
                // trip less per flow. Server-speaks-first flows (SSH) just
                // pay this small delay once at connect time.
                val first = try {
                    sendQueue.poll(FIRST_PAYLOAD_WAIT_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
                } catch (e: InterruptedException) {
                    null
                }
                if (first === closeMarker) {
                    onServerEof()
                    return@Thread
                }
                val firstPayload = first ?: ByteArray(0)
                val s = try {
                    dialer.openTcp(ipString(key.dstIp), key.dstPort, firstPayload)
                } catch (t: Throwable) {
                    val n = tcpDialFailureCount.incrementAndGet()
                    if (n <= 5 || n % 20 == 0) {
                        log("d2xray: TCP ${ipString(key.dstIp)}:${key.dstPort} dial failed ($n): ${t.javaClass.simpleName}: ${t.message}")
                    }
                    synchronized(lock) {
                        if (!closed) sendRstLocked()
                    }
                    forceClose()
                    return@Thread
                }
                stream = s
                if (closed) {
                    try { s.close() } catch (t: Throwable) { /* ignore */ }
                    return@Thread
                }
                Thread({ downPump(s) }, "d2xray-tcp-down").apply { isDaemon = true; start() }
                upPump(s)
            }, "d2xray-tcp-up").apply { isDaemon = true; start() }
        }

        private val createdAtMs = System.currentTimeMillis()
        @Volatile private var closeReason = ""
        @Volatile private var streamClosedByUs = false
        private fun noteCloseReason(reason: String) {
            if (closeReason.isEmpty()) closeReason = reason
        }

        /** Client payload (queued by onSegment) -> proxy stream. */
        private fun upPump(s: DuplexStream) {
            try {
                while (true) {
                    val item = sendQueue.take()
                    if (item === closeMarker) { trace("up-pump: closeMarker (client FIN) -> closing stream"); break }
                    s.send(item)
                    upBytes += item.size
                }
            } catch (t: Throwable) {
                if (!closed && !streamClosedByUs) {
                    noteCloseReason("error kirim ke server: ${t.javaClass.simpleName}: ${t.message}")
                    log("d2xray: TCP ${ipString(key.dstIp)}:${key.dstPort} up-pump error: ${t.javaClass.simpleName}: ${t.message}")
                }
            } finally {
                try { s.close() } catch (t: Throwable) { /* ignore */ }
                onServerEof()
            }
        }

        /** Proxy stream -> TUN packets. */
        private fun downPump(s: DuplexStream) {
            try {
                var chunkNo = 0
                while (true) {
                    val chunk = s.receive()
                    if (chunk == null) { noteCloseReason("server nutup (EOF)"); trace("down-pump: receive()=null (peer closed) downBytes=$downBytes"); break }
                    if (chunk.isEmpty()) continue
                    chunkNo++
                    downBytes += chunk.size
                    if (chunkNo <= 6) trace("down chunk#$chunkNo ${chunk.size}B total=$downBytes")
                    var off = 0
                    while (off < chunk.size) {
                        val n = minOf(mss, chunk.size - off)
                        val part = chunk.copyOfRange(off, off + n)
                        synchronized(lock) {
                            if (closed) return
                            emit(buildTcpPacket(key.dstIp, key.srcIp, key.dstPort, key.srcPort,
                                ourNext, clientNext, TCP_PSH or TCP_ACK, part))
                            ourNext += n
                        }
                        off += n
                    }
                }
            } catch (t: Throwable) {
                // Stream read failed: treat as EOF. When WE closed the
                // stream (client FIN/RST teardown), the blocked read throws
                // "Socket closed" as a pure echo — that is a normal close,
                // not an error, and must not be logged as one.
                if (!closed && !streamClosedByUs) {
                    noteCloseReason("error dari server: ${t.javaClass.simpleName}: ${t.message}")
                    log("d2xray: TCP ${ipString(key.dstIp)}:${key.dstPort} down-pump error: ${t.javaClass.simpleName}: ${t.message}")
                }
            } finally {
                onServerEof()
            }
        }

        /** The proxy side is done (EOF or error): send our FIN and maybe finish. */
        private fun onServerEof() {
            synchronized(lock) {
                if (closed) return
                serverEof = true
                noteCloseReason(if (clientFin) "tutup normal (FIN dua arah)" else "server nutup duluan (EOF)")
                sendFinLocked()
                if (clientFin) finalizeCloseLocked()
            }
        }

        fun onSegment(seq: Int, ack: Int, flags: Int, payload: ByteArray) {
            synchronized(lock) {
                if (closed) return
                if (segCount < 16) {
                    segCount++
                    val fl = StringBuilder()
                    if (flags and TCP_SYN != 0) fl.append('S')
                    if (flags and TCP_ACK != 0) fl.append('A')
                    if (flags and TCP_PSH != 0) fl.append('P')
                    if (flags and TCP_FIN != 0) fl.append('F')
                    if (flags and TCP_RST != 0) fl.append('R')
                    trace("seg#$segCount flags=$fl seqRel=${seq - clientIsn} ackRel=${ack - ourIsn} len=${payload.size} diff=${seq - clientNext} est=$established")
                }
                if (flags and TCP_RST != 0) {
                    trace("RST from client -> finalizeClose")
                    noteCloseReason("RST dari app")
                
                    finalizeCloseLocked()
                    return
                }
                if (payload.isEmpty() && established && seq - clientNext < 0) {
                    // TCP keepalive probe (seq below the next expected
                    // byte): answer with an ACK, otherwise the peer keeps
                    // probing and may eventually abandon the flow.
                    sendAckLocked()
                }
                if (!established && flags and TCP_ACK != 0 && ack == ourNext) {
                    established = true
                }
                var consumedPayload = 0
                if (payload.isNotEmpty()) {
                    consumedPayload = handlePayloadLocked(seq, payload)
                }
                if (flags and TCP_FIN != 0) {
                    val finSeq = seq + consumedPayload
                    if (finSeq == clientNext && !clientFin) {
                        clientFin = true
                        noteCloseReason("app nutup (FIN)")
                        trace("client FIN accepted (finSeq ok)")
                        clientNext += 1
                        sendAckLocked()
                        if (serverEof) {
                            // FIN already sent by onServerEof; both sides done.
                            finalizeCloseLocked()
                        } else {
                            // Close the stream: the down-pump sees EOF and
                            // sends our FIN (see onServerEof).
                            sendQueue.offer(closeMarker)
                            streamClosedByUs = true
                            try { stream?.close() } catch (t: Throwable) { /* ignore */ }
                        }
                    } else if (!clientFin) {
                        sendAckLocked() // duplicate / early FIN: just re-ACK
                    }
                }
            }
        }

        /** Returns how many of [payload]'s bytes were positioned at seq (for FIN accounting). */
        private fun handlePayloadLocked(seq: Int, payload: ByteArray): Int {
            val diff = seq - clientNext
            when {
                diff == 0 -> {
                    deliverLocked(payload)
                    drainPendingLocked()
                    sendAckLocked()
                }
                diff > 0 -> {
                    if (pendingBytes + payload.size <= 64 * 1024 && !pending.containsKey(seq)) {
                        pending[seq] = payload
                        pendingBytes += payload.size
                    }
                    sendAckLocked() // duplicate ACK: signals the gap
                }
                else -> {
                    val overlap = -diff
                    if (overlap < payload.size) {
                        deliverLocked(payload.copyOfRange(overlap, payload.size))
                        drainPendingLocked()
                    }
                    sendAckLocked()
                }
            }
            return payload.size
        }

        private fun deliverLocked(data: ByteArray) {
            clientNext += data.size
            sendQueue.offer(data)
        }

        private fun drainPendingLocked() {
            while (true) {
                val seg = pending.remove(clientNext) ?: break
                pendingBytes -= seg.size
                deliverLocked(seg)
            }
            // Trim/drop segments that are now fully in the past.
            val it = pending.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (e.key - clientNext < 0) {
                    pendingBytes -= e.value.size
                    it.remove()
                }
            }
        }

        private fun finalizeCloseLocked() {
            if (closed) return
            closed = true
            streamClosedByUs = true
            val fc = flowCloseLogCount.incrementAndGet()
            if (fc <= 120) {
                log("FLOW tutup: ${ipString(key.dstIp)}:${key.dstPort} (${closeReason.ifEmpty { "tidak tercatat" }}, up=${upBytes}B, down=${downBytes}B, umur=${(System.currentTimeMillis() - createdAtMs) / 1000}s)")
            }
            tcpFlows.remove(key, this)
            try { stream?.close() } catch (t: Throwable) { /* ignore */ }
            sendQueue.offer(closeMarker)
        }

        fun forceClose() {
            noteCloseReason("dipaksa tutup (VPN berhenti/sweeper)")
            synchronized(lock) { finalizeCloseLocked() }
        }
    }

    // ------------------------------------------------------------------
    // UDP
    // ------------------------------------------------------------------

    private fun handleUdp(packet: ByteArray, ihl: Int, end: Int, srcIp: Int, dstIp: Int) {
        if (end - ihl < 8) return
        val srcPort = u16At(packet, ihl)
        val dstPort = u16At(packet, ihl + 2)
        val udpLen = u16At(packet, ihl + 4)
        val payloadEnd = if (udpLen in 8..(end - ihl)) ihl + udpLen else end
        val payload = packet.copyOfRange(ihl + 8, payloadEnd)
        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)
        val isDns = dstPort == DNS_PORT

        if (isDns) {
            val question = parseDnsQuestion(payload)
            if (question != null) {
                val (qname, qtype, qEnd) = question
                if (qtype == 28) {
                    // AAAA (IPv6) query: this TUN is IPv4-only, so a real
                    // AAAA answer would send apps (Chrome above all) chasing
                    // IPv6 addresses that can never be routed here. Answer
                    // locally with an empty NOERROR so the app uses A.
                    val n = dnsAaaaLogCount.incrementAndGet()
                    if (n <= 5) log("DNS $qname AAAA -> dijawab kosong lokal (TUN IPv4-only)")
                    emit(buildUdpPacket(dstIp, srcIp, dstPort, srcPort, buildEmptyDnsResponse(payload, qEnd)))
                    return
                }
                val n = dnsNameLogCount.incrementAndGet()
                if (n <= 80) log("DNS tanya: $qname (type $qtype)")
            }
        }

        if (!isDns && (fastFailNonDnsUdp || (rejectUdp443 && dstPort == 443))) {
            val n = udpBlockLogCount.incrementAndGet()
            if (n <= 5) {
                if (dstPort == 443 && !fastFailNonDnsUdp) {
                    log("UDP 443 (QUIC) ditolak (fast-fail ICMP): ${ipString(dstIp)}:443 — pengaturan Reject UDP 443 aktif, app fallback TCP")
                } else {
                    log("UDP non-DNS diblokir (fast-fail ICMP): ${ipString(dstIp)}:$dstPort — app dipaksa fallback TCP")
                }
            }
            emit(buildIcmpPortUnreachable(packet, ihl, end))
            return
        }

        // DNS destination already known to be UDP-broken this session:
        // straight to DNS-over-TCP, no UDP attempt.
        if (isDns && dnsUdpFailedDests.containsKey(dnsDestKey(dstIp, dstPort))) {
            logDnsQuery(dstIp, dstPort, viaTcp = true)
            serveDnsViaTcp(key, payload)
            return
        }
        if (isDns) logDnsQuery(dstIp, dstPort, viaTcp = false)

        var flow = udpFlows[key]
        if (flow == null) {
            val created = try {
                UdpFlow(key)
            } catch (t: Throwable) {
                if (isDns) {
                    noteDnsFailure("buka channel UDP ke ${ipString(dstIp)}:$dstPort: ${t.javaClass.simpleName}: ${t.message}")
                    dnsUdpFailedDests[dnsDestKey(dstIp, dstPort)] = true
                    log("DNS via TCP (UDP gagal): ${ipString(dstIp)}:$dstPort")
                    serveDnsViaTcp(key, payload)
                } else {
                    log("d2xray: UDP ${ipString(dstIp)}:$dstPort dial failed: ${t.javaClass.simpleName}: ${t.message}")
                }
                return
            }
            val prev = udpFlows.putIfAbsent(key, created)
            if (prev != null) {
                flow = prev
            } else {
                flow = created
                created.start()
            }
        }
        flow.lastActivityMs = System.currentTimeMillis()
        if (isDns) flow.trackDnsQuery(payload)
        try {
            flow.channel.sendTo(ipString(dstIp), dstPort, payload)
        } catch (t: Throwable) {
            if (isDns) {
                noteDnsFailure("kirim UDP ke ${ipString(dstIp)}:$dstPort: ${t.javaClass.simpleName}: ${t.message}")
                dnsUdpFailedDests[dnsDestKey(dstIp, dstPort)] = true
                log("DNS via TCP (UDP gagal): ${ipString(dstIp)}:$dstPort")
                if (udpFlows.remove(key, flow)) flow.forceClose()
                serveDnsViaTcp(key, payload)
            } else {
                log("d2xray: UDP ${ipString(dstIp)}:$dstPort send failed: ${t.javaClass.simpleName}: ${t.message}")
                if (udpFlows.remove(key, flow)) flow.forceClose()
            }
        }
    }

    private class PendingDnsQuery(val payload: ByteArray, val sentAtMs: Long)

    private inner class UdpFlow(val key: FlowKey) {
        val channel: UdpChannel = dialer.openUdpChannel()
        @Volatile var lastActivityMs: Long = System.currentTimeMillis()
        @Volatile var closed = false

        // DNS bookkeeping (only used when key.dstPort == DNS_PORT): queries
        // awaiting a UDP answer, by DNS transaction ID, and IDs already
        // answered via the TCP fallback (late UDP duplicates get dropped).
        private val pendingDns = ConcurrentHashMap<Int, PendingDnsQuery>()
        private val tcpAnsweredDns = ConcurrentHashMap<Int, Long>()

        fun trackDnsQuery(payload: ByteArray) {
            if (key.dstPort != DNS_PORT || payload.size < 2) return
            pendingDns[u16At(payload, 0)] = PendingDnsQuery(payload, System.currentTimeMillis())
        }

        fun noteTcpAnswered(dnsId: Int) {
            tcpAnsweredDns[dnsId] = System.currentTimeMillis()
        }

        /** Removes and returns the payloads of DNS queries unanswered for > [timeoutMs]. */
        fun expireDnsQueries(nowMs: Long, timeoutMs: Long): List<ByteArray> {
            if (key.dstPort != DNS_PORT || pendingDns.isEmpty()) return emptyList()
            val out = mutableListOf<ByteArray>()
            val it = pendingDns.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (nowMs - e.value.sentAtMs > timeoutMs) {
                    out.add(e.value.payload)
                    it.remove()
                }
            }
            return out
        }

        fun start() {
            Thread({
                try {
                    while (!closed) {
                        val datagram = channel.receiveFrom() ?: break
                        lastActivityMs = System.currentTimeMillis()
                        // Replies are addressed from the flow's target back
                        // to the client; per-flow channels only ever carry
                        // this target's traffic. If the channel reports an
                        // IP-literal source (mux), prefer it.
                        var srcIp = key.dstIp
                        var srcPort = key.dstPort
                        if (datagram.port > 0 && AddrCodec.isIpv4Literal(datagram.host)) {
                            srcIp = AddrCodec.ipv4Bytes(datagram.host)
                                .fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }
                            srcPort = datagram.port
                        }
                        if (key.dstPort == DNS_PORT && datagram.data.size >= 2) {
                            val dnsId = u16At(datagram.data, 0)
                            if (tcpAnsweredDns.remove(dnsId) != null) {
                                // Late duplicate: the TCP fallback already
                                // answered this query; don't inject it twice.
                                continue
                            }
                            pendingDns.remove(dnsId)
                            logDnsReply(srcIp, srcPort, datagram.data.size)
                            val an = dnsAnswerLogCount.incrementAndGet()
                            if (an <= 20) {
                                val a = firstAAnswer(datagram.data)
                                if (a != null) log("DNS jawab A: $a")
                            }
                        }
                        emit(buildUdpPacket(srcIp, key.srcIp, srcPort, key.srcPort, datagram.data))
                    }
                } catch (t: Throwable) {
                    // Channel failed: session over.
                    if (!closed) {
                        if (key.dstPort == DNS_PORT) {
                            noteDnsFailure("channel UDP dari ${ipString(key.dstIp)}:${key.dstPort}: ${t.javaClass.simpleName}: ${t.message}")
                        } else {
                            log("d2xray: UDP ${ipString(key.dstIp)}:${key.dstPort} pump error: ${t.javaClass.simpleName}: ${t.message}")
                        }
                    }
                } finally {
                    udpFlows.remove(key, this)
                }
            }, "d2xray-udp-pump").apply { isDaemon = true; start() }
        }

        fun forceClose() {
            closed = true
            try { channel.close() } catch (t: Throwable) { /* ignore */ }
        }
    }
}
