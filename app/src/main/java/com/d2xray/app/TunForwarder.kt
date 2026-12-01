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
    fun openUdpChannel(): UdpChannel
    /** Releases shared resources (the shared mux connection, if any). */
    fun close()
}

/** Builds the protocol clients for one [Profile]. */
class ProfileDialer(
    private val profile: Profile,
    private val log: (String) -> Unit = {}
) : ProxyDialer {

    private val muxLock = Object()
    private var mux: MuxClient? = null
    private val dialOkCount = AtomicInteger(0)

    /** The shared mux connection (VLESS or VMess carrier), created lazily. */
    private fun sharedMux(): MuxClient {
        synchronized(muxLock) {
            mux?.let { return it }
            val m = when (profile.protocol) {
                "vless" -> MuxClient(profile, log)
                "vmess" -> MuxClient.overVmess(profile, log)
                else -> throw IllegalArgumentException("Mux is not supported for ${profile.protocol}")
            }
            m.connect() // throws on failure: surfaced to the caller, no fallback
            mux = m
            return m
        }
    }

    private fun muxStreamAdapter(stream: MuxClient.MuxStream): DuplexStream =
        object : DuplexStream {
            override fun send(data: ByteArray) = stream.send(data)
            override fun receive(): ByteArray? = stream.receive()
            override fun close() = stream.close()
        }

    private fun muxUdpChannelAdapter(): UdpChannel {
        val session = sharedMux().openUdpSession()
        return object : UdpChannel {
            override fun sendTo(host: String, port: Int, data: ByteArray) =
                session.sendTo(host, port, data)
            override fun receiveFrom(): UdpDatagram? =
                session.receiveFrom()?.let { UdpDatagram(it.host, it.port, it.data) }
            override fun close() = session.close()
        }
    }

    override fun openTcp(host: String, port: Int): DuplexStream {
        val started = System.nanoTime()
        try {
            val stream = openTcpInner(host, port)
            val ms = (System.nanoTime() - started) / 1_000_000
            val n = dialOkCount.incrementAndGet()
            if (n <= 3 || n % 50 == 0) {
                val muxNote = if (profile.mux && (profile.protocol == "vless" || profile.protocol == "vmess")) "+mux" else ""
                log("Dial OK: ${profile.protocol}$muxNote ke $host:$port via ${profile.address}:${profile.port} ($ms ms)")
            }
            return stream
        } catch (t: Throwable) {
            log("Dial GAGAL: ${profile.protocol} ke $host:$port via ${profile.address}:${profile.port} — ${t.javaClass.simpleName}: ${t.message}")
            throw t
        }
    }

    private fun openTcpInner(host: String, port: Int): DuplexStream {
        return when (profile.protocol) {
            "vless" -> if (profile.mux) {
                muxStreamAdapter(sharedMux().openStream(host, port))
            } else {
                val client = VlessClient(profile)
                client.openTcp(host, port)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }
            "vmess" -> if (profile.mux) {
                muxStreamAdapter(sharedMux().openStream(host, port))
            } else {
                val client = VmessClient(profile)
                client.openTcp(host, port)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }
            "trojan" -> {
                val client = TrojanClient(profile)
                client.openTcp(host, port)
                object : DuplexStream {
                    override fun send(data: ByteArray) = client.send(data)
                    override fun receive(): ByteArray? = client.receive()
                    override fun close() = client.close()
                }
            }
            else -> throw IllegalArgumentException("Unsupported protocol: ${profile.protocol}")
        }
    }

    override fun openUdpChannel(): UdpChannel {
        return when (profile.protocol) {
            "vless" -> if (profile.mux) {
                muxUdpChannelAdapter()
            } else {
                object : UdpChannel {
                    private var client: VlessClient? = null
                    private var boundHost = ""
                    private var boundPort = 0
                    override fun sendTo(host: String, port: Int, data: ByteArray) {
                        var c = client
                        if (c == null) {
                            c = VlessClient(profile)
                            c.openUdp(host, port)
                            client = c
                            boundHost = host
                            boundPort = port
                        }
                        c.send(data)
                    }
                    override fun receiveFrom(): UdpDatagram? {
                        val c = client ?: return null
                        val data = c.receive() ?: return null
                        return UdpDatagram(boundHost, boundPort, data)
                    }
                    override fun close() {
                        try { client?.close() } catch (t: Throwable) { /* ignore */ }
                        client = null
                    }
                }
            }
            "vmess" -> if (profile.mux) {
                muxUdpChannelAdapter()
            } else object : UdpChannel {
                private var client: VmessClient? = null
                private var boundHost = ""
                private var boundPort = 0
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
                    val c = client ?: return null
                    val data = c.receive() ?: return null
                    return UdpDatagram(boundHost, boundPort, data)
                }
                override fun close() {
                    try { client?.close() } catch (t: Throwable) { /* ignore */ }
                    client = null
                }
            }
            "trojan" -> object : UdpChannel {
                private var client: TrojanClient? = null
                private var boundHost = ""
                private var boundPort = 0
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
                    val c = client ?: return null
                    val data = c.receiveDatagram() ?: return null
                    return UdpDatagram(boundHost, boundPort, data)
                }
                override fun close() {
                    try { client?.close() } catch (t: Throwable) { /* ignore */ }
                    client = null
                }
            }
            else -> throw IllegalArgumentException("Unsupported protocol: ${profile.protocol}")
        }
    }

    override fun close() {
        synchronized(muxLock) {
            try { mux?.close() } catch (t: Throwable) { /* ignore */ }
            mux = null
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
private const val MSS = 1400
private const val UDP_IDLE_MS = 60_000L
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
    private val fastFailNonDnsUdp: Boolean = false
) {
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
            val mssOption = byteArrayOf(2, 4, ((MSS ushr 8) and 0xFF).toByte(), (MSS and 0xFF).toByte())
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
                val s = try {
                    dialer.openTcp(ipString(key.dstIp), key.dstPort)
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
                if (!closed) {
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
                    if (chunk == null) { trace("down-pump: receive()=null (peer closed) downBytes=$downBytes"); break }
                    if (chunk.isEmpty()) continue
                    chunkNo++
                    downBytes += chunk.size
                    if (chunkNo <= 6) trace("down chunk#$chunkNo ${chunk.size}B total=$downBytes")
                    var off = 0
                    while (off < chunk.size) {
                        val n = minOf(MSS, chunk.size - off)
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
                // Stream read failed: treat as EOF.
                if (!closed) {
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
                
                    finalizeCloseLocked()
                    return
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
            tcpFlows.remove(key, this)
            try { stream?.close() } catch (t: Throwable) { /* ignore */ }
            sendQueue.offer(closeMarker)
        }

        fun forceClose() {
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

        if (fastFailNonDnsUdp && !isDns) {
            val n = udpBlockLogCount.incrementAndGet()
            if (n <= 5) log("UDP non-DNS diblokir (fast-fail ICMP): ${ipString(dstIp)}:$dstPort — app dipaksa fallback TCP")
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
