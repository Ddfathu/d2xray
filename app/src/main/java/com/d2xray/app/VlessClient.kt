package com.d2xray.app

import java.io.ByteArrayOutputStream
import java.net.InetAddress

/** Shared target-address encoding helpers for the proxy protocol clients. */
internal object AddrCodec {
    fun isIpv4Literal(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && p.toInt() <= 255 }
    }

    fun isIpv6Literal(host: String): Boolean = host.contains(':')

    fun ipv4Bytes(host: String): ByteArray =
        ByteArray(4) { i -> host.split('.')[i].toInt().toByte() }

    fun ipv6Bytes(host: String): ByteArray = InetAddress.getByName(host).address

    /** VLESS address block: type 1 = IPv4, 2 = domain (len-prefixed), 3 = IPv6. */
    fun encodeVless(host: String): ByteArray {
        val out = ByteArrayOutputStream()
        when {
            isIpv4Literal(host) -> { out.write(1); out.write(ipv4Bytes(host)) }
            isIpv6Literal(host) -> { out.write(3); out.write(ipv6Bytes(host)) }
            else -> {
                val b = host.toByteArray(Charsets.UTF_8)
                require(b.size <= 255) { "Domain too long" }
                out.write(2); out.write(b.size); out.write(b)
            }
        }
        return out.toByteArray()
    }

    /** SOCKS5-style address block (Trojan): type 1 = IPv4, 3 = domain, 4 = IPv6. */
    fun encodeSocks(host: String): ByteArray {
        val out = ByteArrayOutputStream()
        when {
            isIpv4Literal(host) -> { out.write(1); out.write(ipv4Bytes(host)) }
            isIpv6Literal(host) -> { out.write(4); out.write(ipv6Bytes(host)) }
            else -> {
                val b = host.toByteArray(Charsets.UTF_8)
                require(b.size <= 255) { "Domain too long" }
                out.write(3); out.write(b.size); out.write(b)
            }
        }
        return out.toByteArray()
    }

    /** Length of a SOCKS5-style address block starting at [offset] in [buf], or -1 if incomplete. */
    fun socksBlockLength(buf: ByteArray, offset: Int): Int {
        if (offset >= buf.size) return -1
        return when (buf[offset].toInt() and 0xFF) {
            1 -> 1 + 4 + 2
            3 -> {
                if (offset + 1 >= buf.size) -1 else 1 + 1 + (buf[offset + 1].toInt() and 0xFF) + 2
            }
            4 -> 1 + 16 + 2
            else -> -2
        }
    }
}

/**
 * VLESS client (protocol written from scratch, Xray "VLESS" request format):
 *
 *   request  = version(1)=0 | uuid(16) | addonLen(1)=0 | command(1) | port(2, BE) | address | payload
 *   command 1 = TCP, 2 = UDP. Address types: 1 IPv4, 2 domain, 3 IPv6.
 *   response = version(1) | addonLen(1) | payload...   (2-byte header, skipped once)
 *
 * UDP over the stream is framed: every datagram is prefixed with its 2-byte
 * big-endian length, in both directions.
 *
 * Transport is WebSocket by default; with a streamProvider the same
 * handshake/framing runs over any DuplexStream (DNSTT smux streams).
 */
class VlessClient(
    private val profile: Profile,
    private val streamProvider: (() -> DuplexStream)? = null
) {

    private var stream: DuplexStream? = null
    private var udpMode = false
    private var responseHeaderStripped = false
    private var rxBuf = ByteArray(0)

    fun openTcp(targetHost: String, targetPort: Int, firstPayload: ByteArray = ByteArray(0)) {
        open(command = 1, targetHost = targetHost, targetPort = targetPort, firstPayload = firstPayload)
    }

    fun openUdp(targetHost: String, targetPort: Int) {
        open(command = 2, targetHost = targetHost, targetPort = targetPort, firstPayload = ByteArray(0))
    }

    private fun open(command: Int, targetHost: String, targetPort: Int, firstPayload: ByteArray) {
        check(stream == null) { "VlessClient is already open" }
        udpMode = command == 2
        // Default path: a fresh WebSocket. With a streamProvider (e.g. a
        // DNSTT smux stream) the byte stream is already connected — the
        // VLESS handshake runs over it exactly the same way.
        val s: DuplexStream = if (streamProvider != null) {
            streamProvider.invoke()
        } else {
            val transport = newTransport()
            transport.connect()
            object : DuplexStream {
                override fun send(data: ByteArray) = transport.send(data)
                override fun receive(): ByteArray? = transport.receive()
                override fun close() = transport.close()
            }
        }
        val header = buildRequestHeader(command, targetHost, targetPort)
        // Header and first payload go out as ONE message: stream
        // gateways sniff the protocol from the first chunk.
        s.send(header + firstPayload)
        stream = s
    }

    /** TCP mode: send raw stream bytes. UDP mode: send one framed datagram. */
    fun send(data: ByteArray) {
        val transport = stream ?: throw IllegalStateException("VlessClient is not open")
        if (udpMode) {
            require(data.size <= 0xFFFF) { "Datagram too large" }
            val framed = ByteArray(2 + data.size)
            framed[0] = ((data.size ushr 8) and 0xFF).toByte()
            framed[1] = (data.size and 0xFF).toByte()
            data.copyInto(framed, 2)
            transport.send(framed)
        } else {
            transport.send(data)
        }
    }

    /**
     * TCP mode: next chunk of the stream (VLESS response header stripped on
     * the first call). UDP mode: next complete datagram. Null = closed.
     */
    fun receive(): ByteArray? {
        val transport = stream ?: throw IllegalStateException("VlessClient is not open")
        // The 2-byte VLESS response header precedes ALL data, in TCP and UDP
        // mode alike. Strip it exactly once before either path consumes bytes:
        // in UDP mode it otherwise parses as a zero-length datagram and the
        // real first datagram (e.g. a DNS answer) is silently shifted.
        if (!responseHeaderStripped) {
            if (!stripResponseHeader(transport)) return null
        }
        if (udpMode) return receiveDatagram(transport)
        if (rxBuf.isNotEmpty()) {
            val out = rxBuf
            rxBuf = ByteArray(0)
            return out
        }
        return transport.receive()
    }

    /** Buffers messages until at least the 2 header bytes are present, then drops them. False = stream closed first. */
    private fun stripResponseHeader(transport: DuplexStream): Boolean {
        while (rxBuf.size < 2) {
            val msg = transport.receive() ?: return false
            rxBuf += msg
        }
        rxBuf = rxBuf.copyOfRange(2, rxBuf.size)
        responseHeaderStripped = true
        return true
    }

    private fun receiveDatagram(transport: DuplexStream): ByteArray? {
        while (true) {
            if (rxBuf.size >= 2) {
                val len = ((rxBuf[0].toInt() and 0xFF) shl 8) or (rxBuf[1].toInt() and 0xFF)
                if (rxBuf.size >= 2 + len) {
                    val datagram = rxBuf.copyOfRange(2, 2 + len)
                    rxBuf = rxBuf.copyOfRange(2 + len, rxBuf.size)
                    return datagram
                }
            }
            val msg = transport.receive() ?: return null
            rxBuf += msg
        }
    }

    fun close() {
        try { stream?.close() } catch (t: Throwable) { /* ignore */ }
        stream = null
    }

    private fun newTransport(): WsTransport {
        if (profile.network != "ws") {
            throw IllegalArgumentException("d2xray stage 1-2 supports WebSocket transport only, profile uses '${profile.network}'")
        }
        if (profile.security == "reality") {
            throw IllegalArgumentException("REALITY is not supported by the from-scratch client")
        }
        return WsTransport(
            host = profile.address,
            port = profile.port,
            useTls = profile.security == "tls",
            path = profile.path.ifBlank { "/" },
            hostHeader = profile.host,
            sni = profile.sni,
            connectTimeoutMs = WsTransport.FRONT_CONNECT_TIMEOUT_MS
        )
    }

    companion object {
        fun buildRequestHeader(command: Int, uuid: String, targetHost: String, targetPort: Int): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(0) // version
            out.write(uuidToBytes(uuid))
            out.write(0) // addon length
            out.write(command)
            out.write((targetPort ushr 8) and 0xFF)
            out.write(targetPort and 0xFF)
            out.write(AddrCodec.encodeVless(targetHost))
            return out.toByteArray()
        }

        fun uuidToBytes(uuid: String): ByteArray {
            val hex = uuid.replace("-", "")
            require(hex.length == 32) { "Invalid UUID: $uuid" }
            return ByteArray(16) { i ->
                hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
        }
    }

    private fun buildRequestHeader(command: Int, targetHost: String, targetPort: Int): ByteArray =
        buildRequestHeader(command, profile.credential, targetHost, targetPort)
}
