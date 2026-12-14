package com.d2xray.app

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/**
 * Trojan client (protocol written from scratch, trojan-go spec):
 *
 *   request  = SHA224(password) as 56 lowercase hex chars (ASCII) | CRLF |
 *              command(1) | address (SOCKS5-style) | port(2, BE) | CRLF | payload
 *   command 1 = TCP, 3 = UDP. Address types: 1 IPv4, 3 domain, 4 IPv6.
 *
 * TCP is a raw pipe after the header; there is no response header.
 * UDP: every packet on the stream is
 *   address | port | length(2, BE) | CRLF | payload
 * (implemented per spec; see BUILD_NOTES for gateway testing status).
 *
 * Transport is WebSocket only in this stage (WsTransport).
 */
class TrojanClient(private val profile: Profile) {

    private var ws: WsTransport? = null
    private var udpMode = false
    private var udpTargetHost: String = ""
    private var udpTargetPort: Int = 0
    private var rxBuf = ByteArray(0)

    fun openTcp(targetHost: String, targetPort: Int, firstPayload: ByteArray = ByteArray(0)) {
        check(ws == null) { "TrojanClient is already open" }
        udpMode = false
        val transport = newTransport()
        transport.connect()
        // Header and first payload go out as ONE WebSocket message: stream
        // gateways sniff the protocol from the first chunk.
        transport.send(buildHeader(profile.credential, udp = false, targetHost, targetPort) + firstPayload)
        ws = transport
    }

    fun openUdp(targetHost: String, targetPort: Int) {
        check(ws == null) { "TrojanClient is already open" }
        udpMode = true
        udpTargetHost = targetHost
        udpTargetPort = targetPort
        val transport = newTransport()
        transport.connect()
        transport.send(buildHeader(profile.credential, udp = true, targetHost, targetPort))
        ws = transport
    }

    /** TCP mode only: send raw stream bytes. */
    fun send(data: ByteArray) {
        val transport = ws ?: throw IllegalStateException("TrojanClient is not open")
        check(!udpMode) { "Use sendDatagram() in UDP mode" }
        transport.send(data)
    }

    /** TCP mode: next chunk of the stream. Null = closed. */
    fun receive(): ByteArray? {
        val transport = ws ?: throw IllegalStateException("TrojanClient is not open")
        check(!udpMode) { "Use receiveDatagram() in UDP mode" }
        return transport.receive()
    }

    /** UDP mode: send one packet to the target given to openUdp(). */
    fun sendDatagram(data: ByteArray) = sendDatagram(udpTargetHost, udpTargetPort, data)

    fun sendDatagram(targetHost: String, targetPort: Int, data: ByteArray) {
        val transport = ws ?: throw IllegalStateException("TrojanClient is not open")
        check(udpMode) { "sendDatagram() requires UDP mode" }
        require(data.size <= 0xFFFF) { "Datagram too large" }
        val out = ByteArrayOutputStream()
        out.write(AddrCodec.encodeSocks(targetHost))
        out.write((targetPort ushr 8) and 0xFF)
        out.write(targetPort and 0xFF)
        out.write((data.size ushr 8) and 0xFF)
        out.write(data.size and 0xFF)
        out.write(CRLF)
        out.write(data)
        transport.send(out.toByteArray())
    }

    /** UDP mode: next packet's payload (its per-packet address header is parsed and dropped). */
    fun receiveDatagram(): ByteArray? {
        val transport = ws ?: throw IllegalStateException("TrojanClient is not open")
        check(udpMode) { "receiveDatagram() requires UDP mode" }
        while (true) {
            val addrLen = AddrCodec.socksBlockLength(rxBuf, 0)
            if (addrLen == -2) throw IllegalStateException("Bad address type in Trojan UDP packet")
            if (addrLen > 0 && rxBuf.size >= addrLen + 2 + 2) {
                val payloadLen = ((rxBuf[addrLen].toInt() and 0xFF) shl 8) or (rxBuf[addrLen + 1].toInt() and 0xFF)
                val total = addrLen + 2 + 2 + payloadLen // addr block (incl. port) + len + CRLF + payload
                if (rxBuf.size >= total) {
                    val payload = rxBuf.copyOfRange(addrLen + 2 + 2, total)
                    rxBuf = rxBuf.copyOfRange(total, rxBuf.size)
                    return payload
                }
            }
            val msg = transport.receive() ?: return null
            rxBuf += msg
        }
    }

    fun close() {
        try { ws?.close() } catch (t: Throwable) { /* ignore */ }
        ws = null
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
        private val CRLF = byteArrayOf(0x0D, 0x0A)

        /** SHA-224 of the password, lowercase hex (56 chars) — the trojan auth token. */
        fun sha224Hex(password: String): String {
            val digest = MessageDigest.getInstance("SHA-224")
                .digest(password.toByteArray(Charsets.UTF_8))
            val sb = StringBuilder(56)
            for (b in digest) sb.append("%02x".format(b.toInt() and 0xFF))
            return sb.toString()
        }

        fun buildHeader(password: String, udp: Boolean, targetHost: String, targetPort: Int): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(sha224Hex(password).toByteArray(Charsets.US_ASCII))
            out.write(CRLF)
            out.write(if (udp) 3 else 1)
            out.write(AddrCodec.encodeSocks(targetHost))
            out.write((targetPort ushr 8) and 0xFF)
            out.write(targetPort and 0xFF)
            out.write(CRLF)
            return out.toByteArray()
        }
    }
}
