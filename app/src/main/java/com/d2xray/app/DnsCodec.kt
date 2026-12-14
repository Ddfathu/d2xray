package com.d2xray.app

import java.io.ByteArrayOutputStream
import java.security.SecureRandom

/**
 * DNS wire codec for the DNSTT client, mirroring bamsoftware dnstt's
 * dns package and dnstt-client/dns.go:
 *  - base32 (RFC 4648 std alphabet, lowercase, no padding) for query names
 *  - TXT query construction (flags 0x0100, one EDNS OPT advertising 4096)
 *  - response parsing (compression pointers supported) + TXT RDATA codec
 *  - turbotunnel upstream blob framing ([ClientID][segments])
 *  - downstream payload packing ([uint16 BE len][packet]...)
 *  - dnsNameCapacity / client MTU computation
 */
object DnsCodec {

    const val TYPE_TXT = 16
    const val TYPE_OPT = 41
    const val CLASS_IN = 1

    // ------------------------------------------------------------------
    // Base32 (RFC 4648, no padding, lowercase output)
    // ------------------------------------------------------------------

    private const val B32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
    private val B32_REVERSE = IntArray(128) { -1 }.apply {
        for (i in B32_ALPHABET.indices) {
            this[B32_ALPHABET[i].code] = i
            this[B32_ALPHABET[i].uppercaseChar().code] = i
        }
    }

    fun base32Encode(data: ByteArray): String {
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var i = 0
        while (i < data.size) {
            val chunk = minOf(5, data.size - i)
            var bits = 0L
            for (j in 0 until chunk) bits = (bits shl 8) or (data[i + j].toLong() and 0xff)
            val outChars = (chunk * 8 + 4) / 5
            val totalBits = outChars * 5
            bits = bits shl (totalBits - chunk * 8)
            for (j in outChars - 1 downTo 0) {
                sb.append(B32_ALPHABET[((bits ushr (j * 5)) and 0x1f).toInt()])
            }
            i += chunk
        }
        return sb.toString()
    }

    fun base32Decode(s: String): ByteArray {
        val clean = s.trimEnd('=')
        val out = ByteArrayOutputStream(clean.length * 5 / 8)
        var acc = 0L
        var accBits = 0
        for (ch in clean) {
            require(ch.code < 128 && B32_REVERSE[ch.code] >= 0) { "invalid base32 char: $ch" }
            acc = (acc shl 5) or B32_REVERSE[ch.code].toLong()
            accBits += 5
            if (accBits >= 8) {
                accBits -= 8
                out.write(((acc ushr accBits) and 0xff).toInt())
            }
        }
        return out.toByteArray()
    }

    // ------------------------------------------------------------------
    // Names
    // ------------------------------------------------------------------

    /** Splits a dotted domain into labels: "t.example.com" -> [t, example, com]. */
    fun domainLabels(domain: String): List<String> =
        domain.trim().trimEnd('.').split('.').filter { it.isNotEmpty() }

    /** Splits an encoded string into <=63-byte labels (greedy chunks). */
    fun splitLabels(encoded: String): List<String> {
        if (encoded.isEmpty()) return emptyList()
        val out = ArrayList<String>()
        var i = 0
        while (i < encoded.length) {
            val n = minOf(63, encoded.length - i)
            out.add(encoded.substring(i, i + n))
            i += n
        }
        return out
    }

    /** Full query name labels for a blob under [domain]. */
    fun queryName(domain: String, blob: ByteArray): List<String> =
        splitLabels(base32Encode(blob)) + domainLabels(domain)

    fun writeName(out: ByteArrayOutputStream, labels: List<String>) {
        for (label in labels) {
            require(label.length <= 63) { "label too long: ${label.length}" }
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
    }

    /** Reads a possibly-compressed name; returns labels and the offset just past it. */
    fun readName(wire: ByteArray, start: Int): Pair<List<String>, Int> {
        val labels = ArrayList<String>()
        var off = start
        var next = -1
        var jumps = 0
        while (true) {
            require(off < wire.size) { "name runs past end of message" }
            val len = wire[off].toInt() and 0xff
            when {
                len == 0 -> {
                    if (next < 0) next = off + 1
                    return labels to next
                }
                len and 0xc0 == 0xc0 -> {
                    require(off + 1 < wire.size) { "truncated compression pointer" }
                    val ptr = ((len and 0x3f) shl 8) or (wire[off + 1].toInt() and 0xff)
                    if (next < 0) next = off + 2
                    require(++jumps <= 10) { "compression pointer loop" }
                    off = ptr
                }
                len and 0xc0 == 0 -> {
                    require(off + 1 + len <= wire.size) { "label runs past end of message" }
                    labels.add(String(wire, off + 1, len, Charsets.US_ASCII))
                    off += 1 + len
                }
                else -> throw IllegalArgumentException("reserved label bits set")
            }
        }
    }

    fun nameToString(labels: List<String>): String = labels.joinToString(".")

    /** True if [name] ends with [domain]'s labels (case-insensitive). */
    fun nameEndsWithDomain(name: List<String>, domain: String): Boolean {
        val dl = domainLabels(domain)
        if (name.size < dl.size) return false
        val tail = name.subList(name.size - dl.size, name.size)
        return tail.indices.all { tail[it].equals(dl[it], ignoreCase = true) }
    }

    // ------------------------------------------------------------------
    // Messages
    // ------------------------------------------------------------------

    data class Question(val name: List<String>, val qtype: Int, val qclass: Int)

    data class RR(
        val name: List<String>, val type: Int, val rrClass: Int,
        val ttl: Long, val rdata: ByteArray,
        /** Offset of this RR's RDATA inside the original wire message (0 when unknown). */
        val rdataOffset: Int = 0
    ) {
        override fun equals(other: Any?): Boolean =
            other is RR && name == other.name && type == other.type &&
                rrClass == other.rrClass && ttl == other.ttl && rdata.contentEquals(other.rdata)
        override fun hashCode(): Int =
            31 * (31 * (31 * name.hashCode() + type) + rrClass) + rdata.contentHashCode()
    }

    class Message(
        val id: Int,
        val flags: Int,
        val questions: List<Question>,
        val answers: List<RR>,
        val additionals: List<RR>,
        /** The raw wire bytes this message was parsed from (for name decoding in RDATA). */
        val wire: ByteArray = ByteArray(0)
    ) {
        val isResponse: Boolean get() = flags and 0x8000 != 0
        val rcode: Int get() = flags and 0x0f
    }

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 8) and 0xff)
        out.write(v and 0xff)
    }

    private fun writeU32(out: ByteArrayOutputStream, v: Long) {
        out.write(((v ushr 24) and 0xff).toInt())
        out.write(((v ushr 16) and 0xff).toInt())
        out.write(((v ushr 8) and 0xff).toInt())
        out.write((v and 0xff).toInt())
    }

    /** Builds a TXT query exactly like dnstt-client: flags 0x0100, one question, one EDNS OPT (4096). */
    fun buildQuery(id: Int, nameLabels: List<String>, qtype: Int = TYPE_TXT): ByteArray {
        val out = ByteArrayOutputStream()
        writeU16(out, id)
        writeU16(out, 0x0100)
        writeU16(out, 1) // QDCOUNT
        writeU16(out, 0) // ANCOUNT
        writeU16(out, 0) // NSCOUNT
        writeU16(out, 1) // ARCOUNT (the OPT RR)
        writeName(out, nameLabels)
        writeU16(out, qtype)
        writeU16(out, CLASS_IN)
        // OPT RR: root name, TYPE=41, CLASS=4096 (advertised UDP size), TTL=0, RDLEN=0
        out.write(0)
        writeU16(out, TYPE_OPT)
        writeU16(out, 4096)
        writeU32(out, 0)
        writeU16(out, 0)
        return out.toByteArray()
    }

    fun parseMessage(wire: ByteArray): Message {
        require(wire.size >= 12) { "DNS message too short" }
        fun u16(off: Int): Int =
            ((wire[off].toInt() and 0xff) shl 8) or (wire[off + 1].toInt() and 0xff)
        fun u32(off: Int): Long =
            ((wire[off].toLong() and 0xff) shl 24) or ((wire[off + 1].toLong() and 0xff) shl 16) or
                ((wire[off + 2].toLong() and 0xff) shl 8) or (wire[off + 3].toLong() and 0xff)
        val id = u16(0)
        val flags = u16(2)
        val qd = u16(4)
        val an = u16(6)
        val ns = u16(8)
        val ar = u16(10)
        var off = 12
        val questions = ArrayList<Question>()
        repeat(qd) {
            val (name, next) = readName(wire, off)
            off = next
            questions.add(Question(name, u16(off), u16(off + 2)))
            off += 4
        }
        fun readRRs(count: Int): List<RR> {
            val out = ArrayList<RR>()
            repeat(count) {
                val (name, next) = readName(wire, off)
                off = next
                val type = u16(off)
                val cls = u16(off + 2)
                val ttl = u32(off + 4)
                val rdlen = u16(off + 8)
                off += 10
                require(off + rdlen <= wire.size) { "RDATA runs past end of message" }
                out.add(RR(name, type, cls, ttl, wire.copyOfRange(off, off + rdlen), off))
                off += rdlen
            }
            return out
        }
        val answers = readRRs(an)
        readRRs(ns) // authority: parsed and discarded (dnstt responses carry none)
        val additionals = readRRs(ar)
        return Message(id, flags, questions, answers, additionals, wire)
    }

    // ------------------------------------------------------------------
    // TXT RDATA codec (dns.EncodeRDataTXT / DecodeRDataTXT)
    // ------------------------------------------------------------------

    /** Encodes a payload as TXT RDATA: 255-byte character-strings, length-prefixed. */
    fun encodeRDataTXT(payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var i = 0
        if (payload.isEmpty()) {
            out.write(0)
            return out.toByteArray()
        }
        while (i < payload.size) {
            val n = minOf(255, payload.size - i)
            out.write(n)
            out.write(payload, i, n)
            i += n
        }
        return out.toByteArray()
    }

    /** Decodes TXT RDATA by concatenating its character-strings. */
    fun decodeRDataTXT(rdata: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var i = 0
        while (i < rdata.size) {
            val n = rdata[i].toInt() and 0xff
            require(i + 1 + n <= rdata.size) { "TXT string runs past end of RDATA" }
            out.write(rdata, i + 1, n)
            i += 1 + n
        }
        return out.toByteArray()
    }

    // ------------------------------------------------------------------
    // Capacity / MTU (dnstt-client dnsNameCapacity)
    // ------------------------------------------------------------------

    fun dnsNameCapacity(domain: String): Int {
        var capacity = 255 - 1 // null terminator
        for (label in domainLabels(domain)) {
            capacity -= label.length + 1
        }
        capacity = capacity * 63 / 64 // label length octets
        capacity = capacity * 5 / 8 // base32 expansion
        return capacity
    }

    /** Upstream KCP MTU for [domain]: capacity - 8 (ClientID) - 1 (pad prefix) - 3 (padding) - 1 (len prefix). */
    fun clientMtu(domain: String): Int = dnsNameCapacity(domain) - 13

    // ------------------------------------------------------------------
    // Downstream payload packing ([uint16 BE len][packet]...)
    // ------------------------------------------------------------------

    fun packDownstream(packets: List<ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        for (p in packets) {
            writeU16(out, p.size)
            out.write(p)
        }
        return out.toByteArray()
    }

    /** Extracts packets until the buffer is exhausted; a truncated tail stops parsing (dnstt nextPacket). */
    fun unpackDownstream(buf: ByteArray): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        var off = 0
        while (true) {
            if (off + 2 > buf.size) break
            val len = ((buf[off].toInt() and 0xff) shl 8) or (buf[off + 1].toInt() and 0xff)
            if (off + 2 + len > buf.size) break
            out.add(buf.copyOfRange(off + 2, off + 2 + len))
            off += 2 + len
        }
        return out
    }
}

/**
 * Registry of the 40 DNSTT QTypes the fork xray-custom server supports,
 * with the downstream RDATA codec for each. Every format below was pinned
 * by wire capture against the real fork core (2026-12-10, all 40 types,
 * captures in qtype40/captures/, verifier qtype40/scripts/verify40.py —
 * 100% of captured answer RRs decode to valid packed downstream):
 *
 *  - STRINGS_RAW: payload = concatenated TXT character-strings, raw bytes.
 *  - RAW: payload = the whole RDATA.
 *  - OFFSET_RAW: payload = RDATA after a fixed-size record header.
 *  - RRSIG: 18-byte fixed header + signer name (root in practice), payload after it.
 *  - NAME1 / NAME2: payload is base32, split per-name, carried in the
 *    label(s) of one / two domain names inside RDATA (after [param] fixed
 *    bytes: MX-style u16 preference, SRV's 3 u16s, PX's u16). The tunnel
 *    domain labels trail each name and are stripped before decoding; each
 *    name's chunk is base32-decoded separately and the bytes concatenated.
 *  - STRINGS_B32: payload is base32 TEXT split across character-strings
 *    (HINFO's two strings; URI's target strings after its 4-byte head).
 *  - NAPTR: order/pref (4 B) + flags string, then the base32 text split
 *    across the service + regexp strings; replacement name ignored.
 *  - CAA: flags(1) + tag string; the value is the base32 text itself.
 *
 * [capacity] is the fork server's downstream capacity (max packed bytes
 * per response) from its startup table — identical for domains
 * t.example.com and slow.dfathu1.web.id. It is informational for the
 * client (the server picks segment sizes); the client's own upstream
 * MTU is unchanged (DnsCodec.clientMtu).
 */
object DnsttQTypes {

    enum class Family { STRINGS_RAW, RAW, OFFSET_RAW, RRSIG, NAME1, NAME2, STRINGS_B32, NAPTR, CAA }

    data class Info(
        val name: String,
        val type: Int,
        val capacity: Int,
        val family: Family,
        /** Fixed RDATA bytes before the payload / first name / first string. */
        val param: Int = 0
    )

    val ALL: List<Info> = listOf(
        Info("NS", 2, 156, Family.NAME1),
        Info("MD", 3, 156, Family.NAME1),
        Info("MF", 4, 156, Family.NAME1),
        Info("CNAME", 5, 156, Family.NAME1),
        Info("SOA", 6, 156, Family.NAME1),
        Info("MB", 7, 156, Family.NAME1),
        Info("MG", 8, 156, Family.NAME1),
        Info("MR", 9, 156, Family.NAME1),
        Info("NULL", 10, 938, Family.RAW),
        Info("WKS", 11, 933, Family.OFFSET_RAW, 5),
        Info("PTR", 12, 156, Family.NAME1),
        Info("HINFO", 13, 318, Family.STRINGS_B32, 0),
        Info("MINFO", 14, 312, Family.NAME2),
        Info("MX", 15, 156, Family.NAME1, 2),
        Info("TXT", 16, 934, Family.STRINGS_RAW),
        Info("RP", 17, 312, Family.NAME2),
        Info("AFSDB", 18, 156, Family.NAME1, 2),
        Info("RT", 21, 156, Family.NAME1, 2),
        Info("PX", 26, 312, Family.NAME2, 2),
        Info("SRV", 33, 156, Family.NAME1, 6),
        Info("NAPTR", 35, 318, Family.NAPTR),
        Info("KX", 36, 156, Family.NAME1, 2),
        Info("CERT", 37, 933, Family.OFFSET_RAW, 5),
        Info("DNAME", 39, 156, Family.NAME1),
        Info("DS", 43, 934, Family.OFFSET_RAW, 4),
        Info("SSHFP", 44, 936, Family.OFFSET_RAW, 2),
        Info("IPSECKEY", 45, 935, Family.OFFSET_RAW, 3),
        Info("RRSIG", 46, 919, Family.RRSIG),
        Info("NSEC", 47, 156, Family.NAME1),
        Info("DNSKEY", 48, 934, Family.OFFSET_RAW, 4),
        Info("DHCID", 49, 938, Family.RAW),
        Info("TLSA", 52, 935, Family.OFFSET_RAW, 3),
        Info("SMIMEA", 53, 935, Family.OFFSET_RAW, 3),
        Info("HIP", 55, 255, Family.OFFSET_RAW, 4),
        Info("CDS", 59, 934, Family.OFFSET_RAW, 4),
        Info("CDNSKEY", 60, 934, Family.OFFSET_RAW, 4),
        Info("OPENPGPKEY", 61, 938, Family.RAW),
        Info("SPF", 99, 934, Family.STRINGS_RAW),
        Info("URI", 256, 159, Family.STRINGS_B32, 4),
        Info("CAA", 257, 581, Family.CAA)
    )

    val NAMES: List<String> = ALL.map { it.name }
    private val byName = ALL.associateBy { it.name }
    private val byType = ALL.associateBy { it.type }

    fun info(name: String?): Info? = name?.let { byName[it.uppercase()] }
    fun info(type: Int): Info? = byType[type]
    fun numericFor(name: String?): Int = info(name)?.type ?: DnsCodec.TYPE_TXT
    fun nameFor(type: Int): String = info(type)?.name ?: "TXT"

    /** Concatenates the character-strings starting at [start] in [rdata]; null on truncation. */
    private fun concatStrings(rdata: ByteArray, start: Int): ByteArray? {
        val out = ByteArrayOutputStream()
        var i = start
        while (i < rdata.size) {
            val n = rdata[i].toInt() and 0xff
            if (i + 1 + n > rdata.size) return null
            out.write(rdata, i + 1, n)
            i += 1 + n
        }
        return out.toByteArray()
    }

    /** Decodes one name-encoded chunk: labels of the name at [wireOff], minus the tunnel domain. */
    private fun decodeNameChunk(wire: ByteArray, wireOff: Int, domain: String): Pair<ByteArray, Int> {
        val (labels, next) = DnsCodec.readName(wire, wireOff)
        val dl = DnsCodec.domainLabels(domain)
        val body = if (labels.size >= dl.size &&
            labels.subList(labels.size - dl.size, labels.size)
                .indices.all { labels[labels.size - dl.size + it].equals(dl[it], ignoreCase = true) }
        ) {
            labels.subList(0, labels.size - dl.size)
        } else {
            labels
        }
        return DnsCodec.base32Decode(body.joinToString("")) to next
    }

    /**
     * Extracts the packed downstream payload from one answer RR of a
     * DNSTT response. [wire] is the full response message (needed for
     * possibly-compressed names inside RDATA). Returns null when the RR
     * cannot be decoded (the caller skips it, KCP retransmits).
     */
    fun decodeDownstream(wire: ByteArray, rr: DnsCodec.RR, domain: String): ByteArray? {
        val info = info(rr.type) ?: return null
        val rdata = rr.rdata
        return try {
            when (info.family) {
                Family.STRINGS_RAW -> DnsCodec.decodeRDataTXT(rdata)
                Family.RAW -> rdata
                Family.OFFSET_RAW ->
                    if (rdata.size >= info.param) rdata.copyOfRange(info.param, rdata.size) else null
                Family.RRSIG -> {
                    // 18 fixed bytes, then the signer name; payload follows the name.
                    if (rr.rdataOffset <= 0 || wire.isEmpty()) {
                        if (rdata.size >= 19) rdata.copyOfRange(19, rdata.size) else null
                    } else {
                        val (_, next) = DnsCodec.readName(wire, rr.rdataOffset + 18)
                        val start = next - rr.rdataOffset
                        if (start in 0..rdata.size) rdata.copyOfRange(start, rdata.size) else null
                    }
                }
                Family.NAME1 -> {
                    if (rr.rdataOffset <= 0) null
                    else decodeNameChunk(wire, rr.rdataOffset + info.param, domain).first
                }
                Family.NAME2 -> {
                    if (rr.rdataOffset <= 0) null
                    else {
                        val (first, next) = decodeNameChunk(wire, rr.rdataOffset + info.param, domain)
                        val (second, _) = decodeNameChunk(wire, next, domain)
                        first + second
                    }
                }
                Family.STRINGS_B32 -> {
                    val text = concatStrings(rdata, info.param) ?: return null
                    DnsCodec.base32Decode(String(text, Charsets.US_ASCII))
                }
                Family.NAPTR -> {
                    var i = 4 // order + preference
                    if (i >= rdata.size) return null
                    i += 1 + (rdata[i].toInt() and 0xff) // flags string
                    val text = ByteArrayOutputStream()
                    repeat(2) {
                        if (i < rdata.size) {
                            val n = rdata[i].toInt() and 0xff
                            if (i + 1 + n > rdata.size) return null
                            text.write(rdata, i + 1, n)
                            i += 1 + n
                        }
                    }
                    DnsCodec.base32Decode(String(text.toByteArray(), Charsets.US_ASCII))
                }
                Family.CAA -> {
                    if (rdata.size < 2) return null
                    val start = 2 + (rdata[1].toInt() and 0xff)
                    if (start > rdata.size) return null
                    DnsCodec.base32Decode(String(rdata, start, rdata.size - start, Charsets.US_ASCII))
                }
            }
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Test-side mirror of the fork server's RDATA encoders (same formats
     * as pinned by capture): builds RDATA carrying [payload] for [info]
     * under tunnel [domain]. Used by the JVM harness fake server and by
     * DnsResponseBuilder; NOT used on the client receive path.
     */
    fun encodeDownstream(info: Info, payload: ByteArray, domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        fun stringsRaw(bytes: ByteArray) {
            var i = 0
            if (bytes.isEmpty()) {
                out.write(0)
                return
            }
            while (i < bytes.size) {
                val n = minOf(255, bytes.size - i)
                out.write(n)
                out.write(bytes, i, n)
                i += n
            }
        }
        fun stringsText(text: String) = stringsRaw(text.toByteArray(Charsets.US_ASCII))
        fun nameChunk(chunk: ByteArray) {
            val labels = DnsCodec.splitLabels(DnsCodec.base32Encode(chunk)) + DnsCodec.domainLabels(domain)
            DnsCodec.writeName(out, labels)
        }
        when (info.family) {
            Family.STRINGS_RAW -> stringsRaw(payload)
            Family.RAW -> out.write(payload)
            Family.OFFSET_RAW -> {
                out.write(ByteArray(info.param))
                out.write(payload)
            }
            Family.RRSIG -> {
                out.write(ByteArray(18))
                out.write(0) // signer name = root
                out.write(payload)
            }
            Family.NAME1 -> {
                out.write(ByteArray(info.param))
                nameChunk(payload)
            }
            Family.NAME2 -> {
                out.write(ByteArray(info.param))
                val half = (payload.size + 1) / 2
                nameChunk(payload.copyOfRange(0, half))
                nameChunk(payload.copyOfRange(half, payload.size))
            }
            Family.STRINGS_B32 -> {
                out.write(ByteArray(info.param))
                stringsText(DnsCodec.base32Encode(payload))
            }
            Family.NAPTR -> {
                out.write(byteArrayOf(0, 10, 0, 1)) // order + preference
                out.write(1)
                out.write('u'.code)
                val text = DnsCodec.base32Encode(payload)
                val half = (text.length + 1) / 2
                stringsText(text.substring(0, half))
                stringsText(text.substring(half))
                out.write(0) // replacement = root
            }
            Family.CAA -> {
                out.write(0)
                val tag = "issue"
                out.write(tag.length)
                out.write(tag.toByteArray(Charsets.US_ASCII))
                out.write(DnsCodec.base32Encode(payload).toByteArray(Charsets.US_ASCII))
            }
        }
        return out.toByteArray()
    }
}

/**
 * Turbotunnel upstream blob framing (dnstt-client/dns.go DNSPacketConn.send):
 * [ClientID 8B][segment...] where a segment is a 1-byte prefix L plus content:
 * L < 0xe0 = data packet of L bytes; L >= 0xe0 = L-0xe0 padding bytes to skip.
 * The reference client emits one padding segment (3 random bytes for a data
 * query, 8 for an empty poll), then at most one data segment.
 */
object TurboTunnelBlob {

    const val NUM_PADDING_DATA = 3
    const val NUM_PADDING_POLL = 8
    const val MAX_PACKET = 223 // data packet must satisfy len < 224

    private val random = SecureRandom()

    fun build(clientId: ByteArray, packet: ByteArray?): ByteArray {
        val numPadding = if (packet == null) NUM_PADDING_POLL else NUM_PADDING_DATA
        val padding = ByteArray(numPadding)
        random.nextBytes(padding)
        return buildWithPadding(clientId, packet, padding)
    }

    fun buildWithPadding(clientId: ByteArray, packet: ByteArray?, padding: ByteArray): ByteArray {
        require(clientId.size == 8) { "ClientID must be 8 bytes" }
        require(padding.size <= 31) { "padding segment max 31 bytes" }
        if (packet != null) require(packet.size <= MAX_PACKET) { "packet too large: ${packet.size}" }
        val out = ByteArrayOutputStream()
        out.write(clientId)
        out.write(0xe0 + padding.size)
        out.write(padding)
        if (packet != null) {
            out.write(packet.size)
            out.write(packet)
        }
        return out.toByteArray()
    }

    /** Parses a blob into (ClientID, data packets); padding segments are skipped. Throws on truncation. */
    fun parse(blob: ByteArray): Pair<ByteArray, List<ByteArray>> {
        require(blob.size >= 8) { "blob shorter than ClientID" }
        val clientId = blob.copyOfRange(0, 8)
        val packets = ArrayList<ByteArray>()
        var off = 8
        while (off < blob.size) {
            val l = blob[off].toInt() and 0xff
            off++
            if (l < 0xe0) {
                require(off + l <= blob.size) { "data segment runs past end of blob" }
                packets.add(blob.copyOfRange(off, off + l))
                off += l
            } else {
                val pad = l - 0xe0
                require(off + pad <= blob.size) { "padding segment runs past end of blob" }
                off += pad
            }
        }
        return clientId to packets
    }
}
