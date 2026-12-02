package com.d2xray.app

/**
 * KCP (github.com/skywind3000/kcp protocol, xtaci/kcp-go semantics) in
 * pure Kotlin, configured the way dnstt configures it on both ends:
 * stream mode, SetNoDelay(0, 0, 0, 1) (normal mode, interval clamped to
 * 10 ms, fast resend off, congestion control OFF), windows 64/64, no
 * block crypt, no FEC. One output() call = one datagram for the DNS
 * packet layer; a datagram may carry several concatenated segments.
 *
 * The owner drives time: call update(nowMs) periodically (dnstt's kcp-go
 * session ticks every interval = 10 ms) and input() for each received
 * datagram. Not internally synchronized — the owner serializes access
 * (same contract as kcp-go's KCP).
 */
class Kcp(
    val conv: Int,
    mtu: Int = 1400,
    private val output: (ByteArray) -> Unit
) {

    companion object {
        const val CMD_PUSH = 81
        const val CMD_ACK = 82
        const val CMD_WASK = 83
        const val CMD_WINS = 84
        const val RTO_NDL = 30
        const val RTO_MIN = 100
        const val RTO_DEF = 200
        const val RTO_MAX = 60000
        const val WND_RCV_MAXFRAG = 255
        const val OVERHEAD = 24
        const val DEADLINK = 20
        const val THRESH_INIT = 2
        const val THRESH_MIN = 2
        const val PROBE_INIT = 7000
        const val PROBE_LIMIT = 120000
        const val ASK_SEND = 1
        const val ASK_TELL = 2
    }

    private class Seg(val data: ByteArray) {
        var cmd = 0
        var frg = 0
        var wnd = 0
        var ts = 0
        var sn = 0
        var una = 0
        var resendts = 0
        var rto = 0
        var fastack = 0
        var xmit = 0
        var readOff = 0 // stream-mode partial consumption (receive side only)
    }

    // Configuration (dnstt settings).
    private var mtu = mtu
    private var mss = mtu - OVERHEAD
    private var sndWnd = 64
    private var rcvWnd = 64
    private var streamMode = true
    private var nodelay = 0
    private var interval = 10 // SetNoDelay(0,0,0,1): interval 0 clamped to [10, 5000]
    private var fastresend = 0
    private var nc = 1 // congestion control disabled

    // Protocol state.
    private var sndUna = 0
    private var sndNxt = 0
    private var rcvNxt = 0
    private var ssthresh = THRESH_INIT
    private var rxRttval = 0
    private var rxSrtt = 0
    private var rxRto = RTO_DEF
    private var rxMinrto = RTO_MIN
    private var rmtWnd = 32 // IKCP_WND_SND default until the peer advertises
    private var cwnd = 0
    private var probe = 0
    private var current = 0
    private var tsFlush = 0
    private var tsProbe = 0
    private var probeWait = 0
    private var xmitTotal = 0
    private var updated = false
    var state = 0 // -1 = dead link
        private set

    private val sndQueue = ArrayList<Seg>()
    private val sndBuf = ArrayList<Seg>()
    private val rcvQueue = ArrayList<Seg>()
    private val rcvBuf = ArrayList<Seg>()
    private val acklist = ArrayList<Pair<Int, Int>>() // (sn, ts)
    private val outBuf = ByteArray(mtu)
    private var outLen = 0

    val isDead: Boolean get() = state == -1

    /** Mirrors kcp.SetMtu: bounds the whole datagram; MSS = mtu - 24. */
    fun setMtu(newMtu: Int) {
        require(newMtu >= 50 && newMtu >= OVERHEAD) { "mtu too small" }
        mtu = newMtu
        mss = newMtu - OVERHEAD
    }

    fun setWindowSize(snd: Int, rcv: Int) {
        if (snd > 0) sndWnd = snd
        if (rcv > 0) rcvWnd = rcv
    }

    /** Bytes queued but not yet acknowledged (ikcp_waitSnd analogue). */
    fun waitSnd(): Int = sndBuf.size + sndQueue.size

    // ------------------------------------------------------------------
    // Send path (ikcp_send)
    // ------------------------------------------------------------------

    fun send(buffer: ByteArray): Int {
        if (buffer.isEmpty()) return -1
        var data = buffer
        // Append to the previous segment in streaming mode, if possible.
        if (streamMode) {
            val last = sndQueue.lastOrNull()
            if (last != null && last.data.size - last.readOff < mss) {
                val capacity = mss - last.data.size
                val extend = minOf(data.size, capacity)
                if (extend > 0) {
                    val merged = Seg(last.data + data.copyOfRange(0, extend))
                    merged.frg = last.frg
                    sndQueue[sndQueue.lastIndex] = merged
                    data = data.copyOfRange(extend, data.size)
                }
            }
            if (data.isEmpty()) return 0
        }
        val count = if (data.size <= mss) 1 else (data.size + mss - 1) / mss
        if (count >= WND_RCV_MAXFRAG) return -2
        for (i in 0 until count) {
            val size = minOf(mss, data.size - i * mss)
            val seg = Seg(data.copyOfRange(i * mss, i * mss + size))
            seg.frg = if (streamMode) 0 else count - i - 1
            sndQueue.add(seg)
        }
        return 0
    }

    // ------------------------------------------------------------------
    // Receive path (ikcp_recv / ikcp_peeksize, stream semantics)
    // ------------------------------------------------------------------

    /** Total contiguous bytes available to read, or -1 when empty. */
    fun peekSize(): Int {
        if (rcvQueue.isEmpty()) return -1
        var total = 0
        for (seg in rcvQueue) total += seg.data.size - seg.readOff
        return if (total == 0) -1 else total
    }

    /** Copies up to buffer.size bytes out of the receive queue; -1 when empty. */
    fun receive(buffer: ByteArray): Int {
        if (rcvQueue.isEmpty()) return -1
        val recover = rcvQueue.size >= rcvWnd
        var copied = 0
        while (rcvQueue.isNotEmpty() && copied < buffer.size) {
            val seg = rcvQueue[0]
            val avail = seg.data.size - seg.readOff
            val n = minOf(avail, buffer.size - copied)
            seg.data.copyInto(buffer, copied, seg.readOff, seg.readOff + n)
            seg.readOff += n
            copied += n
            if (seg.readOff == seg.data.size) rcvQueue.removeAt(0) else break
        }
        // Move newly contiguous segments from rcv_buf into rcv_queue.
        drainRcvBuf()
        if (recover && rcvQueue.size < rcvWnd) probe = probe or ASK_TELL
        return copied
    }

    private fun drainRcvBuf() {
        while (rcvBuf.isNotEmpty() && rcvBuf[0].sn == rcvNxt && rcvQueue.size < rcvWnd) {
            val seg = rcvBuf.removeAt(0)
            rcvQueue.add(seg)
            rcvNxt++
        }
    }

    // ------------------------------------------------------------------
    // Input path (ikcp_input)
    // ------------------------------------------------------------------

    fun input(datagram: ByteArray): Int {
        if (datagram.size < OVERHEAD) return -1
        val prevUna = sndUna
        var flag = 0
        var maxack = 0
        var maxackTs = 0
        var off = 0
        while (off + OVERHEAD <= datagram.size) {
            val segConv = readLE32(datagram, off)
            if (segConv != conv) return -1
            val cmd = datagram[off + 4].toInt() and 0xff
            val frg = datagram[off + 5].toInt() and 0xff
            val wnd = readLE16(datagram, off + 6)
            val ts = readLE32(datagram, off + 8)
            val sn = readLE32(datagram, off + 12)
            val una = readLE32(datagram, off + 16)
            val len = readLE32(datagram, off + 20)
            if (len < 0 || off + OVERHEAD + len > datagram.size) return -2
            if (cmd != CMD_PUSH && cmd != CMD_ACK && cmd != CMD_WASK && cmd != CMD_WINS) return -3
            rmtWnd = wnd
            parseUna(una)
            shrinkBuf()
            when (cmd) {
                CMD_ACK -> {
                    if (timediff(current, ts) >= 0) updateAck(timediff(current, ts))
                    parseAck(sn)
                    shrinkBuf()
                    if (flag == 0) {
                        flag = 1
                        maxack = sn
                        maxackTs = ts
                    } else if (timediff(sn, maxack) > 0) {
                        maxack = sn
                        maxackTs = ts
                    }
                }
                CMD_PUSH -> {
                    if (timediff(sn, rcvNxt + rcvWnd) < 0) {
                        acklist.add(sn to ts)
                        if (timediff(sn, rcvNxt) >= 0) {
                            val seg = Seg(datagram.copyOfRange(off + OVERHEAD, off + OVERHEAD + len))
                            seg.sn = sn
                            seg.frg = frg
                            // Insert sorted by sn, dropping duplicates.
                            var idx = rcvBuf.binarySearch { timediff(it.sn, sn) }
                            if (idx < 0) {
                                idx = -(idx + 1)
                                rcvBuf.add(idx, seg)
                            }
                            drainRcvBuf()
                        }
                    }
                }
                CMD_WASK -> probe = probe or ASK_TELL
                CMD_WINS -> { /* no-op */ }
            }
            off += OVERHEAD + len
        }
        if (flag != 0) parseFastack(maxack, maxackTs)
        if (sndUna > prevUna || timediff(sndUna, prevUna) != 0) {
            // una advanced; nothing else to do (bookkeeping parity with ikcp)
        }
        return 0
    }

    private fun parseUna(una: Int) {
        val it = sndBuf.iterator()
        while (it.hasNext()) {
            val seg = it.next()
            if (timediff(una, seg.sn) > 0) it.remove() else break
        }
    }

    private fun shrinkBuf() {
        sndUna = if (sndBuf.isNotEmpty()) sndBuf[0].sn else sndNxt
    }

    private fun parseAck(sn: Int) {
        val idx = sndBuf.indexOfFirst { it.sn == sn }
        if (idx >= 0) sndBuf.removeAt(idx)
    }

    private fun parseFastack(sn: Int, ts: Int) {
        if (timediff(sn, sndUna) < 0 || timediff(sn, sndNxt) >= 0) return
        for (seg in sndBuf) {
            if (timediff(sn, seg.sn) < 0) break
            if (sn != seg.sn && timediff(ts, seg.ts) >= 0) seg.fastack++
        }
    }

    private fun updateAck(rtt: Int) {
        if (rxSrtt == 0) {
            rxSrtt = rtt
            rxRttval = rtt / 2
        } else {
            var delta = rtt - rxSrtt
            if (delta < 0) delta = -delta
            rxRttval = (3 * rxRttval + delta) / 4
            rxSrtt = (7 * rxSrtt + rtt) / 8
            if (rxSrtt < 1) rxSrtt = 1
        }
        var rto = rxSrtt + maxOf(interval, 4 * rxRttval)
        if (rto < rxMinrto) rto = rxMinrto
        if (rto > RTO_MAX) rto = RTO_MAX
        rxRto = rto
    }

    // ------------------------------------------------------------------
    // Update / flush (ikcp_update / ikcp_flush)
    // ------------------------------------------------------------------

    fun update(nowMs: Int) {
        current = nowMs
        if (!updated) {
            updated = true
            tsFlush = nowMs
        }
        var slap = timediff(nowMs, tsFlush)
        if (slap >= 10000 || slap < -10000) {
            tsFlush = nowMs
            slap = 0
        }
        if (slap >= 0) {
            tsFlush += interval
            if (timediff(nowMs, tsFlush) >= 0) tsFlush = nowMs + interval
            flush()
        }
    }

    /** Forces an immediate flush (used by stream adapters on write). */
    fun flushNow(nowMs: Int) {
        current = nowMs
        if (!updated) {
            updated = true
            tsFlush = nowMs
        }
        flush()
    }

    private fun wndUnused(): Int =
        if (rcvQueue.size < rcvWnd) rcvWnd - rcvQueue.size else 0

    private fun flush() {
        if (!updated) return
        outLen = 0
        val wnd = wndUnused()
        // Flush ACKs.
        for ((sn, ts) in acklist) {
            if (outLen + OVERHEAD > mtu) emitDatagram()
            writeSegHeader(outBuf, outLen, CMD_ACK, 0, wnd, ts, sn, rcvNxt, 0)
            outLen += OVERHEAD
        }
        acklist.clear()

        // Probe window size.
        if (rmtWnd == 0) {
            if (probeWait == 0) {
                probeWait = PROBE_INIT
                tsProbe = current + probeWait
            } else if (timediff(current, tsProbe) >= 0) {
                if (probeWait < PROBE_INIT) probeWait = PROBE_INIT
                probeWait += probeWait / 2
                if (probeWait > PROBE_LIMIT) probeWait = PROBE_LIMIT
                tsProbe = current + probeWait
                probe = probe or ASK_SEND
            }
        } else {
            tsProbe = 0
            probeWait = 0
        }
        if (probe and ASK_SEND != 0) {
            if (outLen + OVERHEAD > mtu) emitDatagram()
            writeSegHeader(outBuf, outLen, CMD_WASK, 0, wnd, 0, 0, rcvNxt, 0)
            outLen += OVERHEAD
        }
        if (probe and ASK_TELL != 0) {
            if (outLen + OVERHEAD > mtu) emitDatagram()
            writeSegHeader(outBuf, outLen, CMD_WINS, 0, wnd, 0, 0, rcvNxt, 0)
            outLen += OVERHEAD
        }
        probe = 0

        // Window for moving new segments into snd_buf.
        var cwndLocal = minOf(sndWnd, rmtWnd)
        if (nc == 0) cwndLocal = minOf(cwndLocal, cwnd)
        while (timediff(sndNxt, sndUna + cwndLocal) < 0) {
            if (sndQueue.isEmpty()) break
            val seg = sndQueue.removeAt(0)
            seg.cmd = CMD_PUSH
            seg.ts = current
            seg.sn = sndNxt++
            seg.resendts = current
            seg.rto = rxRto
            seg.fastack = 0
            seg.xmit = 0
            sndBuf.add(seg)
        }

        // Flush data segments.
        val resent = if (fastresend > 0) fastresend else Int.MAX_VALUE
        val rtomin = if (nodelay == 0) rxRto shr 3 else 0
        var lost = false
        var change = false
        for (seg in sndBuf) {
            var needsend = false
            if (seg.xmit == 0) {
                needsend = true
                seg.xmit++
                seg.rto = rxRto
                seg.resendts = current + seg.rto + rtomin
            } else if (timediff(current, seg.resendts) >= 0) {
                needsend = true
                seg.xmit++
                xmitTotal++
                if (nodelay == 0) seg.rto += rxRto / 2 else seg.rto += seg.rto / 2
                seg.resendts = current + seg.rto
                lost = true
            }
            if (seg.fastack >= resent) {
                needsend = true
                seg.xmit++
                seg.fastack = 0
                seg.resendts = current + seg.rto
                change = true
            }
            if (needsend) {
                seg.ts = current
                val size = OVERHEAD + seg.data.size
                if (outLen + size > mtu) emitDatagram()
                writeSegHeader(outBuf, outLen, CMD_PUSH, seg.frg, wndUnused(), seg.ts, seg.sn, rcvNxt, seg.data.size)
                seg.data.copyInto(outBuf, outLen + OVERHEAD)
                outLen += size
                if (seg.xmit >= DEADLINK) state = -1
            }
        }
        if (outLen > 0) emitDatagram()

        // Congestion bookkeeping (inert under nc=1, kept for parity).
        if (change) {
            val lastSeg = sndBuf.lastOrNull()
            if (lastSeg != null) {
                val inflight = lastSeg.sn - sndUna + 1
                ssthresh = inflight / 2
                if (ssthresh < THRESH_MIN) ssthresh = THRESH_MIN
                cwnd = ssthresh + resent
                if (cwnd < 1) cwnd = 1
            }
        }
        if (lost) {
            ssthresh = cwndLocal / 2
            if (ssthresh < THRESH_MIN) ssthresh = THRESH_MIN
            cwnd = 1
        }
        if (cwnd < 1) cwnd = 1
    }

    private fun emitDatagram() {
        if (outLen == 0) return
        output(outBuf.copyOfRange(0, outLen))
        outLen = 0
    }

    private fun writeSegHeader(
        out: ByteArray, off: Int, cmd: Int, frg: Int, wnd: Int,
        ts: Int, sn: Int, una: Int, len: Int
    ) {
        writeLE32(out, off, conv)
        out[off + 4] = cmd.toByte()
        out[off + 5] = frg.toByte()
        writeLE16(out, off + 6, wnd)
        writeLE32(out, off + 8, ts)
        writeLE32(out, off + 12, sn)
        writeLE32(out, off + 16, una)
        writeLE32(out, off + 20, len)
    }

    // Little-endian helpers + wraparound time diff (ikcp _itimediff).
    private fun timediff(a: Int, b: Int): Int = a - b

    private fun readLE16(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or ((b[off + 1].toInt() and 0xff) shl 8)

    private fun readLE32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or ((b[off + 1].toInt() and 0xff) shl 8) or
            ((b[off + 2].toInt() and 0xff) shl 16) or ((b[off + 3].toInt() and 0xff) shl 24)

    private fun writeLE16(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xff).toByte()
        b[off + 1] = ((v ushr 8) and 0xff).toByte()
    }

    private fun writeLE32(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xff).toByte()
        b[off + 1] = ((v ushr 8) and 0xff).toByte()
        b[off + 2] = ((v ushr 16) and 0xff).toByte()
        b[off + 3] = ((v ushr 24) and 0xff).toByte()
    }
}
