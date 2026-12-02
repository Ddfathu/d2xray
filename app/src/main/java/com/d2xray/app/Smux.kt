package com.d2xray.app

import java.util.ArrayDeque
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * smux protocol version 2 (xtaci/smux), as used by dnstt over the Noise
 * channel. Frame layout (8-byte header):
 *   [version=2][cmd][length LE16][streamID LE32][payload]
 * Commands: SYN=0, FIN=1, PSH=2, NOP=3, UPD=4.
 * UPD payload (8 bytes): [consumed LE32][window LE32], where window is the
 * sender's MaxStreamBuffer (a constant, not remaining space). A writer may
 * have at most (window - (written - peerConsumed)) bytes in flight; the
 * initial peer window before any UPD is 262144.
 * Stream IDs: the client allocates odd IDs starting from 3 (the Go library
 * pre-increments from its initial value 1), the server even IDs from 2.
 * Window updates are sent on the first read of a stream and whenever the
 * bytes consumed since the last update reach MaxStreamBuffer/2.
 * Keepalive: NOP (stream 0) every KeepAliveInterval; the session is closed
 * when no frame arrives for KeepAliveTimeout.
 */
class SmuxSession(
    private val pipe: BytePipe,
    private val client: Boolean,
    internal val maxStreamBuffer: Int = DEFAULT_MAX_STREAM_BUFFER,
    private val maxReceiveBuffer: Int = DEFAULT_MAX_RECEIVE_BUFFER,
    internal val maxFrameSize: Int = DEFAULT_MAX_FRAME_SIZE,
    private val keepAliveIntervalMs: Long = DEFAULT_KEEPALIVE_INTERVAL_MS,
    private val keepAliveTimeoutMs: Long = DEFAULT_KEEPALIVE_TIMEOUT_MS,
) {
    companion object {
        const val VERSION = 2
        const val CMD_SYN = 0
        const val CMD_FIN = 1
        const val CMD_PSH = 2
        const val CMD_NOP = 3
        const val CMD_UPD = 4
        const val INITIAL_PEER_WINDOW = 262144
        const val DEFAULT_MAX_STREAM_BUFFER = 1 shl 20
        const val DEFAULT_MAX_RECEIVE_BUFFER = 4 shl 20
        const val DEFAULT_MAX_FRAME_SIZE = 32768
        const val DEFAULT_KEEPALIVE_INTERVAL_MS = 10_000L
        const val DEFAULT_KEEPALIVE_TIMEOUT_MS = 120_000L

        internal fun encodeHeader(cmd: Int, streamId: Int, length: Int): ByteArray {
            val h = ByteArray(8)
            h[0] = VERSION.toByte()
            h[1] = cmd.toByte()
            h[2] = length.toByte()
            h[3] = (length ushr 8).toByte()
            h[4] = streamId.toByte()
            h[5] = (streamId ushr 8).toByte()
            h[6] = (streamId ushr 16).toByte()
            h[7] = (streamId ushr 24).toByte()
            return h
        }
    }

    private val writeLock = Object()
    private val streamsLock = Object()
    private val streams = HashMap<Int, SmuxStream>()
    private val acceptQueue = LinkedBlockingQueue<SmuxStream>()
    private var nextStreamId: Int = if (client) 1 else 0
    @Volatile var isClosed: Boolean = false
        private set
    @Volatile private var lastActivityMs: Long = System.currentTimeMillis()

    // Session receive token bucket (Go smux MaxReceiveBuffer semantics):
    // the receive loop pauses while no tokens are available.
    private val bucketLock = Object()
    private var bucket: Int = maxReceiveBuffer

    private val recvThread: Thread
    private val keepaliveThread: Thread

    init {
        recvThread = Thread({ recvLoop() }, "smux-recv")
        recvThread.isDaemon = true
        recvThread.start()
        keepaliveThread = Thread({ keepaliveLoop() }, "smux-keepalive")
        keepaliveThread.isDaemon = true
        keepaliveThread.start()
    }

    /** Opens a new stream: allocates an ID, registers it, sends SYN. */
    fun openStream(): SmuxStream {
        check(!isClosed) { "smux session closed" }
        val sid: Int
        synchronized(streamsLock) {
            nextStreamId += 2
            sid = nextStreamId
        }
        val stream = SmuxStream(this, sid)
        synchronized(streamsLock) { streams[sid] = stream }
        if (!sendFrame(CMD_SYN, sid, ByteArray(0))) {
            streamClosed(sid)
            throw IllegalStateException("smux session write failed")
        }
        return stream
    }

    /** Server role: waits for the next peer-opened stream. */
    fun acceptStream(timeoutMs: Long = 0): SmuxStream? {
        return if (timeoutMs > 0) {
            acceptQueue.poll(timeoutMs, TimeUnit.MILLISECONDS)
        } else {
            acceptQueue.take()
        }
    }

    fun numStreams(): Int = synchronized(streamsLock) { streams.size }

    internal fun streamClosed(sid: Int) {
        val removed: SmuxStream?
        synchronized(streamsLock) { removed = streams.remove(sid) }
        if (removed != null) {
            val recycled = removed.recycleTokens()
            if (recycled > 0) returnTokens(recycled)
        }
    }

    internal fun getStream(sid: Int): SmuxStream? = synchronized(streamsLock) { streams[sid] }

    /** Writes one frame atomically. Returns false if the session is dead. */
    internal fun sendFrame(cmd: Int, streamId: Int, payload: ByteArray): Boolean {
        if (isClosed) return false
        val header = encodeHeader(cmd, streamId, payload.size)
        synchronized(writeLock) {
            return try {
                pipe.write(header, 0, header.size)
                if (payload.isNotEmpty()) pipe.write(payload, 0, payload.size)
                true
            } catch (e: Exception) {
                closeInternal()
                false
            }
        }
    }

    internal fun sendWindowUpdate(stream: SmuxStream, consumed: Int) {
        val payload = ByteArray(8)
        payload[0] = consumed.toByte()
        payload[1] = (consumed ushr 8).toByte()
        payload[2] = (consumed ushr 16).toByte()
        payload[3] = (consumed ushr 24).toByte()
        payload[4] = maxStreamBuffer.toByte()
        payload[5] = (maxStreamBuffer ushr 8).toByte()
        payload[6] = (maxStreamBuffer ushr 16).toByte()
        payload[7] = (maxStreamBuffer ushr 24).toByte()
        sendFrame(CMD_UPD, stream.id, payload)
    }

    internal fun returnTokens(n: Int) {
        synchronized(bucketLock) {
            bucket += n
            bucketLock.notifyAll()
        }
    }

    private fun waitForTokens() {
        synchronized(bucketLock) {
            while (bucket <= 0 && !isClosed) {
                try {
                    bucketLock.wait(100)
                } catch (e: InterruptedException) {
                    return
                }
            }
        }
    }

    private fun consumeTokens(n: Int) {
        synchronized(bucketLock) { bucket -= n }
    }

    private fun recvLoop() {
        val header = ByteArray(8)
        try {
            while (!isClosed) {
                waitForTokens()
                if (isClosed) break
                if (!readExact(header, 0, 8)) break
                lastActivityMs = System.currentTimeMillis()
                val version = header[0].toInt() and 0xFF
                if (version != VERSION) break
                val cmd = header[1].toInt() and 0xFF
                val length = (header[2].toInt() and 0xFF) or ((header[3].toInt() and 0xFF) shl 8)
                val sid = (header[4].toInt() and 0xFF) or ((header[5].toInt() and 0xFF) shl 8) or
                    ((header[6].toInt() and 0xFF) shl 16) or ((header[7].toInt() and 0xFF) shl 24)
                when (cmd) {
                    CMD_NOP -> {
                        if (length > 0 && !skipBytes(length)) return
                    }
                    CMD_SYN -> {
                        if (length > 0 && !skipBytes(length)) return
                        synchronized(streamsLock) {
                            if (!streams.containsKey(sid)) {
                                val stream = SmuxStream(this, sid)
                                streams[sid] = stream
                                acceptQueue.add(stream)
                            }
                        }
                    }
                    CMD_FIN -> {
                        if (length > 0 && !skipBytes(length)) return
                        getStream(sid)?.onPeerFin()
                    }
                    CMD_PSH -> {
                        if (length > 0) {
                            val payload = ByteArray(length)
                            if (!readExact(payload, 0, length)) break
                            consumeTokens(length)
                            val stream = getStream(sid)
                            if (stream != null) {
                                stream.pushBytes(payload)
                            } else {
                                returnTokens(length)
                            }
                        }
                    }
                    CMD_UPD -> {
                        val payload = ByteArray(8)
                        if (!readExact(payload, 0, 8)) break
                        val consumed = (payload[0].toInt() and 0xFF) or ((payload[1].toInt() and 0xFF) shl 8) or
                            ((payload[2].toInt() and 0xFF) shl 16) or ((payload[3].toInt() and 0xFF) shl 24)
                        val window = (payload[4].toInt() and 0xFF) or ((payload[5].toInt() and 0xFF) shl 8) or
                            ((payload[6].toInt() and 0xFF) shl 16) or ((payload[7].toInt() and 0xFF) shl 24)
                        getStream(sid)?.onWindowUpdate(consumed, window)
                    }
                    else -> break
                }
            }
        } catch (e: Exception) {
            // fall through to close
        }
        closeInternal()
    }

    private fun skipBytes(n: Int): Boolean {
        val buf = ByteArray(minOf(n, 8192))
        var remaining = n
        while (remaining > 0) {
            val r = pipe.read(buf, 0, minOf(remaining, buf.size))
            if (r < 0) return false
            remaining -= r
        }
        return true
    }

    private fun readExact(buf: ByteArray, off: Int, len: Int): Boolean {
        var got = 0
        while (got < len) {
            val r = pipe.read(buf, off + got, len - got)
            if (r < 0) return false
            got += r
        }
        return true
    }

    private fun keepaliveLoop() {
        while (!isClosed) {
            try {
                Thread.sleep(keepAliveIntervalMs)
            } catch (e: InterruptedException) {
                return
            }
            if (isClosed) return
            if (System.currentTimeMillis() - lastActivityMs >= keepAliveTimeoutMs) {
                closeInternal()
                return
            }
            sendFrame(CMD_NOP, 0, ByteArray(0))
        }
    }

    private fun closeInternal() {
        if (isClosed) return
        synchronized(this) {
            if (isClosed) return
            isClosed = true
        }
        val snapshot: List<SmuxStream>
        synchronized(streamsLock) {
            snapshot = streams.values.toList()
            streams.clear()
        }
        for (s in snapshot) s.onSessionClosed()
        synchronized(bucketLock) { bucketLock.notifyAll() }
        try { pipe.close() } catch (e: Exception) { /* ignore */ }
    }

    fun close() = closeInternal()
}

/**
 * One smux stream. Implements the app's chunk-based [DuplexStream] so the
 * DNSTT assembly can hand it to the existing proxy plumbing unchanged.
 */
class SmuxStream internal constructor(
    private val session: SmuxSession,
    val id: Int,
) : DuplexStream {

    private val lock = Object()
    private val chunks = ArrayDeque<ByteArray>()
    private var chunkPos = 0
    private var bufferedBytes = 0

    private var numRead = 0          // cumulative bytes consumed by the reader
    private var incrSinceUpdate = 0  // bytes consumed since the last UPD sent
    private var numWritten = 0       // cumulative bytes written (uint32 semantics)
    private var peerConsumed = 0
    private var peerWindow = SmuxSession.INITIAL_PEER_WINDOW

    private var peerFin = false
    private var localClosed = false
    private var sessionDead = false

    // ---- session callbacks ----

    internal fun pushBytes(data: ByteArray) {
        synchronized(lock) {
            chunks.addLast(data)
            bufferedBytes += data.size
            lock.notifyAll()
        }
    }

    internal fun onPeerFin() {
        synchronized(lock) {
            peerFin = true
            lock.notifyAll()
        }
    }

    internal fun onWindowUpdate(consumed: Int, window: Int) {
        synchronized(lock) {
            peerConsumed = consumed
            peerWindow = window
            lock.notifyAll()
        }
    }

    internal fun onSessionClosed() {
        synchronized(lock) {
            sessionDead = true
            lock.notifyAll()
        }
    }

    internal fun recycleTokens(): Int {
        synchronized(lock) {
            val n = bufferedBytes
            chunks.clear()
            bufferedBytes = 0
            return n
        }
    }

    // ---- reading ----

    /**
     * Stream-style read: blocks until data, EOF (peer FIN and buffer
     * drained), local close, or session death. Returns -1 on EOF/close.
     */
    fun read(buf: ByteArray, off: Int, len: Int): Int {
        var notifyConsumed = -1
        var result: Int
        synchronized(lock) {
            while (true) {
                if (chunks.isNotEmpty()) {
                    val head = chunks.peekFirst()!!
                    val n = minOf(len, head.size - chunkPos)
                    System.arraycopy(head, chunkPos, buf, off, n)
                    chunkPos += n
                    bufferedBytes -= n
                    if (chunkPos >= head.size) {
                        chunks.pollFirst()
                        chunkPos = 0
                    }
                    numRead += n
                    incrSinceUpdate += n
                    // Go smux: send a window update on the first read, and
                    // whenever consumption since the last update reaches
                    // MaxStreamBuffer/2.
                    if (incrSinceUpdate >= session.maxStreamBuffer / 2 || numRead == n) {
                        notifyConsumed = numRead
                        incrSinceUpdate = 0
                    }
                    result = n
                    break
                }
                if (peerFin || localClosed || sessionDead) {
                    result = -1
                    break
                }
                try {
                    lock.wait()
                } catch (e: InterruptedException) {
                    result = -1
                    break
                }
            }
        }
        if (notifyConsumed >= 0) {
            session.sendWindowUpdate(this, notifyConsumed)
        }
        if (result > 0) {
            // Return session receive tokens for the consumed bytes.
            session.returnTokens(result)
        }
        return result
    }

    // ---- writing ----

    /** Blocks while the peer's receive window is exhausted. */
    fun write(data: ByteArray, off: Int = 0, len: Int = data.size) {
        var pos = off
        var remaining = len
        while (remaining > 0) {
            val toSend: Int
            synchronized(lock) {
                while (true) {
                    if (localClosed || sessionDead) throw IllegalStateException("smux stream closed")
                    val inflight = numWritten - peerConsumed
                    if (inflight < 0) throw IllegalStateException("smux peer consumed more than sent")
                    val win = peerWindow - inflight
                    if (win > 0) {
                        toSend = minOf(remaining, win)
                        break
                    }
                    try {
                        lock.wait()
                    } catch (e: InterruptedException) {
                        throw IllegalStateException("smux write interrupted")
                    }
                }
            }
            var batchPos = pos
            var batchLeft = toSend
            while (batchLeft > 0) {
                val frameLen = minOf(batchLeft, session.maxFrameSize)
                val frame = data.copyOfRange(batchPos, batchPos + frameLen)
                if (!session.sendFrame(SmuxSession.CMD_PSH, id, frame)) {
                    throw IllegalStateException("smux session write failed")
                }
                synchronized(lock) { numWritten += frameLen }
                batchPos += frameLen
                batchLeft -= frameLen
            }
            pos += toSend
            remaining -= toSend
        }
    }

    // ---- DuplexStream ----

    override fun send(data: ByteArray) = write(data)

    override fun receive(): ByteArray? {
        val buf = ByteArray(32768)
        val n = read(buf, 0, buf.size)
        if (n < 0) return null
        return buf.copyOf(n)
    }

    /** Sends FIN (once), wakes local waiters, and deregisters the stream. */
    override fun close() {
        val shouldSendFin: Boolean
        synchronized(lock) {
            shouldSendFin = !localClosed
            localClosed = true
            lock.notifyAll()
        }
        if (shouldSendFin) {
            session.sendFrame(SmuxSession.CMD_FIN, id, ByteArray(0))
        }
        session.streamClosed(id)
    }
}
