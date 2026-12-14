package com.d2xray.app

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.IOException
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * v0.4.42 SSH-CF mode: SSH pure via Cloudflare Tunnel TCP.
 * Embedded cloudflared (libcloudflared.so in nativeLibraryDir) runs
 * `access tcp --hostname <host> --url 127.0.0.1:<port>`, then a minimal
 * pure-Kotlin SSH client (curve25519-sha256, aes128-ctr, hmac-sha2-256,
 * password + keyboard-interactive, direct-tcpip channels) connects through
 * it. SNI on the wire is the Cloudflare hostname itself.
 */
class SshCfSession(
    private val profile: Profile,
    private val nativeLibDir: String,
    private val log: (String) -> Unit = {}
) {
    @Volatile private var proc: Process? = null
    @Volatile private var ssh: SshClient? = null
    @Volatile private var closed = false
    private val lock = Object()

    fun openStream(host: String, port: Int): DuplexStream {
        val client = ensureConnected()
        return client.openChannel(host, port)
    }

    private fun ensureConnected(): SshClient {
        ssh?.let { if (it.alive) return it }
        synchronized(lock) {
            ssh?.let { if (it.alive) return it }
            if (closed) throw IOException("SshCfSession closed")
            startCloudflared()
            val localPort = localPortRef
            var lastErr: Throwable? = null
            repeat(40) {
                try {
                    val sock = Socket("127.0.0.1", localPort)
                    sock.tcpNoDelay = true
                    val client = SshClient(sock, profile.sshUser.ifBlank { "dd" }, profile.credential, log)
                    client.connect()
                    ssh = client
                    log("SSH-CF: login OK ${profile.sshUser}@${profile.address} via cloudflared 127.0.0.1:$localPort")
                    return client
                } catch (t: Throwable) {
                    lastErr = t
                    Thread.sleep(500)
                }
            }
            throw IOException("SSH-CF gagal konek via cloudflared: ${lastErr?.message}")
        }
    }

    @Volatile private var localPortRef = 0

    private fun startCloudflared() {
        if (proc?.isAlive == true) return
        val bin = File(nativeLibDir, "libcloudflared.so")
        if (!bin.exists()) throw IOException("libcloudflared.so tidak ada di $nativeLibDir")
        val port = ServerSocket(0).use { it.localPort }
        localPortRef = port
        val host = profile.address.trim()
        log("SSH-CF: start cloudflared access tcp --hostname $host --url 127.0.0.1:$port")
        val pb = ProcessBuilder(bin.absolutePath, "access", "tcp",
            "--hostname", host, "--url", "127.0.0.1:$port")
        // v0.4.43: static Go cloudflared resolves DNS via /etc/resolv.conf,
        // which on Android falls back to [::1]:53 (nothing listens there,
        // even though the app itself is excluded from the TUN). The bundled
        // binary is patched (/etc/resolv.conf -> //proc/self/fd/0), so feed
        // it a real resolv.conf on stdin; each lookup re-opens fd 0.
        val resolv = File(System.getProperty("java.io.tmpdir") ?: "/data/local/tmp",
            "d2xray-resolv.conf")
        resolv.writeText("nameserver 1.1.1.1\nnameserver 1.0.0.1\nnameserver 8.8.8.8\n")
        pb.redirectInput(resolv)
        pb.environment()["GODEBUG"] = "netdns=go"
        pb.environment()["SSL_CERT_DIR"] =
            "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
        pb.redirectErrorStream(true)
        val p = pb.start()
        proc = p
        Thread {
            try {
                p.inputStream.bufferedReader().forEachLine { line ->
                    if (line.isNotBlank()) log("cloudflared: ${line.take(160)}")
                }
            } catch (t: Throwable) { /* process died */ }
        }.apply { isDaemon = true; name = "cloudflared-log" }.start()
        // wait for local listener
        val deadline = System.currentTimeMillis() + 15000
        while (System.currentTimeMillis() < deadline) {
            if (!p.isAlive) throw IOException("cloudflared mati saat start (exit ${p.exitValue()})")
            try { Socket("127.0.0.1", port).use { return } }
            catch (t: Throwable) { Thread.sleep(250) }
        }
        throw IOException("cloudflared listener 127.0.0.1:$port tidak naik dalam 15s")
    }

    fun close() {
        closed = true
        try { ssh?.close() } catch (t: Throwable) {}
        ssh = null
        try { proc?.destroy() } catch (t: Throwable) {}
        proc = null
    }
}

/** Minimal SSH-2 client: one connection, many direct-tcpip channels. */
class SshClient(
    private val sock: Socket,
    private val user: String,
    private val pass: String,
    private val log: (String) -> Unit = {}
) {
    private val inp = DataInputStream(sock.getInputStream())
    private val out = sock.getOutputStream()
    private val sendLock = Object()
    @Volatile var alive = false; private set
    private var sendSeq = 0L
    private var recvSeq = 0L
    private var encCipher: Cipher? = null
    private var decCipher: Cipher? = null
    private var encMac: Mac? = null
    private var decMac: Mac? = null
    private var sessionId = ByteArray(0)
    private val channels = ConcurrentHashMap<Int, SshChannel>()
    @Volatile private var nextChan = 0
    private val authQueue = LinkedBlockingQueue<ByteArray>()

    fun connect() {
        sock.soTimeout = 20000
        // banner
        val serverBanner = readLine()
        if (!serverBanner.startsWith("SSH-")) throw IOException("banner SSH invalid: $serverBanner")
        writeRaw("SSH-2.0-d2xray\r\n".toByteArray())
        // KEXINIT
        val clientKex = buildKexInit()
        sendPacket(clientKex)
        val serverKex = readPacket()
        if (serverKex.isEmpty() || serverKex[0].toInt() != 20) throw IOException("bukan KEXINIT")
        // ECDH curve25519
        val priv = X25519.generatePrivateKey()
        val pub = X25519.publicKey(priv)
        val ecdhInit = ByteArrayOutputStream().apply {
            write(30); writeString(pub)
        }.toByteArray()
        sendPacket(ecdhInit)
        val reply = readPacket()
        if (reply.isEmpty() || reply[0].toInt() != 31) throw IOException("bukan ECDH reply (${reply.firstOrNull()})")
        var off = 1
        val hostKey = readString(reply, off); off += 4 + hostKey.size
        val serverPub = readString(reply, off); off += 4 + serverPub.size
        val sig = readString(reply, off)
        val shared = X25519.scalarMult(priv, serverPub)
        // exchange hash H
        val h = sha256(concat(
            sshString("SSH-2.0-d2xray".toByteArray()),
            sshString(serverBanner.toByteArray()),
            sshString(clientKex), sshString(serverKex),
            sshString(hostKey), sshString(pub), sshString(serverPub),
            mpint(shared)
        ))
        sessionId = h
        // NEWKEYS
        sendPacket(byteArrayOf(21))
        val nk = readPacket()
        if (nk.isEmpty() || nk[0].toInt() != 21) throw IOException("bukan NEWKEYS")
        // derive keys aes128-ctr + hmac-sha2-256
        fun derive(letter: Char, len: Int): ByteArray {
            var out = ByteArray(0)
            var round = 0
            while (out.size < len) {
                val data = if (round == 0)
                    concat(mpint(shared), h, byteArrayOf(letter.code.toByte()), sessionId)
                else concat(mpint(shared), h, out)
                out += sha256(data); round++
            }
            return out.copyOf(len)
        }
        encCipher = Cipher.getInstance("AES/CTR/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(derive('C', 16), "AES"), IvParameterSpec(derive('A', 16)))
        }
        decCipher = Cipher.getInstance("AES/CTR/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(derive('D', 16), "AES"), IvParameterSpec(derive('B', 16)))
        }
        encMac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(derive('E', 32), "HmacSHA256")) }
        decMac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(derive('F', 32), "HmacSHA256")) }
        alive = true
        sock.soTimeout = 0
        Thread { readerLoop() }.apply { isDaemon = true; name = "ssh-reader" }.start()
        // service request + auth
        sendPacket(ByteArrayOutputStream().apply { write(5); writeString("ssh-userauth".toByteArray()) }.toByteArray())
        var msg = nextAuthMsg()
        if (msg[0].toInt() != 6) throw IOException("service tidak diterima")
        // password auth
        sendPacket(ByteArrayOutputStream().apply {
            write(50); writeString(user.toByteArray()); writeString("ssh-connection".toByteArray())
            writeString("password".toByteArray()); write(0); writeString(pass.toByteArray())
        }.toByteArray())
        msg = nextAuthMsg()
        if (msg[0].toInt() == 60) { // keyboard-interactive info request (unlikely for password)
            throw IOException("auth challenge tidak didukung")
        }
        if (msg[0].toInt() != 52) {
            // try keyboard-interactive
            sendPacket(ByteArrayOutputStream().apply {
                write(50); writeString(user.toByteArray()); writeString("ssh-connection".toByteArray())
                writeString("keyboard-interactive".toByteArray()); writeString(ByteArray(0)); writeString(ByteArray(0))
            }.toByteArray())
            msg = nextAuthMsg()
            if (msg[0].toInt() == 60) {
                var o = 1
                val name = readString(msg, o); o += 4 + name.size
                val instr = readString(msg, o); o += 4 + instr.size
                val lang = readString(msg, o); o += 4 + lang.size
                val num = readInt(msg, o); o += 4
                sendPacket(ByteArrayOutputStream().apply {
                    write(61); writeInt(num)
                    repeat(num) { writeString(pass.toByteArray()) }
                }.toByteArray())
                msg = nextAuthMsg()
            }
        }
        if (msg[0].toInt() != 52) throw IOException("SSH auth gagal untuk user $user")
    }

    private fun nextAuthMsg(): ByteArray =
        authQueue.poll(20, TimeUnit.SECONDS) ?: throw IOException("timeout auth SSH")

    fun openChannel(host: String, port: Int): DuplexStream {
        if (!alive) throw IOException("SSH tidak terhubung")
        val id = synchronized(this) { nextChan++ }
        val ch = SshChannel(id, this)
        channels[id] = ch
        sendPacket(ByteArrayOutputStream().apply {
            write(90); writeString("direct-tcpip".toByteArray()); writeInt(id)
            writeInt(1024 * 1024); writeInt(32768)
            writeString(host.toByteArray()); writeInt(port)
            writeString("127.0.0.1".toByteArray()); writeInt(0)
        }.toByteArray())
        if (!ch.openLatch.await(20, TimeUnit.SECONDS)) {
            channels.remove(id); throw IOException("timeout buka channel SSH ke $host:$port")
        }
        if (ch.openFailed) { channels.remove(id); throw IOException("channel SSH ditolak ke $host:$port") }
        return ch
    }

    internal fun sendChannelData(remoteId: Int, data: ByteArray) {
        // chunk to peer max packet 32768
        var off = 0
        while (off < data.size) {
            val n = minOf(30000, data.size - off)
            sendPacket(ByteArrayOutputStream().apply {
                write(94); writeInt(remoteId); writeString(data.copyOfRange(off, off + n))
            }.toByteArray())
            off += n
        }
    }
    internal fun sendChannelClose(remoteId: Int) {
        try { sendPacket(ByteArrayOutputStream().apply { write(97); writeInt(remoteId) }.toByteArray()) }
        catch (t: Throwable) {}
    }
    internal fun sendWindowAdjust(remoteId: Int, add: Int) {
        try { sendPacket(ByteArrayOutputStream().apply { write(93); writeInt(remoteId); writeInt(add) }.toByteArray()) }
        catch (t: Throwable) {}
    }

    private fun readerLoop() {
        try {
            while (alive) {
                val p = readPacket()
                if (p.isEmpty()) continue
                when (p[0].toInt() and 0xff) {
                    6, 51, 52, 60 -> authQueue.put(p)
                    91 -> { // open confirmation
                        val local = readInt(p, 1); val remote = readInt(p, 5)
                        channels[local]?.let { it.remoteId = remote; it.openLatch.countDown() }
                    }
                    92 -> { // open failure
                        val local = readInt(p, 1)
                        channels[local]?.let { it.openFailed = true; it.openLatch.countDown() }
                    }
                    93 -> { /* window adjust: ignore, we send regardless */ }
                    94 -> { // data
                        val local = readInt(p, 1); val data = readString(p, 5)
                        channels[local]?.let {
                            it.queue.put(data)
                            sendWindowAdjust(it.remoteId, data.size)
                        }
                    }
                    95 -> { /* extended data: drop */ }
                    96, 97 -> { // eof / close
                        val local = readInt(p, 1)
                        channels.remove(local)?.queue?.put(ByteArray(0))
                    }
                    else -> { /* ignore */ }
                }
            }
        } catch (t: Throwable) {
            log("SSH-CF: koneksi putus: ${t.message}")
        } finally {
            alive = false
            channels.values.forEach { it.queue.put(ByteArray(0)); it.openFailed = true; it.openLatch.countDown() }
            channels.clear()
        }
    }

    fun close() {
        alive = false
        try { sock.close() } catch (t: Throwable) {}
    }

    // ---- packet layer ----
    private fun sendPacket(payload: ByteArray) {
        synchronized(sendLock) {
            val block = if (encCipher != null) 16 else 8
            var pad = block - ((payload.size + 5) % block)
            if (pad < 4) pad += block
            val packetLen = payload.size + pad + 1
            val plain = ByteArrayOutputStream().apply {
                writeInt(packetLen); write(pad); write(payload)
                val rnd = ByteArray(pad); SecureRandom().nextBytes(rnd); write(rnd)
            }.toByteArray()
            val seq = sendSeq++
            val wire = encCipher?.update(plain) ?: plain
            writeRaw(wire)
            encMac?.let { mac ->
                mac.reset()
                mac.update(intBytes(seq.toInt())); mac.update(plain)
                writeRaw(mac.doFinal())
            }
        }
    }

    private fun readPacket(): ByteArray {
        val dec = decCipher
        val firstBlock = ByteArray(if (dec != null) 16 else 8)
        inp.readFully(firstBlock)
        val plainFirst = dec?.update(firstBlock) ?: firstBlock
        val packetLen = readInt(plainFirst, 0)
        if (packetLen < 1 || packetLen > 1024 * 1024) throw IOException("packet SSH invalid len=$packetLen")
        val restLen = packetLen + 4 - firstBlock.size
        val rest = ByteArray(restLen)
        if (restLen > 0) inp.readFully(rest)
        val plainRest = if (dec != null && restLen > 0) dec.update(rest) else rest
        val plain = plainFirst + plainRest
        val seq = recvSeq++
        decMac?.let { mac ->
            val macBytes = ByteArray(32); inp.readFully(macBytes)
            mac.reset(); mac.update(intBytes(seq.toInt())); mac.update(plain)
            if (!MessageDigest.isEqual(mac.doFinal(), macBytes)) throw IOException("MAC SSH tidak cocok")
        }
        val pad = plain[4].toInt() and 0xff
        return plain.copyOfRange(5, 4 + packetLen - pad)
    }

    private fun writeRaw(b: ByteArray) { out.write(b); out.flush() }
    private fun readLine(): String {
        val sb = StringBuilder()
        while (true) {
            val c = inp.read()
            if (c < 0) throw IOException("EOF saat banner SSH")
            if (c == '\n'.code) break
            if (c != '\r'.code) sb.append(c.toChar())
            if (sb.length > 512) throw IOException("banner SSH kepanjangan")
        }
        return sb.toString()
    }

    private fun buildKexInit(): ByteArray = ByteArrayOutputStream().apply {
        write(20)
        val cookie = ByteArray(16); SecureRandom().nextBytes(cookie); write(cookie)
        writeString("curve25519-sha256".toByteArray())
        writeString("ssh-rsa,rsa-sha2-256,rsa-sha2-512,ssh-ed25519,ecdsa-sha2-nistp256".toByteArray())
        writeString("aes128-ctr".toByteArray()); writeString("aes128-ctr".toByteArray())
        writeString("hmac-sha2-256".toByteArray()); writeString("hmac-sha2-256".toByteArray())
        writeString("none".toByteArray()); writeString("none".toByteArray())
        writeString(ByteArray(0)); writeString(ByteArray(0))
        write(0); writeInt(0)
    }.toByteArray()

    companion object {
        fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
        fun concat(vararg parts: ByteArray): ByteArray {
            val o = ByteArrayOutputStream(); parts.forEach { o.write(it) }; return o.toByteArray()
        }
        fun intBytes(v: Int): ByteArray = byteArrayOf(
            (v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
        fun sshString(b: ByteArray): ByteArray = intBytes(b.size) + b
        fun mpint(b: ByteArray): ByteArray {
            var v = b
            while (v.size > 1 && v[0].toInt() == 0 && (v[1].toInt() and 0x80) == 0) v = v.copyOfRange(1, v.size)
            if (v.isNotEmpty() && (v[0].toInt() and 0x80) != 0) v = byteArrayOf(0) + v
            if (v.all { it.toInt() == 0 }) v = ByteArray(0)
            return sshString(v)
        }
        fun readInt(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xff) shl 24) or ((b[off + 1].toInt() and 0xff) shl 16) or
            ((b[off + 2].toInt() and 0xff) shl 8) or (b[off + 3].toInt() and 0xff)
        fun readString(b: ByteArray, off: Int): ByteArray {
            val len = readInt(b, off); return b.copyOfRange(off + 4, off + 4 + len)
        }
    }
}

class SshChannel(val localId: Int, private val client: SshClient) : DuplexStream {
    @Volatile var remoteId = -1
    @Volatile var openFailed = false
    val openLatch = java.util.concurrent.CountDownLatch(1)
    val queue = LinkedBlockingQueue<ByteArray>()
    @Volatile private var closed = false
    private var pending: ByteArray? = null

    override fun send(data: ByteArray) {
        if (closed) throw IOException("channel SSH tertutup")
        client.sendChannelData(remoteId, data)
    }
    override fun receive(): ByteArray? {
        pending?.let { pending = null; return it }
        val d = queue.take()
        return if (d.isEmpty()) null else d
    }
    override fun close() {
        if (closed) return; closed = true
        if (remoteId >= 0) client.sendChannelClose(remoteId)
        queue.put(ByteArray(0))
    }
}

fun ByteArrayOutputStream.writeInt(v: Int) { write(SshClient.intBytes(v)) }
fun ByteArrayOutputStream.writeString(b: ByteArray) { writeInt(b.size); write(b) }

/**
 * v0.4.42 SSH stunnel mode: TLS (SNI bebas) langsung ke stunnel server
 * (mis. sg-sgp06.altare.global:25529), lalu SSH transport yang sama.
 */
class SshStunnelSession(
    private val profile: Profile,
    private val log: (String) -> Unit = {}
) {
    @Volatile private var ssh: SshClient? = null
    @Volatile private var closed = false
    private val lock = Object()

    fun openStream(host: String, port: Int): DuplexStream {
        val client = ensureConnected()
        return client.openChannel(host, port)
    }

    private fun ensureConnected(): SshClient {
        ssh?.let { if (it.alive) return it }
        synchronized(lock) {
            ssh?.let { if (it.alive) return it }
            if (closed) throw IOException("SshStunnelSession closed")
            val sni = profile.sni.ifBlank { profile.address }
            log("SSH-STUNNEL: TLS ke ${profile.address}:${profile.port} SNI $sni")
            // stunnel cert is self-signed; SNI mode trusts any cert (like DarkTunnel)
            val trustAll = object : javax.net.ssl.X509TrustManager {
                override fun checkClientTrusted(c: Array<java.security.cert.X509Certificate>, a: String) {}
                override fun checkServerTrusted(c: Array<java.security.cert.X509Certificate>, a: String) {}
                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
            }
            val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf(trustAll), SecureRandom())
            val factory = ctx.socketFactory
            val sock = factory.createSocket(profile.address, profile.port) as javax.net.ssl.SSLSocket
            val params = sock.sslParameters
            params.serverNames = listOf(javax.net.ssl.SNIHostName(sni))
            sock.sslParameters = params
            sock.tcpNoDelay = true
            sock.soTimeout = 20000
            sock.startHandshake()
            val client = SshClient(sock, profile.sshUser.ifBlank { "dd" }, profile.credential, log)
            client.connect()
            ssh = client
            log("SSH-STUNNEL: login OK ${profile.sshUser}@${profile.address}:${profile.port}")
            return client
        }
    }

    fun close() {
        closed = true
        try { ssh?.close() } catch (t: Throwable) {}
        ssh = null
    }
}
