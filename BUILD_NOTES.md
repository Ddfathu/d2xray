# d2xray — Build Notes (Stages 1–2)

Pure-Kotlin VLESS/VMess/Trojan client written from scratch (XVEON-style):
**zero native binaries, zero external dependencies.** Only the Android
framework, the Kotlin stdlib, and org.json (bundled with Android) are used.

## File list

```
settings.gradle.kts                  Gradle scaffold (rootProject "d2xray")
build.gradle.kts                     AGP 8.5.2 / Kotlin 2.0.20 plugin versions (apply false)
gradle.properties                    Same conventions as x-d24hu
app/build.gradle.kts                 applicationId com.d2xray.app, minSdk 26, targetSdk 34,
                                     NO signing config, NO jniLibs, NO dependencies
app/src/main/AndroidManifest.xml     INTERNET + ACCESS_NETWORK_STATE, launcher MainActivity only
app/src/main/java/com/d2xray/app/
  MainActivity.kt                    Minimal placeholder UI
  Profile.kt                         Adapted from x-d24hu (package renamed, behavior unchanged)
  LinkParser.kt                      Adapted from x-d24hu (vless://, vmess:// base64 JSON, trojan://)
  WsTransport.kt                     Hand-written RFC 6455 WebSocket client over Socket/SSLSocket:
                                     Upgrade handshake + Sec-WebSocket-Accept verification,
                                     masked client frames, fragmentation reassembly, ping->pong,
                                     close handling; TLS sets SNI + ALPN ["http/1.1"].
                                     Blocking API: connect() / send(ByteArray) / receive(): ByteArray? / close()
  VlessClient.kt                     VLESS request header (ver 0, UUID, addon 0, cmd 1 TCP / 2 UDP,
                                     port BE, addr 1 IPv4 / 2 domain / 3 IPv6); skips the 2-byte
                                     response header once; UDP datagrams framed with a 2-byte
                                     length prefix in both directions
  TrojanClient.kt                    SHA-224(password) lowercase hex + CRLF + cmd (1 TCP / 3 UDP)
                                     + SOCKS-style address (1 IPv4 / 3 domain / 4 IPv6) + port + CRLF;
                                     TCP pipe; UDP per trojan-go spec (addr|port|len|CRLF|payload)
  MuxClient.kt                       Xray Mux.Cool client over one VLESS WS connection (cmd 0x03):
                                     frame [2B metaLen][meta][2B dataLen][data], New/Keep/End/
                                     KeepAlive, port-first targets, reader-thread demux into
                                     per-session queues; MuxStream (TCP) + MuxUdpSession APIs
jvmtest/
  TestMain.kt                        JVM harness (run instructions in its header comment)
  relay.js                           Test-only TCP relay [::1]:18081 -> 127.0.0.1:18081 (see below)
  mock-mux-server.js                 Test-only mock Mux server for Test D (Node, binds [::1]:18083,
                                     asserts VLESS cmd 0x03, dials targets for real)
  test.jar                           Compiled harness + app protocol sources
  gateway.log / relay.log            Captured output of the final test run
  mock-mux.log                       Mock mux server log of the final test run (evidence for Test D)
```

In stages 1–2 LinkParser already parsed vmess:// links (verified in
Test B) but there was no VMessClient yet; VMess AEAD support landed in
stage 3 below. Transports other than WebSocket are parsed by LinkParser
but rejected by the clients with a clear error.

## Verification method

The Gradle daemon cannot run reliably in this VM (same constraint as
x-d24hu), so — exactly like x-d24hu's local verification — the sources were
compiled and tested with kotlinc directly:

1. All app sources (incl. MainActivity) compile together against
   android-34 android.jar + json.jar: **exit 0, no warnings.**
2. JVM harness compiled and run (see below): **ALL TESTS PASSED, exit 0**
   (final full run 2026-12-01, Tests A–D; the A–C subset was also run twice
   before MuxClient was added, with identical results).

The Gradle scaffold itself has not been run through `gradle assembleDebug`
in this VM; it mirrors x-d24hu's known-good scaffold with the signing
config, ABI filters and jniLibs packaging removed.

## Test results (verbatim, final run)

```
Gateway is up (HTTP probe via [::1] relay OK)
Test B: LinkParser round-trip checks
  PASS: vless parsed / protocol / address / port / credential / network / security / host / path / name   (10/10)
  PASS: vmess parsed / protocol / address / port / credential / network / security / host / path / sni / name (11/11)
  PASS: trojan parsed / protocol / address / port / credential / security defaults to tls / sni / name   (8/8)
Test C (unit): Trojan header bytes vs hand-computed SHA-224
  PASS: sha224Hex("abc") == 23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7 (NIST vector)
  PASS: header length 76 / prefix is sha224 hex / CRLF after hash / cmd TCP=1 / atyp domain=3 /
        domain len 11 / domain / port 80 BE / trailing CRLF   (10/10)
Test A: VLESS end-to-end via gateway to example.com:80
  first response line: HTTP/1.1 200 OK
  PASS: response contains 200
  PASS: response contains Example Domain
Test C (e2e): Trojan end-to-end via gateway to example.com:80
  first response line: HTTP/1.1 200 OK
  PASS: response contains 200
  PASS: response contains Example Domain
Test D: Mux (VLESS cmd 0x03) — two streams over one connection via mock mux server
  PASS: mock mux server up
  PASS: mux session ids are 1 and 2
  stream 1 first response line: HTTP/1.1 200 OK
  stream 2 first response line: HTTP/1.1 200 OK
  PASS: stream 1 response contains 200
  PASS: stream 1 response contains Example Domain
  PASS: stream 2 response contains 200
  PASS: stream 2 response contains Example Domain
  PASS: mock saw exactly one WS connection
  PASS: mock asserted cmd==0x03
  PASS: mock saw NEW session=1 for example.com:80
  PASS: mock saw NEW session=2 for example.com:80
Gateway and relay stopped.
ALL TESTS PASSED
```

Mock-side evidence (jvmtest/mock-mux.log, same run) — note both GETs were
sent before either response was read, so the two sessions were genuinely in
flight at once over the single connection:

```
mock-mux listening on [::1]:18083
WS-CONNECTION count=1
VLESS-HEADER version=0 addonLen=0 cmd=0x03
ASSERT-OK cmd==0x03
NEW session=1 network=1 target=example.com:80
NEW session=2 network=1 target=example.com:80
DATA session=1 bytes=37 head="GET / HTTP/1.0\r\n"
DATA session=2 bytes=37 head="GET / HTTP/1.0\r\n"
DIALED session=1 -> example.com:80
DIALED session=2 -> example.com:80
END session=1
END session=2
```

## Mux notes (MuxClient.kt)

- Handshake: normal VLESS header with command byte **0x03** and nothing
  after it (the Worker script's parser returns right after the command byte
  for cmd 0x03/0x04); the 2-byte VLESS response header is skipped once on
  receive, exactly like plain VLESS. Frames are parsed from a byte-stream
  buffer, so WS message boundaries and a split response header are handled.
- TCP data frames use metaLen=4 (Keep/Data). UDP Keep frames always repeat
  [network=2][port-first target] in the meta, matching the Worker decoder;
  incoming UDP data takes its source (host, port) from that target block.
- No 8-byte XUDP GlobalID is sent (the Worker decoder only reads it when
  >= 8 bytes remain in a New meta, so omitting it is safe). The UDP session's
  wire New frame is sent lazily with the first sendTo()'s real target.
- Session IDs allocate from 1 upward (uint16, skipping 0). Stream close
  sends an End frame; a daemon reader thread demultiplexes into
  per-session blocking queues and EOFs them on End / Error / mux close.
- **UDP mux is implemented per spec but not end-to-end tested**: the mock
  server only dials TCP, and this VM blocks outbound UDP anyway. TCP mux is
  fully verified by Test D above.

Gateway-side evidence (jvmtest/gateway.log): two lines
`[example.com:80 -> TCP] direct connection established to example.com:80`
— one for the VLESS session, one for the Trojan session.

## Gateway facts used (from ~/workspace/vless-fix/server.js, read-only)

- Start: `node server.js`, port from env `PORT` (harness used 18081).
- Harness set `PAYLOAD_ENHANCED=0` (env only) so the HTTP/WS server listens
  directly instead of behind the payload-sniffing front-end.
- cloudflared auto-spawn fails in this VM (`spawn ./cloudflared ENOENT`);
  the gateway logs it and keeps serving — harmless for tests.
- VLESS: the gateway's protocol sniffer requires bytes 1..17 of the first
  chunk to be a valid **v4-format** UUID (regex-checked); the UUID itself is
  not authenticated for VLESS. Its `readFlashHeader` matches the implemented
  client format exactly (response header = [version, 0]).
- VMess: only configured UUIDs accepted (env `VMESS_UUID`, default
  `853b8456-0c0b-4bfa-b3b4-b2619248a9bc`); the harness used that UUID for the
  VLESS test too (it is a valid v4-format UUID).
- Trojan: `readHorseHeader` **never verifies the password hash** — it only
  checks the framing (56 hex chars + CRLF + cmd + address type) — so the
  Trojan e2e test is genuine and any password works against this gateway.
  Note the gateway treats Trojan UDP as an unframed raw session, while
  TrojanClient implements UDP per the trojan-go spec (per-packet header);
  Trojan UDP is therefore implemented but not e2e-verified against this
  gateway. VLESS UDP framing (2-byte length prefix) matches the gateway's
  raw-session framing but was not e2e-tested in this stage either (this VM
  blocks outbound UDP entirely).
- Clients send protocol header + first payload as ONE WebSocket message,
  because the gateway sniffs the protocol from the first chunk.

## Environment quirks found while testing (important for future runs)

1. **Run classpath order:** `java -cp test.jar:json.jar:android.jar` —
   json.jar must precede android.jar; android.jar's org.json classes are
   stubs that throw `RuntimeException: Stub!` when executed. (This was the
   first "vmess parsed" failure; the parser code was never at fault.)
2. **JVM -> 127.0.0.1 is broken in this VM:** TCP connects from a JVM
   process to 127.0.0.1 appear to succeed but data vanishes and reads get
   RST (sandbox network fabric intercepts them; the local address shows an
   fd8b:4f84:7d32:99::2 ULA instead of 127.0.0.1). JVM -> ::1 is genuine
   loopback, and Node/Python/curl -> 127.0.0.1 are unaffected. Hence the
   harness's relay.js and e2e profiles addressed to "::1" (Host header
   "127.0.0.1"). A bare connect-poll is meaningless here — the harness
   readiness check performs a real HTTP probe through the relay.
3. `user.home` in this VM resolves to /root while the workspace lives under
   $HOME=/home/hatch; the harness prefers the HOME env var.

---

# Stage 3: VMess AEAD client (VmessClient.kt)

New file `app/src/main/java/com/d2xray/app/VmessClient.kt` — a from-scratch
pure-Kotlin/JDK VMess AEAD client mirroring the VlessClient API
(`openTcp(host, port, firstPayload)` / `openUdp(host, port)` / `send` /
`receive(): ByteArray?` / `close`), WebSocket transport only. Zero external
dependencies, no native code.

Implementation notes:

- KDF ported literally from the gateway's JS (itself a port of Go's
  crypto/hmac nesting): level 0 = HMAC-SHA256 keyed "VMess AEAD KDF"; each
  further path element wraps the previous hash object in a new HMAC whose
  inner and outer hash are the SAME object. The Kotlin `GoHmac`/`Sha256Obj`
  reproduce the aliasing and the non-destructive sum() (MessageDigest
  clone-digest) exactly — this matters, plain HMAC composition gives
  different keys.
- AuthID = AES-128-ECB(Kdf16(cmdKey, "AES Auth ID Encryption")) over
  timestamp(8 BE) | random(4) | CRC32(first 12)(4 BE). cmdKey =
  MD5(uuidBytes || "c48619fe-8f02-49e0-b9e9-edf763e17e21").
- Header length and header payload are AES-128-GCM sealed with AAD=authID;
  keys/nonces via Kdf16/Kdf with the "VMess Header AEAD Key[_Length]" /
  "Nonce[_Length]" paths over (cmdKey, path, authID, connNonce).
- Header payload: version 1, random body IV/Key, random response-auth byte,
  option 0x01 (Chunk Stream only — no masking, no global padding, no
  authenticated length), security byte 3 (AES-128-GCM) or 4
  (ChaCha20-Poly1305) from the profile's vmessSecurity (auto -> 3),
  command 1 (TCP) / 2 (UDP), port-first target address, FNV-1a checksum.
- Body chunks both directions: [2B BE sealed size][sealed chunk], plaintext
  capped at 8192 bytes per chunk, per-chunk nonce = body IV with the first
  two bytes replaced by a big-endian counter (NonceCounter pattern).
  A size-16 chunk (sealed empty) is the terminator; close() sends it
  best-effort.
- Response: respBodyKey/IV = SHA256(bodyKey/bodyIV)[0..16]; the sealed
  response header (AES-GCM, "AEAD Resp Header ..." KDF paths, no AAD) is
  parsed lazily on the first receive() and its first payload byte is
  checked against the response-auth byte sent.
- Handshake + first chunk(s) go out as ONE WebSocket message, like the
  other clients (the gateway sniffs the protocol from the first chunk).
- ChaCha20-Poly1305 body security uses the JDK Cipher of that name
  (SunJCE, JDK 11+); key = MD5(k)||MD5(MD5(k)). On Android it comes from
  Conscrypt (API 28+); on API 26/27 devices it may be unavailable and the
  cipher lookup will throw — AES-GCM is the default path and unaffected.
- alterId != 0 profiles are rejected (AEAD only).

## Test results — Test E (verbatim, run 2026-12-01, full harness)

All app sources (incl. VmessClient.kt and MainActivity) compile together
against android-34 android.jar + json.jar: **exit 0, no warnings.**
Full harness (Tests A–E): **ALL TESTS PASSED, exit 0.** The new tests:

```
Test E: VMess AEAD end-to-end via gateway to example.com:80 (AES-128-GCM body)
  first response line: HTTP/1.1 200 OK
  PASS: response contains 200
  PASS: response contains Example Domain
Test E: VMess AEAD end-to-end via gateway to example.com:80 (ChaCha20-Poly1305 body)
  first response line: HTTP/1.1 200 OK
  PASS: response contains 200
  PASS: response contains Example Domain
Test E (negative): VMess with an unconfigured UUID must be rejected
  note: no data
  PASS: wrong UUID rejected (no 200 response)
```

The negative run's "no data" note means receive() saw a clean close: the
gateway's AuthID match failed for the unconfigured UUID
(11111111-2222-3333-4444-555555555555), so no VMess session was created.

Gateway-side evidence (jvmtest/gateway.log, same run) — the gateway
accepted both handshakes and logged the negotiated body security and the
option byte 0x1 (Chunk Stream) the client sent:

```
[VMess] TCP -> example.com:80 (gcm, opt=0x1)
[VMess] TCP -> example.com:80 (chacha, opt=0x1)
```

## Caveats

- VMess UDP (command 2, one datagram per chunk) is implemented with the
  same codec but NOT end-to-end tested: this VM blocks outbound UDP
  entirely (same caveat as VLESS/Trojan UDP in stages 1–2).
- Interop is proven against the user's vless-fix gateway, whose VMess is
  a faithful replication of Xray-core's; the client has not yet been run
  against a real Xray-core server binary.
- The Gradle scaffold still has not been run through
  `gradle assembleDebug` in this VM (kotlinc verification only, as before).


---

# Stage 4 (final code stage): TUN forwarder + VpnService + main UI

## Files created

```
app/src/main/java/com/d2xray/app/
  TunForwarder.kt   Dialer abstraction (DuplexStream / UdpChannel /
                    ProxyDialer), ProfileDialer (per-flow VLESS / VMess /
                    Trojan clients, or a lazily-created shared MuxClient
                    when profile.mux is on — mux errors surface, no silent
                    fallback), and TunForwarder: a minimal IPv4 TCP/UDP
                    stack with NO Android imports (JVM-testable).
  D2VpnService.kt   Android VpnService + D2Log (capped in-memory log
                    singleton shared with the UI) + the SharedPreferences
                    profile store helpers used by both service and UI.
app/src/main/AndroidManifest.xml
                    + FOREGROUND_SERVICE / FOREGROUND_SERVICE_DATA_SYNC /
                    POST_NOTIFICATIONS permissions and the .D2VpnService
                    declaration (mirrors x-d24hu: BIND_VPN_SERVICE +
                    foregroundServiceType "dataSync").
jvmtest/run-stage4b.log
                    Full output of the canonical green run (Tests A–G).
```

## Files changed

```
  Profile.kt        + mux: Boolean field (JSON-persisted; VLESS only).
  WsTransport.kt    + companion-level socketProtector hook, invoked on the
                    new plain socket BEFORE connect() (for TLS this is the
                    SSLSocket's underlying socket). Null everywhere except
                    in D2VpnService, which installs { protect(it) }.
  MainActivity.kt   Placeholder replaced by the real UI (see below).
  jvmtest/TestMain.kt
                    + Tests F and G (fake dialer, independent packet
                    crafting/checksum code), TunForwarder.kt added to the
                    documented kotlinc command.
```

## TunForwarder design

- Input: `onPacket(ByteArray)` for one raw TUN packet (called from the
  service's single TUN reader thread). Output: complete IP packets via the
  `emitPacket` callback (serialized internally). `start()` runs a sweeper
  (UDP idle 60 s, post-FIN TCP grace 10 s); `stop()` closes every flow,
  channel, stream and the dialer.
- TCP, per flow: SYN is answered immediately with a SYN-ACK (MSS 1460
  option, window 65535, random ISN) while a session thread dials the proxy;
  a dial failure produces RST + a log line. Payload is delivered strictly
  in order: in-order segments go straight to the flow's up-queue,
  out-of-order segments are buffered (64 KB cap, keyed by seq), duplicates
  are overlap-trimmed and re-ACKed. Backend data returns as PSH+ACK
  packets chunked to 1400 B. FIN choreography: client FIN is ACKed and
  closes the stream; stream EOF sends our FIN; when both sides have FINned
  the flow is removed. RST from the client tears the flow down; segments
  for unknown flows get a standard RST reply.
- UDP, per (srcIp, srcPort, dstIp, dstPort) flow: one UdpChannel from the
  dialer, one pump thread; replies are emitted with swapped endpoints
  (the channel's reported source wins when it is an IP literal, i.e. mux).
  DNS (port 53) uses exactly this path — the service advertises 1.1.1.1 as
  the TUN DNS server, so DNS arrives as ordinary UDP flows.
- All emitted packets carry correct IPv4/TCP/UDP checksums (verified by
  the tests with an independent implementation).

## D2VpnService

Builder: session "d2xray", 198.18.0.1/30, route 0.0.0.0/0, MTU 1500,
DNS 1.1.1.1, `addDisallowedApplication(packageName)`, `setBlocking(true)`;
fd read/written via FileInputStream/FileOutputStream, one packet per
read/write. Loop safety is two-layered: the app is disallowed from its
own VPN AND every client socket is protect()ed via the WsTransport hook
(installed in onCreate). Start/stop via ACTION_START / ACTION_STOP
intents; foreground notification; `@Volatile isRunning / statusText /
lastError` companion state the UI polls. On stop/revoke: forwarder
stopped, TUN closed (unblocks the reader), protector cleared in
onDestroy.

## MainActivity

Programmatic widgets only. Profile list (single-choice ListView,
name/protocol/address), import from a pasted link (single link, multi-line
paste, or base64 subscription body via LinkParser), import from
clipboard, delete-selected, a Mux checkbox bound to the selected profile
(enabled only for VLESS; persisted in the profile JSON), Connect /
Disconnect with the VpnService.prepare permission flow, status line, and
a 1 s-polled scrolling log view fed by D2Log. Profiles persist in
SharedPreferences ("d2xray" / "profiles") as a JSON array of
Profile.toJson() — the service reads the same store, so what the UI shows
is what the service dials.

## Verification (2026-12-01)

- All app sources (incl. TunForwarder, D2VpnService, MainActivity) compile
  together against android-34 android.jar + json.jar: **exit 0, no
  warnings.**
- Full JVM harness (Tests A–G): **ALL TESTS PASSED, exit 0** (83 PASS
  lines; log in jvmtest/run-stage4b.log). The new tests, verbatim:

```
Test F: TunForwarder TCP ? SYN/SYN-ACK, data both ways, FIN teardown (fake dialer)
  PASS: SYN-ACK emitted
  PASS: SYN-ACK endpoints swapped
  PASS: SYN-ACK flags SYN+ACK
  PASS: SYN-ACK ack == client ISN + 1
  PASS: SYN-ACK checksums valid
  PASS: dialer.openTcp called with target
  PASS: backend received GET bytes
  PASS: reply packet emitted
  PASS: reply addressed to client
  PASS: reply payload matches
  PASS: reply seq == server ISN + 1
  PASS: reply ack == 1001 + GET length
  PASS: reply checksums valid
  PASS: FIN emitted after client FIN
  PASS: FIN ack == client seq past FIN
  PASS: FIN checksums valid
Test G: TunForwarder UDP ? DNS-like datagram round trip (fake dialer)
  PASS: backend channel got the datagram
  PASS: datagram target is 8.8.8.8:53
  PASS: datagram payload matches
  PASS: reply packet emitted
  PASS: reply is UDP
  PASS: reply endpoints swapped
  PASS: reply payload matches
  PASS: reply checksums valid
Gateway and relay stopped.
ALL TESTS PASSED
```

(The "?" in the test titles is the harness console's rendering of the
em-dash, same as in earlier stages' logs.)

- Flakiness note, honestly: of three full runs in this stage, one failed
  Test D stream 2 (empty response). The mock-mux log of that run shows
  both sessions dialed and fed; stream 2's live example.com response
  simply did not complete in time — Test D depends on the real
  example.com through the mock, and the failure is unrelated to this
  stage (the WsTransport change is a no-op when the protector is null).
  The runs before and after were fully green.

## Caveats

- **IPv4 only.** IPv6 packets from the TUN are dropped; no IPv6 address
  or route is configured on the Builder.
- **TCP stack simplifications:** no retransmission of our own segments
  (sound on a local virtual interface — writes to the TUN are delivered
  reliably — but a lost segment is never recovered by us); the advertised
  window is fixed at 65535 and the client's window is not honored (we
  chunk at 1400 B and rely on the local stack); no congestion control, no
  SACK, no window scaling, no keepalive; FIN handling in out-of-order
  segments is not tracked (an out-of-order FIN is re-ACKed, not queued);
  fragmented IP packets and non-TCP/UDP protocols (incl. ICMP) are
  dropped/ignored; incoming packet checksums are not verified.
- **Client FIN closes the whole stream** (our DuplexStream has no
  half-close): payload in the FIN segment itself is delivered first, but
  a client that FINs while a response is still in flight can truncate
  that response's tail, because closing the client discards its receive
  buffer. The dominant patterns (request fully sent, response read to
  EOF, then close — or server closes first) are unaffected.
- **Android side is compile-verified only.** D2VpnService and
  MainActivity have not run on a device in this VM (no emulator/device is
  available here), and the Gradle scaffold still has not been run through
  `gradle assembleDebug` — same standing caveat as earlier stages. The
  TUN forwarder's protocol core is the part proven by Tests F/G.
- Mux UDP and all protocol UDP paths remain as (un)tested as recorded in
  stages 1–3 (this VM blocks outbound UDP); Test G proves the
  forwarder's UDP plumbing against a fake channel, not a live server.

---

# Stage 5: Cloudflare Load Balance (cflb) + Pengaturan Utama + health checks

## Files created

```
app/src/main/java/com/d2xray/app/
  ServerList.kt         LbServer(host, port) + ServerList: parse (trim,
                        skip blanks/'#' comments, "host" or "host:port",
                        dedupe preserving order), fetchRemote via
                        HttpURLConnection (8 s timeouts, redirects, UA
                        "d2xray/0.1"), fetchList with a SharedPreferences
                        cache keyed per list URL (fresh -> cache on any
                        failure; throws only when both are empty).
                        DEFAULT_LIST_URL = the user's server.txt on
                        GitHub (cfwv2ray-mod repo); DEFAULT_UUID =
                        965ef141-21c6-4b93-bcbd-f22adfbcca85 (the script's
                        default; the script accepts any UUID server-side).
  LoadBalanceDialer.kt  ProxyDialer over the fetched list. Round-robin +
                        per-dial failover, health tiers (see below),
                        active prober, mid-session failover, mux session
                        pinning with transparent rebuild.
jvmtest/run-stage5.log  Full output of the green Tests A–H run.
```

## Files changed

```
  Profile.kt        + listUrl, lbProtocol ("vless"|"vmess"|"trojan"),
                    dialOverride, sniOverride, hostOverride — all
                    JSON-persisted; protocol == "cflb" marks the kind
                    (isCloudflareLb()); the address field is unused.
  D2VpnService.kt   For a cflb profile: fetch the list on the VPN worker
                    thread BEFORE establish() (cache fallback inside
                    fetchList), log "LB: N server (fresh|cache)" + each
                    server, then hand TunForwarder a LoadBalanceDialer
                    whose log callback is D2Log.
  MainActivity.kt   "Tambah Server Cloudflare (LB)" button (creates the
                    profile with the user's list URL + default UUID);
                    a "Pengaturan Utama" block shown for cflb profiles:
                    protocol spinner (VLESS/VMess/Trojan, persisted
                    immediately), list URL, UUID/password, dial address,
                    SNI, Host, port, path fields + save button. The Mux
                    checkbox applies to cflb too, but only while the LB
                    protocol is vless (disabled otherwise).
  jvmtest/TestMain.kt
                    + Test H (H1–H5), ServerList.kt + LoadBalanceDialer.kt
                    added to the documented kotlinc command.
```

## Multi-protocol

The user's Worker script serves VLESS, VMess AEAD and Trojan on the same
WS endpoint (auto-detected server-side), so the cflb profile carries a
protocol selector (`lbProtocol`, default vless). All three share the same
params: credential (UUID for vless/vmess, password for trojan), port,
path, TLS. The LB dialer's concrete per-host profile uses the selected
protocol and the production inner factory (ProfileDialer) builds the
matching client. Mux applies only to vless and is ignored for
vmess/trojan.

## Pengaturan Utama (main settings) — fronting semantics

For list entry H, the concrete profile is:

```
address (dial) = dialOverride ?: H
port           = dialOverride's port ?: H's port ?: profile port
sni            = sniOverride ?: the dialed address's host
host (WS Host) = hostOverride ?: H
```

`dialOverride` is the user's "URL server" main setting, meant for a
bug/front host. The defaults are the point of the feature: **SNI defaults
to the dialed host** (the bug, when one is set) while **the WS Host header
defaults to the rotating list entry** — so the TCP+TLS connection lands
on the bug, but the WebSocket upgrade still names the current Pages
server and rotation keeps load-balancing across the backends behind the
front. Setting hostOverride/sniOverride pins those fields for all hosts.

## Selection, failover, health

- Dial order is health-tiered, round-robin within a tier: ALIVE hosts
  first, then never-probed UNKNOWN hosts, then DEAD hosts only as a last
  resort. On top of that ordering, each dial walks the order and fails
  over to the next host when a dial throws; the failed host is marked
  DEAD immediately. (This supersedes the flat 60 s cooldown of the first
  LB draft: a dial-failed host now sits in the DEAD tier until a probe —
  or a successful last-resort dial — revives it.)
- Active health checks: a prober thread owned by the dialer starts on
  first use and stops on close(). Every 30 s it probes EVERY host: build
  the host's concrete profile, complete a WebSocket upgrade handshake
  (TCP + TLS + HTTP 101) with a 6 s budget, record latency, close.
  Per-host state: UNKNOWN/ALIVE/DEAD, last latency ms, last failure time,
  consecutive failures. **Probing cost: one short WS handshake per host
  per 30 s** (with dialOverride set, each probe goes through the front
  host with that entry's Host header, so it tests the real path).
  probeOnce() is public and synchronous so tests drive it directly; the
  probe function itself is injectable (tests use a fake).
- Mid-session failover: returned streams/channels are wrapped — a
  send/receive exception marks the host DEAD at once (no waiting for the
  prober) and retires any session pinned to it. The NEXT flow then lands
  on the next live host automatically. For mux, if the pinned connection
  dies, the next openTcp catches the failure, marks the host, rebuilds
  the mux on the next live host and retries the stream once,
  transparently to the caller. Switches are logged via D2Log in
  Indonesian: "LB: server X mati, pindah ke Y"; probe transitions log
  "LB: server X mati (probe gagal)" / "LB: server X hidup lagi (N ms)".
- Recovery: dead hosts keep being probed; one successful probe marks
  them ALIVE and they rejoin the rotation automatically.
- Mux session rule (unchanged from the first LB draft, now health-aware):
  with mux on, ONE host is pinned per LB-dialer instance; the first
  stream (or UDP channel) is the probe — if it throws, that host is
  marked DEAD and the next is tried. UDP non-mux goes through one
  "current" inner dialer chosen by the same ordering; a channel error
  retires it so the next channel re-selects.

## Verification (2026-12-01)

- All app sources compile together against android-34 android.jar +
  json.jar: **exit 0, no warnings.**
- Full JVM harness (Tests A–H): **ALL TESTS PASSED, exit 0** — 125 PASS
  lines, log in jvmtest/run-stage5.log. The new tests, verbatim:

```
Test H1: ServerList parsing — comments/blanks/host:port/dedupe
  PASS: parse keeps 4 unique entries
  PASS: parse order + hosts
  PASS: host:port parsed
  PASS: bare host has port 0 (= profile port)
  PASS: empty text parses empty
Test H2: ServerList fetch via local HTTP server + cache fallback
  PASS: fetch returns the 4 servers
  PASS: fetch order preserved
  PASS: fetch failure falls back to cache
  PASS: fetch failure + empty cache throws
Test H3: LoadBalanceDialer — failover, round-robin, cooldown (fake factory)
  PASS: dial 1 attempts h1 then h2
  PASS: dial 1 concrete profile = h2 everywhere
  PASS: dial 1 concrete profile inherits shared params
  PASS: dial 2 starts at next offset (h2)
  PASS: dial 3 starts at h3
  PASS: dial 4 skips cooled-down h1
  PASS: all hosts failing throws
  PASS: all hosts attempted exactly once
Test H4: LoadBalanceDialer — Pengaturan Utama overrides + protocols + mux pinning
  PASS: dialOverride: all dials hit the bug host
  PASS: dialOverride: Host header rotates h1,h2,h3
  PASS: dialOverride: SNI defaults to the dialed (bug) host
  PASS: dialOverride host:port sets the dial port
  PASS: hostOverride: Host header fixed
  PASS: sniOverride: SNI fixed
  PASS: no dialOverride: dial address rotates
  PASS: lbProtocol=trojan: concrete protocol is trojan
  PASS: lbProtocol=trojan: credential passed through
  PASS: mux vless: one inner dialer for the whole session
  PASS: mux ignored for trojan: inner dialer per dial
Test H5: LoadBalanceDialer — health probes, mid-session failover, recovery
  PASS: probe marks a DEAD, b ALIVE
  PASS: probe records latency + failure count
  PASS: dial skips dead a, lands on b
  PASS: re-probe revives a, marks b DEAD
  PASS: recovery logged
  PASS: after recovery dial lands on a
  PASS: first flow lands on a (rotation start)
  PASS: stream error surfaces to the caller
  PASS: stream error marks a DEAD immediately
  PASS: next flow lands on b without caller retry
  PASS: switch logged in Indonesian
  PASS: mux session pinned to a
  PASS: mux rebuild lands on b transparently
  PASS: mux death marks a DEAD
  PASS: mux switch logged
```

(H2's local HTTP server binds [::1] and serves the user's real 4-line
list; H3–H5 use a fake inner-dialer factory and a fake probeFn, with
autoProbe = false so the background prober never races assertions. The
"cooldown" wording in H3's title is historical — the skip it asserts is
now delivered by the DEAD health tier.)

## Caveats

- **Android side is compile-verified only** (same standing caveat as
  stages 1–4): the service/UI wiring, the real prober thread against the
  live Pages hosts, and real mux rebuilds have not run on a device; the
  Gradle scaffold still has not been run through `gradle assembleDebug`.
- The production probe (WsTransport handshake) is exercised in code but
  not against the live servers from this VM; H5 proves the health logic
  against an injected fake probeFn. Probe sockets opened while the VPN
  runs are protect()ed like all client sockets (WsTransport hook), so
  probes never loop through the TUN.
- A clean stream EOF (server closed politely) does NOT mark a host dead —
  only exceptions do; a host that accepts handshakes but blackholes data
  is caught by the stream-error path on first use, not by the prober.
- Health state is per LB-dialer instance, i.e. per VPN session; nothing
  is persisted across restarts (the server LIST cache is persisted, the
  health table is not).
- With dialOverride set, a dead BUG host fails every entry's dial/probe
  (they all share the front) — rotation then cycles through the entries
  and the dial throws after the last one; the per-entry DEAD marks in
  that situation really mean "the path via the front to this entry
  failed".

# Stage 6: v0.2.0 — honest status + self-test, log screen, v2rayNG-style editor, VMess Mux, DNS hardening

Driven by the user's first on-device test (POCO C75, Cloudflare LB profile,
protocol VMess): the status said "Connected" but there was no internet and
no way to see why; the Mux checkbox was greyed out for VMess; and the main
screen stacked the whole Pengaturan Utama form under the connect button.
versionName "0.2.0" / versionCode 2.

## Files created

- `LogActivity.kt` — dedicated log/debug screen (x-d24hu pattern): shows
  the shared D2Log buffer, auto-refreshes every 1 s while visible, with
  REFRESH / KE BAWAH / SALIN LOG (clipboard) / HAPUS LOG buttons, plus a
  status + last-error header.
- `ProfileEditActivity.kt` — v2rayNG-style form editor. Regular profiles:
  Keterangan, Alamat, Port, UUID/Password, AlterID + Security (vmess),
  Enkripsi "none" (vless, fixed), Flow, Transport (network fixed "ws"),
  Host, Path, TLS toggle, SNI, ALPN, Mux toggle. Cloudflare LB profiles:
  the Pengaturan Utama form (Protokol spinner, URL daftar server,
  UUID/Password, Alamat dial/bug, SNI, Host, Port, Path, Mux toggle).
  Saving validates (port range, UUID format for vless/vmess credentials)
  and writes back into the same SharedPreferences profile store the
  service reads; `rawLink` is cleared on a form save (dialers never read
  it). Profile.kt needed NO new fields — `alpn` already existed.

## Files changed

- `D2VpnService.kt` — honest status state machine: "Menghubungkan…",
  "Terhubung" (ONLY after the self-test passes), "Terhubung, tidak ada
  internet" (TCP leg failed), "Terhubung, DNS gagal" (TCP OK, DNS leg
  failed), "Gagal: <reason>", "Berhenti". Self-test runs right after the
  forwarder starts and repeats every 45 s: through the ACTIVE dialer (the
  same path user flows take, NOT through the TUN) it opens TCP to
  example.com:80, sends a real HTTP GET, and requires response bytes
  within 8 s; the DNS leg sends a hand-built wire-format A query for
  example.com through the dialer's UDP channel to 1.1.1.1:53 and requires
  a parseable response (ID match + QR bit) within 6 s. Results are logged
  every run ("Tes koneksi TCP: OK (N ms[, via LB <host>], respons N byte)",
  "Tes DNS: OK (N ms, via UDP)", or the failure with exception
  class+message). A failed test never tears the VPN down. Builder now
  adds a second DNS server (9.9.9.9) alongside 1.1.1.1. New companion
  state `isActive` (connect in flight or tunnel up) for the UI toggle.
  D2Log cap raised 200 -> 400 lines. Stop reasons are logged
  ("VPN berhenti: <reason>").
- `TunForwarder.kt` —
  - `ProfileDialer` gained a log hook and dial outcome logging (successes
    throttled, failures always, with protocol/host/target/ms or exception
    class+message). Shared mux now covers VLESS **and VMess** (see below);
    the VMess UDP branch gained its mux case.
  - DNS logging: first 5 queries ("DNS query -> <server>:53 via
    UDP|TCP"), first 3 replies, failures counted with a throttled summary
    ("DNS gagal (N): <detail>" for N = 1..5, then every 10th).
  - DNS-over-TCP fallback: port-53 traffic whose UDP channel open/send
    throws, or which gets no response within ~5 s (1 s sweeper watchdog
    over per-flow pending-query state), is retried as DNS-over-TCP
    through the dialer's TCP path to the same server:53 with RFC 1035
    2-byte length-prefix framing; the answer is injected as a normal UDP
    reply packet. Per-destination memory (forwarder instance = one VPN
    session) sends later queries to a failed destination straight to TCP;
    late UDP replies for already-TCP-answered query IDs are dropped.
    Engagements are logged: "DNS via TCP (UDP gagal): <server>:53".
  - TCP flow dial failures and pump errors are logged (throttled),
    guarded so normal teardown stays quiet.
- `MuxClient.kt` — framing factored over an abstract opener
  `() -> DuplexStream` with a response-prefix parameter: the VLESS
  carrier (prefix 2, its own response header) keeps the existing public
  constructor; `MuxClient.overVmess(profile, log)` runs the same frame
  codec over a VmessClient opened with command 0x03 (prefix 0 — VmessClient
  consumes its own response header). Reader-loop failures are logged via
  the log hook instead of being swallowed.
- `VmessClient.kt` — the AEAD body chunk codec was extracted into
  reusable `VmessChunkSealer` / `VmessChunkOpener` classes (VmessClient
  itself now runs on them), and `openMux()` performs the AEAD handshake
  with command 0x03 and NO target address. `buildHeaderPayload` is
  internal-visible for tests.
- `LoadBalanceDialer.kt` — mux is now effective for VMess as well as
  VLESS (still ignored for trojan); per-attempt dial logging
  ("LB dial <host> -> <target> OK (N ms)" / "... GAGAL <class>: <msg>",
  same for the mux session probe); new `lastSuccessfulServer` for the
  self-test's "via LB <host>" log detail.
- `MainActivity.kt` — rewritten slim: profile list (tap = select,
  long-press = edit), status, CONNECT/PUTUSKAN, a prominent LIHAT LOG
  button, EDIT PROFIL / HAPUS, link import, + TAMBAH CLOUDFLARE LB
  (which opens the editor straight away). The Pengaturan Utama form and
  the mux quick-toggle moved OUT of the main screen into
  ProfileEditActivity (fixes the long-scroll screenshot issue). Profiles
  reload in onResume so editor saves show immediately.
- `AndroidManifest.xml` — LogActivity and ProfileEditActivity registered
  (exported=false).
- `app/build.gradle.kts` — versionName "0.2.0" / versionCode 2.
  Release signing is ENV-DRIVEN: when KEYSTORE_FILE is set and the file
  exists, a `release` signing config is created from KEYSTORE_FILE /
  KEYSTORE_PASSWORD / KEY_ALIAS / KEY_PASSWORD and applied to the release
  buildType, so CI builds carry a permanent signature and install as
  updates; with the env vars absent, release stays unsigned exactly as
  before and local/JVM workflows are unaffected. (No keystore or secret
  values live in this repo.)
- `jvmtest/TestMain.kt` — new Test G2 and Test I (below); header doc
  updated.

## VMess Mux (deliverable D)

The user's Cloudflare script accepts VMess command 0x03 (mux) with no
target address, then reads Mux.Cool frames from the decrypted body stream.
d2xray now does exactly that: `VmessClient.openMux()` +
`MuxClient.overVmess(...)`; ProfileDialer shares one MuxClient per dialer
for vmess profiles with `profile.mux` on, and LoadBalanceDialer's pinning /
transparent-rebuild logic applies to vmess mux the same way it already did
to vless. Editor and LB-form Mux toggles are enabled for vless AND vmess,
disabled for trojan.

## Verification (2026-12-01)

Full compile of all app sources + harness against android.jar:
`kotlinc ... exit 0`. Full harness run saved as `jvmtest/run-stage6.log`:

    153 PASS lines, 0 FAIL
    ALL TESTS PASSED

All pre-existing tests A–H pass unchanged. New evidence:

    Test I1: VMess mux header — command 3, no address bytes, FNV checksum
      PASS: mux header size is exactly 42 (no port/address block)
      PASS: mux header command byte is 3
      PASS: mux header option byte is chunk-stream (0x01)
      PASS: mux header FNV-1a checksum validates
      PASS: cmd-1 header carries port+address (38 + 2 + 1 + 1 + 11 + 4 = 57)
      PASS: cmd-1 header command byte is 1
      PASS: cmd-1 header FNV-1a checksum validates
    Test I2 (AES-128-GCM): mux frames over the VMess chunk codec — two sessions, echo peer
      PASS: session 1 echo intact
      PASS: session 2 echo intact (no cross-talk)
      PASS: peer saw both New targets
      PASS: peer had no AEAD/codec error
    Test I2 (ChaCha20-Poly1305): (same 4 checks, all PASS)
    Test G2: DNS-over-TCP fallback — UDP channel throws, query served via TCP (fake dialer)
        [fwd] DNS gagal (1): buka channel UDP ke 1.1.1.1:53: IOException: fake: UDP channel unavailable
        [fwd] DNS via TCP (UDP gagal): 1.1.1.1:53
      PASS: TCP framing is 2-byte length prefix + query
      PASS: TCP dial went to the DNS server :53
      PASS: UDP was attempted exactly once
      PASS: TCP answer injected as UDP packet
      PASS: injected payload is the DNS response
      PASS: injected checksums valid
      PASS: second query went straight to TCP
      PASS: no second UDP attempt (per-destination memory)

## Caveats (honest)

- VMess-mux LIVE interop is verified only at framing level (Test I): the
  header bytes and the mux-over-AEAD-chunk round-trip against a scripted
  in-test peer. There is no live VMess-mux server in this harness, and
  this VM cannot originate the UDP/WS traffic to test his Cloudflare
  script end-to-end. Whether his script's mux router accepts d2xray's
  VMess mux in production awaits the user's on-device retest — the new
  log screen exists precisely so that retest produces evidence either way.
- The DNS watchdog path (UDP query sent but unanswered for ~5 s) is
  implemented and shares the same serveDnsViaTcp code as the tested
  throw path, but Test G2 exercises the throw path + straight-to-TCP
  memory; the timeout trigger itself is not covered by a JVM test
  (it needs a silent-but-open UDP channel and wall-clock control).
- The self-test, LogActivity and ProfileEditActivity are Android-runtime
  code: they compile against android.jar (exit 0) and follow the proven
  stage 1–5 patterns, but they cannot execute in this VM — on-device
  verification is the user's retest.
- The forwarder still handles DNS for ANY destination server address
  (nothing is hard-coded to 1.1.1.1); the 9.9.9.9 builder addition only
  widens what Android hands the TUN.
