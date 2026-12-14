# d2xray v0.4.44 (vc72)

Sources pushed 2026-12-14 at owner order: SSH Cloudflare mode (embedded
cloudflared, preset ssh-tcp.dfathu.com), SSH Stunnel mode, DNS-over-TCP
through SSH channel, 40-QType DNSTT, operator-DNS picker, airplane-mode
recovery.

## cloudflared binary NOT in repo
`lib/arm64-v8a/libcloudflared.so` (~25.9 MB stripped) is excluded.
To rebuild: download official cloudflared arm64 release, strip it,
patch the string `/etc/resolv.conf` -> `//proc/self/fd/0` (same length;
Android has no resolv.conf, app feeds one via stdin), place at
`cloudflared/libcloudflared.so`, then run `manual-build/build-v0444.sh`
with `KS_PATH`/`KS_PASS` env for your own signing keystore.
