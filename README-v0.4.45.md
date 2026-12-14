# d2xray v0.4.45

- SSH Cloudflare mode removed (embedded cloudflared gone, APK back to ~1.9 MB).
  Its SNI could never be a bug host: Cloudflare Access TCP routes by hostname.
- SSH Stunnel mode kept: TLS with free SNI + pure-Kotlin SSH client,
  DNS-over-TCP through the SSH channel (v0.4.44 fix kept).
- Leftover sshcf profiles are dropped on load.
- Manual build: manual-build/build-v0445.sh (set KS_PASS env for signing).
