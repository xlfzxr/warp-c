# warp-c Roadmap

Status: Dec 29 2026. Goal: evolve `warp-c` from a working WARP egress-rotator
into a robust local egress gateway for automation (Blood Browser CDP contexts,
CLI tools) without root/TUN. `warp-c` is standalone: its BoringSSL lives in
`vendor/boringssl` and it has no dependency on any other local project.

## Baseline (done)

- Cloudflare WARP registration (`POST /reg`, `PATCH`, `GET`), WireGuard
  Noise IKpsk2 handshake, userspace IPv6/IPv4 TCP/IP stack, TLS/HTTP probe.
- SOCKS5 CONNECT proxy on loopback with exit pool, round-robin leases,
  429/403 exit retirement + `/64` cooldown + background replacement.
- Sticky egress: `--sticky-ports` (port-pinned keys) and RFC 1929 username key;
  LRU 512 sticky keys; transparent rebind when an exit retires.
- `--max-clients` (default 256), multi-listener poll loop.
- Startup hardening: 30s handshake wait, transient retries until 90s deadline,
  waits up to 30s for preload before listening; atomic `build.sh` install.
- Production: `~/start.sh` runs port 1081 + sticky 1082-1085, size 4, ipv6.
- Verified live with curl and Blood Browser CDP per-context proxies.

## Principles

1. Loopback-only by default; admin surface never exposed publicly without auth.
2. Every phase ships with a one-line live verification command; no regression
   of existing curl/CDP usage.
3. Fix observability and client compatibility before adding transports.
4. No root/TUN dependency. Android system VPN is out of scope.
5. Treat Cloudflare endpoints/registration as unreliable: every network step
   must timeout, retry with backoff, and degrade cleanly.

## Phase 1 — Observability & Control Plane (P0, S–M) — DONE

Status: implemented (src/admin.c/.h, pool accessors/stats, socks5 structured
request log, `--admin-port` wiring, `~/start.sh` `ADMIN_PORT` default 1090).
Verified live on curl + Blood Browser: health/stats/exits/sticky, rotate,
retire (with cooldown + replacement), structured `req` lines.

Problem: running pool is opaque; can't inspect exits/sticky bindings or rotate
without restart.

- Add admin server: `--admin-port 1090` (127.0.0.1) JSON HTTP API:
  - `GET /healthz` → `{ok,active,preload,cooling}`
  - `GET /stats` → uptime, pool size/active/standby/cooling, requests, bytes,
    reconnect/retire counts, sticky count
  - `GET /exits` → per-entry index, egress IPv6, refs, sticky keys bound count,
    retire reason/time, handshake count
  - `GET /sticky` → key → exit index, last_used
  - `POST /rotate?key=<sticky>` → unpin key (next connection gets fresh exit)
  - `POST /retire?exit=<index>` → force retire an exit (same path as 429)
- Structured request log (stderr/logfile): timestamp, listener port, sticky key
  (or `-`), exit index, target host:port, HTTP status sniff, bytes up/down,
  duration ms. Bounded size or `SIGHUP` log reopen.
- Verify: `curl 127.0.0.1:1090/stats`, `POST /rotate`, requests move exit.

Files: new `src/admin.c/.h`, pool accessor functions in `src/pool.c`,
`src/main.c` wiring, `src/socks5.c` logging.

## Phase 2 — Proxy Protocol Completion (P0, M) — DONE

Status: implemented (auto-detect on same listener or `--http-port`, HTTP CONNECT + absolute-URI plain HTTP, Basic Proxy-Authorization -> sticky key, `--require-auth` + `--allow-users`, idle timeout, handshake/connect timeouts, max concurrent cap). Verified with curl: absolute-URI and CONNECT via HTTP proxy, sticky via `--proxy-user`, separate `--http-port`, 407 without auth, allowlist (alice/bob ok, charlie 407).

Problem: only SOCKS5 CONNECT is supported; many tools/browsers prefer HTTP
proxy, and listeners accept unauthenticated clients by default.

- HTTP proxy support: auto-detect first byte (`0x05` = SOCKS5, else HTTP) on the
  same listeners or separate `--http-port 1086`; support `CONNECT host:port`
  and absolute-URI plain HTTP forwarding.
- HTTP `Proxy-Authorization: Basic user:pass` → username becomes sticky key
  (same semantics as SOCKS5 RFC 1929).
- Auth controls: `--require-auth` (reject no-auth on main port), optional
  allowlist of sticky usernames, constant-time password compare if passwords
  are added later.
- Timeouts & limits: handshake/negotiation timeout, idle timeout, connect
  timeout, max concurrent per-client cap, reject oversized headers/targets.
- Verify: `curl -x http://127.0.0.1:1086 ...` sticky via proxy-user; Chrome
  `--proxy-server=http://...`; unauthenticated rejected when required.

Files: new `src/proxy.c/.h` or extend `src/socks5.c`; config flags in
`src/main.c`; README usage.

## Phase 3 — Egress Health, Retirement & DNS (P1, M–L) — DONE

Status: complete (Dec 29 2026). Background health probes + /exits exposure +
smarter retirement classification (403 challenge vs plain 403/429; consecutive
5xx/failed spike + windowed error rate: >=5 failures in 60s) done earlier.
Now finished: startup/preload options (`--wait-preload-ms`, `--wait-full`,
jittered preload with 0-500ms per-exit jitter + 0-750ms retry jitter);
configurable DNS layer (new `src/resolve.c/.h`: system getaddrinfo, DoH
RFC 8484 POST to cloudflare-dns.com, explicit DNS server with UDP→TCP
fallback, `auto` chaining; 128-entry TTL cache default 60s;
`--dns-tunnel` resolves target hostnames through the WireGuard tunnel itself
via TCP DNS to 2606:4700:4700::1111 / 1.1.1.1); stack validation done
(`trace ipv4` and `trace dual` pass; `pool --stack ipv4` gets a real IPv4
egress; `test_dns` 34 offline+live checks pass). Live verification:
`socks --dns-mode doh` (port 1181) and `socks --dns-tunnel` (port 1182)
both serve curl through WARP egress with /stats requests=1 failed=0.
Rotation-stability addendum (Dec 29 2026): proactive age/lease rotation
(`--rotate-after-sec` default 1800s, `--rotate-max-leases`), strike-escalated
/64 cooldown (`--egress-cooldown-sec` 120s doubling per repeat retire within
1h, capped by `--egress-cooldown-max-sec` 1800s), health-aware acquire
scoring, cond-wait health worker with `healthy` clearing + egress-drift
retire. Observability: `proactive_rotations`, `distinct_egress_64` in /stats;
`leases`, `rotate_in_ms` in /exits. Offline `test_rotation` covers /64
masking + cooldown math.

Problem: exit health is only probed at creation; retirement relies on SOCKS
sniff of 429/403; hostname resolution depends on Termux/glibc DNS quirks.

- Background health checks: periodic `trace` probe per active exit (e.g. 60s);
  mark unhealthy, retire + replace; expose status in `/exits`.
- Smarter retirement: classify HTTP 403 challenge/CAPTCHA vs plain transfer
  errors; count per-exit connect/TLS/timeout failures with threshold; windowed
  error rate; keep `/64` cooldown. Never retire on client-side 4xx.
- Startup/preload options: `--wait-preload-ms`, `--wait-full`, jittered
  preload so parallel exits don't all register at once.
- DNS: configurable resolution layer — system `getaddrinfo` (current),
  explicit DNS server via TCP/UDP fallback, or DoH resolver; small cache with
  TTL; in-tunnel resolution option where feasible. This addresses the Termux
  network where UDP/53 is blocked but DoH/TCP DNS works.
- Stack validation: dual-stack and IPv4 pool tests; document QUIC/UDP not
  tunneled (TCP-only) and browser fallback behavior.
- Verify: fake 429/403 injection replaces exit and rebinds sticky keys; DoH
  path resolves when system DNS fails.

Files: `src/warp_exit.c`, `src/pool.c`, new `src/resolve.c/.h` if needed.

## Phase 4 — Scale, Tests & Deployment (P1, M)

- Automated checks: extract tests for `parse_port_list`, sticky LRU eviction,
  round-robin fairness, auth parsing; `./test/run.sh` runs unit + live scripts
  (`test_warp_sticky.sh`, existing rotate test) behind an opt-in flag.
- Stress & leak audit: 100+ parallel connections, FD/memory checks, lock
  contention on pool mutex; verify 64-exit ceiling behavior.
- Config & service: optional config file (`~/.config/warp-c/config`) or env
  defaults; runsv/runit service unit with restart/backoff; log rotation.
- Verify: stress run completes with zero crashes/FD leaks; `test/run.sh`
  passes; service auto-restarts.

## Phase 5 — Stretch (P2+, only if a concrete need appears)

- MASQUE: CONNECT-IP over HTTP/2 (TLS 443, `cf-connect-proto: cf-connect-ip`)
  implemented in `src/masque.c`, `warp_exit_create_masque()`, and
  `warp-c masque-trace`. HTTP/3 (QUIC) is now implemented too (Dec 30 2026):
  `src/h3.c`/`src/h3.h` on vendored ngtcp2 1.27.1 + nghttp3 1.20.0 with the
  BoringSSL crypto backend (`vendor/ngtcp2`, `vendor/nghttp3`), selected via
  `warp_masque_connect_ex(..., WARP_MASQUE_TRANSPORT_H3, ...)`,
  `warp-c masque-trace --http3`, `--masque-http3` on `pool`/`socks`, or
  `MASQUE_HTTP3=1` in `scripts/start.sh`. Live-verified against Cloudflare's
  MASQUE endpoint (`162.159.198.2:443`, UDP/QUIC) with probe egress `warp=on`;
  HTTP/2 remains the default transport and fallback.
- System VPN/TUN: not feasible on Termux without root; would require Android
  `VpnService` app wrapper — separate project.
- Account tier management (WARP+/Zero Trust): not needed for current rotation
  use case; keep anonymous registrations.
- Browser automation toolkit: helper for CDP contexts + sticky port mapping,
  WebRTC leak guidance, profile-to-key mapping, and health-aware port selection.

## Recommended next 3

1. Phase 4 automated test harness: `./test/run.sh` running the unit tests
   (`test_dns`, `test_pool_rotate`, `test_http`, `test_reg`) plus opt-in live
   scripts, so every change has a one-command gate.
2. Phase 4 stress & leak audit: 100+ parallel connections through the proxy,
   FD/memory checks, pool-mutex contention, 64-exit ceiling behavior.
3. Phase 4 config & service: optional `~/.config/warp-c/config` file (or env
   defaults), runsv/runit unit with restart backoff, log rotation.
