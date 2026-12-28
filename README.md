# warp-c

Port of the `opencode2api/internal/warp` subsystem to pure C with vendored
BoringSSL (from `~/MITM-OC/native/vendor/boringssl`). No root, no TUN: userspace
WireGuard over UDP plus a minimal outbound TCP/IP stack inside the tunnel.

## Components

- `src/blake2s.c`, `src/wg.c` — BLAKE2s, Noise IKpsk2 handshake, cookie reply,
  transport encryption, replay window, rekey/expiry.
- `src/tls_http.c` — BoringSSL TLS + HTTP/1.1 client over a pluggable byte
  transport (direct TCP or tunneled TCP).
- `src/reg.c` — Cloudflare WARP registration (`POST /reg`, `PATCH`, `GET`).
- `src/tcp.c` — minimal userspace IPv6/IPv4 TCP stack (active open, MSS option,
  retransmit, OOO reassembly, window updates, half-close).
- `src/warp_exit.c` — one IO thread per exit owning UDP socket, WG state, TCP
  stack; endpoint rotation, keepalive/rekey timers, probe via
  `https://1.1.1.1/cdn-cgi/trace`.
- `src/pool.c` — exit pool: synchronous first exit, background preload
  (half of size, jittered so parallel exits don't register simultaneously),
  round-robin leases, sticky leases (pinned key per exit; transparently rebinds
  if the exit is retired), 429/403 penalization with /64 egress cooldown and
  background replacement, registration rate-limit backoff.
- `src/resolve.c` — configurable DNS resolution layer: system `getaddrinfo`,
  DNS-over-HTTPS (RFC 8484), raw DNS to an explicit resolver (UDP with TCP
  fallback), or `auto` chaining; 128-entry TTL cache; literal-IP
  short-circuit; direct transport (registration/probe/DoH bootstrap) always
  uses the system backend to avoid recursion.
- `src/socks5.c` — local SOCKS5 CONNECT proxy (127.0.0.1), one lease per
  connection, HTTP status sniffing for 429/403 rotation, optional sticky
  listeners/pinned ports, RFC 1929 username/password (username selects a
  sticky key), per-process connection limit.

## Build

```sh
./build.sh warp-c          # -> ./warp-c
./build.sh test_pool_rotate
```

## Releases (CD)

GitHub Actions CD (`.github/workflows/warp-c-cd.yml`) publishes binaries on
every `v*.*.*` tag push (e.g. `v0.1.0`). There is a single target:

- `warp-c-<version>-android-arm64.tar.gz` — Android/Termux ARM64 (bionic),
  cross-compiled with the Android NDK; bundles `libc++_shared.so` alongside
  the binary.

No Linux build exists: the vendored BoringSSL static libs are Android bionic
ABI (they reference bionic-only `__errno` and `std::__ndk1::*` symbols), so
they cannot link a glibc Linux binary on any runner — that would require
rebuilding BoringSSL from its (patched) source, which is not vendored. CI
(`.github/workflows/warp-c-ci.yml`) therefore cross-compiles the same
Android target and verifies the ELF (AArch64, `/system/bin/linker64`) instead
of running it, since an Android binary cannot execute on the Ubuntu host.

Each tarball ships with a `.sha256` file. To cut a release:

```sh
git tag v0.1.0
git push origin v0.1.0
```

Manual `workflow_dispatch` runs build the Android target and upload it as a
workflow artifact only — nothing is published.

## Usage

```sh
./warp-c regtest
./warp-c trace ipv6                       # register + handshake + trace probe
./warp-c pool --size 4 --stack ipv6       # create pool, preload, print egresses
./warp-c socks --port 1081 --size 4 --stack ipv6
./warp-c socks --port 1081 --size 4 --stack ipv6 \
  --sticky-ports 1082-1084 --max-clients 256 --admin-port 1090
curl --socks5-hostname 127.0.0.1:1081 https://www.cloudflare.com/cdn-cgi/trace

# Admin/control plane (loopback only, JSON):
curl -s http://127.0.0.1:1090/healthz
curl -s http://127.0.0.1:1090/stats
curl -s http://127.0.0.1:1090/exits
curl -s http://127.0.0.1:1090/sticky
curl -s -X POST 'http://127.0.0.1:1090/rotate?key=port:1082'
curl -s -X POST 'http://127.0.0.1:1090/retire?exit=0'

# Sticky egress per listener port (useful for CDP browser contexts):
curl --socks5-hostname 127.0.0.1:1082 https://www.cloudflare.com/cdn-cgi/trace

# Sticky egress per SOCKS5 username (RFC 1929; password is ignored):
curl --socks5-hostname 127.0.0.1:1081 --proxy-user profileA:x \
  https://www.cloudflare.com/cdn-cgi/trace

# HTTP proxy: the same listener auto-detects SOCKS5 (0x05) vs HTTP:
curl -x http://127.0.0.1:1081 http://example.com
curl -x http://127.0.0.1:1081 https://example.com
# Or a separate HTTP listener:
./warp-c socks --port 1081 --http-port 1086 --size 4
# Auth enforcement:
./warp-c socks --port 1081 --require-auth --allow-users alice,bob
curl -x -U alice:x http://127.0.0.1:1081 http://example.com

# Startup/preload control:
./warp-c socks --port 1081 --size 4 --wait-preload-ms 60000   # wait up to 60s for preload (default 30000)
./warp-c socks --port 1081 --size 4 --wait-full               # wait until every exit is active

# DNS layer (default: system getaddrinfo, 60s TTL cache):
./warp-c socks --port 1081 --dns-mode doh                     # DNS-over-HTTPS (cloudflare-dns.com/dns-query)
./warp-c socks --port 1081 --dns-mode doh --doh-host dns.google --doh-path /query
./warp-c socks --port 1081 --dns-mode server --dns-server 9.9.9.9:53   # raw DNS, UDP then TCP fallback
./warp-c socks --port 1081 --dns-mode auto                    # system, then doh, then server
./warp-c socks --port 1081 --dns-cache-sec 300                # longer TTL (0 disables the cache)
./warp-c socks --port 1081 --dns-tunnel                       # resolve targets inside the WARP tunnel
```

Sticky ports pin every connection on that port to the same WARP exit while it
stays active; if it gets 429/403 and is retired, the next connection on the key
rebinds to a fresh active exit. Ports without a sticky key rotate round-robin
unless the client authenticates with a username, which is used as the sticky
key. `--max-clients` bounds concurrent proxy clients (default 256; extra
connections are closed immediately).
`--require-auth` rejects clients without credentials; `--allow-users` (comma
list) restricts credentials to the listed usernames and forces auth required.
`--idle-timeout SEC` sets idle timeout for tunneled connections (default 300).

Stack options: `ipv6` (default, egress per /64), `ipv4`, `dual`. Unknown/empty
`source_ipv6` is ignored (same as the Go config on Termux, where no IPv6
interface exists for `IPV6_FREEBIND`).

**TCP only:** the userspace tunnel carries TCP. QUIC/UDP traffic is not
tunneled; browsers and HTTP clients that try QUIC/HTTP3 first fall back to
TCP automatically (Chrome/Firefox do this silently), so no client-side change
is needed. DNS for proxy targets is resolved before/at connect time through
the configurable DNS layer below, and `--socks5-hostname`-style hostname
targets are resolved inside warp-c, not by the client.

## DNS resolution layer

Hostname resolution for proxy targets (and the registration/probe bootstrap)
goes through `src/resolve.c`:

- `--dns-mode system` (default): `getaddrinfo(3)`, historical behavior.
- `--dns-mode doh`: DNS-over-HTTPS, RFC 8484 wire format
  (`application/dns-message`). `--doh-host` (default `cloudflare-dns.com`),
  `--doh-path` (default `/dns-query`), port 443.
- `--dns-mode server`: raw DNS to `--dns-server` (default `1.1.1.1:53`;
  `host:port`, `[v6]:port`, or hostname). UDP first, TCP fallback per
  RFC 7766 — for networks where UDP/53 is blocked (e.g. some Termux/Android
  setups) but TCP DNS or HTTPS works.
- `--dns-mode auto`: system first, then DoH, then explicit server.
- `--dns-cache-sec N`: TTL cache (default 60s, 0 disables). 128 entries, LRU
  eviction. Literal IPs never touch DNS.
- `--dns-tunnel`: additionally resolve proxy target hostnames *inside* the WARP
  tunnel (TCP DNS to a literal Cloudflare resolver via the exit's own tunnel),
  so target IPs match the egress and local DNS pollution is bypassed. Falls
  back to the configured layer when the tunnel query fails.

The direct transport used for registration, probes, and the DoH bootstrap
always resolves through the system backend — otherwise DoH would need DNS to
resolve its own host (recursion).

## Admin API & request log

`socks --admin-port 1090` starts a loopback-only JSON HTTP control plane
(`127.0.0.1`, default disabled):

- `GET /healthz` — `{ok, active, preload, cooling, size, standby, inflight}`
- `GET /stats` — uptime, pool counts, totals: requests, failed_requests,
  bytes_up/down, retires, exits_created
- `GET /exits` — active and draining entries (index, id, egress, endpoint,
  refs, sticky_keys, handshakes, handshake_ms, age_ms, retire metadata) plus
  `recent_retires` ring (last 16)
- `GET /sticky` — sticky key → exit index, entry id, last_used_age_ms
- `POST /rotate?key=<sticky>` — unpin a sticky key (next connection re-pins)
- `POST /retire?exit=<index>` — force-retire an active exit (same cooldown +
  background replacement path as a 429/403)

`POST`/`GET` on the wrong method returns 405 with `Allow`; bad key/exit returns
400; unknown key/index 404; retiring an inactive exit 409 (not active).

Each request against the SOCKS proxy emits one structured stdout line:

```
req ts_ms=<realtime_ms> listener=<port> sticky=<key or -> exit=<index> target=<host>:<port> status=<http status or 0> up=<bytes> down=<bytes> dur_ms=<ms> failed=<0|1> result=<ok|...>
```

## Verified

- `trace ipv6`: handshake ~0.9s, probe ~0.2s, `warp=on` with public WARP IPv6.
- `pool --size 4`: 4 distinct /64 egresses, preload 2.
- `socks` via curl: round-robin egress rotation, parallel connections, large
  HTTPS transfer, graceful SIGINT teardown.
- `test_pool_rotate`: HTTP 429 retires the exit, cools its /64, background
  replacement lands on a different /64.
- Sticky listeners + RFC 1929 auth: verified live with `--sticky-ports 1092,1093`
  on a 2-exit pool — each sticky port and each auth username stayed pinned to
  one exit, distinct keys spread across distinct exits, unauthenticated main
  port alternated round-robin. `socks` now waits up to 30s for the pool
  preload (half of `--size`) before announcing listeners; startup retries
  transient registration/handshake/probe failures until a 90s deadline.
  `~/start.sh` passes `--sticky-ports 1082-1085 --max-clients 256` by default
  (override with `STICKY_PORTS=... MAX_CLIENTS=...`, `HTTP_PORT=...` for a
  separate HTTP-proxy listener; `REQUIRE_AUTH=1`, `ALLOW_USERS=...`,
  `IDLE_TIMEOUT=...`).
- Admin API + request log verified live on a 2-exit pool (`--admin-port 1090`):
  `/healthz`, `/stats` (requests/bytes/retires), `/exits` (endpoint, handshake
  ms, sticky key counts, recent retire ring), `/sticky` (key→exit, last_used),
  `POST /rotate?key=alice` unpinned and next connection rebound to a fresh
  exit, `POST /retire?exit=0` retired the exit (stats active=1 cooling=1
  retires=1, reason `admin`, background replacement), 404/405/409/400 paths
  checked, and every SOCKS request emitted one structured `req ...` log line.
- HTTP proxy + auth verified live: auto-detect on the main listener
  (`curl -x http://127.0.0.1:1101 http://example.com`, CONNECT via
  `https://example.com`), absolute-URI plain HTTP, Basic
  `Proxy-Authorization` mapped to sticky key (`curl -x ... --proxy-user alice:x`
  pinned requests to one exit), `--require-auth` (no creds -> 407), `--allow-users`
  (alice/bob allowed, charlie -> 407), separate `--http-port 1103`, and
  handshake/idle/connect timeout + max concurrent cap enforced by design.
- Blood Browser 0.1.8 CDP (`127.0.0.1:9222`) per-context proxy check on the
  production pool: contexts using `socks5://127.0.0.1:1082..1085` stayed pinned
  to their assigned WARP exit across separate contexts and navigations;
  `1081` alternated round-robin; default context through the global direct
  proxy stayed `warp=off`. Helper: `/data/data/com.termux/files/usr/tmp/cdp_warp_sticky.mjs`.
- Background health probes: new `healthy`, `probe_failures`, `last_probe_ms`
  fields in `/exits` (probe every 60s; threshold 3 consecutive failures →
  retire with reason `health`).
- Smarter retirement classification: 403 responses whose first chunk
  contains `Attention Required` retire with reason `http_403_challenge`;
  plain 403/429 still use `http_<status>`; ≥3 consecutive requests with
  status ≥500 or connection/client failures force-retire with reason
  `http_error_spike` (verified with three `http://httpbin.org/status/500`
  requests through the proxy; `/exits` showed reason `http_error_spike`).
- Windowed error rate (per exit, 60s window): `/exits` now exposes
  `consecutive_failures` and `windowed_errors` per exit, and `/stats` a
  pool-wide `windowed_errors` (last 60s). ≥5 failures within the window
  (non-consecutive allowed, e.g. 500,500,200,500,500,500) also
  force-retires with reason `http_error_spike` (live-verified on a
  size-1 test pool: retire happened exactly at the 5th windowed failure,
  not at 4).
- DNS layer: `test_dns` passes 34 offline+live checks (query wire format,
  response parsing incl. compression pointers and CNAME chains, NXDOMAIN /
  id-mismatch / qtype-mismatch rejection, literal short-circuits, system +
  DoH + server + auto backends, cache miss/hit counters). Live on a 1-exit
  pool: `socks --dns-mode doh` (port 1181) served `curl --socks5-hostname
  https://www.cloudflare.com/cdn-cgi/trace` through the WARP egress
  (`/stats` requests=1 failed_requests=0) and `socks --dns-tunnel` (port
  1182) did the same with in-tunnel TCP DNS resolution (dur_ms≈417).
- Stack validation: `trace ipv4` and `trace dual` register, handshake
  (<1s), and probe `warp=on`; `pool --size 2 --stack ipv4` preloads to a
  real IPv4 egress (e.g. `104.28.215.133`), confirming the v4 path end to
  end. QUIC/UDP remains outside the tunnel by design (TCP only).
- Preload jitter: parallel exits now stagger registration with 0–500ms
  jitter per exit and 0–750ms on retry pauses; `--wait-preload-ms` /
  `--wait-full` control the pre-listen wait.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the phased plan (admin API, HTTP proxy,
health/DNS, tests, stretch goals).
