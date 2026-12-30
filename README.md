# warp-c

Standalone pure C Cloudflare WARP client with its own vendored BoringSSL
(`vendor/boringssl`, a local copy — no external project or symlink required)
plus vendored ngtcp2 + nghttp3 for QUIC/HTTP/3. No root, no TUN: userspace
WireGuard over UDP (and MASQUE over HTTP/2 TLS or HTTP/3 QUIC) plus a minimal
outbound TCP/IP stack inside the tunnel.

## Components

- `src/blake2s.c`, `src/wg.c` — BLAKE2s, Noise IKpsk2 handshake, cookie reply,
  transport encryption, replay window, rekey/expiry.
- `src/tls_http.c` — BoringSSL TLS + HTTP/1.1 client over a pluggable byte
  transport (direct TCP or tunneled TCP).
- `src/reg.c` — Cloudflare WARP registration (`POST /reg`, `PATCH`, `GET`).
- `src/shape.c` — request shaping for the upstream v2 client: golden system
  prompt, canonical session ids, and the golden v2 tool set. Client tools are
  mapped onto the 12 official tools (`bash`→`shell`, `web_search`→`websearch`,
  `web_fetch`→`webfetch`, `task`→`subagent`, `ask`→`question`, ... case and
  `_`/`-` insensitive); unmappable tools are dropped. Covered by
  `test/test_shape_tools.c`.
- `src/tcp.c` — minimal userspace IPv6/IPv4 TCP stack (active open, MSS option,
  retransmit, OOO reassembly, window updates, half-close).
- `src/masque.c` — MASQUE CONNECT-IP client for Cloudflare WARP over HTTP/2
  (`warp_masque_connect`, default) or HTTP/3 (`warp_masque_connect_ex` with
  `WARP_MASQUE_TRANSPORT_H3`): ECDSA P-256 key generation + self-signed
  certificate, `PATCH /reg/<id>` enrollment (`key_type: secp256r1`,
  `tunnel_type: masque`), TLS with SNI `consumer-masque.cloudflareclient.com`,
  endpoint public-key pinning, HTTP/2 `CONNECT` (`cf-connect-proto:
  cf-connect-ip`) or HTTP/3 extended CONNECT (`:protocol: cf-connect-ip`),
  QUIC varint + RFC 9297/9484 capsule framing (DATA capsule type 0 carries one
  IP packet on HTTP/2; QUIC DATAGRAM frames carry IP packets on HTTP/3).
- `src/h3.c`, `src/h3.h` — HTTP/3 (QUIC) CONNECT-IP transport built on the
  vendored ngtcp2 1.27.1 + nghttp3 1.20.0 (`vendor/ngtcp2`, `vendor/nghttp3`)
  with ngtcp2's BoringSSL crypto backend. ALPN `h3`, TLS 1.3 handshake through
  `SSL_set_quic_method`, endpoint pin verification before the request is
  submitted, H3 control + QPACK streams, extended `CONNECT` request with
  `:protocol: cf-connect-ip` / `cf-connect-proto: cf-connect-ip` /
  `pq-enabled: false` / `user-agent: ""`, HTTP/3 datagrams (`SETTINGS_H3_DATAGRAM`
  0x33=1) carrying `varint(quarter stream ID) + varint(context ID 0) + IP packet`,
  and request-stream capsules. Covered by `test/test_h3.c`.
- `src/h2.c`, `src/h2.h`, `src/h2_huffman_table.h` — minimal HTTP/2 client
  (RFC 7540: preface, SETTINGS/ACK, HEADERS/CONTINUATION, DATA with padding,
  WINDOW_UPDATE, PING/ACK, GOAWAY, RST_STREAM, flow control) and HPACK
  (RFC 7541: static/dynamic tables, Huffman decoding).
Replaces libnghttp2 so the
  binary has no external HTTP/2 dependency. Covered by `test/test_h2.c`.
- `src/warp_exit.c` — one IO thread per exit owning the tunnel transport
  (WireGuard UDP socket or MASQUE HTTP/2 stream) and TCP stack; endpoint
  rotation, keepalive/rekey timers, probe via `https://1.1.1.1/cdn-cgi/trace`.
  `warp_exit_create()` = WireGuard, `warp_exit_create_masque()` = MASQUE.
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

No external HTTP/2 library is required: HTTP/2 + HPACK are in-tree (`src/h2.c`,
`src/h2.h`, `src/h2_huffman_table.h`). The QUIC/HTTP/3 stack is vendored under
`vendor/ngtcp2` and `vendor/nghttp3` (compiled by `build.sh` with the vendored
BoringSSL).

```sh
./build.sh warp-c          # -> ./warp-c
./build.sh test_pool_rotate
./build.sh test_h2           # offline HTTP/2 framing + HPACK/Huffman tests
./build.sh test_h3           # offline HTTP/3 datagram/version/validation tests
./build.sh test_masque       # offline varint/capsule/key/error tests
./build.sh test_anthropic    # offline Anthropic Messages <-> OpenAI conversion tests
./build.sh test_failover     # offline model failover/session classification tests
./build.sh test_shape_tools  # offline tool mapping + argument translation tests
./build.sh test_rotation     # offline /64 rotation/cooldown tests
```

## MASQUE quick test

```sh
./warp-c masque-trace ipv6            # register + enroll MASQUE key + HTTP/2 CONNECT-IP + /cdn-cgi/trace
./warp-c masque-trace --http3 ipv6    # same over QUIC/HTTP/3 (UDP 443)
```

`pool` and `socks` accept `--masque` to create every exit as a MASQUE CONNECT-IP
tunnel (each pool exit registers and enrolls its own ECDSA P-256 key). The
default transport is HTTP/2 over TLS/TCP 443; `--masque-http3` selects HTTP/3
over QUIC/UDP 443:

```sh
./warp-c pool --size 2 --masque
./warp-c pool --size 2 --masque-http3
./warp-c socks --masque --port 1081 --size 4 --sticky-ports 1082-1085
./warp-c socks --masque-http3 --port 1081 --size 4 --sticky-ports 1082-1085
```

`start.sh` defaults to `MASQUE=1` (HTTP/2); set `MASQUE=0` to use WireGuard over
UDP, or `MASQUE_HTTP3=1` to use HTTP/3 (QUIC/UDP) for MASQUE.

## Run with `warp` (Termux/Android)

The `scripts/` directory holds the deployment helpers used on this device:

- `scripts/start.sh` — start/stop/restart/status the `warp-c socks` service
  (`MASQUE=1` default, SOCKS `1081`, sticky `1082-1085`, admin `1090`,
  OpenAI/Anthropic API `8090`), waits for the listener, runs the tunnel test and
  prints the model latency summary (`scripts/warp_model_latency.py`).
- `scripts/warp` — one-command wrapper:
  `warp [status|up|restart|stop|omp|opencode]`.
- `scripts/warp_inject.py` — injects the `warp-c` provider into the `omp`
  and `opencode` configs.
- `scripts/warp_model_latency.py` — probes the omp provider models and prints
  the fastest one (called by `warp restart`; `MODEL_BENCH=0` disables).

Install (once):
```sh
ln -sf "$PWD/scripts/warp" "$HOME/bin/warp"
ln -sf "$PWD/scripts/start.sh" "$HOME/start.sh"
```

Commands:
```sh
warp restart     # stop + start warp-c (MASQUE pool + SOCKS/HTTP + AI gateway 8090)
warp status      # process status + admin log + /healthz of gateway 8090
warp up          # alias for restart
warp stop
warp omp         # ensure warp-c is running, inject provider "warp-c" into
                  # ~/.omp/agent/{models.yml,config.yml}, then exec omp
warp opencode    # ensure warp-c is running, inject provider "warp-c" into
                  # ~/.config/opencode/opencode.json, then exec opencode
```

`warp omp` writes `providers.warp-c` (`baseUrl: http://127.0.0.1:8090/v1`,
8 models) and sets `modelRoles.default: warp-c/deepseek-v4.1-flash-free:high`.
`warp opencode` sets `providers.warp-c.settings.baseURL` to
`http://127.0.0.1:8090/v1` and adds the 8 models. Both keep other providers,
plugins and MCP servers untouched, and back up each changed file as
`<file>.bak-warp-<epoch>`.

Environment overrides for `start.sh`: `MASQUE` (default 1; 0 = WireGuard),
`MASQUE_HTTP3` (default 0; 1 = MASQUE over HTTP/3 QUIC/UDP),
`MODEL_BENCH` (default 1), `PORT` (1081), `SIZE` (4), `STACK` (ipv6),
`STICKY_PORTS` (1082-1085), `MAX_CLIENTS` (256), `ADMIN_PORT` (1090),
`API_PORT` (8090), `WARP_DIR` (`$HOME/warp-c`), `MODEL_LATENCY_SCRIPT`.

## Local API (`--api-port`, default 8090 when passed by `start.sh`)

- `GET /v1/models` — OpenAI-style model list.
- `POST /v1/chat/completions` — OpenAI chat completions (SSE).
- `POST /v1/messages` — **Anthropic Messages API compatible** (`src/anthropic.c`):
  `system` string or block array, text / `tool_use` / `tool_result` content blocks,
  Anthropic `tools` (`input_schema` -> OpenAI `parameters`), non-stream JSON
  response and `stream: true` Anthropic SSE events (`message_start`,
  `content_block_start/delta/stop`, `message_delta`, `message_stop`).
  Errors use Anthropic's shape: `{"type":"error","error":{"type":...,"message":...}}`.
- `GET /healthz` — `{"status":"ok"}`.

### Model failover

When the requested model is refused by the upstream (`429`, `403` or `5xx`, e.g.
`429 FreeUsageLimitError`), `warp-c` tries the remaining models of
`/v1/models` in order and returns the first `200`.
Each attempt is logged to
stderr (`model failover: ...`), and a successful fallback logs
`model failover: requested=<model> used=<model>`.
Send the header
`X-Warp-No-Failover: 1` to disable failover for one request (used by
`warp_model_latency.py` so each model is measured on its own).

The Anthropic translation is based on the approach in
`bigdata2211it-web/opencode-free-proxy` (`server.mjs`) and the stop-reason /
error mapping in `jasonxu114514/opencode2api` (`internal/protocol/response.go`).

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
  bytes_up/down, retires, exits_created, proactive_rotations,
  distinct_egress_64, rotate_after_ms, max_leases, cooldown_ms,
  cooldown_max_ms
- `GET /exits` — active and draining entries (index, id, egress, endpoint,
  refs, sticky_keys, leases, rotate_in_ms, handshakes, handshake_ms, age_ms,
  retire metadata) plus `recent_retires` ring (last 16)
- `GET /sticky` — sticky key → exit index, entry id, last_used_age_ms
- `POST /rotate?key=<sticky>` — unpin a sticky key (next connection re-pins)
- `POST /retire?exit=<index>` — force-retire an active exit (same cooldown +
  background replacement path as a 429/403)

`POST`/`GET` on the wrong method returns 405 with `Allow`; bad key/exit returns
400; unknown key/index 404; retiring an inactive exit 409 (not active).

## Egress /64 rotation stability

Rotation is no longer purely reactive. The pool proactively retires exits
before they degrade, escalates cooldowns for repeat-offender /64s, and picks
non-sticky exits by health-aware scoring instead of blind round-robin:

- **Proactive age rotation** (`--rotate-after-sec`, default 1800s = 30min,
  0 = off): each exit gets a rotate-after deadline (created + age + up to
  10% deterministic jitter). When due — and only while more than one exit is
  active, one exit per worker cycle — it retires with reason `max_age` and
  the existing refill path replaces it. `--rotate-max-leases N` (default 0 =
  off) additionally retires an exit after N acquired leases (reason
  `max_leases`). Both count in `proactive_rotations` (/stats).
- **Strike-escalated /64 cooldown** (`--egress-cooldown-sec`, default 120s;
  `--egress-cooldown-max-sec`, default 1800s): every retire cools the egress
  /64 (IPv6 masked to /64, IPv4 to /32). A repeat retire of the same /64
  within 1h doubles the cooldown (120s → 240s → 480s … capped); a quiet
  hour resets strikes. A `Retry-After` header above the computed cooldown
  still wins as a floor.
- **Health-aware acquire scoring** (non-sticky only; sticky pinning is
  unchanged): candidates are scored by live refs, probe failures,
  consecutive/windowed errors, unhealthy flag, and lease/age exhaustion;
  the least-penalized exit wins (round-robin breaks ties).
- **Health worker**: cond-wait until the next probe is due (no busy spin),
  clears `healthy` on probe failure (3 failures → retire `health`), and
  detects egress drift — a probed egress whose /64 changed into another
  active/cooling /64 retires with reason `egress_drift`.

Flags apply to both `pool` and `socks`. `distinct_egress_64` in /stats
should equal the active count; /exits exposes per-exit `leases` and
`rotate_in_ms` (-1 when age rotation is off). Offline unit coverage for the
/64 key masking and cooldown escalation: `./build.sh test_rotation`.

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
- Egress /64 rotation stability: `test_rotation` offline checks pass
  (/64 masking, strike cooldown doubling/cap/overflow); live smoke on alt
  ports (`--port 1199 --size 2 --rotate-after-sec 5 --admin-port 1190`):
  distinct_egress_64 == active, leases tracked per exit, admin retire
  replaced the /64, and proactive `max_age` rotation fired
  (proactive_rotations ≥ 1).

- Post-Phase-3 hardening (Dec 29): endpoint prioritization — Cloudflare
  randomizes the order of the 15 registered endpoints (3 hosts × ports
  {2408, 500, 1701, 4500} + fallbacks) and the non-2408 ports were observed
  dead, burning the ~6s-per-endpoint handshake window before a working
  `:2408` was reached; `warp_exit_create` now stable-sorts literal `:2408`
  first, other literal ports second, hostnames last. Trace/pool failures now
  surface the real reason via `warp_exit_error()` instead of an empty
  message, and the TLS error path no longer misreports BoringSSL's
  `X509_V_ERR_INVALID_CALL` ("verification never completed" sentinel) as a
  certificate failure. Verified: `trace ipv6` 3/3 PASS (handshake 0.9s
  direct / ~13s with hostname failover, probe ~0.2s, `warp=on`); production
  restarted on the new binary: `/healthz` ok, curl via 1081 and sticky 1082
  both `warp=on` on distinct egresses, API `/v1/models` OK.

- HTTP/3 MASQUE (Dec 30 2026): vendored ngtcp2 1.27.1 + nghttp3 1.20.0 with the
  BoringSSL crypto backend (`warp_h3_version()` -> `ngtcp2 1.27.1 / nghttp3 1.20.0`).
  Live `./warp-c masque-trace --http3 ipv6`:
  `MASQUE tunnel OK in 1519ms via 162.159.198.2:443 (HTTP/3 (QUIC))` then
  `PROBE OK in 4253ms: egress=2a09:bac1:34a0:50::23:47f`; `--http3 ipv4`
  (egress `104.28.215.132`) and `--http3 dual` also passed; `masque-trace ipv6`
  (HTTP/2) still passes (no regression). `pool --size 1 --masque-http3` became
  ready with `active=1` and a WARP egress; `socks --masque-http3 --port 1301
  --size 1` served both `curl -x socks5h://127.0.0.1:1301` and
  `curl -x http://127.0.0.1:1301` to `https://www.cloudflare.com/cdn-cgi/trace`
  (`warp=on`, `colo=SIN`) with `/healthz` `{"ok":true,"active":1,...}`.
  Invalid: `./warp-c masque-trace --http3 bogus` ->
  `masque exit create failed: unsupported stack bogus` (exit 1). `test_h3`
  passes (version, QUIC TLS ctx, datagram encode/decode incl. varint boundaries
  63/64/16384, truncated/empty invalid inputs, connect validation, NULL handling)
  and all offline tests (`test_h2`, `test_masque`, `test_rotation`,
  `test_shape_tools`, `test_anthropic`, `test_failover`, `test_pool_rotate`,
  `test_dns`) still pass.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the phased plan (admin API, HTTP proxy,
health/DNS, tests, stretch goals).
