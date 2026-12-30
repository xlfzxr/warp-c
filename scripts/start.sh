#!/usr/bin/env bash
# warp-c SOCKS5 shortcut: bash ~/start.sh [start|stop|status|restart]
set -uo pipefail

WARP_DIR="${WARP_DIR:-$HOME/warp-c}"
PORT="${PORT:-1081}"
SIZE="${SIZE:-4}"
STACK="${STACK:-ipv6}"
# 1 = MASQUE CONNECT-IP (HTTP/2 over TLS 443 by default); 0 = WireGuard over UDP.
MASQUE="${MASQUE:-1}"
# 1 = MASQUE CONNECT-IP over HTTP/3 (QUIC/UDP 443) instead of HTTP/2 (requires MASQUE=1).
MASQUE_HTTP3="${MASQUE_HTTP3:-0}"
# 1 = after start, probe omp provider models and log the fastest response.
MODEL_BENCH="${MODEL_BENCH:-1}"
STICKY_PORTS="${STICKY_PORTS-1082-1085}"
MAX_CLIENTS="${MAX_CLIENTS:-256}"
REQUIRE_AUTH="${REQUIRE_AUTH:-0}"
ALLOW_USERS="${ALLOW_USERS:-}"
IDLE_TIMEOUT="${IDLE_TIMEOUT:-300}"
ADMIN_PORT="${ADMIN_PORT:-1090}"
HTTP_PORT="${HTTP_PORT:-}"
API_PORT="${API_PORT:-8090}"
# Phase 3 knobs (empty/0 = warp-c defaults, no behavior change)
WAIT_PRELOAD_MS="${WAIT_PRELOAD_MS:-}"
WAIT_FULL="${WAIT_FULL:-0}"
DNS_MODE="${DNS_MODE:-}"
DNS_SERVER="${DNS_SERVER:-}"
DOH_HOST="${DOH_HOST:-}"
DOH_PATH="${DOH_PATH:-}"
DNS_CACHE_SEC="${DNS_CACHE_SEC:-}"
DNS_TUNNEL="${DNS_TUNNEL:-0}"
# Egress /64 rotation knobs (empty = warp-c defaults: rotate-after 1800s,
# max-leases off, cooldown 120s escalating to 1800s; 0 = feature off)
ROTATE_AFTER_SEC="${ROTATE_AFTER_SEC:-}"
ROTATE_MAX_LEASES="${ROTATE_MAX_LEASES:-}"
EGRESS_COOLDOWN_SEC="${EGRESS_COOLDOWN_SEC:-}"
EGRESS_COOLDOWN_MAX_SEC="${EGRESS_COOLDOWN_MAX_SEC:-}"
PIDFILE="$WARP_DIR/socks.pid"
LOGFILE="$WARP_DIR/socks.log"
BIN="$WARP_DIR/warp-c"

is_running() {
  [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null
}

stop_server() {
  if is_running; then
    pid="$(cat "$PIDFILE")"
    echo "[..] stopping warp-c socks (pid $pid)..."
    kill -INT "$pid" 2>/dev/null || true
    for _ in $(seq 1 10); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.5
    done
    kill -9 "$pid" 2>/dev/null || true
    echo "[ok] stopped"
  else
    echo "[--] not running"
  fi
  rm -f "$PIDFILE"
}

start_server() {
  if is_running; then
    echo "[!!] already running on 127.0.0.1:$PORT (pid $(cat "$PIDFILE"))"
    echo "     use: bash $0 restart | stop | status"
    return 0
  fi
  rm -f "$PIDFILE"
  if [ ! -x "$BIN" ]; then
    echo "[..] building warp-c..."
    (cd "$WARP_DIR" && ./build.sh warp-c) || return 1
  fi
  echo "[..] starting warp-c socks on 127.0.0.1:$PORT (size=$SIZE stack=$STACK masque=$MASQUE masque_http3=$MASQUE_HTTP3 sticky_ports=${STICKY_PORTS:-none} max_clients=$MAX_CLIENTS admin_port=${ADMIN_PORT:-off} rotate_after_sec=${ROTATE_AFTER_SEC:-1800(default)})..."
  args=(socks --port "$PORT" --size "$SIZE" --stack "$STACK" --max-clients "$MAX_CLIENTS")
  if [ "$MASQUE" = 1 ]; then
    args+=(--masque)
    if [ "$MASQUE_HTTP3" = 1 ]; then args+=(--masque-http3); fi
  fi
  if [ -n "$STICKY_PORTS" ]; then args+=(--sticky-ports "$STICKY_PORTS"); fi
  if [ "$REQUIRE_AUTH" = 1 ] || [ -n "$ALLOW_USERS" ]; then args+=(--require-auth); fi
  if [ -n "$ALLOW_USERS" ]; then args+=(--allow-users "$ALLOW_USERS"); fi
  if [ "$IDLE_TIMEOUT" != 300 ]; then args+=(--idle-timeout "$IDLE_TIMEOUT"); fi
  if [ -n "$ADMIN_PORT" ] && [ "$ADMIN_PORT" != "0" ]; then args+=(--admin-port "$ADMIN_PORT"); fi
  if [ -n "$HTTP_PORT" ]; then args+=(--http-port "$HTTP_PORT"); fi
  if [ -n "$API_PORT" ] && [ "$API_PORT" != "0" ]; then args+=(--api-port "$API_PORT"); fi
  if [ -n "$WAIT_PRELOAD_MS" ]; then args+=(--wait-preload-ms "$WAIT_PRELOAD_MS"); fi
  if [ "$WAIT_FULL" = 1 ]; then args+=(--wait-full); fi
  if [ -n "$DNS_MODE" ]; then args+=(--dns-mode "$DNS_MODE"); fi
  if [ -n "$DNS_SERVER" ]; then args+=(--dns-server "$DNS_SERVER"); fi
  if [ -n "$DOH_HOST" ]; then args+=(--doh-host "$DOH_HOST"); fi
  if [ -n "$DOH_PATH" ]; then args+=(--doh-path "$DOH_PATH"); fi
  if [ -n "$DNS_CACHE_SEC" ]; then args+=(--dns-cache-sec "$DNS_CACHE_SEC"); fi
  if [ "$DNS_TUNNEL" = 1 ]; then args+=(--dns-tunnel); fi
  if [ -n "$ROTATE_AFTER_SEC" ]; then args+=(--rotate-after-sec "$ROTATE_AFTER_SEC"); fi
  if [ -n "$ROTATE_MAX_LEASES" ]; then args+=(--rotate-max-leases "$ROTATE_MAX_LEASES"); fi
  if [ -n "$EGRESS_COOLDOWN_SEC" ]; then args+=(--egress-cooldown-sec "$EGRESS_COOLDOWN_SEC"); fi
  if [ -n "$EGRESS_COOLDOWN_MAX_SEC" ]; then args+=(--egress-cooldown-max-sec "$EGRESS_COOLDOWN_MAX_SEC"); fi
  ( cd "$WARP_DIR"; nohup ./warp-c "${args[@]}" > "$LOGFILE" 2>&1 & echo $! > "$PIDFILE" )
  pid="$(cat "$PIDFILE" 2>/dev/null)"
  echo "[..] pid $pid, waiting for pool + listener (registration takes a few seconds)..."
  ok=0
  for i in $(seq 1 150); do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "[!!] warp-c exited early:"
      tail -n 20 "$LOGFILE" 2>/dev/null
      # Only remove the pidfile if it still refers to OUR instance; a
      # concurrent start may have replaced it with a healthy one.
      if [ "$(cat "$PIDFILE" 2>/dev/null)" = "$pid" ]; then rm -f "$PIDFILE"; fi
      return 1
    fi
    if grep -qE 'SOCKS5(/HTTP)? listener' "$LOGFILE" 2>/dev/null; then
      ok=1
      break
    fi
    sleep 1
  done
  if [ "$ok" = 1 ] && [ -n "$API_PORT" ] && [ "$API_PORT" != "0" ]; then
    for i in $(seq 1 30); do
      if grep -q 'OpenAI API on' "$LOGFILE" 2>/dev/null; then break; fi
      if ! kill -0 "$pid" 2>/dev/null; then echo "[!!] warp-c exited early:"; tail -n 20 "$LOGFILE" 2>/dev/null; if [ "$(cat "$PIDFILE" 2>/dev/null)" = "$pid" ]; then rm -f "$PIDFILE"; fi; return 1; fi
      sleep 1
    done
    if grep -q 'OpenAI API on' "$LOGFILE" 2>/dev/null; then ok=2; fi
  fi
  if [ "$ok" != 1 ] && [ "$ok" != 2 ]; then
    echo "[!!] listener did not come up in time; see $LOGFILE"
    return 1
  fi
  echo "[ok] SOCKS5/HTTP listener on 127.0.0.1:$PORT (pid $pid)"
  if [ "$ok" = 2 ]; then echo "[ok] OpenAI API on http://127.0.0.1:$API_PORT/v1"; fi
  echo ""
  echo "=== Test tunnel ==="
  trace="$(timeout 30 curl -sS --socks5-hostname "127.0.0.1:$PORT" https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true)"
  ip="$(printf '%s\n' "$trace" | grep '^ip=' | head -n1)"
  warp="$(printf '%s\n' "$trace" | grep '^warp=' | head -n1)"
  if [ -n "$ip" ] && [ -n "$warp" ]; then
    echo "  ✅ tunnel OK: $ip $warp"
  else
    echo "  ⚠️  test failed (pool may still be preloading); check: tail -f $LOGFILE"
  fi
  echo ""
  echo "=== Pakai proxy ==="
  echo "  curl --socks5-hostname 127.0.0.1:$PORT https://www.cloudflare.com/cdn-cgi/trace"
  echo "  export ALL_PROXY=socks5h://127.0.0.1:$PORT"
  echo "  log:  $LOGFILE"
  echo "  stop: bash $0 stop"
  if [ "$ok" = 2 ] && [ "$MODEL_BENCH" = 1 ]; then
    echo ""
    echo "=== Model latency (omp provider: ${OMP_PROVIDER:-warp-c}) ==="
    latency_script="${MODEL_LATENCY_SCRIPT:-$WARP_DIR/scripts/warp_model_latency.py}"
    if [ ! -f "$latency_script" ]; then
      latency_script="$HOME/projects/network/warp_model_latency.py"
    fi
    python3 "$latency_script" "$API_PORT" \
      "${OMP_MODELS_FILE:-$HOME/.omp/agent/models.yml}" "${OMP_PROVIDER:-warp-c}" || true
  fi
}

status_server() {
  if is_running; then
    echo "[ok] running on 127.0.0.1:$PORT (pid $(cat "$PIDFILE"))"
    tail -n 8 "$LOGFILE" 2>/dev/null
  else
    echo "[--] not running"
    return 1
  fi
}

cmd="${1:-start}"
case "$cmd" in
  start) start_server ;;
  stop) stop_server ;;
  restart) stop_server; start_server ;;
  status) status_server ;;
  *) echo "usage: bash $0 [start|stop|status|restart]"; exit 1 ;;
esac
