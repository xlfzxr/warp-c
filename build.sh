#!/usr/bin/env bash
# Build warp-c: pure C sources + static BoringSSL (vendored, patched btls-sys).
set -euo pipefail
cd "$(dirname "$0")"

BSL="${BORINGSSL_DIR:-"$(cd "$(dirname "$0")" && pwd)/vendor/boringssl"}"
CC="${CC:-$(command -v clang || command -v cc || command -v gcc)}"
CXX="${CXX:-$(command -v clang++ || command -v c++)}"

if [ ! -f "$BSL/include/openssl/ssl.h" ] || [ ! -f "$BSL/lib/libssl.a" ] || \
   [ ! -f "$BSL/lib/libcrypto.a" ]; then
  echo "BoringSSL vendor not found at $BSL" >&2
  exit 1
fi

mkdir -p build
python3 - <<'PY' > build/embedded_assets.c
def cstr(path):
    data = open(path, 'rb').read()
    out = ['"']
    for b in data:
        if b == 34:
            out.append('\\"')
        elif b == 92:
            out.append('\\\\')
        elif 32 <= b < 127:
            out.append(chr(b))
        else:
            out.append('\\%03o' % b)
    out.append('"')
    return ''.join(out)
print('const char warp_asset_prompt_v2[] =')
print(cstr('assets/opencode_prompt_v2.txt') + ';')
print('const char warp_asset_tools_json[] =')
print(cstr('assets/opencode_tools.json') + ';')
PY
TARGET="${1:-warp-c}"
SANITIZE="${SANITIZE:-}"
if [ "${2:-}" = "sanitize" ]; then SANITIZE=1; fi
SAN_FLAGS=""
if [ -n "$SANITIZE" ] && [ "$SANITIZE" != "0" ]; then
  SAN_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined"
fi
CFLAGS="-O2 -g -Wall -Wextra -std=gnu11 -D_GNU_SOURCE -I$BSL/include -Isrc $SAN_FLAGS"

build_obj() {
  local src="$1" obj="$2"
  "$CC" $CFLAGS -c "$src" -o "$obj"
}

link_bin() {
  local out="$1"; shift
  # NDK/Android bionic folds pthread into libc and its sysroot ships no
  # libpthread.so at all (ld.lld: unable to find library -lpthread), so drop
  # the flag for NDK cross compilers. Termux's native clang sysroot does
  # provide the stub, hence the compiler-name check. -lm stays: bionic still
  # ships libm.so per API level.
  local pthread_lib="-lpthread"
  case "$(basename "$CC")$(basename "$CXX")" in
    *android*) pthread_lib="" ;;
  esac
  # shellcheck disable=SC2086 # pthread_lib intentionally unquoted (may be empty)
  # shellcheck disable=SC2086 # SAN_FLAGS intentionally unquoted (may be empty)
  "$CXX" -O2 $SAN_FLAGS "$@" "$BSL/lib/libssl.a" "$BSL/lib/libcrypto.a" $pthread_lib -lm -o "$out"
}

CORE_SRCS="src/util.c src/blake2s.c src/json.c src/resolve.c src/tls_http.c src/wg.c src/reg.c src/h2.c src/masque.c src/tcp.c src/warp_exit.c src/pool.c src/socks5.c src/admin.c src/shape.c src/anthropic.c src/api.c"
CORE_OBJS=" build/embedded_assets.o"
build_obj build/embedded_assets.c build/embedded_assets.o
for s in $CORE_SRCS; do
  o="build/$(basename "${s%.c}").o"
  build_obj "$s" "$o"
  CORE_OBJS="$CORE_OBJS $o"
done

if [ "$TARGET" = "test_dns" ]; then
  build_obj test/test_dns.c build/test_dns.o
  link_bin build/test_dns build/test_dns.o build/resolve.o build/tls_http.o build/util.o
  echo "built: build/test_dns"
elif [ "$TARGET" = "test_http" ]; then
  build_obj test/test_http.c build/test_http.o
  link_bin build/test_http build/test_http.o build/util.o build/resolve.o build/tls_http.o
  echo "built: build/test_http"
elif [ "$TARGET" = "test_reg" ]; then
  build_obj test/test_reg.c build/test_reg.o
  link_bin build/test_reg build/test_reg.o build/reg.o build/json.o build/resolve.o build/tls_http.o build/util.o
  echo "built: build/test_reg"
elif [ "$TARGET" = "test_wg_real" ]; then
  build_obj test/test_wg_real.c build/test_wg_real.o
  link_bin build/test_wg_real build/test_wg_real.o $CORE_OBJS
  echo "built: build/test_wg_real"
elif [ "$TARGET" = "test_trace" ]; then
  build_obj test/test_trace.c build/test_trace.o
  link_bin build/test_trace build/test_trace.o $CORE_OBJS
  echo "built: build/test_trace"
elif [ "$TARGET" = "test_pool_rotate" ]; then
  build_obj test/test_pool_rotate.c build/test_pool_rotate.o
  link_bin build/test_pool_rotate build/test_pool_rotate.o $CORE_OBJS
  echo "built: build/test_pool_rotate"
elif [ "$TARGET" = "test_rotation" ]; then
  build_obj test/test_rotation.c build/test_rotation.o
  link_bin build/test_rotation build/test_rotation.o $CORE_OBJS
  echo "built: build/test_rotation"
elif [ "$TARGET" = "test_masque" ]; then
  build_obj test/test_masque.c build/test_masque.o
  link_bin build/test_masque build/test_masque.o build/masque.o build/h2.o build/util.o build/reg.o build/json.o build/resolve.o build/tls_http.o
  echo "built: build/test_masque"
elif [ "$TARGET" = "test_h2" ]; then
  build_obj test/test_h2.c build/test_h2.o
  link_bin build/test_h2 build/test_h2.o build/h2.o
  echo "built: build/test_h2"
elif [ "$TARGET" = "test_anthropic" ]; then
  build_obj test/test_anthropic.c build/test_anthropic.o
  link_bin build/test_anthropic build/test_anthropic.o build/anthropic.o build/json.o build/util.o
  echo "built: build/test_anthropic"
elif [ "$TARGET" = "test_failover" ]; then
  build_obj test/test_failover.c build/test_failover.o
  link_bin build/test_failover build/test_failover.o $CORE_OBJS
  echo "built: build/test_failover"
elif [ "$TARGET" = "test_shape_tools" ]; then
  build_obj test/test_shape_tools.c build/test_shape_tools.o
  link_bin build/test_shape_tools build/test_shape_tools.o $CORE_OBJS
  echo "built: build/test_shape_tools"
elif [ "$TARGET" = "warp-c" ]; then
  build_obj src/main.c build/main.o
  link_bin build/warp-c $CORE_OBJS build/main.o
  cp build/warp-c ./warp-c.new
  mv -f ./warp-c.new ./warp-c
  echo "built: $PWD/warp-c"
fi
