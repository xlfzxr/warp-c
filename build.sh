#!/usr/bin/env bash
# Build warp-c: pure C sources + static BoringSSL (vendored, patched btls-sys).
set -euo pipefail
cd "$(dirname "$0")"

BSL="${BORINGSSL_DIR:-"$(cd "$(dirname "$0")" && pwd)/vendor/boringssl"}"
NGTCP2_DIR="$PWD/vendor/ngtcp2"
NGHTTP3_DIR="$PWD/vendor/nghttp3"
CC="${CC:-$(command -v clang || command -v cc || command -v gcc)}"
CXX="${CXX:-$(command -v clang++ || command -v c++)}"

if [ ! -f "$BSL/include/openssl/ssl.h" ] || [ ! -f "$BSL/lib/libssl.a" ] || \
   [ ! -f "$BSL/lib/libcrypto.a" ]; then
  echo "BoringSSL vendor not found at $BSL" >&2
  exit 1
fi

if [ ! -f "$NGTCP2_DIR/lib/includes/ngtcp2/ngtcp2.h" ] || \
   [ ! -f "$NGHTTP3_DIR/lib/includes/nghttp3/nghttp3.h" ]; then
  echo "ngtcp2/nghttp3 vendor not found at $NGTCP2_DIR / $NGHTTP3_DIR" >&2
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
H3_INCLUDES="-I$NGTCP2_DIR/lib/includes -I$NGTCP2_DIR/crypto/includes -I$NGHTTP3_DIR/lib/includes"
CFLAGS="-O2 -g -Wall -Wextra -std=gnu11 -D_GNU_SOURCE -I$BSL/include -Isrc $H3_INCLUDES $SAN_FLAGS"

build_obj() {
  local src="$1" obj="$2"
  "$CC" $CFLAGS -c "$src" -o "$obj"
}

# Builds the vendored QUIC/HTTP/3 stack (ngtcp2 + nghttp3 + ngtcp2 BoringSSL
# crypto backend) into build/vendor/*.o. Objects are cached and rebuilt only
# when their source changes or the vendor flags change.
VENDOR_OBJS=""
build_vendor() {
  local dir=build/vendor
  mkdir -p "$dir"
  # Platform capabilities normally provided by cmake's config.h.
  local vendor_flags="-O2 -g -std=gnu11 -D_GNU_SOURCE -DHAVE_ARPA_INET_H=1 -DHAVE_NETINET_IN_H=1 -DHAVE_UNISTD_H=1"
  local flags_file="$dir/flags"
  local changed=0
  if [ ! -f "$flags_file" ] || [ "$(cat "$flags_file")" != "$SAN_FLAGS" ]; then
    changed=1
    printf '%s' "$SAN_FLAGS" > "$flags_file"
  fi
  local c o
  for c in "$NGHTTP3_DIR"/lib/*.c "$NGHTTP3_DIR"/lib/sfparse/*.c; do
    o="$dir/nghttp3_$(basename "${c%.c}").o"
    if [ "$changed" = 1 ] || [ ! -f "$o" ] || [ "$c" -nt "$o" ]; then
      "$CC" $vendor_flags $SAN_FLAGS -DNGHTTP3_STATICLIB \
        -DBUILDING_NGHTTP3 -I"$NGHTTP3_DIR/lib/includes" -I"$NGHTTP3_DIR/lib" \
        -c "$c" -o "$o"
    fi
    VENDOR_OBJS="$VENDOR_OBJS $o"
  done
  for c in "$NGTCP2_DIR"/lib/*.c; do
    o="$dir/ngtcp2_$(basename "${c%.c}").o"
    if [ "$changed" = 1 ] || [ ! -f "$o" ] || [ "$c" -nt "$o" ]; then
      "$CC" $vendor_flags $SAN_FLAGS -DNGTCP2_STATICLIB \
        -DBUILDING_NGTCP2 -I"$NGTCP2_DIR/lib/includes" -I"$NGTCP2_DIR/lib" \
        -I"$NGTCP2_DIR/crypto/includes" -c "$c" -o "$o"
    fi
    VENDOR_OBJS="$VENDOR_OBJS $o"
  done
  for c in "$NGTCP2_DIR/crypto/shared.c" "$NGTCP2_DIR/crypto/boringssl/boringssl.c"; do
    o="$dir/ngtcp2_crypto_$(basename "${c%.c}").o"
    if [ "$changed" = 1 ] || [ ! -f "$o" ] || [ "$c" -nt "$o" ]; then
      "$CC" $vendor_flags $SAN_FLAGS -DNGTCP2_STATICLIB \
        -DBUILDING_NGTCP2 -I"$NGTCP2_DIR/lib/includes" -I"$NGTCP2_DIR/lib" \
        -I"$NGTCP2_DIR/crypto/includes" -I"$NGTCP2_DIR/crypto" -I"$BSL/include" \
        -c "$c" -o "$o"
    fi
    VENDOR_OBJS="$VENDOR_OBJS $o"
  done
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

CORE_SRCS="src/util.c src/blake2s.c src/json.c src/resolve.c src/tls_http.c src/wg.c src/reg.c src/h2.c src/h3.c src/masque.c src/tcp.c src/warp_exit.c src/pool.c src/socks5.c src/admin.c src/shape.c src/anthropic.c src/api.c"
build_vendor
CORE_OBJS=" build/embedded_assets.o"
build_obj build/embedded_assets.c build/embedded_assets.o
for s in $CORE_SRCS; do
  o="build/$(basename "${s%.c}").o"
  build_obj "$s" "$o"
  CORE_OBJS="$CORE_OBJS $o"
done
CORE_OBJS="$CORE_OBJS $VENDOR_OBJS"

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
  link_bin build/test_masque build/test_masque.o build/masque.o build/h2.o build/h3.o build/util.o build/reg.o build/json.o build/resolve.o build/tls_http.o $VENDOR_OBJS
  echo "built: build/test_masque"
elif [ "$TARGET" = "test_h3" ]; then
  build_obj test/test_h3.c build/test_h3.o
  link_bin build/test_h3 build/test_h3.o build/h3.o build/masque.o build/h2.o build/util.o build/reg.o build/json.o build/resolve.o build/tls_http.o $VENDOR_OBJS
  echo "built: build/test_h3"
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
