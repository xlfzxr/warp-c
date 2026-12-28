#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

uint64_t now_realtime_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

void random_bytes(void *buf, size_t n) {
    uint8_t *p = buf;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t done = 0;
        while (done < n) {
            ssize_t r = read(fd, p + done, n - done);
            if (r <= 0) break;
            done += (size_t)r;
        }
        close(fd);
        if (done == n) return;
    }
    /* Last-resort fallback: never leave a key uninitialised. */
    uint64_t seed = now_realtime_ms() ^ ((uint64_t)getpid() << 32) ^ (uintptr_t)buf;
    for (size_t i = 0; i < n; i++) {
        seed = seed * 6364136223846793005ull + 1442695040888963407ull;
        p[i] = (uint8_t)(seed >> 33);
    }
}

int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static const char b64tab[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t outcap) {
    size_t need = ((len + 2) / 3) * 4;
    if (outcap <= need) return 0;
    size_t o = 0, i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = b64tab[(v >> 18) & 63];
        out[o++] = b64tab[(v >> 12) & 63];
        out[o++] = b64tab[(v >> 6) & 63];
        out[o++] = b64tab[v & 63];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        int rem = (int)(len - i);
        if (rem == 2) v |= (uint32_t)in[i + 1] << 8;
        out[o++] = b64tab[(v >> 18) & 63];
        out[o++] = b64tab[(v >> 12) & 63];
        out[o++] = rem == 2 ? b64tab[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
    return o;
}

static int b64val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

ssize_t base64_decode(const char *in, size_t len, uint8_t *out, size_t outcap) {
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        if (c == '=') break;
        int v = b64val(c);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outcap) return -1;
            out[o++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    return (ssize_t)o;
}

void hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 15];
    }
    out[len * 2] = 0;
}

int parse_ip_addr(const char *s, int *family, uint8_t *addr16) {
    if (!s) return -1;
    while (*s == ' ' || *s == '\t') s++;
    char buf[128];
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\n' || s[n - 1] == '\r')) n--;
    /* Strip CIDR prefix and surrounding brackets. */
    if (n >= 2 && s[0] == '[') {
        const char *close = memchr(s, ']', n);
        if (!close) return -1;
        size_t inner = (size_t)(close - s - 1);
        if (inner >= sizeof(buf)) return -1;
        memcpy(buf, s + 1, inner);
        buf[inner] = 0;
    } else {
        const char *slash = memchr(s, '/', n);
        if (slash) n = (size_t)(slash - s);
        if (n >= sizeof(buf)) return -1;
        memcpy(buf, s, n);
        buf[n] = 0;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, buf, &a6) == 1) {
        if (family) *family = AF_INET6;
        if (addr16) memcpy(addr16, &a6, 16);
        return 0;
    }
    struct in_addr a4;
    if (inet_pton(AF_INET, buf, &a4) == 1) {
        if (family) *family = AF_INET;
        if (addr16) {
            memset(addr16, 0, 16);
            memcpy(addr16, &a4, 4);
        }
        return 0;
    }
    return -1;
}

void format_ip_addr(int family, const uint8_t *addr, char *out, size_t outcap) {
    if (family == AF_INET6) {
        inet_ntop(AF_INET6, addr, out, (socklen_t)outcap);
    } else if (family == AF_INET) {
        inet_ntop(AF_INET, addr, out, (socklen_t)outcap);
    } else if (outcap > 0) {
        out[0] = 0;
    }
}
