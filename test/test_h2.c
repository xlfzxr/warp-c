#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/h2.h"

static int failures = 0;

#define CHECK(cond, name)                                 \
    do {                                                   \
        if (cond) {                                       \
            printf("ok %s\n", name);                     \
        } else {                                           \
            printf("FAIL %s (line %d)\n", name, __LINE__); \
            failures++;                                   \
        }                                                  \
    } while (0)

/* ---------------- helpers ---------------- */

static size_t hex2bytes(const char *hex, uint8_t *out, size_t cap) {
    size_t n = 0;
    for (const char *p = hex; p[0] && p[1] && n < cap; p += 2) {
        unsigned v = 0;
        sscanf(p, "%2x", &v);
        out[n++] = (uint8_t)v;
    }
    return n;
}

static size_t build_frame(uint8_t *out, size_t cap, uint8_t type, uint8_t flags,
                           uint32_t sid, const uint8_t *payload, size_t plen) {
    if (9 + plen > cap) return 0;
    out[0] = (uint8_t)((plen >> 16) & 0xff);
    out[1] = (uint8_t)((plen >> 8) & 0xff);
    out[2] = (uint8_t)(plen & 0xff);
    out[3] = type;
    out[4] = flags;
    out[5] = (uint8_t)((sid >> 24) & 0x7f);
    out[6] = (uint8_t)((sid >> 16) & 0xff);
    out[7] = (uint8_t)((sid >> 8) & 0xff);
    out[8] = (uint8_t)(sid & 0xff);
    if (plen) memcpy(out + 9, payload, plen);
    return 9 + plen;
}

/* Drain everything warp_h2_send() produces into out (NUL not appended). */
static size_t drain_send(warp_h2 *h2, uint8_t *out, size_t cap) {
    size_t total = 0;
    for (;;) {
        uint8_t tmp[65536];
        size_t n = 0;
        if (warp_h2_send(h2, tmp, sizeof(tmp), &n) < 0) break;
        if (n == 0) break;
        if (total + n <= cap) {
            memcpy(out + total, tmp, n);
            total += n;
        } else {
            total += n;
        }
    }
    return total;
}

static int count_frame_type(const uint8_t *buf, size_t len, uint8_t want_type,
                             uint8_t want_flags_mask, uint8_t want_flags, uint32_t want_sid) {
    size_t pos = 0;
    int count = 0;
    while (pos + 9 <= len) {
        uint32_t flen = ((uint32_t)buf[pos] << 16) | ((uint32_t)buf[pos + 1] << 8) | buf[pos + 2];
        uint8_t type = buf[pos + 3];
        uint8_t flags = buf[pos + 4];
        uint32_t sid = (((uint32_t)buf[pos + 5] << 24) | ((uint32_t)buf[pos + 6] << 16) |
                         ((uint32_t)buf[pos + 7] << 8) | buf[pos + 8]) & 0x7fffffff;
        if (type == want_type && (flags & want_flags_mask) == want_flags &&
            (want_sid == 0xffffffffu || sid == want_sid))
            count++;
        pos += 9 + flen;
    }
    return count;
}

/* ---------------- data callback capture ---------------- */

typedef struct {
    uint8_t data[65536];
    size_t len;
    int calls;
} capture;

static void on_data_cb(void *ctx, const uint8_t *data, size_t len) {
    capture *c = ctx;
    c->calls++;
    if (c->len + len <= sizeof(c->data)) {
        memcpy(c->data + c->len, data, len);
        c->len += len;
    }
}

static const warp_h2_header CONNECT_HEADERS[] = {
    {":method", "CONNECT"},
    {":authority", "cloudflareaccess.com:443"},
    {"cf-connect-proto", "cf-connect-ip"},
    {"pq-enabled", "false"},
    {"user-agent", ""},
};

static warp_h2 *new_connected(capture *cap) {
    warp_h2 *h2 = warp_h2_new(on_data_cb, cap);
    if (!h2) return NULL;
    if (warp_h2_submit_connect(h2, CONNECT_HEADERS,
                                sizeof(CONNECT_HEADERS) / sizeof(CONNECT_HEADERS[0])) != 1) {
        warp_h2_free(h2);
        return NULL;
    }
    return h2;
}

int main(void) {
    /* 1. HPACK integer coding */
    {
        uint8_t buf[8];
        size_t n = warp_h2_hpack_encode_int(buf, sizeof(buf), 5, 1337);
        CHECK(n == 3 && buf[0] == 0x1f && buf[1] == 0x9a && buf[2] == 0x0a,
              "hpack/int-1337-prefix5");
        uint32_t v = 0;
        size_t used = 0;
        CHECK(warp_h2_hpack_decode_int(buf, n, 5, &v, &used) == 0 && v == 1337 && used == 3,
              "hpack/int-decode-1337");
        n = warp_h2_hpack_encode_int(buf, sizeof(buf), 5, 10);
        CHECK(n == 1 && buf[0] == 0x0a, "hpack/int-10-prefix5");
        n = warp_h2_hpack_encode_int(buf, sizeof(buf), 5, 31);
        CHECK(n == 2 && buf[0] == 0x1f && buf[1] == 0x00, "hpack/int-31-prefix5");
        n = warp_h2_hpack_encode_int(buf, sizeof(buf), 4, 9);
        CHECK(n == 1 && buf[0] == 0x09, "hpack/int-9-prefix4");
        n = warp_h2_hpack_encode_int(buf, sizeof(buf), 4, 10);
        CHECK(n == 1 && buf[0] == 0x0a, "hpack/int-10-prefix4");
        n = warp_h2_hpack_encode_int(buf, sizeof(buf), 4, 15);
        CHECK(n == 2 && buf[0] == 0x0f && buf[1] == 0x00, "hpack/int-15-prefix4");
        n = warp_h2_hpack_encode_int(buf, sizeof(buf), 7, 126);
        CHECK(n == 1 && buf[0] == 0x7e, "hpack/int-126-prefix7");
        n = warp_h2_hpack_encode_int(buf, sizeof(buf), 7, 127);
        CHECK(n == 2 && buf[0] == 0x7f && buf[1] == 0x00, "hpack/int-127-prefix7");
        CHECK(warp_h2_hpack_encode_int(buf, 1, 5, 1337) == 0, "hpack/int-cap-too-small");
        CHECK(warp_h2_hpack_decode_int(buf, 1, 5, &v, &used) == -1, "hpack/int-truncated");
        CHECK(warp_h2_hpack_decode_int(buf, 0, 5, &v, &used) == -1, "hpack/int-empty");
        uint8_t hdr[1] = {0x1f};
        CHECK(warp_h2_hpack_decode_int(hdr, 1, 5, &v, &used) == -1, "hpack/int-needs-more");
        /* overflow guard: many continuation bytes */
        uint8_t big[8] = {0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
        CHECK(warp_h2_hpack_decode_int(big, sizeof(big), 5, &v, &used) == -1,
              "hpack/int-overflow");
    }

    /* 2. Huffman decoding (RFC 7541 Appendix C.4) */
    {
        uint8_t enc[64];
        char out[256];
        size_t olen = 0;
        size_t n = hex2bytes("f1e3c2e5f23a6ba0ab90f4ff", enc, sizeof(enc));
        CHECK(warp_h2_huffman_decode(enc, n, out, sizeof(out), &olen) == 0 && olen == 15 &&
                  strcmp(out, "www.example.com") == 0,
              "huff/www.example.com");
        n = hex2bytes("a8eb10649cbf", enc, sizeof(enc));
        CHECK(warp_h2_huffman_decode(enc, n, out, sizeof(out), &olen) == 0 && olen == 8 &&
                  strcmp(out, "no-cache") == 0,
              "huff/no-cache");
        n = hex2bytes("25a849e95ba97d7f", enc, sizeof(enc));
        CHECK(warp_h2_huffman_decode(enc, n, out, sizeof(out), &olen) == 0 && olen == 10 &&
                  strcmp(out, "custom-key") == 0,
              "huff/custom-key");
        n = hex2bytes("25a849e95bb8e8b4bf", enc, sizeof(enc));
        CHECK(warp_h2_huffman_decode(enc, n, out, sizeof(out), &olen) == 0 && olen == 12 &&
                  strcmp(out, "custom-value") == 0,
              "huff/custom-value");
        /* EOS symbol (30 bits of 1s) is invalid in a stream */
        n = hex2bytes("ffffffff", enc, sizeof(enc));
        CHECK(warp_h2_huffman_decode(enc, n, out, sizeof(out), &olen) == -1,
              "huff/eos-rejected");
        /* output buffer too small */
        n = hex2bytes("f1e3c2e5f23a6ba0ab90f4ff", enc, sizeof(enc));
        CHECK(warp_h2_huffman_decode(enc, n, out, 8, &olen) == -1, "huff/out-cap-small");
    }

    /* 3. connect request: preface + SETTINGS + WINDOW_UPDATE + HEADERS */
    {
        warp_h2 *h2 = warp_h2_new(NULL, NULL);
        CHECK(warp_h2_submit_connect(h2, CONNECT_HEADERS,
                                      sizeof(CONNECT_HEADERS) / sizeof(CONNECT_HEADERS[0])) == 1,
              "connect/submit-stream-1");
        CHECK(warp_h2_submit_connect(h2, CONNECT_HEADERS, 1) == -1,
              "connect/double-submit-rejected");
        uint8_t *wire = malloc(65536);
        size_t n = drain_send(h2, wire, 65536);
        CHECK(n > 24 && memcmp(wire, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0,
              "connect/preface");
        size_t pos = 24;
        int settings_ok = 0, wu_ok = 0, headers_ok = 0;
        while (pos + 9 <= n) {
            uint32_t flen = ((uint32_t)wire[pos] << 16) | ((uint32_t)wire[pos + 1] << 8) |
                             wire[pos + 2];
            uint8_t type = wire[pos + 3];
            uint8_t flags = wire[pos + 4];
            uint32_t sid = (((uint32_t)wire[pos + 5] << 24) |
                             ((uint32_t)wire[pos + 6] << 16) |
                             ((uint32_t)wire[pos + 7] << 8) | wire[pos + 8]) & 0x7fffffff;
            const uint8_t *pl = wire + pos + 9;
            if (type == 0x4 && flen == 12) {
                /* INITIAL_WINDOW_SIZE=16MiB and ENABLE_CONNECT_PROTOCOL=1 */
                settings_ok = pl[0] == 0 && pl[1] == 4 && pl[2] == 1 && pl[3] == 0 &&
                               pl[4] == 0 && pl[5] == 0 && pl[6] == 0 && pl[7] == 8 &&
                               pl[11] == 1;
            } else if (type == 0x8 && flen == 4 && sid == 0) {
                wu_ok = (pl[0] == 1 && pl[1] == 0 && pl[2] == 0 && pl[3] == 0);
            } else if (type == 0x1 && sid == 1 && flags == 0x4) {
                headers_ok = 1;
                /* the HPACK literal block contains the exact CONNECT field names/values */
                uint8_t *tmp = malloc(flen + 1);
                memcpy(tmp, pl, flen);
                tmp[flen] = 0;
                int has = 1;
                const char *need[] = {":method", "CONNECT", ":authority",
                                       "cloudflareaccess.com:443", "cf-connect-proto",
                                       "cf-connect-ip", "pq-enabled", "false", "user-agent"};
                for (size_t k = 0; k < sizeof(need) / sizeof(need[0]); k++) {
                    /* search raw bytes (values are not NUL-terminated strings) */
                    size_t nl = strlen(need[k]);
                    int found = 0;
                    for (size_t i = 0; i + nl <= flen; i++) {
                        if (memcmp(pl + i, need[k], nl) == 0) {
                            found = 1;
                            break;
                        }
                    }
                    if (!found) has = 0;
                }
                CHECK(has, "connect/headers-contain-connect-fields");
                int no_scheme = 1;
                for (size_t i = 0; i + 7 <= flen; i++)
                    if (memcmp(pl + i, ":scheme", 7) == 0 ||
                        memcmp(pl + i, ":path", 5) == 0)
                        no_scheme = 0;
                CHECK(no_scheme, "connect/headers-no-scheme-path");
                free(tmp);
            }
            pos += 9 + flen;
        }
        CHECK(settings_ok, "connect/settings-payload");
        CHECK(wu_ok, "connect/conn-window-update");
        CHECK(headers_ok, "connect/headers-frame");
        free(wire);
        warp_h2_free(h2);
    }

    /* 4. responses: SETTINGS, HEADERS :status 200 (0x88), DATA, PING, WINDOW_UPDATE */
    {
        capture cap = {0};
        warp_h2 *h2 = new_connected(&cap);
        uint8_t frame[1024];
        size_t n;
        uint8_t pl[64];
        uint8_t *wire = malloc(65536);
        drain_send(h2, wire, 65536); /* discard connect preface/settings/headers */

        /* server SETTINGS with INITIAL_WINDOW_SIZE = 100000 */
        pl[0] = 0; pl[1] = 4; pl[2] = 0; pl[3] = 1; pl[4] = 0x86; pl[5] = 0xa0;
        n = build_frame(frame, sizeof(frame), 0x4, 0, 0, pl, 6);
        CHECK(warp_h2_recv(h2, frame, n) == 0, "recv/settings-ok");
        size_t wn = drain_send(h2, wire, 65536);
        CHECK(wn == 9 && wire[3] == 0x4 && wire[4] == 0x1, "recv/settings-ack");

        /* HEADERS :status 200 indexed (0x88) */
        pl[0] = 0x88;
        n = build_frame(frame, sizeof(frame), 0x1, 0x4, 1, pl, 1);
        CHECK(warp_h2_recv(h2, frame, n) == 0 && warp_h2_status(h2) == 200,
              "recv/status-200-indexed");
        CHECK(warp_h2_failed(h2) == 0, "recv/status-200-not-failed");

        /* PING -> ACK with same opaque bytes */
        memcpy(pl, "abcdefgh", 8);
        n = build_frame(frame, sizeof(frame), 0x6, 0, 0, pl, 8);
        CHECK(warp_h2_recv(h2, frame, n) == 0, "recv/ping-ok");
        wn = drain_send(h2, wire, 65536);
        CHECK(wn == 17 && wire[3] == 0x6 && wire[4] == 0x1 &&
                  memcmp(wire + 9, "abcdefgh", 8) == 0,
              "recv/ping-ack");

        /* DATA split byte by byte -> delivered once, window updates queued */
        const char *msg = "hello";
        n = build_frame(frame, sizeof(frame), 0x0, 0, 1, (const uint8_t *)msg, 5);
        int recv_ok = 1;
        for (size_t i = 0; i < n; i++) {
            if (warp_h2_recv(h2, frame + i, 1) != 0) recv_ok = 0;
        }
        CHECK(recv_ok && cap.calls == 1 && cap.len == 5 && memcmp(cap.data, "hello", 5) == 0,
              "recv/data-byte-by-byte");
        wn = drain_send(h2, wire, 65536);
        CHECK(count_frame_type(wire, wn, 0x8, 0xff, 0, 0) == 1 &&
                  count_frame_type(wire, wn, 0x8, 0xff, 0, 1) == 1,
              "recv/window-update-conn-and-stream");

        /* DATA with padding: 1 byte pad length (2), 3 payload bytes, 2 pad bytes */
        uint8_t padded[6] = {2, 'a', 'b', 'c', 'x', 'y'};
        n = build_frame(frame, sizeof(frame), 0x0, 0x8, 1, padded, sizeof(padded));
        CHECK(warp_h2_recv(h2, frame, n) == 0 && cap.calls == 2 &&
                  cap.len == 8 && memcmp(cap.data + 5, "abc", 3) == 0,
              "recv/data-padding");

        /* Two DATA frames concatenated in one recv */
        uint8_t two[256];
        size_t n1 = build_frame(two, sizeof(two), 0x0, 0, 1, (const uint8_t *)"12", 2);
        size_t n2 = build_frame(two + n1, sizeof(two) - n1, 0x0, 0, 1,
                                 (const uint8_t *)"34", 2);
        CHECK(warp_h2_recv(h2, two, n1 + n2) == 0 && cap.calls == 4 &&
                  cap.len == 12 && memcmp(cap.data + 8, "1234", 4) == 0,
              "recv/two-frames-one-call");

        free(wire);
        warp_h2_free(h2);
    }

    /* 5. HPACK literal status + Huffman + dynamic table + CONTINUATION */
    {
        capture cap = {0};
        warp_h2 *h2 = new_connected(&cap);
        uint8_t frame[1024];
        uint8_t pl[128];
        /* literal without indexing, name index 8 (:status), Huffman value "200" (0x10 0x01) */
        pl[0] = 0x08;
        pl[1] = 0x82;
        pl[2] = 0x10;
        pl[3] = 0x01;
        size_t n = build_frame(frame, sizeof(frame), 0x1, 0x4, 1, pl, 4);
        CHECK(warp_h2_recv(h2, frame, n) == 0 && warp_h2_status(h2) == 200,
              "hpack/literal-huffman-status");
        warp_h2_free(h2);

        /* incremental indexing then reference index 62 in a second block */
        capture cap2 = {0};
        h2 = new_connected(&cap2);
        const char *hdr1 = "\x40\x06" "x-test" "\x03" "abc";
        n = build_frame(frame, sizeof(frame), 0x1, 0x4, 1, (const uint8_t *)hdr1,
                         strlen(hdr1));
        CHECK(warp_h2_recv(h2, frame, n) == 0, "hpack/dynamic-insert");
        /* :status 200 (0x88) + indexed dynamic 62 (0xbe) */
        pl[0] = 0x88;
        pl[1] = 0xbe;
        n = build_frame(frame, sizeof(frame), 0x1, 0x4, 1, pl, 2);
        CHECK(warp_h2_recv(h2, frame, n) == 0 && warp_h2_status(h2) == 200,
              "hpack/dynamic-index-62");
        /* dynamic table size update to 0 then another block */
        pl[0] = 0x20;
        n = build_frame(frame, sizeof(frame), 0x1, 0x4, 1, pl, 1);
        CHECK(warp_h2_recv(h2, frame, n) == 0, "hpack/table-size-update-0");
        warp_h2_free(h2);

        /* HEADERS + CONTINUATION */
        capture cap3 = {0};
        h2 = new_connected(&cap3);
        uint8_t part1[1] = {0x08};
        uint8_t part2[3] = {0x82, 0x10, 0x01};
        n = build_frame(frame, sizeof(frame), 0x1, 0x0, 1, part1, 1); /* no END_HEADERS */
        CHECK(warp_h2_recv(h2, frame, n) == 0 && warp_h2_status(h2) == 0,
              "headers/continuation-wait");
        n = build_frame(frame, sizeof(frame), 0x9, 0x4, 1, part2, 3); /* CONTINUATION END_HEADERS */
        CHECK(warp_h2_recv(h2, frame, n) == 0 && warp_h2_status(h2) == 200,
              "headers/continuation-complete");
        warp_h2_free(h2);
    }

    /* 6. error paths: rejected status, GOAWAY, RST_STREAM, malformed SETTINGS */
    {
        capture cap = {0};
        warp_h2 *h2 = new_connected(&cap);
        uint8_t frame[256];
        uint8_t pl[16] = {0x08, 0x03, '4', '2', '9'}; /* literal :status 429 */
        size_t n = build_frame(frame, sizeof(frame), 0x1, 0x4, 1, pl, 5);
        CHECK(warp_h2_recv(h2, frame, n) == -1 && warp_h2_failed(h2) == 1 &&
                  strstr(warp_h2_error(h2), "CONNECT-IP rejected: HTTP 429") != NULL,
              "error/status-429-rejected");
        warp_h2_free(h2);

        h2 = new_connected(&cap);
        n = build_frame(frame, sizeof(frame), 0x7, 0, 0, pl, 5); /* GOAWAY */
        CHECK(warp_h2_recv(h2, frame, n) == -1 && warp_h2_failed(h2) == 1 &&
                  strstr(warp_h2_error(h2), "GOAWAY") != NULL,
              "error/goaway");
        warp_h2_free(h2);

        h2 = new_connected(&cap);
        n = build_frame(frame, sizeof(frame), 0x3, 0, 1, pl, 4); /* RST_STREAM */
        CHECK(warp_h2_recv(h2, frame, n) == -1 && warp_h2_failed(h2) == 1 &&
                  strstr(warp_h2_error(h2), "stream reset") != NULL,
              "error/rst-stream");
        warp_h2_free(h2);

        h2 = new_connected(&cap);
        n = build_frame(frame, sizeof(frame), 0x4, 0, 0, pl, 5); /* SETTINGS len 5 */
        CHECK(warp_h2_recv(h2, frame, n) == -1 && warp_h2_failed(h2) == 1 &&
                  strstr(warp_h2_error(h2), "SETTINGS") != NULL,
              "error/malformed-settings");
        warp_h2_free(h2);
    }

    /* 7. flow control for outgoing DATA */
    {
        capture cap = {0};
        warp_h2 *h2 = new_connected(&cap);
        uint8_t *big = malloc(70000);
        memset(big, 0x41, 70000);
        uint8_t *wire = malloc(200000);

        /* Drain the request first */
        size_t n0 = drain_send(h2, wire, 200000);
        CHECK(n0 > 0, "flow/connect-bytes");

        /* 40000 bytes: default window 65535 -> all sent, split into frames <= 16384 */
        CHECK(warp_h2_submit_data(h2, big, 40000) == 0, "flow/submit-40000");
        size_t n1 = drain_send(h2, wire, 200000);
        CHECK(count_frame_type(wire, n1, 0x0, 0xff, 0, 1) == 3 &&
                  warp_h2_pending_data(h2) == 0,
              "flow/split-into-3-data-frames");
        /* Verify total DATA payload = 40000 */
        size_t pos = 0, data_bytes = 0;
        while (pos + 9 <= n1) {
            uint32_t flen = ((uint32_t)wire[pos] << 16) | ((uint32_t)wire[pos + 1] << 8) |
                             wire[pos + 2];
            if (wire[pos + 3] == 0x0) data_bytes += flen;
            pos += 9 + flen;
        }
        CHECK(data_bytes == 40000, "flow/data-bytes-40000");

        /* 30000 more: only 25535 fits the remaining window (65535-40000) */
        CHECK(warp_h2_submit_data(h2, big, 30000) == 0, "flow/submit-30000");
        size_t n2 = drain_send(h2, wire, 200000);
        size_t sent2 = 0;
        pos = 0;
        while (pos + 9 <= n2) {
            uint32_t flen = ((uint32_t)wire[pos] << 16) | ((uint32_t)wire[pos + 1] << 8) |
                             wire[pos + 2];
            if (wire[pos + 3] == 0x0) sent2 += flen;
            pos += 9 + flen;
        }
        CHECK(sent2 == 25535 && warp_h2_pending_data(h2) == 4465,
              "flow/window-remaining-25535");
        /* server WINDOW_UPDATE conn + stream -> pending drains */
        uint8_t wu[4] = {0, 0, 0xff, 0xff}; /* 65535 */
        uint8_t frame[64];
        size_t fn = build_frame(frame, sizeof(frame), 0x8, 0, 0, wu, 4);
        CHECK(warp_h2_recv(h2, frame, fn) == 0, "flow/window-update-conn");
        fn = build_frame(frame, sizeof(frame), 0x8, 0, 1, wu, 4);
        CHECK(warp_h2_recv(h2, frame, fn) == 0, "flow/window-update-stream");
        /* pending was flushed into outgoing buffer by WINDOW_UPDATE */
        size_t n3 = drain_send(h2, wire, 200000);
        size_t sent3 = 0;
        pos = 0;
        while (pos + 9 <= n3) {
            uint32_t flen = ((uint32_t)wire[pos] << 16) | ((uint32_t)wire[pos + 1] << 8) |
                             wire[pos + 2];
            if (wire[pos + 3] == 0x0) sent3 += flen;
            pos += 9 + flen;
        }
        CHECK(sent3 == 4465 && warp_h2_pending_data(h2) == 0,
              "flow/pending-drained-after-window-update");

        /* peer MAX_FRAME_SIZE = 32768 -> a 20000-byte packet is one frame */
        uint8_t mfs[6] = {0, 5, 0, 0, 0x80, 0}; /* 32768 */
        fn = build_frame(frame, sizeof(frame), 0x4, 0, 0, mfs, 6);
        CHECK(warp_h2_recv(h2, frame, fn) == 0, "flow/settings-max-frame-size");
        drain_send(h2, wire, 200000); /* discard ACK */
        CHECK(warp_h2_submit_data(h2, big, 20000) == 0, "flow/submit-20000");
        size_t n4 = drain_send(h2, wire, 200000);
        int data_frames = 0;
        pos = 0;
        while (pos + 9 <= n4) {
            uint32_t flen = ((uint32_t)wire[pos] << 16) | ((uint32_t)wire[pos + 1] << 8) |
                             wire[pos + 2];
            if (wire[pos + 3] == 0x0) data_frames++;
            pos += 9 + flen;
        }
        CHECK(data_frames == 1, "flow/uses-peer-max-frame-size");

        free(big);
        free(wire);
        warp_h2_free(h2);
    }

    /* 8. misc errors */
    {
        warp_h2 *h2 = warp_h2_new(NULL, NULL);
        CHECK(warp_h2_submit_data(h2, (const uint8_t *)"x", 1) < 0,
              "error/data-before-connect");
        CHECK(warp_h2_stream_id(h2) == -1, "error/stream-id-before-connect");
        CHECK(warp_h2_failed(h2) == 0, "error/not-failed-yet");
        warp_h2_free(h2);
        CHECK(warp_h2_failed(NULL) == 1, "error/null-failed");
    }

    if (failures == 0) {
        printf("H2 TEST OK\n");
        return 0;
    }
    printf("H2 TEST FAILED: %d\n", failures);
    return 1;
}
