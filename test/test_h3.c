#include <stdio.h>
#include <string.h>

#include "../src/h3.h"
#include "../src/masque.h"

#include <openssl/ssl.h>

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

int main(void) {
    char err[256] = {0};

    /* 1. Vendored stack version string */
    const char *ver = warp_h3_version();
    printf("info version=%s\n", ver);
    CHECK(ver != NULL && strstr(ver, "ngtcp2") != NULL && strstr(ver, "nghttp3") != NULL,
          "version/contains-libs");
    CHECK(strstr(ver, "1.27.1") != NULL && strstr(ver, "1.20.0") != NULL,
          "version/pinned-versions");

    /* 2. QUIC TLS context creation */
    err[0] = 0;
    SSL_CTX *ctx = warp_h3_ssl_ctx_new(err, sizeof(err));
    CHECK(ctx != NULL && err[0] == 0, "ssl-ctx/create");
    if (ctx) SSL_CTX_free(ctx);
    SSL_CTX *ctx2 = warp_h3_ssl_ctx_new(NULL, 0);
    CHECK(ctx2 != NULL, "ssl-ctx/null-err-buffer");
    if (ctx2) SSL_CTX_free(ctx2);

    /* 3. HTTP/3 datagram encoding: quarter stream ID + context ID + packet */
    uint8_t pkt[20];
    for (int i = 0; i < (int)sizeof(pkt); i++) pkt[i] = (uint8_t)(0x40 + i);
    uint8_t buf[128];
    size_t n = warp_h3_datagram_encode(buf, sizeof(buf), 0, 0, pkt, sizeof(pkt));
    CHECK(n == 2 + sizeof(pkt) && buf[0] == 0x00 && buf[1] == 0x00 &&
              memcmp(buf + 2, pkt, sizeof(pkt)) == 0,
          "datagram/encode-happy");
    uint64_t qsid = 99, ctxid = 99;
    const uint8_t *payload = NULL;
    size_t plen = 0;
    int r = warp_h3_datagram_decode(buf, n, &qsid, &ctxid, &payload, &plen);
    CHECK(r == 1 && qsid == 0 && ctxid == 0 && plen == sizeof(pkt) &&
              payload == buf + 2 && memcmp(payload, pkt, sizeof(pkt)) == 0,
          "datagram/decode-happy");

    /* empty payload */
    n = warp_h3_datagram_encode(buf, sizeof(buf), 0, 0, NULL, 0);
    r = warp_h3_datagram_decode(buf, n, &qsid, &ctxid, &payload, &plen);
    CHECK(n == 2 && r == 1 && qsid == 0 && ctxid == 0 && plen == 0,
          "datagram/empty-payload");

    /* varint boundary: quarter stream ID 63 (1 byte), 64 (2 bytes), 16384 (4 bytes) */
    n = warp_h3_datagram_encode(buf, sizeof(buf), 63, 0, pkt, 1);
    CHECK(n == 3 && buf[0] == 0x3f, "datagram/qsid-63-1byte");
    n = warp_h3_datagram_encode(buf, sizeof(buf), 64, 0, pkt, 1);
    CHECK(n == 4 && buf[0] == 0x40 && buf[1] == 0x40, "datagram/qsid-64-2byte");
    n = warp_h3_datagram_encode(buf, sizeof(buf), 16384, 0, pkt, 1);
    CHECK(n == 6 && buf[0] == 0x80 && buf[3] == 0x00, "datagram/qsid-16384-4byte");
    r = warp_h3_datagram_decode(buf, n, &qsid, &ctxid, &payload, &plen);
    CHECK(r == 1 && qsid == 16384 && ctxid == 0 && plen == 1, "datagram/qsid-16384-roundtrip");

    /* non-zero context ID roundtrip */
    n = warp_h3_datagram_encode(buf, sizeof(buf), 0, 5, pkt, 4);
    r = warp_h3_datagram_decode(buf, n, &qsid, &ctxid, &payload, &plen);
    CHECK(n == 6 && r == 1 && qsid == 0 && ctxid == 5 && plen == 4,
          "datagram/context-id-roundtrip");

    /* invalid inputs */
    CHECK(warp_h3_datagram_encode(NULL, 128, 0, 0, pkt, 1) == 0, "datagram/encode-null-out");
    CHECK(warp_h3_datagram_encode(buf, 128, 0, 0, NULL, 1) == 0,
          "datagram/encode-null-pkt");
    CHECK(warp_h3_datagram_encode(buf, 2, 0, 0, pkt, 1) == 0, "datagram/encode-cap-too-small");
    CHECK(warp_h3_datagram_decode(NULL, 4, &qsid, &ctxid, &payload, &plen) == -1,
          "datagram/decode-null");
    CHECK(warp_h3_datagram_decode(buf, 0, &qsid, &ctxid, &payload, &plen) == -1,
          "datagram/decode-empty");
    uint8_t trunc[1] = {0x40};
    CHECK(warp_h3_datagram_decode(trunc, 1, &qsid, &ctxid, &payload, &plen) == -1,
          "datagram/decode-truncated-varint");
    uint8_t one[1] = {0x00};
    CHECK(warp_h3_datagram_decode(one, 1, &qsid, &ctxid, &payload, &plen) == -1,
          "datagram/decode-missing-context-id");

    /* 4. warp_h3_connect input validation */
    err[0] = 0;
    CHECK(warp_h3_connect(NULL, err, sizeof(err)) == NULL &&
              strstr(err, "missing HTTP/3 connect arguments") != NULL,
          "connect/null-config");
    warp_h3_config emptycfg;
    memset(&emptycfg, 0, sizeof(emptycfg));
    err[0] = 0;
    CHECK(warp_h3_connect(&emptycfg, err, sizeof(err)) == NULL &&
              strstr(err, "missing HTTP/3 connect arguments") != NULL,
          "connect/empty-config");
    err[0] = 0;
    warp_h3_config hostonly = {.host = "127.0.0.1", .port = 443};
    CHECK(warp_h3_connect(&hostonly, err, sizeof(err)) == NULL &&
              strstr(err, "missing HTTP/3 connect arguments") != NULL,
          "connect/host-without-ssl");

    SSL_CTX *c = warp_h3_ssl_ctx_new(err, sizeof(err));
    SSL *s = c ? SSL_new(c) : NULL;
    CHECK(c != NULL && s != NULL, "connect/ssl-setup");
    warp_h3_config noport = {.host = "127.0.0.1", .port = 0, .ssl_ctx = c, .ssl = s};
    err[0] = 0;
    CHECK(warp_h3_connect(&noport, err, sizeof(err)) == NULL &&
              strstr(err, "invalid HTTP/3 port") != NULL,
          "connect/invalid-port-zero");
    /* ssl/ctx were freed by warp_h3_connect on failure; create fresh ones */
    c = warp_h3_ssl_ctx_new(err, sizeof(err));
    s = c ? SSL_new(c) : NULL;
    warp_h3_config bigport = {.host = "127.0.0.1", .port = 70000, .ssl_ctx = c, .ssl = s};
    err[0] = 0;
    CHECK(warp_h3_connect(&bigport, err, sizeof(err)) == NULL &&
              strstr(err, "invalid HTTP/3 port") != NULL,
          "connect/invalid-port-high");

    /* 5. warp_masque transport selection validation */
    warp_masque_identity bad;
    memset(&bad, 0, sizeof(bad));
    err[0] = 0;
    CHECK(warp_masque_connect_ex(&bad, 99, err, sizeof(err)) == NULL &&
              strstr(err, "unsupported MASQUE transport 99") != NULL,
          "masque/unsupported-transport");
    err[0] = 0;
    CHECK(warp_masque_connect_ex(&bad, WARP_MASQUE_TRANSPORT_H3, err, sizeof(err)) == NULL &&
              strstr(err, "missing MASQUE identity") != NULL,
          "masque/h3-empty-identity");
    err[0] = 0;
    CHECK(warp_masque_connect_ex(&bad, WARP_MASQUE_TRANSPORT_H2, err, sizeof(err)) == NULL &&
              strstr(err, "missing MASQUE identity") != NULL,
          "masque/h2-empty-identity");
    err[0] = 0;
    CHECK(warp_masque_connect_ex(NULL, WARP_MASQUE_TRANSPORT_H3, err, sizeof(err)) == NULL &&
              strstr(err, "missing MASQUE identity") != NULL,
          "masque/null-identity");

    /* 6. NULL/edge handling on the public API */
    CHECK(warp_h3_fd(NULL) == -1, "api/fd-null");
    CHECK(warp_h3_next_timer_ms(NULL) == -1, "api/next-timer-null");
    CHECK(warp_h3_tick(NULL, err, sizeof(err)) == -1, "api/tick-null");
    err[0] = 0;
    CHECK(warp_h3_read(NULL, NULL, NULL, err, sizeof(err)) == -1 &&
              strstr(err, "HTTP/3 tunnel not ready") != NULL,
          "api/read-null");
    err[0] = 0;
    CHECK(warp_h3_send_packet(NULL, pkt, sizeof(pkt), err, sizeof(err)) == -1 &&
              strstr(err, "HTTP/3 MASQUE tunnel not ready") != NULL,
          "api/send-null");
    CHECK(warp_h3_handshake_completed(NULL) == 0, "api/handshake-null");
    CHECK(warp_h3_response_status(NULL) == 0, "api/status-null");
    CHECK(strcmp(warp_h3_last_error(NULL), "") == 0, "api/last-error-null");
    warp_h3_close(NULL); /* must not crash */
    CHECK(1, "api/close-null-no-crash");
    CHECK(warp_masque_fd(NULL) == -1, "masque/fd-null");
    CHECK(warp_masque_transport(NULL) == -1, "masque/transport-null");
    CHECK(warp_masque_next_timer_ms(NULL) == -1, "masque/timer-null");
    err[0] = 0;
    CHECK(warp_masque_tick(NULL, err, sizeof(err)) == -1 &&
              strstr(err, "MASQUE tunnel not ready") != NULL,
          "masque/tick-null");

    if (failures == 0) {
        printf("H3 TEST OK\n");
        return 0;
    }
    printf("H3 TEST FAILED: %d\n", failures);
    return 1;
}
