#include "h3.h"
#include "masque.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#define H3_CONNECT_TIMEOUT_MS 15000
#define H3_IDLE_TIMEOUT_MS 30000
#define H3_KEEP_ALIVE_MS 15000
#define H3_MAX_UDP_PAYLOAD 1500
#define H3_RX_MAX (1u << 20)
#define H3_QPACK_MAX_DTABLE_CAPACITY 4096
#define H3_QPACK_BLOCKED_STREAMS 100

#define H3_AUTHORITY "cloudflareaccess.com"
#define H3_PROTOCOL "cf-connect-ip"
#define H3_DGRAM_QUEUE_MAX 1024

#define H3_NV(name, value)                                                          \
    {                                                                                 \
        (const uint8_t *)(name), (const uint8_t *)(value), sizeof(name) - 1,        \
            sizeof(value) - 1, NGHTTP3_NV_FLAG_NONE                                  \
    }

typedef struct h3_dgram_node {
    struct h3_dgram_node *next;
    size_t len;
    uint8_t data[];
} h3_dgram_node;

struct warp_h3 {
    int fd;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;
    struct sockaddr_storage remote_addr;
    socklen_t remote_addrlen;

    SSL_CTX *ssl_ctx;
    SSL *ssl;
    ngtcp2_conn *conn;
    ngtcp2_ccerr last_error;
    ngtcp2_crypto_conn_ref conn_ref;
    nghttp3_conn *h3;

    int64_t stream_id; /* CONNECT-IP request stream; -1 until opened */
    int rx_key_1rtt;
    int handshake_completed;
    int peer_verified;
    int response_status;
    int connected;
    int failed;

    int (*verify_peer)(void *ctx, SSL *ssl, char *err, size_t errlen);
    void *verify_ctx;
    int (*on_packet)(void *ctx, const uint8_t *pkt, size_t len);
    void *packet_ctx;

    /* CONNECT-IP capsules received on the request stream (DATAGRAM capsules). */
    uint8_t *rx;
    size_t rx_len, rx_cap;

    /* IP packets received via QUIC DATAGRAM frames, queued during
     * ngtcp2_conn_read_pkt and delivered after it returns (never from inside
     * an ngtcp2 callback: the TCP stack may send ACKs, which calls ngtcp2). */
    h3_dgram_node *dgram_head, *dgram_tail;
    size_t dgram_count;

    uint64_t datagram_id;
    char last_error_str[256];
    char endpoint[160];
};

static void h3_set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

/* Records the terminal failure reason on the connection object. */
static void h3_fail(warp_h3 *h, const char *fmt, ...) {
    if (!h) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(h->last_error_str, sizeof(h->last_error_str), fmt, ap);
    va_end(ap);
    h->failed = 1;
}

static ngtcp2_tstamp h3_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp)ts.tv_sec * NGTCP2_SECONDS + (ngtcp2_tstamp)ts.tv_nsec;
}

static const char *h3_ssl_err_string(char *buf, size_t len) {
    unsigned long e = ERR_get_error();
    if (e == 0) return "unknown TLS error";
    ERR_error_string_n(e, buf, len);
    return buf;
}

/* ---------------- HTTP/3 datagrams (RFC 9297) ---------------- */

size_t warp_h3_datagram_encode(uint8_t *out, size_t cap, uint64_t quarter_stream_id,
                                uint64_t ctx_id, const uint8_t *pkt, size_t len) {
    if (!out || (!pkt && len > 0)) return 0;
    size_t ql = warp_masque_varint_len(quarter_stream_id);
    size_t cl = warp_masque_varint_len(ctx_id);
    if (ql == 0 || cl == 0) return 0;
    if (len > SIZE_MAX - ql - cl) return 0;
    if (cap < ql + cl + len) return 0;
    size_t n = warp_masque_varint_encode(out, cap, quarter_stream_id);
    n += warp_masque_varint_encode(out + n, cap - n, ctx_id);
    if (len > 0) memcpy(out + n, pkt, len);
    return n + len;
}

int warp_h3_datagram_decode(const uint8_t *data, size_t len, uint64_t *quarter_stream_id,
                             uint64_t *ctx_id, const uint8_t **payload,
                             size_t *payload_len) {
    if (!data || len == 0) return -1;
    uint64_t qsid = 0, ctx = 0;
    size_t used = 0, used2 = 0;
    if (warp_masque_varint_decode(data, len, &qsid, &used) != 1) return -1;
    if (warp_masque_varint_decode(data + used, len - used, &ctx, &used2) != 1) return -1;
    if (quarter_stream_id) *quarter_stream_id = qsid;
    if (ctx_id) *ctx_id = ctx;
    if (payload) *payload = data + used + used2;
    if (payload_len) *payload_len = len - used - used2;
    return 1;
}

/* ---------------- version / introspection ---------------- */

const char *warp_h3_version(void) {
    static char version[128];
    if (version[0]) return version;
    const ngtcp2_info *ni = ngtcp2_version(0);
    const nghttp3_info *hi = nghttp3_version(0);
    snprintf(version, sizeof(version), "ngtcp2 %s / nghttp3 %s",
             ni ? ni->version_str : "?", hi ? hi->version_str : "?");
    return version;
}

const char *warp_h3_last_error(const warp_h3 *h) {
    return h ? h->last_error_str : "";
}

int warp_h3_handshake_completed(const warp_h3 *h) { return h ? h->handshake_completed : 0; }

int warp_h3_response_status(const warp_h3 *h) { return h ? h->response_status : 0; }

/* ---------------- TLS context ---------------- */

SSL_CTX *warp_h3_ssl_ctx_new(char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        char b[128];
        h3_set_err(err, errlen, "create TLS context failed: %s",
                    h3_ssl_err_string(b, sizeof(b)));
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    if (ngtcp2_crypto_boringssl_configure_client_context(ctx) != 0) {
        char b[128];
        h3_set_err(err, errlen, "configure QUIC TLS context failed: %s",
                    h3_ssl_err_string(b, sizeof(b)));
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/* ---------------- ngtcp2 callbacks ---------------- */

static ngtcp2_conn *h3_get_conn(ngtcp2_crypto_conn_ref *ref) {
    warp_h3 *h = ref->user_data;
    return h->conn;
}

static void h3_rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx) {
    (void)rand_ctx;
    if (RAND_bytes(dest, (int)destlen) != 1) memset(dest, 0, destlen);
}

static int h3_new_cid_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                          ngtcp2_stateless_reset_token *token, size_t cidlen,
                          void *user_data) {
    (void)conn;
    (void)user_data;
    if (RAND_bytes(cid->data, (int)cidlen) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    if (RAND_bytes(token->data, (int)sizeof(token->data)) != 1)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int h3_setup_http3(warp_h3 *h, char *err, size_t errlen);
static int h3_flush(warp_h3 *h, char *err, size_t errlen);

static int h3_recv_stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                                uint64_t offset, const uint8_t *data, size_t datalen,
                                void *user_data, void *stream_user_data) {
    warp_h3 *h = user_data;
    (void)offset;
    (void)stream_user_data;
    if (!h->h3) {
        h3_fail(h, "HTTP/3 session not ready for stream data");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    nghttp3_ssize nconsumed = nghttp3_conn_read_stream2(
        h->h3, stream_id, data, datalen, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0,
        ngtcp2_conn_get_timestamp(conn));
    if (nconsumed < 0) {
        h3_fail(h, "nghttp3_conn_read_stream2: %s", nghttp3_strerror((int)nconsumed));
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, (uint64_t)nconsumed);
    ngtcp2_conn_extend_max_offset(conn, (uint64_t)nconsumed);
    return 0;
}

static int h3_acked_stream_data(ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
                                 uint64_t datalen, void *user_data,
                                 void *stream_user_data) {
    warp_h3 *h = user_data;
    (void)conn;
    (void)offset;
    (void)stream_user_data;
    if (!h->h3) return 0;
    if (nghttp3_conn_add_ack_offset(h->h3, stream_id, datalen) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int h3_extend_max_stream_data(ngtcp2_conn *conn, int64_t stream_id,
                                      uint64_t max_data, void *user_data,
                                      void *stream_user_data) {
    warp_h3 *h = user_data;
    (void)conn;
    (void)max_data;
    (void)stream_user_data;
    if (h->h3) nghttp3_conn_unblock_stream(h->h3, stream_id);
    return 0;
}

static int h3_recv_datagram_cb(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data,
                                size_t datalen, void *user_data) {
    warp_h3 *h = user_data;
    (void)conn;
    (void)flags;
    uint64_t qsid = 0, ctx = 0;
    const uint8_t *payload = NULL;
    size_t plen = 0;
    if (warp_h3_datagram_decode(data, datalen, &qsid, &ctx, &payload, &plen) != 1) return 0;
    if (h->stream_id >= 0 && qsid != (uint64_t)h->stream_id / 4) return 0;
    if (ctx != 0) return 0;
    if (plen == 0) return 0;
    if (h->dgram_count >= H3_DGRAM_QUEUE_MAX) return 0; /* drop under pressure */
    h3_dgram_node *node = malloc(sizeof(*node) + plen);
    if (!node) {
        h3_fail(h, "out of memory");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    node->next = NULL;
    node->len = plen;
    memcpy(node->data, payload, plen);
    if (h->dgram_tail)
        h->dgram_tail->next = node;
    else
        h->dgram_head = node;
    h->dgram_tail = node;
    h->dgram_count++;
    return 0;
}

static void h3_drop_datagrams(warp_h3 *h) {
    while (h->dgram_head) {
        h3_dgram_node *n = h->dgram_head;
        h->dgram_head = n->next;
        free(n);
    }
    h->dgram_tail = NULL;
    h->dgram_count = 0;
}

/* Delivers queued IP packets to the application callback. Must be called
 * outside ngtcp2 callbacks. */
static int h3_deliver_datagrams(warp_h3 *h) {
    while (h->dgram_head) {
        h3_dgram_node *n = h->dgram_head;
        h->dgram_head = n->next;
        h->dgram_count--;
        if (h->on_packet && h->on_packet(h->packet_ctx, n->data, n->len) < 0) {
            free(n);
            h3_fail(h, "HTTP/3 packet callback failed");
            return -1;
        }
        free(n);
    }
    h->dgram_tail = NULL;
    return 0;
}

static int h3_recv_rx_key(ngtcp2_conn *conn, ngtcp2_encryption_level level, void *user_data) {
    warp_h3 *h = user_data;
    (void)conn;
    if (level == NGTCP2_ENCRYPTION_LEVEL_1RTT) h->rx_key_1rtt = 1;
    return 0;
}

static int h3_handshake_completed_cb(ngtcp2_conn *conn, void *user_data) {
    warp_h3 *h = user_data;
    (void)conn;
    h->handshake_completed = 1;
    if (h->verify_peer && !h->peer_verified) {
        char e[256] = {0};
        if (h->verify_peer(h->verify_ctx, h->ssl, e, sizeof(e)) < 0) {
            h3_fail(h, "%s", e[0] ? e : "endpoint verification failed");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        h->peer_verified = 1;
    }
    char e[256] = {0};
    if (h3_setup_http3(h, e, sizeof(e)) < 0) {
        h3_fail(h, "%s", e[0] ? e : "HTTP/3 setup failed");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h3_stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                               uint64_t rx_app_error_code, uint64_t tx_app_error_code,
                               void *user_data, void *stream_user_data) {
    warp_h3 *h = user_data;
    (void)conn;
    (void)stream_user_data;
    if (!h->h3) return 0;
    uint32_t h3flags = NGHTTP3_STREAM_CLOSE_FLAG_NONE;
    if (flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET)
        h3flags |= NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET;
    if (flags & NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET)
        h3flags |= NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET;
    int rv = nghttp3_conn_close_stream2(h->h3, h3flags, stream_id, rx_app_error_code,
                                         tx_app_error_code);
    if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) {
        h3_fail(h, "nghttp3_conn_close_stream2: %s", nghttp3_strerror(rv));
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h3_stream_stop_sending_cb(ngtcp2_conn *conn, int64_t stream_id,
                                      uint64_t app_error_code, void *user_data,
                                      void *stream_user_data) {
    warp_h3 *h = user_data;
    (void)app_error_code;
    (void)stream_user_data;
    if (!h->h3) return 0;
    if (nghttp3_conn_shutdown_stream_read(h->h3, stream_id) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    (void)conn;
    return 0;
}

/* ---------------- nghttp3 callbacks ---------------- */

static int h3_http_recv_data(nghttp3_conn *conn, int64_t stream_id, const uint8_t *data,
                              size_t datalen, void *conn_user_data,
                              void *stream_user_data) {
    warp_h3 *h = conn_user_data;
    (void)conn;
    (void)stream_user_data;
    if (stream_id != h->stream_id || datalen == 0) {
        ngtcp2_conn_extend_max_stream_offset(h->conn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(h->conn, datalen);
        return 0;
    }
    if (h->rx_len + datalen > H3_RX_MAX) {
        h3_fail(h, "HTTP/3 receive buffer overflow");
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    if (h->rx_len + datalen > h->rx_cap) {
        size_t cap = h->rx_cap ? h->rx_cap * 2 : 8192;
        while (cap < h->rx_len + datalen) cap *= 2;
        uint8_t *nb = realloc(h->rx, cap);
        if (!nb) {
            h3_fail(h, "out of memory");
            return NGHTTP3_ERR_CALLBACK_FAILURE;
        }
        h->rx = nb;
        h->rx_cap = cap;
    }
    memcpy(h->rx + h->rx_len, data, datalen);
    h->rx_len += datalen;
    ngtcp2_conn_extend_max_stream_offset(h->conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(h->conn, datalen);
    return 0;
}

static int h3_http_deferred_consume(nghttp3_conn *conn, int64_t stream_id, size_t consumed,
                                     void *conn_user_data, void *stream_user_data) {
    warp_h3 *h = conn_user_data;
    (void)conn;
    (void)stream_user_data;
    ngtcp2_conn_extend_max_stream_offset(h->conn, stream_id, consumed);
    ngtcp2_conn_extend_max_offset(h->conn, consumed);
    return 0;
}

static int h3_http_begin_headers(nghttp3_conn *conn, int64_t stream_id,
                                   void *conn_user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    (void)stream_user_data;
    return 0;
}

static int h3_http_recv_header(nghttp3_conn *conn, int64_t stream_id, int32_t token,
                                 nghttp3_rcbuf *name, nghttp3_rcbuf *value,
                                 uint8_t flags, void *conn_user_data,
                                 void *stream_user_data) {
    warp_h3 *h = conn_user_data;
    (void)conn;
    (void)token;
    (void)flags;
    (void)stream_user_data;
    if (stream_id != h->stream_id) return 0;
    nghttp3_vec n = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
    if (n.len == 7 && memcmp(n.base, ":status", 7) == 0) {
        int status = 0;
        int ok = v.len > 0;
        for (size_t i = 0; i < v.len; i++) {
            if (v.base[i] < '0' || v.base[i] > '9') {
                ok = 0;
                break;
            }
            status = status * 10 + (v.base[i] - '0');
            if (status > 999) {
                ok = 0;
                break;
            }
        }
        h->response_status = ok ? status : 0;
    }
    return 0;
}

static int h3_http_end_headers(nghttp3_conn *conn, int64_t stream_id, int fin,
                                void *conn_user_data, void *stream_user_data) {
    warp_h3 *h = conn_user_data;
    (void)conn;
    (void)fin;
    (void)stream_user_data;
    if (stream_id != h->stream_id) return 0;
    if (h->response_status >= 200 && h->response_status < 300) {
        h->connected = 1;
    } else if (h->response_status >= 300) {
        h3_fail(h, "CONNECT-IP rejected: HTTP %d", h->response_status);
    }
    return 0;
}

static int h3_http_stop_sending(nghttp3_conn *conn, int64_t stream_id,
                                  uint64_t app_error_code, void *conn_user_data,
                                  void *stream_user_data) {
    warp_h3 *h = conn_user_data;
    (void)conn;
    (void)stream_user_data;
    if (ngtcp2_conn_shutdown_stream_read(h->conn, 0, stream_id, app_error_code) != 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    return 0;
}

static int h3_http_reset_stream(nghttp3_conn *conn, int64_t stream_id,
                                 uint64_t app_error_code, void *conn_user_data,
                                 void *stream_user_data) {
    warp_h3 *h = conn_user_data;
    (void)conn;
    (void)stream_user_data;
    if (ngtcp2_conn_shutdown_stream_write(h->conn, 0, stream_id, app_error_code) != 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    return 0;
}

static void h3_http_rand(uint8_t *dest, size_t destlen) {
    if (RAND_bytes(dest, (int)destlen) != 1) memset(dest, 0, destlen);
}

static int h3_http_recv_settings(nghttp3_conn *conn,
                                  const nghttp3_proto_settings *settings,
                                  void *conn_user_data) {
    warp_h3 *h = conn_user_data;
    (void)conn;
    if (getenv("WARP_DEBUG") && settings)
        fprintf(stderr,
                "[h3] peer settings: max_field_section_size=%llu connect_protocol=%u "
                "h3_datagram=%u\n",
                (unsigned long long)settings->max_field_section_size,
                (unsigned)settings->enable_connect_protocol,
                (unsigned)settings->h3_datagram);
    (void)h;
    return 0;
}

static int h3_http_stream_close(nghttp3_conn *conn, uint32_t flags, int64_t stream_id,
                                 uint64_t rx_app_error_code, uint64_t tx_app_error_code,
                                 void *conn_user_data, void *stream_user_data) {
    (void)conn;
    (void)flags;
    (void)stream_id;
    (void)rx_app_error_code;
    (void)tx_app_error_code;
    (void)conn_user_data;
    (void)stream_user_data;
    return 0;
}

static const nghttp3_callbacks h3_http_callbacks = {
    .recv_data = h3_http_recv_data,
    .deferred_consume = h3_http_deferred_consume,
    .begin_headers = h3_http_begin_headers,
    .recv_header = h3_http_recv_header,
    .end_headers = h3_http_end_headers,
    .stop_sending = h3_http_stop_sending,
    .reset_stream = h3_http_reset_stream,
    .rand = h3_http_rand,
    .recv_settings2 = h3_http_recv_settings,
    .stream_close2 = h3_http_stream_close,
};

/* The CONNECT-IP request has no body, but the request stream must stay open
 * (no FIN): IP packets travel in QUIC DATAGRAM frames and control capsules may
 * use the stream in both directions. Returning NGHTTP3_ERR_WOULDBLOCK from the
 * data reader means "no data yet" instead of EOF (NULL reader = end of stream). */
static nghttp3_ssize h3_request_read_data(nghttp3_conn *conn, int64_t stream_id,
                                           nghttp3_vec *vec, size_t veccnt,
                                           uint32_t *pflags, void *conn_user_data,
                                           void *stream_user_data) {
    (void)conn;
    (void)stream_id;
    (void)vec;
    (void)veccnt;
    (void)pflags;
    (void)conn_user_data;
    (void)stream_user_data;
    return NGHTTP3_ERR_WOULDBLOCK;
}

static int h3_setup_http3(warp_h3 *h, char *err, size_t errlen) {
    if (h->h3) return 0;
    if (!h->conn) {
        h3_set_err(err, errlen, "QUIC connection not initialized");
        return -1;
    }
    if (ngtcp2_conn_get_streams_uni_left2(h->conn) < 3) {
        h3_set_err(err, errlen, "peer allows fewer than 3 unidirectional streams");
        return -1;
    }

    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity = H3_QPACK_MAX_DTABLE_CAPACITY;
    settings.qpack_blocked_streams = H3_QPACK_BLOCKED_STREAMS;
    settings.h3_datagram = 1;

    int rv = nghttp3_conn_client_new(&h->h3, &h3_http_callbacks, &settings,
                                      nghttp3_mem_default(), h);
    if (rv != 0) {
        h->h3 = NULL;
        h3_set_err(err, errlen, "nghttp3_conn_client_new: %s", nghttp3_strerror(rv));
        return -1;
    }

    int64_t ctrl = -1, qenc = -1, qdec = -1;
    if (ngtcp2_conn_open_uni_stream(h->conn, &ctrl, NULL) != 0 ||
        nghttp3_conn_bind_control_stream(h->h3, ctrl) != 0 ||
        ngtcp2_conn_open_uni_stream(h->conn, &qenc, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(h->conn, &qdec, NULL) != 0 ||
        nghttp3_conn_bind_qpack_streams(h->h3, qenc, qdec) != 0) {
        h3_set_err(err, errlen,
                    "HTTP/3 stream setup failed (control=%lld enc=%lld dec=%lld)",
                    (long long)ctrl, (long long)qenc, (long long)qdec);
        return -1;
    }

    if (ngtcp2_conn_open_bidi_stream(h->conn, &h->stream_id, NULL) != 0) {
        h3_set_err(err, errlen, "open CONNECT-IP stream failed (peer streams blocked)");
        return -1;
    }

    static const nghttp3_nv nva[] = {
        H3_NV(":method", "CONNECT"),
        H3_NV(":protocol", H3_PROTOCOL),
        H3_NV(":scheme", "https"),
        H3_NV(":authority", H3_AUTHORITY),
        H3_NV(":path", "/"),
        H3_NV("cf-connect-proto", H3_PROTOCOL),
        H3_NV("pq-enabled", "false"),
        H3_NV("user-agent", ""),
    };
    static const nghttp3_data_reader request_dr = {.read_data = h3_request_read_data};
    rv = nghttp3_conn_submit_request(h->h3, h->stream_id, nva,
                                      sizeof(nva) / sizeof(nva[0]), &request_dr, NULL);
    if (rv != 0) {
        h3_set_err(err, errlen, "nghttp3_conn_submit_request: %s", nghttp3_strerror(rv));
        return -1;
    }
    if (getenv("WARP_DEBUG"))
        fprintf(stderr, "[h3] CONNECT-IP request submitted on stream %lld\n",
                (long long)h->stream_id);
    return 0;
}

/* ---------------- QUIC I/O ---------------- */

static int h3_send_raw(warp_h3 *h, const uint8_t *data, size_t len) {
    for (;;) {
        ssize_t n = send(h->fd, data, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
            return -1;
        }
        return 0;
    }
}

/* Writes pending stream data (and ACK/handshake frames) until QUIC has
 * nothing more to send. NGTCP2_WRITE_STREAM_FLAG_MORE batches stream writes. */
static int h3_flush(warp_h3 *h, char *err, size_t errlen) {
    ngtcp2_tstamp ts = h3_now_ns();
    uint8_t buf[H3_MAX_UDP_PAYLOAD];
    ngtcp2_pkt_info pi;
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);

    for (;;) {
        int64_t stream_id = -1;
        int fin = 0;
        nghttp3_vec vec[16];
        nghttp3_ssize sveccnt = 0;
        if (h->h3 && ngtcp2_conn_get_max_data_left2(h->conn) > 0) {
            sveccnt = nghttp3_conn_writev_stream(h->h3, &stream_id, &fin, vec, 16);
            if (sveccnt < 0) {
                h3_set_err(err, errlen, "nghttp3_conn_writev_stream: %s",
                            nghttp3_strerror((int)sveccnt));
                return -1;
            }
        }
        ngtcp2_ssize wdatalen = 0;
        uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE |
                         NGTCP2_WRITE_STREAM_FLAG_ALLOW_TAIL_SPLIT_MERGE;
        if (fin) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
        ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
            h->conn, &ps.path, &pi, buf, sizeof(buf), &wdatalen, flags, stream_id,
            (const ngtcp2_vec *)vec, (size_t)sveccnt, ts);
        if (nwrite < 0) {
            switch (nwrite) {
            case NGTCP2_ERR_STREAM_DATA_BLOCKED:
                if (h->h3) nghttp3_conn_block_stream(h->h3, stream_id);
                continue;
            case NGTCP2_ERR_STREAM_SHUT_WR:
                if (h->h3) nghttp3_conn_shutdown_stream_write(h->h3, stream_id);
                continue;
            case NGTCP2_ERR_WRITE_MORE:
                if (h->h3 && wdatalen >= 0 &&
                    nghttp3_conn_add_write_offset(h->h3, stream_id, (size_t)wdatalen) != 0) {
                    h3_set_err(err, errlen, "nghttp3_conn_add_write_offset failed");
                    return -1;
                }
                continue;
            default:
                if (h->failed && h->last_error_str[0])
                    h3_set_err(err, errlen, "%s", h->last_error_str);
                else
                    h3_set_err(err, errlen, "ngtcp2_conn_writev_stream: %s",
                                ngtcp2_strerror((int)nwrite));
                return -1;
            }
        }
        if (h->h3 && wdatalen >= 0) {
            if (nghttp3_conn_add_write_offset(h->h3, stream_id, (size_t)wdatalen) != 0) {
                h3_set_err(err, errlen, "nghttp3_conn_add_write_offset failed");
                return -1;
            }
        }
        if (nwrite == 0) break;
        ngtcp2_conn_update_pkt_tx_time(h->conn, ts);
        if (h3_send_raw(h, buf, (size_t)nwrite) < 0) {
            h3_set_err(err, errlen, "send: %s", strerror(errno));
            return -1;
        }
    }
    return 0;
}

static int h3_read_udp(warp_h3 *h, char *err, size_t errlen) {
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = recv(h->fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            h3_set_err(err, errlen, "recv: %s", strerror(errno));
            return -1;
        }
        if (n == 0) continue;
        ngtcp2_path path;
        memset(&path, 0, sizeof(path));
        path.local.addr = (struct sockaddr *)&h->local_addr;
        path.local.addrlen = h->local_addrlen;
        path.remote.addr = (struct sockaddr *)&h->remote_addr;
        path.remote.addrlen = h->remote_addrlen;
        ngtcp2_pkt_info pi;
        memset(&pi, 0, sizeof(pi));
        int rv = ngtcp2_conn_read_pkt(h->conn, &path, &pi, buf, (size_t)n, h3_now_ns());
        if (rv != 0) {
            ngtcp2_ccerr_set_liberr(&h->last_error, rv, NULL, 0);
            if (h->failed && h->last_error_str[0])
                h3_set_err(err, errlen, "%s", h->last_error_str);
            else
                h3_set_err(err, errlen, "ngtcp2_conn_read_pkt: %s", ngtcp2_strerror(rv));
            return -1;
        }
        if (h->failed) {
            h3_set_err(err, errlen, "%s",
                        h->last_error_str[0] ? h->last_error_str : "HTTP/3 session failed");
            return -1;
        }
    }
    return 0;
}

/* Delivers IP packets that arrive as DATAGRAM capsules on the CONNECT-IP stream. */
static int h3_process_capsules(warp_h3 *h) {
    for (;;) {
        uint64_t type = 0;
        const uint8_t *payload = NULL;
        size_t plen = 0, consumed = 0;
        int r = warp_masque_capsule_decode(h->rx, h->rx_len, &type, &payload, &plen,
                                            &consumed);
        if (r == 0) break;
        if (r < 0) {
            h3_fail(h, "malformed MASQUE capsule");
            return -1;
        }
        if (type == WARP_MASQUE_CAPSULE_DATAGRAM && plen > 0 && h->on_packet) {
            size_t skip = 0;
            uint64_t ctx = 0;
            size_t used = 0;
            if (warp_masque_varint_decode(payload, plen, &ctx, &used) == 1 &&
                ctx == 0 && used < plen) {
                skip = used;
            }
            if (plen > skip) {
                if (h->on_packet(h->packet_ctx, payload + skip, plen - skip) < 0) {
                    h3_fail(h, "HTTP/3 packet callback failed");
                    return -1;
                }
            }
        }
        h->rx_len -= consumed;
        if (h->rx_len > 0) memmove(h->rx, h->rx + consumed, h->rx_len);
    }
    return 0;
}

/* ---------------- socket helpers ---------------- */

static int h3_resolve(const char *host, int port, struct sockaddr_storage *ss,
                       socklen_t *slen) {
    memset(ss, 0, sizeof(*ss));
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) {
        struct sockaddr_in *s = (struct sockaddr_in *)ss;
        s->sin_family = AF_INET;
        s->sin_port = htons((uint16_t)port);
        s->sin_addr = a4;
        *slen = sizeof(*s);
        return 0;
    }
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)ss;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons((uint16_t)port);
        s->sin6_addr = a6;
        *slen = sizeof(*s);
        return 0;
    }
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return -1;
    if (res->ai_addrlen > sizeof(*ss)) {
        freeaddrinfo(res);
        return -1;
    }
    memcpy(ss, res->ai_addr, res->ai_addrlen);
    *slen = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

static int h3_open_udp(warp_h3 *h, const char *host, int port, char *err, size_t errlen) {
    if (h3_resolve(host, port, &h->remote_addr, &h->remote_addrlen) < 0) {
        h3_set_err(err, errlen, "resolve %s:%d failed", host, port);
        return -1;
    }
    int fd = socket(((struct sockaddr *)&h->remote_addr)->sa_family,
                     SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        h3_set_err(err, errlen, "socket: %s", strerror(errno));
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&h->remote_addr, h->remote_addrlen) < 0) {
        h3_set_err(err, errlen, "connect %s:%d: %s", host, port, strerror(errno));
        close(fd);
        return -1;
    }
    h->local_addrlen = sizeof(h->local_addr);
    if (getsockname(fd, (struct sockaddr *)&h->local_addr, &h->local_addrlen) < 0) {
        h3_set_err(err, errlen, "getsockname: %s", strerror(errno));
        close(fd);
        return -1;
    }
    set_nonblocking(fd);
    h->fd = fd;
    return 0;
}

/* ---------------- public API ---------------- */

static int h3_conn_new(warp_h3 *h, char *err, size_t errlen) {
    ngtcp2_cid dcid, scid;
    dcid.datalen = 18;
    if (RAND_bytes(dcid.data, (int)dcid.datalen) != 1) {
        h3_set_err(err, errlen, "random destination connection ID failed");
        return -1;
    }
    scid.datalen = 8;
    if (RAND_bytes(scid.data, (int)scid.datalen) != 1) {
        h3_set_err(err, errlen, "random source connection ID failed");
        return -1;
    }

    ngtcp2_path path;
    memset(&path, 0, sizeof(path));
    path.local.addr = (struct sockaddr *)&h->local_addr;
    path.local.addrlen = h->local_addrlen;
    path.remote.addr = (struct sockaddr *)&h->remote_addr;
    path.remote.addrlen = h->remote_addrlen;

    static const ngtcp2_callbacks callbacks = {
        .client_initial = ngtcp2_crypto_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .handshake_completed = h3_handshake_completed_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = ngtcp2_crypto_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_stream_data = h3_recv_stream_data,
        .acked_stream_data_offset = h3_acked_stream_data,
        .recv_retry = ngtcp2_crypto_recv_retry_cb,
        .rand = h3_rand_cb,
        .update_key = ngtcp2_crypto_update_key_cb,
        .extend_max_stream_data = h3_extend_max_stream_data,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .recv_datagram = h3_recv_datagram_cb,
        .stream_stop_sending = h3_stream_stop_sending_cb,
        .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
        .recv_rx_key = h3_recv_rx_key,
        .get_new_connection_id2 = h3_new_cid_cb,
        .get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb,
        .stream_close2 = h3_stream_close_cb,
    };

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = h3_now_ns();
    settings.cc_algo = NGTCP2_CC_ALGO_CUBIC;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = 256 * 1024;
    params.initial_max_stream_data_bidi_remote = 256 * 1024;
    params.initial_max_stream_data_uni = 256 * 1024;
    params.initial_max_data = 1024 * 1024;
    params.initial_max_streams_bidi = 100;
    params.initial_max_streams_uni = 16;
    params.max_idle_timeout = (uint64_t)H3_IDLE_TIMEOUT_MS * NGTCP2_MILLISECONDS;
    params.active_connection_id_limit = 7;
    params.max_datagram_frame_size = 65535;

    int rv = ngtcp2_conn_client_new(&h->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                                     &callbacks, &settings, &params, NULL, h);
    if (rv != 0) {
        h3_set_err(err, errlen, "ngtcp2_conn_client_new: %s", ngtcp2_strerror(rv));
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(h->conn, h->ssl);
    ngtcp2_conn_set_keep_alive_timeout(
        h->conn, (uint64_t)H3_KEEP_ALIVE_MS * NGTCP2_MILLISECONDS);
    return 0;
}

int warp_h3_fd(const warp_h3 *h) { return h ? h->fd : -1; }

void warp_h3_close(warp_h3 *h) {
    if (!h) return;
    if (h->conn) {
        ngtcp2_conn_del(h->conn);
        h->conn = NULL;
    }
    if (h->h3) {
        nghttp3_conn_del(h->h3);
        h->h3 = NULL;
    }
    if (h->ssl) {
        SSL_free(h->ssl);
        h->ssl = NULL;
    }
    if (h->ssl_ctx) {
        SSL_CTX_free(h->ssl_ctx);
        h->ssl_ctx = NULL;
    }
    if (h->fd >= 0) {
        close(h->fd);
        h->fd = -1;
    }
    free(h->rx);
    h->rx = NULL;
    h->rx_len = h->rx_cap = 0;
    h3_drop_datagrams(h);
    free(h);
}

int warp_h3_next_timer_ms(const warp_h3 *h) {
    if (!h || !h->conn) return -1;
    ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry2(h->conn);
    ngtcp2_tstamp now = h3_now_ns();
    if (expiry <= now) return 0;
    uint64_t diff_ns = (uint64_t)(expiry - now);
    uint64_t ms = (diff_ns + 999999ull) / 1000000ull;
    if (ms > 1000) ms = 1000;
    return (int)ms;
}

int warp_h3_tick(warp_h3 *h, char *err, size_t errlen) {
    if (!h || !h->conn) {
        h3_set_err(err, errlen, "HTTP/3 tunnel not ready");
        return -1;
    }
    ngtcp2_tstamp now = h3_now_ns();
    if (ngtcp2_conn_get_expiry2(h->conn) <= now) {
        int rv = ngtcp2_conn_handle_expiry(h->conn, now);
        if (rv != 0) {
            h3_set_err(err, errlen, "ngtcp2_conn_handle_expiry: %s", ngtcp2_strerror(rv));
            return -1;
        }
    }
    if (h->failed) {
        h3_set_err(err, errlen, "%s",
                    h->last_error_str[0] ? h->last_error_str : "HTTP/3 session failed");
        return -1;
    }
    return h3_flush(h, err, errlen);
}

int warp_h3_read(warp_h3 *h, int (*on_packet)(void *ctx, const uint8_t *pkt, size_t len),
                  void *ctx, char *err, size_t errlen) {
    if (!h || !h->conn) {
        h3_set_err(err, errlen, "HTTP/3 tunnel not ready");
        return -1;
    }
    h->on_packet = on_packet;
    h->packet_ctx = ctx;
    if (h3_read_udp(h, err, errlen) < 0) return -1;
    if (h3_deliver_datagrams(h) < 0) {
        h3_set_err(err, errlen, "%s",
                    h->last_error_str[0] ? h->last_error_str : "HTTP/3 packet callback failed");
        return -1;
    }
    if (h->rx_len > 0 && h3_process_capsules(h) < 0) {
        h3_set_err(err, errlen, "%s",
                    h->last_error_str[0] ? h->last_error_str : "HTTP/3 capsule error");
        return -1;
    }
    if (h->failed) {
        h3_set_err(err, errlen, "%s",
                    h->last_error_str[0] ? h->last_error_str : "HTTP/3 session failed");
        return -1;
    }
    return h3_flush(h, err, errlen);
}

int warp_h3_send_packet(warp_h3 *h, const uint8_t *pkt, size_t len, char *err,
                         size_t errlen) {
    if (!h || !h->conn || !h->connected) {
        h3_set_err(err, errlen, "HTTP/3 MASQUE tunnel not ready");
        return -1;
    }
    if (len == 0) return 0;
    if (h->stream_id < 0) {
        h3_set_err(err, errlen, "HTTP/3 CONNECT-IP stream not open");
        return -1;
    }
    uint8_t buf[H3_MAX_UDP_PAYLOAD];
    uint64_t qsid = (uint64_t)h->stream_id / 4;
    size_t n = warp_h3_datagram_encode(buf, sizeof(buf), qsid, 0, pkt, len);
    if (n == 0) {
        h3_set_err(err, errlen, "HTTP/3 packet too large (%zu bytes)", len);
        return -1;
    }
    uint8_t pktbuf[H3_MAX_UDP_PAYLOAD];
    ngtcp2_pkt_info pi;
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_vec vec = {.base = buf, .len = n};
    int accepted = 0;
    ngtcp2_tstamp ts = h3_now_ns();
    ngtcp2_ssize nwrite = ngtcp2_conn_writev_datagram(
        h->conn, &ps.path, &pi, pktbuf, sizeof(pktbuf), &accepted,
        NGTCP2_WRITE_DATAGRAM_FLAG_NONE, ++h->datagram_id, &vec, 1, ts);
    if (nwrite < 0) {
        h3_set_err(err, errlen, "ngtcp2_conn_writev_datagram: %s",
                    ngtcp2_strerror((int)nwrite));
        return -1;
    }
    if (nwrite > 0) {
        ngtcp2_conn_update_pkt_tx_time(h->conn, ts);
        if (h3_send_raw(h, pktbuf, (size_t)nwrite) < 0) {
            h3_set_err(err, errlen, "send: %s", strerror(errno));
            return -1;
        }
    }
    /* nwrite == 0 means congestion limited or does not fit: the datagram is
     * dropped (unreliable), same as packet loss on the network. */
    (void)accepted;
    return 0;
}

warp_h3 *warp_h3_connect(const warp_h3_config *cfg, char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    if (!cfg || !cfg->host || !*cfg->host || !cfg->ssl || !cfg->ssl_ctx) {
        h3_set_err(err, errlen, "missing HTTP/3 connect arguments");
        if (cfg) {
            if (cfg->ssl) SSL_free(cfg->ssl);
            if (cfg->ssl_ctx) SSL_CTX_free(cfg->ssl_ctx);
        }
        return NULL;
    }
    if (cfg->port <= 0 || cfg->port > 65535) {
        h3_set_err(err, errlen, "invalid HTTP/3 port %d", cfg->port);
        SSL_free(cfg->ssl);
        SSL_CTX_free(cfg->ssl_ctx);
        return NULL;
    }
    warp_h3 *h = calloc(1, sizeof(*h));
    if (!h) {
        h3_set_err(err, errlen, "out of memory");
        SSL_free(cfg->ssl);
        SSL_CTX_free(cfg->ssl_ctx);
        return NULL;
    }
    h->fd = -1;
    h->stream_id = -1;
    h->ssl = cfg->ssl;
    h->ssl_ctx = cfg->ssl_ctx;
    h->verify_peer = cfg->verify_peer;
    h->verify_ctx = cfg->verify_ctx;
    h->conn_ref.get_conn = h3_get_conn;
    h->conn_ref.user_data = h;
    SSL_set_app_data(h->ssl, &h->conn_ref);
    snprintf(h->endpoint, sizeof(h->endpoint), "%s:%d", cfg->host, cfg->port);
    ngtcp2_ccerr_default(&h->last_error);

    if (h3_open_udp(h, cfg->host, cfg->port, err, errlen) < 0) goto fail;
    if (h3_conn_new(h, err, errlen) < 0) goto fail;

    uint64_t deadline = now_ms() + H3_CONNECT_TIMEOUT_MS;
    for (;;) {
        if (h->failed) {
            h3_set_err(err, errlen, "%s",
                        h->last_error_str[0] ? h->last_error_str : "HTTP/3 connect failed");
            goto fail;
        }
        if (h->connected) break;
        if (h3_flush(h, err, errlen) < 0) goto fail;
        if (h->connected) break;
        if (now_ms() >= deadline) {
            h3_set_err(err, errlen, "timeout waiting for CONNECT-IP response");
            goto fail;
        }
        int timeout = warp_h3_next_timer_ms(h);
        if (timeout < 0 || timeout > 1000) timeout = 1000;
        int rem = (int)(deadline - now_ms());
        if (rem < timeout) timeout = rem;
        if (timeout < 0) timeout = 0;
        struct pollfd pfd = {.fd = h->fd, .events = POLLIN};
        int pr = poll(&pfd, 1, timeout);
        if (pr < 0) {
            if (errno == EINTR) continue;
            h3_set_err(err, errlen, "poll: %s", strerror(errno));
            goto fail;
        }
        if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
            if (h3_read_udp(h, err, errlen) < 0) goto fail;
            /* on_packet is not set during connect: drop queued datagrams. */
            h3_drop_datagrams(h);
        }
        ngtcp2_tstamp now = h3_now_ns();
        if (ngtcp2_conn_get_expiry2(h->conn) <= now) {
            int rv = ngtcp2_conn_handle_expiry(h->conn, now);
            if (rv != 0) {
                h3_set_err(err, errlen, "ngtcp2_conn_handle_expiry: %s",
                            ngtcp2_strerror(rv));
                goto fail;
            }
        }
    }
    if (h3_flush(h, err, errlen) < 0) goto fail;
    return h;

fail:
    if (err && errlen && err[0] == 0 && h->last_error_str[0])
        snprintf(err, errlen, "%s", h->last_error_str);
    warp_h3_close(h);
    return NULL;
}
