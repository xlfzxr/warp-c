#ifndef WARP_H3_H
#define WARP_H3_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/ssl.h>

/* HTTP/3 (QUIC) CONNECT-IP transport built on the vendored ngtcp2 + nghttp3
 * libraries with the BoringSSL crypto backend. MASQUE over HTTP/3 carries IP
 * packets as QUIC DATAGRAM frames prefixed with the HTTP/3 datagram context
 * ID 0 (RFC 9297 / RFC 9484); control capsules travel on the CONNECT-IP
 * request stream. */

typedef struct warp_h3 warp_h3;

typedef struct {
    const char *host; /* UDP endpoint host/IP */
    int port;         /* UDP endpoint port (typically 443) */
    /* Created by warp_h3_ssl_ctx_new(). Ownership is transferred to
     * warp_h3_connect(): freed by warp_h3_close() on success, or by
     * warp_h3_connect() itself on failure. */
    SSL_CTX *ssl_ctx;
    /* Client SSL configured for QUIC (SNI, ALPN h3, client cert/key,
     * connect state). Ownership is transferred the same way as ssl_ctx.
     * SSL_set_app_data() is set by warp_h3_connect(). */
    SSL *ssl;
    /* Called once the QUIC/TLS handshake completes, before the CONNECT-IP
     * request is submitted. Return 0 to accept the peer, -1 (with err filled)
     * to abort the connection. Optional. */
    int (*verify_peer)(void *ctx, SSL *ssl, char *err, size_t errlen);
    void *verify_ctx;
} warp_h3_config;

/* Creates a TLS 1.3 client context wired for QUIC via BoringSSL's
 * SSL_QUIC_METHOD. Peer certificate verification is disabled; callers pin the
 * endpoint key in verify_peer. Returns NULL on failure. */
SSL_CTX *warp_h3_ssl_ctx_new(char *err, size_t errlen);

/* Performs the QUIC handshake, opens the HTTP/3 control/QPACK streams and
 * submits the MASQUE CONNECT-IP extended CONNECT request; returns once the
 * server answered with a 2xx status. On failure returns NULL and fills err. */
warp_h3 *warp_h3_connect(const warp_h3_config *cfg, char *err, size_t errlen);

void warp_h3_close(warp_h3 *h);
int warp_h3_fd(const warp_h3 *h);

/* Reads incoming QUIC packets, delivers each IP packet to on_packet and
 * flushes pending QUIC output (ACKs, control stream, request stream). */
int warp_h3_read(warp_h3 *h, int (*on_packet)(void *ctx, const uint8_t *pkt, size_t len),
                  void *ctx, char *err, size_t errlen);

/* Sends one IP packet as a QUIC DATAGRAM prefixed with HTTP/3 datagram
 * context ID 0. Returns 0 on success, -1 on error. */
int warp_h3_send_packet(warp_h3 *h, const uint8_t *pkt, size_t len, char *err,
                         size_t errlen);

/* Milliseconds until the next QUIC timer expiry (clamped to 1000), 0 when
 * expired, -1 when the connection is gone. */
int warp_h3_next_timer_ms(const warp_h3 *h);
/* Handles QUIC timer expiry and flushes pending output. */
int warp_h3_tick(warp_h3 *h, char *err, size_t errlen);

/* Encoding of an HTTP/3 datagram payload (RFC 9297): QUIC varint quarter
 * stream ID, QUIC varint context ID (0 for CONNECT-IP IP packets), then the IP
 * packet. encode returns bytes written (0 on error); decode returns 1 on
 * success, -1 on invalid input (empty or truncated). */
size_t warp_h3_datagram_encode(uint8_t *out, size_t cap, uint64_t quarter_stream_id,
                                uint64_t ctx_id, const uint8_t *pkt, size_t len);
int warp_h3_datagram_decode(const uint8_t *data, size_t len, uint64_t *quarter_stream_id,
                             uint64_t *ctx_id, const uint8_t **payload,
                             size_t *payload_len);

/* "ngtcp2 X / nghttp3 Y" version string of the vendored stack. */
const char *warp_h3_version(void);

const char *warp_h3_last_error(const warp_h3 *h);
int warp_h3_handshake_completed(const warp_h3 *h);
int warp_h3_response_status(const warp_h3 *h);

#endif
