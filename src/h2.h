#ifndef WARP_H2_H
#define WARP_H2_H

#include <stddef.h>
#include <stdint.h>

/* Minimal HTTP/2 client (RFC 7540) + HPACK (RFC 7541) for one CONNECT stream.
 * No external library; used by the MASQUE client (src/masque.c). */

typedef struct warp_h2 warp_h2;

/* Called for DATA payload bytes on the CONNECT stream. */
typedef void (*warp_h2_data_cb)(void *ctx, const uint8_t *data, size_t len);

typedef struct {
    const char *name;
    const char *value;
} warp_h2_header;

warp_h2 *warp_h2_new(warp_h2_data_cb on_data, void *ctx);
void warp_h2_free(warp_h2 *h2);

/* Queue preface + SETTINGS + connection WINDOW_UPDATE + CONNECT HEADERS.
 * Returns the stream id (1) on success, -1 on error. */
int warp_h2_submit_connect(warp_h2 *h2, const warp_h2_header *headers, size_t nheaders);

/* Queue payload bytes as DATA on the CONNECT stream (split by flow control /
 * peer max frame size; remainder is sent as windows open). */
int warp_h2_submit_data(warp_h2 *h2, const uint8_t *data, size_t len);

/* Serialize pending outgoing frames into buf. *out_len == 0 when empty. */
int warp_h2_send(warp_h2 *h2, uint8_t *buf, size_t cap, size_t *out_len);

/* Feed bytes received from TLS. Returns 0 on success, -1 on failure
 * (warp_h2_failed()/warp_h2_error() describe it). */
int warp_h2_recv(warp_h2 *h2, const uint8_t *data, size_t len);

int warp_h2_status(const warp_h2 *h2);
int warp_h2_failed(const warp_h2 *h2);
const char *warp_h2_error(const warp_h2 *h2);
int warp_h2_stream_id(const warp_h2 *h2);
size_t warp_h2_pending_send(const warp_h2 *h2);
size_t warp_h2_pending_data(const warp_h2 *h2);

/* Helpers exposed for unit tests. */
int warp_h2_huffman_decode(const uint8_t *in, size_t in_len, char *out, size_t out_cap,
                            size_t *out_len);
size_t warp_h2_hpack_encode_int(uint8_t *out, size_t cap, int prefix_bits, uint32_t value);
int warp_h2_hpack_decode_int(const uint8_t *buf, size_t len, int prefix_bits, uint32_t *out,
                              size_t *used);

#endif
