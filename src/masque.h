#ifndef WARP_MASQUE_H
#define WARP_MASQUE_H

#include <stddef.h>
#include <stdint.h>

#include "reg.h"

/* QUIC variable-length integers (RFC 9000 section 16). */
size_t warp_masque_varint_len(uint64_t v);
size_t warp_masque_varint_encode(uint8_t *out, size_t cap, uint64_t v);
/* Returns 1 on success, 0 when more bytes are needed, -1 on invalid input. */
int warp_masque_varint_decode(const uint8_t *buf, size_t len, uint64_t *out,
                               size_t *consumed);

/* HTTP capsules (RFC 9297) with CONNECT-IP capsule types (RFC 9484). */
#define WARP_MASQUE_CAPSULE_DATAGRAM 0
#define WARP_MASQUE_CAPSULE_ADDRESS_ASSIGN 1
#define WARP_MASQUE_CAPSULE_ADDRESS_REQUEST 2
#define WARP_MASQUE_CAPSULE_ROUTE_ADVERTISEMENT 3

size_t warp_masque_capsule_encode(uint8_t *out, size_t cap, uint64_t type,
                                   const uint8_t *payload, size_t payload_len);
/* Returns 1 with the capsule decoded, 0 when more bytes are needed, -1 on malformed input. */
int warp_masque_capsule_decode(const uint8_t *buf, size_t len, uint64_t *type,
                                const uint8_t **payload, size_t *payload_len,
                                size_t *consumed);

/* Cloudflare WARP MASQUE identity: ECDSA P-256 client key + endpoint pin. */
typedef struct {
    char id[128];
    char token[1024];
    char address_v4[64];
    char address_v6[64];
    char endpoint_v4[128]; /* host/IP without port, from the API */
    char endpoint_v6[128];
    char endpoint_pubkey_pem[1024];
    char private_key_b64[512]; /* PKCS#8 DER, base64 */
    char public_key_b64[512];  /* SPKI DER, base64 (sent to the API) */
} warp_masque_identity;

typedef struct warp_masque warp_masque;

/* Generate an ECDSA P-256 key pair (base64 PKCS#8 private + SPKI public). */
int warp_masque_generate_key(char *private_b64, size_t priv_cap, char *public_b64,
                              size_t pub_cap, char *err, size_t errlen);

/* Register a WARP device and enroll an ECDSA P-256 MASQUE key on it. */
int warp_masque_register(warp_registration *reg, warp_masque_identity *id,
                          int *retry_after_sec, char *err, size_t errlen);

/* Transport selection for warp_masque_connect_ex(). */
#define WARP_MASQUE_TRANSPORT_H2 0 /* TLS + HTTP/2 over TCP (default) */
#define WARP_MASQUE_TRANSPORT_H3 1 /* QUIC + HTTP/3 over UDP */

/* Connect a MASQUE CONNECT-IP tunnel over TLS + HTTP/2 on port 443. */
warp_masque *warp_masque_connect(const warp_masque_identity *id, char *err, size_t errlen);
/* Same as warp_masque_connect, with explicit transport (WARP_MASQUE_TRANSPORT_H2
 * or WARP_MASQUE_TRANSPORT_H3). */
warp_masque *warp_masque_connect_ex(const warp_masque_identity *id, int transport,
                                     char *err, size_t errlen);
void warp_masque_close(warp_masque *m);
int warp_masque_fd(const warp_masque *m);
int warp_masque_transport(const warp_masque *m);

/* Read incoming HTTP/2 DATA / QUIC packets and deliver each complete IP packet
 * via on_packet. */
int warp_masque_read(warp_masque *m,
                      int (*on_packet)(void *ctx, const uint8_t *pkt, size_t len),
                      void *ctx, char *err, size_t errlen);

/* Send one IP packet as a CONNECT-IP DATA capsule (type 0) / QUIC DATAGRAM. */
int warp_masque_send_packet(warp_masque *m, const uint8_t *pkt, size_t len, char *err,
                             size_t errlen);

/* Transport timer hooks. HTTP/2 returns -1 / 0 (no timers); HTTP/3 drives QUIC
 * expiry, retransmissions and keep-alives. */
int warp_masque_next_timer_ms(const warp_masque *m);
int warp_masque_tick(warp_masque *m, char *err, size_t errlen);

const char *warp_masque_endpoint(const warp_masque *m);

#endif
