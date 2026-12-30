#ifndef WARP_EXIT_H
#define WARP_EXIT_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "masque.h"
#include "reg.h"
#include "tcp.h"
#include "tls_http.h"

typedef struct warp_exit warp_exit;

enum {
    WARP_STACK_V6 = 0,
    WARP_STACK_V4 = 1,
    WARP_STACK_DUAL = 2
};

/* stack: "ipv6" (default), "ipv4" or "dual". */
warp_exit *warp_exit_create(const warp_registration *reg, const char *stack, char *err,
                            size_t errlen);
/* Same as warp_exit_create, but the tunnel is a MASQUE CONNECT-IP HTTP/2
 * stream instead of WireGuard over UDP. */
warp_exit *warp_exit_create_masque(const warp_registration *reg,
                                    const warp_masque_identity *masque,
                                    const char *stack, char *err, size_t errlen);
/* Same as warp_exit_create_masque, with explicit MASQUE transport
 * (WARP_MASQUE_TRANSPORT_H2 or WARP_MASQUE_TRANSPORT_H3). */
warp_exit *warp_exit_create_masque_ex(const warp_registration *reg,
                                       const warp_masque_identity *masque,
                                       const char *stack, int masque_transport, char *err,
                                       size_t errlen);
void warp_exit_destroy(warp_exit *e);

/* Wait until the WireGuard handshake completes (rotating endpoints on timeout). */
int warp_exit_wait_ready(warp_exit *e, int timeout_ms);
int warp_exit_is_ready(warp_exit *e);

warp_tcp_conn *warp_exit_tcp_connect(warp_exit *e, const char *host, uint16_t port,
                                     int timeout_ms, char *err, size_t errlen);
ssize_t warp_exit_tcp_read(warp_exit *e, warp_tcp_conn *c, void *buf, size_t len,
                           int timeout_ms);
ssize_t warp_exit_tcp_write(warp_exit *e, warp_tcp_conn *c, const void *buf, size_t len,
                            int timeout_ms);
void warp_exit_tcp_shutdown_wr(warp_exit *e, warp_tcp_conn *c);
void warp_exit_tcp_close(warp_exit *e, warp_tcp_conn *c);
int warp_exit_tcp_is_open(warp_exit *e, warp_tcp_conn *c);

/* Wrap a tunneled connection as a byte transport for tls_http. The returned
 * transport's close() closes and frees the connection. */
int warp_exit_transport(warp_exit *e, warp_tcp_conn *c, http_transport *out);

int warp_exit_https_request(warp_exit *e, const char *host, int port, const char *method,
                            const char *path, const char *extra_headers, const char *body,
                            size_t body_len, int timeout_ms, http_response *resp, char *err,
                            size_t errlen);

/* Verify the tunnel via https://1.1.1.1/cdn-cgi/trace and fetch the egress IP. */
int warp_exit_probe(warp_exit *e, char *egress, size_t egress_cap, int timeout_ms, char *err,
                    size_t errlen);

const char *warp_exit_endpoint(const warp_exit *e);
/* Last recorded error (e.g. handshake failure across endpoints); "" if none. */
const char *warp_exit_error(const warp_exit *e);
int warp_exit_handshakes(const warp_exit *e);
int warp_exit_stack(const warp_exit *e);

#endif
