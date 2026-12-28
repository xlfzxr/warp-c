#ifndef WARP_TCP_H
#define WARP_TCP_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define WARP_TCP_MSS 1200
#define WARP_TCP_SBUF_CAP (1024 * 1024)
#define WARP_TCP_RBUF_CAP (1024 * 1024)
#define WARP_TCP_WSCALE 4

typedef struct warp_tcp_stack warp_tcp_stack;
typedef struct warp_tcp_conn warp_tcp_conn;

/* Sends a raw IP packet (the WireGuard inner payload). Invoked with the
 * stack mutex held. Returns 0 on success. */
typedef int (*warp_tcp_send_fn)(void *ctx, const uint8_t *pkt, size_t len);

struct warp_tcp_stack {
    warp_tcp_send_fn send;
    void *send_ctx;
    pthread_mutex_t *mu;
    pthread_cond_t *cond;

    uint8_t local_v4[4];
    uint8_t local_v6[16];
    int have_v4;
    int have_v6;
    int mtu;

    uint16_t next_port;
    uint16_t ip_id;
    warp_tcp_conn *conns;
};

/*
 * All functions below MUST be called with stack->mu held (the exit mutex).
 * Blocking calls release the mutex while waiting on stack->cond.
 * stack->cond must be initialized with CLOCK_MONOTONIC (or the code adapts).
 */

void warp_tcp_stack_init(warp_tcp_stack *s, warp_tcp_send_fn send, void *send_ctx,
                         pthread_mutex_t *mu, pthread_cond_t *cond,
                         const uint8_t *local_v4, const uint8_t *local_v6, int mtu);

/* Feed an inner IP packet received from the tunnel. */
void warp_tcp_input(warp_tcp_stack *s, const uint8_t *pkt, size_t len, uint64_t now);

/* Drive retransmit/cleanup timers. Returns milliseconds until the next timer is
 * due, or -1 when idle. */
int warp_tcp_tick(warp_tcp_stack *s, uint64_t now);

/* Blocking active open. Returns NULL on failure with *err set to an errno value. */
warp_tcp_conn *warp_tcp_connect(warp_tcp_stack *s, int family, const uint8_t *dst_ip,
                                uint16_t dst_port, int timeout_ms, int *err);

/* Blocking read/write. Return bytes on success, 0 on orderly EOF (read) /
 * write end (write when 0 < len), -1 on error or timeout. */
ssize_t warp_tcp_read(warp_tcp_conn *c, void *buf, size_t len, int timeout_ms);
ssize_t warp_tcp_write(warp_tcp_conn *c, const void *buf, size_t len, int timeout_ms);

/* Queue a FIN after pending data (half close). Keeps the connection readable. */
void warp_tcp_shutdown_wr(warp_tcp_conn *c);

/* Graceful close and release. After this the pointer must not be used. */
void warp_tcp_close(warp_tcp_conn *c);

/* 1 while the connection has not failed and has neither reached peer EOF nor
 * closed. Used by stream relays to distinguish an idle read timeout from
 * teardown. */
int warp_tcp_is_open(const warp_tcp_conn *c);

int warp_tcp_family(const warp_tcp_conn *c);
void warp_tcp_peer(const warp_tcp_conn *c, uint8_t *ip_out, uint16_t *port_out);
void warp_tcp_local(const warp_tcp_conn *c, uint8_t *ip_out, uint16_t *port_out);

/* Free every connection (call during exit shutdown, with mu held). */
void warp_tcp_stack_abort_all(warp_tcp_stack *s);

#endif
