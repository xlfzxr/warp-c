#ifndef WARP_SOCKS5_H
#define WARP_SOCKS5_H

#include <signal.h>
#include <stddef.h>

#include "pool.h"

#define SOCKS5_STICKY_KEY_MAX 64
#define SOCKS5_DEFAULT_MAX_CLIENTS 256
#define PROXY_DEFAULT_IDLE_TIMEOUT_SEC 300
#define PROXY_HTTP_MAX_HEADER 8192

typedef struct socks5_listener {
    int port;
    char sticky_key[SOCKS5_STICKY_KEY_MAX];
} socks5_listener;

typedef struct socks5_options {
    int max_clients;        /* <=0 uses SOCKS5_DEFAULT_MAX_CLIENTS */
    int require_auth;       /* reject unauthenticated clients */
    const char *allow_users;/* comma-separated sticky usernames; empty/NULL = any */
    int idle_timeout_sec;   /* <=0 uses PROXY_DEFAULT_IDLE_TIMEOUT_SEC */
} socks5_options;

/* Run mixed SOCKS5 CONNECT + HTTP proxy (CONNECT and absolute-URI forwarding)
 * on one or more localhost ports, auto-detected from the first byte. Each
 * listener may pin every connection to a sticky key; otherwise the SOCKS5
 * username (RFC 1929) or HTTP Basic username selects a sticky key, falling
 * back to round-robin. Returns 0 on orderly stop, -1 on error. */
int socks5_run_multi_ex(warp_pool *pool, const socks5_listener *listeners, int listener_count,
                        const socks5_options *opts, volatile sig_atomic_t *stop, char *err,
                        size_t errlen);

/* Compatibility wrappers (no auth required, default idle timeout). */
int socks5_run_multi(warp_pool *pool, const socks5_listener *listeners, int listener_count,
                     int max_clients, volatile sig_atomic_t *stop, char *err, size_t errlen);
int socks5_run(warp_pool *pool, int port, volatile sig_atomic_t *stop, char *err,
               size_t errlen);

#endif
