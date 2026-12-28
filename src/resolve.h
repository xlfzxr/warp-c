#ifndef WARP_RESOLVE_H
#define WARP_RESOLVE_H

#include <stddef.h>
#include <stdint.h>

/* Configurable DNS resolution layer (ROADMAP Phase 3).
 *
 * Backends:
 *   system - getaddrinfo(3), the historical behavior (default).
 *   doh    - DNS-over-HTTPS, RFC 8484 wire format (application/dns-message).
 *   server - raw DNS query to an explicit resolver, UDP first with TCP fallback.
 *   auto   - system first, then doh, then server on failure.
 *
 * All backends share a small TTL cache. The DoH/server backends exist for
 * networks where plain UDP/53 is blocked or polluted but HTTPS works. */

typedef enum {
    WARP_DNS_MODE_SYSTEM = 0,
    WARP_DNS_MODE_DOH,
    WARP_DNS_MODE_SERVER,
    WARP_DNS_MODE_AUTO
} warp_dns_mode;

#define WARP_DNS_MAX_ADDRS 4

typedef struct {
    warp_dns_mode mode;
    char doh_host[128]; /* default cloudflare-dns.com */
    int doh_port;       /* default 443 */
    char doh_path[128]; /* default /dns-query */
    char server[80];    /* default 1.1.1.1:53 */
    int cache_ttl_s;    /* default 60; 0 disables the cache */
    int tunnel;         /* when nonzero, exits may resolve targets in-tunnel */
} warp_dns_config;

/* Fill cfg with defaults. */
void warp_dns_defaults(warp_dns_config *cfg);

/* Install cfg as the active configuration (thread-safe, copies strings).
 * Passing NULL restores defaults. */
void warp_dns_configure(const warp_dns_config *cfg);

/* Current tunnel-resolution flag (see warp_dns_config.tunnel). */
int warp_dns_use_tunnel(void);

/* Resolve host to up to max addresses.
 * family_pref: 0 = any (system order), 4 = A only, 6 = AAAA only.
 * On success fills ips[]/families[] (families entries are 4 or 6) and returns
 * the count (> 0). Returns 0 when the name resolves to nothing usable, -1 on
 * error (err filled). Never returns more than max addresses. */
int warp_resolve_list(const char *host, int family_pref, uint8_t ips[][16], int *families,
                      int max, int timeout_ms, char *err, size_t errlen);

/* Single-address convenience wrapper around warp_resolve_list. */
int warp_resolve(const char *host, int family_pref, uint8_t *ip_out, int *family_out,
                 int timeout_ms, char *err, size_t errlen);

/* Force the system backend (getaddrinfo) regardless of the configured mode.
 * Used where the configured backend itself depends on this resolution
 * (direct HTTP transport, DoH hostnames, explicit DNS server hostnames) to
 * avoid infinite recursion. */
int warp_resolve_list_system(const char *host, int family_pref, uint8_t ips[][16],
                             int *families, int max, char *err, size_t errlen);

/* Cache management (observability / tests). */
void warp_dns_cache_clear(void);
/* Fills hits/misses counters and current entry count (any may be NULL). */
void warp_dns_cache_counters(long *hits, long *misses, int *entries);

/* Build a DNS query message (RFC 1035) for host/qtype. Returns message length
 * or -1. Exported for unit tests. */
int warp_dns_build_query(uint16_t id, const char *host, uint16_t qtype, uint8_t *buf,
                         size_t cap);

/* Parse answers of a DNS response message. Extracts up to max addresses of
 * qtype_want (1 = A, 28 = AAAA). Returns count, or -1 on malformed input /
 * rcode != 0 / id mismatch (when id_expected != 0). Exported for unit tests. */
int warp_dns_parse_answers(const uint8_t *msg, size_t len, uint16_t id_expected,
                           uint16_t qtype_want, uint8_t ips[][16], int *families, int max);

#endif /* WARP_RESOLVE_H */