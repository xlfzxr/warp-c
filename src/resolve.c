#include "resolve.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "tls_http.h"
#include "util.h"

#define DNS_CACHE_MAX 128
#define DNS_MAX_MSG 2048
#define DNS_QTYPE_A 1
#define DNS_QTYPE_AAAA 28
#define DNS_QCLASS_IN 1
#define DNS_HEADER_LEN 12
#define DNS_MAX_ANSWERS 64

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static warp_dns_config g_cfg;
static int g_cfg_set;

typedef struct {
    char host[256];
    int family_pref;
    uint8_t ips[WARP_DNS_MAX_ADDRS][16];
    int families[WARP_DNS_MAX_ADDRS];
    int count;
    uint64_t expires_ms;
    uint64_t last_use_ms;
} dns_cache_entry;

static dns_cache_entry g_cache[DNS_CACHE_MAX];
static long g_cache_hits;
static long g_cache_misses;

static void set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

void warp_dns_defaults(warp_dns_config *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = WARP_DNS_MODE_SYSTEM;
    snprintf(cfg->doh_host, sizeof(cfg->doh_host), "%s", "cloudflare-dns.com");
    cfg->doh_port = 443;
    snprintf(cfg->doh_path, sizeof(cfg->doh_path), "%s", "/dns-query");
    snprintf(cfg->server, sizeof(cfg->server), "%s", "1.1.1.1:53");
    cfg->cache_ttl_s = 60;
    cfg->tunnel = 0;
}

void warp_dns_configure(const warp_dns_config *cfg) {
    pthread_mutex_lock(&g_mu);
    if (!cfg) {
        warp_dns_defaults(&g_cfg);
        g_cfg_set = 0;
    } else {
        g_cfg = *cfg;
        g_cfg_set = 1;
    }
    pthread_mutex_unlock(&g_mu);
}

int warp_dns_use_tunnel(void) {
    pthread_mutex_lock(&g_mu);
    int t = g_cfg.tunnel;
    pthread_mutex_unlock(&g_mu);
    return t;
}

static void cfg_snapshot(warp_dns_config *out) {
    pthread_mutex_lock(&g_mu);
    *out = g_cfg;
    pthread_mutex_unlock(&g_mu);
}

/* ---------------- cache ---------------- */

void warp_dns_cache_clear(void) {
    pthread_mutex_lock(&g_mu);
    memset(g_cache, 0, sizeof(g_cache));
    g_cache_hits = g_cache_misses = 0;
    pthread_mutex_unlock(&g_mu);
}

void warp_dns_cache_counters(long *hits, long *misses, int *entries) {
    pthread_mutex_lock(&g_mu);
    if (hits) *hits = g_cache_hits;
    if (misses) *misses = g_cache_misses;
    if (entries) {
        int n = 0;
        for (int i = 0; i < DNS_CACHE_MAX; i++)
            if (g_cache[i].count > 0) n++;
        *entries = n;
    }
    pthread_mutex_unlock(&g_mu);
}

/* Look up a live cache entry; counts a hit when one is returned. */
static dns_cache_entry *cache_find_locked(const char *host, int family_pref, uint64_t now) {
    for (int i = 0; i < DNS_CACHE_MAX; i++) {
        dns_cache_entry *e = &g_cache[i];
        if (e->count > 0 && strcmp(e->host, host) == 0 && e->family_pref == family_pref &&
            e->expires_ms > now) {
            e->last_use_ms = now;
            g_cache_hits++;
            return e;
        }
    }
    return NULL;
}

/* Find a slot for storing: prefer an expired/empty entry for the same key,
 * then any empty entry, then the LRU victim. Never counts hits. */
static dns_cache_entry *cache_slot_locked(const char *host, int family_pref, uint64_t now) {
    dns_cache_entry *victim = NULL;
    uint64_t oldest = UINT64_MAX;
    for (int i = 0; i < DNS_CACHE_MAX; i++) {
        dns_cache_entry *e = &g_cache[i];
        if (e->count == 0) return e;
        if (strcmp(e->host, host) == 0 && e->family_pref == family_pref) {
            e->count = 0; /* same key, replace it */
            return e;
        }
        if (e->expires_ms <= now) {
            e->count = 0; /* expired, reusable */
            return e;
        }
        if (e->last_use_ms < oldest) {
            oldest = e->last_use_ms;
            victim = e;
        }
    }
    if (victim) victim->count = 0;
    return victim;
}

static void cache_store_locked(const char *host, int family_pref, const uint8_t ips[][16],
                               const int *families, int count, uint64_t now, int ttl_s) {
    if (ttl_s <= 0 || count <= 0) return;
    dns_cache_entry *e = cache_slot_locked(host, family_pref, now);
    if (!e) return;
    snprintf(e->host, sizeof(e->host), "%s", host);
    e->family_pref = family_pref;
    if (count > WARP_DNS_MAX_ADDRS) count = WARP_DNS_MAX_ADDRS;
    for (int i = 0; i < count; i++) {
        memcpy(e->ips[i], ips[i], 16);
        e->families[i] = families[i];
    }
    e->count = count;
    e->expires_ms = now + (uint64_t)ttl_s * 1000;
    e->last_use_ms = now;
}

/* ---------------- DNS wire format ---------------- */

int warp_dns_build_query(uint16_t id, const char *host, uint16_t qtype, uint8_t *buf,
                         size_t cap) {
    if (!host || !*host || !buf || cap < DNS_HEADER_LEN + 1) return -1;
    size_t p = 0;
    /* header */
    if (cap < DNS_HEADER_LEN) return -1;
    buf[p++] = (uint8_t)(id >> 8);
    buf[p++] = (uint8_t)(id & 0xFF);
    buf[p++] = 0x01; /* flags: recursion desired */
    buf[p++] = 0x00;
    buf[p++] = 0x00; /* qdcount = 1 */
    buf[p++] = 0x01;
    memset(buf + p, 0, 6); /* ancount/nscount/arcount = 0 */
    p += 6;
    /* qname */
    const char *start = host;
    for (;;) {
        const char *dot = strchr(start, '.');
        size_t lablen = dot ? (size_t)(dot - start) : strlen(start);
        if (lablen == 0 || lablen > 63) return -1;
        if (p + 1 + lablen + (dot ? 0 : 2) > cap) return -1;
        buf[p++] = (uint8_t)lablen;
        memcpy(buf + p, start, lablen);
        p += lablen;
        if (!dot) break;
        start = dot + 1;
    }
    buf[p++] = 0x00; /* root label */
    /* qtype + qclass */
    if (p + 4 > cap) return -1;
    buf[p++] = (uint8_t)(qtype >> 8);
    buf[p++] = (uint8_t)(qtype & 0xFF);
    buf[p++] = (uint8_t)(DNS_QCLASS_IN >> 8);
    buf[p++] = (uint8_t)(DNS_QCLASS_IN & 0xFF);
    return (int)p;
}

/* Advance past a (possibly compressed) DNS name. Returns offset just past the
 * name at this level, or -1 when malformed. *jumped is set when a compression
 * pointer was consumed. */
static int skip_name(const uint8_t *msg, size_t len, size_t *pp, int *jumped) {
    size_t p = *pp;
    *jumped = 0;
    for (int guard = 0; guard < 128; guard++) {
        if (p >= len) return -1;
        uint8_t l = msg[p];
        if ((l & 0xC0) == 0xC0) {
            if (p + 2 > len) return -1;
            *pp = p + 2;
            *jumped = 1;
            return 0;
        }
        if (l == 0) {
            *pp = p + 1;
            return 0;
        }
        if ((l & 0xC0) != 0) return -1; /* reserved label types */
        p += 1 + l;
        if (p > len) return -1;
    }
    return -1;
}

int warp_dns_parse_answers(const uint8_t *msg, size_t len, uint16_t id_expected,
                           uint16_t qtype_want, uint8_t ips[][16], int *families, int max) {
    if (!msg || len < DNS_HEADER_LEN || !ips || !families || max <= 0) return -1;
    uint16_t id = (uint16_t)((msg[0] << 8) | msg[1]);
    if (id_expected != 0 && id != id_expected) return -1;
    uint16_t flags = (uint16_t)((msg[2] << 8) | msg[3]);
    if (!(flags & 0x8000)) return -1; /* not a response */
    if ((flags & 0x000F) != 0) return -1; /* rcode != NOERROR */
    uint16_t qdcount = (uint16_t)((msg[4] << 8) | msg[5]);
    uint16_t ancount = (uint16_t)((msg[6] << 8) | msg[7]);
    size_t p = DNS_HEADER_LEN;
    int jumped = 0;
    for (uint16_t i = 0; i < qdcount; i++) {
        if (skip_name(msg, len, &p, &jumped) < 0) return -1;
        if (p + 4 > len) return -1;
        p += 4; /* qtype + qclass */
    }
    int want_rlen = qtype_want == DNS_QTYPE_A ? 4 : qtype_want == DNS_QTYPE_AAAA ? 16 : 0;
    if (!want_rlen) return -1;
    int count = 0;
    for (uint16_t i = 0; i < ancount && count < max; i++) {
        if (skip_name(msg, len, &p, &jumped) < 0) return -1;
        if (p + 10 > len) return -1;
        uint16_t type = (uint16_t)((msg[p] << 8) | msg[p + 1]);
        /* class(2) + ttl(4) skipped below */
        uint16_t rdlen = (uint16_t)((msg[p + 8] << 8) | msg[p + 9]);
        p += 10;
        if (p + rdlen > len) return -1;
        if (type == qtype_want && rdlen == (uint16_t)want_rlen) {
            memset(ips[count], 0, 16);
            memcpy(ips[count], msg + p, (size_t)want_rlen);
            families[count] = want_rlen == 4 ? 4 : 6;
            count++;
        }
        p += rdlen;
    }
    return count;
}

/* ---------------- backends ---------------- */

static int resolve_system(const char *host, int family_pref, uint8_t ips[][16], int *families,
                          int max, char *err, size_t errlen) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family_pref == 6   ? AF_INET6
                      : family_pref == 4 ? AF_INET
                                         : AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, NULL, &hints, &res);
    if (gai != 0) {
        set_err(err, errlen, "getaddrinfo %s: %s", host, gai_strerror(gai));
        return -1;
    }
    int count = 0;
    for (struct addrinfo *ai = res; ai && count < max; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET6 && ai->ai_addrlen >= sizeof(struct sockaddr_in6)) {
            memcpy(ips[count], &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr, 16);
            families[count++] = 6;
        } else if (ai->ai_family == AF_INET && ai->ai_addrlen >= sizeof(struct sockaddr_in)) {
            memcpy(ips[count], &((struct sockaddr_in *)ai->ai_addr)->sin_addr, 4);
            families[count++] = 4;
        }
    }
    freeaddrinfo(res);
    return count;
}

static int doh_query(const uint8_t *q, int qlen, uint8_t *resp, size_t respcap,
                     size_t *resp_len, int timeout_ms, char *err, size_t errlen,
                     const warp_dns_config *cfg) {
    char headers[256];
    snprintf(headers, sizeof(headers),
             "Content-Type: application/dns-message\r\n"
             "Accept: application/dns-message\r\n");
    http_response r;
    memset(&r, 0, sizeof(r));
    int rc = https_request_direct(cfg->doh_host, cfg->doh_port > 0 ? cfg->doh_port : 443,
                                  "POST", cfg->doh_path, headers, (const char *)q,
                                  (size_t)qlen, timeout_ms, &r, err, errlen);
    if (rc < 0) return -1;
    if (r.status != 200) {
        set_err(err, errlen, "DoH %s HTTP %d", cfg->doh_host, r.status);
        http_response_free(&r);
        return -1;
    }
    if (!r.body || r.body_len == 0 || r.body_len > respcap) {
        set_err(err, errlen, "DoH empty/oversized response");
        http_response_free(&r);
        return -1;
    }
    memcpy(resp, r.body, r.body_len);
    *resp_len = r.body_len;
    http_response_free(&r);
    return 0;
}

static int udp_query(const uint8_t *q, int qlen, uint8_t *resp, size_t respcap,
                     size_t *resp_len, int timeout_ms, char *err, size_t errlen, int fam,
                     const void *dst) {
    int fd = socket(fam, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        set_err(err, errlen, "dns udp socket: %s", strerror(errno));
        return -1;
    }
    struct sockaddr_storage ss;
    memcpy(&ss, dst, fam == AF_INET6 ? sizeof(struct sockaddr_in6)
                                     : sizeof(struct sockaddr_in));
    socklen_t sl = fam == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    ssize_t n = sendto(fd, q, (size_t)qlen, 0, (struct sockaddr *)&ss, sl);
    if (n < 0) {
        set_err(err, errlen, "dns udp send: %s", strerror(errno));
        close(fd);
        return -1;
    }
    for (;;) {
        int rem = (int)(deadline > now_ms() ? deadline - now_ms() : 0);
        if (rem <= 0) {
            set_err(err, errlen, "dns udp timeout");
            close(fd);
            return -1;
        }
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        int pr = poll(&pfd, 1, rem);
        if (pr < 0) {
            if (errno == EINTR) continue;
            set_err(err, errlen, "dns udp poll: %s", strerror(errno));
            close(fd);
            return -1;
        }
        if (pr == 0) {
            set_err(err, errlen, "dns udp timeout");
            close(fd);
            return -1;
        }
        n = recv(fd, resp, respcap, 0);
        close(fd);
        if (n < 0) {
            set_err(err, errlen, "dns udp recv: %s", strerror(errno));
            return -1;
        }
        *resp_len = (size_t)n;
        return 0;
    }
}

static int tcp_query(const uint8_t *q, int qlen, uint8_t *resp, size_t respcap,
                     size_t *resp_len, int timeout_ms, char *err, size_t errlen, int fam,
                     const void *dst) {
    int fd = socket(fam, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        set_err(err, errlen, "dns tcp socket: %s", strerror(errno));
        return -1;
    }
    set_nonblocking(fd);
    struct sockaddr_storage ss;
    memcpy(&ss, dst, fam == AF_INET6 ? sizeof(struct sockaddr_in6)
                                     : sizeof(struct sockaddr_in));
    socklen_t sl = fam == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    int r = connect(fd, (struct sockaddr *)&ss, sl);
    if (r < 0 && errno != EINPROGRESS) {
        set_err(err, errlen, "dns tcp connect: %s", strerror(errno));
        close(fd);
        return -1;
    }
    if (r < 0) {
        int rem = (int)(deadline > now_ms() ? deadline - now_ms() : 0);
        struct pollfd pfd = {.fd = fd, .events = POLLOUT};
        if (poll(&pfd, 1, rem > 0 ? rem : 1) <= 0) {
            set_err(err, errlen, "dns tcp connect timeout");
            close(fd);
            return -1;
        }
        int soerr = 0;
        socklen_t solen = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &solen) < 0 || soerr != 0) {
            set_err(err, errlen, "dns tcp connect: %s", strerror(soerr ? soerr : ETIMEDOUT));
            close(fd);
            return -1;
        }
    }
    uint8_t frame[DNS_HEADER_LEN + DNS_MAX_MSG];
    frame[0] = (uint8_t)(qlen >> 8);
    frame[1] = (uint8_t)(qlen & 0xFF);
    memcpy(frame + 2, q, (size_t)qlen);
    size_t off = 0;
    size_t total = (size_t)qlen + 2;
    while (off < total) {
        int rem = (int)(deadline > now_ms() ? deadline - now_ms() : 0);
        if (rem <= 0) {
            set_err(err, errlen, "dns tcp send timeout");
            close(fd);
            return -1;
        }
        struct pollfd pfd = {.fd = fd, .events = POLLOUT};
        if (poll(&pfd, 1, rem) <= 0) {
            set_err(err, errlen, "dns tcp send timeout");
            close(fd);
            return -1;
        }
        ssize_t n = send(fd, frame + off, total - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            set_err(err, errlen, "dns tcp send: %s", strerror(errno));
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    /* read 2-byte length */
    uint8_t hdr[2];
    off = 0;
    while (off < 2) {
        int rem = (int)(deadline > now_ms() ? deadline - now_ms() : 0);
        if (rem <= 0) {
            set_err(err, errlen, "dns tcp header timeout");
            close(fd);
            return -1;
        }
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        if (poll(&pfd, 1, rem) <= 0) {
            set_err(err, errlen, "dns tcp header timeout");
            close(fd);
            return -1;
        }
        ssize_t n = recv(fd, hdr + off, 2 - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            set_err(err, errlen, "dns tcp header recv: %s", strerror(errno));
            close(fd);
            return -1;
        }
        if (n == 0) {
            set_err(err, errlen, "dns tcp header EOF");
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    uint16_t rlen = (uint16_t)((hdr[0] << 8) | hdr[1]);
    if (rlen == 0 || rlen > respcap) {
        set_err(err, errlen, "dns tcp bad length %u", (unsigned)rlen);
        close(fd);
        return -1;
    }
    off = 0;
    while (off < rlen) {
        int rem = (int)(deadline > now_ms() ? deadline - now_ms() : 0);
        if (rem <= 0) {
            set_err(err, errlen, "dns tcp body timeout");
            close(fd);
            return -1;
        }
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        if (poll(&pfd, 1, rem) <= 0) {
            set_err(err, errlen, "dns tcp body timeout");
            close(fd);
            return -1;
        }
        ssize_t n = recv(fd, resp + off, rlen - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            set_err(err, errlen, "dns tcp body recv: %s", strerror(errno));
            close(fd);
            return -1;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    *resp_len = rlen;
    return 0;
}

/* Backend drivers: each returns count (>0), 0 (no answers), or -1 (error). */

static int backend_doh(const char *host, int family_pref, uint8_t ips[][16], int *families,
                       int max, int timeout_ms, const warp_dns_config *cfg, char *err,
                       size_t errlen) {
    uint16_t types[2];
    int ntypes = 0;
    if (family_pref != 4) types[ntypes++] = DNS_QTYPE_AAAA;
    if (family_pref != 6) types[ntypes++] = DNS_QTYPE_A;
    int count = 0;
    char last_err[256] = {0};
    for (int t = 0; t < ntypes && count < max; t++) {
        uint8_t q[DNS_MAX_MSG];
        uint16_t id = (uint16_t)((now_ms() + (uint64_t)t * 7919) & 0xFFFF);
        if (id == 0) id = 1;
        int qlen = warp_dns_build_query(id, host, types[t], q, sizeof(q));
        if (qlen < 0) {
            set_err(err, errlen, "build DoH query %s", host);
            return -1;
        }
        uint8_t resp[DNS_MAX_MSG];
        size_t resp_len = 0;
        char qerr[256] = {0};
        if (doh_query(q, qlen, resp, sizeof(resp), &resp_len, timeout_ms, qerr,
                      sizeof(qerr), cfg) < 0) {
            snprintf(last_err, sizeof(last_err), "%s", qerr);
            continue;
        }
        int n = warp_dns_parse_answers(resp, resp_len, id, types[t], ips + count,
                                       families + count, max - count);
        if (n < 0) {
            snprintf(last_err, sizeof(last_err), "DoH parse %s", host);
            continue;
        }
        count += n;
    }
    if (count == 0 && last_err[0]) {
        set_err(err, errlen, "%s", last_err);
        return -1;
    }
    return count;
}

static int parse_server_spec(const char *spec, int *fam, struct sockaddr_storage *ss,
                             socklen_t *sl, int *port_out, char *err, size_t errlen) {
    char host[128];
    int port = 53;
    snprintf(host, sizeof(host), "%s", spec && *spec ? spec : "1.1.1.1:53");
    char *colon = NULL;
    if (host[0] == '[') {
        char *close = strchr(host, ']');
        if (!close) {
            set_err(err, errlen, "bad dns server spec %s", spec);
            return -1;
        }
        *close = 0;
        memmove(host, host + 1, strlen(host)); /* drop '[' */
        colon = close + 1;
        if (*colon == ':') port = atoi(colon + 1);
    } else {
        colon = strrchr(host, ':');
        if (colon && strchr(colon + 1, ':') == NULL) {
            *colon = 0;
            port = atoi(colon + 1);
        }
    }
    if (port <= 0 || port > 65535) {
        set_err(err, errlen, "bad dns server port in %s", spec);
        return -1;
    }
    *port_out = port;
    /* literal IP? */
    struct in6_addr a6;
    struct in_addr a4;
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        memset(s6, 0, sizeof(*s6));
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons((uint16_t)port);
        s6->sin6_addr = a6;
        *fam = AF_INET6;
        *sl = sizeof(*s6);
        return 0;
    }
    if (inet_pton(AF_INET, host, &a4) == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        memset(s4, 0, sizeof(*s4));
        s4->sin_family = AF_INET;
        s4->sin_port = htons((uint16_t)port);
        s4->sin_addr = a4;
        *fam = AF_INET;
        *sl = sizeof(*s4);
        return 0;
    }
    /* hostname: resolve via system resolver only (no recursion into backends) */
    uint8_t ips[WARP_DNS_MAX_ADDRS][16];
    int fams[WARP_DNS_MAX_ADDRS];
    int n = warp_resolve_list_system(host, 0, ips, fams, WARP_DNS_MAX_ADDRS, err, errlen);
    if (n <= 0) return -1;
    if (fams[0] == 6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        memset(s6, 0, sizeof(*s6));
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons((uint16_t)port);
        memcpy(&s6->sin6_addr, ips[0], 16);
        *fam = AF_INET6;
        *sl = sizeof(*s6);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        memset(s4, 0, sizeof(*s4));
        s4->sin_family = AF_INET;
        s4->sin_port = htons((uint16_t)port);
        memcpy(&s4->sin_addr, ips[0], 4);
        *fam = AF_INET;
        *sl = sizeof(*s4);
    }
    return 0;
}

static int backend_server(const char *host, int family_pref, uint8_t ips[][16], int *families,
                          int max, int timeout_ms, const warp_dns_config *cfg, char *err,
                          size_t errlen) {
    int fam = 0;
    int port = 53;
    struct sockaddr_storage ss;
    socklen_t sl = 0;
    char serr[256] = {0};
    if (parse_server_spec(cfg->server, &fam, &ss, &sl, &port, serr, sizeof(serr)) < 0) {
        set_err(err, errlen, "%s", serr);
        return -1;
    }
    uint16_t types[2];
    int ntypes = 0;
    if (family_pref != 4) types[ntypes++] = DNS_QTYPE_AAAA;
    if (family_pref != 6) types[ntypes++] = DNS_QTYPE_A;
    int count = 0;
    char last_err[256] = {0};
    for (int t = 0; t < ntypes && count < max; t++) {
        uint8_t q[DNS_MAX_MSG];
        uint16_t id = (uint16_t)((now_ms() + (uint64_t)t * 104729) & 0xFFFF);
        if (id == 0) id = 1;
        int qlen = warp_dns_build_query(id, host, types[t], q, sizeof(q));
        if (qlen < 0) {
            set_err(err, errlen, "build DNS query %s", host);
            return -1;
        }
        uint8_t resp[DNS_MAX_MSG];
        size_t resp_len = 0;
        char qerr[256] = {0};
        int ok = udp_query(q, qlen, resp, sizeof(resp), &resp_len, timeout_ms, qerr,
                           sizeof(qerr), fam, &ss);
        if (ok < 0) {
            /* UDP blocked/failed -> TCP fallback (RFC 7766) */
            snprintf(last_err, sizeof(last_err), "%s", qerr);
            qerr[0] = 0;
            ok = tcp_query(q, qlen, resp, sizeof(resp), &resp_len, timeout_ms, qerr,
                           sizeof(qerr), fam, &ss);
        }
        if (ok < 0) {
            if (!last_err[0]) snprintf(last_err, sizeof(last_err), "%s", qerr);
            continue;
        }
        int n = warp_dns_parse_answers(resp, resp_len, id, types[t], ips + count,
                                       families + count, max - count);
        if (n < 0) {
            snprintf(last_err, sizeof(last_err), "DNS parse %s", host);
            continue;
        }
        count += n;
    }
    if (count == 0 && last_err[0]) {
        set_err(err, errlen, "%s", last_err);
        return -1;
    }
    return count;
}

/* ---------------- public API ---------------- */

static int resolve_list_impl(const char *host, int family_pref, uint8_t ips[][16],
                             int *families, int max, int timeout_ms, int force_system,
                             char *err, size_t errlen) {
    if (!host || !*host) {
        set_err(err, errlen, "empty host");
        return -1;
    }
    if (max <= 0 || max > WARP_DNS_MAX_ADDRS) max = WARP_DNS_MAX_ADDRS;
    if (timeout_ms <= 0) timeout_ms = 5000;
    /* Literal IP short-circuit: never query DNS for numeric addresses. */
    struct in6_addr a6;
    struct in_addr a4;
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        if (family_pref == 4) return 0;
        memset(ips[0], 0, 16);
        memcpy(ips[0], &a6, 16);
        families[0] = 6;
        return 1;
    }
    if (inet_pton(AF_INET, host, &a4) == 1) {
        if (family_pref == 6) return 0;
        memset(ips[0], 0, 16);
        memcpy(ips[0], &a4, 4);
        families[0] = 4;
        return 1;
    }
    warp_dns_config cfg;
    cfg_snapshot(&cfg);
    uint64_t now = now_ms();

    pthread_mutex_lock(&g_mu);
    dns_cache_entry *hit = cache_find_locked(host, family_pref, now);
    if (hit && hit->expires_ms > now) {
        if (hit->count > max) hit->count = max;
        for (int i = 0; i < hit->count; i++) {
            memcpy(ips[i], hit->ips[i], 16);
            families[i] = hit->families[i];
        }
        int n = hit->count;
        pthread_mutex_unlock(&g_mu);
        return n;
    }
    g_cache_misses++;
    pthread_mutex_unlock(&g_mu);

    warp_dns_mode mode = force_system ? WARP_DNS_MODE_SYSTEM : cfg.mode;
    int count = -1;
    char last_err[256] = {0};
    if (mode == WARP_DNS_MODE_SYSTEM || mode == WARP_DNS_MODE_AUTO) {
        count = resolve_system(host, family_pref, ips, families, max, last_err,
                               sizeof(last_err));
        if (count > 0) goto store;
        if (count < 0 && mode == WARP_DNS_MODE_SYSTEM) {
            set_err(err, errlen, "%s", last_err);
            return -1;
        }
    }
    if ((mode == WARP_DNS_MODE_DOH || mode == WARP_DNS_MODE_AUTO) && count <= 0) {
        int c = backend_doh(host, family_pref, ips, families, max, timeout_ms, &cfg,
                            last_err, sizeof(last_err));
        if (c > 0) {
            count = c;
            goto store;
        }
        /* backend_doh already recorded its error into last_err */
        count = -1;
    }
    if ((mode == WARP_DNS_MODE_SERVER || mode == WARP_DNS_MODE_AUTO) && count <= 0) {
        int c = backend_server(host, family_pref, ips, families, max, timeout_ms, &cfg,
                               last_err, sizeof(last_err));
        if (c > 0) {
            count = c;
            goto store;
        }
        /* backend_server already recorded its error into last_err */
        count = -1;
    }
    if (count < 0) {
        if (last_err[0])
            set_err(err, errlen, "%s", last_err);
        else
            set_err(err, errlen, "resolve %s failed", host);
        return -1;
    }
store:
    if (count > 0) {
        pthread_mutex_lock(&g_mu);
        cache_store_locked(host, family_pref, ips, families, count, now_ms(),
                           cfg.cache_ttl_s);
        pthread_mutex_unlock(&g_mu);
    }
    return count;
}

int warp_resolve_list(const char *host, int family_pref, uint8_t ips[][16], int *families,
                      int max, int timeout_ms, char *err, size_t errlen) {
    return resolve_list_impl(host, family_pref, ips, families, max, timeout_ms, 0, err,
                             errlen);
}

int warp_resolve_list_system(const char *host, int family_pref, uint8_t ips[][16],
                             int *families, int max, char *err, size_t errlen) {
    return resolve_list_impl(host, family_pref, ips, families, max, 5000, 1, err, errlen);
}

int warp_resolve(const char *host, int family_pref, uint8_t *ip_out, int *family_out,
                 int timeout_ms, char *err, size_t errlen) {
    uint8_t ips[WARP_DNS_MAX_ADDRS][16];
    int families[WARP_DNS_MAX_ADDRS];
    int n = warp_resolve_list(host, family_pref, ips, families, 1, timeout_ms, err, errlen);
    if (n <= 0) return n;
    memcpy(ip_out, ips[0], families[0] == 6 ? 16 : 4);
    *family_out = families[0];
    return 0;
}