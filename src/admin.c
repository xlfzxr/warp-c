#include "admin.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "util.h"

#define ADMIN_MAX_REQUEST 8192
#define ADMIN_MAX_STICKY 1024

struct admin_server {
    warp_pool *pool;
    int listen_fd;
    int port;
    volatile sig_atomic_t *stop;
    volatile sig_atomic_t stop_flag;
    pthread_t th;
};

typedef struct sb {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} sb;

static void set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int sb_reserve(sb *b, size_t extra) {
    if (b->oom) return -1;
    if (b->len + extra + 1 <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 1024;
    while (cap < b->len + extra + 1) cap *= 2;
    char *p = realloc(b->data, cap);
    if (!p) {
        b->oom = 1;
        return -1;
    }
    b->data = p;
    b->cap = cap;
    return 0;
}

static void sb_append_mem(sb *b, const char *s, size_t n) {
    if (sb_reserve(b, n) < 0) return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = 0;
}

static void sb_append(sb *b, const char *s) {
    sb_append_mem(b, s, strlen(s));
}

static void sb_appendf(sb *b, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) {
        b->oom = 1;
        return;
    }
    if ((size_t)n < sizeof(tmp)) {
        sb_append_mem(b, tmp, (size_t)n);
        return;
    }
    if (sb_reserve(b, (size_t)n) < 0) return;
    va_start(ap, fmt);
    vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
}

static void sb_append_json_str(sb *b, const char *s) {
    sb_append_mem(b, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"':
                sb_append(b, "\\\"");
                break;
            case '\\':
                sb_append(b, "\\\\");
                break;
            case '\b':
                sb_append(b, "\\b");
                break;
            case '\f':
                sb_append(b, "\\f");
                break;
            case '\n':
                sb_append(b, "\\n");
                break;
            case '\r':
                sb_append(b, "\\r");
                break;
            case '\t':
                sb_append(b, "\\t");
                break;
            default:
                if (c < 0x20 || c >= 0x7f)
                    sb_appendf(b, "\\u%04x", (unsigned)c);
                else
                    sb_append_mem(b, (const char *)&c, 1);
                break;
        }
    }
    sb_append_mem(b, "\"", 1);
}

static int send_all(int fd, const void *buf, size_t len) {
    const char *p = buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static void send_response(int fd, int status, const char *reason, const char *body,
                          const char *extra_headers) {
    size_t blen = body ? strlen(body) : 0;
    char head[1024];
    int n = snprintf(head, sizeof(head),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-store\r\n"
                     "Connection: close\r\n"
                     "%s\r\n",
                     status, reason, blen, extra_headers ? extra_headers : "");
    if (n < 0 || (size_t)n >= sizeof(head)) return;
    if (send_all(fd, head, (size_t)n) < 0) return;
    if (blen && send_all(fd, body, blen) < 0) return;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Extract query parameter name from raw query string, URL-decoding value.
 * Returns 1 found, 0 absent, -1 malformed/too long. */
static int query_get(const char *query, const char *name, char *out, size_t cap) {
    if (!query || !name) return 0;
    size_t nlen = strlen(name);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = memchr(p, '=', seg_len);
        size_t klen = eq ? (size_t)(eq - p) : seg_len;
        if (klen == nlen && memcmp(p, name, nlen) == 0) {
            if (!out || cap == 0) return 1;
            const char *v = eq ? eq + 1 : p + seg_len;
            size_t vlen = eq ? seg_len - klen - 1 : 0;
            size_t o = 0;
            for (size_t i = 0; i < vlen; i++) {
                int c = (unsigned char)v[i];
                if (c == '%') {
                    if (i + 2 >= vlen) return -1;
                    int h1 = hexval((unsigned char)v[i + 1]);
                    int h2 = hexval((unsigned char)v[i + 2]);
                    if (h1 < 0 || h2 < 0) return -1;
                    c = (h1 << 4) | h2;
                    i += 2;
                } else if (c == '+') {
                    c = ' ';
                }
                if (o + 1 >= cap) return -1;
                out[o++] = (char)c;
            }
            out[o] = 0;
            return 1;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return 0;
}

static int parse_index(const char *s, int *out) {
    if (!s || !*s) return -1;
    long v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (*p - '0');
        if (v > 100000) return -1;
    }
    *out = (int)v;
    return 0;
}

static void handle_healthz(warp_pool *pool, int fd) {
    warp_pool_stats st;
    warp_pool_stats_get(pool, &st);
    sb b = {0};
    sb_appendf(&b, "{\"ok\":%s,\"active\":%d,\"preload\":%d,\"cooling\":%d,"
                   "\"size\":%d,\"standby\":%d,\"inflight\":%d}\n",
               st.active > 0 ? "true" : "false", st.active, st.preload, st.cooling,
               st.size, st.standby, st.inflight);
    if (b.oom)
        send_response(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}\n", NULL);
    else
        send_response(fd, 200, "OK", b.data, NULL);
    free(b.data);
}

static void handle_stats(warp_pool *pool, int fd) {
    warp_pool_stats st;
    warp_pool_stats_get(pool, &st);
    sb b = {0};
    sb_appendf(&b,
               "{\"uptime_ms\":%" PRIu64 ",\"stack\":",
               st.uptime_ms);
    sb_append_json_str(&b, st.stack);
    sb_appendf(&b,
               ",\"size\":%d,\"preload\":%d,\"active\":%d,\"standby\":%d,\"cooling\":%d,"
               "\"inflight\":%d,\"sticky\":%d,\"requests\":%" PRIu64
               ",\"failed_requests\":%" PRIu64 ",\"bytes_up\":%" PRIu64
               ",\"bytes_down\":%" PRIu64 ",\"retires\":%" PRIu64
               ",\"exits_created\":%" PRIu64 ",\"windowed_errors\":%" PRIu64
               ",\"proactive_rotations\":%" PRIu64 ",\"distinct_egress_64\":%d"
               ",\"rotate_after_ms\":%" PRIu64 ",\"max_leases\":%d"
               ",\"cooldown_ms\":%" PRIu64 ",\"cooldown_max_ms\":%" PRIu64 "}\n",
               st.size, st.preload, st.active, st.standby, st.cooling, st.inflight,
               st.sticky, st.requests, st.failed_requests, st.bytes_up, st.bytes_down,
               st.retires, st.exits_created, st.windowed_errors, st.proactive_rotations,
               st.distinct_egress_64, st.rotate_after_ms, st.max_leases, st.cooldown_ms,
               st.cooldown_max_ms);
    if (b.oom)
        send_response(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}\n", NULL);
    else
        send_response(fd, 200, "OK", b.data, NULL);
    free(b.data);
}

static void handle_exits(warp_pool *pool, int fd) {
    warp_pool_exit_info *exits = calloc(WARP_POOL_MAX_EXITS, sizeof(*exits));
    warp_pool_retire_info *recent = calloc(WARP_POOL_RECENT_RETIRES, sizeof(*recent));
    if (!exits || !recent) {
        free(exits);
        free(recent);
        send_response(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}\n", NULL);
        return;
    }
    int n = warp_pool_get_exits(pool, exits, WARP_POOL_MAX_EXITS);
    int nr = warp_pool_get_recent_retires(pool, recent, WARP_POOL_RECENT_RETIRES);
    sb b = {0};
    sb_append(&b, "{\"exits\":[");
    for (int i = 0; i < n; i++) {
        warp_pool_exit_info *e = &exits[i];
        if (i) sb_append(&b, ",");
        sb_appendf(&b, "{\"index\":%d,\"id\":%" PRIu64 ",\"egress\":", e->index, e->id);
        sb_append_json_str(&b, e->egress);
        sb_append(&b, ",\"key\":");
        sb_append_json_str(&b, e->key);
        sb_append(&b, ",\"endpoint\":");
        sb_append_json_str(&b, e->endpoint);
        sb_appendf(&b,
                   ",\"active\":%s,\"refs\":%d,\"sticky_keys\":%d,\"handshakes\":%d,"
                   "\"handshake_ms\":%d,\"age_ms\":%" PRIu64 ",\"retired\":%s,"
                   "\"retire_code\":%d,\"retire_reason\":",
                   e->active ? "true" : "false", e->refs, e->sticky_keys, e->handshakes,
                   e->handshake_ms, e->age_ms, e->active ? "false" : "true",
                   e->retire_code);
        sb_append_json_str(&b, e->retire_reason);
        sb_appendf(&b, ",\"retired_age_ms\":%" PRIu64 ",\"healthy\":%s,"
                   "\"probe_failures\":%d,\"last_probe_ms\":%" PRIu64
                   ",\"consecutive_failures\":%d,\"windowed_errors\":%d"
                   ",\"leases\":%d,\"rotate_in_ms\":%" PRId64 "}",
                   e->retired_age_ms, e->healthy ? "true" : "false",
                   e->probe_failures, e->last_probe_ms, e->consecutive_failures,
                   e->windowed_errors, e->leases, e->rotate_in_ms);
    }
    sb_append(&b, "],\"recent_retires\":[");
    for (int i = 0; i < nr; i++) {
        warp_pool_retire_info *r = &recent[i];
        if (i) sb_append(&b, ",");
        sb_append(&b, "{\"egress\":");
        sb_append_json_str(&b, r->egress);
        sb_append(&b, ",\"key\":");
        sb_append_json_str(&b, r->key);
        sb_appendf(&b, ",\"code\":%d,\"reason\":", r->code);
        sb_append_json_str(&b, r->reason);
        sb_appendf(&b, ",\"age_ms\":%" PRIu64 "}", r->age_ms);
    }
    sb_append(&b, "]}\n");
    if (b.oom)
        send_response(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}\n", NULL);
    else
        send_response(fd, 200, "OK", b.data, NULL);
    free(b.data);
    free(exits);
    free(recent);
}

static void handle_sticky(warp_pool *pool, int fd) {
    warp_pool_sticky_info *list = calloc(ADMIN_MAX_STICKY, sizeof(*list));
    if (!list) {
        send_response(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}\n", NULL);
        return;
    }
    int n = warp_pool_get_sticky(pool, list, ADMIN_MAX_STICKY);
    sb b = {0};
    sb_append(&b, "{\"count\":");
    sb_appendf(&b, "%d", n);
    sb_append(&b, ",\"sticky\":[");
    for (int i = 0; i < n; i++) {
        warp_pool_sticky_info *s = &list[i];
        if (i) sb_append(&b, ",");
        sb_append(&b, "{\"key\":");
        sb_append_json_str(&b, s->key);
        sb_appendf(&b,
                   ",\"exit\":%d,\"entry_id\":%" PRIu64
                   ",\"last_used_age_ms\":%" PRIu64 "}",
                   s->exit_index, s->entry_id, s->last_used_age_ms);
    }
    sb_append(&b, "]}\n");
    if (b.oom)
        send_response(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}\n", NULL);
    else
        send_response(fd, 200, "OK", b.data, NULL);
    free(b.data);
    free(list);
}

static void handle_rotate(warp_pool *pool, int fd, const char *query) {
    char key[128];
    int found = query_get(query, "key", key, sizeof(key));
    if (found <= 0) {
        send_response(fd, 400, "Bad Request",
                      "{\"error\":\"missing or invalid key parameter\"}\n", NULL);
        return;
    }
    int removed = warp_pool_unpin_sticky(pool, key);
    if (!removed) {
        send_response(fd, 404, "Not Found", "{\"error\":\"sticky key not found\"}\n", NULL);
        return;
    }
    sb b = {0};
    sb_append(&b, "{\"ok\":true,\"rotated\":true,\"key\":");
    sb_append_json_str(&b, key);
    sb_append(&b, "}\n");
    if (b.oom)
        send_response(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}\n", NULL);
    else
        send_response(fd, 200, "OK", b.data, NULL);
    free(b.data);
}

static void handle_retire(warp_pool *pool, int fd, const char *query) {
    char idxbuf[32];
    int found = query_get(query, "exit", idxbuf, sizeof(idxbuf));
    int idx = -1;
    if (found <= 0 || parse_index(idxbuf, &idx) < 0) {
        send_response(fd, 400, "Bad Request",
                      "{\"error\":\"missing or invalid exit parameter\"}\n", NULL);
        return;
    }
    int rc = warp_pool_retire_index(pool, idx, "admin");
    if (rc == 0) {
        send_response(fd, 404, "Not Found", "{\"error\":\"exit index not found\"}\n", NULL);
        return;
    }
    if (rc < 0) {
        send_response(fd, 409, "Conflict", "{\"error\":\"exit is not active\"}\n", NULL);
        return;
    }
    sb b = {0};
    sb_appendf(&b, "{\"ok\":true,\"retired\":true,\"index\":%d}\n", idx);
    if (b.oom)
        send_response(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}\n", NULL);
    else
        send_response(fd, 200, "OK", b.data, NULL);
    free(b.data);
}

static void handle_admin_client(warp_pool *pool, int fd) {
    char req[ADMIN_MAX_REQUEST];
    size_t used = 0;
    int header_done = 0;
    while (used + 1 < sizeof(req)) {
        ssize_t n = recv(fd, req + used, sizeof(req) - 1 - used, 0);
        if (n > 0) {
            used += (size_t)n;
            req[used] = 0;
            if (strstr(req, "\r\n\r\n")) {
                header_done = 1;
                break;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (!header_done) {
        send_response(fd, 400, "Bad Request", "{\"error\":\"malformed request\"}\n", NULL);
        return;
    }
    char *line_end = strstr(req, "\r\n");
    if (!line_end) {
        send_response(fd, 400, "Bad Request", "{\"error\":\"malformed request line\"}\n",
                      NULL);
        return;
    }
    *line_end = 0;
    char *sp1 = strchr(req, ' ');
    if (!sp1) {
        send_response(fd, 400, "Bad Request", "{\"error\":\"malformed request line\"}\n",
                      NULL);
        return;
    }
    *sp1 = 0;
    char *target = sp1 + 1;
    char *sp2 = strchr(target, ' ');
    if (!sp2) {
        send_response(fd, 400, "Bad Request", "{\"error\":\"malformed request line\"}\n",
                      NULL);
        return;
    }
    *sp2 = 0;
    const char *version = sp2 + 1;
    if (strncmp(version, "HTTP/1.", 7) != 0) {
        send_response(fd, 400, "Bad Request", "{\"error\":\"unsupported http version\"}\n",
                      NULL);
        return;
    }
    const char *method = req;
    char *query = strchr(target, '?');
    if (query) {
        *query++ = 0;
    }
    int is_get = strcmp(method, "GET") == 0;
    int is_post = strcmp(method, "POST") == 0;

    if (!strcmp(target, "/healthz")) {
        if (!is_get) {
            send_response(fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}\n",
                          "Allow: GET\r\n");
            return;
        }
        handle_healthz(pool, fd);
    } else if (!strcmp(target, "/stats")) {
        if (!is_get) {
            send_response(fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}\n",
                          "Allow: GET\r\n");
            return;
        }
        handle_stats(pool, fd);
    } else if (!strcmp(target, "/exits")) {
        if (!is_get) {
            send_response(fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}\n",
                          "Allow: GET\r\n");
            return;
        }
        handle_exits(pool, fd);
    } else if (!strcmp(target, "/sticky")) {
        if (!is_get) {
            send_response(fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}\n",
                          "Allow: GET\r\n");
            return;
        }
        handle_sticky(pool, fd);
    } else if (!strcmp(target, "/rotate")) {
        if (!is_post) {
            send_response(fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}\n",
                          "Allow: POST\r\n");
            return;
        }
        handle_rotate(pool, fd, query);
    } else if (!strcmp(target, "/retire")) {
        if (!is_post) {
            send_response(fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}\n",
                          "Allow: POST\r\n");
            return;
        }
        handle_retire(pool, fd, query);
    } else {
        send_response(fd, 404, "Not Found", "{\"error\":\"not found\"}\n", NULL);
    }
}

static void *admin_loop(void *arg) {
    admin_server *s = arg;
    while (!s->stop_flag && !(s->stop && *s->stop)) {
        struct pollfd pfd;
        pfd.fd = s->listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 500);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        int cfd = accept4(s->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (errno == EBADF) break;
            continue;
        }
        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        handle_admin_client(s->pool, cfd);
        close(cfd);
    }
    return NULL;
}

admin_server *admin_start(warp_pool *pool, int port, volatile sig_atomic_t *stop,
                          char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    if (!pool) {
        set_err(err, errlen, "no pool");
        return NULL;
    }
    if (port <= 0 || port > 65535) {
        set_err(err, errlen, "invalid admin port %d", port);
        return NULL;
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        set_err(err, errlen, "socket: %s", strerror(errno));
        return NULL;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        set_err(err, errlen, "bind 127.0.0.1:%d: %s", port, strerror(errno));
        close(fd);
        return NULL;
    }
    if (listen(fd, 16) < 0) {
        set_err(err, errlen, "listen 127.0.0.1:%d: %s", port, strerror(errno));
        close(fd);
        return NULL;
    }
    admin_server *s = calloc(1, sizeof(*s));
    if (!s) {
        set_err(err, errlen, "out of memory");
        close(fd);
        return NULL;
    }
    s->pool = pool;
    s->listen_fd = fd;
    s->port = port;
    s->stop = stop;
    s->stop_flag = 0;
    if (pthread_create(&s->th, NULL, admin_loop, s) != 0) {
        set_err(err, errlen, "pthread_create: %s", strerror(errno));
        close(fd);
        free(s);
        return NULL;
    }
    return s;
}

void admin_stop(admin_server *s) {
    if (!s) return;
    s->stop_flag = 1;
    pthread_join(s->th, NULL);
    close(s->listen_fd);
    free(s);
}
