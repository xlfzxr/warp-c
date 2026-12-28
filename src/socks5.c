#include "socks5.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "util.h"

#define PROXY_HANDSHAKE_TIMEOUT_MS 15000
#define PROXY_CONNECT_TIMEOUT_MS 10000
#define HTTP_MAX_TARGET 4096

typedef struct socks_ctx {
    warp_pool *pool;
    volatile sig_atomic_t *stop;
    pthread_mutex_t mu;
    pthread_cond_t cond;
    int clients;
    int max_clients;
    int require_auth;
    int idle_timeout_ms;
    char allow_users[1024];
} socks_ctx;

typedef struct client_arg {
    socks_ctx *srv;
    int fd;
    int listener_port;
    char sticky_key[SOCKS5_STICKY_KEY_MAX];
} client_arg;

typedef struct {
    socks_ctx *srv;
    warp_pool *pool;
    warp_exit *exit;
    warp_tcp_conn *conn;
    int client_fd;
    int sniffed;
    int http_status;
    int idle_ms;
    uint64_t bytes_down;
    _Atomic uint64_t *last_activity;
    volatile int cancel;
} tunnel_reader_arg;

static void set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int read_full(int fd, void *buf, size_t len, uint64_t deadline) {
    uint8_t *p = buf;
    size_t done = 0;
    while (done < len) {
        uint64_t now = now_ms();
        if (now >= deadline) return -1;
        uint64_t remain = deadline - now;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, remain > 1000 ? 1000 : (int)remain);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) continue;
        ssize_t n = recv(fd, p + done, len - done, 0);
        if (n > 0) {
            done += (size_t)n;
        } else if (n == 0) {
            return -1;
        } else if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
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

static int send_all_interruptible(int fd, const void *buf, size_t len, socks_ctx *srv,
                                  volatile int *cancel) {
    const uint8_t *p = buf;
    size_t off = 0;
    while (off < len) {
        if (*cancel || *(srv->stop)) return -1;
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, 1000);
            if (pr < 0 && errno == EINTR) continue;
            continue;
        }
        return -1;
    }
    return 0;
}

static void send_reply(int fd, uint8_t rep) {
    uint8_t buf[10] = {0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    ssize_t r = write_all(fd, buf, sizeof(buf));
    (void)r;
}

static int contains_substring(const uint8_t *buf, size_t n, const char *s) {
    size_t slen = strlen(s);
    if (slen == 0 || n < slen) return 0;
    for (size_t i = 0; i + slen <= n; i++) {
        if (memcmp(buf + i, s, slen) == 0) return 1;
    }
    return 0;
}

static int sniff_http_status_at(const uint8_t *buf, size_t n, size_t *off_out) {
    if (n < 12) return 0;
    for (size_t i = 0; i + 5 <= n; i++) {
        if (memcmp(buf + i, "HTTP/", 5) != 0) continue;
        const uint8_t *sp = memchr(buf + i, ' ', n - i);
        if (!sp) return 0;
        size_t idx = (size_t)(sp - buf) + 1;
        if (idx + 3 > n) return 0;
        const uint8_t *c = buf + idx;
        if (c[0] < '0' || c[0] > '9' || c[1] < '0' || c[1] > '9' || c[2] < '0' || c[2] > '9')
            return 0;
        if (off_out) *off_out = i;
        return (c[0] - '0') * 100 + (c[1] - '0') * 10 + (c[2] - '0');
    }
    return 0;
}


/* Extract a Retry-After header value from the first bytes of an HTTP
 * response head. The value is delay-seconds (plain integer); HTTP-date
 * format is ignored (returns 0). */
static void extract_retry_after(const uint8_t *buf, size_t n, char *out, size_t outcap) {
    if (!out || outcap == 0) return;
    out[0] = 0;
    size_t head_end = 0;
    for (size_t i = 0; i + 4 <= n; i++) {
        if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n') {
            head_end = i + 4;
            break;
        }
    }
    if (!head_end) {
        for (size_t i = 0; i + 1 < n; i++) {
            if (buf[i] == '\n' && buf[i+1] == '\n') { head_end = i + 2; break; }
        }
    }
    if (!head_end) return;
    size_t limit = head_end < n ? head_end : n;
    size_t pos = 0;
    while (pos < limit) {
        size_t eol = pos;
        while (eol < limit && buf[eol] != '\n') eol++;
        size_t len = eol - pos;
        if (len > 0 && buf[pos + len - 1] == '\r') len--;
        if (len >= 13 && strncasecmp((const char *)buf + pos, "Retry-After:", 13) == 0) {
            size_t v = pos + 13;
            while (v < limit && (buf[v] == ' ' || buf[v] == '\t')) v++;
            size_t vend = v;
            while (vend < limit && buf[vend] != '\r' && buf[vend] != '\n' &&
                   buf[vend] != ' ' && buf[vend] != '\t') vend++;
            if (vend > v && vend - v < outcap) {
                memcpy(out, buf + v, vend - v);
                out[vend - v] = 0;
            }
            return;
        }
        if (eol >= limit) break;
        pos = eol + 1;
    }
}

static void sanitize_token(const char *in, char *out, size_t cap) {
    if (!cap) return;
    size_t n = 0;
    if (in) {
        for (const unsigned char *p = (const unsigned char *)in; *p && n + 1 < cap; p++) {
            unsigned char c = *p;
            out[n++] = (c > 0x20 && c < 0x7f) ? (char)c : '_';
        }
    }
    out[n] = 0;
}

static void log_request(const char *listener_port, const char *sticky, int exit_idx,
                        const char *host, int port, int status, uint64_t up, uint64_t down,
                        uint64_t dur_ms, int failed, const char *result) {
    char ssticky[128];
    char shost[256];
    sanitize_token(sticky, ssticky, sizeof(ssticky));
    sanitize_token(host, shost, sizeof(shost));
    if (!ssticky[0]) snprintf(ssticky, sizeof(ssticky), "-");
    if (!shost[0]) snprintf(shost, sizeof(shost), "-");
    fprintf(stdout,
            "req ts_ms=%llu listener=%s sticky=%s exit=%d target=%s:%d status=%d "
            "up=%llu down=%llu dur_ms=%llu failed=%d result=%s\n",
            (unsigned long long)now_realtime_ms(), listener_port, ssticky, exit_idx, shost,
            port, status, (unsigned long long)up, (unsigned long long)down,
            (unsigned long long)dur_ms, failed, result ? result : "ok");
}

static void log_failed(socks_ctx *srv, const char *listener_port, const char *sticky,
                       int exit_idx, const char *host, int port, int status,
                       uint64_t started_ms, const char *result) {
    log_request(listener_port, sticky ? sticky : "", exit_idx, host ? host : "-", port,
                status, 0, 0, now_ms() - started_ms, 1, result);
    warp_pool_record_request(srv->pool, 1, 0, 0);
}

static int allow_user_match(const socks_ctx *srv, const char *user) {
    if (!srv->allow_users[0]) return 1;
    const char *p = srv->allow_users;
    size_t ulen = strlen(user);
    if (ulen == 0) return 0;
    while (*p) {
        const char *start = p;
        while (*p && *p != ',') p++;
        size_t len = (size_t)(p - start);
        while (len > 0 && (start[len - 1] == ' ' || start[len - 1] == '\t')) len--;
        if (len == ulen && memcmp(start, user, ulen) == 0) return 1;
        if (*p != ',') break;
        p++;
    }
    return 0;
}

static int auth_required(const socks_ctx *srv) {
    return srv->require_auth || srv->allow_users[0];
}

static int credentials_ok(const socks_ctx *srv, const char *user, int has_credentials) {
    if (!auth_required(srv)) return 1;
    if (!has_credentials || !user || !user[0]) return 0;
    return allow_user_match(srv, user);
}

static void *tunnel_reader(void *argp) {
    tunnel_reader_arg *ra = argp;
    uint8_t buf[65536];
    for (;;) {
        if (ra->cancel || *(ra->srv->stop)) break;
        if (ra->idle_ms > 0 && ra->last_activity &&
            now_ms() - atomic_load(ra->last_activity) > (uint64_t)ra->idle_ms)
            break;
        ssize_t n = warp_exit_tcp_read(ra->exit, ra->conn, buf, sizeof(buf), 1000);
        if (n > 0) {
            if (!ra->sniffed) {
                int st = sniff_http_status_at(buf, (size_t)n, NULL);
                if (st != 0) {
                    ra->sniffed = 1;
                    ra->http_status = st;
                    if (st == 429 || st == 403) {
                        if (st == 403 && contains_substring(buf, (size_t)n, "Attention Required"))
                            warp_pool_retire(ra->pool, ra->exit, 403, "http_403_challenge");
                        else {
                            char retry_after[64] = {0};
                            extract_retry_after(buf, (size_t)n, retry_after, sizeof(retry_after));
                            warp_pool_report(ra->pool, ra->exit, st,
                                             retry_after[0] ? retry_after : NULL);
                        }
                    }
                }
            }
            if (send_all_interruptible(ra->client_fd, buf, (size_t)n, ra->srv, &ra->cancel) < 0)
                break;
            ra->bytes_down += (uint64_t)n;
            if (ra->last_activity) atomic_store(ra->last_activity, now_ms());
        } else if (n == 0) {
            break;
        } else {
            if (!warp_exit_tcp_is_open(ra->exit, ra->conn)) break;
        }
    }
    shutdown(ra->client_fd, SHUT_RDWR);
    return NULL;
}

static void relay_tunnel(socks_ctx *srv, int fd, int listener_port, uint64_t started_ms,
                         const char *sticky, warp_exit *e, warp_tcp_conn *c, const char *host,
                         uint16_t port, const uint8_t *initial, size_t initial_len) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", listener_port);
    int exit_idx = warp_pool_exit_index(srv->pool, e);
    uint64_t bytes_up = 0;
    if (initial && initial_len) {
        size_t off = 0;
        while (off < initial_len) {
            ssize_t w = warp_exit_tcp_write(e, c, initial + off, initial_len - off, 5000);
            if (w <= 0) {
                log_request(port_str, sticky ? sticky : "", exit_idx, host, port, 0, 0, 0,
                            now_ms() - started_ms, 1, "upstream_write_failed");
                warp_pool_record_request(srv->pool, 1, 0, 0);
                warp_exit_tcp_close(e, c);
                warp_pool_release(srv->pool, e);
                return;
            }
            off += (size_t)w;
        }
        bytes_up += initial_len;
    }
    _Atomic uint64_t last_activity;
    atomic_init(&last_activity, now_ms());
    tunnel_reader_arg ra;
    memset(&ra, 0, sizeof(ra));
    ra.srv = srv;
    ra.pool = srv->pool;
    ra.exit = e;
    ra.conn = c;
    ra.client_fd = fd;
    ra.idle_ms = srv->idle_timeout_ms;
    ra.last_activity = &last_activity;
    pthread_t th;
    if (pthread_create(&th, NULL, tunnel_reader, &ra) != 0) {
        log_request(port_str, sticky ? sticky : "", exit_idx, host, port, 0, 0, 0,
                    now_ms() - started_ms, 1, "thread_failed");
        warp_pool_record_request(srv->pool, 1, 0, 0);
        warp_exit_tcp_close(e, c);
        warp_pool_release(srv->pool, e);
        return;
    }
    struct timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t buf[65536];
    int failed = 0;
    const char *result = "ok";
    for (;;) {
        if (*(srv->stop)) {
            ra.cancel = 1;
            result = "shutdown";
            break;
        }
        if (srv->idle_timeout_ms > 0 &&
            now_ms() - atomic_load(&last_activity) > (uint64_t)srv->idle_timeout_ms) {
            ra.cancel = 1;
            failed = 1;
            result = "idle_timeout";
            break;
        }
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            ssize_t w = warp_exit_tcp_write(e, c, buf, (size_t)n, 5000);
            if (w != n) {
                ra.cancel = 1;
                failed = 1;
                result = "upstream_write_failed";
                break;
            }
            bytes_up += (uint64_t)n;
            atomic_store(&last_activity, now_ms());
            continue;
        }
        if (n == 0) {
            warp_exit_tcp_shutdown_wr(e, c);
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
        ra.cancel = 1;
        failed = 1;
        result = "client_read_failed";
        break;
    }
    pthread_join(th, NULL);
    log_request(port_str, sticky ? sticky : "", exit_idx, host, port, ra.http_status, bytes_up,
                ra.bytes_down, now_ms() - started_ms, failed, result);
    warp_pool_record_request(srv->pool, failed, bytes_up, ra.bytes_down);
    warp_pool_note_status(srv->pool, e, ra.http_status, failed);
    warp_exit_tcp_close(e, c);
    warp_pool_release(srv->pool, e);
}

static void handle_socks_client(socks_ctx *srv, int fd, const uint8_t hdr[2],
                                const char *listener_key, int listener_port,
                                uint64_t started_ms) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", listener_port);
    uint64_t deadline = started_ms + PROXY_HANDSHAKE_TIMEOUT_MS;
    uint8_t methods[255];
    uint8_t nmethods = hdr[1];
    if (nmethods > 0 && read_full(fd, methods, nmethods, deadline) < 0) return;
    int has_noauth = 0;
    int has_userpass = 0;
    for (int i = 0; i < nmethods; i++) {
        if (methods[i] == 0x00) has_noauth = 1;
        if (methods[i] == 0x02) has_userpass = 1;
    }
    int use_auth = has_userpass;
    if (auth_required(srv)) {
        if (!has_userpass) {
            uint8_t rep[2] = {0x05, 0xff};
            ssize_t r = write_all(fd, rep, sizeof(rep));
            (void)r;
            log_failed(srv, port_str, "", -1, "-", 0, 0, started_ms, "auth_required");
            return;
        }
        use_auth = 1;
    } else if (!use_auth && !has_noauth) {
        uint8_t rep[2] = {0x05, 0xff};
        ssize_t r = write_all(fd, rep, sizeof(rep));
        (void)r;
        log_failed(srv, port_str, "", -1, "-", 0, 0, started_ms, "no_acceptable_auth");
        return;
    }
    uint8_t sel[2] = {0x05, (uint8_t)(use_auth ? 0x02 : 0x00)};
    if (write_all(fd, sel, sizeof(sel)) < 0) return;

    char user_key[SOCKS5_STICKY_KEY_MAX] = {0};
    if (use_auth) {
        uint8_t vh[2];
        if (read_full(fd, vh, sizeof(vh), deadline) < 0) return;
        if (vh[0] != 0x01) return;
        uint8_t ulen = vh[1];
        uint8_t ubuf[255];
        if (ulen > 0 && read_full(fd, ubuf, ulen, deadline) < 0) return;
        uint8_t plen = 0;
        if (read_full(fd, &plen, 1, deadline) < 0) return;
        uint8_t pbuf[255];
        if (plen > 0 && read_full(fd, pbuf, plen, deadline) < 0) return;
        size_t copy = ulen < sizeof(user_key) - 1 ? ulen : sizeof(user_key) - 1;
        if (copy > 0) memcpy(user_key, ubuf, copy);
        user_key[copy] = 0;
        if (!credentials_ok(srv, user_key, 1)) {
            uint8_t fail[2] = {0x01, 0x01};
            ssize_t r = write_all(fd, fail, sizeof(fail));
            (void)r;
            log_failed(srv, port_str, "", -1, "-", 0, 0, started_ms, "auth_failed");
            return;
        }
        uint8_t aok[2] = {0x01, 0x00};
        if (write_all(fd, aok, sizeof(aok)) < 0) return;
    }

    uint8_t req[4];
    if (read_full(fd, req, sizeof(req), deadline) < 0) return;
    if (req[0] != 0x05) return;
    if (req[1] != 0x01) {
        send_reply(fd, 0x07);
        return;
    }
    char host[256] = {0};
    uint8_t port_bytes[2];
    if (req[3] == 0x01) {
        uint8_t a[4];
        if (read_full(fd, a, 4, deadline) < 0) return;
        if (!inet_ntop(AF_INET, a, host, sizeof(host))) return;
    } else if (req[3] == 0x04) {
        uint8_t a[16];
        if (read_full(fd, a, 16, deadline) < 0) return;
        if (!inet_ntop(AF_INET6, a, host, sizeof(host))) return;
    } else if (req[3] == 0x03) {
        uint8_t len = 0;
        if (read_full(fd, &len, 1, deadline) < 0) return;
        if (len == 0 || read_full(fd, host, len, deadline) < 0) return;
        host[len] = 0;
    } else {
        send_reply(fd, 0x08);
        return;
    }
    if (read_full(fd, port_bytes, 2, deadline) < 0) return;
    uint16_t port = (uint16_t)((port_bytes[0] << 8) | port_bytes[1]);
    if (port == 0) {
        log_failed(srv, port_str, user_key, -1, host, 0, 0, started_ms, "bad_port");
        send_reply(fd, 0x01);
        return;
    }

    char err[256] = {0};
    const char *sticky = (listener_key && *listener_key) ? listener_key
                         : (user_key[0] ? user_key : NULL);
    warp_exit *e = sticky ? warp_pool_acquire_sticky(srv->pool, sticky, 60000, err, sizeof(err))
                          : warp_pool_acquire(srv->pool, 60000, err, sizeof(err));
    if (!e) {
        log_failed(srv, port_str, sticky, -1, host, port, 0, started_ms, "acquire_failed");
        send_reply(fd, 0x01);
        return;
    }
    int exit_idx = warp_pool_exit_index(srv->pool, e);
    warp_tcp_conn *c = warp_exit_tcp_connect(e, host, port, PROXY_CONNECT_TIMEOUT_MS, err,
                                             sizeof(err));
    if (!c) {
        log_failed(srv, port_str, sticky, exit_idx, host, port, 0, started_ms,
                   "connect_failed");
        warp_pool_release(srv->pool, e);
        send_reply(fd, 0x05);
        return;
    }
    uint8_t ok[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    if (write_all(fd, ok, sizeof(ok)) < 0) {
        log_failed(srv, port_str, sticky, exit_idx, host, port, 0, started_ms,
                   "client_write_failed");
        warp_exit_tcp_close(e, c);
        warp_pool_release(srv->pool, e);
        return;
    }
    relay_tunnel(srv, fd, listener_port, started_ms, sticky, e, c, host, port, NULL, 0);
}

static void http_send_error(int fd, int status, const char *reason, const char *extra_headers) {
    char buf[768];
    int n = snprintf(buf, sizeof(buf),
                     "HTTP/1.1 %d %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n",
                     status, reason, extra_headers ? extra_headers : "");
    if (n > 0 && n < (int)sizeof(buf)) {
        ssize_t r = write_all(fd, buf, (size_t)n);
        (void)r;
    }
}

static int parse_basic_auth(const char *value, char *user, size_t usercap) {
    if (!user || usercap == 0) return 0;
    user[0] = 0;
    if (!value) return 0;
    while (*value == ' ' || *value == '\t') value++;
    if (strncasecmp(value, "Basic", 5) != 0) return 0;
    value += 5;
    if (*value != ' ' && *value != '\t') return 0;
    while (*value == ' ' || *value == '\t') value++;
    uint8_t raw[256];
    ssize_t n = base64_decode(value, strlen(value), raw, sizeof(raw));
    if (n <= 0) return 0;
    uint8_t *colon = memchr(raw, ':', (size_t)n);
    if (!colon) return 0;
    size_t ul = (size_t)(colon - raw);
    if (ul == 0) return 0;
    for (size_t i = 0; i < ul; i++)
        if (raw[i] < 0x20 || raw[i] == 0x7f) return 0;
    if (ul >= usercap) ul = usercap - 1;
    memcpy(user, raw, ul);
    user[ul] = 0;
    return 1;
}

static int parse_host_port(const char *s, int default_port, char *host, size_t hostcap,
                           uint16_t *port_out) {
    if (!s || !host || hostcap == 0 || !port_out) return -1;
    while (*s == ' ' || *s == '\t') s++;
    size_t slen = strlen(s);
    while (slen > 0 && (s[slen - 1] == ' ' || s[slen - 1] == '\t' || s[slen - 1] == '\r' ||
                        s[slen - 1] == '\n'))
        slen--;
    char buf[512];
    if (slen == 0 || slen >= sizeof(buf)) return -1;
    memcpy(buf, s, slen);
    buf[slen] = 0;
    char *at = strrchr(buf, '@');
    char *auth = at ? at + 1 : buf;
    if (!*auth) return -1;
    char *hostp = auth;
    long port = default_port;
    if (auth[0] == '[') {
        char *close = strchr(auth + 1, ']');
        if (!close) return -1;
        *close = 0;
        hostp = auth + 1;
        if (close[1]) {
            if (close[1] != ':') return -1;
            char *ps = close + 2;
            if (!*ps) return -1;
            char *end = NULL;
            long v = strtol(ps, &end, 10);
            if (!end || *end || v < 1 || v > 65535) return -1;
            port = v;
        } else if (default_port <= 0) {
            return -1;
        }
    } else {
        char *first_colon = strchr(auth, ':');
        char *last_colon = strrchr(auth, ':');
        if (first_colon && first_colon == last_colon) {
            *last_colon = 0;
            hostp = auth;
            char *ps = last_colon + 1;
            if (!*ps) return -1;
            char *end = NULL;
            long v = strtol(ps, &end, 10);
            if (!end || *end || v < 1 || v > 65535) return -1;
            port = v;
        } else if (first_colon && first_colon != last_colon) {
            if (default_port <= 0) return -1;
            hostp = auth;
            port = default_port;
        } else {
            if (default_port <= 0) return -1;
            hostp = auth;
            port = default_port;
        }
    }
    if (!hostp || !*hostp) return -1;
    if (strlen(hostp) >= hostcap) return -1;
    for (const unsigned char *p = (const unsigned char *)hostp; *p; p++) {
        if (*p <= 0x20 || *p >= 0x7f || *p == '/' || *p == '?' || *p == '#') return -1;
    }
    if (port < 1 || port > 65535) return -1;
    snprintf(host, hostcap, "%s", hostp);
    *port_out = (uint16_t)port;
    return 0;
}

static int http_read_header(int fd, const uint8_t initial[2], uint8_t *buf, size_t maxlen,
                            size_t *out_len, size_t *hdr_end, uint64_t deadline) {
    memcpy(buf, initial, 2);
    size_t len = 2;
    for (;;) {
        void *m = memmem(buf, len, "\r\n\r\n", 4);
        if (m) {
            size_t pos = (size_t)((uint8_t *)m - buf);
            *out_len = len;
            *hdr_end = pos + 4;
            return 0;
        }
        if (len >= maxlen) return -3;
        uint64_t now = now_ms();
        if (now >= deadline) return -2;
        uint64_t remain = deadline - now;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, remain > 1000 ? 1000 : (int)remain);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) continue;
        ssize_t n = recv(fd, buf + len, maxlen - len, 0);
        if (n > 0) {
            len += (size_t)n;
        } else if (n == 0) {
            return -1;
        } else if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        } else {
            return -1;
        }
    }
}

static int hdr_value_eq(const char *v, size_t len, const char *want) {
    size_t wl = strlen(want);
    return len == wl && strncasecmp(v, want, wl) == 0;
}

static int append_bytes(char *buf, size_t cap, size_t *len, const void *src, size_t n) {
    if (!buf || !len) return -1;
    if (*len > cap || n > cap - *len) return -1;
    if (n > 0) memcpy(buf + *len, src, n);
    *len += n;
    return 0;
}

static void handle_http_client(socks_ctx *srv, int fd, const uint8_t initial[2],
                               const char *listener_key, int listener_port,
                               uint64_t started_ms) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", listener_port);
    uint8_t hbuf[PROXY_HTTP_MAX_HEADER + 1];
    size_t hlen = 0, hdr_end = 0;
    int rr = http_read_header(fd, initial, hbuf, PROXY_HTTP_MAX_HEADER, &hlen, &hdr_end,
                              started_ms + PROXY_HANDSHAKE_TIMEOUT_MS);
    if (rr == -3) {
        http_send_error(fd, 431, "Request Header Fields Too Large", NULL);
        log_failed(srv, port_str, "", -1, "-", 0, 431, started_ms, "header_too_large");
        return;
    }
    if (rr == -2) {
        http_send_error(fd, 408, "Request Timeout", NULL);
        log_failed(srv, port_str, "", -1, "-", 0, 408, started_ms, "handshake_timeout");
        return;
    }
    if (rr < 0) return;

    size_t header_end = hdr_end - 2;
    hbuf[header_end] = 0;
    char *headers_end = (char *)hbuf + header_end;
    size_t rest_len = hlen - hdr_end;
    uint8_t *rest = hbuf + hdr_end;

    char *line_end = memmem(hbuf, header_end, "\r\n", 2);
    if (!line_end) {
        http_send_error(fd, 400, "Bad Request", NULL);
        log_failed(srv, port_str, "", -1, "-", 0, 400, started_ms, "bad_request");
        return;
    }
    *line_end = 0;
    char *method = (char *)hbuf;
    char *sp1 = strchr(method, ' ');
    if (!sp1) {
        http_send_error(fd, 400, "Bad Request", NULL);
        log_failed(srv, port_str, "", -1, "-", 0, 400, started_ms, "bad_request");
        return;
    }
    *sp1 = 0;
    char *target = sp1 + 1;
    char *sp2 = strchr(target, ' ');
    if (!sp2) {
        http_send_error(fd, 400, "Bad Request", NULL);
        log_failed(srv, port_str, "", -1, "-", 0, 400, started_ms, "bad_request");
        return;
    }
    *sp2 = 0;
    char *version = sp2 + 1;
    size_t mlen = strlen(method), tlen = strlen(target), vlen = strlen(version);
    if (mlen == 0 || mlen > 15 || tlen == 0 || strncasecmp(version, "HTTP/", 5) != 0 ||
        vlen > 12 || strchr(version, ' ')) {
        http_send_error(fd, 400, "Bad Request", NULL);
        log_failed(srv, port_str, "", -1, "-", 0, 400, started_ms, "bad_request");
        return;
    }
    for (size_t i = 0; i < mlen; i++) {
        unsigned char c = (unsigned char)method[i];
        if (c <= 0x20 || c >= 0x7f) {
            http_send_error(fd, 400, "Bad Request", NULL);
            log_failed(srv, port_str, "", -1, "-", 0, 400, started_ms, "bad_method");
            return;
        }
    }
    if (tlen > HTTP_MAX_TARGET) {
        http_send_error(fd, 414, "URI Too Long", NULL);
        log_failed(srv, port_str, "", -1, "-", 0, 414, started_ms, "uri_too_long");
        return;
    }
    for (size_t i = 0; i < tlen; i++) {
        unsigned char c = (unsigned char)target[i];
        if (c < 0x20 || c == 0x7f) {
            http_send_error(fd, 400, "Bad Request", NULL);
            log_failed(srv, port_str, "", -1, "-", 0, 400, started_ms, "bad_target");
            return;
        }
    }

    char auth_value[1024] = {0};
    int has_auth = 0;
    char host_header[256] = {0};
    int has_host = 0;
    char *headers_start = line_end + 2;
    for (char *p = headers_start; p < headers_end;) {
        char *eol = memmem(p, (size_t)(headers_end - p), "\r\n", 2);
        if (!eol) break;
        size_t llen = (size_t)(eol - p);
        if (llen == 0) break;
        char *colon = memchr(p, ':', llen);
        if (!colon) {
            http_send_error(fd, 400, "Bad Request", NULL);
            log_failed(srv, port_str, "", -1, "-", 0, 400, started_ms, "bad_header");
            return;
        }
        char *nstart = p;
        char *nend = colon;
        while (nend > nstart && (nend[-1] == ' ' || nend[-1] == '\t')) nend--;
        char *vstart = colon + 1;
        char *vend = eol;
        while (vstart < vend && (*vstart == ' ' || *vstart == '\t')) vstart++;
        while (vend > vstart && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
        size_t nlen = (size_t)(nend - nstart);
        size_t vlen2 = (size_t)(vend - vstart);
        if (nlen == 0) {
            http_send_error(fd, 400, "Bad Request", NULL);
            log_failed(srv, port_str, "", -1, "-", 0, 400, started_ms, "bad_header");
            return;
        }
        if (hdr_value_eq(nstart, nlen, "Proxy-Authorization")) {
            size_t cp = vlen2 < sizeof(auth_value) - 1 ? vlen2 : sizeof(auth_value) - 1;
            memcpy(auth_value, vstart, cp);
            auth_value[cp] = 0;
            has_auth = 1;
        } else if (hdr_value_eq(nstart, nlen, "Host")) {
            size_t cp = vlen2 < sizeof(host_header) - 1 ? vlen2 : sizeof(host_header) - 1;
            memcpy(host_header, vstart, cp);
            host_header[cp] = 0;
            has_host = 1;
        }
        p = eol + 2;
    }

    char user_key[SOCKS5_STICKY_KEY_MAX] = {0};
    if (has_auth && auth_value[0]) parse_basic_auth(auth_value, user_key, sizeof(user_key));
    int has_creds = user_key[0] != 0;
    if (!credentials_ok(srv, user_key, has_creds)) {
        http_send_error(fd, 407, "Proxy Authentication Required",
                        "Proxy-Authenticate: Basic realm=\"warp-c\"\r\n");
        log_failed(srv, port_str, "", -1, "-", 0, 407, started_ms,
                   has_creds ? "auth_failed" : "auth_required");
        return;
    }
    const char *sticky = (listener_key && *listener_key) ? listener_key
                         : (user_key[0] ? user_key : NULL);

    int is_connect = strcasecmp(method, "CONNECT") == 0;
    char host[256] = {0};
    uint16_t port = 0;
    char path[HTTP_MAX_TARGET + 2] = {0};
    if (is_connect) {
        if (parse_host_port(target, 0, host, sizeof(host), &port) < 0) {
            http_send_error(fd, 400, "Bad Request", NULL);
            log_failed(srv, port_str, sticky, -1, "-", 0, 400, started_ms, "bad_connect_target");
            return;
        }
    } else if (strncasecmp(target, "http://", 7) == 0) {
        const char *p = target + 7;
        const char *ae = p;
        while (*ae && *ae != '/' && *ae != '?' && *ae != '#') ae++;
        if (ae == p) {
            http_send_error(fd, 400, "Bad Request", NULL);
            log_failed(srv, port_str, sticky, -1, "-", 0, 400, started_ms, "bad_target");
            return;
        }
        size_t alen = (size_t)(ae - p);
        if (alen >= 512) {
            http_send_error(fd, 400, "Bad Request", NULL);
            log_failed(srv, port_str, sticky, -1, "-", 0, 400, started_ms, "bad_target");
            return;
        }
        char authority[512];
        memcpy(authority, p, alen);
        authority[alen] = 0;
        if (parse_host_port(authority, 80, host, sizeof(host), &port) < 0) {
            http_send_error(fd, 400, "Bad Request", NULL);
            log_failed(srv, port_str, sticky, -1, "-", 0, 400, started_ms, "bad_target");
            return;
        }
        if (*ae == '/') {
            if (strlen(ae) >= sizeof(path)) {
                http_send_error(fd, 414, "URI Too Long", NULL);
                log_failed(srv, port_str, sticky, -1, "-", 0, 414, started_ms, "uri_too_long");
                return;
            }
            snprintf(path, sizeof(path), "%s", ae);
        } else if (*ae == '?') {
            int wn = snprintf(path, sizeof(path), "/%s", ae);
            if (wn < 0 || (size_t)wn >= sizeof(path)) {
                http_send_error(fd, 414, "URI Too Long", NULL);
                log_failed(srv, port_str, sticky, -1, "-", 0, 414, started_ms, "uri_too_long");
                return;
            }
        } else {
            snprintf(path, sizeof(path), "/");
        }
        char *hash = strchr(path, '#');
        if (hash) *hash = 0;
    } else if (strncasecmp(target, "https://", 8) == 0) {
        http_send_error(fd, 400, "Bad Request", NULL);
        log_failed(srv, port_str, sticky, -1, "-", 0, 400, started_ms, "https_requires_connect");
        return;
    } else if (target[0] == '/') {
        if (!has_host || !host_header[0] ||
            parse_host_port(host_header, 80, host, sizeof(host), &port) < 0) {
            http_send_error(fd, 400, "Bad Request", NULL);
            log_failed(srv, port_str, sticky, -1, "-", 0, 400, started_ms, "bad_host");
            return;
        }
        if (strlen(target) >= sizeof(path)) {
            http_send_error(fd, 414, "URI Too Long", NULL);
            log_failed(srv, port_str, sticky, -1, "-", 0, 414, started_ms, "uri_too_long");
            return;
        }
        snprintf(path, sizeof(path), "%s", target);
    } else {
        http_send_error(fd, 400, "Bad Request", NULL);
        log_failed(srv, port_str, sticky, -1, "-", 0, 400, started_ms, "bad_target");
        return;
    }

    char err[256] = {0};
    warp_exit *e = sticky ? warp_pool_acquire_sticky(srv->pool, sticky, 60000, err, sizeof(err))
                          : warp_pool_acquire(srv->pool, 60000, err, sizeof(err));
    if (!e) {
        http_send_error(fd, 502, "Bad Gateway", NULL);
        log_failed(srv, port_str, sticky, -1, host, port, 502, started_ms, "acquire_failed");
        return;
    }
    int exit_idx = warp_pool_exit_index(srv->pool, e);
    warp_tcp_conn *c = warp_exit_tcp_connect(e, host, port, PROXY_CONNECT_TIMEOUT_MS, err,
                                             sizeof(err));
    if (!c) {
        http_send_error(fd, 502, "Bad Gateway", NULL);
        log_failed(srv, port_str, sticky, exit_idx, host, port, 502, started_ms,
                   "connect_failed");
        warp_pool_release(srv->pool, e);
        return;
    }

    if (is_connect) {
        const char *ok = "HTTP/1.1 200 Connection Established\r\nProxy-Agent: warp-c\r\n\r\n";
        if (write_all(fd, ok, strlen(ok)) < 0) {
            log_failed(srv, port_str, sticky, exit_idx, host, port, 0, started_ms,
                       "client_write_failed");
            warp_exit_tcp_close(e, c);
            warp_pool_release(srv->pool, e);
            return;
        }
        relay_tunnel(srv, fd, listener_port, started_ms, sticky, e, c, host, port, NULL, 0);
        return;
    }

    size_t outcap = header_end + HTTP_MAX_TARGET + 512 + rest_len;
    char *out = malloc(outcap);
    if (!out) {
        http_send_error(fd, 502, "Bad Gateway", NULL);
        log_failed(srv, port_str, sticky, exit_idx, host, port, 502, started_ms, "oom");
        warp_exit_tcp_close(e, c);
        warp_pool_release(srv->pool, e);
        return;
    }
    size_t outlen = 0;
    int bad = 0;
    char rline[HTTP_MAX_TARGET + 128];
    int rn = snprintf(rline, sizeof(rline), "%s %s %s\r\n", method, path, version);
    if (rn < 0 || (size_t)rn >= sizeof(rline) ||
        append_bytes(out, outcap, &outlen, rline, (size_t)rn) < 0)
        bad = 1;
    for (char *p = headers_start; !bad && p < headers_end;) {
        char *eol = memmem(p, (size_t)(headers_end - p), "\r\n", 2);
        if (!eol) break;
        size_t llen = (size_t)(eol - p);
        if (llen == 0) break;
        char *colon = memchr(p, ':', llen);
        if (colon) {
            char *nstart = p;
            char *nend = colon;
            while (nend > nstart && (nend[-1] == ' ' || nend[-1] == '\t')) nend--;
            size_t nlen = (size_t)(nend - nstart);
            if (hdr_value_eq(nstart, nlen, "Proxy-Authorization") ||
                hdr_value_eq(nstart, nlen, "Proxy-Connection") ||
                hdr_value_eq(nstart, nlen, "Connection")) {
                p = eol + 2;
                continue;
            }
        }
        if (append_bytes(out, outcap, &outlen, p, llen) < 0 ||
            append_bytes(out, outcap, &outlen, "\r\n", 2) < 0) {
            bad = 1;
            break;
        }
        p = eol + 2;
    }
    if (!bad && !has_host) {
        char hostline[512];
        int need_bracket = strchr(host, ':') != NULL;
        int hn = snprintf(hostline, sizeof(hostline), "Host: %s%s%s%s%s\r\n",
                          need_bracket ? "[" : "", host, need_bracket ? "]" : "",
                          port != 80 ? ":" : "", port != 80 ? "" : "");
        if (port != 80) {
            hn = snprintf(hostline, sizeof(hostline), "Host: %s%s%s:%u\r\n",
                          need_bracket ? "[" : "", host, need_bracket ? "]" : "",
                          (unsigned)port);
        }
        if (hn < 0 || (size_t)hn >= sizeof(hostline) ||
            append_bytes(out, outcap, &outlen, hostline, (size_t)hn) < 0)
            bad = 1;
    }
    static const char tail[] = "Connection: close\r\n\r\n";
    if (!bad && append_bytes(out, outcap, &outlen, tail, sizeof(tail) - 1) < 0)
        bad = 1;
    if (!bad && rest_len > 0 &&
        append_bytes(out, outcap, &outlen, rest, rest_len) < 0)
        bad = 1;
    if (bad) {
        free(out);
        http_send_error(fd, 502, "Bad Gateway", NULL);
        log_failed(srv, port_str, sticky, exit_idx, host, port, 502, started_ms, "rebuild_failed");
        warp_exit_tcp_close(e, c);
        warp_pool_release(srv->pool, e);
        return;
    }
    relay_tunnel(srv, fd, listener_port, started_ms, sticky, e, c, host, port,
                 (const uint8_t *)out, outlen);
    free(out);
}

static void handle_client(socks_ctx *srv, int fd, const char *listener_key, int listener_port) {
    uint64_t started_ms = now_ms();
    uint8_t hdr[2];
    if (read_full(fd, hdr, sizeof(hdr), started_ms + PROXY_HANDSHAKE_TIMEOUT_MS) < 0) return;
    if (hdr[0] == 0x05) {
        handle_socks_client(srv, fd, hdr, listener_key, listener_port, started_ms);
    } else {
        handle_http_client(srv, fd, hdr, listener_key, listener_port, started_ms);
    }
}

static void *client_thread(void *arg) {
    client_arg *ca = arg;
    socks_ctx *srv = ca->srv;
    int fd = ca->fd;
    int listener_port = ca->listener_port;
    char sticky_key[SOCKS5_STICKY_KEY_MAX];
    snprintf(sticky_key, sizeof(sticky_key), "%s", ca->sticky_key);
    free(ca);
    handle_client(srv, fd, sticky_key, listener_port);
    close(fd);
    pthread_mutex_lock(&srv->mu);
    srv->clients--;
    pthread_cond_broadcast(&srv->cond);
    pthread_mutex_unlock(&srv->mu);
    return NULL;
}

static void spawn_client(socks_ctx *srv, int cfd, const char *sticky_key,
                         int listener_port) {
    pthread_mutex_lock(&srv->mu);
    if (srv->clients >= srv->max_clients) {
        pthread_mutex_unlock(&srv->mu);
        close(cfd);
        return;
    }
    srv->clients++;
    pthread_mutex_unlock(&srv->mu);
    client_arg *arg = malloc(sizeof(*arg));
    if (!arg) {
        pthread_mutex_lock(&srv->mu);
        srv->clients--;
        pthread_cond_broadcast(&srv->cond);
        pthread_mutex_unlock(&srv->mu);
        close(cfd);
        return;
    }
    arg->srv = srv;
    arg->fd = cfd;
    arg->listener_port = listener_port;
    snprintf(arg->sticky_key, sizeof(arg->sticky_key), "%s", sticky_key ? sticky_key : "");
    pthread_t th;
    if (pthread_create(&th, NULL, client_thread, arg) != 0) {
        pthread_mutex_lock(&srv->mu);
        srv->clients--;
        pthread_cond_broadcast(&srv->cond);
        pthread_mutex_unlock(&srv->mu);
        free(arg);
        close(cfd);
        return;
    }
    pthread_detach(th);
}

int socks5_run_multi_ex(warp_pool *pool, const socks5_listener *listeners, int listener_count,
                        const socks5_options *opts, volatile sig_atomic_t *stop, char *err,
                        size_t errlen) {
    if (err && errlen) err[0] = 0;
    if (!pool) {
        set_err(err, errlen, "no pool");
        return -1;
    }
    if (!listeners || listener_count <= 0) {
        set_err(err, errlen, "no listeners");
        return -1;
    }
    int *fds = malloc((size_t)listener_count * sizeof(*fds));
    if (!fds) {
        set_err(err, errlen, "out of memory");
        return -1;
    }
    for (int i = 0; i < listener_count; i++) fds[i] = -1;
    int failed = 0;
    for (int i = 0; i < listener_count; i++) {
        int port = listeners[i].port;
        if (port <= 0 || port > 65535) {
            set_err(err, errlen, "invalid port %d", port);
            failed = 1;
            break;
        }
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            set_err(err, errlen, "socket: %s", strerror(errno));
            failed = 1;
            break;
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
            failed = 1;
            break;
        }
        if (listen(fd, 128) < 0) {
            set_err(err, errlen, "listen 127.0.0.1:%d: %s", port, strerror(errno));
            close(fd);
            failed = 1;
            break;
        }
        fds[i] = fd;
    }
    if (failed) {
        for (int i = 0; i < listener_count; i++)
            if (fds[i] >= 0) close(fds[i]);
        free(fds);
        return -1;
    }

    socks_ctx srv;
    memset(&srv, 0, sizeof(srv));
    srv.pool = pool;
    srv.stop = stop;
    int max_clients = (opts && opts->max_clients > 0) ? opts->max_clients
                                                      : SOCKS5_DEFAULT_MAX_CLIENTS;
    srv.max_clients = max_clients;
    srv.require_auth = (opts && opts->require_auth) ? 1 : 0;
    if (opts && opts->allow_users && opts->allow_users[0]) {
        if (strlen(opts->allow_users) >= sizeof(srv.allow_users)) {
            set_err(err, errlen, "allow_users list too long");
            for (int i = 0; i < listener_count; i++) close(fds[i]);
            free(fds);
            return -1;
        }
        snprintf(srv.allow_users, sizeof(srv.allow_users), "%s", opts->allow_users);
        srv.require_auth = 1;
    }
    int idle_sec = (opts && opts->idle_timeout_sec > 0) ? opts->idle_timeout_sec
                                                        : PROXY_DEFAULT_IDLE_TIMEOUT_SEC;
    if (idle_sec > 86400 * 7) idle_sec = 86400 * 7;
    srv.idle_timeout_ms = idle_sec * 1000;
    pthread_mutex_init(&srv.mu, NULL);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&srv.cond, &ca);
    pthread_condattr_destroy(&ca);

    struct pollfd *pfds = calloc((size_t)listener_count, sizeof(*pfds));
    if (!pfds) {
        set_err(err, errlen, "out of memory");
        for (int i = 0; i < listener_count; i++) close(fds[i]);
        free(fds);
        pthread_cond_destroy(&srv.cond);
        pthread_mutex_destroy(&srv.mu);
        return -1;
    }

    int rc = 0;
    while (!*stop) {
        for (int i = 0; i < listener_count; i++) {
            pfds[i].fd = fds[i];
            pfds[i].events = POLLIN;
            pfds[i].revents = 0;
        }
        int pr = poll(pfds, (nfds_t)listener_count, 500);
        if (pr < 0) {
            if (errno == EINTR) continue;
            set_err(err, errlen, "poll: %s", strerror(errno));
            rc = -1;
            break;
        }
        if (pr == 0) continue;
        for (int i = 0; i < listener_count; i++) {
            if (!(pfds[i].revents & POLLIN)) continue;
            int cfd = accept4(fds[i], NULL, NULL, SOCK_CLOEXEC);
            if (cfd < 0) continue;
            spawn_client(&srv, cfd, listeners[i].sticky_key, listeners[i].port);
        }
    }
    for (int i = 0; i < listener_count; i++) close(fds[i]);
    free(pfds);
    free(fds);

    pthread_mutex_lock(&srv.mu);
    while (srv.clients > 0) {
        struct timespec ts;
        uint64_t when = now_ms() + 1000;
        ts.tv_sec = (time_t)(when / 1000);
        ts.tv_nsec = (long)(when % 1000) * 1000000L;
        pthread_cond_timedwait(&srv.cond, &srv.mu, &ts);
    }
    pthread_mutex_unlock(&srv.mu);
    pthread_cond_destroy(&srv.cond);
    pthread_mutex_destroy(&srv.mu);
    return rc;
}

int socks5_run_multi(warp_pool *pool, const socks5_listener *listeners, int listener_count,
                     int max_clients, volatile sig_atomic_t *stop, char *err, size_t errlen) {
    socks5_options opts;
    memset(&opts, 0, sizeof(opts));
    opts.max_clients = max_clients;
    opts.idle_timeout_sec = PROXY_DEFAULT_IDLE_TIMEOUT_SEC;
    return socks5_run_multi_ex(pool, listeners, listener_count, &opts, stop, err, errlen);
}

int socks5_run(warp_pool *pool, int port, volatile sig_atomic_t *stop, char *err,
               size_t errlen) {
    socks5_listener listener;
    memset(&listener, 0, sizeof(listener));
    listener.port = port;
    return socks5_run_multi(pool, &listener, 1, SOCKS5_DEFAULT_MAX_CLIENTS, stop, err,
                            errlen);
}
