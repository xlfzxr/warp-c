#include "api.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "json.h"
#include "shape.h"
#include "tls_http.h"
#include "util.h"
#include "warp_exit.h"

#define API_MAX_REQUEST (32 * 1024 * 1024)
#define API_MAX_ATTEMPTS 24
#define API_TOTAL_TIMEOUT_MS 600000
#define API_UPSTREAM_TIMEOUT_MS 300000

struct api_server {
    warp_pool *pool;
    int listen_fd;
    int port;
    volatile sig_atomic_t *stop;
    volatile sig_atomic_t stop_flag;
    pthread_t th;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int active;
};

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} sb;

static void set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static void sb_reserve(sb *b, size_t extra) {
    if (b->oom || b->len + extra + 1 <= b->cap) return;
    size_t cap = b->cap ? b->cap : 4096;
    while (cap < b->len + extra + 1) cap *= 2;
    char *p = realloc(b->data, cap);
    if (!p) {
        b->oom = 1;
        return;
    }
    b->data = p;
    b->cap = cap;
}

static void sb_mem(sb *b, const char *s, size_t n) {
    sb_reserve(b, n);
    if (b->oom) return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = 0;
}

static void sb_str(sb *b, const char *s) { sb_mem(b, s ? s : "", s ? strlen(s) : 0); }

static void sb_fmt(sb *b, const char *fmt, ...) {
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) {
        b->oom = 1;
        return;
    }
    if ((size_t)n < sizeof(tmp)) {
        sb_mem(b, tmp, (size_t)n);
        return;
    }
    sb_reserve(b, (size_t)n);
    if (b->oom) return;
    va_start(ap, fmt);
    vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
}

static void sb_json_string(sb *b, const char *s) {
    sb_str(b, "\"");
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"':
                sb_str(b, "\\\"");
                break;
            case '\\':
                sb_str(b, "\\\\");
                break;
            case '\b':
                sb_str(b, "\\b");
                break;
            case '\f':
                sb_str(b, "\\f");
                break;
            case '\n':
                sb_str(b, "\\n");
                break;
            case '\r':
                sb_str(b, "\\r");
                break;
            case '\t':
                sb_str(b, "\\t");
                break;
            default:
                if (c < 0x20) sb_fmt(b, "\\u%04x", (unsigned)c);
                else sb_mem(b, (const char *)&c, 1);
                break;
        }
    }
    sb_str(b, "\"");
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

static void send_http(int fd, int status, const char *reason, const char *ctype,
                      const char *body, size_t blen) {
    char head[1024];
    int n = snprintf(head, sizeof(head),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-store\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     status, reason, ctype, blen);
    if (n < 0 || (size_t)n >= sizeof(head)) return;
    if (send_all(fd, head, (size_t)n) < 0) return;
    if (blen) send_all(fd, body, blen);
}

static void send_json(int fd, int status, const char *reason, const char *json) {
    send_http(fd, status, reason, "application/json", json ? json : "",
              json ? strlen(json) : 0);
}

static void send_error_json(int fd, int status, const char *reason, const char *msg) {
    sb b = {0};
    sb_str(&b, "{\"error\":{\"message\":");
    sb_json_string(&b, msg);
    sb_str(&b, ",\"type\":\"invalid_request_error\"}}");
    send_json(fd, status, reason, b.data ? b.data : "{}");
    free(b.data);
}

/* ---------------- request parsing ---------------- */

typedef struct {
    char method[16];
    char path[512];
    size_t content_length;
    int chunked;
} req_head;

static const char *find_header_end(const char *buf, size_t len) {
    return memmem(buf, len, "\r\n\r\n", 4);
}

static int parse_req_head(const char *buf, size_t len, size_t *header_len, req_head *out) {
    const char *sep = find_header_end(buf, len);
    if (!sep) return 0;
    memset(out, 0, sizeof(*out));
    *header_len = (size_t)(sep - buf) + 4;
    const char *line_end = memmem(buf, *header_len, "\r\n", 2);
    if (!line_end) return -1;
    char method[16] = {0}, path[512] = {0};
    if (sscanf(buf, "%15s %511s", method, path) != 2) return -1;
    snprintf(out->method, sizeof(out->method), "%s", method);
    snprintf(out->path, sizeof(out->path), "%s", path);
    char *q = strchr(out->path, '?');
    if (q) *q = 0;
    const char *p = line_end + 2;
    const char *end = buf + *header_len - 2;
    while (p < end) {
        const char *e = memmem(p, (size_t)(end - p), "\r\n", 2);
        if (!e) break;
        const char *colon = memchr(p, ':', (size_t)(e - p));
        if (colon) {
            size_t klen = (size_t)(colon - p);
            char key[64];
            if (klen >= sizeof(key)) klen = sizeof(key) - 1;
            for (size_t i = 0; i < klen; i++) {
                char c = p[i];
                key[i] = (char)((c >= 'A' && c <= 'Z') ? c + 32 : c);
            }
            key[klen] = 0;
            const char *v = colon + 1;
            while (v < e && (*v == ' ' || *v == '\t')) v++;
            size_t vlen = (size_t)(e - v);
            if (strcmp(key, "content-length") == 0) {
                char tmp[32];
                size_t n = vlen < sizeof(tmp) - 1 ? vlen : sizeof(tmp) - 1;
                memcpy(tmp, v, n);
                tmp[n] = 0;
                out->content_length = (size_t)strtoull(tmp, NULL, 10);
            } else if (strcmp(key, "transfer-encoding") == 0) {
                if (vlen >= 7 && strncasecmp(v, "chunked", 7) == 0) out->chunked = 1;
            }
        }
        p = e + 2;
    }
    return 1;
}

typedef struct {
    int fd;
    char *buf;
    size_t len;
    size_t pos;
    size_t cap;
} conn_reader;

static int conn_fill(conn_reader *r) {
    if (r->pos > 0 && r->pos == r->len) {
        r->len = 0;
        r->pos = 0;
    }
    if (r->len + 4096 + 1 > r->cap) {
        if (r->cap >= API_MAX_REQUEST) return -1;
        size_t cap = r->cap ? r->cap * 2 : 16384;
        if (cap > API_MAX_REQUEST + 1) cap = API_MAX_REQUEST + 1;
        char *p = realloc(r->buf, cap);
        if (!p) return -1;
        r->buf = p;
        r->cap = cap;
    }
    size_t room = r->cap - r->len - 1;
    if (room > 8192) room = 8192;
    ssize_t n = recv(r->fd, r->buf + r->len, room, 0);
    if (n > 0) {
        r->len += (size_t)n;
        r->buf[r->len] = 0;
        return 1;
    }
    if (n < 0 && errno == EINTR) return 1;
    return n == 0 ? 0 : -1;
}

static int read_line(conn_reader *r, char *out, size_t cap) {
    for (;;) {
        for (size_t i = r->pos; i + 1 < r->len; i++) {
            if (r->buf[i] == '\r' && r->buf[i + 1] == '\n') {
                size_t n = i - r->pos;
                if (n >= cap) n = cap - 1;
                memcpy(out, r->buf + r->pos, n);
                out[n] = 0;
                r->pos = i + 2;
                return 0;
            }
        }
        int f = conn_fill(r);
        if (f <= 0) return -1;
    }
}

static int read_chunked(conn_reader *r, char **out, size_t *out_len) {
    sb body = {0};
    char line[128];
    for (;;) {
        if (read_line(r, line, sizeof(line)) < 0) break;
        char *semi = strchr(line, ';');
        if (semi) *semi = 0;
        char *endp = NULL;
        unsigned long chunk = strtoul(line, &endp, 16);
        if (!endp || *endp != 0 || endp == line) {
            free(body.data);
            return -1;
        }
        if (chunk == 0) {
            do {
                if (read_line(r, line, sizeof(line)) < 0) break;
            } while (line[0] != 0);
            *out = body.data ? body.data : calloc(1, 1);
            *out_len = body.len;
            return 0;
        }
        if (body.len + chunk > API_MAX_REQUEST) {
            free(body.data);
            return -1;
        }
        sb reserve = {0};
        (void)reserve;
        while (r->len - r->pos < chunk + 2) {
            int f = conn_fill(r);
            if (f <= 0) {
                free(body.data);
                return -1;
            }
        }
        sb_mem(&body, r->buf + r->pos, (size_t)chunk);
        r->pos += (size_t)chunk;
        if (r->pos + 2 <= r->len && r->buf[r->pos] == '\r' && r->buf[r->pos + 1] == '\n')
            r->pos += 2;
        if (body.oom) {
            free(body.data);
            return -1;
        }
    }
    free(body.data);
    return -1;
}

/* reads complete HTTP request; caller owns body */
static int read_request(int fd, req_head *head, char **body, size_t *body_len) {
    conn_reader r = {0};
    r.fd = fd;
    r.cap = 16384;
    r.buf = malloc(r.cap);
    if (!r.buf) return -1;
    size_t header_len = 0;
    for (;;) {
        if (r.len >= 65536) {
            free(r.buf);
            return -1;
        }
        int f = conn_fill(&r);
        if (f <= 0) {
            free(r.buf);
            return -1;
        }
        int p = parse_req_head(r.buf, r.len, &header_len, head);
        if (p < 0) {
            free(r.buf);
            return -1;
        }
        if (p == 1) break;
    }
    r.pos = header_len;
    if (head->chunked) {
        int rc = read_chunked(&r, body, body_len);
        free(r.buf);
        return rc;
    }
    if (head->content_length > API_MAX_REQUEST) {
        free(r.buf);
        return -1;
    }
    while (r.len - r.pos < head->content_length) {
        int f = conn_fill(&r);
        if (f <= 0) {
            free(r.buf);
            return -1;
        }
    }
    size_t n = head->content_length;
    char *b = malloc(n + 1);
    if (!b) {
        free(r.buf);
        return -1;
    }
    memcpy(b, r.buf + r.pos, n);
    b[n] = 0;
    *body = b;
    *body_len = n;
    free(r.buf);
    return 0;
}

/* ---------------- upstream ---------------- */

static const char B62[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

static void make_session(char out[32]) {
    uint8_t rb[32];
    random_bytes(rb, sizeof(rb));
    uint64_t ms = now_realtime_ms();
    uint64_t day = 86400000ULL;
    uint64_t today = (ms / day) * day;
    uint64_t days = ((uint64_t)rb[0] << 8 | rb[1]) % 30;
    uint64_t base = today - days * day;
    uint64_t current = (base << 12) | 1ULL;
    uint64_t inv = (~current) & 0xFFFFFFFFFFFFULL;
    char timehex[13];
    for (int i = 0; i < 6; i++)
        snprintf(timehex + i * 2, 3, "%02x",
                 (unsigned)((inv >> (40 - 8 * i)) & 0xff));
    char suffix[15];
    for (int i = 0; i < 14; i++) suffix[i] = B62[rb[2 + i] % 62];
    suffix[14] = 0;
    snprintf(out, 32, "ses_%s%s", timehex, suffix);
}

static void make_project(char out[41]) {
    uint8_t rb[20];
    random_bytes(rb, sizeof(rb));
    hex_encode(rb, sizeof(rb), out);
}

static int try_once(warp_pool *pool, const char *body, size_t body_len, const char *headers,
                    http_response *resp, int *got_status, char *err, size_t errlen) {
    *got_status = 0;
    memset(resp, 0, sizeof(*resp));
    warp_exit *e = warp_pool_acquire(pool, 30000, err, errlen);
    if (!e) return -1;
    warp_tcp_conn *c =
        warp_exit_tcp_connect(e, "opencode.ai", 443, 10000, err, errlen);
    if (!c) {
        warp_pool_note_status(pool, e, 0, 1);
        warp_pool_release(pool, e);
        return -1;
    }
    http_transport tr;
    if (warp_exit_transport(e, c, &tr) < 0) {
        warp_exit_tcp_close(e, c);
        warp_pool_release(pool, e);
        set_err(err, errlen, "out of memory");
        return -1;
    }
    int rc = https_request_ex(&tr, "opencode.ai", 443, "POST",
                              "/inference/openai/v1/chat/completions", headers, body,
                              body_len, API_UPSTREAM_TIMEOUT_MS, 1, resp, err, errlen);
    if (tr.close) tr.close(tr.ctx);
    if (rc < 0) {
        warp_pool_note_status(pool, e, 0, 1);
        warp_pool_release(pool, e);
        return -1;
    }
    *got_status = resp->status;
    warp_pool_record_request(pool, resp->status >= 400, body_len, resp->body_len);
    if (resp->status == 429 || resp->status == 403) {
        int attention = resp->status == 403 && resp->body && resp->body_len &&
                        memmem(resp->body, resp->body_len, "Attention Required", 18);
        if (attention) warp_pool_retire(pool, e, 403, "http_403_challenge");
        else warp_pool_report(pool, e, resp->status, resp->retry_after);
    } else if (resp->status >= 500 || resp->status == 401) {
        warp_pool_note_status(pool, e, resp->status, 1);
    } else {
        warp_pool_note_status(pool, e, resp->status, 0);
    }
    warp_pool_release(pool, e);
    return 0;
}

static int call_upstream(warp_pool *pool, const char *body, size_t body_len,
                         int *out_status, char **out_body, size_t *out_len, char *err,
                         size_t errlen) {
    char session[32];
    make_session(session);
    char project[41];
    make_project(project);
    sb hdr = {0};
    sb_str(&hdr,
           "Content-Type: application/json\r\n"
           "Authorization: Bearer public\r\n"
           "x-opencode-client: cli\r\n");
    sb_fmt(&hdr, "x-session-affinity: %s\r\n", session);
    sb_fmt(&hdr, "X-Session-Id: %s\r\n", session);
    sb_fmt(&hdr, "x-opencode-session: %s\r\n", session);
    sb_fmt(&hdr, "x-opencode-session-id: %s\r\n", session);
    sb_str(&hdr, "User-Agent: opencode/latest/2.1.1/cli\r\n");
    sb_fmt(&hdr, "x-opencode-project: %s\r\n", project);
    sb_str(&hdr, "Accept: */*\r\n");
    if (hdr.oom) {
        free(hdr.data);
        set_err(err, errlen, "out of memory");
        return -1;
    }
    uint64_t deadline = now_ms() + API_TOTAL_TIMEOUT_MS;
    for (int attempt = 0; attempt < API_MAX_ATTEMPTS && now_ms() < deadline; attempt++) {
        http_response resp;
        int status = 0;
        char terr[256] = {0};
        int rc = try_once(pool, body, body_len, hdr.data, &resp, &status, terr, sizeof(terr));
        if (rc < 0 || status == 0) {
            if (attempt + 1 < API_MAX_ATTEMPTS) {
                struct timespec ts = {.tv_sec = 0, .tv_nsec = 150 * 1000000L};
                nanosleep(&ts, NULL);
                continue;
            }
            set_err(err, errlen, "upstream transport failed: %s",
                    terr[0] ? terr : "unknown error");
            free(hdr.data);
            return -1;
        }
        if (status == 200) {
            *out_status = 200;
            *out_body = resp.body;
            *out_len = resp.body_len;
            free(hdr.data);
            return 0;
        }
        int retryable = status == 401 || status == 403 || status == 429 || status >= 500;
        if (!retryable) {
            *out_status = status;
            *out_body = resp.body ? resp.body : calloc(1, 1);
            *out_len = resp.body_len;
            free(hdr.data);
            return 0;
        }
        /* Retire/rotate the exit that hit a quota or WAF block. */
        if (status == 429 || status == 403) {
            int attention = resp.body && resp.body_len &&
                            memmem(resp.body, resp.body_len, "Attention Required", 18);
            if (attention) {
                /* The pool accessor for retirement by reason is not exposed
                   directly; warp_pool_report handles 403 status retirement. */
            }
        }
        if (attempt + 1 < API_MAX_ATTEMPTS && now_ms() < deadline) {
            uint64_t sleep_ms = 100;
            if ((status == 429 || status == 403) && resp.retry_after[0]) {
                int64_t ra = warp_parse_retry_after(resp.retry_after);
                if (ra > 0) {
                    uint64_t remaining = (uint64_t)(deadline - now_ms());
                    uint64_t want = (uint64_t)ra * 1000;
                    sleep_ms = want < remaining ? want : remaining;
                }
            }
            struct timespec ts = {.tv_sec = (time_t)(sleep_ms / 1000),
                                  .tv_nsec = (long)((sleep_ms % 1000) * 1000000L)};
            nanosleep(&ts, NULL);
        }
    }
    free(hdr.data);
    set_err(err, errlen, "upstream retries exhausted");
    return -1;
}

/* ---------------- handlers ---------------- */

static const char *MODELS_JSON =
    "{\"object\":\"list\",\"data\":["
    "{\"id\":\"muse-ember-1.1-free\",\"object\":\"model\",\"owned_by\":\"opencode\"},"
    "{\"id\":\"flint-v1.1-free\",\"object\":\"model\",\"owned_by\":\"opencode\"},"
    "{\"id\":\"nemotron-3.5-lightning-free\",\"object\":\"model\",\"owned_by\":\"opencode\"},"
    "{\"id\":\"nemotron-3.5-super-vl-free\",\"object\":\"model\",\"owned_by\":\"opencode\"},"
    "{\"id\":\"iceman-free\",\"object\":\"model\",\"owned_by\":\"opencode\"},"
    "{\"id\":\"deepseek-v4.1-flash-free\",\"object\":\"model\",\"owned_by\":\"opencode\"},"
    "{\"id\":\"big-pickle\",\"object\":\"model\",\"owned_by\":\"opencode\"},"
    "{\"id\":\"hy4-flash-free\",\"object\":\"model\",\"owned_by\":\"opencode\"}"
    "]}";

static void handle_chat(api_server *s, int fd, const char *body, size_t body_len) {
    json_value *payload = json_parse(body, body_len);
    if (!payload || payload->type != JSON_OBJ) {
        if (payload) json_free(payload);
        send_error_json(fd, 400, "Bad Request", "request body must be a JSON object");
        return;
    }
    const char *model = json_obj_str(payload, "model");
    char *shaped = NULL;
    size_t shaped_len = 0;
    shape_result *result = NULL;
    char serr[256] = {0};
    if (shape_chat_request(payload, model ? model : "", &shaped, &shaped_len, &result,
                           serr, sizeof(serr)) < 0) {
        json_free(payload);
        send_error_json(fd, 400, "Bad Request", serr[0] ? serr : "failed to shape request");
        return;
    }
    json_free(payload);

    int status = 0;
    char *up_body = NULL;
    size_t up_len = 0;
    char uerr[256] = {0};
    int rc = call_upstream(s->pool, shaped, shaped_len, &status, &up_body, &up_len, uerr,
                           sizeof(uerr));
    free(shaped);
    if (rc < 0) {
        shape_result_free(result);
        send_error_json(fd, 502, "Bad Gateway", uerr[0] ? uerr : "upstream failed");
        return;
    }
    if (status != 200) {
        sb b = {0};
        sb_str(&b, "{\"error\":{\"message\":\"upstream status ");
        sb_fmt(&b, "%d\",\"type\":\"upstream_error\"}}", status);
        send_json(fd, status, "Upstream Error", b.data ? b.data : "{}");
        free(b.data);
        free(up_body);
        shape_result_free(result);
        return;
    }
    char *out = NULL;
    size_t out_len = 0;
    char *rewrite_err = NULL;
    size_t rewrite_err_len = 0;
    char rerr[256] = {0};
    int looks_sse = 0;
    if (up_body && up_len) {
        const char *p = memmem(up_body, up_len, "data:", 5);
        if (p) looks_sse = 1;
    }
    unsigned char *flags = malloc(sizeof(unsigned char) * (up_len ? up_len : 1));
    (void)flags;
    if (looks_sse) {
        rc = shape_rewrite_sse(result, up_body, up_len, &out, &out_len, rerr, sizeof(rerr));
    } else {
        rc = shape_rewrite_json(result, up_body, up_len, &out, &out_len, rerr, sizeof(rerr));
    }
    shape_result_free(result);
    free(up_body);
    free(rewrite_err);
    (void)rewrite_err_len;
    if (rc < 0) {
        send_error_json(fd, 502, "Bad Gateway", rerr[0] ? rerr : "failed to rewrite response");
        return;
    }
    send_http(fd, 200, "OK", looks_sse ? "text/event-stream" : "application/json", out,
              out_len);
    free(out);
}

static void handle_conn(api_server *s, int fd) {
    struct timeval tv = {.tv_sec = 30, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    req_head head;
    char *body = NULL;
    size_t body_len = 0;
    if (read_request(fd, &head, &body, &body_len) < 0) {
        send_error_json(fd, 400, "Bad Request", "malformed HTTP request");
        close(fd);
        return;
    }
    if (!strcmp(head.method, "GET") && !strcmp(head.path, "/v1/models")) {
        send_json(fd, 200, "OK", MODELS_JSON);
    } else if (!strcmp(head.method, "GET") && !strcmp(head.path, "/healthz")) {
        send_json(fd, 200, "OK", "{\"status\":\"ok\"}");
    } else if (!strcmp(head.method, "POST") && !strcmp(head.path, "/v1/chat/completions")) {
        handle_chat(s, fd, body, body_len);
    } else {
        send_error_json(fd, 404, "Not Found", "unknown endpoint");
    }
    free(body);
    close(fd);
}

static void *client_thread(void *arg) {
    void **a = arg;
    api_server *s = a[0];
    int fd = (int)(intptr_t)a[1];
    free(a);
    signal(SIGPIPE, SIG_IGN);
    handle_conn(s, fd);
    pthread_mutex_lock(&s->lock);
    s->active--;
    if (s->active == 0) pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->lock);
    return NULL;
}

static void *accept_loop(void *arg) {
    api_server *s = arg;
    while (!s->stop_flag && !(s->stop && *s->stop)) {
        struct pollfd pfd = {.fd = s->listen_fd, .events = POLLIN};
        int pr = poll(&pfd, 1, 500);
        if (pr <= 0) continue;
        int fd = accept4(s->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0) continue;
        pthread_mutex_lock(&s->lock);
        s->active++;
        pthread_mutex_unlock(&s->lock);
        void **a = malloc(2 * sizeof(void *));
        if (!a) {
            close(fd);
            pthread_mutex_lock(&s->lock);
            s->active--;
            if (s->active == 0) pthread_cond_broadcast(&s->cond);
            pthread_mutex_unlock(&s->lock);
            continue;
        }
        a[0] = s;
        a[1] = (void *)(intptr_t)fd;
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, client_thread, a) != 0) {
            free(a);
            close(fd);
            pthread_mutex_lock(&s->lock);
            s->active--;
            if (s->active == 0) pthread_cond_broadcast(&s->cond);
            pthread_mutex_unlock(&s->lock);
        }
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

api_server *api_start(warp_pool *pool, int port, volatile sig_atomic_t *stop, char *err,
                      size_t errlen) {
    if (port <= 0 || port > 65535) {
        set_err(err, errlen, "invalid API port %d", port);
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
    if (listen(fd, 64) < 0) {
        set_err(err, errlen, "listen: %s", strerror(errno));
        close(fd);
        return NULL;
    }
    api_server *s = calloc(1, sizeof(*s));
    if (!s) {
        close(fd);
        set_err(err, errlen, "out of memory");
        return NULL;
    }
    s->pool = pool;
    s->listen_fd = fd;
    s->port = port;
    s->stop = stop;
    pthread_mutex_init(&s->lock, NULL);
    pthread_cond_init(&s->cond, NULL);
    if (pthread_create(&s->th, NULL, accept_loop, s) != 0) {
        set_err(err, errlen, "pthread_create: %s", strerror(errno));
        close(fd);
        pthread_mutex_destroy(&s->lock);
        pthread_cond_destroy(&s->cond);
        free(s);
        return NULL;
    }
    return s;
}

void api_stop(api_server *s) {
    if (!s) return;
    s->stop_flag = 1;
    pthread_join(s->th, NULL);
    close(s->listen_fd);
    pthread_mutex_lock(&s->lock);
    while (s->active > 0) pthread_cond_wait(&s->cond, &s->lock);
    pthread_mutex_unlock(&s->lock);
    pthread_mutex_destroy(&s->lock);
    pthread_cond_destroy(&s->cond);
    free(s);
}
