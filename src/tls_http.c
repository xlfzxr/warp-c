#include "tls_http.h"
#include "resolve.h"
#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static void set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static const char *ssl_err_string(char *buf, size_t len) {
    unsigned long e = ERR_get_error();
    if (e == 0) return "unknown TLS error";
    ERR_error_string_n(e, buf, len);
    return buf;
}

typedef struct {
    const http_transport *tr;
    int64_t deadline_ms;
} tls_io;

static int tls_remaining_ms(tls_io *io) {
    if (io->deadline_ms <= 0) return 30000;
    int64_t rem = io->deadline_ms - (int64_t)now_ms();
    if (rem <= 0) return -1;
    if (rem > 60000) rem = 60000;
    return (int)rem;
}

static int bio_write_cb(BIO *bio, const char *data, int len) {
    tls_io *io = BIO_get_data(bio);
    if (!io || len <= 0) return 0;
    int t = tls_remaining_ms(io);
    if (t <= 0) return 0;
    ssize_t n = io->tr->write(io->tr->ctx, data, (size_t)len, t);
    if (n <= 0) return 0;
    return (int)n;
}

static int bio_read_cb(BIO *bio, char *data, int len) {
    tls_io *io = BIO_get_data(bio);
    if (!io || len <= 0) return -1;
    int t = tls_remaining_ms(io);
    if (t <= 0) return -1;
    ssize_t n = io->tr->read(io->tr->ctx, data, (size_t)len, t);
    if (n <= 0) return (n == 0) ? 0 : -1;
    return (int)n;
}

static long bio_ctrl_cb(BIO *bio, int cmd, long num, void *ptr) {
    (void)bio;
    (void)num;
    (void)ptr;
    if (cmd == BIO_CTRL_FLUSH) return 1;
    return 0;
}

static BIO_METHOD *get_bio_method(void) {
    static BIO_METHOD *method;
    if (!method) {
        method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "warp_transport");
        if (method) {
            BIO_meth_set_write(method, bio_write_cb);
            BIO_meth_set_read(method, bio_read_cb);
            BIO_meth_set_ctrl(method, bio_ctrl_cb);
        }
    }
    return method;
}

static SSL_CTX *make_ssl_ctx(int golden, char *err, size_t errlen) {
    SSL_CTX *ctx = SSL_CTX_new(golden ? TLS_method() : TLS_client_method());
    if (!ctx) {
        char b[128];
        set_err(err, errlen, "TLS context: %s", ssl_err_string(b, sizeof(b)));
        return NULL;
    }
    if (golden) {
        static const char ciphers[] =
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:"
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:"
            "ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:"
            "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";
        static const uint16_t groups[] = {SSL_GROUP_X25519, SSL_GROUP_SECP256R1,
                                          SSL_GROUP_SECP384R1};
        static const uint16_t sigalgs[] = {
            SSL_SIGN_ECDSA_SECP256R1_SHA256, SSL_SIGN_RSA_PSS_RSAE_SHA256,
            SSL_SIGN_RSA_PKCS1_SHA256,       SSL_SIGN_ECDSA_SECP384R1_SHA384,
            SSL_SIGN_RSA_PSS_RSAE_SHA384,    SSL_SIGN_RSA_PKCS1_SHA384,
            SSL_SIGN_RSA_PSS_RSAE_SHA512,    SSL_SIGN_RSA_PKCS1_SHA512,
            SSL_SIGN_RSA_PKCS1_SHA1};
        static const uint8_t alpn[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
        static const uint16_t ext_order[] = {0,  23, 65281, 10, 11, 35, 16,
                                             5,  13, 18,    51, 45, 43, 21};
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_preserve_tls13_cipher_list(ctx, 1);
        SSL_CTX_set_cipher_list(ctx, ciphers);
        SSL_CTX_set1_group_ids(ctx, groups, sizeof(groups) / sizeof(groups[0]));
        SSL_CTX_set_verify_algorithm_prefs(ctx, sigalgs,
                                           sizeof(sigalgs) / sizeof(sigalgs[0]));
        SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn));
        SSL_CTX_enable_ocsp_stapling(ctx);
        SSL_CTX_enable_signed_cert_timestamps(ctx);
        SSL_CTX_set_grease_enabled(ctx, 0);
        SSL_CTX_set_permute_extensions(ctx, 0);
        SSL_CTX_set_extension_order(ctx, ext_order,
                                    (int)(sizeof(ext_order) / sizeof(ext_order[0])));
    }
    const char *ca = getenv("SSL_CERT_FILE");
    if (!ca || !*ca) ca = "/data/data/com.termux/files/usr/etc/tls/cert.pem";
    if (SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) {
        ERR_clear_error();
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            char b[128];
            set_err(err, errlen, "load CA bundle: %s", ssl_err_string(b, sizeof(b)));
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    return ctx;
}

static int host_is_ip_literal(const char *host) {
    struct in6_addr a6;
    struct in_addr a4;
    return inet_pton(AF_INET6, host, &a6) == 1 || inet_pton(AF_INET, host, &a4) == 1;
}

static SSL *tls_connect(const http_transport *tr, const char *host, int timeout_ms,
                        int golden, tls_io *io, SSL_CTX **ctx_out, char *err,
                        size_t errlen) {
    SSL_CTX *ctx = make_ssl_ctx(golden, err, errlen);
    if (!ctx) return NULL;
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        set_err(err, errlen, "SSL_new failed");
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (golden) {
        /* Match the Bun ClientHello key_share profile: one classical
         * keyshare (X25519), no ECH GREASE extension. */
        SSL_set_enable_ech_grease(ssl, 0);
        SSL_use_second_keyshare(ssl, 0);
    }
    io->tr = tr;
    io->deadline_ms = (int64_t)(now_ms() + (uint64_t)timeout_ms);

    BIO_METHOD *method = get_bio_method();
    if (!method) {
        set_err(err, errlen, "BIO method unavailable");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return NULL;
    }
    BIO *rbio = BIO_new(method);
    BIO *wbio = BIO_new(method);
    if (!rbio || !wbio) {
        set_err(err, errlen, "BIO_new failed");
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return NULL;
    }
    BIO_set_data(rbio, io);
    BIO_set_data(wbio, io);
    BIO_set_init(rbio, 1);
    BIO_set_init(wbio, 1);
    SSL_set_bio(ssl, rbio, wbio);
    if (!host_is_ip_literal(host)) {
        SSL_set_tlsext_host_name(ssl, host);
        SSL_set1_host(ssl, host);
    } else {
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        if (param) X509_VERIFY_PARAM_set1_ip_asc(param, host);
    }
    int r = SSL_connect(ssl);
    if (r != 1) {
        int se = SSL_get_error(ssl, r);
        char b[160];
        long vr = SSL_get_verify_result(ssl);
        /* X509_V_ERR_INVALID_CALL is BoringSSL's sentinel for "verification
         * never completed" (handshake failed before the cert check ran), not
         * a certificate rejection. Report it as a handshake failure with the
         * real ssl_error instead of masking it. */
        if (vr != X509_V_OK && vr != X509_V_ERR_INVALID_CALL) {
            set_err(err, errlen, "TLS verify failed: %s (ssl_error=%d, %s)",
                    X509_verify_cert_error_string(vr), se, ssl_err_string(b, sizeof(b)));
        } else {
            set_err(err, errlen, "TLS handshake failed (ssl_error=%d, %s)", se,
                    ssl_err_string(b, sizeof(b)));
        }
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return NULL;
    }
    *ctx_out = ctx;
    return ssl;
}

static ssize_t ssl_write_all(SSL *ssl, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = SSL_write(ssl, data + off, (int)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return (ssize_t)off;
}

static int ssl_read_some(SSL *ssl, char *buf, size_t cap, size_t *out_len) {
    int n = SSL_read(ssl, buf, (int)cap);
    if (n > 0) {
        *out_len = (size_t)n;
        return 1;
    }
    int se = SSL_get_error(ssl, n);
    if (se == SSL_ERROR_ZERO_RETURN) return 0;
    if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) return 1;
    return -1;
}

/* Decode a chunked HTTP body. Returns 0 on success, 1 if incomplete, -1 invalid. */
static int decode_chunked(const char *in, size_t len, char **out, size_t *out_len,
                          int *complete) {
    *complete = 0;
    *out = NULL;
    *out_len = 0;
    size_t cap = len + 1, used = 0;
    char *buf = malloc(cap);
    if (!buf) return -1;
    size_t pos = 0;
    for (;;) {
        size_t line_end = pos;
        while (line_end + 1 < len && !(in[line_end] == '\r' && in[line_end + 1] == '\n'))
            line_end++;
        if (line_end + 1 >= len) {
            free(buf);
            return 1;
        }
        char hexbuf[32];
        size_t n = line_end - pos;
        if (n >= sizeof(hexbuf)) {
            free(buf);
            return -1;
        }
        memcpy(hexbuf, in + pos, n);
        hexbuf[n] = 0;
        char *semi = strchr(hexbuf, ';');
        if (semi) *semi = 0;
        char *endp = NULL;
        unsigned long chunk = strtoul(hexbuf, &endp, 16);
        if (!endp || *endp != 0 || endp == hexbuf) {
            free(buf);
            return -1;
        }
        pos = line_end + 2;
        if (chunk == 0) {
            *complete = 1;
            break;
        }
        if (pos + chunk + 2 > len) {
            free(buf);
            return 1;
        }
        if (used + chunk + 1 > cap) {
            cap = used + chunk + 1;
            char *nb = realloc(buf, cap);
            if (!nb) {
                free(buf);
                return -1;
            }
            buf = nb;
        }
        memcpy(buf + used, in + pos, chunk);
        used += chunk;
        if (in[pos + chunk] == '\r' && in[pos + chunk + 1] == '\n') pos += chunk + 2;
        else pos += chunk;
    }
    buf[used] = 0;
    *out = buf;
    *out_len = used;
    return 0;
}

typedef struct {
    int status;
    size_t header_len;
    long content_length;
    int chunked;
    char retry_after[64];
} http_head;

/* Parse status line and headers. Returns 1 when complete, 0 if headers incomplete, -1 bad. */
static int parse_head(const char *raw, size_t rawlen, http_head *head, char *err, size_t errlen) {
    memset(head, 0, sizeof(*head));
    head->content_length = -1;
    const char *sep = memmem(raw, rawlen, "\r\n\r\n", 4);
    if (!sep) return 0;
    head->header_len = (size_t)(sep - raw) + 4;
    const char *line_end = memmem(raw, head->header_len, "\r\n", 2);
    if (!line_end) return 0;
    int major = 0, minor = 0, status = 0;
    if (sscanf(raw, "HTTP/%d.%d %d", &major, &minor, &status) != 3) {
        set_err(err, errlen, "bad HTTP status line");
        return -1;
    }
    head->status = status;
    const char *p = line_end + 2;
    const char *hdr_end = raw + head->header_len - 2;
    while (p < hdr_end) {
        const char *e = memmem(p, (size_t)(hdr_end - p), "\r\n", 2);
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
                if (vlen >= sizeof(tmp)) vlen = sizeof(tmp) - 1;
                memcpy(tmp, v, vlen);
                tmp[vlen] = 0;
                head->content_length = strtol(tmp, NULL, 10);
            } else if (strcmp(key, "transfer-encoding") == 0) {
                if (vlen >= 7 && strncasecmp(v, "chunked", 7) == 0) head->chunked = 1;
            } else if (strcmp(key, "retry-after") == 0) {
                size_t n = vlen < sizeof(head->retry_after) - 1 ? vlen : sizeof(head->retry_after) - 1;
                memcpy(head->retry_after, v, n);
                head->retry_after[n] = 0;
            }
        }
        p = e + 2;
    }
    return 1;
}

int https_request_ex(const http_transport *tr, const char *host, int port,
                     const char *method, const char *path, const char *extra_headers,
                     const char *body, size_t body_len, int timeout_ms, int golden,
                     http_response *resp, char *err, size_t errlen) {
    (void)port;
    memset(resp, 0, sizeof(*resp));
    tls_io io;
    SSL_CTX *ctx = NULL;
    SSL *ssl = tls_connect(tr, host, timeout_ms, golden, &io, &ctx, err, errlen);
    if (!ssl) return -1;

    size_t cap = 512 + (body_len ? body_len : 0) + (extra_headers ? strlen(extra_headers) : 0);
    char *req = malloc(cap);
    if (!req) {
        set_err(err, errlen, "out of memory");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -1;
    }
    char hosthdr[160];
    if (host && host[0] && host[0] != '[' && strchr(host, ':'))
        snprintf(hosthdr, sizeof(hosthdr), "[%s]", host);
    else
        snprintf(hosthdr, sizeof(hosthdr), "%s", host ? host : "");
    int n;
    size_t hlen;
    size_t ehlen = extra_headers ? strlen(extra_headers) : 0;
    /* Normalize trailing CRLFs: we always append exactly one blank line. */
    while (ehlen >= 2 && extra_headers[ehlen - 2] == '\r' && extra_headers[ehlen - 1] == '\n')
        ehlen -= 2;
    if (ehlen == 1 && extra_headers[0] == '\n') ehlen = 0;

    if (body != NULL) {
        n = snprintf(req, cap,
                     "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
                     "Content-Length: %zu\r\n%.*s\r\n\r\n",
                     method, path, hosthdr, body_len, (int)ehlen,
                     ehlen ? extra_headers : "");
        if (n < 0 || (size_t)n >= cap) {
            set_err(err, errlen, "request header overflow");
            free(req);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return -1;
        }
        hlen = (size_t)n;
        memcpy(req + hlen, body, body_len);
        if (ssl_write_all(ssl, req, hlen + body_len) < 0) {
            set_err(err, errlen, "TLS write failed");
            free(req);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return -1;
        }
    } else {
        n = snprintf(req, cap,
                     "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n%.*s\r\n\r\n",
                     method, path, hosthdr, (int)ehlen, ehlen ? extra_headers : "");
        if (n < 0 || (size_t)n >= cap) {
            set_err(err, errlen, "request header overflow");
            free(req);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return -1;
        }
        if (ssl_write_all(ssl, req, (size_t)n) < 0) {
            set_err(err, errlen, "TLS write failed");
            free(req);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return -1;
        }
    }
    free(req);

    size_t bcap = 16384, blen = 0;
    char *buf = malloc(bcap);
    if (!buf) {
        set_err(err, errlen, "out of memory");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -1;
    }
    int result = -1, eof = 0;
    http_head head;
    int have_head = 0;
    char *decoded = NULL;
    size_t decoded_len = 0;

    for (;;) {
        if (blen + 8192 > bcap) {
            if (bcap >= 64 * 1024 * 1024) {
                set_err(err, errlen, "response too large");
                goto done;
            }
            size_t ncap = bcap * 2;
            char *nb = realloc(buf, ncap);
            if (!nb) {
                set_err(err, errlen, "out of memory");
                goto done;
            }
            buf = nb;
            bcap = ncap;
        }
        size_t got = 0;
        if (!eof) {
            int r = ssl_read_some(ssl, buf + blen, bcap - blen - 1, &got);
            if (r < 0) {
                char b[128];
                set_err(err, errlen, "TLS read failed: %s", ssl_err_string(b, sizeof(b)));
                goto done;
            }
            if (r == 0) eof = 1;
            blen += got;
            buf[blen] = 0;
            if (got && getenv("WARP_DEBUG_TLS")) {
                fprintf(stderr, "[tls] read %zu bytes (eof=%d) head: %.200s\n", got, eof,
                        buf);
            }
        }
        if (!have_head) {
            int p = parse_head(buf, blen, &head, err, errlen);
            if (p < 0) goto done;
            if (p == 0) {
                if (eof) {
                    set_err(err, errlen, "connection closed before HTTP response");
                    goto done;
                }
                continue;
            }
            /* Skip 100-continue style interim responses. */
            if (head.status >= 100 && head.status < 200) {
                size_t rest = blen - head.header_len;
                memmove(buf, buf + head.header_len, rest);
                blen = rest;
                continue;
            }
            have_head = 1;
        }
        size_t body_off = head.header_len;
        size_t avail = blen - body_off;
        if (head.chunked) {
            int c = 0;
            int r = decode_chunked(buf + body_off, avail, &decoded, &decoded_len, &c);
            if (r < 0) {
                set_err(err, errlen, "invalid chunked response body");
                goto done;
            }
            if (r == 0 && c) {
                result = 0;
                break;
            }
            if (r == 0) free(decoded);
            decoded = NULL;
            if (eof) {
                set_err(err, errlen, "truncated chunked response body");
                goto done;
            }
            continue;
        }
        if (head.content_length >= 0) {
            if (avail >= (size_t)head.content_length) {
                decoded = malloc((size_t)head.content_length + 1);
                if (!decoded) {
                    set_err(err, errlen, "out of memory");
                    goto done;
                }
                memcpy(decoded, buf + body_off, (size_t)head.content_length);
                decoded[head.content_length] = 0;
                decoded_len = (size_t)head.content_length;
                result = 0;
                break;
            }
        }
        if (eof) {
            decoded = malloc(avail + 1);
            if (!decoded) {
                set_err(err, errlen, "out of memory");
                goto done;
            }
            memcpy(decoded, buf + body_off, avail);
            decoded[avail] = 0;
            decoded_len = avail;
            result = 0;
            break;
        }
    }
done:
    free(buf);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    if (result == 0) {
        resp->status = head.status;
        resp->header_len = head.header_len;
        resp->body = decoded;
        resp->body_len = decoded_len;
        memcpy(resp->retry_after, head.retry_after, sizeof(resp->retry_after));
    } else {
        free(decoded);
        http_response_free(resp);
    }
    return result;
}

int https_request(const http_transport *tr, const char *host, int port,
                  const char *method, const char *path, const char *extra_headers,
                  const char *body, size_t body_len, int timeout_ms,
                  http_response *resp, char *err, size_t errlen) {
    return https_request_ex(tr, host, port, method, path, extra_headers, body, body_len,
                            timeout_ms, 0, resp, err, errlen);
}

/* ---------------- direct TCP transport ---------------- */

typedef struct {
    int fd;
} direct_conn;

static int wait_fd(int fd, short events, int timeout_ms) {
    struct pollfd pfd = {.fd = fd, .events = events};
    int r = poll(&pfd, 1, timeout_ms);
    if (r <= 0) {
        if (r == 0) errno = ETIMEDOUT;
        return -1;
    }
    return 0;
}

static ssize_t direct_read(void *ctx, void *buf, size_t len, int timeout_ms) {
    direct_conn *c = ctx;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        int rem = (int)(deadline > now_ms() ? deadline - now_ms() : 0);
        if (rem <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (wait_fd(c->fd, POLLIN, rem) < 0) return -1;
        ssize_t n = recv(c->fd, buf, len, 0);
        if (n >= 0) return n;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
        return -1;
    }
}

static ssize_t direct_write(void *ctx, const void *buf, size_t len, int timeout_ms) {
    direct_conn *c = ctx;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    size_t off = 0;
    while (off < len) {
        int rem = (int)(deadline > now_ms() ? deadline - now_ms() : 0);
        if (rem <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (wait_fd(c->fd, POLLOUT, rem) < 0) return -1;
        ssize_t n = send(c->fd, (const char *)buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return (ssize_t)off;
}

static void direct_close(void *ctx) {
    direct_conn *c = ctx;
    if (!c) return;
    if (c->fd >= 0) close(c->fd);
    free(c);
}

int http_transport_direct(const char *host, int port, int timeout_ms,
                          http_transport *out, char *err, size_t errlen) {
    /* Direct transport always resolves through the system backend: the
     * configurable backends (DoH etc.) may themselves depend on this
     * transport, so using them here would recurse infinitely. */
    uint8_t ips[WARP_DNS_MAX_ADDRS][16];
    int fams[WARP_DNS_MAX_ADDRS];
    int n = warp_resolve_list_system(host, 0, ips, fams, WARP_DNS_MAX_ADDRS, err, errlen);
    if (n <= 0) {
        if (errlen && err && !err[0])
            set_err(err, errlen, "resolve %s: no addresses", host);
        return -1;
    }
    int fd = -1;
    int last_errno = 0;
    for (int i = 0; i < n; i++) {
        struct sockaddr_storage ss;
        socklen_t sl = 0;
        int family = fams[i] == 6 ? AF_INET6 : AF_INET;
        if (family == AF_INET6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
            memset(s6, 0, sizeof(*s6));
            s6->sin6_family = AF_INET6;
            s6->sin6_port = htons((uint16_t)port);
            memcpy(&s6->sin6_addr, ips[i], 16);
            sl = sizeof(*s6);
        } else {
            struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
            memset(s4, 0, sizeof(*s4));
            s4->sin_family = AF_INET;
            s4->sin_port = htons((uint16_t)port);
            memcpy(&s4->sin_addr, ips[i], 4);
            sl = sizeof(*s4);
        }
        fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        set_nonblocking(fd);
        int r = connect(fd, (struct sockaddr *)&ss, sl);
        if (r == 0) break;
        if (errno == EINPROGRESS) {
            if (wait_fd(fd, POLLOUT, timeout_ms) == 0) {
                int soerr = 0;
                socklen_t solen = sizeof(soerr);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &solen) == 0 && soerr == 0)
                    break;
                last_errno = soerr ? soerr : ETIMEDOUT;
            } else {
                last_errno = ETIMEDOUT;
            }
        } else {
            last_errno = errno;
        }
        close(fd);
        fd = -1;
    }
    if (fd < 0) {
        set_err(err, errlen, "connect %s:%d: %s", host, port, strerror(last_errno));
        return -1;
    }
    direct_conn *c = malloc(sizeof(*c));
    if (!c) {
        close(fd);
        set_err(err, errlen, "out of memory");
        return -1;
    }
    c->fd = fd;
    out->ctx = c;
    out->read = direct_read;
    out->write = direct_write;
    out->close = direct_close;
    return 0;
}

int https_request_direct(const char *host, int port, const char *method,
                         const char *path, const char *extra_headers,
                         const char *body, size_t body_len, int timeout_ms,
                         http_response *resp, char *err, size_t errlen) {
    http_transport tr;
    if (http_transport_direct(host, port, timeout_ms, &tr, err, errlen) < 0) return -1;
    int r = https_request(&tr, host, port, method, path, extra_headers, body, body_len,
                          timeout_ms, resp, err, errlen);
    if (tr.close) tr.close(tr.ctx);
    return r;
}

void http_response_free(http_response *resp) {
    if (!resp) return;
    free(resp->body);
    resp->body = NULL;
    resp->body_len = 0;
}
