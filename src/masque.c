#include "masque.h"
#include "json.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <nghttp2/nghttp2.h>

#include <openssl/bio.h>
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define MASQUE_SNI "consumer-masque.cloudflareclient.com"
#define MASQUE_DEFAULT_H2_V4 "162.159.198.2"
#define MASQUE_CONNECT_AUTHORITY "cloudflareaccess.com:443"
#define MASQUE_PORT 443
#define MASQUE_CONNECT_TIMEOUT_MS 15000
#define MASQUE_IO_TIMEOUT_MS 15000
#define MASQUE_RX_MAX (1u << 20)
#define MASQUE_TX_MAX (1u << 20)

struct warp_masque {
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    int fd;
    nghttp2_session *session;
    int32_t stream_id;

    uint8_t *tx;
    size_t tx_len, tx_cap, tx_off;
    uint8_t *rx;
    size_t rx_len, rx_cap;

    int response_status;
    int stream_closed;
    uint32_t stream_error;
    int failed;
    int ready;
    char last_error[256];
    char endpoint[160];
};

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

/* ---------------- QUIC varint / HTTP capsules ---------------- */

size_t warp_masque_varint_len(uint64_t v) {
    if (v < (1ull << 6)) return 1;
    if (v < (1ull << 14)) return 2;
    if (v < (1ull << 30)) return 4;
    if (v < (1ull << 62)) return 8;
    return 0;
}

size_t warp_masque_varint_encode(uint8_t *out, size_t cap, uint64_t v) {
    if (!out) return 0;
    if (v < (1ull << 6)) {
        if (cap < 1) return 0;
        out[0] = (uint8_t)v;
        return 1;
    }
    if (v < (1ull << 14)) {
        if (cap < 2) return 0;
        out[0] = (uint8_t)(0x40 | (v >> 8));
        out[1] = (uint8_t)(v & 0xff);
        return 2;
    }
    if (v < (1ull << 30)) {
        if (cap < 4) return 0;
        out[0] = (uint8_t)(0x80 | (v >> 24));
        out[1] = (uint8_t)((v >> 16) & 0xff);
        out[2] = (uint8_t)((v >> 8) & 0xff);
        out[3] = (uint8_t)(v & 0xff);
        return 4;
    }
    if (v < (1ull << 62)) {
        if (cap < 8) return 0;
        out[0] = (uint8_t)(0xc0 | (v >> 56));
        for (int i = 1; i < 8; i++) out[i] = (uint8_t)((v >> (8 * (7 - i))) & 0xff);
        return 8;
    }
    return 0;
}

int warp_masque_varint_decode(const uint8_t *buf, size_t len, uint64_t *out,
                               size_t *consumed) {
    if (!buf || len == 0) return 0;
    size_t n = (size_t)1 << (buf[0] >> 6);
    if (len < n) return 0;
    uint64_t v = buf[0] & 0x3f;
    for (size_t i = 1; i < n; i++) v = (v << 8) | buf[i];
    if (out) *out = v;
    if (consumed) *consumed = n;
    return 1;
}

size_t warp_masque_capsule_encode(uint8_t *out, size_t cap, uint64_t type,
                                   const uint8_t *payload, size_t payload_len) {
    size_t tl = warp_masque_varint_len(type);
    size_t ll = warp_masque_varint_len(payload_len);
    if (tl == 0 || ll == 0) return 0;
    if (payload_len > 0 && !payload) return 0;
    if (payload_len > SIZE_MAX - tl - ll) return 0;
    size_t total = tl + ll + payload_len;
    if (cap < total) return 0;
    size_t n = warp_masque_varint_encode(out, cap, type);
    n += warp_masque_varint_encode(out + n, cap - n, (uint64_t)payload_len);
    if (payload_len > 0) memcpy(out + n, payload, payload_len);
    return n + payload_len;
}

int warp_masque_capsule_decode(const uint8_t *buf, size_t len, uint64_t *type,
                                const uint8_t **payload, size_t *payload_len,
                                size_t *consumed) {
    if (!buf) return -1;
    uint64_t t = 0, plen = 0;
    size_t used = 0;
    int r = warp_masque_varint_decode(buf, len, &t, &used);
    if (r <= 0) return r;
    size_t used2 = 0;
    r = warp_masque_varint_decode(buf + used, len - used, &plen, &used2);
    if (r <= 0) return r;
    if (plen > SIZE_MAX - used - used2) return -1;
    size_t header = used + used2;
    if (len - header < plen) return 0;
    if (type) *type = t;
    if (payload) *payload = buf + header;
    if (payload_len) *payload_len = (size_t)plen;
    if (consumed) *consumed = header + (size_t)plen;
    return 1;
}

/* ---------------- ECDSA P-256 keys ---------------- */

static EVP_PKEY *generate_p256_key(void) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!pctx) return NULL;
    EVP_PKEY *pkey = NULL;
    int ok = EVP_PKEY_keygen_init(pctx) > 0 &&
              EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) > 0 &&
              EVP_PKEY_keygen(pctx, &pkey) > 0;
    EVP_PKEY_CTX_free(pctx);
    return ok ? pkey : NULL;
}

static int pkey_to_pkcs8(EVP_PKEY *pkey, uint8_t *out, size_t cap, size_t *out_len) {
    CBB cbb;
    if (!CBB_init(&cbb, 0)) return -1;
    if (!EVP_marshal_private_key(&cbb, pkey)) {
        CBB_cleanup(&cbb);
        return -1;
    }
    uint8_t *buf = NULL;
    size_t len = 0;
    if (!CBB_finish(&cbb, &buf, &len) || !buf) return -1;
    int rc = -1;
    if (len <= cap) {
        memcpy(out, buf, len);
        *out_len = len;
        rc = 0;
    }
    OPENSSL_free(buf);
    return rc;
}

static int pkey_to_spki(EVP_PKEY *pkey, uint8_t *out, size_t cap, size_t *out_len) {
    uint8_t *buf = NULL;
    int n = i2d_PUBKEY(pkey, &buf);
    if (n <= 0 || !buf) return -1;
    int rc = -1;
    if ((size_t)n <= cap) {
        memcpy(out, buf, (size_t)n);
        *out_len = (size_t)n;
        rc = 0;
    }
    OPENSSL_free(buf);
    return rc;
}

int warp_masque_generate_key(char *private_b64, size_t priv_cap, char *public_b64,
                              size_t pub_cap, char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    if (!private_b64 || !public_b64) {
        set_err(err, errlen, "generate key: missing output buffer");
        return -1;
    }
    EVP_PKEY *pkey = generate_p256_key();
    if (!pkey) {
        set_err(err, errlen, "generate ECDSA P-256 key failed");
        return -1;
    }
    uint8_t pkcs8[512], spki[256];
    size_t pkcs8_len = 0, spki_len = 0;
    int rc = -1;
    if (pkey_to_pkcs8(pkey, pkcs8, sizeof(pkcs8), &pkcs8_len) < 0) {
        set_err(err, errlen, "marshal MASQUE private key failed");
        goto done;
    }
    if (pkey_to_spki(pkey, spki, sizeof(spki), &spki_len) < 0) {
        set_err(err, errlen, "marshal MASQUE public key failed");
        goto done;
    }
    if (base64_encode(pkcs8, pkcs8_len, private_b64, priv_cap) == 0) {
        set_err(err, errlen, "encode MASQUE private key failed");
        goto done;
    }
    if (base64_encode(spki, spki_len, public_b64, pub_cap) == 0) {
        set_err(err, errlen, "encode MASQUE public key failed");
        goto done;
    }
    rc = 0;
done:
    EVP_PKEY_free(pkey);
    return rc;
}

static EVP_PKEY *parse_private_b64(const char *b64) {
    uint8_t der[512];
    ssize_t n = base64_decode(b64, strlen(b64), der, sizeof(der));
    if (n <= 0) return NULL;
    CBS cbs;
    CBS_init(&cbs, der, (size_t)n);
    return EVP_parse_private_key(&cbs);
}

static EVP_PKEY *parse_pem_pubkey(const char *pem) {
    BIO *bio = BIO_new_mem_buf(pem, -1);
    if (!bio) return NULL;
    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return pkey;
}

/* ---------------- Cloudflare WARP API ---------------- */

static void strip_endpoint_port(const char *in, char *out, size_t cap) {
    if (!in || !out || cap == 0) return;
    if (in[0] == '[') {
        const char *close = strchr(in, ']');
        if (close) {
            size_t n = (size_t)(close - in - 1);
            if (n >= cap) n = cap - 1;
            memcpy(out, in + 1, n);
            out[n] = 0;
            return;
        }
    }
    const char *colon = strrchr(in, ':');
    if (colon && strchr(in, ':') == colon) {
        size_t n = (size_t)(colon - in);
        if (n >= cap) n = cap - 1;
        memcpy(out, in, n);
        out[n] = 0;
        return;
    }
    snprintf(out, cap, "%s", in);
}

int warp_masque_register(warp_registration *reg, warp_masque_identity *id,
                          int *retry_after_sec, char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    if (!reg || !id) {
        set_err(err, errlen, "masque register: missing arguments");
        return -1;
    }
    memset(id, 0, sizeof(*id));
    if (warp_register(reg, retry_after_sec, err, errlen) < 0) return -1;
    snprintf(id->id, sizeof(id->id), "%s", reg->id);
    snprintf(id->token, sizeof(id->token), "%s", reg->token);
    if (warp_masque_generate_key(id->private_key_b64, sizeof(id->private_key_b64),
                                  id->public_key_b64, sizeof(id->public_key_b64), err,
                                  errlen) < 0)
        return -1;

    char body[1024];
    snprintf(body, sizeof(body),
             "{\"key\":\"%s\",\"key_type\":\"secp256r1\",\"tunnel_type\":\"masque\"}",
             id->public_key_b64);
    char path[256];
    snprintf(path, sizeof(path), "/reg/%s", reg->id);
    int status = 0;
    char *resp = NULL;
    char inner[256] = {0};
    if (warp_api_json("PATCH", path, reg->token, body, strlen(body), &status, &resp,
                       retry_after_sec, inner, sizeof(inner)) < 0) {
        set_err(err, errlen, "enroll MASQUE key: %s", inner);
        return -1;
    }
    json_value *root = json_parse(resp, strlen(resp));
    free(resp);
    if (!root) {
        set_err(err, errlen, "enroll MASQUE key: invalid JSON");
        return -1;
    }
    const json_value *result = json_obj_get(root, "result");
    const json_value *config = json_obj_get(result, "config");
    const json_value *iface = json_obj_get(config, "interface");
    const json_value *addresses = json_obj_get(iface, "addresses");
    const char *v4 = json_obj_str(addresses, "v4");
    const char *v6 = json_obj_str(addresses, "v6");
    if (v4 && *v4) {
        snprintf(id->address_v4, sizeof(id->address_v4), "%s", v4);
        snprintf(reg->address_v4, sizeof(reg->address_v4), "%s", v4);
    }
    if (v6 && *v6) {
        snprintf(id->address_v6, sizeof(id->address_v6), "%s", v6);
        snprintf(reg->address_v6, sizeof(reg->address_v6), "%s", v6);
    }
    const json_value *peers = json_obj_get(config, "peers");
    const json_value *peer = json_arr_get(peers, 0);
    const char *peer_pub = json_obj_str(peer, "public_key");
    if (!peer_pub || !*peer_pub) {
        json_free(root);
        set_err(err, errlen, "enroll MASQUE key: response omitted endpoint public key");
        return -1;
    }
    snprintf(id->endpoint_pubkey_pem, sizeof(id->endpoint_pubkey_pem), "%s", peer_pub);
    const json_value *endpoint = json_obj_get(peer, "endpoint");
    const char *ep4 = json_obj_str(endpoint, "v4");
    const char *ep6 = json_obj_str(endpoint, "v6");
    if (ep4 && *ep4) strip_endpoint_port(ep4, id->endpoint_v4, sizeof(id->endpoint_v4));
    if (ep6 && *ep6) strip_endpoint_port(ep6, id->endpoint_v6, sizeof(id->endpoint_v6));
    json_free(root);
    if (getenv("WARP_DEBUG"))
        fprintf(stderr,
                "[masque] enrolled id=%s v4=%s v6=%s endpoint_v4=%s endpoint_v6=%s\n",
                id->id, id->address_v4, id->address_v6, id->endpoint_v4,
                id->endpoint_v6);
    return 0;
}

/* ---------------- TLS + HTTP/2 CONNECT-IP ---------------- */

static int wait_fd(int fd, short events, int timeout_ms) {
    struct pollfd pfd = {.fd = fd, .events = events};
    int r;
    do {
        r = poll(&pfd, 1, timeout_ms);
    } while (r < 0 && errno == EINTR);
    if (r <= 0) return r;
    return (pfd.revents & (events | POLLHUP | POLLERR)) ? 1 : 0;
}

static int parse_host_port(const char *host, int port, struct sockaddr_storage *ss,
                            socklen_t *slen) {
    memset(ss, 0, sizeof(*ss));
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) {
        struct sockaddr_in *s = (struct sockaddr_in *)ss;
        s->sin_family = AF_INET;
        s->sin_port = htons((uint16_t)port);
        s->sin_addr = a4;
        *slen = sizeof(*s);
        return 0;
    }
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)ss;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons((uint16_t)port);
        s->sin6_addr = a6;
        *slen = sizeof(*s);
        return 0;
    }
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return -1;
    if (res->ai_addrlen > sizeof(*ss)) {
        freeaddrinfo(res);
        return -1;
    }
    memcpy(ss, res->ai_addr, res->ai_addrlen);
    *slen = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

static int connect_endpoint(const char *host, int port, int timeout_ms, char *err,
                             size_t errlen) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    if (parse_host_port(host, port, &ss, &slen) < 0) {
        set_err(err, errlen, "invalid endpoint %s", host);
        return -1;
    }
    int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        set_err(err, errlen, "socket: %s", strerror(errno));
        return -1;
    }
    set_nonblocking(fd);
    int r = connect(fd, (struct sockaddr *)&ss, slen);
    if (r < 0 && errno != EINPROGRESS) {
        set_err(err, errlen, "connect %s:%d: %s", host, port, strerror(errno));
        close(fd);
        return -1;
    }
    if (r < 0) {
        if (wait_fd(fd, POLLOUT, timeout_ms) <= 0) {
            set_err(err, errlen, "connect %s:%d: timeout", host, port);
            close(fd);
            return -1;
        }
        int soerr = 0;
        socklen_t sl = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr != 0) {
            set_err(err, errlen, "connect %s:%d: %s", host, port,
                    strerror(soerr ? soerr : errno));
            close(fd);
            return -1;
        }
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

static int tls_handshake(warp_masque *m, int timeout_ms, char *err, size_t errlen) {
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    SSL_set_connect_state(m->ssl);
    for (;;) {
        int r = SSL_do_handshake(m->ssl);
        if (r == 1) return 0;
        int se = SSL_get_error(m->ssl, r);
        int rem = deadline > now_ms() ? (int)(deadline - now_ms()) : 0;
        if (rem <= 0) {
            set_err(err, errlen, "TLS handshake timeout");
            return -1;
        }
        if (se == SSL_ERROR_WANT_READ) {
            if (wait_fd(m->fd, POLLIN, rem) <= 0) {
                set_err(err, errlen, "TLS handshake timeout");
                return -1;
            }
            continue;
        }
        if (se == SSL_ERROR_WANT_WRITE) {
            if (wait_fd(m->fd, POLLOUT, rem) <= 0) {
                set_err(err, errlen, "TLS handshake timeout");
                return -1;
            }
            continue;
        }
        char b[128];
        set_err(err, errlen, "TLS handshake failed: %s", ssl_err_string(b, sizeof(b)));
        return -1;
    }
}

static int tls_write_all(warp_masque *m, const uint8_t *buf, size_t len, char *err,
                          size_t errlen) {
    size_t off = 0;
    uint64_t deadline = now_ms() + MASQUE_IO_TIMEOUT_MS;
    while (off < len) {
        int n = SSL_write(m->ssl, buf + off, (int)(len - off));
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        int se = SSL_get_error(m->ssl, n);
        int rem = deadline > now_ms() ? (int)(deadline - now_ms()) : 0;
        if (rem <= 0) {
            set_err(err, errlen, "TLS write timeout");
            return -1;
        }
        if (se == SSL_ERROR_WANT_WRITE) {
            if (wait_fd(m->fd, POLLOUT, rem) <= 0) {
                set_err(err, errlen, "TLS write timeout");
                return -1;
            }
            continue;
        }
        if (se == SSL_ERROR_WANT_READ) {
            if (wait_fd(m->fd, POLLIN, rem) <= 0) {
                set_err(err, errlen, "TLS write timeout");
                return -1;
            }
            continue;
        }
        char b[128];
        set_err(err, errlen, "TLS write failed: %s", ssl_err_string(b, sizeof(b)));
        return -1;
    }
    return 0;
}

static int masque_flush(warp_masque *m, char *err, size_t errlen) {
    for (;;) {
        const uint8_t *data = NULL;
        ssize_t n = nghttp2_session_mem_send(m->session, &data);
        if (n < 0) {
            set_err(err, errlen, "HTTP/2 send failed: %s", nghttp2_strerror((int)n));
            return -1;
        }
        if (n == 0) return 0;
        if (tls_write_all(m, data, (size_t)n, err, errlen) < 0) return -1;
    }
}

static int tls_read_push(warp_masque *m, char *err, size_t errlen) {
    uint8_t buf[16384];
    for (;;) {
        int n = SSL_read(m->ssl, buf, sizeof(buf));
        if (n > 0) {
            ssize_t r = nghttp2_session_mem_recv(m->session, buf, (size_t)n);
            if (r < 0) {
                set_err(err, errlen, "HTTP/2 recv failed: %s", nghttp2_strerror((int)r));
                return -1;
            }
            if (m->failed) {
                set_err(err, errlen, "%s",
                        m->last_error[0] ? m->last_error : "HTTP/2 session failed");
                return -1;
            }
            if (masque_flush(m, err, errlen) < 0) return -1;
            continue;
        }
        int se = SSL_get_error(m->ssl, n);
        if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) return 0;
        if (se == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        if (se == SSL_ERROR_ZERO_RETURN) {
            set_err(err, errlen, "TLS connection closed by peer");
            return -1;
        }
        char b[128];
        set_err(err, errlen, "TLS read failed: %s", ssl_err_string(b, sizeof(b)));
        return -1;
    }
}

static X509 *make_self_signed_cert(EVP_PKEY *pkey, char *err, size_t errlen) {
    X509 *x = X509_new();
    if (!x) {
        set_err(err, errlen, "create X509 failed");
        return NULL;
    }
    int ok = X509_set_version(x, 2) &&
             ASN1_INTEGER_set(X509_get_serialNumber(x), 0) &&
             X509_gmtime_adj(X509_getm_notBefore(x), 0) &&
             X509_gmtime_adj(X509_getm_notAfter(x), 86400) &&
             X509_set_pubkey(x, pkey) && X509_sign(x, pkey, EVP_sha256());
    if (!ok) {
        char b[128];
        set_err(err, errlen, "create self-signed certificate failed: %s",
                ssl_err_string(b, sizeof(b)));
        X509_free(x);
        return NULL;
    }
    return x;
}

static nghttp2_ssize masque_data_source_read(nghttp2_session *session, int32_t stream_id,
                                              uint8_t *buf, size_t length,
                                              uint32_t *data_flags,
                                              nghttp2_data_source *source,
                                              void *user_data) {
    (void)session;
    (void)stream_id;
    (void)data_flags;
    (void)source;
    warp_masque *m = user_data;
    size_t avail = m->tx_len - m->tx_off;
    if (avail == 0) return NGHTTP2_ERR_DEFERRED;
    size_t n = avail < length ? avail : length;
    memcpy(buf, m->tx + m->tx_off, n);
    m->tx_off += n;
    if (m->tx_off == m->tx_len) m->tx_off = m->tx_len = 0;
    return (nghttp2_ssize)n;
}

static int masque_on_header(nghttp2_session *session, const nghttp2_frame *frame,
                             const uint8_t *name, size_t namelen, const uint8_t *value,
                             size_t valuelen, uint8_t flags, void *user_data) {
    (void)session;
    (void)flags;
    warp_masque *m = user_data;
    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_RESPONSE)
        return 0;
    if (frame->hd.stream_id != m->stream_id) return 0;
    if (namelen == 7 && memcmp(name, ":status", 7) == 0) {
        int status = 0;
        for (size_t i = 0; i < valuelen; i++) {
            if (value[i] < '0' || value[i] > '9') return 0;
            status = status * 10 + (value[i] - '0');
        }
        m->response_status = status;
    }
    return 0;
}

static int masque_on_frame_recv(nghttp2_session *session, const nghttp2_frame *frame,
                                 void *user_data) {
    (void)session;
    warp_masque *m = user_data;
    if (frame->hd.type == NGHTTP2_GOAWAY) {
        m->failed = 1;
        snprintf(m->last_error, sizeof(m->last_error), "server sent GOAWAY");
        return 0;
    }
    if (frame->hd.type == NGHTTP2_HEADERS && frame->hd.stream_id == m->stream_id) {
        if (m->response_status == 0) return 0;
        if (m->response_status < 200 || m->response_status >= 300) {
            m->failed = 1;
            snprintf(m->last_error, sizeof(m->last_error), "CONNECT-IP rejected: HTTP %d",
                     m->response_status);
        } else if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
            m->failed = 1;
            snprintf(m->last_error, sizeof(m->last_error),
                     "CONNECT-IP stream closed by server");
        }
    }
    return 0;
}

static int masque_on_data_chunk(nghttp2_session *session, uint8_t flags,
                                 int32_t stream_id, const uint8_t *data, size_t len,
                                 void *user_data) {
    (void)session;
    (void)flags;
    warp_masque *m = user_data;
    if (stream_id != m->stream_id) return 0;
    if (m->rx_len + len > MASQUE_RX_MAX) {
        m->failed = 1;
        snprintf(m->last_error, sizeof(m->last_error), "MASQUE receive buffer overflow");
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    if (m->rx_len + len > m->rx_cap) {
        size_t cap = m->rx_cap ? m->rx_cap * 2 : 8192;
        while (cap < m->rx_len + len) cap *= 2;
        uint8_t *nb = realloc(m->rx, cap);
        if (!nb) {
            m->failed = 1;
            snprintf(m->last_error, sizeof(m->last_error), "out of memory");
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        m->rx = nb;
        m->rx_cap = cap;
    }
    memcpy(m->rx + m->rx_len, data, len);
    m->rx_len += len;
    return 0;
}

static int masque_on_stream_close(nghttp2_session *session, int32_t stream_id,
                                   uint32_t error_code, void *user_data) {
    (void)session;
    warp_masque *m = user_data;
    if (stream_id == m->stream_id) {
        m->stream_closed = 1;
        m->stream_error = error_code;
        if (error_code != NGHTTP2_NO_ERROR) {
            m->failed = 1;
            snprintf(m->last_error, sizeof(m->last_error),
                     "HTTP/2 stream closed with error %u", error_code);
        }
    }
    return 0;
}

static void masque_reset_io(warp_masque *m) {
    if (m->session) {
        nghttp2_session_del(m->session);
        m->session = NULL;
    }
    if (m->ssl) {
        SSL_free(m->ssl);
        m->ssl = NULL;
    }
    if (m->ssl_ctx) {
        SSL_CTX_free(m->ssl_ctx);
        m->ssl_ctx = NULL;
    }
    if (m->fd >= 0) {
        close(m->fd);
        m->fd = -1;
    }
    m->stream_id = -1;
    m->response_status = 0;
    m->stream_closed = 0;
    m->stream_error = 0;
    m->failed = 0;
    m->ready = 0;
    m->last_error[0] = 0;
    m->tx_len = m->tx_off = 0;
    m->rx_len = 0;
}

static int masque_dial_endpoint(warp_masque *m, const char *host, EVP_PKEY *pkey,
                                 EVP_PKEY *peer_key, X509 *cert, char *err,
                                 size_t errlen) {
    int fd = connect_endpoint(host, MASQUE_PORT, MASQUE_CONNECT_TIMEOUT_MS, err, errlen);
    if (fd < 0) return -1;
    m->fd = fd;

    m->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!m->ssl_ctx) {
        set_err(err, errlen, "create TLS context failed");
        goto fail;
    }
    SSL_CTX_set_verify(m->ssl_ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_min_proto_version(m->ssl_ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(m->ssl_ctx, TLS1_3_VERSION);
    m->ssl = SSL_new(m->ssl_ctx);
    if (!m->ssl) {
        set_err(err, errlen, "create TLS connection failed");
        goto fail;
    }
    if (SSL_set_fd(m->ssl, m->fd) != 1) {
        set_err(err, errlen, "TLS set fd failed");
        goto fail;
    }
    if (SSL_set_tlsext_host_name(m->ssl, MASQUE_SNI) != 1) {
        set_err(err, errlen, "TLS set SNI failed");
        goto fail;
    }
    static const uint8_t alpn_h2[] = {2, 'h', '2'};
    if (SSL_set_alpn_protos(m->ssl, alpn_h2, sizeof(alpn_h2)) != 0) {
        set_err(err, errlen, "TLS set ALPN failed");
        goto fail;
    }
    if (SSL_use_certificate(m->ssl, cert) != 1 ||
        SSL_use_PrivateKey(m->ssl, pkey) != 1) {
        set_err(err, errlen, "TLS client certificate/key failed");
        goto fail;
    }
    if (tls_handshake(m, MASQUE_CONNECT_TIMEOUT_MS, err, errlen) < 0) goto fail;

    X509 *got = SSL_get_peer_certificate(m->ssl);
    if (!got) {
        set_err(err, errlen, "endpoint sent no certificate");
        goto fail;
    }
    EVP_PKEY *got_key = X509_get0_pubkey(got);
    int match = got_key && EVP_PKEY_cmp(got_key, peer_key) == 1;
    if (getenv("WARP_DEBUG")) {
        char got_b64[256] = {0}, exp_b64[256] = {0};
        uint8_t *p = NULL;
        int n = got_key ? i2d_PUBKEY(got_key, &p) : -1;
        if (n > 0 && base64_encode(p, (size_t)n, got_b64, sizeof(got_b64)) == 0)
            got_b64[0] = 0;
        if (p) OPENSSL_free(p);
        p = NULL;
        n = i2d_PUBKEY(peer_key, &p);
        if (n > 0 && base64_encode(p, (size_t)n, exp_b64, sizeof(exp_b64)) == 0)
            exp_b64[0] = 0;
        if (p) OPENSSL_free(p);
        fprintf(stderr, "[masque] pin check: match=%d selfcmp=%d\n[masque] got spki=%s\n[masque] exp spki=%s\n",
                match, got_key ? EVP_PKEY_cmp(got_key, got_key) : -99, got_b64, exp_b64);
    }
    X509_free(got);
    if (!match) {
        set_err(err, errlen, "endpoint public key mismatch");
        goto fail;
    }

    nghttp2_session_callbacks *cbs = NULL;
    if (nghttp2_session_callbacks_new(&cbs) != 0) {
        set_err(err, errlen, "HTTP/2 callbacks init failed");
        goto fail;
    }
    nghttp2_session_callbacks_set_on_header_callback(cbs, masque_on_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, masque_on_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, masque_on_data_chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs, masque_on_stream_close);
    int rv = nghttp2_session_client_new(&m->session, cbs, m);
    nghttp2_session_callbacks_del(cbs);
    if (rv != 0) {
        set_err(err, errlen, "HTTP/2 session init failed: %s", nghttp2_strerror(rv));
        goto fail;
    }

    nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1}};
    if (nghttp2_submit_settings(m->session, NGHTTP2_FLAG_NONE, iv, 1) != 0) {
        set_err(err, errlen, "HTTP/2 submit SETTINGS failed");
        goto fail;
    }

    nghttp2_nv nva[] = {
        {(uint8_t *)":method", (uint8_t *)"CONNECT", strlen(":method"), strlen("CONNECT"),
         NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *)":authority", (uint8_t *)MASQUE_CONNECT_AUTHORITY, strlen(":authority"),
         strlen(MASQUE_CONNECT_AUTHORITY), NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *)"cf-connect-proto", (uint8_t *)"cf-connect-ip",
         strlen("cf-connect-proto"), strlen("cf-connect-ip"), NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *)"pq-enabled", (uint8_t *)"false", strlen("pq-enabled"), strlen("false"),
         NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *)"user-agent", (uint8_t *)"", strlen("user-agent"), 0,
         NGHTTP2_NV_FLAG_NONE},
    };
    nghttp2_data_provider2 prd;
    prd.source.ptr = NULL;
    prd.read_callback = masque_data_source_read;
    m->stream_id = nghttp2_submit_request2(m->session, NULL, nva,
                                            sizeof(nva) / sizeof(nva[0]), &prd, m);
    if (m->stream_id < 0) {
        set_err(err, errlen, "HTTP/2 submit CONNECT failed: %s",
                nghttp2_strerror(m->stream_id));
        goto fail;
    }
    if (masque_flush(m, err, errlen) < 0) goto fail;

    uint64_t deadline = now_ms() + MASQUE_CONNECT_TIMEOUT_MS;
    while (m->response_status == 0 && !m->failed) {
        if (now_ms() >= deadline) {
            set_err(err, errlen, "timeout waiting for CONNECT-IP response");
            goto fail;
        }
        int rem = (int)(deadline - now_ms());
        if (rem > 1000) rem = 1000;
        int w = wait_fd(m->fd, POLLIN, rem);
        if (w < 0) {
            set_err(err, errlen, "poll failed: %s", strerror(errno));
            goto fail;
        }
        if (w == 0) continue;
        if (tls_read_push(m, err, errlen) < 0) goto fail;
    }
    if (m->failed) {
        set_err(err, errlen, "%s",
                m->last_error[0] ? m->last_error : "HTTP/2 session failed");
        goto fail;
    }
    if (m->response_status < 200 || m->response_status >= 300) {
        set_err(err, errlen, "CONNECT-IP rejected: HTTP %d", m->response_status);
        goto fail;
    }
    m->ready = 1;
    return 0;

fail:
    masque_reset_io(m);
    return -1;
}

warp_masque *warp_masque_connect(const warp_masque_identity *id, char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    if (!id || !id->private_key_b64[0] || !id->endpoint_pubkey_pem[0]) {
        set_err(err, errlen, "missing MASQUE identity (private key / endpoint public key)");
        return NULL;
    }
    warp_masque *m = calloc(1, sizeof(*m));
    if (!m) {
        set_err(err, errlen, "out of memory");
        return NULL;
    }
    m->fd = -1;
    m->stream_id = -1;

    EVP_PKEY *pkey = parse_private_b64(id->private_key_b64);
    if (!pkey) {
        set_err(err, errlen, "invalid MASQUE private key");
        free(m);
        return NULL;
    }
    EVP_PKEY *peer_key = parse_pem_pubkey(id->endpoint_pubkey_pem);
    if (!peer_key) {
        set_err(err, errlen, "invalid endpoint public key PEM");
        EVP_PKEY_free(pkey);
        free(m);
        return NULL;
    }
    X509 *cert = make_self_signed_cert(pkey, err, errlen);
    if (!cert) {
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(peer_key);
        free(m);
        return NULL;
    }

    const char *hosts[3];
    int nhosts = 0;
    hosts[nhosts++] = MASQUE_DEFAULT_H2_V4;
    if (id->endpoint_v4[0] && strcmp(id->endpoint_v4, MASQUE_DEFAULT_H2_V4) != 0)
        hosts[nhosts++] = id->endpoint_v4;
    if (id->endpoint_v6[0]) hosts[nhosts++] = id->endpoint_v6;

    char last_err[512] = {0};
    int ok = 0;
    for (int i = 0; i < nhosts; i++) {
        char e[256] = {0};
        if (masque_dial_endpoint(m, hosts[i], pkey, peer_key, cert, e, sizeof(e)) == 0) {
            snprintf(m->endpoint, sizeof(m->endpoint), "%s:%d", hosts[i], MASQUE_PORT);
            ok = 1;
            break;
        }
        size_t cur = strlen(last_err);
        snprintf(last_err + cur, sizeof(last_err) - cur, "%s%s:443: %s", cur ? "; " : "",
                 hosts[i], e[0] ? e : "failed");
        if (getenv("WARP_DEBUG"))
            fprintf(stderr, "[masque] endpoint %s failed: %s\n", hosts[i], e);
    }
    X509_free(cert);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(peer_key);
    if (!ok) {
        set_err(err, errlen, "%s", last_err[0] ? last_err : "MASQUE connect failed");
        free(m);
        return NULL;
    }
    return m;
}

void warp_masque_close(warp_masque *m) {
    if (!m) return;
    masque_reset_io(m);
    free(m->tx);
    free(m->rx);
    free(m);
}

int warp_masque_fd(const warp_masque *m) { return m ? m->fd : -1; }

int warp_masque_read(warp_masque *m, int (*on_packet)(void *, const uint8_t *, size_t),
                      void *ctx, char *err, size_t errlen) {
    if (!m || !m->ssl) {
        set_err(err, errlen, "MASQUE tunnel not ready");
        return -1;
    }
    if (tls_read_push(m, err, errlen) < 0) return -1;
    for (;;) {
        uint64_t type = 0;
        const uint8_t *payload = NULL;
        size_t plen = 0, consumed = 0;
        int r = warp_masque_capsule_decode(m->rx, m->rx_len, &type, &payload, &plen,
                                            &consumed);
        if (r == 0) break;
        if (r < 0) {
            set_err(err, errlen, "malformed MASQUE capsule");
            return -1;
        }
        if (type == WARP_MASQUE_CAPSULE_DATAGRAM && plen > 0 && on_packet) {
            if (on_packet(ctx, payload, plen) < 0) {
                set_err(err, errlen, "MASQUE packet callback failed");
                return -1;
            }
        }
        m->rx_len -= consumed;
        if (m->rx_len > 0) memmove(m->rx, m->rx + consumed, m->rx_len);
    }
    return 0;
}

int warp_masque_send_packet(warp_masque *m, const uint8_t *pkt, size_t len, char *err,
                             size_t errlen) {
    if (!m || !m->ssl || m->stream_id <= 0) {
        set_err(err, errlen, "MASQUE tunnel not ready");
        return -1;
    }
    if (len == 0) return 0;
    size_t need = warp_masque_varint_len(WARP_MASQUE_CAPSULE_DATAGRAM) +
                   warp_masque_varint_len(len) + len;
    if (m->tx_off == m->tx_len) {
        m->tx_off = m->tx_len = 0;
    } else if (m->tx_off > 0 && m->tx_len + need > m->tx_cap) {
        memmove(m->tx, m->tx + m->tx_off, m->tx_len - m->tx_off);
        m->tx_len -= m->tx_off;
        m->tx_off = 0;
    }
    if (m->tx_len + need > MASQUE_TX_MAX) {
        set_err(err, errlen, "MASQUE send queue full");
        return -1;
    }
    if (m->tx_len + need > m->tx_cap) {
        size_t cap = m->tx_cap ? m->tx_cap * 2 : 8192;
        while (cap < m->tx_len + need) cap *= 2;
        uint8_t *nb = realloc(m->tx, cap);
        if (!nb) {
            set_err(err, errlen, "out of memory");
            return -1;
        }
        m->tx = nb;
        m->tx_cap = cap;
    }
    size_t n = warp_masque_capsule_encode(m->tx + m->tx_len, m->tx_cap - m->tx_len,
                                           WARP_MASQUE_CAPSULE_DATAGRAM, pkt, len);
    if (n == 0) {
        set_err(err, errlen, "encode MASQUE capsule failed");
        return -1;
    }
    m->tx_len += n;
    int rr = nghttp2_session_resume_data(m->session, m->stream_id);
    if (rr != 0 && rr != NGHTTP2_ERR_INVALID_ARGUMENT) {
        set_err(err, errlen, "HTTP/2 resume failed: %s", nghttp2_strerror(rr));
        return -1;
    }
    return masque_flush(m, err, errlen);
}

const char *warp_masque_endpoint(const warp_masque *m) { return m ? m->endpoint : ""; }
