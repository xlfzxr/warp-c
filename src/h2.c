/* Minimal HTTP/2 client (RFC 7540) + HPACK (RFC 7541) for the MASQUE
 * CONNECT-IP stream. Replaces libnghttp2 so warp-c stays self-contained and
 * cross-compiles in the Android NDK CI without extra libraries. */
#include "h2.h"
#include "h2_huffman_table.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define H2_FRAME_DATA 0x0
#define H2_FRAME_HEADERS 0x1
#define H2_FRAME_RST_STREAM 0x3
#define H2_FRAME_SETTINGS 0x4
#define H2_FRAME_PING 0x6
#define H2_FRAME_GOAWAY 0x7
#define H2_FRAME_WINDOW_UPDATE 0x8
#define H2_FRAME_CONTINUATION 0x9

#define H2_FLAG_END_STREAM 0x1
#define H2_FLAG_ACK 0x1
#define H2_FLAG_END_HEADERS 0x4
#define H2_FLAG_PADDED 0x8
#define H2_FLAG_PRIORITY 0x20

#define H2_SETTINGS_HEADER_TABLE_SIZE 0x1
#define H2_SETTINGS_INITIAL_WINDOW_SIZE 0x4
#define H2_SETTINGS_MAX_FRAME_SIZE 0x5
#define H2_SETTINGS_ENABLE_CONNECT_PROTOCOL 0x8

#define H2_DEFAULT_WINDOW 65535
#define H2_DEFAULT_MAX_FRAME_SIZE 16384
#define H2_OUR_WINDOW (16u * 1024u * 1024u)
#define H2_MAX_FRAME_LEN (16u * 1024u * 1024u)
#define H2_MAX_IN_BUF (32u * 1024u * 1024u)
#define H2_MAX_HDR_BLOCK (8u * 1024u * 1024u)
#define H2_MAX_OUT_BUF (16u * 1024u * 1024u)
#define H2_MAX_PENDING_DATA (16u * 1024u * 1024u)
#define H2_DYN_MAX_ENTRIES 256

typedef struct {
    char *name;
    char *value;
    size_t size;
} h2_dyn_entry;

struct warp_h2 {
    warp_h2_data_cb on_data;
    void *ctx;

    int32_t stream_id;
    int status;
    int failed;
    int stream_end_stream;
    char last_error[256];

    uint32_t peer_max_frame_size;
    uint32_t peer_initial_window;
    int64_t peer_conn_window;
    int64_t peer_stream_window;

    uint8_t *out;
    size_t out_len, out_cap;

    uint8_t *pending;
    size_t pending_len, pending_off, pending_cap;

    uint8_t *in;
    size_t in_len, in_cap;

    uint8_t *hdr;
    size_t hdr_len, hdr_cap;

    h2_dyn_entry dyn[H2_DYN_MAX_ENTRIES];
    int dyn_count;
    size_t dyn_size;
    size_t dyn_max;
};

/* ---------------- errors ---------------- */

static int h2_fail(warp_h2 *h2, const char *fmt, ...) {
    if (h2 && !h2->failed) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(h2->last_error, sizeof(h2->last_error), fmt, ap);
        va_end(ap);
        h2->failed = 1;
    }
    return -1;
}

/* ---------------- outgoing frame buffer ---------------- */

static int out_reserve(warp_h2 *h2, size_t extra) {
    if (h2->out_len + extra > H2_MAX_OUT_BUF) return -1;
    if (h2->out_len + extra <= h2->out_cap) return 0;
    size_t cap = h2->out_cap ? h2->out_cap : 1024;
    while (cap < h2->out_len + extra) cap *= 2;
    if (cap > H2_MAX_OUT_BUF) cap = H2_MAX_OUT_BUF;
    uint8_t *nb = realloc(h2->out, cap);
    if (!nb) return -1;
    h2->out = nb;
    h2->out_cap = cap;
    return 0;
}

static int out_append(warp_h2 *h2, const void *data, size_t len) {
    if (len == 0) return 0;
    if (out_reserve(h2, len) < 0) return -1;
    memcpy(h2->out + h2->out_len, data, len);
    h2->out_len += len;
    return 0;
}

static int out_frame(warp_h2 *h2, uint8_t type, uint8_t flags, uint32_t sid,
                      const uint8_t *payload, size_t len) {
    uint8_t hdr[9];
    hdr[0] = (uint8_t)((len >> 16) & 0xff);
    hdr[1] = (uint8_t)((len >> 8) & 0xff);
    hdr[2] = (uint8_t)(len & 0xff);
    hdr[3] = type;
    hdr[4] = flags;
    hdr[5] = (uint8_t)((sid >> 24) & 0x7f);
    hdr[6] = (uint8_t)((sid >> 16) & 0xff);
    hdr[7] = (uint8_t)((sid >> 8) & 0xff);
    hdr[8] = (uint8_t)(sid & 0xff);
    if (out_append(h2, hdr, sizeof(hdr)) < 0) return -1;
    if (len > 0 && payload) {
        if (out_append(h2, payload, len) < 0) return -1;
    }
    return 0;
}

static int out_window_update(warp_h2 *h2, uint32_t sid, uint32_t inc) {
    uint8_t p[4] = {(uint8_t)((inc >> 24) & 0x7f), (uint8_t)((inc >> 16) & 0xff),
                     (uint8_t)((inc >> 8) & 0xff), (uint8_t)(inc & 0xff)};
    return out_frame(h2, H2_FRAME_WINDOW_UPDATE, 0, sid, p, sizeof(p));
}

/* ---------------- HPACK integers ---------------- */

size_t warp_h2_hpack_encode_int(uint8_t *out, size_t cap, int prefix_bits, uint32_t value) {
    if (!out || prefix_bits < 1 || prefix_bits > 8) return 0;
    uint32_t max = (1u << prefix_bits) - 1;
    if (value < max) {
        if (cap < 1) return 0;
        out[0] = (uint8_t)value;
        return 1;
    }
    if (cap < 1) return 0;
    out[0] = (uint8_t)max;
    value -= max;
    size_t n = 1;
    while (value >= 128) {
        if (n >= cap) return 0;
        out[n++] = (uint8_t)((value & 0x7f) | 0x80);
        value >>= 7;
    }
    if (n >= cap) return 0;
    out[n++] = (uint8_t)value;
    return n;
}

int warp_h2_hpack_decode_int(const uint8_t *buf, size_t len, int prefix_bits, uint32_t *out,
                              size_t *used) {
    if (!buf || len == 0 || prefix_bits < 1 || prefix_bits > 8 || !out || !used) return -1;
    uint32_t max = (1u << prefix_bits) - 1;
    uint32_t v = buf[0] & max;
    size_t n = 1;
    if (v < max) {
        *out = v;
        *used = n;
        return 0;
    }
    uint32_t shift = 0;
    while (n < len) {
        uint8_t b = buf[n++];
        if (shift > 28) return -1;
        v += (uint32_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            *out = v;
            *used = n;
            return 0;
        }
    }
    return -1;
}

/* ---------------- HPACK Huffman ---------------- */

typedef struct {
    int child[2];
    int sym;
} huff_node;

#define HUFF_TRIE_MAX 1024
static huff_node g_huff_trie[HUFF_TRIE_MAX];
static int g_huff_nodes;
static pthread_once_t g_huff_once = PTHREAD_ONCE_INIT;

static void huff_init(void) {
    for (int i = 0; i < HUFF_TRIE_MAX; i++) {
        g_huff_trie[i].child[0] = -1;
        g_huff_trie[i].child[1] = -1;
        g_huff_trie[i].sym = -1;
    }
    g_huff_nodes = 1;
    for (int s = 0; s < WARPC_HUFF_COUNT; s++) {
        uint32_t code = WARPC_HUFF_CODES[s];
        int bits = WARPC_HUFF_BITS[s];
        int node = 0;
        for (int i = bits - 1; i >= 0; i--) {
            int bit = (int)((code >> i) & 1u);
            int next = g_huff_trie[node].child[bit];
            if (next < 0) {
                if (g_huff_nodes >= HUFF_TRIE_MAX) break;
                next = g_huff_nodes++;
                g_huff_trie[node].child[bit] = next;
                g_huff_trie[next].child[0] = -1;
                g_huff_trie[next].child[1] = -1;
                g_huff_trie[next].sym = -1;
            }
            node = next;
        }
        g_huff_trie[node].sym = s;
    }
}

int warp_h2_huffman_decode(const uint8_t *in, size_t in_len, char *out, size_t out_cap,
                            size_t *out_len) {
    if (!in || !out || out_cap == 0) return -1;
    pthread_once(&g_huff_once, huff_init);
    int node = 0;
    size_t o = 0;
    for (size_t i = 0; i < in_len; i++) {
        uint8_t b = in[i];
        for (int bit = 7; bit >= 0; bit--) {
            int v = g_huff_trie[node].child[(b >> bit) & 1];
            if (v < 0) return -1;
            node = v;
            int sym = g_huff_trie[node].sym;
            if (sym >= 0) {
                if (sym == 256) return -1; /* EOS is not a valid symbol */
                if (o + 1 >= out_cap) return -1;
                out[o++] = (char)sym;
                node = 0;
            }
        }
    }
    out[o] = 0;
    if (out_len) *out_len = o;
    return 0;
}

/* ---------------- HPACK static/dynamic tables ---------------- */

typedef struct {
    const char *name;
    const char *value;
} hpack_static_entry;

static const hpack_static_entry HPACK_STATIC[61] = {
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""},
};

static void dyn_evict(warp_h2 *h2) {
    while (h2->dyn_size > h2->dyn_max && h2->dyn_count > 0) {
        h2_dyn_entry *e = &h2->dyn[h2->dyn_count - 1];
        h2->dyn_size -= e->size;
        free(e->name);
        free(e->value);
        h2->dyn_count--;
    }
}

static int dyn_insert(warp_h2 *h2, const char *name, const char *value) {
    size_t sz = strlen(name) + strlen(value) + 32;
    if (sz > h2->dyn_max) {
        /* RFC 7541 4.4: an entry larger than the table clears it. */
        while (h2->dyn_count > 0) {
            h2_dyn_entry *e = &h2->dyn[h2->dyn_count - 1];
            h2->dyn_size -= e->size;
            free(e->name);
            free(e->value);
            h2->dyn_count--;
        }
        h2->dyn_size = 0;
        return 0;
    }
    while (h2->dyn_size + sz > h2->dyn_max && h2->dyn_count > 0) {
        h2_dyn_entry *e = &h2->dyn[h2->dyn_count - 1];
        h2->dyn_size -= e->size;
        free(e->name);
        free(e->value);
        h2->dyn_count--;
    }
    if (h2->dyn_count >= H2_DYN_MAX_ENTRIES) {
        h2_dyn_entry *e = &h2->dyn[h2->dyn_count - 1];
        h2->dyn_size -= e->size;
        free(e->name);
        free(e->value);
        h2->dyn_count--;
    }
    memmove(&h2->dyn[1], &h2->dyn[0], (size_t)h2->dyn_count * sizeof(h2->dyn[0]));
    char *n = strdup(name);
    char *v = strdup(value);
    if (!n || !v) {
        free(n);
        free(v);
        return -1;
    }
    h2->dyn[0].name = n;
    h2->dyn[0].value = v;
    h2->dyn[0].size = sz;
    h2->dyn_count++;
    h2->dyn_size += sz;
    return 0;
}

static int hpack_lookup(const warp_h2 *h2, uint32_t index, const char **name,
                         const char **value) {
    if (index == 0) return -1;
    if (index <= 61) {
        *name = HPACK_STATIC[index - 1].name;
        *value = HPACK_STATIC[index - 1].value;
        return 0;
    }
    size_t di = (size_t)(index - 62);
    if (di < (size_t)h2->dyn_count) {
        *name = h2->dyn[di].name;
        *value = h2->dyn[di].value;
        return 0;
    }
    return -1;
}

static int h2_decode_string(const uint8_t **pos, size_t *left, char **out, char *err,
                             size_t errlen) {
    if (*left == 0) {
        snprintf(err, errlen, "truncated HPACK string");
        return -1;
    }
    int huff = ((*pos)[0] & 0x80) != 0;
    uint32_t slen = 0;
    size_t used = 0;
    if (warp_h2_hpack_decode_int(*pos, *left, 7, &slen, &used) < 0) {
        snprintf(err, errlen, "truncated HPACK string");
        return -1;
    }
    *pos += used;
    *left -= used;
    if ((size_t)slen > *left) {
        snprintf(err, errlen, "truncated HPACK string");
        return -1;
    }
    if (huff) {
        size_t cap = (size_t)slen * 8 / 5 + 8;
        char *buf = malloc(cap);
        if (!buf) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        size_t olen = 0;
        if (warp_h2_huffman_decode(*pos, slen, buf, cap, &olen) < 0) {
            free(buf);
            snprintf(err, errlen, "invalid HPACK Huffman string");
            return -1;
        }
        *out = buf;
    } else {
        char *buf = malloc((size_t)slen + 1);
        if (!buf) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        memcpy(buf, *pos, slen);
        buf[slen] = 0;
        *out = buf;
    }
    *pos += slen;
    *left -= slen;
    return 0;
}

static int h2_hpack_decode(warp_h2 *h2, const uint8_t *buf, size_t len) {
    const uint8_t *p = buf;
    size_t left = len;
    while (left > 0) {
        uint8_t b = p[0];
        if (b & 0x80) {
            uint32_t idx = 0;
            size_t used = 0;
            if (warp_h2_hpack_decode_int(p, left, 7, &idx, &used) < 0)
                return h2_fail(h2, "malformed HPACK indexed field");
            const char *n = NULL, *v = NULL;
            if (hpack_lookup(h2, idx, &n, &v) < 0)
                return h2_fail(h2, "HPACK index %u out of range", idx);
            if (h2->status == 0 && strcmp(n, ":status") == 0) h2->status = atoi(v);
            p += used;
            left -= used;
        } else if ((b & 0xc0) == 0x40 || (b & 0xf0) == 0x00 || (b & 0xf0) == 0x10) {
            int incremental = (b & 0xc0) == 0x40;
            int prefix = incremental ? 6 : 4;
            uint32_t idx = 0;
            size_t used = 0;
            if (warp_h2_hpack_decode_int(p, left, prefix, &idx, &used) < 0)
                return h2_fail(h2, "malformed HPACK literal field");
            p += used;
            left -= used;
            char *name = NULL, *value = NULL;
            if (idx > 0) {
                const char *n = NULL, *v = NULL;
                if (hpack_lookup(h2, idx, &n, &v) < 0)
                    return h2_fail(h2, "HPACK name index %u out of range", idx);
                name = strdup(n);
                if (!name) return h2_fail(h2, "out of memory");
            } else if (h2_decode_string(&p, &left, &name, h2->last_error,
                                        sizeof(h2->last_error)) < 0) {
                h2->failed = 1;
                return -1;
            }
            if (h2_decode_string(&p, &left, &value, h2->last_error,
                                  sizeof(h2->last_error)) < 0) {
                free(name);
                h2->failed = 1;
                return -1;
            }
            if (h2->status == 0 && name && strcmp(name, ":status") == 0) h2->status = atoi(value);
            if (incremental && name && value) {
                if (dyn_insert(h2, name, value) < 0) {
                    free(name);
                    free(value);
                    return h2_fail(h2, "out of memory");
                }
            }
            free(name);
            free(value);
        } else if ((b & 0xe0) == 0x20) {
            uint32_t sz = 0;
            size_t used = 0;
            if (warp_h2_hpack_decode_int(p, left, 5, &sz, &used) < 0)
                return h2_fail(h2, "malformed HPACK table size update");
            h2->dyn_max = sz;
            dyn_evict(h2);
            p += used;
            left -= used;
        } else {
            return h2_fail(h2, "invalid HPACK representation 0x%02x", b);
        }
    }
    return 0;
}

/* ---------------- pending DATA / flow control ---------------- */

static int pending_append(warp_h2 *h2, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    if (h2->pending_len - h2->pending_off + len > H2_MAX_PENDING_DATA) return -1;
    if (h2->pending_off > 0 && h2->pending_len + len > h2->pending_cap) {
        memmove(h2->pending, h2->pending + h2->pending_off, h2->pending_len - h2->pending_off);
        h2->pending_len -= h2->pending_off;
        h2->pending_off = 0;
    }
    if (h2->pending_len + len > h2->pending_cap) {
        size_t cap = h2->pending_cap ? h2->pending_cap : 4096;
        while (cap < h2->pending_len + len) cap *= 2;
        uint8_t *nb = realloc(h2->pending, cap);
        if (!nb) return -1;
        h2->pending = nb;
        h2->pending_cap = cap;
    }
    memcpy(h2->pending + h2->pending_len, data, len);
    h2->pending_len += len;
    return 0;
}

static int h2_flush_data(warp_h2 *h2) {
    while (h2->pending_off < h2->pending_len && h2->stream_id > 0) {
        int64_t win = h2->peer_conn_window < h2->peer_stream_window
                           ? h2->peer_conn_window
                           : h2->peer_stream_window;
        if (win <= 0) break;
        size_t max = h2->peer_max_frame_size ? h2->peer_max_frame_size
                                              : H2_DEFAULT_MAX_FRAME_SIZE;
        size_t avail = h2->pending_len - h2->pending_off;
        size_t chunk = avail < max ? avail : max;
        if ((int64_t)chunk > win) chunk = (size_t)win;
        if (chunk == 0) break;
        if (out_frame(h2, H2_FRAME_DATA, 0, (uint32_t)h2->stream_id,
                       h2->pending + h2->pending_off, chunk) < 0)
            return h2_fail(h2, "outgoing buffer full");
        h2->peer_conn_window -= (int64_t)chunk;
        h2->peer_stream_window -= (int64_t)chunk;
        h2->pending_off += chunk;
    }
    if (h2->pending_off == h2->pending_len) {
        h2->pending_off = 0;
        h2->pending_len = 0;
    }
    return 0;
}

/* ---------------- frame handling ---------------- */

static int h2_handle_headers(warp_h2 *h2, uint8_t type, uint8_t flags, uint32_t sid,
                              const uint8_t *payload, uint32_t flen) {
    if (sid != (uint32_t)h2->stream_id) return 0;
    const uint8_t *hp = payload;
    uint32_t hlen = flen;
    if (type == H2_FRAME_HEADERS) {
        if (flags & H2_FLAG_PADDED) {
            if (hlen < 1) return h2_fail(h2, "malformed HEADERS frame");
            uint8_t pad = hp[0];
            hp++;
            hlen--;
            if (pad > hlen) return h2_fail(h2, "malformed HEADERS frame");
            hlen -= pad;
        }
        if (flags & H2_FLAG_PRIORITY) {
            if (hlen < 5) return h2_fail(h2, "malformed HEADERS frame");
            hp += 5;
            hlen -= 5;
        }
        if (flags & H2_FLAG_END_STREAM) h2->stream_end_stream = 1;
    }
    if (h2->hdr_len + hlen > H2_MAX_HDR_BLOCK)
        return h2_fail(h2, "header block too large");
    if (h2->hdr_len + hlen > h2->hdr_cap) {
        size_t cap = h2->hdr_cap ? h2->hdr_cap : 4096;
        while (cap < h2->hdr_len + hlen) cap *= 2;
        uint8_t *nb = realloc(h2->hdr, cap);
        if (!nb) return h2_fail(h2, "out of memory");
        h2->hdr = nb;
        h2->hdr_cap = cap;
    }
    memcpy(h2->hdr + h2->hdr_len, hp, hlen);
    h2->hdr_len += hlen;

    if (!(flags & H2_FLAG_END_HEADERS)) return 0;
    if (h2_hpack_decode(h2, h2->hdr, h2->hdr_len) < 0) {
        h2->hdr_len = 0;
        return -1;
    }
    h2->hdr_len = 0;
    if (h2->status != 0 && (h2->status < 200 || h2->status >= 300))
        return h2_fail(h2, "CONNECT-IP rejected: HTTP %d", h2->status);
    if (h2->stream_end_stream) {
        if (h2->status == 0)
            return h2_fail(h2, "CONNECT-IP stream closed before response");
        return h2_fail(h2, "CONNECT-IP stream closed by server");
    }
    return 0;
}

static int h2_handle_frame(warp_h2 *h2, uint8_t type, uint8_t flags, uint32_t sid,
                            const uint8_t *payload, uint32_t flen) {
    switch (type) {
        case H2_FRAME_SETTINGS: {
            if (flags & H2_FLAG_ACK) return 0;
            if (flen % 6 != 0) return h2_fail(h2, "malformed SETTINGS frame");
            for (uint32_t i = 0; i + 6 <= flen; i += 6) {
                uint16_t id = (uint16_t)(((uint16_t)payload[i] << 8) | payload[i + 1]);
                uint32_t v = ((uint32_t)payload[i + 2] << 24) |
                              ((uint32_t)payload[i + 3] << 16) |
                              ((uint32_t)payload[i + 4] << 8) | payload[i + 5];
                if (id == H2_SETTINGS_INITIAL_WINDOW_SIZE) {
                    int64_t delta = (int64_t)v - (int64_t)h2->peer_initial_window;
                    h2->peer_initial_window = v;
                    h2->peer_stream_window += delta;
                    if (h2->peer_stream_window < 0) h2->peer_stream_window = 0;
                } else if (id == H2_SETTINGS_MAX_FRAME_SIZE) {
                    if (v >= 16384 && v <= 16777215) h2->peer_max_frame_size = v;
                } else if (id == H2_SETTINGS_HEADER_TABLE_SIZE) {
                    /* Encoder does not use the dynamic table. */
                } else if (id == H2_SETTINGS_ENABLE_CONNECT_PROTOCOL) {
                    /* Informational. */
                }
            }
            if (out_frame(h2, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, NULL, 0) < 0)
                return h2_fail(h2, "outgoing buffer full");
            return h2_flush_data(h2);
        }
        case H2_FRAME_PING:
            if (!(flags & H2_FLAG_ACK) && flen == 8) {
                if (out_frame(h2, H2_FRAME_PING, H2_FLAG_ACK, 0, payload, 8) < 0)
                    return h2_fail(h2, "outgoing buffer full");
            }
            return 0;
        case H2_FRAME_DATA: {
            uint32_t orig_flen = flen;
            const uint8_t *hp = payload;
            if (flags & H2_FLAG_PADDED) {
                if (flen < 1) return h2_fail(h2, "malformed DATA frame");
                uint8_t pad = hp[0];
                hp++;
                flen--;
                if (pad > flen) return h2_fail(h2, "malformed DATA frame");
                flen -= pad;
            }
            if (sid == (uint32_t)h2->stream_id && flen > 0 && h2->on_data)
                h2->on_data(h2->ctx, hp, flen);
            if (sid != 0 && orig_flen > 0) {
                /* Replenish both windows so a long-lived tunnel never stalls. */
                if (out_window_update(h2, 0, orig_flen) < 0 ||
                    out_window_update(h2, sid, orig_flen) < 0)
                    return h2_fail(h2, "outgoing buffer full");
            }
            if (flags & H2_FLAG_END_STREAM)
                return h2_fail(h2, "CONNECT-IP stream closed by server");
            return 0;
        }
        case H2_FRAME_HEADERS:
        case H2_FRAME_CONTINUATION:
            return h2_handle_headers(h2, type, flags, sid, payload, flen);
        case H2_FRAME_WINDOW_UPDATE: {
            if (flen != 4) return h2_fail(h2, "malformed WINDOW_UPDATE frame");
            uint32_t inc = (((uint32_t)payload[0] << 24) | ((uint32_t)payload[1] << 16) |
                             ((uint32_t)payload[2] << 8) | payload[3]) &
                            0x7fffffffu;
            if (inc == 0) return h2_fail(h2, "invalid WINDOW_UPDATE increment");
            if (sid == 0)
                h2->peer_conn_window += inc;
            else if (sid == (uint32_t)h2->stream_id)
                h2->peer_stream_window += inc;
            return h2_flush_data(h2);
        }
        case H2_FRAME_RST_STREAM:
            if (sid == (uint32_t)h2->stream_id) return h2_fail(h2, "HTTP/2 stream reset");
            return 0;
        case H2_FRAME_GOAWAY:
            return h2_fail(h2, "server sent GOAWAY");
        default:
            return 0; /* PRIORITY, PUSH_PROMISE and unknown frames are ignored */
    }
}

int warp_h2_recv(warp_h2 *h2, const uint8_t *data, size_t len) {
    if (!h2 || !data) return -1;
    if (h2->failed) return -1;
    if (len == 0) return 0;
    if (h2->in_len + len > H2_MAX_IN_BUF)
        return h2_fail(h2, "incoming buffer overflow");
    if (h2->in_len + len > h2->in_cap) {
        size_t cap = h2->in_cap ? h2->in_cap : 4096;
        while (cap < h2->in_len + len) cap *= 2;
        uint8_t *nb = realloc(h2->in, cap);
        if (!nb) return h2_fail(h2, "out of memory");
        h2->in = nb;
        h2->in_cap = cap;
    }
    memcpy(h2->in + h2->in_len, data, len);
    h2->in_len += len;

    while (h2->in_len >= 9) {
        const uint8_t *p = h2->in;
        uint32_t flen = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
        uint8_t type = p[3];
        uint8_t flags = p[4];
        uint32_t sid =
            (((uint32_t)p[5] << 24) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 8) |
             p[8]) &
            0x7fffffffu;
        if (flen > H2_MAX_FRAME_LEN) return h2_fail(h2, "HTTP/2 frame too large");
        if (h2->in_len < (size_t)9 + flen) break;
        if (h2_handle_frame(h2, type, flags, sid, p + 9, flen) < 0) return -1;
        size_t total = (size_t)9 + flen;
        if (h2->in_len > total)
            memmove(h2->in, h2->in + total, h2->in_len - total);
        h2->in_len -= total;
    }
    return 0;
}

/* ---------------- request building ---------------- */

static int out_string(warp_h2 *h2, const char *s) {
    size_t len = s ? strlen(s) : 0;
    uint8_t lbuf[8];
    size_t n = warp_h2_hpack_encode_int(lbuf, sizeof(lbuf), 7, (uint32_t)len);
    if (n == 0) return -1;
    if (out_append(h2, lbuf, n) < 0) return -1;
    if (len > 0 && out_append(h2, s, len) < 0) return -1;
    return 0;
}

int warp_h2_submit_connect(warp_h2 *h2, const warp_h2_header *headers, size_t nheaders) {
    if (!h2) return -1;
    if (h2->stream_id > 0) return -1;
    static const uint8_t preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if (out_append(h2, preface, sizeof(preface) - 1) < 0)
        return h2_fail(h2, "outgoing buffer full");
    uint8_t settings[12] = {
        0x00, 0x04, (uint8_t)(H2_OUR_WINDOW >> 24), (uint8_t)(H2_OUR_WINDOW >> 16),
        (uint8_t)(H2_OUR_WINDOW >> 8), (uint8_t)(H2_OUR_WINDOW & 0xff),
        0x00, 0x08, 0x00, 0x00, 0x00, 0x01,
    };
    if (out_frame(h2, H2_FRAME_SETTINGS, 0, 0, settings, sizeof(settings)) < 0 ||
        out_window_update(h2, 0, H2_OUR_WINDOW) < 0)
        return h2_fail(h2, "outgoing buffer full");

    /* HPACK literal header fields without indexing, new names (no Huffman). */
    size_t start = h2->out_len;
    for (size_t i = 0; i < nheaders; i++) {
        const char *name = headers[i].name ? headers[i].name : "";
        const char *value = headers[i].value ? headers[i].value : "";
        if (out_append(h2, "\x00", 1) < 0 || out_string(h2, name) < 0 ||
            out_string(h2, value) < 0) {
            h2->out_len = start;
            return h2_fail(h2, "outgoing buffer full");
        }
    }
    size_t block_len = h2->out_len - start;
    if (block_len > H2_DEFAULT_MAX_FRAME_SIZE) {
        /* Our fixed CONNECT header set is tiny; guard anyway. */
        h2->out_len = start;
        return h2_fail(h2, "CONNECT headers too large");
    }
    /* out_frame appends after existing data; rebuild: move the header block
     * after the HEADERS frame header by writing header first into a temp. */
    uint8_t *block = malloc(block_len ? block_len : 1);
    if (!block) return h2_fail(h2, "out of memory");
    memcpy(block, h2->out + start, block_len);
    h2->out_len = start;
    if (out_frame(h2, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, 1, block, block_len) < 0) {
        free(block);
        return h2_fail(h2, "outgoing buffer full");
    }
    free(block);

    h2->stream_id = 1;
    h2->peer_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE;
    h2->peer_initial_window = H2_DEFAULT_WINDOW;
    h2->peer_conn_window = H2_DEFAULT_WINDOW;
    h2->peer_stream_window = H2_DEFAULT_WINDOW;
    return h2->stream_id;
}

int warp_h2_submit_data(warp_h2 *h2, const uint8_t *data, size_t len) {
    if (!h2 || h2->failed || h2->stream_id <= 0) return -1;
    if (len == 0) return 0;
    if (!data) return -1;
    if (pending_append(h2, data, len) < 0) return h2_fail(h2, "MASQUE pending data overflow");
    return h2_flush_data(h2);
}

int warp_h2_send(warp_h2 *h2, uint8_t *buf, size_t cap, size_t *out_len) {
    if (!h2 || !buf || !out_len) return -1;
    size_t n = h2->out_len < cap ? h2->out_len : cap;
    if (n > 0) memcpy(buf, h2->out, n);
    if (n < h2->out_len) memmove(h2->out, h2->out + n, h2->out_len - n);
    h2->out_len -= n;
    *out_len = n;
    return 0;
}

warp_h2 *warp_h2_new(warp_h2_data_cb on_data, void *ctx) {
    warp_h2 *h2 = calloc(1, sizeof(*h2));
    if (!h2) return NULL;
    h2->on_data = on_data;
    h2->ctx = ctx;
    h2->stream_id = -1;
    h2->peer_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE;
    h2->peer_initial_window = H2_DEFAULT_WINDOW;
    h2->peer_conn_window = H2_DEFAULT_WINDOW;
    h2->peer_stream_window = H2_DEFAULT_WINDOW;
    h2->dyn_max = 4096;
    return h2;
}

void warp_h2_free(warp_h2 *h2) {
    if (!h2) return;
    for (int i = 0; i < h2->dyn_count; i++) {
        free(h2->dyn[i].name);
        free(h2->dyn[i].value);
    }
    free(h2->out);
    free(h2->pending);
    free(h2->in);
    free(h2->hdr);
    free(h2);
}

int warp_h2_status(const warp_h2 *h2) { return h2 ? h2->status : 0; }
int warp_h2_failed(const warp_h2 *h2) { return h2 ? h2->failed : 1; }
const char *warp_h2_error(const warp_h2 *h2) {
    if (!h2) return "no HTTP/2 session";
    return h2->last_error[0] ? h2->last_error : "";
}
int warp_h2_stream_id(const warp_h2 *h2) { return h2 ? h2->stream_id : -1; }
size_t warp_h2_pending_send(const warp_h2 *h2) { return h2 ? h2->out_len : 0; }
size_t warp_h2_pending_data(const warp_h2 *h2) {
    return h2 ? h2->pending_len - h2->pending_off : 0;
}
