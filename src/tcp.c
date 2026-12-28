#include "tcp.h"
#include "util.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
    TCP_FIN = 0x01,
    TCP_SYN = 0x02,
    TCP_RST = 0x04,
    TCP_PSH = 0x08,
    TCP_ACK = 0x10,
    TCP_URG = 0x20
};

enum {
    TCP_CLOSED = 0,
    TCP_SYN_SENT,
    TCP_ESTABLISHED,
    TCP_FIN_WAIT_1,
    TCP_FIN_WAIT_2,
    TCP_CLOSE_WAIT,
    TCP_CLOSING,
    TCP_LAST_ACK,
    TCP_TIME_WAIT
};

typedef struct tcp_ooo {
    uint32_t seq;
    size_t len;
    uint8_t *data;
    struct tcp_ooo *next;
} tcp_ooo;

struct warp_tcp_conn {
    warp_tcp_stack *stack;
    warp_tcp_conn *next;

    int family;
    uint8_t local_ip[16];
    uint8_t remote_ip[16];
    uint16_t local_port;
    uint16_t remote_port;

    int state;
    int error;
    int orphan;
    int app_closed;

    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t snd_wnd;
    uint32_t rcv_nxt;
    uint32_t fin_seq;
    int fin_queued;
    int fin_sent;
    int fin_acked;
    int peer_fin_seen;
    int recv_eof;
    uint32_t peer_fin_seq;

    uint16_t peer_mss;
    uint32_t cwnd;
    uint32_t ssthresh;
    uint8_t local_scale;
    uint8_t peer_scale;
    uint32_t adv_win;

    uint8_t *sbuf;
    size_t sbuf_len;
    size_t sbuf_cap;

    uint8_t *rbuf;
    size_t rlen;
    size_t rcap;

    uint64_t rto_ms;
    uint64_t rto_deadline;
    int retries;
    uint64_t close_deadline;

    tcp_ooo *ooo;
    size_t ooo_count;
};

/* ---------------- helpers ---------------- */

static uint16_t get16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static int seq_lt(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static int seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }
static int seq_gt(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }

static uint32_t csum_add(uint32_t sum, const uint8_t *p, size_t len) {
    while (len >= 2) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2;
        len -= 2;
    }
    if (len) sum += (uint32_t)p[0] << 8;
    return sum;
}

static uint16_t csum_finish(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint32_t tcp_pseudo_sum(int family, const uint8_t *src, const uint8_t *dst,
                               size_t tcp_len) {
    uint32_t sum = 0;
    if (family == 6) {
        sum = csum_add(sum, src, 16);
        sum = csum_add(sum, dst, 16);
        sum += (uint32_t)((tcp_len >> 16) & 0xffff);
        sum += (uint32_t)(tcp_len & 0xffff);
        sum += 6;
    } else {
        sum = csum_add(sum, src, 4);
        sum = csum_add(sum, dst, 4);
        sum += 6;
        sum += (uint32_t)tcp_len;
    }
    return sum;
}

static void wait_cond_until(warp_tcp_stack *s, uint64_t deadline_ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(deadline_ms / 1000);
    ts.tv_nsec = (long)(deadline_ms % 1000) * 1000000L;
    pthread_cond_timedwait(s->cond, s->mu, &ts);
}

static uint32_t tcp_window(const warp_tcp_conn *c) {
    size_t avail = WARP_TCP_RBUF_CAP - c->rlen;
    uint32_t max = 65535u << c->local_scale;
    if (avail > max) avail = max;
    return (uint32_t)avail;
}

static uint16_t tcp_window_field(const warp_tcp_conn *c) {
    return (uint16_t)(tcp_window(c) >> c->local_scale);
}

static void parse_syn_opts(const uint8_t *opts, size_t len, uint16_t *mss_out,
                           int *ws_out) {
    *mss_out = 0;
    *ws_out = -1;
    size_t i = 0;
    while (i < len) {
        uint8_t kind = opts[i];
        if (kind == 0) break;
        if (kind == 1) {
            i++;
            continue;
        }
        if (i + 1 >= len) break;
        uint8_t olen = opts[i + 1];
        if (olen < 2 || i + olen > len) break;
        if (kind == 2 && olen == 4) {
            *mss_out = get16(opts + i + 2);
        } else if (kind == 3 && olen == 3) {
            int sh = opts[i + 2];
            if (sh > 14) sh = 14;
            *ws_out = sh;
        }
        i += olen;
    }
}

/* ---------------- segment sending ---------------- */

static int send_tcp_raw(warp_tcp_conn *c, uint32_t seq, uint32_t ack, uint8_t flags,
                        const uint8_t *options, size_t optlen, const uint8_t *payload,
                        size_t plen, uint16_t win) {
    warp_tcp_stack *s = c->stack;
    size_t thlen = 20 + optlen;
    size_t seglen = thlen + plen;
    uint8_t seg[1600];
    if (seglen > sizeof(seg)) return -1;

    memset(seg, 0, 20);
    put16(seg + 0, c->local_port);
    put16(seg + 2, c->remote_port);
    put32(seg + 4, seq);
    put32(seg + 8, ack);
    seg[12] = (uint8_t)((thlen / 4) << 4);
    seg[13] = flags;
    put16(seg + 14, win);
    if (optlen) memcpy(seg + 20, options, optlen);
    if (plen) memcpy(seg + thlen, payload, plen);

    put16(seg + 16, 0);
    uint32_t sum = tcp_pseudo_sum(c->family, c->local_ip, c->remote_ip, seglen);
    sum = csum_add(sum, seg, seglen);
    put16(seg + 16, csum_finish(sum));

    uint8_t pkt[1700];
    size_t iphlen;
    if (c->family == 6) {
        iphlen = 40;
        memset(pkt, 0, 40);
        pkt[0] = 0x60;
        put16(pkt + 4, (uint16_t)seglen);
        pkt[6] = 6;
        pkt[7] = 64;
        memcpy(pkt + 8, c->local_ip, 16);
        memcpy(pkt + 24, c->remote_ip, 16);
    } else {
        iphlen = 20;
        memset(pkt, 0, 20);
        pkt[0] = 0x45;
        put16(pkt + 2, (uint16_t)(20 + seglen));
        s->ip_id++;
        put16(pkt + 4, s->ip_id);
        put16(pkt + 6, 0x4000);
        pkt[8] = 64;
        pkt[9] = 6;
        memcpy(pkt + 12, c->local_ip, 4);
        memcpy(pkt + 16, c->remote_ip, 4);
        put16(pkt + 10, 0);
        put16(pkt + 10, csum_finish(csum_add(0, pkt, 20)));
    }
    memcpy(pkt + iphlen, seg, seglen);
    if (!s->send) return -1;
    return s->send(s->send_ctx, pkt, iphlen + seglen);
}

static void send_syn(warp_tcp_conn *c) {
    uint8_t opts[8] = {2, 4, (uint8_t)(WARP_TCP_MSS >> 8), (uint8_t)(WARP_TCP_MSS & 0xff),
                       1, 3, 3, (uint8_t)WARP_TCP_WSCALE};
    send_tcp_raw(c, c->snd_una, 0, TCP_SYN, opts, sizeof(opts), NULL, 0,
                 tcp_window_field(c));
}

static void tcp_send_ack(warp_tcp_conn *c, uint64_t now) {
    (void)now;
    send_tcp_raw(c, c->snd_nxt, c->rcv_nxt, TCP_ACK, NULL, 0, NULL, 0,
                 tcp_window_field(c));
    c->adv_win = tcp_window(c);
}

/* ---------------- buffers / out-of-order ---------------- */

static int rbuf_append(warp_tcp_conn *c, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    if (c->rlen + len > WARP_TCP_RBUF_CAP) return -1;
    if (c->rlen + len > c->rcap) {
        size_t ncap = c->rcap ? c->rcap : 16384;
        while (ncap < c->rlen + len) ncap *= 2;
        if (ncap > WARP_TCP_RBUF_CAP) ncap = WARP_TCP_RBUF_CAP;
        if (ncap < c->rlen + len) return -1;
        uint8_t *nb = realloc(c->rbuf, ncap);
        if (!nb) return -1;
        c->rbuf = nb;
        c->rcap = ncap;
    }
    memcpy(c->rbuf + c->rlen, data, len);
    c->rlen += len;
    return 0;
}

static void ooo_insert(warp_tcp_conn *c, uint32_t seq, const uint8_t *data, size_t len) {
    if (len == 0 || c->ooo_count >= 512) return;
    tcp_ooo *node = calloc(1, sizeof(*node));
    if (!node) return;
    node->data = malloc(len);
    if (!node->data) {
        free(node);
        return;
    }
    memcpy(node->data, data, len);
    node->seq = seq;
    node->len = len;
    tcp_ooo **pp = &c->ooo;
    while (*pp && seq_lt((*pp)->seq, seq)) pp = &(*pp)->next;
    if (*pp && (*pp)->seq == seq) {
        free(node->data);
        free(node);
        return;
    }
    node->next = *pp;
    *pp = node;
    c->ooo_count++;
}

static void ooo_drain(warp_tcp_conn *c) {
    while (c->ooo && seq_le(c->ooo->seq, c->rcv_nxt)) {
        tcp_ooo *node = c->ooo;
        c->ooo = node->next;
        c->ooo_count--;
        uint32_t end = node->seq + (uint32_t)node->len;
        if (seq_gt(end, c->rcv_nxt)) {
            size_t trim = (size_t)(c->rcv_nxt - node->seq);
            rbuf_append(c, node->data + trim, node->len - trim);
            c->rcv_nxt = end;
        }
        free(node->data);
        free(node);
    }
}

/* ---------------- output path ---------------- */

static void tcp_output(warp_tcp_conn *c, uint64_t now) {
    if (c->state != TCP_ESTABLISHED && c->state != TCP_CLOSE_WAIT &&
        c->state != TCP_FIN_WAIT_1 && c->state != TCP_LAST_ACK)
        return;
    for (;;) {
        if (c->fin_sent) break;
        uint32_t in_flight = c->snd_nxt - c->snd_una;
        size_t sent = in_flight;
        if (sent >= c->sbuf_len) break;
        if (in_flight >= c->snd_wnd || in_flight >= c->cwnd) break;
        uint32_t room = c->snd_wnd - in_flight;
        uint32_t croom = c->cwnd - in_flight;
        if (room > croom) room = croom;
        size_t seg = c->sbuf_len - sent;
        if (seg > c->peer_mss) seg = c->peer_mss;
        if (seg > room) seg = room;
        if (seg == 0) break;
        uint8_t flags = TCP_ACK;
        if (sent + seg == c->sbuf_len) flags |= TCP_PSH;
        send_tcp_raw(c, c->snd_una + (uint32_t)sent, c->rcv_nxt, flags, NULL, 0,
                     c->sbuf + sent, seg, tcp_window_field(c));
        c->snd_nxt += (uint32_t)seg;
        if (c->rto_deadline == 0) c->rto_deadline = now + c->rto_ms;
    }
    if (c->fin_queued && !c->fin_sent &&
        (c->snd_nxt - c->snd_una) >= (uint32_t)c->sbuf_len) {
        c->fin_seq = c->snd_nxt;
        send_tcp_raw(c, c->fin_seq, c->rcv_nxt, TCP_FIN | TCP_ACK, NULL, 0, NULL, 0,
                     tcp_window_field(c));
        c->snd_nxt++;
        c->fin_sent = 1;
        if (c->rto_deadline == 0) c->rto_deadline = now + c->rto_ms;
        if (c->state == TCP_ESTABLISHED || c->state == TCP_CLOSE_WAIT) {
            /* ESTABLISHED (we initiated close) -> FIN_WAIT_1;
             * CLOSE_WAIT (peer already closed) -> LAST_ACK. */
            c->state = (c->state == TCP_CLOSE_WAIT) ? TCP_LAST_ACK : TCP_FIN_WAIT_1;
        }
    }
}

/* ---------------- connection list ---------------- */

static void conn_free(warp_tcp_conn *c) {
    if (!c) return;
    free(c->sbuf);
    free(c->rbuf);
    while (c->ooo) {
        tcp_ooo *n = c->ooo;
        c->ooo = n->next;
        free(n->data);
        free(n);
    }
    free(c);
}

static void conn_remove_free(warp_tcp_stack *s, warp_tcp_conn *c) {
    warp_tcp_conn **pp = &s->conns;
    while (*pp) {
        if (*pp == c) {
            *pp = c->next;
            conn_free(c);
            return;
        }
        pp = &(*pp)->next;
    }
    conn_free(c);
}

static uint16_t rand16(void) {
    uint16_t v = 0;
    random_bytes(&v, sizeof(v));
    return v;
}

static uint16_t alloc_port(warp_tcp_stack *s) {
    if (s->next_port < 32768) s->next_port = (uint16_t)(32768 + (rand16() % 28000));
    for (int tries = 0; tries < 2000; tries++) {
        uint16_t p = s->next_port++;
        if (s->next_port < 32768) s->next_port = 32768;
        int used = 0;
        for (warp_tcp_conn *c = s->conns; c; c = c->next) {
            if (c->local_port == p) {
                used = 1;
                break;
            }
        }
        if (!used) return p;
    }
    return s->next_port++;
}

static warp_tcp_conn *find_conn(warp_tcp_stack *s, int family, const uint8_t *local_ip,
                                uint16_t local_port, const uint8_t *remote_ip,
                                uint16_t remote_port) {
    size_t alen = family == 6 ? 16 : 4;
    for (warp_tcp_conn *c = s->conns; c; c = c->next) {
        if (c->family != family || c->local_port != local_port ||
            c->remote_port != remote_port)
            continue;
        if (memcmp(c->local_ip, local_ip, alen) == 0 &&
            memcmp(c->remote_ip, remote_ip, alen) == 0)
            return c;
    }
    return NULL;
}

static void send_rst_unknown(warp_tcp_stack *s, int family, const uint8_t *local_ip,
                             const uint8_t *remote_ip, uint16_t local_port,
                             uint16_t remote_port, uint32_t seq, uint32_t ack,
                             uint8_t flags, size_t plen) {
    warp_tcp_conn tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.stack = s;
    tmp.family = family;
    size_t alen = family == 6 ? 16 : 4;
    memcpy(tmp.local_ip, local_ip, alen);
    memcpy(tmp.remote_ip, remote_ip, alen);
    tmp.local_port = local_port;
    tmp.remote_port = remote_port;
    tmp.rcv_nxt = seq + (uint32_t)plen + ((flags & TCP_SYN) ? 1 : 0) + ((flags & TCP_FIN) ? 1 : 0);
    tmp.snd_nxt = (flags & TCP_ACK) ? ack : 0;
    if (flags & TCP_ACK) {
        send_tcp_raw(&tmp, ack, 0, TCP_RST, NULL, 0, NULL, 0, 0);
    } else {
        send_tcp_raw(&tmp, 0, tmp.rcv_nxt, TCP_RST | TCP_ACK, NULL, 0, NULL, 0, 0);
    }
}

/* ---------------- input path ---------------- */

static void tcp_input_segment(warp_tcp_stack *s, int family, const uint8_t *src,
                              const uint8_t *dst, const uint8_t *seg, size_t seglen,
                              uint64_t now) {
    if (seglen < 20) return;
    size_t thlen = (size_t)(seg[12] >> 4) * 4;
    if (thlen < 20 || thlen > seglen) return;

    uint32_t sum = tcp_pseudo_sum(family, src, dst, seglen);
    sum = csum_add(sum, seg, seglen);
    if (csum_finish(sum) != 0) return;

    uint16_t sport = get16(seg + 0);
    uint16_t dport = get16(seg + 2);
    uint32_t seq = get32(seg + 4);
    uint32_t ack = get32(seg + 8);
    uint8_t flags = seg[13];
    uint16_t win = get16(seg + 14);
    const uint8_t *opts = seg + 20;
    size_t optlen = thlen - 20;
    const uint8_t *payload = seg + thlen;
    size_t plen = seglen - thlen;

    warp_tcp_conn *c = find_conn(s, family, dst, dport, src, sport);
    if (!c) {
        if (!(flags & TCP_RST))
            send_rst_unknown(s, family, dst, src, dport, sport, seq, ack, flags, plen);
        return;
    }

    if (flags & TCP_RST) {
        c->error = ECONNRESET;
        c->state = TCP_CLOSED;
        c->recv_eof = 1;
        c->rto_deadline = 0;
        c->fin_acked = 0;
        pthread_cond_broadcast(s->cond);
        return;
    }

    if (c->state == TCP_CLOSED || c->state == TCP_TIME_WAIT) return;

    if (c->state == TCP_SYN_SENT) {
        if ((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) && ack == c->snd_nxt) {
            uint16_t mss = 0;
            int ws = -1;
            parse_syn_opts(opts, optlen, &mss, &ws);
            if (mss < 64 || mss > WARP_TCP_MSS) mss = WARP_TCP_MSS;
            c->peer_mss = mss;
            c->peer_scale = ws >= 0 ? (uint8_t)ws : 0;
            c->snd_wnd = win;
            c->snd_una = ack;
            c->snd_nxt = ack;
            c->rcv_nxt = seq + 1;
            c->state = TCP_ESTABLISHED;
            c->rto_deadline = 0;
            c->retries = 0;
            c->rto_ms = 800;
            c->cwnd = 16u * c->peer_mss;
            c->ssthresh = 64u * c->peer_mss;
            c->adv_win = tcp_window(c);
            tcp_send_ack(c, now);
            pthread_cond_broadcast(s->cond);
        }
        return;
    }

    if (flags & TCP_SYN) {
        tcp_send_ack(c, now);
        return;
    }
    if (!(flags & TCP_ACK)) return;

    /* ACK processing. */
    if (seq_gt(ack, c->snd_una) && seq_le(ack, c->snd_nxt)) {
        uint32_t acked_total = ack - c->snd_una;
        uint32_t data_old = (uint32_t)c->sbuf_len;
        uint32_t data_acked = acked_total < data_old ? acked_total : data_old;
        int fin_acked_now = 0;
        if (data_acked > 0) {
            memmove(c->sbuf, c->sbuf + data_acked, c->sbuf_len - data_acked);
            c->sbuf_len -= data_acked;
        }
        if (c->fin_sent && !c->fin_acked && ack == c->fin_seq + 1) {
            c->fin_acked = 1;
            fin_acked_now = 1;
        }
        c->snd_una = ack;
        if (data_acked > 0) {
            c->retries = 0;
            c->rto_ms = 800;
            if (c->cwnd < c->ssthresh) {
                c->cwnd += data_acked;
            } else if (c->cwnd > 0) {
                uint32_t inc = ((uint32_t)c->peer_mss * c->peer_mss) / c->cwnd;
                if (inc < 1) inc = 1;
                c->cwnd += inc;
            }
            if (c->cwnd > 4u * 65535u) c->cwnd = 4u * 65535u;
            pthread_cond_broadcast(s->cond);
        }
        if (fin_acked_now) {
            if (c->state == TCP_FIN_WAIT_1) {
                c->state = c->recv_eof ? TCP_TIME_WAIT : TCP_FIN_WAIT_2;
                if (c->state == TCP_TIME_WAIT) c->close_deadline = now + 3000;
            } else if (c->state == TCP_CLOSING) {
                c->state = TCP_TIME_WAIT;
                c->close_deadline = now + 3000;
            } else if (c->state == TCP_LAST_ACK) {
                c->state = TCP_CLOSED;
            }
            pthread_cond_broadcast(s->cond);
        }
        int has_unacked = (c->sbuf_len > 0) || (c->fin_sent && !c->fin_acked);
        if (!has_unacked) {
            c->rto_deadline = 0;
            c->retries = 0;
        } else if (c->rto_deadline == 0) {
            c->rto_deadline = now + c->rto_ms;
        }
    }
    c->snd_wnd = (uint32_t)win << c->peer_scale;

    /* Data and FIN processing. */
    uint32_t rcv_win = tcp_window(c);
    uint32_t seg_end = seq + (uint32_t)plen;
    if (flags & TCP_FIN) {
        if (!c->peer_fin_seen) {
            c->peer_fin_seen = 1;
            c->peer_fin_seq = seg_end;
        }
    }
    if (plen > 0) {
        int duplicate = seq_le(seg_end, c->rcv_nxt);
        int beyond = seq_gt(seq, c->rcv_nxt + rcv_win);
        if (!duplicate && !beyond) {
            uint32_t dseq = seq;
            const uint8_t *dptr = payload;
            size_t dlen = plen;
            if (seq_lt(dseq, c->rcv_nxt)) {
                uint32_t trim = c->rcv_nxt - dseq;
                dseq += trim;
                dptr += trim;
                dlen -= trim;
            }
            if (dlen > 0) {
                if (dseq == c->rcv_nxt) {
                    rbuf_append(c, dptr, dlen);
                    c->rcv_nxt += (uint32_t)dlen;
                    ooo_drain(c);
                    pthread_cond_broadcast(s->cond);
                } else if (seq_gt(dseq, c->rcv_nxt)) {
                    ooo_insert(c, dseq, dptr, dlen);
                }
            }
        }
    }
    if (c->peer_fin_seen && !c->recv_eof && c->rcv_nxt == c->peer_fin_seq) {
        c->recv_eof = 1;
        c->rcv_nxt++;
        if (c->state == TCP_ESTABLISHED) {
            c->state = TCP_CLOSE_WAIT;
        } else if (c->state == TCP_FIN_WAIT_1) {
            c->state = c->fin_acked ? TCP_TIME_WAIT : TCP_CLOSING;
            if (c->state == TCP_TIME_WAIT) c->close_deadline = now + 3000;
        } else if (c->state == TCP_FIN_WAIT_2) {
            c->state = TCP_TIME_WAIT;
            c->close_deadline = now + 3000;
        }
        pthread_cond_broadcast(s->cond);
    }

    tcp_send_ack(c, now);
    tcp_output(c, now);
}

void warp_tcp_input(warp_tcp_stack *s, const uint8_t *pkt, size_t len, uint64_t now) {
    if (len < 20) return;
    int version = pkt[0] >> 4;
    if (version == 6) {
        if (len < 40) return;
        uint16_t plen = get16(pkt + 4);
        size_t tot_len = 40 + (size_t)plen;
        if (tot_len > len) return;
        uint8_t next = pkt[6];
        size_t off = 40;
        while (next == 0 || next == 43 || next == 60) {
            if (off + 2 > tot_len) return;
            size_t eh = ((size_t)pkt[off + 1] + 1) * 8;
            if (eh < 8 || off + eh > tot_len) return;
            next = pkt[off];
            off += eh;
        }
        if (next != 6) return;
        if (!s->have_v6) return;
        const uint8_t *src = pkt + 8;
        const uint8_t *dst = pkt + 24;
        if (memcmp(dst, s->local_v6, 16) != 0) return;
        if (off + 20 > tot_len) return;
        tcp_input_segment(s, 6, src, dst, pkt + off, tot_len - off, now);
    } else if (version == 4) {
        size_t ihl = (size_t)(pkt[0] & 0x0f) * 4;
        if (ihl < 20) return;
        uint16_t tlen = get16(pkt + 2);
        size_t tot_len = tlen;
        if (tot_len > len || tot_len < ihl + 20) return;
        if (pkt[9] != 6) return;
        if ((get16(pkt + 6) & 0x3fff) != 0) return;
        if (!s->have_v4) return;
        const uint8_t *src = pkt + 12;
        const uint8_t *dst = pkt + 16;
        if (memcmp(dst, s->local_v4, 4) != 0) return;
        tcp_input_segment(s, 4, src, dst, pkt + ihl, tot_len - ihl, now);
    }
}

/* ---------------- timers ---------------- */

static int conn_next_timer_ms(warp_tcp_conn *c, uint64_t now) {
    uint64_t due = 0;
    int has = 0;
    if (c->rto_deadline) {
        due = c->rto_deadline;
        has = 1;
    }
    if (c->orphan && c->close_deadline && (!has || c->close_deadline < due)) {
        due = c->close_deadline;
        has = 1;
    }
    if (!has) return -1;
    if (due <= now) return 0;
    uint64_t diff = due - now;
    if (diff > 60000) diff = 60000;
    return (int)diff;
}

int warp_tcp_tick(warp_tcp_stack *s, uint64_t now) {
    int next = -1;
    warp_tcp_conn **pp = &s->conns;
    while (*pp) {
        warp_tcp_conn *c = *pp;
        if (c->rto_deadline && now >= c->rto_deadline) {
            if (c->state == TCP_SYN_SENT) {
                c->retries++;
                if (c->retries > 5) {
                    c->error = ETIMEDOUT;
                    c->state = TCP_CLOSED;
                    c->rto_deadline = 0;
                    pthread_cond_broadcast(s->cond);
                } else {
                    send_syn(c);
                    c->rto_ms = c->rto_ms * 2 > 4000 ? 4000 : c->rto_ms * 2;
                    c->rto_deadline = now + c->rto_ms;
                }
            } else if (c->state != TCP_CLOSED && c->state != TCP_TIME_WAIT) {
                int unacked = (c->sbuf_len > 0) || (c->fin_sent && !c->fin_acked);
                if (!unacked) {
                    c->rto_deadline = 0;
                } else {
                    c->retries++;
                    if (c->retries > 8) {
                        c->error = ETIMEDOUT;
                        c->state = TCP_CLOSED;
                        c->rto_deadline = 0;
                        c->recv_eof = 1;
                        pthread_cond_broadcast(s->cond);
                    } else {
                        if (c->sbuf_len > 0) {
                            c->ssthresh = c->cwnd / 2;
                            if (c->ssthresh < 2u * c->peer_mss)
                                c->ssthresh = 2u * c->peer_mss;
                            c->cwnd = c->peer_mss;
                            c->snd_nxt = c->snd_una;
                            if (c->fin_sent && !c->fin_acked) c->fin_sent = 0;
                            tcp_output(c, now);
                        } else if (c->fin_sent && !c->fin_acked) {
                            send_tcp_raw(c, c->fin_seq, c->rcv_nxt, TCP_FIN | TCP_ACK, NULL,
                                         0, NULL, 0, tcp_window_field(c));
                            c->snd_nxt = c->fin_seq + 1;
                        }
                        c->rto_ms = c->rto_ms * 2 > 8000 ? 8000 : c->rto_ms * 2;
                        c->rto_deadline = now + c->rto_ms;
                    }
                }
            }
        }
        if (c->orphan && (c->state == TCP_CLOSED || c->state == TCP_TIME_WAIT ||
                          (c->close_deadline && now >= c->close_deadline))) {
            *pp = c->next;
            conn_free(c);
            continue;
        }
        int t = conn_next_timer_ms(c, now);
        if (t >= 0 && (next < 0 || t < next)) next = t;
        pp = &c->next;
    }
    return next;
}

/* ---------------- public API ---------------- */

void warp_tcp_stack_init(warp_tcp_stack *s, warp_tcp_send_fn send, void *send_ctx,
                         pthread_mutex_t *mu, pthread_cond_t *cond,
                         const uint8_t *local_v4, const uint8_t *local_v6, int mtu) {
    memset(s, 0, sizeof(*s));
    s->send = send;
    s->send_ctx = send_ctx;
    s->mu = mu;
    s->cond = cond;
    if (local_v4) {
        memcpy(s->local_v4, local_v4, 4);
        s->have_v4 = 1;
    }
    if (local_v6) {
        memcpy(s->local_v6, local_v6, 16);
        s->have_v6 = 1;
    }
    s->mtu = mtu > 0 ? mtu : 1280;
}

warp_tcp_conn *warp_tcp_connect(warp_tcp_stack *s, int family, const uint8_t *dst_ip,
                                uint16_t dst_port, int timeout_ms, int *err) {
    if (err) *err = 0;
    if (family == 6 && !s->have_v6) {
        if (err) *err = ENETUNREACH;
        return NULL;
    }
    if (family == 4 && !s->have_v4) {
        if (err) *err = ENETUNREACH;
        return NULL;
    }
    warp_tcp_conn *c = calloc(1, sizeof(*c));
    if (!c) {
        if (err) *err = ENOMEM;
        return NULL;
    }
    c->stack = s;
    c->family = family;
    if (family == 6) {
        memcpy(c->local_ip, s->local_v6, 16);
        memcpy(c->remote_ip, dst_ip, 16);
    } else {
        memcpy(c->local_ip, s->local_v4, 4);
        memcpy(c->remote_ip, dst_ip, 4);
    }
    c->local_port = alloc_port(s);
    c->remote_port = dst_port;
    uint32_t isn = 0;
    random_bytes(&isn, sizeof(isn));
    c->snd_una = isn;
    c->snd_nxt = isn + 1;
    c->rcv_nxt = 0;
    c->peer_mss = WARP_TCP_MSS;
    c->local_scale = WARP_TCP_WSCALE;
    c->cwnd = 16u * WARP_TCP_MSS;
    c->ssthresh = 64u * WARP_TCP_MSS;
    c->rto_ms = 800;
    c->state = TCP_SYN_SENT;
    c->adv_win = tcp_window(c);
    c->next = s->conns;
    s->conns = c;

    uint64_t now = now_ms();
    send_syn(c);
    c->rto_deadline = now + c->rto_ms;
    uint64_t deadline = now + (uint64_t)(timeout_ms > 0 ? timeout_ms : 10000);
    while (c->state == TCP_SYN_SENT && c->error == 0) {
        now = now_ms();
        if (now >= deadline) {
            c->error = ETIMEDOUT;
            break;
        }
        wait_cond_until(s, deadline);
    }
    if (c->state != TCP_ESTABLISHED || c->error) {
        int e = c->error ? c->error : ETIMEDOUT;
        conn_remove_free(s, c);
        if (err) *err = e;
        return NULL;
    }
    return c;
}

ssize_t warp_tcp_read(warp_tcp_conn *c, void *buf, size_t len, int timeout_ms) {
    if (!c || len == 0) return 0;
    warp_tcp_stack *s = c->stack;
    uint64_t deadline = now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        if (c->rlen > 0) {
            size_t n = c->rlen < len ? c->rlen : len;
            memcpy(buf, c->rbuf, n);
            if (n < c->rlen) memmove(c->rbuf, c->rbuf + n, c->rlen - n);
            c->rlen -= n;
            uint32_t after = tcp_window(c);
            if (after >= c->adv_win &&
                ((after - c->adv_win >= 4u * c->peer_mss) ||
                 (c->adv_win < c->peer_mss && after >= c->peer_mss)))
                tcp_send_ack(c, now_ms());
            return (ssize_t)n;
        }
        if (c->recv_eof || c->error || c->state == TCP_CLOSED) {
            return (c->error && c->rlen == 0) ? -1 : 0;
        }
        if (now_ms() >= deadline) return -1;
        wait_cond_until(s, deadline);
    }
}

ssize_t warp_tcp_write(warp_tcp_conn *c, const void *buf, size_t len, int timeout_ms) {
    if (!c || len == 0) return 0;
    warp_tcp_stack *s = c->stack;
    const uint8_t *p = buf;
    size_t done = 0;
    uint64_t deadline = now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    while (done < len) {
        if (c->error || c->state == TCP_CLOSED) return done ? (ssize_t)done : -1;
        if (c->state != TCP_ESTABLISHED && c->state != TCP_CLOSE_WAIT)
            return done ? (ssize_t)done : -1;
        size_t space = WARP_TCP_SBUF_CAP - c->sbuf_len;
        if (space > 0) {
            size_t n = len - done;
            if (n > space) n = space;
            if (c->sbuf_len + n > c->sbuf_cap) {
                size_t ncap = c->sbuf_cap ? c->sbuf_cap * 2 : 16384;
                while (ncap < c->sbuf_len + n) ncap *= 2;
                if (ncap > WARP_TCP_SBUF_CAP) ncap = WARP_TCP_SBUF_CAP;
                uint8_t *nb = realloc(c->sbuf, ncap);
                if (!nb) return done ? (ssize_t)done : -1;
                c->sbuf = nb;
                c->sbuf_cap = ncap;
            }
            memcpy(c->sbuf + c->sbuf_len, p + done, n);
            c->sbuf_len += n;
            done += n;
            tcp_output(c, now_ms());
            continue;
        }
        if (now_ms() >= deadline) return done ? (ssize_t)done : -1;
        wait_cond_until(s, deadline);
    }
    return (ssize_t)done;
}

void warp_tcp_shutdown_wr(warp_tcp_conn *c) {
    if (!c) return;
    if (c->state == TCP_SYN_SENT || c->state == TCP_CLOSED || c->state == TCP_TIME_WAIT)
        return;
    c->fin_queued = 1;
    tcp_output(c, now_ms());
}

void warp_tcp_close(warp_tcp_conn *c) {
    if (!c) return;
    warp_tcp_stack *s = c->stack;
    if (c->state == TCP_SYN_SENT || c->state == TCP_CLOSED || c->error ||
        c->state == TCP_TIME_WAIT) {
        conn_remove_free(s, c);
        return;
    }
    c->app_closed = 1;
    c->orphan = 1;
    c->fin_queued = 1;
    uint64_t now = now_ms();
    tcp_output(c, now);
    if (c->state == TCP_CLOSED) {
        conn_remove_free(s, c);
        return;
    }
    c->close_deadline = now + 5000;
}

int warp_tcp_family(const warp_tcp_conn *c) { return c ? c->family : 0; }

int warp_tcp_is_open(const warp_tcp_conn *c) {
    if (!c) return 0;
    return c->error == 0 && !c->recv_eof && c->state != TCP_CLOSED &&
           c->state != TCP_TIME_WAIT;
}

void warp_tcp_peer(const warp_tcp_conn *c, uint8_t *ip_out, uint16_t *port_out) {
    if (!c) return;
    size_t alen = c->family == 6 ? 16 : 4;
    if (ip_out) memcpy(ip_out, c->remote_ip, alen);
    if (port_out) *port_out = c->remote_port;
}

void warp_tcp_local(const warp_tcp_conn *c, uint8_t *ip_out, uint16_t *port_out) {
    if (!c) return;
    size_t alen = c->family == 6 ? 16 : 4;
    if (ip_out) memcpy(ip_out, c->local_ip, alen);
    if (port_out) *port_out = c->local_port;
}

void warp_tcp_stack_abort_all(warp_tcp_stack *s) {
    warp_tcp_conn *c = s->conns;
    s->conns = NULL;
    while (c) {
        warp_tcp_conn *n = c->next;
        conn_free(c);
        c = n;
    }
}
