#include "warp_exit.h"
#include "resolve.h"
#include "util.h"
#include "wg.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HANDSHAKE_RETRY_MS 3000
#define HANDSHAKE_MAX_ATTEMPTS 2
#define KEEPALIVE_MS 25000
#define REKEY_AFTER_MS 90000
#define SESSION_MAX_MS 160000

struct warp_exit {
    pthread_mutex_t mu;
    pthread_cond_t cond;

    warp_registration reg;
    int stack;
    uint8_t local_v4[4];
    uint8_t local_v6[16];
    int has_v4;
    int has_v6;

    wg_state *wg;
    warp_masque *masque;
    int is_masque;
    int udp_fd;
    int endpoint_index;
    struct sockaddr_storage peer_addr;
    socklen_t peer_len;
    char endpoint[160];

    int wake_pipe[2];
    pthread_t thread;
    int running;
    int started;

    warp_tcp_stack tcp;

    int hs_attempts;
    int rekey_attempts;
    int failed;
    int handshake_count;
    uint64_t session_ms;
    char last_error[256];
};

static int exit_tunnel_ready_locked(const warp_exit *e) {
    if (e->is_masque) return e->masque && !e->failed;
    return e->wg && wg_has_session(e->wg);
}

static void set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static void wait_cond_until(warp_exit *e, uint64_t deadline_ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(deadline_ms / 1000);
    ts.tv_nsec = (long)(deadline_ms % 1000) * 1000000L;
    pthread_cond_timedwait(&e->cond, &e->mu, &ts);
}

/* ---------------- endpoint helpers ---------------- */

static int parse_endpoint_addr(const char *ep, struct sockaddr_storage *ss, socklen_t *slen,
                               int *family) {
    char host[160];
    int port = 2408;
    if (!ep || !*ep) return -1;
    if (ep[0] == '[') {
        const char *close = strchr(ep, ']');
        if (!close) return -1;
        size_t n = (size_t)(close - ep - 1);
        if (n >= sizeof(host)) return -1;
        memcpy(host, ep + 1, n);
        host[n] = 0;
        if (close[1] == ':') port = atoi(close + 2);
    } else {
        const char *colon = strrchr(ep, ':');
        if (colon) {
            size_t n = (size_t)(colon - ep);
            if (n >= sizeof(host)) return -1;
            memcpy(host, ep, n);
            host[n] = 0;
            port = atoi(colon + 1);
        } else {
            snprintf(host, sizeof(host), "%s", ep);
        }
    }
    if (port <= 0 || port > 65535) return -1;
    memset(ss, 0, sizeof(*ss));
    struct in6_addr a6;
    struct in_addr a4;
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons((uint16_t)port);
        s6->sin6_addr = a6;
        *slen = sizeof(*s6);
        *family = 6;
        return 0;
    }
    if (inet_pton(AF_INET, host, &a4) == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons((uint16_t)port);
        s4->sin_addr = a4;
        *slen = sizeof(*s4);
        *family = 4;
        return 0;
    }
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return -1;
    memcpy(ss, res->ai_addr, res->ai_addrlen);
    *slen = res->ai_addrlen;
    *family = res->ai_family == AF_INET6 ? 6 : 4;
    freeaddrinfo(res);
    return 0;
}

static int open_endpoint(warp_exit *e) {
    while (e->endpoint_index < e->reg.endpoint_count) {
        const char *ep = e->reg.endpoints[e->endpoint_index];
        struct sockaddr_storage ss;
        socklen_t sl = 0;
        int family = 0;
        if (parse_endpoint_addr(ep, &ss, &sl, &family) == 0) {
            int fd = socket(family == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (fd >= 0) {
                int bufsize = 2 * 1024 * 1024;
                setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsize, sizeof(bufsize));
                setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsize, sizeof(bufsize));
                set_nonblocking(fd);
                if (e->udp_fd >= 0) close(e->udp_fd);
                e->udp_fd = fd;
                e->peer_addr = ss;
                e->peer_len = sl;
                snprintf(e->endpoint, sizeof(e->endpoint), "%s", ep);
                return 0;
            }
        }
        e->endpoint_index++;
    }
    return -1;
}

static int switch_endpoint(warp_exit *e) {
    if (e->endpoint_index + 1 >= e->reg.endpoint_count) return 0;
    e->endpoint_index++;
    if (open_endpoint(e) < 0) return 0;
    wg_force_new_handshake(e->wg);
    e->hs_attempts = 0;
    e->rekey_attempts = 0;
    return 1;
}

/* Endpoint priority: 0 = literal :2408 (Cloudflare's primary WireGuard port),
 * 1 = other literal ports (500/1701/4500 — frequently dead or blocked),
 * 2 = hostnames (need DNS, can stall). Registration returns the 15 endpoints
 * in random order; without prioritization a dead :500 entry first burns the
 * whole handshake window (~6s per endpoint) before a working :2408 is reached. */
static int endpoint_priority(const char *ep) {
    if (!ep || !*ep) return 2;
    const char *colon;
    if (ep[0] == '[') {
        const char *close = strchr(ep, ']');
        if (!close) return 2;
        colon = close;
        if (colon[1] != ':') return 2;
        colon += 1;
    } else {
        colon = strrchr(ep, ':');
        if (!colon) return 2; /* bare hostname */
    }
    const char *p = colon + 1;
    if (*p < '0' || *p > '9') return 2;
    int port = 0;
    while (*p >= '0' && *p <= '9') {
        port = port * 10 + (*p - '0');
        p++;
    }
    if (*p != 0) return 2;
    return port == 2408 ? 0 : 1;
}

/* Stable insertion sort of reg->endpoints by endpoint_priority. */
static void prioritize_endpoints(warp_registration *reg) {
    for (int i = 1; i < reg->endpoint_count; i++) {
        char tmp[sizeof(reg->endpoints[0])];
        snprintf(tmp, sizeof(tmp), "%s", reg->endpoints[i]);
        int pri = endpoint_priority(tmp);
        int j = i - 1;
        while (j >= 0 && endpoint_priority(reg->endpoints[j]) > pri) {
            snprintf(reg->endpoints[j + 1], sizeof(reg->endpoints[0]), "%s",
                     reg->endpoints[j]);
            j--;
        }
        snprintf(reg->endpoints[j + 1], sizeof(reg->endpoints[0]), "%s", tmp);
    }
}

/* ---------------- tunnel send / WG glue ---------------- */

static int tcp_send_cb(void *ctx, const uint8_t *pkt, size_t len) {
    warp_exit *e = ctx;
    if (e->is_masque) {
        char merr[128];
        if (!e->masque) return -1;
        return warp_masque_send_packet(e->masque, pkt, len, merr, sizeof(merr)) == 0 ? 0
                                                                                     : -1;
    }
    if (e->udp_fd < 0 || !wg_has_session(e->wg)) return -1;
    uint8_t out[2048 + 64];
    if (len + 64 > sizeof(out)) return -1;
    int n = wg_build_transport(e->wg, pkt, len, out, sizeof(out), now_ms());
    if (n <= 0) return -1;
    ssize_t r = sendto(e->udp_fd, out, (size_t)n, 0, (struct sockaddr *)&e->peer_addr,
                       e->peer_len);
    return r < 0 ? -1 : 0;
}

static int exit_wg_recv(void *ctx, const uint8_t *packet, size_t len) {
    warp_exit *e = ctx;
    warp_tcp_input(&e->tcp, packet, len, now_ms());
    return 0;
}

static int exit_masque_recv(void *ctx, const uint8_t *packet, size_t len) {
    warp_exit *e = ctx;
    warp_tcp_input(&e->tcp, packet, len, now_ms());
    return 0;
}

static void send_initiation(warp_exit *e, uint64_t now) {
    if (e->udp_fd < 0) return;
    uint8_t msg[WG_INITIATION_SIZE];
    if (!wg_build_initiation(e->wg, msg, now)) return;
    sendto(e->udp_fd, msg, sizeof(msg), 0, (struct sockaddr *)&e->peer_addr, e->peer_len);
    e->hs_attempts++;
}

static void send_keepalive(warp_exit *e) {
    if (e->udp_fd < 0) return;
    uint8_t dummy = 0;
    uint8_t out[64];
    int n = wg_build_transport(e->wg, &dummy, 0, out, sizeof(out), now_ms());
    if (n > 0)
        sendto(e->udp_fd, out, (size_t)n, 0, (struct sockaddr *)&e->peer_addr, e->peer_len);
}

static void handle_udp_packet(warp_exit *e, const uint8_t *buf, size_t len, uint64_t now) {
    int ev = wg_handle_packet(e->wg, buf, len, now);
    if (ev & WG_EVENT_SESSION) {
        e->handshake_count++;
        e->hs_attempts = 0;
        e->rekey_attempts = 0;
        e->session_ms = now;
        send_keepalive(e);
        pthread_cond_broadcast(&e->cond);
    }
    if (ev & WG_EVENT_COOKIE) {
        send_initiation(e, now);
    }
}

/* ---------------- timers ---------------- */

static void process_timers(warp_exit *e, uint64_t now) {
    if (e->failed) return;
    if (e->is_masque) return;
    uint64_t hs_last = wg_handshake_last_sent(e->wg);
    int have_session = wg_has_session(e->wg);
    if (!have_session) {
        if (hs_last == 0) {
            send_initiation(e, now);
        } else if (now - hs_last >= HANDSHAKE_RETRY_MS) {
            if (e->hs_attempts >= HANDSHAKE_MAX_ATTEMPTS) {
                if (!switch_endpoint(e)) {
                    e->failed = 1;
                    snprintf(e->last_error, sizeof(e->last_error),
                             "WARP handshake failed across %d endpoints",
                             e->reg.endpoint_count);
                    pthread_cond_broadcast(&e->cond);
                    return;
                }
                send_initiation(e, now);
            } else {
                send_initiation(e, now);
            }
        }
    } else {
        int age = wg_session_age_ms(e->wg, now);
        if (wg_handshake_in_progress(e->wg)) {
            if (hs_last != 0 && now - hs_last >= HANDSHAKE_RETRY_MS) {
                if (e->rekey_attempts >= 3) {
                    wg_force_new_handshake(e->wg);
                    e->rekey_attempts = 0;
                } else {
                    send_initiation(e, now);
                    e->rekey_attempts++;
                }
            }
        } else if (age >= REKEY_AFTER_MS) {
            e->rekey_attempts = 0;
            send_initiation(e, now);
        }
        if (age >= SESSION_MAX_MS) {
            wg_drop_session(e->wg);
            wg_force_new_handshake(e->wg);
            e->hs_attempts = 0;
        } else if (now - wg_last_send_ms(e->wg) >= KEEPALIVE_MS) {
            send_keepalive(e);
        }
    }
}

static int next_timer_ms(warp_exit *e, uint64_t now) {
    if (e->failed) return -1;
    if (e->is_masque) {
        if (!e->masque) return -1;
        return warp_masque_next_timer_ms(e->masque);
    }
    uint64_t hs_last = wg_handshake_last_sent(e->wg);
    uint64_t due = 0;
    int has = 0;
    if (!wg_has_session(e->wg)) {
        if (hs_last == 0) return 0;
        due = hs_last + HANDSHAKE_RETRY_MS;
        has = 1;
    } else {
        int age = wg_session_age_ms(e->wg, now);
        due = wg_last_send_ms(e->wg) + KEEPALIVE_MS;
        has = 1;
        if (age >= REKEY_AFTER_MS) {
            if (wg_handshake_in_progress(e->wg) && hs_last) {
                uint64_t rd = hs_last + HANDSHAKE_RETRY_MS;
                if (rd < due) due = rd;
            } else {
                return 0;
            }
        }
        if (age >= 0) {
            uint64_t created = now - (uint64_t)age;
            uint64_t sd = created + SESSION_MAX_MS;
            if (sd < due) due = sd;
        }
    }
    if (!has) return -1;
    if (due <= now) return 0;
    uint64_t diff = due - now;
    if (diff > 1000) diff = 1000;
    return (int)diff;
}

/* ---------------- IO thread ---------------- */

static void *io_thread(void *arg) {
    warp_exit *e = arg;
    for (;;) {
        pthread_mutex_lock(&e->mu);
        if (!e->running) {
            pthread_mutex_unlock(&e->mu);
            break;
        }
        uint64_t now = now_ms();
        process_timers(e, now);
        int tcp_next = warp_tcp_tick(&e->tcp, now);
        int wg_next = next_timer_ms(e, now);
        int timeout = 1000;
        if (tcp_next >= 0 && tcp_next < timeout) timeout = tcp_next;
        if (wg_next >= 0 && wg_next < timeout) timeout = wg_next;
        int is_masque = e->is_masque;
        int udp_fd = e->udp_fd;
        int net_fd = is_masque ? warp_masque_fd(e->masque) : udp_fd;
        int wake_rd = e->wake_pipe[0];
        pthread_mutex_unlock(&e->mu);

        struct pollfd pfds[2];
        pfds[0].fd = net_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = wake_rd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int pr = poll(pfds, 2, timeout);
        if (pr < 0 && errno == EINTR) continue;

        pthread_mutex_lock(&e->mu);
        if (!e->running) {
            pthread_mutex_unlock(&e->mu);
            break;
        }
        if (pfds[1].revents & POLLIN) {
            char tmp[64];
            while (read(wake_rd, tmp, sizeof(tmp)) > 0) {
            }
        }
        if (is_masque) {
            if (net_fd >= 0 && e->masque &&
                (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                char merr[256] = {0};
                if (warp_masque_read(e->masque, exit_masque_recv, e, merr,
                                      sizeof(merr)) < 0) {
                    e->failed = 1;
                    snprintf(e->last_error, sizeof(e->last_error), "%s",
                             merr[0] ? merr : "MASQUE tunnel failed");
                    pthread_cond_broadcast(&e->cond);
                }
            }
            if (!e->failed && e->masque) {
                char merr[256] = {0};
                if (warp_masque_tick(e->masque, merr, sizeof(merr)) < 0) {
                    e->failed = 1;
                    snprintf(e->last_error, sizeof(e->last_error), "%s",
                             merr[0] ? merr : "MASQUE tunnel failed");
                    pthread_cond_broadcast(&e->cond);
                }
            }
        } else if (udp_fd >= 0 && e->udp_fd == udp_fd && (pfds[0].revents & POLLIN)) {
            for (;;) {
                uint8_t buf[4096];
                ssize_t n = recvfrom(udp_fd, buf, sizeof(buf), 0, NULL, NULL);
                if (n <= 0) break;
                handle_udp_packet(e, buf, (size_t)n, now_ms());
            }
        }
        pthread_mutex_unlock(&e->mu);
    }
    return NULL;
}

/* ---------------- public API ---------------- */

static warp_exit *warp_exit_create_ex(const warp_registration *reg,
                                       const warp_masque_identity *masque,
                                       int masque_transport, const char *stack, char *err,
                                       size_t errlen) {
    if (err && errlen) err[0] = 0;
    if (!reg) {
        set_err(err, errlen, "no registration");
        return NULL;
    }
    warp_exit *e = calloc(1, sizeof(*e));
    if (!e) {
        set_err(err, errlen, "out of memory");
        return NULL;
    }
    e->udp_fd = -1;
    e->wake_pipe[0] = -1;
    e->wake_pipe[1] = -1;
    e->reg = *reg;
    prioritize_endpoints(&e->reg);

    int st = WARP_STACK_V6;
    if (stack && *stack) {
        if (!strcasecmp(stack, "ipv6") || !strcasecmp(stack, "v6"))
            st = WARP_STACK_V6;
        else if (!strcasecmp(stack, "ipv4") || !strcasecmp(stack, "v4"))
            st = WARP_STACK_V4;
        else if (!strcasecmp(stack, "dual") || !strcasecmp(stack, "both"))
            st = WARP_STACK_DUAL;
        else {
            set_err(err, errlen, "unsupported stack %s", stack);
            free(e);
            return NULL;
        }
    }
    e->stack = st;

    uint8_t addr[16];
    int fam = 0;
    if (reg->address_v4[0] && parse_ip_addr(reg->address_v4, &fam, addr) == 0 &&
        fam == AF_INET) {
        memcpy(e->local_v4, addr, 4);
        e->has_v4 = 1;
    }
    if (reg->address_v6[0] && parse_ip_addr(reg->address_v6, &fam, addr) == 0 &&
        fam == AF_INET6) {
        memcpy(e->local_v6, addr, 16);
        e->has_v6 = 1;
    }
    int use_v6 = (st == WARP_STACK_V6 || st == WARP_STACK_DUAL) && e->has_v6;
    int use_v4 = (st == WARP_STACK_V4 || st == WARP_STACK_DUAL) && e->has_v4;
    if (!use_v6 && !use_v4) {
        set_err(err, errlen, "registration has no usable address for stack %s",
                stack && *stack ? stack : "ipv6");
        free(e);
        return NULL;
    }

    pthread_mutex_init(&e->mu, NULL);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&e->cond, &ca);
    pthread_condattr_destroy(&ca);
    if (pipe(e->wake_pipe) < 0) {
        set_err(err, errlen, "pipe: %s", strerror(errno));
        pthread_cond_destroy(&e->cond);
        pthread_mutex_destroy(&e->mu);
        free(e);
        return NULL;
    }
    set_nonblocking(e->wake_pipe[0]);
    set_nonblocking(e->wake_pipe[1]);

    if (masque) {
        e->is_masque = 1;
        e->masque = warp_masque_connect_ex(masque, masque_transport, err, errlen);
        if (!e->masque) {
            close(e->wake_pipe[0]);
            close(e->wake_pipe[1]);
            pthread_cond_destroy(&e->cond);
            pthread_mutex_destroy(&e->mu);
            free(e);
            return NULL;
        }
        snprintf(e->endpoint, sizeof(e->endpoint), "%s", warp_masque_endpoint(e->masque));
    } else {
        e->wg = wg_new(reg->private_key, reg->peer_public_key);
        if (!e->wg) {
            set_err(err, errlen, "failed to initialize WireGuard state");
            close(e->wake_pipe[0]);
            close(e->wake_pipe[1]);
            pthread_cond_destroy(&e->cond);
            pthread_mutex_destroy(&e->mu);
            free(e);
            return NULL;
        }
        wg_set_recv_cb(e->wg, exit_wg_recv, e);
    }
    warp_tcp_stack_init(&e->tcp, tcp_send_cb, e, &e->mu, &e->cond,
                        use_v4 ? e->local_v4 : NULL, use_v6 ? e->local_v6 : NULL, 1280);

    if (!masque && open_endpoint(e) < 0) {
        set_err(err, errlen, "no usable WARP endpoint in registration");
        wg_free(e->wg);
        close(e->wake_pipe[0]);
        close(e->wake_pipe[1]);
        pthread_cond_destroy(&e->cond);
        pthread_mutex_destroy(&e->mu);
        free(e);
        return NULL;
    }

    e->running = 1;
    if (pthread_create(&e->thread, NULL, io_thread, e) != 0) {
        set_err(err, errlen, "failed to start IO thread");
        if (e->udp_fd >= 0) close(e->udp_fd);
        if (e->is_masque) {
            warp_masque_close(e->masque);
        } else {
            wg_free(e->wg);
        }
        close(e->wake_pipe[0]);
        close(e->wake_pipe[1]);
        pthread_cond_destroy(&e->cond);
        pthread_mutex_destroy(&e->mu);
        free(e);
        return NULL;
    }
    e->started = 1;
    return e;
}

warp_exit *warp_exit_create(const warp_registration *reg, const char *stack, char *err,
                            size_t errlen) {
    return warp_exit_create_ex(reg, NULL, WARP_MASQUE_TRANSPORT_H2, stack, err, errlen);
}

warp_exit *warp_exit_create_masque_ex(const warp_registration *reg,
                                       const warp_masque_identity *masque,
                                       const char *stack, int masque_transport, char *err,
                                       size_t errlen) {
    if (!masque) {
        set_err(err, errlen, "no MASQUE identity");
        return NULL;
    }
    return warp_exit_create_ex(reg, masque, masque_transport, stack, err, errlen);
}

warp_exit *warp_exit_create_masque(const warp_registration *reg,
                                    const warp_masque_identity *masque,
                                    const char *stack, char *err, size_t errlen) {
    return warp_exit_create_masque_ex(reg, masque, stack, WARP_MASQUE_TRANSPORT_H2, err,
                                       errlen);
}

void warp_exit_destroy(warp_exit *e) {
    if (!e) return;
    pthread_mutex_lock(&e->mu);
    e->running = 0;
    pthread_mutex_unlock(&e->mu);
    if (e->wake_pipe[1] >= 0) {
        char b = 1;
        ssize_t r = write(e->wake_pipe[1], &b, 1);
        (void)r;
    }
    if (e->started) pthread_join(e->thread, NULL);
    pthread_mutex_lock(&e->mu);
    warp_tcp_stack_abort_all(&e->tcp);
    if (e->udp_fd >= 0) {
        close(e->udp_fd);
        e->udp_fd = -1;
    }
    if (e->is_masque) {
        if (e->masque) {
            warp_masque_close(e->masque);
            e->masque = NULL;
        }
    } else {
        wg_free(e->wg);
    }
    pthread_mutex_unlock(&e->mu);
    if (e->wake_pipe[0] >= 0) close(e->wake_pipe[0]);
    if (e->wake_pipe[1] >= 0) close(e->wake_pipe[1]);
    pthread_cond_destroy(&e->cond);
    pthread_mutex_destroy(&e->mu);
    free(e);
}

int warp_exit_wait_ready(warp_exit *e, int timeout_ms) {
    if (!e) return -1;
    uint64_t timeout = timeout_ms > 0 ? (uint64_t)timeout_ms : 30000;
    uint64_t deadline = now_ms() + timeout;
    pthread_mutex_lock(&e->mu);
    if (e->is_masque) {
        int ok = e->masque && !e->failed;
        pthread_mutex_unlock(&e->mu);
        return ok ? 0 : -1;
    }
    while (!wg_has_session(e->wg) && !e->failed) {
        uint64_t now = now_ms();
        if (now >= deadline) {
            pthread_mutex_unlock(&e->mu);
            return -1;
        }
        wait_cond_until(e, deadline);
    }
    int ok = wg_has_session(e->wg) && !e->failed;
    pthread_mutex_unlock(&e->mu);
    return ok ? 0 : -1;
}

int warp_exit_is_ready(warp_exit *e) {
    if (!e) return 0;
    pthread_mutex_lock(&e->mu);
    int ok = e->is_masque ? (e->masque && !e->failed)
                           : (wg_has_session(e->wg) && !e->failed);
    pthread_mutex_unlock(&e->mu);
    return ok;
}

#define RESOLVE_TIMEOUT_MS 5000
#define DNS_TUNNEL_TIMEOUT_MS 5000

/* In-tunnel DNS (--dns-tunnel): query a Cloudflare resolver reached through
 * the WARP tunnel itself, using a literal resolver address so no local DNS is
 * consulted. Results are egress-consistent and bypass local DNS pollution,
 * but are not cached globally (they depend on the exit). Returns 0 on
 * success. Must be called WITHOUT e->mu held. */
static int tunnel_dns_query(warp_exit *e, const char *host, int want_family,
                            uint8_t *ip_out, int *family_out, char *err, size_t errlen) {
    uint8_t rip[16] = {0};
    const char *res = want_family == 4 ? "1.1.1.1" : "2606:4700:4700::1111";
    if (inet_pton(want_family == 4 ? AF_INET : AF_INET6, res, rip) != 1) {
        set_err(err, errlen, "bad tunnel resolver %s", res);
        return -1;
    }
    uint16_t qtype = want_family == 4 ? 1 : 28; /* A / AAAA */
    uint8_t q[512];
    uint16_t id = (uint16_t)(now_ms() & 0xFFFF);
    if (id == 0) id = 1;
    int qlen = warp_dns_build_query(id, host, qtype, q, sizeof(q));
    if (qlen < 0) {
        set_err(err, errlen, "tunnel dns build query %s", host);
        return -1;
    }
    pthread_mutex_lock(&e->mu);
    int rc = -1;
    if (!exit_tunnel_ready_locked(e)) {
        set_err(err, errlen, "WARP tunnel not ready");
    } else {
        int terr = 0;
        warp_tcp_conn *c =
            warp_tcp_connect(&e->tcp, want_family, rip, 53, DNS_TUNNEL_TIMEOUT_MS, &terr);
        if (!c) {
            set_err(err, errlen, "tunnel dns connect: %s", strerror(terr));
        } else {
            uint8_t frame[514];
            frame[0] = (uint8_t)(qlen >> 8);
            frame[1] = (uint8_t)(qlen & 0xFF);
            memcpy(frame + 2, q, (size_t)qlen);
            ssize_t wn = warp_tcp_write(c, frame, sizeof(frame), DNS_TUNNEL_TIMEOUT_MS);
            ssize_t rn = -1;
            uint8_t resp[1500];
            if (wn == (ssize_t)sizeof(frame)) {
                uint8_t hdr[2];
                if (warp_tcp_read(c, hdr, 2, DNS_TUNNEL_TIMEOUT_MS) == 2) {
                    size_t rlen = (size_t)((hdr[0] << 8) | hdr[1]);
                    if (rlen > 0 && rlen <= sizeof(resp)) {
                        size_t got = 0;
                        while (got < rlen) {
                            ssize_t n =
                                warp_tcp_read(c, resp + got, rlen - got, DNS_TUNNEL_TIMEOUT_MS);
                            if (n <= 0) break;
                            got += (size_t)n;
                        }
                        if (got == rlen) rn = (ssize_t)got;
                    }
                }
            }
            if (rn > 0) {
                uint8_t ips[1][16];
                int fams[1];
                int n = warp_dns_parse_answers(resp, (size_t)rn, id, qtype, ips, fams, 1);
                if (n == 1) {
                    memcpy(ip_out, ips[0], want_family == 4 ? 4 : 16);
                    *family_out = want_family;
                    rc = 0;
                } else {
                    set_err(err, errlen, "tunnel dns: no answer for %s", host);
                }
            } else if (rn < 0) {
                set_err(err, errlen, "tunnel dns: query/read failed for %s", host);
            }
            warp_tcp_close(c);
        }
    }
    pthread_mutex_unlock(&e->mu);
    return rc;
}

static int resolve_host(warp_exit *e, const char *host, int *family_out, uint8_t *ip_out) {
    struct in6_addr a6;
    struct in_addr a4;
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        if (e->stack != WARP_STACK_V6 && e->stack != WARP_STACK_DUAL) return -1;
        memcpy(ip_out, &a6, 16);
        *family_out = 6;
        return 0;
    }
    if (inet_pton(AF_INET, host, &a4) == 1) {
        if (e->stack != WARP_STACK_V4 && e->stack != WARP_STACK_DUAL) return -1;
        memcpy(ip_out, &a4, 4);
        *family_out = 4;
        return 0;
    }
    int pref = e->stack == WARP_STACK_V6   ? 6
               : e->stack == WARP_STACK_V4 ? 4
                                           : 0;
    /* Optional in-tunnel resolution: keeps proxy targets off local DNS.
     * Falls back to the configured resolve layer when the tunnel query
     * fails, so traffic keeps flowing even if the tunnel DNS path breaks. */
    if (warp_dns_use_tunnel()) {
        char terr[256] = {0};
        if (tunnel_dns_query(e, host, pref == 4 ? 4 : 6, ip_out, family_out, terr,
                             sizeof(terr)) == 0)
            return 0;
        if (pref == 0 &&
            tunnel_dns_query(e, host, 4, ip_out, family_out, terr, sizeof(terr)) == 0)
            return 0;
    }
    uint8_t ips[WARP_DNS_MAX_ADDRS][16];
    int fams[WARP_DNS_MAX_ADDRS];
    int n = warp_resolve_list(host, pref, ips, fams, WARP_DNS_MAX_ADDRS,
                              RESOLVE_TIMEOUT_MS, NULL, 0);
    if (n <= 0) return -1;
    memcpy(ip_out, ips[0], fams[0] == 6 ? 16 : 4);
    *family_out = fams[0];
    return 0;
}

warp_tcp_conn *warp_exit_tcp_connect(warp_exit *e, const char *host, uint16_t port,
                                     int timeout_ms, char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    if (!e) return NULL;
    if (e->failed) {
        set_err(err, errlen, "WARP exit failed: %s", e->last_error);
        return NULL;
    }
    int family = 0;
    uint8_t ip[16] = {0};
    if (resolve_host(e, host, &family, ip) < 0) {
        set_err(err, errlen, "cannot resolve %s for stack", host);
        return NULL;
    }
    pthread_mutex_lock(&e->mu);
    if (!exit_tunnel_ready_locked(e)) {
        pthread_mutex_unlock(&e->mu);
        set_err(err, errlen, "WARP tunnel not ready");
        return NULL;
    }
    int terr = 0;
    warp_tcp_conn *c = warp_tcp_connect(&e->tcp, family, ip, port, timeout_ms, &terr);
    pthread_mutex_unlock(&e->mu);
    if (!c)
        set_err(err, errlen, "tcp connect %s:%u: %s", host, (unsigned)port, strerror(terr));
    return c;
}

ssize_t warp_exit_tcp_read(warp_exit *e, warp_tcp_conn *c, void *buf, size_t len,
                           int timeout_ms) {
    pthread_mutex_lock(&e->mu);
    ssize_t n = warp_tcp_read(c, buf, len, timeout_ms);
    pthread_mutex_unlock(&e->mu);
    return n;
}

ssize_t warp_exit_tcp_write(warp_exit *e, warp_tcp_conn *c, const void *buf, size_t len,
                            int timeout_ms) {
    pthread_mutex_lock(&e->mu);
    ssize_t n = warp_tcp_write(c, buf, len, timeout_ms);
    pthread_mutex_unlock(&e->mu);
    return n;
}

void warp_exit_tcp_shutdown_wr(warp_exit *e, warp_tcp_conn *c) {
    pthread_mutex_lock(&e->mu);
    warp_tcp_shutdown_wr(c);
    pthread_mutex_unlock(&e->mu);
}

void warp_exit_tcp_close(warp_exit *e, warp_tcp_conn *c) {
    pthread_mutex_lock(&e->mu);
    warp_tcp_close(c);
    pthread_mutex_unlock(&e->mu);
}

int warp_exit_tcp_is_open(warp_exit *e, warp_tcp_conn *c) {
    pthread_mutex_lock(&e->mu);
    int open = warp_tcp_is_open(c);
    pthread_mutex_unlock(&e->mu);
    return open;
}

typedef struct {
    warp_exit *e;
    warp_tcp_conn *c;
} warp_io_ctx;

static ssize_t warp_io_read(void *ctx, void *buf, size_t len, int timeout_ms) {
    warp_io_ctx *io = ctx;
    return warp_exit_tcp_read(io->e, io->c, buf, len, timeout_ms);
}

static ssize_t warp_io_write(void *ctx, const void *buf, size_t len, int timeout_ms) {
    warp_io_ctx *io = ctx;
    return warp_exit_tcp_write(io->e, io->c, buf, len, timeout_ms);
}

static void warp_io_close(void *ctx) {
    warp_io_ctx *io = ctx;
    if (!io) return;
    warp_exit_tcp_close(io->e, io->c);
    free(io);
}

int warp_exit_transport(warp_exit *e, warp_tcp_conn *c, http_transport *out) {
    warp_io_ctx *io = malloc(sizeof(*io));
    if (!io) return -1;
    io->e = e;
    io->c = c;
    out->ctx = io;
    out->read = warp_io_read;
    out->write = warp_io_write;
    out->close = warp_io_close;
    return 0;
}

int warp_exit_https_request(warp_exit *e, const char *host, int port, const char *method,
                            const char *path, const char *extra_headers, const char *body,
                            size_t body_len, int timeout_ms, http_response *resp, char *err,
                            size_t errlen) {
    int conn_timeout = timeout_ms > 0 && timeout_ms < 5000 ? timeout_ms : 5000;
    warp_tcp_conn *c = warp_exit_tcp_connect(e, host, (uint16_t)port, conn_timeout, err,
                                             errlen);
    if (!c) return -1;
    http_transport tr;
    if (warp_exit_transport(e, c, &tr) < 0) {
        warp_exit_tcp_close(e, c);
        set_err(err, errlen, "out of memory");
        return -1;
    }
    int r = https_request(&tr, host, port, method, path, extra_headers, body, body_len,
                          timeout_ms, resp, err, errlen);
    if (tr.close) tr.close(tr.ctx);
    return r;
}

int warp_exit_probe(warp_exit *e, char *egress, size_t egress_cap, int timeout_ms, char *err,
                    size_t errlen) {
    if (egress && egress_cap) egress[0] = 0;
    if (err && errlen) err[0] = 0;
    if (!e) return -1;
    int wait_ms = timeout_ms > 0 ? timeout_ms : 30000;
    if (warp_exit_wait_ready(e, wait_ms) < 0) {
        set_err(err, errlen, "WARP tunnel not ready: %s",
                e->last_error[0] ? e->last_error : "handshake timeout");
        return -1;
    }
    const char *targets[2];
    int ntargets = 0;
    if (e->stack == WARP_STACK_V4) {
        targets[ntargets++] = "1.1.1.1";
    } else if (e->stack == WARP_STACK_V6) {
        targets[ntargets++] = "2606:4700:4700::1111";
    } else {
        targets[ntargets++] = "2606:4700:4700::1111";
        targets[ntargets++] = "1.1.1.1";
    }
    int req_timeout = timeout_ms > 0 ? timeout_ms : 15000;
    char local_err[256] = {0};
    for (int i = 0; i < ntargets; i++) {
        http_response resp;
        memset(&resp, 0, sizeof(resp));
        char local_err2[256] = {0};
        int r = warp_exit_https_request(e, targets[i], 443, "GET", "/cdn-cgi/trace",
                                        "User-Agent: warp-c\r\nAccept: */*\r\n", NULL, 0,
                                        req_timeout, &resp, local_err2, sizeof(local_err2));
        if (r < 0) {
            snprintf(local_err, sizeof(local_err), "%s", local_err2);
            continue;
        }
        char ip[128] = {0};
        int warp_on = 0;
        if (resp.body) {
            char *save = NULL;
            for (char *line = strtok_r(resp.body, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                size_t l = strlen(line);
                while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == ' ')) line[--l] = 0;
                if (strncmp(line, "ip=", 3) == 0) {
                    snprintf(ip, sizeof(ip), "%s", line + 3);
                } else if (strcmp(line, "warp=on") == 0) {
                    warp_on = 1;
                }
            }
        }
        int status = resp.status;
        http_response_free(&resp);
        if (status != 200 || !warp_on || !ip[0]) {
            snprintf(local_err, sizeof(local_err),
                     "invalid trace (status=%d warp=%d ip=%s)", status, warp_on, ip);
            continue;
        }
        if (egress && egress_cap) snprintf(egress, egress_cap, "%s", ip);
        return 0;
    }
    set_err(err, errlen, "WARP probe failed: %s", local_err[0] ? local_err : "no target");
    return -1;
}

const char *warp_exit_error(const warp_exit *e) {
    if (!e) return "";
    return e->last_error;
}

const char *warp_exit_endpoint(const warp_exit *e) { return e ? e->endpoint : ""; }
int warp_exit_handshakes(const warp_exit *e) { return e ? e->handshake_count : 0; }
int warp_exit_stack(const warp_exit *e) { return e ? e->stack : -1; }
