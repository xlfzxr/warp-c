#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../src/reg.h"
#include "../src/util.h"
#include "../src/wg.h"

static int recv_cb(void *ctx, const uint8_t *pkt, size_t len) {
    (void)ctx;
    printf("  inner packet len=%zu first=%02x\n", len, len ? pkt[0] : 0);
    return 0;
}

static int parse_ep(const char *ep, struct sockaddr_storage *ss, socklen_t *slen) {
    char host[128];
    int port = 2408;
    memset(ss, 0, sizeof(*ss));
    if (ep[0] == '[') {
        const char *close = strchr(ep, ']');
        if (!close) return -1;
        size_t n = (size_t)(close - ep - 1);
        if (n >= sizeof(host)) return -1;
        memcpy(host, ep + 1, n);
        host[n] = 0;
        if (close[1] == ':') port = atoi(close + 2);
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)ss;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons((uint16_t)port);
        if (inet_pton(AF_INET6, host, &s->sin6_addr) != 1) return -1;
        *slen = sizeof(*s);
        return AF_INET6;
    }
    const char *colon = strrchr(ep, ':');
    if (!colon) return -1;
    size_t n = (size_t)(colon - ep);
    if (n >= sizeof(host)) return -1;
    memcpy(host, ep, n);
    host[n] = 0;
    port = atoi(colon + 1);
    if (!strcmp(host, "engage.cloudflareclient.com")) {
        /* resolve IPv4/6 via getaddrinfo */
        return -1;
    }
    struct sockaddr_in *s = (struct sockaddr_in *)ss;
    s->sin_family = AF_INET;
    s->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &s->sin_addr) != 1) return -1;
    *slen = sizeof(*s);
    return AF_INET;
}

static int try_endpoint(const warp_registration *reg, const char *ep, int timeout_ms) {
    struct sockaddr_storage dst;
    socklen_t dstlen = 0;
    int family = parse_ep(ep, &dst, &dstlen);
    if (family < 0) return -1;
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    wg_state *wg = wg_new(reg->private_key, reg->peer_public_key);
    wg_set_recv_cb(wg, recv_cb, NULL);
    uint8_t init[WG_INITIATION_SIZE];
    uint64_t now = now_ms();
    if (!wg_build_initiation(wg, init, now)) {
        wg_free(wg);
        close(fd);
        return -1;
    }
    sendto(fd, init, sizeof(init), 0, (struct sockaddr *)&dst, dstlen);
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    int result = 0;
    if (poll(&pfd, 1, timeout_ms) > 0) {
        uint8_t buf[2048];
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            uint32_t type = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) |
                            ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
            int ev = wg_handle_packet(wg, buf, (size_t)n, now_ms());
            printf("  recv len=%zd type=%u event=%d session=%d\n", n, type, ev,
                   wg_has_session(wg));
            if (ev & WG_EVENT_SESSION) {
                uint8_t out[128];
                int tl = wg_build_transport(wg, NULL, 0, out, sizeof(out), now_ms());
                if (tl > 0) {
                    sendto(fd, out, (size_t)tl, 0, (struct sockaddr *)&dst, dstlen);
                    printf("  keepalive sent (%d bytes)\n", tl);
                }
                result = 1;
            } else if (ev & WG_EVENT_COOKIE) {
                printf("  cookie reply received\n");
                result = 2;
            }
        }
    } else {
        printf("  timeout\n");
    }
    wg_free(wg);
    close(fd);
    return result;
}

int main(void) {
    warp_registration reg;
    char err[256] = {0};
    int retry = 0;
    if (warp_register(&reg, &retry, err, sizeof(err)) < 0) {
        printf("register failed: %s (retry_after=%d)\n", err, retry);
        return 1;
    }
    printf("registered id=%s\n", reg.id);
    printf("v6=%s peer=%.12s... endpoints=%d\n", reg.address_v6,
           reg.peer_public_key_b64, reg.endpoint_count);
    int ok = 0;
    for (int i = 0; i < reg.endpoint_count && i < 12; i++) {
        printf("trying %s\n", reg.endpoints[i]);
        int r = try_endpoint(&reg, reg.endpoints[i], 4000);
        if (r == 1) {
            printf("SUCCESS on %s\n", reg.endpoints[i]);
            ok = 1;
            break;
        }
    }
    printf(ok ? "HANDSHAKE OK\n" : "HANDSHAKE FAILED\n");
    return ok ? 0 : 1;
}
