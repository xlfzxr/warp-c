#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../src/util.h"
#include "../src/wg.h"

static int recv_cb(void *ctx, const uint8_t *pkt, size_t len) {
    (void)ctx;
    printf("inner packet len=%zu first=%02x\n", len, len ? pkt[0] : 0);
    return 0;
}

int main(int argc, char **argv) {
    const char *host = argc > 1 ? argv[1] : "162.159.192.1";
    int port = argc > 2 ? atoi(argv[2]) : 2408;
    uint8_t peer_pub[32];
    const char *peer_b64 = argc > 3 ? argv[3]
                                    : "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
    if (base64_decode(peer_b64, strlen(peer_b64), peer_pub, 32) != 32) {
        fprintf(stderr, "bad peer key\n");
        return 1;
    }
    uint8_t priv[32];
    if (argc > 4) {
        if (base64_decode(argv[4], strlen(argv[4]), priv, 32) != 32) {
            fprintf(stderr, "bad local priv key\n");
            return 1;
        }
    } else {
        random_bytes(priv, 32);
    }
    priv[0] &= 248;
    priv[31] = (priv[31] & 127) | 64;

    int family = strchr(host, ':') ? AF_INET6 : AF_INET;
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_storage dst;
    memset(&dst, 0, sizeof(dst));
    socklen_t dstlen;
    if (family == AF_INET6) {
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)&dst;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons((uint16_t)port);
        inet_pton(AF_INET6, host, &s->sin6_addr);
        dstlen = sizeof(*s);
    } else {
        struct sockaddr_in *s = (struct sockaddr_in *)&dst;
        s->sin_family = AF_INET;
        s->sin_port = htons((uint16_t)port);
        inet_pton(AF_INET, host, &s->sin_addr);
        dstlen = sizeof(*s);
    }

    wg_state *wg = wg_new(priv, peer_pub);
    wg_set_recv_cb(wg, recv_cb, NULL);
    uint8_t msg[WG_INITIATION_SIZE];
    uint64_t now = now_ms();
    if (!wg_build_initiation(wg, msg, now)) {
        fprintf(stderr, "build initiation failed\n");
        return 1;
    }
    ssize_t s = sendto(fd, msg, sizeof(msg), 0, (struct sockaddr *)&dst, dstlen);
    printf("sent initiation %zd bytes\n", s);

    uint8_t buf[2048];
    for (int attempt = 0; attempt < 3; attempt++) {
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        int pr = poll(&pfd, 1, 3000);
        if (pr <= 0) {
            printf("timeout waiting for response\n");
            break;
        }
        struct sockaddr_storage src;
        socklen_t sl = sizeof(src);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &sl);
        if (n <= 0) break;
        uint32_t type = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) |
                        ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
        printf("recv packet len=%zd type=%u\n", n, type);
        now = now_ms();
        int ev = wg_handle_packet(wg, buf, (size_t)n, now);
        printf("event=%d session=%d\n", ev, wg_has_session(wg));
        if (ev & WG_EVENT_COOKIE) {
            printf("cookie reply received, rebuilding initiation\n");
            if (wg_build_initiation(wg, msg, now)) {
                sendto(fd, msg, sizeof(msg), 0, (struct sockaddr *)&dst, dstlen);
            }
        }
        if (ev & WG_EVENT_SESSION) {
            uint8_t out[128];
            int tl = wg_build_transport(wg, NULL, 0, out, sizeof(out), now_ms());
            if (tl > 0) {
                sendto(fd, out, (size_t)tl, 0, (struct sockaddr *)&dst, dstlen);
                printf("sent keepalive %d bytes\n", tl);
            }
            break;
        }
    }
    wg_free(wg);
    close(fd);
    return 0;
}
