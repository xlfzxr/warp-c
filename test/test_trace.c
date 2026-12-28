#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/reg.h"
#include "../src/util.h"
#include "../src/warp_exit.h"

int main(int argc, char **argv) {
    const char *stack = argc > 1 ? argv[1] : "ipv6";
    warp_registration reg;
    char err[256] = {0};
    int retry = 0;
    int verbose = getenv("WARP_DEBUG") != NULL;
    uint64_t t0 = 0;
    if (!verbose) {
        printf("registering...\n");
        fflush(stdout);
    }
    t0 = now_ms();
    if (warp_register(&reg, &retry, err, sizeof(err)) < 0) {
        printf("register failed: %s (retry_after=%d)\n", err, retry);
        return 1;
    }
    printf("registered in %llums: v6=%s v4=%s endpoints=%d\n",
           (unsigned long long)(now_ms() - t0), reg.address_v6, reg.address_v4,
           reg.endpoint_count);
    fflush(stdout);

    t0 = now_ms();
    warp_exit *e = warp_exit_create(&reg, stack, err, sizeof(err));
    if (!e) {
        printf("exit create failed: %s\n", err);
        return 1;
    }
    printf("exit created in %llums, waiting for handshake...\n",
           (unsigned long long)(now_ms() - t0));
    fflush(stdout);
    if (warp_exit_wait_ready(e, 20000) < 0) {
        printf("handshake failed: %s (endpoint=%s)\n", err, warp_exit_endpoint(e));
        warp_exit_destroy(e);
        return 1;
    }
    printf("handshake OK in %llums via %s (handshakes=%d)\n",
           (unsigned long long)(now_ms() - t0), warp_exit_endpoint(e),
           warp_exit_handshakes(e));
    fflush(stdout);

    t0 = now_ms();
    char egress[128] = {0};
    int r = warp_exit_probe(e, egress, sizeof(egress), 15000, err, sizeof(err));
    if (r < 0) {
        printf("probe failed: %s\n", err);
        warp_exit_destroy(e);
        return 1;
    }
    printf("PROBE OK in %llums: egress=%s (local v6=%s)\n",
           (unsigned long long)(now_ms() - t0), egress, reg.address_v6);
    warp_exit_destroy(e);
    return 0;
}
