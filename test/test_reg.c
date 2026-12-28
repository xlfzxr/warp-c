#include <stdio.h>
#include <string.h>
#include "../src/reg.h"

int main(void) {
    warp_registration reg;
    char err[256] = {0};
    int retry = 0;
    if (warp_register(&reg, &retry, err, sizeof(err)) < 0) {
        printf("register failed: %s (retry_after=%d)\n", err, retry);
        return 1;
    }
    printf("id=%s\n", reg.id);
    printf("v4=%s\n", reg.address_v4);
    printf("v6=%s\n", reg.address_v6);
    printf("peer=%s\n", reg.peer_public_key_b64);
    printf("endpoints (%d):\n", reg.endpoint_count);
    for (int i = 0; i < reg.endpoint_count; i++) printf("  %s\n", reg.endpoints[i]);
    return 0;
}
