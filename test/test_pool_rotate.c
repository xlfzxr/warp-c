#include <stdio.h>
#include <string.h>

#include "../src/pool.h"
#include "../src/util.h"

int main(void) {
    char err[256] = {0};
    warp_pool *p = warp_pool_create(2, "ipv6", err, sizeof(err));
    if (!p) {
        printf("pool create failed: %s\n", err);
        return 1;
    }
    warp_pool_snapshot s;
    warp_pool_snapshot_get(p, &s);
    printf("initial active=%d cooling=%d egress0=%s\n", s.active, s.cooling,
           s.egress_count ? s.egress[0] : "-");
    warp_exit *e = warp_pool_acquire(p, 30000, err, sizeof(err));
    if (!e) {
        printf("acquire failed: %s\n", err);
        warp_pool_destroy(p);
        return 1;
    }
    char old_egress[128] = {0};
    warp_pool_snapshot_get(p, &s);
    if (s.egress_count) snprintf(old_egress, sizeof(old_egress), "%s", s.egress[0]);
    printf("acquired exit (penalizing 429)...\n");
    warp_pool_report(p, e, 429, NULL);
    warp_pool_release(p, e);
    warp_pool_snapshot_get(p, &s);
    printf("after report active=%d cooling=%d\n", s.active, s.cooling);
    uint64_t deadline = now_ms() + 60000;
    while (now_ms() < deadline) {
        warp_pool_snapshot_get(p, &s);
        if (s.active >= 1) break;
        struct timespec ts = {0, 200000000L};
        nanosleep(&ts, NULL);
    }
    warp_pool_snapshot_get(p, &s);
    if (s.active < 1 || s.egress_count < 1) {
        printf("rotation failed: active=%d cooling=%d\n", s.active, s.cooling);
        warp_pool_destroy(p);
        return 1;
    }
    printf("rotated: active=%d cooling=%d old=%s new=%s\n", s.active, s.cooling, old_egress,
           s.egress[0]);
    warp_exit *e2 = warp_pool_acquire(p, 10000, err, sizeof(err));
    if (!e2) {
        printf("second acquire failed: %s\n", err);
        warp_pool_destroy(p);
        return 1;
    }
    warp_pool_release(p, e2);
    int ok = strcmp(old_egress, s.egress[0]) != 0;
    printf("%s\n", ok ? "ROTATE OK" : "ROTATE SAME EGRESS");
    warp_pool_destroy(p);
    return ok ? 0 : 1;
}
