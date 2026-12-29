#include <stdio.h>
#include <string.h>

#include "../src/pool.h"

static int failures = 0;

static void check_str(const char *name, const char *got, const char *want) {
    if (strcmp(got, want) != 0) {
        printf("FAIL %s: got '%s' want '%s'\n", name, got, want);
        failures++;
    } else {
        printf("ok %s -> %s\n", name, got);
    }
}

static void check_u64(const char *name, uint64_t got, uint64_t want) {
    if (got != want) {
        printf("FAIL %s: got %llu want %llu\n", name, (unsigned long long)got,
               (unsigned long long)want);
        failures++;
    } else {
        printf("ok %s -> %llu\n", name, (unsigned long long)got);
    }
}

static void check_int(const char *name, long got, long want) {
    if (got != want) {
        printf("FAIL %s: got %ld want %ld\n", name, got, want);
        failures++;
    } else {
        printf("ok %s -> %ld\n", name, got);
    }
}

int main(void) {
    char key[128] = {0};

    /* IPv6 egresses collapse to their /64 block. */
    check_int("v6 rc", warp_egress_key("2606:4700:110:8230:abcd:1234:5678:9abc", key,
                                       sizeof(key)),
              1);
    check_str("v6 /64", key, "2606:4700:110:8230::/64");
    warp_egress_key("2606:4700:110:8230:0000:0000:0000:0001", key, sizeof(key));
    check_str("v6 same /64", key, "2606:4700:110:8230::/64");
    warp_egress_key("2606:4700:110:8231:abcd:1234:5678:9abc", key, sizeof(key));
    check_str("v6 other /64", key, "2606:4700:110:8231::/64");

    /* IPv4 and unparseable egresses pass through with a /32 suffix. */
    check_int("v4 rc", warp_egress_key("104.28.215.133", key, sizeof(key)), 0);
    check_str("v4 /32", key, "104.28.215.133/32");
    warp_egress_key("not-an-ip", key, sizeof(key));
    check_str("garbage passthrough", key, "not-an-ip/32");

    /* Bad arguments. */
    check_int("null egress", warp_egress_key(NULL, key, sizeof(key)), -1);
    check_int("null key", warp_egress_key("::1", NULL, 16), -1);
    check_int("zero cap", warp_egress_key("::1", key, 0), -1);

    /* Strike-escalated cooldown: doubles per strike, capped, overflow-safe. */
    check_u64("strike1", warp_cooldown_ms_for_strikes(120000, 1800000, 1), 120000);
    check_u64("strike2", warp_cooldown_ms_for_strikes(120000, 1800000, 2), 240000);
    check_u64("strike3", warp_cooldown_ms_for_strikes(120000, 1800000, 3), 480000);
    check_u64("strike4", warp_cooldown_ms_for_strikes(120000, 1800000, 4), 960000);
    check_u64("strike5 capped", warp_cooldown_ms_for_strikes(120000, 1800000, 5), 1800000);
    check_u64("strike100 capped", warp_cooldown_ms_for_strikes(120000, 1800000, 100),
              1800000);
    check_u64("strike0 treated as 1", warp_cooldown_ms_for_strikes(120000, 1800000, 0),
              120000);
    check_u64("negative strikes", warp_cooldown_ms_for_strikes(120000, 1800000, -3),
              120000);
    check_u64("base0", warp_cooldown_ms_for_strikes(0, 1800000, 5), 0);
    check_u64("uncapped", warp_cooldown_ms_for_strikes(1000, 0, 4), 8000);
    check_u64("no overflow", warp_cooldown_ms_for_strikes(UINT64_MAX / 2 + 1, 0, 2),
              UINT64_MAX);
    check_u64("max<base first strike", warp_cooldown_ms_for_strikes(5000, 1000, 1), 1000);

    /* Default rotation policy. */
    warp_pool_config cfg = warp_pool_default_config();
    check_u64("default max_age", cfg.max_exit_age_ms, 1800000);
    check_int("default max_leases", cfg.max_leases, 0);
    check_u64("default cooldown", cfg.cooldown_ms, 120000);
    check_u64("default cooldown max", cfg.cooldown_max_ms, 1800000);

    if (failures) {
        printf("ROTATION TEST FAILED: %d failure(s)\n", failures);
        return 1;
    }
    printf("ROTATION TEST OK\n");
    return 0;
}
