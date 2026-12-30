#ifndef WARP_POOL_H
#define WARP_POOL_H

#include <stddef.h>
#include <stdint.h>

#include "warp_exit.h"

#define WARP_POOL_MAX_SIZE 64
#define WARP_POOL_MAX_EXITS 512
#define WARP_POOL_RECENT_RETIRES 16

typedef struct warp_pool warp_pool;

typedef struct {
    char stack[16];
    int size;
    int preload;
    int active;
    int standby;
    int cooling;
    int inflight;
    int sticky;
    int egress_count;
    char egress[WARP_POOL_MAX_SIZE][128];
} warp_pool_snapshot;

/* Rotation/stability policy for egress exits. A zero cooldown_ms disables
 * the base cooldown; cooldown_max_ms==0 means "no cap"; max_leases==0 and
 * max_exit_age_ms==0 disable those proactive rotation triggers. Passing
 * NULL to warp_pool_create_ex selects warp_pool_default_config(). */
typedef struct {
    uint64_t max_exit_age_ms;    /* proactive retire after this age (+jitter) */
    int max_leases;              /* proactive retire after this many leases */
    uint64_t cooldown_ms;        /* base /64 cooldown on retire */
    uint64_t cooldown_max_ms;    /* cap for strike-escalated cooldown; 0 = uncapped */
    int masque;                  /* 1 = MASQUE CONNECT-IP exits */
    int masque_transport;       /* WARP_MASQUE_TRANSPORT_H2 (default) or _H3 */
} warp_pool_config;

warp_pool_config warp_pool_default_config(void);

typedef struct {
    uint64_t uptime_ms;
    char stack[16];
    int size;
    int preload;
    int active;
    int standby;
    int cooling;
    int inflight;
    int sticky;
    uint64_t requests;
    uint64_t failed_requests;
    uint64_t bytes_up;
    uint64_t bytes_down;
    uint64_t retires;
    uint64_t exits_created;
    uint64_t windowed_errors;
    uint64_t proactive_rotations;
    int distinct_egress_64;
    uint64_t rotate_after_ms;
    int max_leases;
    uint64_t cooldown_ms;
    uint64_t cooldown_max_ms;
} warp_pool_stats;

typedef struct {
    int index;
    uint64_t id;
    char egress[128];
    char key[128];
    char endpoint[256];
    int active;
    int refs;
    int sticky_keys;
    int handshakes;
    int handshake_ms;
    uint64_t age_ms;
    int retire_code;
    char retire_reason[32];
    uint64_t retired_age_ms;
    int healthy;
    int probe_failures;
    uint64_t last_probe_ms;
    int consecutive_failures;
    int windowed_errors; /* failures within WARP_WINDOWED_ERROR_WINDOW_MS */
    int leases;          /* successful acquires served by this exit */
    int64_t rotate_in_ms; /* ms until proactive age rotation; -1 if disabled */
} warp_pool_exit_info;

typedef struct {
    char key[128];
    uint64_t entry_id;
    int exit_index;
    uint64_t last_used_age_ms;
} warp_pool_sticky_info;

typedef struct {
    char egress[128];
    char key[128];
    int code;
    char reason[32];
    uint64_t age_ms;
} warp_pool_retire_info;

/* Creates a pool with one ready exit (registration + handshake + probe) and
 * preloads the rest in the background. stack: "ipv6" (default), "ipv4", "dual". */
warp_pool *warp_pool_create(int size, const char *stack, char *err, size_t errlen);
/* Same as warp_pool_create but with an explicit rotation policy (NULL =
 * defaults). */
warp_pool *warp_pool_create_ex(int size, const char *stack, const warp_pool_config *cfg,
                              char *err, size_t errlen);
void warp_pool_destroy(warp_pool *p);

/* Egress rotation key: IPv6 egresses are masked to their /64 block
 * ("<net>/64"), anything else passes through as "<egress>/32". Returns 1
 * for an IPv6 /64 key, 0 otherwise, -1 on bad arguments. */
int warp_egress_key(const char *egress, char *key, size_t cap);
/* Strike-escalated cooldown: strikes>=1 -> base << (strikes-1), capped at
 * max_ms when max_ms>0 (0 = uncapped). Overflow-safe; base 0 -> 0. */
uint64_t warp_cooldown_ms_for_strikes(uint64_t base_ms, uint64_t max_ms, int strikes);

/* Lease of an active exit, chosen by health/age/lease scoring (ties broken
 * round-robin); ref-counted so exits are only destroyed once every lease is
 * released. */
warp_exit *warp_pool_acquire(warp_pool *p, int timeout_ms, char *err, size_t errlen);
/* Sticky lease: the same non-empty key reuses the same active exit until that
 * exit is retired (e.g. 429/403), then transparently rebinds to a fresh one. */
warp_exit *warp_pool_acquire_sticky(warp_pool *p, const char *sticky_key, int timeout_ms,
                                    char *err, size_t errlen);
void warp_pool_release(warp_pool *p, warp_exit *e);

/* Wait until at least preload exits are active (or timeout_ms elapses).
 * Returns 0 when preloaded, -1 on timeout/closed pool. */
int warp_pool_wait_preload(warp_pool *p, int timeout_ms);

/* Wait until the pool reaches its full configured size (or timeout_ms
 * elapses). Returns 0 when full, -1 on timeout/closed pool. */
int warp_pool_wait_full(warp_pool *p, int timeout_ms);

/* Feed an HTTP status observed through e; 429/403 retires the exit, cools its
 * /64 egress block and replaces it in the background. */
void warp_pool_report(warp_pool *p, warp_exit *e, int http_status, const char *retry_after);

/* Parse a Retry-After header value given as delay-seconds. Returns 0 when
 * absent or not a plain integer. */
int64_t warp_parse_retry_after(const char *s);

/* Force-retire the exit bound to e with the given code/reason (e.g. for a
 * classified 403 challenge or an error spike). */
void warp_pool_retire(warp_pool *p, warp_exit *e, int code, const char *reason);

/* Note one completed request outcome for an exit (status/failed); too many
 * consecutive failures (>= WARP_CONSEC_FAIL_LIMIT) force-retire it. */
void warp_pool_note_status(warp_pool *p, warp_exit *e, int status, int failed);

/* Returns the count of errors in the rolling window (last WINDOW_MS). */
uint64_t warp_pool_windowed_errors(warp_pool *p);

void warp_pool_snapshot_get(warp_pool *p, warp_pool_snapshot *out);

/* Observability / control-plane accessors (all thread-safe). */
void warp_pool_stats_get(warp_pool *p, warp_pool_stats *out);
/* Returns number of exit entries written (up to cap), in pool list order.
 * `index` in each entry matches that order and is accepted by retire_index. */
int warp_pool_get_exits(warp_pool *p, warp_pool_exit_info *out, int cap);
/* Recent retirements, newest first. Returns number written (up to cap). */
int warp_pool_get_recent_retires(warp_pool *p, warp_pool_retire_info *out, int cap);
/* Sticky bindings; exit_index is -1 if the mapped exit is no longer active. */
int warp_pool_get_sticky(warp_pool *p, warp_pool_sticky_info *out, int cap);
/* Remove a sticky binding. Returns 1 if found and removed, 0 if absent. */
int warp_pool_unpin_sticky(warp_pool *p, const char *key);
/* Force-retire an active exit by current list index (same path as 429/403).
 * Returns 1 on success, 0 if index out of range, -1 if exit is not active. */
int warp_pool_retire_index(warp_pool *p, int index, const char *reason);
/* Current list index for an exit pointer, or -1 if not found. */
int warp_pool_exit_index(warp_pool *p, warp_exit *e);
/* Record one completed SOCKS request for stats/logging. */
void warp_pool_record_request(warp_pool *p, int failed, uint64_t bytes_up,
                              uint64_t bytes_down);

#endif
