#include "pool.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "reg.h"
#include "util.h"

#define EGRESS_COOLDOWN_MS 120000
#define REFILL_RETRY_MS 2000
#define REFILL_FAILURE_THRESHOLD 5
#define REFILL_BACKOFF_BASE_MS 15000
#define REFILL_BACKOFF_MAX_MS 60000
#define MAX_RATE_LIMIT_PAUSE_MS 300000
#define WARP_STICKY_MAX 512
#define HEALTH_PROBE_INTERVAL_MS 60000
#define HEALTH_PROBE_FAIL_THRESHOLD 3
#define WARP_CONSEC_FAIL_LIMIT 3
#define WARP_WINDOWED_ERROR_WINDOW_MS 60000
#define WARP_WINDOWED_ERROR_SAMPLES 60
#define WARP_WINDOWED_FAIL_LIMIT 5
/* Jittered preload: random stagger between successive background exit
 * registrations so parallel exits do not all register at once. */
#define REFILL_JITTER_MAX_MS 500
#define REFILL_JITTER_RETRY_MS 750

typedef struct pool_entry {
    warp_exit *exit;
    uint64_t id;
    char egress[128];
    char key[128];
    int refs;
    int active;
    uint64_t created_ms;
    int handshake_ms;
    int retire_code;
    char retire_reason[32];
    uint64_t retired_ms;
    struct pool_entry *next;
    int healthy;
    int probe_failures;
    uint64_t last_probe_ms;
    int consecutive_failures;
    /* Windowed error tracking: sliding window of last N HTTP status codes */
    int windowed_failures;      /* count of failures in current window */
    uint64_t window_start_ms;   /* when current window started */
    uint64_t windowed_errors[WARP_WINDOWED_ERROR_SAMPLES]; /* status codes, 0 = unused */
    int windowed_idx;           /* circular index into windowed_errors */
} pool_entry;

typedef struct retire_record {
    char egress[128];
    char key[128];
    int code;
    char reason[32];
    uint64_t retired_ms;
} retire_record;

typedef struct cooling_entry {
    char key[128];
    uint64_t until_ms;
    struct cooling_entry *next;
} cooling_entry;

typedef struct sticky_entry {
    char key[128];
    uint64_t entry_id;
    uint64_t last_used_ms;
    struct sticky_entry *next;
} sticky_entry;

struct warp_pool {
    pthread_mutex_t mu;
    pthread_cond_t cond;
    char stack[16];
    int size;
    int preload;
    pool_entry *entries;
    cooling_entry *cooling;
    sticky_entry *sticky;
    uint64_t next_entry_id;
    int sticky_count;
    int active_count;
    int inflight;
    int waiting;
    int next;
    int closed;
    int refilling;
    int refill_failures;
    uint64_t pause_until;
    pthread_t worker;
    int worker_started;
    pthread_t health_worker;
    int health_worker_started;
    uint64_t started_ms;
    uint64_t requests;
    uint64_t failed_requests;
    uint64_t bytes_up;
    uint64_t bytes_down;
    uint64_t retires;
    uint64_t exits_created;
    retire_record recent_retires[WARP_POOL_RECENT_RETIRES];
    int recent_head;
    int recent_count;
    /* windowed error rate: ring buffer of error timestamps (ms) */
    uint64_t windowed_error_ts[WARP_WINDOWED_ERROR_SAMPLES];
    int windowed_error_head;
    int windowed_error_count;
};

static void set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static void wait_cond_until(warp_pool *p, uint64_t deadline_ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(deadline_ms / 1000);
    ts.tv_nsec = (long)(deadline_ms % 1000) * 1000000L;
    pthread_cond_timedwait(&p->cond, &p->mu, &ts);
}

static void egress_key(const char *egress, char *key, size_t cap) {
    struct in6_addr a6;
    if (inet_pton(AF_INET6, egress, &a6) == 1) {
        memset(a6.s6_addr + 8, 0, 8);
        char buf[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, &a6, buf, sizeof(buf)))
            snprintf(key, cap, "%s/64", buf);
        else
            snprintf(key, cap, "%s/64", egress);
        return;
    }
    snprintf(key, cap, "%s/32", egress);
}

static void purge_cooling_locked(warp_pool *p, uint64_t now) {
    cooling_entry **pp = &p->cooling;
    while (*pp) {
        cooling_entry *c = *pp;
        if (c->until_ms <= now) {
            *pp = c->next;
            free(c);
        } else {
            pp = &c->next;
        }
    }
}

static int has_active_key_locked(warp_pool *p, const char *key) {
    for (pool_entry *e = p->entries; e; e = e->next) {
        if (e->active && strcmp(e->key, key) == 0) return 1;
    }
    return 0;
}

static int has_cooling_key_locked(warp_pool *p, const char *key, uint64_t now) {
    for (cooling_entry *c = p->cooling; c; c = c->next) {
        if (c->until_ms > now && strcmp(c->key, key) == 0) return 1;
    }
    return 0;
}

static void add_cooling_locked(warp_pool *p, const char *key, uint64_t until) {
    purge_cooling_locked(p, until > EGRESS_COOLDOWN_MS ? until - EGRESS_COOLDOWN_MS : 0);
    for (cooling_entry *c = p->cooling; c; c = c->next) {
        if (strcmp(c->key, key) == 0) {
            if (c->until_ms < until) c->until_ms = until;
            return;
        }
    }
    cooling_entry *c = calloc(1, sizeof(*c));
    if (!c) return;
    snprintf(c->key, sizeof(c->key), "%s", key);
    c->until_ms = until;
    c->next = p->cooling;
    p->cooling = c;
}

static void sticky_evict_one_locked(warp_pool *p) {
    if (!p->sticky) return;
    sticky_entry **victim = NULL;
    uint64_t oldest = UINT64_MAX;
    for (sticky_entry **cur = &p->sticky; *cur; cur = &(*cur)->next) {
        if ((*cur)->last_used_ms < oldest) {
            oldest = (*cur)->last_used_ms;
            victim = cur;
        }
    }
    if (victim) {
        sticky_entry *v = *victim;
        *victim = v->next;
        free(v);
        if (p->sticky_count > 0) p->sticky_count--;
    }
}

static sticky_entry *sticky_find_locked(warp_pool *p, const char *key, int create) {
    for (sticky_entry *s = p->sticky; s; s = s->next) {
        if (strcmp(s->key, key) == 0) return s;
    }
    if (!create) return NULL;
    if (p->sticky_count >= WARP_STICKY_MAX) sticky_evict_one_locked(p);
    sticky_entry *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    snprintf(s->key, sizeof(s->key), "%s", key);
    s->next = p->sticky;
    p->sticky = s;
    p->sticky_count++;
    return s;
}

static void record_retire_locked(warp_pool *p, pool_entry *en, int code, const char *reason,
                                 uint64_t now) {
    en->active = 0;
    en->retire_code = code;
    snprintf(en->retire_reason, sizeof(en->retire_reason), "%s", reason ? reason : "unknown");
    en->retired_ms = now;
    p->retires++;
    p->recent_head = (p->recent_head + 1) % WARP_POOL_RECENT_RETIRES;
    retire_record *r = &p->recent_retires[p->recent_head];
    memset(r, 0, sizeof(*r));
    snprintf(r->egress, sizeof(r->egress), "%s", en->egress);
    snprintf(r->key, sizeof(r->key), "%s", en->key);
    r->code = code;
    snprintf(r->reason, sizeof(r->reason), "%s", en->retire_reason);
    r->retired_ms = now;
    if (p->recent_count < WARP_POOL_RECENT_RETIRES) p->recent_count++;
}

static pool_entry *find_active_by_id_locked(warp_pool *p, uint64_t id) {
    if (id == 0) return NULL;
    for (pool_entry *en = p->entries; en; en = en->next) {
        if (en->active && en->id == id) return en;
    }
    return NULL;
}

static int desired_locked(warp_pool *p) {
    int want = p->inflight + p->waiting + 1;
    if (want < p->preload) want = p->preload;
    if (want < 2) want = 2;
    if (want > p->size) want = p->size;
    return want;
}

/* Registration + tunnel + handshake + probe. Runs without the pool lock. */
static warp_exit *make_exit(const char *stack, char *egress, size_t egcap, char *key,
                            size_t keycap, int *retry_after, int *handshake_ms, char *err,
                            size_t errlen) {
    *retry_after = 0;
    if (handshake_ms) *handshake_ms = 0;
    warp_registration reg;
    int retry = 0;
    char local_err[256] = {0};
    if (warp_register(&reg, &retry, local_err, sizeof(local_err)) < 0) {
        *retry_after = retry;
        set_err(err, errlen, "register: %s", local_err);
        return NULL;
    }
    warp_exit *e = warp_exit_create(&reg, stack, local_err, sizeof(local_err));
    if (!e) {
        set_err(err, errlen, "exit: %s", local_err);
        return NULL;
    }
    uint64_t hs0 = now_ms();
    if (warp_exit_wait_ready(e, 30000) < 0) {
        set_err(err, errlen, "handshake: WARP tunnel not ready (30s timeout)");
        warp_exit_destroy(e);
        return NULL;
    }
    if (handshake_ms) *handshake_ms = (int)(now_ms() - hs0);
    if (warp_exit_probe(e, egress, egcap, 15000, local_err, sizeof(local_err)) < 0) {
        set_err(err, errlen, "probe: %s", local_err);
        warp_exit_destroy(e);
        return NULL;
    }
    egress_key(egress, key, keycap);
    return e;
}

static void pool_force_retire_entry_locked(warp_pool *p, pool_entry *en, int code,
                                           const char *reason, uint64_t cool_until,
                                           warp_exit **destroy_out) {
    if (destroy_out) *destroy_out = NULL;
    if (!p || !en || !en->active) return;
    int still = 0;
    for (pool_entry *e = p->entries; e; e = e->next) {
        if (e == en) { still = 1; break; }
    }
    if (!still || !en->active) return;
    uint64_t now = now_ms();
    if (p->active_count > 0) p->active_count--;
    add_cooling_locked(p, en->key, cool_until);
    record_retire_locked(p, en, code, reason ? reason : "unknown", now);
    if (en->refs == 0) {
        pool_entry **pp = &p->entries;
        while (*pp) {
            if (*pp == en) {
                *pp = en->next;
                break;
            }
            pp = &(*pp)->next;
        }
        if (destroy_out) *destroy_out = en->exit;
    }
    pthread_cond_broadcast(&p->cond);
}

static void pool_force_retire_entry(warp_pool *p, pool_entry *en, int code, const char *reason) {
    if (!p || !en || !en->active) return;
    warp_exit *destroy = NULL;
    pthread_mutex_lock(&p->mu);
    pool_force_retire_entry_locked(p, en, code, reason,
                                   now_ms() + EGRESS_COOLDOWN_MS, &destroy);
    int active = en->active;
    pthread_mutex_unlock(&p->mu);
    (void)active;
    if (destroy) warp_exit_destroy(destroy);
}

static void *health_worker(void *arg) {
    warp_pool *p = arg;
    for (;;) {
        pthread_mutex_lock(&p->mu);
        if (p->closed) {
            pthread_mutex_unlock(&p->mu);
            return NULL;
        }
        uint64_t now = now_ms();
        pool_entry *en = NULL;
        for (pool_entry *e = p->entries; e; e = e->next) {
            if (e->active && (e->last_probe_ms == 0 ||
                              now - e->last_probe_ms >= HEALTH_PROBE_INTERVAL_MS)) {
                en = e;
                break;
            }
        }
        pthread_mutex_unlock(&p->mu);
        if (!en || !en->exit) continue;
        char egress[128] = {0};
        char err[256] = {0};
        uint64_t probed_at = now_ms();
        int rc = warp_exit_probe(en->exit, egress, sizeof(egress), 15000, err,
                                 sizeof(err));
        pthread_mutex_lock(&p->mu);
        if (p->closed) {
            pthread_mutex_unlock(&p->mu);
            return NULL;
        }
        int alive = 0;
        for (pool_entry *e = en; e; e = e->next) {
            if (e == en) { alive = 1; break; }
        }
        if (alive && en->active) {
            if (rc < 0) {
                en->probe_failures++;
                en->last_probe_ms = probed_at;
                if (en->probe_failures >= HEALTH_PROBE_FAIL_THRESHOLD) {
                    warp_exit *destroy = NULL;
                    pool_force_retire_entry_locked(p, en, 1, "health",
                                                    now_ms() + EGRESS_COOLDOWN_MS, &destroy);
                    pthread_mutex_unlock(&p->mu);
                    if (destroy) warp_exit_destroy(destroy);
                    continue;
                }
            } else {
                en->healthy = 1;
                en->probe_failures = 0;
                en->consecutive_failures = 0;
                en->last_probe_ms = probed_at;
            }
        }
        pthread_mutex_unlock(&p->mu);
    }
}

static void *pool_worker(void *arg) {
    warp_pool *p = arg;
    for (;;) {
        pthread_mutex_lock(&p->mu);
        for (;;) {
            if (p->closed) {
                pthread_mutex_unlock(&p->mu);
                return NULL;
            }
            uint64_t now = now_ms();
            purge_cooling_locked(p, now);
            int want = desired_locked(p);
            if (p->active_count < want && now >= p->pause_until && !p->refilling) break;
            uint64_t deadline = now + 1000;
            if (p->pause_until > now && p->pause_until < deadline) deadline = p->pause_until;
            wait_cond_until(p, deadline);
        }
        p->refilling = 1;
        pthread_mutex_unlock(&p->mu);

        /* Jittered preload: stagger successive registrations. */
        int jitter = rand() % (REFILL_JITTER_MAX_MS + 1);
        if (jitter > 0) {
            struct timespec jts = {.tv_sec = jitter / 1000,
                                   .tv_nsec = (long)(jitter % 1000) * 1000000L};
            nanosleep(&jts, NULL);
        }

        char err[256] = {0};
        char egress[128] = {0};
        char key[128] = {0};
        int retry = 0;
        int hs_ms = 0;
        warp_exit *e = make_exit(p->stack, egress, sizeof(egress), key, sizeof(key), &retry,
                                 &hs_ms, err, sizeof(err));

        pthread_mutex_lock(&p->mu);
        p->refilling = 0;
        if (p->closed) {
            pthread_mutex_unlock(&p->mu);
            if (e) warp_exit_destroy(e);
            return NULL;
        }
        uint64_t now = now_ms();
        int dup = 0;
        if (e) {
            dup = has_active_key_locked(p, key) || has_cooling_key_locked(p, key, now);
            if (!dup && p->active_count < p->size) {
                pool_entry *ent = calloc(1, sizeof(*ent));
                if (ent) {
                    ent->exit = e;
                    ent->id = ++p->next_entry_id;
                    snprintf(ent->egress, sizeof(ent->egress), "%s", egress);
                    snprintf(ent->key, sizeof(ent->key), "%s", key);
                    ent->active = 1;
                    ent->created_ms = now;
                    ent->handshake_ms = hs_ms;
                    ent->healthy = 1;
                    ent->probe_failures = 0;
                    ent->consecutive_failures = 0;
                    ent->windowed_failures = 0;
                    ent->window_start_ms = 0;
                    memset(ent->windowed_errors, 0, sizeof(ent->windowed_errors));
                    ent->windowed_idx = 0;
                    ent->last_probe_ms = now;
                    ent->next = p->entries;
                    p->entries = ent;
                    p->active_count++;
                    p->exits_created++;
                    p->refill_failures = 0;
                    p->pause_until = 0;
                    e = NULL;
                } else {
                    dup = 0;
                }
            }
        }
        if (e) {
            if (dup) {
                p->refill_failures++;
                if (p->refill_failures >= REFILL_FAILURE_THRESHOLD) {
                    int shift = p->refill_failures - REFILL_FAILURE_THRESHOLD;
                    if (shift > 3) shift = 3;
                    p->pause_until = now + (uint64_t)(REFILL_BACKOFF_BASE_MS << shift);
                } else {
                    p->pause_until = now + REFILL_RETRY_MS +
                                    (uint64_t)(rand() % REFILL_JITTER_RETRY_MS);
                }
            } else if (retry > 0) {
                uint64_t pause = (uint64_t)retry * 1000;
                if (pause < REFILL_RETRY_MS) pause = REFILL_RETRY_MS;
                if (pause > MAX_RATE_LIMIT_PAUSE_MS) pause = MAX_RATE_LIMIT_PAUSE_MS;
                p->pause_until = now + pause + (uint64_t)(rand() % REFILL_JITTER_RETRY_MS);
            } else {
                p->pause_until = now + REFILL_RETRY_MS +
                                (uint64_t)(rand() % REFILL_JITTER_RETRY_MS);
            }
        }
        pthread_cond_broadcast(&p->cond);
        pthread_mutex_unlock(&p->mu);
        if (e) warp_exit_destroy(e);
    }
}

warp_pool *warp_pool_create(int size, const char *stack, char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    /* Seed the refill jitter RNG (single worker thread uses rand()). */
    srand((unsigned)(time(NULL) ^ ((uint64_t)getpid() << 8)));
    if (size <= 0) size = 2;
    if (size > WARP_POOL_MAX_SIZE) {
        set_err(err, errlen, "pool size %d exceeds maximum %d", size, WARP_POOL_MAX_SIZE);
        return NULL;
    }
    const char *canon = "ipv6";
    if (stack && *stack) {
        if (!strcasecmp(stack, "ipv6") || !strcasecmp(stack, "v6"))
            canon = "ipv6";
        else if (!strcasecmp(stack, "ipv4") || !strcasecmp(stack, "v4"))
            canon = "ipv4";
        else if (!strcasecmp(stack, "dual") || !strcasecmp(stack, "both"))
            canon = "dual";
        else {
            set_err(err, errlen, "unsupported stack %s", stack);
            return NULL;
        }
    }

    warp_pool *p = calloc(1, sizeof(*p));
    if (!p) {
        set_err(err, errlen, "out of memory");
        return NULL;
    }
    pthread_mutex_init(&p->mu, NULL);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&p->cond, &ca);
    pthread_condattr_destroy(&ca);
    p->size = size;
    p->preload = size / 2;
    if (p->preload < 1) p->preload = 1;
    p->started_ms = now_ms();
    /* windowed error rate initialization */
    p->windowed_error_head = 0;
    p->windowed_error_count = 0;
    snprintf(p->stack, sizeof(p->stack), "%s", canon);

    warp_exit *first = NULL;
    char egress[128] = {0};
    char key[128] = {0};
    int first_hs_ms = 0;
    char local_err[256] = {0};
    uint64_t deadline = now_ms() + 90000;
    for (;;) {
        int retry = 0;
        first = make_exit(p->stack, egress, sizeof(egress), key, sizeof(key), &retry,
                          &first_hs_ms, local_err, sizeof(local_err));
        if (first) break;
        uint64_t now = now_ms();
        if (now >= deadline) {
            set_err(err, errlen, "first WARP exit failed: %s", local_err);
            pthread_cond_destroy(&p->cond);
            pthread_mutex_destroy(&p->mu);
            free(p);
            return NULL;
        }
        /* Retry transient failures (registration rate limit, handshake or
         * probe timeouts) with backoff until the startup deadline. */
        uint64_t pause = retry > 0 ? (uint64_t)retry * 1000 : 1000;
        if (pause < 1000) pause = 1000;
        if (pause > 30000) pause = 30000;
        if (now + pause > deadline) pause = deadline - now;
        struct timespec ts;
        ts.tv_sec = (time_t)(pause / 1000);
        ts.tv_nsec = (long)(pause % 1000) * 1000000L;
        nanosleep(&ts, NULL);
    }

    pool_entry *ent = calloc(1, sizeof(*ent));
    if (!ent) {
        set_err(err, errlen, "out of memory");
        warp_exit_destroy(first);
        pthread_cond_destroy(&p->cond);
        pthread_mutex_destroy(&p->mu);
        free(p);
        return NULL;
    }
    ent->exit = first;
    ent->id = ++p->next_entry_id;
    snprintf(ent->egress, sizeof(ent->egress), "%s", egress);
    snprintf(ent->key, sizeof(ent->key), "%s", key);
    ent->active = 1;
    ent->created_ms = now_ms();
    ent->handshake_ms = first_hs_ms;
    ent->healthy = 1;
    ent->probe_failures = 0;
    ent->consecutive_failures = 0;
    ent->windowed_failures = 0;
    ent->window_start_ms = 0;
    memset(ent->windowed_errors, 0, sizeof(ent->windowed_errors));
    ent->windowed_idx = 0;
    ent->last_probe_ms = now_ms();
    p->entries = ent;
    p->active_count = 1;
    p->exits_created = 1;

    if (pthread_create(&p->worker, NULL, pool_worker, p) == 0) {
        p->worker_started = 1;
    }
    if (p->worker_started &&
        pthread_create(&p->health_worker, NULL, health_worker, p) == 0) {
        p->health_worker_started = 1;
    }
    return p;
}

void warp_pool_destroy(warp_pool *p) {
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    p->closed = 1;
    pthread_cond_broadcast(&p->cond);
    pthread_mutex_unlock(&p->mu);
    if (p->worker_started) pthread_join(p->worker, NULL);
    if (p->health_worker_started) pthread_join(p->health_worker, NULL);

    pthread_mutex_lock(&p->mu);
    pool_entry *en = p->entries;
    p->entries = NULL;
    cooling_entry *c = p->cooling;
    p->cooling = NULL;
    sticky_entry *st = p->sticky;
    p->sticky = NULL;
    p->sticky_count = 0;
    pthread_mutex_unlock(&p->mu);

    while (en) {
        pool_entry *n = en->next;
        if (en->exit) warp_exit_destroy(en->exit);
        free(en);
        en = n;
    }
    while (c) {
        cooling_entry *n = c->next;
        free(c);
        c = n;
    }
    while (st) {
        sticky_entry *n = st->next;
        free(st);
        st = n;
    }
    pthread_cond_destroy(&p->cond);
    pthread_mutex_destroy(&p->mu);
    free(p);
}

static warp_exit *pool_acquire_impl(warp_pool *p, const char *sticky_key, int timeout_ms,
                                    char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    if (!p) return NULL;
    if (timeout_ms <= 0) timeout_ms = 60000;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    char key_norm[128] = {0};
    if (sticky_key && *sticky_key) snprintf(key_norm, sizeof(key_norm), "%s", sticky_key);
    pthread_mutex_lock(&p->mu);
    for (;;) {
        if (p->closed) {
            pthread_mutex_unlock(&p->mu);
            set_err(err, errlen, "WARP pool is closed");
            return NULL;
        }
        pool_entry *arr[WARP_POOL_MAX_SIZE];
        int n = 0;
        for (pool_entry *en = p->entries; en && n < WARP_POOL_MAX_SIZE; en = en->next) {
            if (en->active) arr[n++] = en;
        }
        pool_entry *chosen = NULL;
        if (key_norm[0]) {
            sticky_entry *st = sticky_find_locked(p, key_norm, 0);
            if (st) chosen = find_active_by_id_locked(p, st->entry_id);
            if (!chosen && n > 0) {
                int idx = p->next % n;
                p->next = (idx + 1) % n;
                chosen = arr[idx];
                if (!st) st = sticky_find_locked(p, key_norm, 1);
                if (st) st->entry_id = chosen->id;
            }
            if (st) st->last_used_ms = now_ms();
        } else if (n > 0) {
            int idx = p->next % n;
            p->next = (idx + 1) % n;
            chosen = arr[idx];
        }
        if (chosen) {
            chosen->refs++;
            p->inflight++;
            warp_exit *e = chosen->exit;
            pthread_cond_broadcast(&p->cond);
            pthread_mutex_unlock(&p->mu);
            return e;
        }
        p->waiting++;
        pthread_cond_broadcast(&p->cond);
        uint64_t now = now_ms();
        if (now >= deadline) {
            p->waiting--;
            pthread_mutex_unlock(&p->mu);
            set_err(err, errlen, "timed out waiting for a WARP exit");
            return NULL;
        }
        wait_cond_until(p, deadline);
        p->waiting--;
    }
}

warp_exit *warp_pool_acquire(warp_pool *p, int timeout_ms, char *err, size_t errlen) {
    return pool_acquire_impl(p, NULL, timeout_ms, err, errlen);
}

warp_exit *warp_pool_acquire_sticky(warp_pool *p, const char *sticky_key, int timeout_ms,
                                    char *err, size_t errlen) {
    return pool_acquire_impl(p, sticky_key, timeout_ms, err, errlen);
}

void warp_pool_release(warp_pool *p, warp_exit *e) {
    if (!p || !e) return;
    warp_exit *destroy = NULL;
    pthread_mutex_lock(&p->mu);
    pool_entry **pp = &p->entries;
    while (*pp) {
        pool_entry *en = *pp;
        if (en->exit == e) {
            if (en->refs > 0) en->refs--;
            if (p->inflight > 0) p->inflight--;
            if (en->refs == 0 && !en->active) {
                *pp = en->next;
                destroy = en->exit;
                free(en);
            }
            break;
        }
        pp = &en->next;
    }
    pthread_cond_broadcast(&p->cond);
    pthread_mutex_unlock(&p->mu);
    if (destroy) warp_exit_destroy(destroy);
}

static void retire_exit_by_code(warp_pool *p, warp_exit *e, int code, const char *reason) {
    if (!p || !e) return;
    pthread_mutex_lock(&p->mu);
    pool_entry *en = NULL;
    for (pool_entry *it = p->entries; it; it = it->next) {
        if (it->exit == e) {
            en = it;
            break;
        }
    }
    pthread_mutex_unlock(&p->mu);
    if (en && en->active) {
        char reasonbuf[32];
        if (reason) snprintf(reasonbuf, sizeof(reasonbuf), "%s", reason);
        else snprintf(reasonbuf, sizeof(reasonbuf), "unknown");
        pool_force_retire_entry(p, en, code, reasonbuf);
    }
}

int64_t warp_parse_retry_after(const char *s) {
    if (!s || !*s) return 0;
    const char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (*p < '0' || *p > '9') return 0;
    char *end = NULL;
    long v = strtol(p, &end, 10);
    if (end == p) return 0;
    return (int64_t)v;
}

void warp_pool_report(warp_pool *p, warp_exit *e, int http_status, const char *retry_after) {
    if (!p || !e) return;
    if (http_status != 429 && http_status != 403) return;
    char reason[32];
    snprintf(reason, sizeof(reason), "http_%d", http_status);
    int64_t ra = warp_parse_retry_after(retry_after);
    uint64_t cool_until;
    if (ra > 0) {
        uint64_t ra_ms = (uint64_t)ra * 1000;
        cool_until = ra_ms > EGRESS_COOLDOWN_MS ? now_ms() + ra_ms
                                                : now_ms() + EGRESS_COOLDOWN_MS;
    } else {
        cool_until = now_ms() + EGRESS_COOLDOWN_MS;
    }
    pthread_mutex_lock(&p->mu);
    pool_entry *en = NULL;
    for (pool_entry *it = p->entries; it; it = it->next) {
        if (it->exit == e) { en = it; break; }
    }
    if (en && en->active) {
        char reasonbuf[32];
        snprintf(reasonbuf, sizeof(reasonbuf), "http_%d", http_status);
        pool_force_retire_entry_locked(p, en, http_status, reasonbuf, cool_until, NULL);
    }
    pthread_mutex_unlock(&p->mu);
}

void warp_pool_retire(warp_pool *p, warp_exit *e, int code, const char *reason) {
    if (!p || !e) return;
    retire_exit_by_code(p, e, code, reason);
}

void warp_pool_note_status(warp_pool *p, warp_exit *e, int status, int failed) {
    if (!p || !e) return;
    int fail = failed || (status >= 500);
    pthread_mutex_lock(&p->mu);
    pool_entry *en = NULL;
    for (pool_entry *it = p->entries; it; it = it->next) {
        if (it->exit == e) {
            en = it;
            break;
        }
    }
    if (en && en->active) {
        uint64_t now = now_ms();
        if (fail) en->consecutive_failures++;
        else en->consecutive_failures = 0;
        int trigger_consec = en->consecutive_failures >= WARP_CONSEC_FAIL_LIMIT;
        int trigger_window = 0;
        if (en->window_start_ms == 0 ||
            now - en->window_start_ms > WARP_WINDOWED_ERROR_WINDOW_MS) {
            en->window_start_ms = now;
            en->windowed_failures = 0;
            en->windowed_idx = 0;
        }
        if (fail) {
            en->windowed_failures++;
            en->windowed_errors[en->windowed_idx] = (uint64_t)status;
            en->windowed_idx = (en->windowed_idx + 1) % WARP_WINDOWED_ERROR_SAMPLES;
            {
                uint64_t cutoff = now >= WARP_WINDOWED_ERROR_WINDOW_MS
                                       ? now - WARP_WINDOWED_ERROR_WINDOW_MS
                                       : 0;
                if (p->windowed_error_count < WARP_WINDOWED_ERROR_SAMPLES) {
                    p->windowed_error_ts[p->windowed_error_head] = now;
                    p->windowed_error_head =
                        (p->windowed_error_head + 1) % WARP_WINDOWED_ERROR_SAMPLES;
                    p->windowed_error_count++;
                } else {
                    p->windowed_error_ts[p->windowed_error_head] = now;
                    p->windowed_error_head =
                        (p->windowed_error_head + 1) % WARP_WINDOWED_ERROR_SAMPLES;
                }
                (void)cutoff;
            }
            if (en->windowed_failures >= WARP_WINDOWED_FAIL_LIMIT) trigger_window = 1;
        }
        if (trigger_consec || trigger_window) {
            warp_exit *destroy = NULL;
            pool_force_retire_entry_locked(p, en, 0, "http_error_spike",
                                            now_ms() + EGRESS_COOLDOWN_MS, &destroy);
            pthread_mutex_unlock(&p->mu);
            if (destroy) warp_exit_destroy(destroy);
            return;
        }
    }
    pthread_mutex_unlock(&p->mu);
}

uint64_t warp_pool_windowed_errors(warp_pool *p) {
    if (!p) return 0;
    pthread_mutex_lock(&p->mu);
    uint64_t now = now_ms();
    uint64_t cutoff = now > WARP_WINDOWED_ERROR_WINDOW_MS ? now - WARP_WINDOWED_ERROR_WINDOW_MS : 0;
    uint64_t count = 0;
    for (int i = 0; i < p->windowed_error_count; i++) {
        uint64_t ts = p->windowed_error_ts[i];
        if (ts >= cutoff) count++;
    }
    pthread_mutex_unlock(&p->mu);
    return count;
}

int warp_pool_wait_preload(warp_pool *p, int timeout_ms) {
    if (!p) return -1;
    if (timeout_ms <= 0) timeout_ms = 30000;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    pthread_mutex_lock(&p->mu);
    while (p->active_count < p->preload && !p->closed) {
        if (now_ms() >= deadline) {
            pthread_mutex_unlock(&p->mu);
            return -1;
        }
        wait_cond_until(p, deadline);
    }
    int ok = p->active_count >= p->preload && !p->closed;
    pthread_mutex_unlock(&p->mu);
    return ok ? 0 : -1;
}

int warp_pool_wait_full(warp_pool *p, int timeout_ms) {
    if (!p) return -1;
    if (timeout_ms <= 0) timeout_ms = 30000;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    pthread_mutex_lock(&p->mu);
    while (p->active_count < p->size && !p->closed) {
        if (now_ms() >= deadline) {
            pthread_mutex_unlock(&p->mu);
            return -1;
        }
        wait_cond_until(p, deadline);
    }
    int ok = p->active_count >= p->size && !p->closed;
    pthread_mutex_unlock(&p->mu);
    return ok ? 0 : -1;
}

void warp_pool_snapshot_get(warp_pool *p, warp_pool_snapshot *out) {
    memset(out, 0, sizeof(*out));
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    snprintf(out->stack, sizeof(out->stack), "%s", p->stack);
    out->size = p->size;
    out->preload = p->preload;
    out->active = p->active_count;
    out->inflight = p->inflight;
    out->sticky = p->sticky_count;
    uint64_t now = now_ms();
    for (cooling_entry *c = p->cooling; c; c = c->next) {
        if (c->until_ms > now) out->cooling++;
    }
    for (pool_entry *en = p->entries; en; en = en->next) {
        if (!en->active) continue;
        if (en->refs == 0) out->standby++;
        if (out->egress_count < WARP_POOL_MAX_SIZE)
            snprintf(out->egress[out->egress_count++], 128, "%s", en->egress);
    }
    pthread_mutex_unlock(&p->mu);
}

void warp_pool_stats_get(warp_pool *p, warp_pool_stats *out) {
    memset(out, 0, sizeof(*out));
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    uint64_t now = now_ms();
    out->uptime_ms = now >= p->started_ms ? now - p->started_ms : 0;
    snprintf(out->stack, sizeof(out->stack), "%s", p->stack);
    out->size = p->size;
    out->preload = p->preload;
    out->active = p->active_count;
    out->inflight = p->inflight;
    out->sticky = p->sticky_count;
    out->requests = p->requests;
    out->failed_requests = p->failed_requests;
    out->bytes_up = p->bytes_up;
    out->bytes_down = p->bytes_down;
    out->retires = p->retires;
    out->exits_created = p->exits_created;
    {
        uint64_t cutoff = now > WARP_WINDOWED_ERROR_WINDOW_MS
                              ? now - WARP_WINDOWED_ERROR_WINDOW_MS
                              : 0;
        uint64_t cnt = 0;
        for (int i = 0; i < p->windowed_error_count; i++)
            if (p->windowed_error_ts[i] >= cutoff) cnt++;
        out->windowed_errors = cnt;
    }
    for (cooling_entry *c = p->cooling; c; c = c->next) {
        if (c->until_ms > now) out->cooling++;
    }
    for (pool_entry *en = p->entries; en; en = en->next) {
        if (en->active && en->refs == 0) out->standby++;
    }
    pthread_mutex_unlock(&p->mu);
}

int warp_pool_get_exits(warp_pool *p, warp_pool_exit_info *out, int cap) {
    if (!p || !out || cap <= 0) return 0;
    uint64_t now = now_ms();
    pthread_mutex_lock(&p->mu);
    int n = 0;
    for (pool_entry *en = p->entries; en && n < cap; en = en->next, n++) {
        warp_pool_exit_info *o = &out[n];
        memset(o, 0, sizeof(*o));
        o->index = n;
        o->id = en->id;
        snprintf(o->egress, sizeof(o->egress), "%s", en->egress);
        snprintf(o->key, sizeof(o->key), "%s", en->key);
        const char *ep = en->exit ? warp_exit_endpoint(en->exit) : NULL;
        snprintf(o->endpoint, sizeof(o->endpoint), "%s", ep ? ep : "");
        o->active = en->active;
        o->refs = en->refs;
        o->handshakes = en->exit ? warp_exit_handshakes(en->exit) : 0;
        o->handshake_ms = en->handshake_ms;
        o->age_ms = now >= en->created_ms ? now - en->created_ms : 0;
        for (sticky_entry *st = p->sticky; st; st = st->next)
            if (st->entry_id == en->id) o->sticky_keys++;
        o->healthy = en->healthy;
        o->probe_failures = en->probe_failures;
        o->last_probe_ms = en->last_probe_ms;
        o->consecutive_failures = en->consecutive_failures;
        {
            uint64_t wnow = now_ms();
            o->windowed_errors =
                (en->window_start_ms == 0 ||
                 wnow - en->window_start_ms > WARP_WINDOWED_ERROR_WINDOW_MS)
                    ? 0
                    : en->windowed_failures;
        }
        o->retire_code = en->retire_code;
        snprintf(o->retire_reason, sizeof(o->retire_reason), "%s", en->retire_reason);
        if (en->retired_ms)
            o->retired_age_ms = now >= en->retired_ms ? now - en->retired_ms : 0;
    }
    pthread_mutex_unlock(&p->mu);
    return n;
}

int warp_pool_get_recent_retires(warp_pool *p, warp_pool_retire_info *out, int cap) {
    if (!p || !out || cap <= 0) return 0;
    uint64_t now = now_ms();
    pthread_mutex_lock(&p->mu);
    int n = 0;
    for (int i = 0; i < p->recent_count && n < cap; i++) {
        int slot = p->recent_head - i;
        slot %= WARP_POOL_RECENT_RETIRES;
        if (slot < 0) slot += WARP_POOL_RECENT_RETIRES;
        retire_record *r = &p->recent_retires[slot];
        warp_pool_retire_info *o = &out[n++];
        memset(o, 0, sizeof(*o));
        snprintf(o->egress, sizeof(o->egress), "%s", r->egress);
        snprintf(o->key, sizeof(o->key), "%s", r->key);
        o->code = r->code;
        snprintf(o->reason, sizeof(o->reason), "%s", r->reason);
        o->age_ms = now >= r->retired_ms ? now - r->retired_ms : 0;
    }
    pthread_mutex_unlock(&p->mu);
    return n;
}

int warp_pool_get_sticky(warp_pool *p, warp_pool_sticky_info *out, int cap) {
    if (!p || !out || cap <= 0) return 0;
    uint64_t now = now_ms();
    pthread_mutex_lock(&p->mu);
    int n = 0;
    for (sticky_entry *st = p->sticky; st && n < cap; st = st->next) {
        warp_pool_sticky_info *o = &out[n++];
        memset(o, 0, sizeof(*o));
        snprintf(o->key, sizeof(o->key), "%s", st->key);
        o->entry_id = st->entry_id;
        o->exit_index = -1;
        int idx = 0;
        for (pool_entry *en = p->entries; en; en = en->next, idx++) {
            if (en->active && en->id == st->entry_id) {
                o->exit_index = idx;
                break;
            }
        }
        o->last_used_age_ms = now >= st->last_used_ms ? now - st->last_used_ms : 0;
    }
    pthread_mutex_unlock(&p->mu);
    return n;
}

int warp_pool_unpin_sticky(warp_pool *p, const char *key) {
    if (!p || !key) return 0;
    int found = 0;
    sticky_entry *removed = NULL;
    pthread_mutex_lock(&p->mu);
    sticky_entry **pp = &p->sticky;
    while (*pp) {
        sticky_entry *st = *pp;
        if (strcmp(st->key, key) == 0) {
            *pp = st->next;
            removed = st;
            if (p->sticky_count > 0) p->sticky_count--;
            found = 1;
            break;
        }
        pp = &st->next;
    }
    pthread_mutex_unlock(&p->mu);
    free(removed);
    return found;
}

int warp_pool_retire_index(warp_pool *p, int index, const char *reason) {
    if (!p || index < 0) return 0;
    warp_exit *destroy = NULL;
    int rc = 0;
    pthread_mutex_lock(&p->mu);
    pool_entry **pp = &p->entries;
    int i = 0;
    while (*pp && i < index) {
        pp = &(*pp)->next;
        i++;
    }
    pool_entry *en = *pp;
    if (!en) {
        pthread_mutex_unlock(&p->mu);
        return 0;
    }
    if (!en->active) {
        pthread_mutex_unlock(&p->mu);
        return -1;
    }
    uint64_t now = now_ms();
    if (p->active_count > 0) p->active_count--;
    add_cooling_locked(p, en->key, now + EGRESS_COOLDOWN_MS);
    record_retire_locked(p, en, 0, (reason && *reason) ? reason : "admin", now);
    if (en->refs == 0) {
        *pp = en->next;
        destroy = en->exit;
        free(en);
    }
    pthread_cond_broadcast(&p->cond);
    pthread_mutex_unlock(&p->mu);
    if (destroy) warp_exit_destroy(destroy);
    rc = 1;
    return rc;
}

int warp_pool_exit_index(warp_pool *p, warp_exit *e) {
    if (!p || !e) return -1;
    pthread_mutex_lock(&p->mu);
    int idx = 0, found = -1;
    for (pool_entry *en = p->entries; en; en = en->next, idx++) {
        if (en->exit == e) {
            found = idx;
            break;
        }
    }
    pthread_mutex_unlock(&p->mu);
    return found;
}

void warp_pool_record_request(warp_pool *p, int failed, uint64_t bytes_up,
                              uint64_t bytes_down) {
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    p->requests++;
    if (failed) p->failed_requests++;
    p->bytes_up += bytes_up;
    p->bytes_down += bytes_down;
    pthread_mutex_unlock(&p->mu);
}
