#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "admin.h"
#include "api.h"
#include "masque.h"
#include "pool.h"
#include "reg.h"
#include "resolve.h"
#include "socks5.h"
#include "util.h"
#include "warp_exit.h"

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int cmd_regtest(void) {
    warp_registration reg;
    char err[256] = {0};
    int retry = 0;
    uint64_t t0 = now_ms();
    printf("registering...\n");
    fflush(stdout);
    if (warp_register(&reg, &retry, err, sizeof(err)) < 0) {
        printf("register failed: %s (retry_after=%d)\n", err, retry);
        return 1;
    }
    printf("registered in %llums\n", (unsigned long long)(now_ms() - t0));
    printf("id=%s\nv4=%s\nv6=%s\nendpoints=%d\n", reg.id, reg.address_v4, reg.address_v6,
           reg.endpoint_count);
    for (int i = 0; i < reg.endpoint_count; i++) printf("  %s\n", reg.endpoints[i]);
    return 0;
}

static int cmd_trace(const char *stack) {
    warp_registration reg;
    char err[256] = {0};
    int retry = 0;
    uint64_t t0 = now_ms();
    printf("registering...\n");
    fflush(stdout);
    if (warp_register(&reg, &retry, err, sizeof(err)) < 0) {
        printf("register failed: %s (retry_after=%d)\n", err, retry);
        return 1;
    }
    printf("registered in %llums: v6=%s v4=%s endpoints=%d\n",
           (unsigned long long)(now_ms() - t0), reg.address_v6, reg.address_v4,
           reg.endpoint_count);
    t0 = now_ms();
    warp_exit *e = warp_exit_create(&reg, stack, err, sizeof(err));
    if (!e) {
        printf("exit create failed: %s\n", err);
        return 1;
    }
    if (warp_exit_wait_ready(e, 20000) < 0) {
        const char *why = warp_exit_error(e);
        printf("handshake failed: %s (endpoint=%s)\n",
               why && *why ? why : "timeout waiting for handshake (20s)",
               warp_exit_endpoint(e));
        warp_exit_destroy(e);
        return 1;
    }
    printf("handshake OK in %llums via %s\n", (unsigned long long)(now_ms() - t0),
           warp_exit_endpoint(e));
    fflush(stdout);
    t0 = now_ms();
    char egress[128] = {0};
    if (warp_exit_probe(e, egress, sizeof(egress), 15000, err, sizeof(err)) < 0) {
        printf("probe failed: %s\n", err);
        warp_exit_destroy(e);
        return 1;
    }
    printf("PROBE OK in %llums: egress=%s (local v6=%s)\n",
           (unsigned long long)(now_ms() - t0), egress, reg.address_v6);
    warp_exit_destroy(e);
    return 0;
}

static int cmd_masque_trace(const char *stack, int transport) {
    warp_registration reg;
    warp_masque_identity mid;
    char err[256] = {0};
    int retry = 0;
    const char *proto = transport == WARP_MASQUE_TRANSPORT_H3 ? "HTTP/3 (QUIC)" : "HTTP/2";
    uint64_t t0 = now_ms();
    printf("registering WARP device + enrolling MASQUE key...\n");
    fflush(stdout);
    if (warp_masque_register(&reg, &mid, &retry, err, sizeof(err)) < 0) {
        printf("masque register failed: %s (retry_after=%d)\n", err, retry);
        return 1;
    }
    printf("registered in %llums: v6=%s v4=%s endpoint_v4=%s endpoint_v6=%s\n",
           (unsigned long long)(now_ms() - t0), reg.address_v6, reg.address_v4,
           mid.endpoint_v4, mid.endpoint_v6);
    fflush(stdout);
    t0 = now_ms();
    warp_exit *e = warp_exit_create_masque_ex(&reg, &mid, stack, transport, err, sizeof(err));
    if (!e) {
        printf("masque exit create failed: %s\n", err);
        return 1;
    }
    if (warp_exit_wait_ready(e, 20000) < 0) {
        const char *why = warp_exit_error(e);
        printf("masque connect failed: %s\n",
               why && *why ? why : "timeout waiting for MASQUE tunnel");
        warp_exit_destroy(e);
        return 1;
    }
    printf("MASQUE tunnel OK in %llums via %s (%s)\n",
           (unsigned long long)(now_ms() - t0), warp_exit_endpoint(e), proto);
    fflush(stdout);
    t0 = now_ms();
    char egress[128] = {0};
    if (warp_exit_probe(e, egress, sizeof(egress), 15000, err, sizeof(err)) < 0) {
        printf("probe failed: %s\n", err);
        warp_exit_destroy(e);
        return 1;
    }
    printf("PROBE OK in %llums: egress=%s (masque local v6=%s)\n",
           (unsigned long long)(now_ms() - t0), egress, reg.address_v6);
    warp_exit_destroy(e);
    return 0;
}

static void print_snapshot(const warp_pool_snapshot *s) {
    printf("pool stack=%s size=%d preload=%d active=%d standby=%d cooling=%d inflight=%d sticky=%d\n",
           s->stack, s->size, s->preload, s->active, s->standby, s->cooling, s->inflight,
           s->sticky);
    for (int i = 0; i < s->egress_count; i++) printf("  egress %s\n", s->egress[i]);
}

/* Parse "1082-1090,1095" into a list of ports. Returns count or -1 on error. */
static int parse_port_list(const char *spec, int *out, int cap) {
    if (!spec || !*spec) return 0;
    char buf[1024];
    if (strlen(spec) >= sizeof(buf)) return -1;
    snprintf(buf, sizeof(buf), "%s", spec);
    int count = 0;
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *dash = strchr(tok, '-');
        char *e1 = NULL;
        long a = strtol(tok, &e1, 10);
        long b = a;
        if (e1 == tok) return -1;
        if (dash) {
            if (*e1 != '-') return -1;
            char *e2 = NULL;
            b = strtol(dash + 1, &e2, 10);
            if (e2 == dash + 1 || *e2 != 0) return -1;
        } else if (*e1 != 0) {
            return -1;
        }
        if (a < 1 || a > 65535 || b < 1 || b > 65535 || b < a) return -1;
        for (long p = a; p <= b; p++) {
            if (count >= cap) return -1;
            out[count++] = (int)p;
        }
    }
    return count;
}

static int cmd_pool(int size, const char *stack, const warp_pool_config *pool_cfg) {
    char err[256] = {0};
    uint64_t t0 = now_ms();
    printf("creating WARP pool (size=%d stack=%s)...\n", size, stack);
    fflush(stdout);
    warp_pool *p = warp_pool_create_ex(size, stack, pool_cfg, err, sizeof(err));
    if (!p) {
        printf("pool create failed: %s\n", err);
        return 1;
    }
    warp_pool_snapshot snap;
    int preload = snap.preload = (size / 2 < 1) ? 1 : size / 2;
    uint64_t deadline = now_ms() + 90000;
    while (now_ms() < deadline) {
        warp_pool_snapshot_get(p, &snap);
        if (snap.active >= preload && snap.inflight == 0) break;
        sleep_ms(500);
    }
    printf("pool ready in %llums\n", (unsigned long long)(now_ms() - t0));
    print_snapshot(&snap);
    warp_pool_destroy(p);
    return 0;
}

static int cmd_socks(int port, int size, const char *stack, const char *sticky_spec,
                     int admin_port, const socks5_options *opts, int http_port,
                     int api_port, int wait_preload_ms, int wait_full,
                     const warp_pool_config *pool_cfg) {
    char err[256] = {0};
    socks5_listener listeners[65];
    memset(listeners, 0, sizeof(listeners));
    int nlisteners = 0;
    if (port <= 0 || port > 65535) {
        printf("invalid --port %d\n", port);
        return 1;
    }
    int max_clients = opts ? opts->max_clients : 0;
    if (max_clients <= 0) max_clients = SOCKS5_DEFAULT_MAX_CLIENTS;
    listeners[nlisteners++].port = port;
    if (sticky_spec && *sticky_spec) {
        int sports[64];
        int ns = parse_port_list(sticky_spec, sports, 64);
        if (ns < 0) {
            printf("invalid --sticky-ports: %s\n", sticky_spec);
            return 1;
        }
        for (int i = 0; i < ns; i++) {
            int dup = 0;
            for (int j = 0; j < nlisteners; j++)
                if (listeners[j].port == sports[i]) dup = 1;
            if (dup) continue;
            if (nlisteners >= 65) {
                printf("too many listeners\n");
                return 1;
            }
            socks5_listener *l = &listeners[nlisteners++];
            l->port = sports[i];
            snprintf(l->sticky_key, sizeof(l->sticky_key), "port:%d", sports[i]);
        }
    }

    if (http_port > 0 && http_port != port && nlisteners < 65) {
        listeners[nlisteners].port = http_port;
        listeners[nlisteners].sticky_key[0] = '\0';
        nlisteners++;
    }

    printf("creating WARP pool (size=%d stack=%s)...\n", size, stack);
    fflush(stdout);
    warp_pool *p = warp_pool_create_ex(size, stack, pool_cfg, err, sizeof(err));
    if (!p) {
        printf("pool create failed: %s\n", err);
        return 1;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    int wait_rc = wait_full ? warp_pool_wait_full(p, wait_preload_ms)
                            : warp_pool_wait_preload(p, wait_preload_ms);
    if (wait_rc < 0)
        printf("warning: WARP pool %s not complete, continuing\n",
               wait_full ? "full preload" : "preload");
    admin_server *admin = NULL;
    if (admin_port > 0) {
        admin = admin_start(p, admin_port, &g_stop, err, sizeof(err));
        if (!admin) {
            printf("admin error: %s\n", err);
            warp_pool_destroy(p);
            return 1;
        }
    }
    api_server *api = NULL;
    if (api_port > 0) {
        api = api_start(p, api_port, &g_stop, err, sizeof(err));
        if (!api) {
            printf("api error: %s\n", err);
            if (admin) admin_stop(admin);
            warp_pool_destroy(p);
            return 1;
        }
    }
    printf("SOCKS5/HTTP listener on 127.0.0.1:%d (max_clients=%d)\n", port, max_clients);
    for (int i = 1; i < nlisteners; i++)
        printf("SOCKS5 sticky listener on 127.0.0.1:%d (key=%s)\n", listeners[i].port,
               listeners[i].sticky_key);
    if (http_port > 0 && http_port != port) printf("HTTP proxy on 127.0.0.1:%d\n", http_port);
    if (admin) printf("admin listening on http://127.0.0.1:%d\n", admin_port);
    if (api) printf("OpenAI API on http://127.0.0.1:%d/v1\n", api_port);
    fflush(stdout);
    int rc = socks5_run_multi_ex(p, listeners, nlisteners, opts, &g_stop, err,
                                 sizeof(err));
    if (api) api_stop(api);
    if (admin) admin_stop(admin);
    if (rc < 0) printf("socks5 error: %s\n", err);
    warp_pool_snapshot snap;
    warp_pool_snapshot_get(p, &snap);
    print_snapshot(&snap);
    warp_pool_destroy(p);
    return rc < 0 ? 1 : 0;
}

static void usage(const char *prog) {
    printf("usage: %s <command> [options]\n"
           "  regtest                               register one WARP device\n"
           "  trace [ipv6|ipv4|dual]                register + tunnel + probe trace\n"
           "  masque-trace [ipv6|ipv4|dual] [--http3] register + MASQUE tunnel + probe trace\n"
           "  pool [--size N] [--stack S] [--masque] [--masque-http3]\n"
           "                                        create pool, preload, print snapshot\n"
           "  socks [--port P] [--size N] [--stack S] [--sticky-ports A-B,C]\n"
           "        [--max-clients N] [--admin-port P] [--http-port P] [--api-port P]\n"
           "        [--require-auth] [--allow-users LIST] [--idle-timeout SEC]\n"
           "        [--wait-preload-ms N] [--wait-full] [--masque] [--masque-http3]\n"
           "        --masque uses MASQUE CONNECT-IP exits instead of WireGuard over\n"
           "        UDP; the default is HTTP/2 over TLS/TCP 443, and --masque-http3\n"
           "        selects HTTP/3 over QUIC/UDP 443 (masque-trace: --http3).\n"
           "        [--dns-mode system|doh|server|auto] [--dns-server HOST[:PORT]]\n"
           "        [--doh-host HOST] [--doh-path PATH] [--dns-cache-sec N]\n"
           "        [--dns-tunnel] [--rotate-after-sec N] [--rotate-max-leases N]\n"
           "        [--egress-cooldown-sec N] [--egress-cooldown-max-sec N]\n"
           "        SOCKS5 proxy via WARP exits; ports auto-detect SOCKS5 vs HTTP\n"
           "        (CONNECT / absolute-URI). Sticky ports pin each listener to one\n"
           "        WARP exit; SOCKS5 username (RFC 1929) or HTTP Basic\n"
           "        Proxy-Authorization username selects a sticky key; no user = rotate.\n"
           "        --require-auth rejects unauthenticated clients; --allow-users\n"
           "        restricts to listed usernames.\n"
           "        --admin-port enables loopback JSON admin API (/healthz,/stats,\n"
           "        /exits,/sticky, POST /rotate?key=, POST /retire?exit=).\n"
           "        --wait-preload-ms N caps how long startup waits for the pool to\n"
           "        preload (default 30000); --wait-full instead waits until every\n"
           "        exit in the pool is active.\n"
           "        DNS layer: --dns-mode selects system getaddrinfo (default),\n"
           "        DNS-over-HTTPS (--doh-host/--doh-path, default cloudflare-dns.com\n"
           "        /dns-query), raw DNS to --dns-server (UDP then TCP, default\n"
           "        1.1.1.1:53), or auto (system, then doh, then server). Results are\n"
           "        cached --dns-cache-sec seconds (default 60, 0 disables).\n"
           "        --dns-tunnel resolves proxy target hostnames through the WARP\n"
           "        tunnel itself (egress-consistent, bypasses local DNS).\n"
           "        Egress rotation: exits are proactively retired after\n"
           "        --rotate-after-sec seconds of age (default 1800, 0=off,\n"
           "        +0-10%% jitter) or --rotate-max-leases leases (default 0=off);\n"
           "        retired /64 blocks cool down --egress-cooldown-sec seconds\n"
           "        (default 120, doubling per repeat strike within 1h) up to\n"
           "        --egress-cooldown-max-sec (default 1800). See /stats.\n"
           "        Note: the tunnel carries TCP only; QUIC/UDP is not tunneled and\n"
           "        browsers fall back to TCP automatically.\n",
           prog);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
        usage(argv[0]);
        return argc < 2 ? 1 : 0;
    }
    const char *cmd = argv[1];
    if (!strcmp(cmd, "regtest")) return cmd_regtest();
    if (!strcmp(cmd, "trace")) return cmd_trace(argc > 2 ? argv[2] : "ipv6");
    if (!strcmp(cmd, "masque-trace")) {
        const char *mstack = "ipv6";
        int transport = WARP_MASQUE_TRANSPORT_H2;
        for (int i = 2; i < argc; i++) {
            if (!strcmp(argv[i], "--http3")) {
                transport = WARP_MASQUE_TRANSPORT_H3;
            } else if (!strcmp(argv[i], "--http2")) {
                transport = WARP_MASQUE_TRANSPORT_H2;
            } else if (argv[i][0] == '-') {
                printf("unknown argument: %s\n", argv[i]);
                usage(argv[0]);
                return 1;
            } else {
                mstack = argv[i];
            }
        }
        return cmd_masque_trace(mstack, transport);
    }

    int size = 2;
    int port = 1081;
    int max_clients = SOCKS5_DEFAULT_MAX_CLIENTS;
    int admin_port = 0;
    int http_port = 0;
    int api_port = 0;
    int require_auth = 0;
    int idle_timeout_sec = 0;
    int wait_preload_ms = 30000;
    int wait_full = 0;
    int masque = 0;
    int masque_http3 = 0;
    const char *dns_mode_str = NULL;
    const char *dns_server = NULL;
    const char *doh_host = NULL;
    const char *doh_path = NULL;
    int dns_cache_sec = -1;
    int dns_cache_sec_provided = 0;
    int dns_tunnel = 0;
    int rotate_after_sec = 1800;
    int rotate_after_provided = 0;
    int rotate_max_leases = 0;
    int rotate_max_leases_provided = 0;
    int egress_cooldown_sec = 120;
    int egress_cooldown_provided = 0;
    int egress_cooldown_max_sec = 1800;
    int egress_cooldown_max_provided = 0;
    const char *stack = "ipv6";
    const char *sticky_spec = NULL;
    const char *allow_users = NULL;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--size") && i + 1 < argc) {
            size = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--stack") && i + 1 < argc) {
            stack = argv[++i];
        } else if (!strcmp(argv[i], "--port") && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--sticky-ports") && i + 1 < argc) {
            sticky_spec = argv[++i];
        } else if (!strcmp(argv[i], "--max-clients") && i + 1 < argc) {
            max_clients = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--admin-port") && i + 1 < argc) {
            admin_port = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--http-port") && i + 1 < argc) {
            http_port = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--api-port") && i + 1 < argc) {
            api_port = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--require-auth")) {
            require_auth = 1;
        } else if (!strcmp(argv[i], "--allow-users") && i + 1 < argc) {
            allow_users = argv[++i];
        } else if (!strcmp(argv[i], "--idle-timeout") && i + 1 < argc) {
            idle_timeout_sec = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--wait-preload-ms") && i + 1 < argc) {
            wait_preload_ms = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--wait-full")) {
            wait_full = 1;
        } else if (!strcmp(argv[i], "--masque")) {
            masque = 1;
        } else if (!strcmp(argv[i], "--masque-http3")) {
            masque = 1;
            masque_http3 = 1;
        } else if (!strcmp(argv[i], "--dns-mode") && i + 1 < argc) {
            dns_mode_str = argv[++i];
        } else if (!strcmp(argv[i], "--dns-server") && i + 1 < argc) {
            dns_server = argv[++i];
        } else if (!strcmp(argv[i], "--doh-host") && i + 1 < argc) {
            doh_host = argv[++i];
        } else if (!strcmp(argv[i], "--doh-path") && i + 1 < argc) {
            doh_path = argv[++i];
        } else if (!strcmp(argv[i], "--dns-cache-sec") && i + 1 < argc) {
            dns_cache_sec = atoi(argv[++i]);
            dns_cache_sec_provided = 1;
        } else if (!strcmp(argv[i], "--dns-tunnel")) {
            dns_tunnel = 1;
        } else if (!strcmp(argv[i], "--rotate-after-sec") && i + 1 < argc) {
            rotate_after_sec = atoi(argv[++i]);
            rotate_after_provided = 1;
        } else if (!strcmp(argv[i], "--rotate-max-leases") && i + 1 < argc) {
            rotate_max_leases = atoi(argv[++i]);
            rotate_max_leases_provided = 1;
        } else if (!strcmp(argv[i], "--egress-cooldown-sec") && i + 1 < argc) {
            egress_cooldown_sec = atoi(argv[++i]);
            egress_cooldown_provided = 1;
        } else if (!strcmp(argv[i], "--egress-cooldown-max-sec") && i + 1 < argc) {
            egress_cooldown_max_sec = atoi(argv[++i]);
            egress_cooldown_max_provided = 1;
        } else {
            printf("unknown argument: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }
    if (wait_preload_ms < 0) {
        printf("invalid --wait-preload-ms %d\n", wait_preload_ms);
        return 1;
    }
    if (dns_cache_sec_provided && dns_cache_sec < 0) {
        printf("invalid --dns-cache-sec %d\n", dns_cache_sec);
        return 1;
    }
    if ((rotate_after_provided && rotate_after_sec < 0) ||
        (rotate_max_leases_provided && rotate_max_leases < 0) ||
        (egress_cooldown_provided && egress_cooldown_sec < 0) ||
        (egress_cooldown_max_provided && egress_cooldown_max_sec < 0)) {
        printf("invalid rotation option (values must be >= 0)\n");
        return 1;
    }
    warp_pool_config pool_cfg = warp_pool_default_config();
    if (rotate_after_provided)
        pool_cfg.max_exit_age_ms = (uint64_t)rotate_after_sec * 1000ULL;
    if (rotate_max_leases_provided) pool_cfg.max_leases = rotate_max_leases;
    if (egress_cooldown_provided)
        pool_cfg.cooldown_ms = (uint64_t)egress_cooldown_sec * 1000ULL;
    if (egress_cooldown_max_provided)
        pool_cfg.cooldown_max_ms = (uint64_t)egress_cooldown_max_sec * 1000ULL;
    pool_cfg.masque = masque;
    pool_cfg.masque_transport =
        masque_http3 ? WARP_MASQUE_TRANSPORT_H3 : WARP_MASQUE_TRANSPORT_H2;
    /* Configure the DNS resolution layer before any pool/registration work. */
    {
        warp_dns_config dc;
        warp_dns_defaults(&dc);
        if (dns_mode_str) {
            if (!strcasecmp(dns_mode_str, "system"))
                dc.mode = WARP_DNS_MODE_SYSTEM;
            else if (!strcasecmp(dns_mode_str, "doh"))
                dc.mode = WARP_DNS_MODE_DOH;
            else if (!strcasecmp(dns_mode_str, "server"))
                dc.mode = WARP_DNS_MODE_SERVER;
            else if (!strcasecmp(dns_mode_str, "auto"))
                dc.mode = WARP_DNS_MODE_AUTO;
            else {
                printf("invalid --dns-mode %s (system|doh|server|auto)\n", dns_mode_str);
                return 1;
            }
        }
        if (dns_server && *dns_server) snprintf(dc.server, sizeof(dc.server), "%s", dns_server);
        if (doh_host && *doh_host) snprintf(dc.doh_host, sizeof(dc.doh_host), "%s", doh_host);
        if (doh_path && *doh_path) snprintf(dc.doh_path, sizeof(dc.doh_path), "%s", doh_path);
        if (dns_cache_sec >= 0) dc.cache_ttl_s = dns_cache_sec;
        dc.tunnel = dns_tunnel;
        warp_dns_configure(&dc);
    }
    if (!strcmp(cmd, "pool")) return cmd_pool(size, stack, &pool_cfg);
    if (http_port < 0 || http_port > 65535) {
        printf("invalid --http-port %d\n", http_port);
        return 1;
    }
    if (api_port < 0 || api_port > 65535) {
        printf("invalid --api-port %d\n", api_port);
        return 1;
    }
    if (idle_timeout_sec < 0) {
        printf("invalid --idle-timeout %d\n", idle_timeout_sec);
        return 1;
    }
    if (allow_users && *allow_users) require_auth = 1;
    if (!strcmp(cmd, "socks")) {
        socks5_options opts;
        memset(&opts, 0, sizeof(opts));
        opts.max_clients = max_clients;
        opts.require_auth = require_auth || (allow_users && *allow_users);
        opts.allow_users = allow_users;
        if (idle_timeout_sec > 0) opts.idle_timeout_sec = idle_timeout_sec;
        return cmd_socks(port, size, stack, sticky_spec, admin_port, &opts, http_port,
                         api_port, wait_preload_ms, wait_full, &pool_cfg);
    }
    usage(argv[0]);
    return 1;
}
