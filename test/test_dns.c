/* test_dns: unit + live checks for the warp-c DNS resolution layer.
 *
 * Offline tests verify DNS wire-format build/parse (including compression
 * pointers, CNAME skipping, rcode/id handling) and literal-IP short-circuits.
 * Live tests exercise the system/DoH/server backends and the TTL cache.
 *
 * Build: ./build.sh test_dns   Run: ./build/test_dns
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "../src/resolve.h"

static int g_fail;

#define CHECK(cond, ...)                                    \
    do {                                                    \
        if (cond) {                                         \
            printf("PASS: ");                               \
            printf(__VA_ARGS__);                            \
            printf("\n");                                   \
        } else {                                            \
            printf("FAIL: ");                               \
            printf(__VA_ARGS__);                            \
            printf("\n");                                   \
            g_fail = 1;                                     \
        }                                                   \
    } while (0)

static void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}

/* Encode "example.com" as QNAME labels at out. Returns bytes written. */
static size_t enc_qname(const char *host, uint8_t *out, size_t cap) {
    size_t p = 0;
    const char *s = host;
    for (;;) {
        const char *dot = strchr(s, '.');
        size_t n = dot ? (size_t)(dot - s) : strlen(s);
        if (n == 0 || n > 63 || p + 1 + n > cap) return 0;
        out[p++] = (uint8_t)n;
        memcpy(out + p, s, n);
        p += n;
        if (!dot) break;
        s = dot + 1;
    }
    out[p++] = 0;
    return p;
}

/* Build a synthetic response: question echoed from q, optional one answer.
 * answer_type: 0 = none, 1 = A, 5 = CNAME, 28 = AAAA.
 * compress_name: when nonzero, the answer name is a pointer to the question
 * name (offset 12) instead of full labels. */
static size_t build_response(const uint8_t *q, size_t qlen, uint16_t id, uint16_t rcode,
                             int answer_type, int compress_name, const uint8_t *rdata,
                             size_t rlen, uint8_t *out, size_t cap) {
    if (qlen < 12 || cap < qlen + 32) return 0;
    size_t p = 0;
    out[p] = (uint8_t)(id >> 8);
    out[p + 1] = (uint8_t)(id & 0xFF);
    put_u16(out + p + 2, (uint16_t)(0x8180 | rcode)); /* QR + RD + rcode */
    put_u16(out + p + 4, 1);                          /* qdcount */
    put_u16(out + p + 6, answer_type ? 1 : 0);        /* ancount */
    put_u16(out + p + 8, 0);
    put_u16(out + p + 10, 0);
    p += 12;
    memcpy(out + p, q + 12, qlen - 12); /* echo question section */
    p += qlen - 12;
    if (!answer_type) return p;
    if (compress_name) {
        out[p++] = 0xC0;
        out[p++] = 0x0C; /* pointer to question name at offset 12 */
    } else {
        uint8_t nm[64];
        size_t n = enc_qname("example.com", nm, sizeof(nm));
        if (!n) return 0;
        memcpy(out + p, nm, n);
        p += n;
    }
    uint16_t type = answer_type == 5 ? 5 : (uint16_t)answer_type;
    put_u16(out + p, type);
    put_u16(out + p + 2, 1); /* class IN */
    put_u16(out + p + 4, 300); /* ttl high byte (fits in 16 bits for test) */
    put_u16(out + p + 6, 0);
    uint16_t rdlen = (uint16_t)rlen;
    put_u16(out + p + 8, rdlen);
    p += 10;
    if (rlen > cap - p) return 0;
    memcpy(out + p, rdata, rlen);
    p += rlen;
    return p;
}

static void test_query_build(void) {
    uint8_t q[256];
    int n = warp_dns_build_query(0x1234, "example.com", 1, q, sizeof(q));
    CHECK(n > 12, "build_query returns length (%d)", n);
    if (n <= 12) return;
    CHECK(q[0] == 0x12 && q[1] == 0x34, "query id echoed");
    CHECK(q[2] == 0x01 && q[3] == 0x00, "query flags = RD");
    CHECK(q[4] == 0x00 && q[5] == 0x01, "qdcount = 1");
    CHECK(q[6] == 0 && q[7] == 0 && q[8] == 0 && q[9] == 0 && q[10] == 0 && q[11] == 0,
          "ancount/nscount/arcount = 0");
    CHECK(q[12] == 0x07 && memcmp(q + 13, "example", 7) == 0, "label 'example'");
    CHECK(q[20] == 0x03 && memcmp(q + 21, "com", 3) == 0, "label 'com'");
    CHECK(q[24] == 0x00, "root label");
    CHECK(q[25] == 0x00 && q[26] == 0x01, "qtype A");
    CHECK(q[27] == 0x00 && q[28] == 0x01, "qclass IN");
    CHECK(n == 29, "query length exact (29)");

    /* oversized label rejected */
    char big[128];
    memset(big, 'a', sizeof(big));
    big[127] = 0;
    CHECK(warp_dns_build_query(1, big, 1, q, sizeof(q)) < 0, "oversized label rejected");
    /* empty host rejected */
    CHECK(warp_dns_build_query(1, "", 1, q, sizeof(q)) < 0, "empty host rejected");
}

static void test_parse(void) {
    uint8_t q[256], resp[512];
    int qlen = warp_dns_build_query(0xABCD, "example.com", 1, q, sizeof(q));
    CHECK(qlen > 0, "parse fixture query built");
    if (qlen <= 0) return;

    /* A answer, full name */
    uint8_t a4[4] = {93, 184, 216, 34};
    size_t rl = build_response(q, (size_t)qlen, 0xABCD, 0, 1, 0, a4, sizeof(a4), resp,
                               sizeof(resp));
    CHECK(rl > 0, "A response built");
    uint8_t ips[4][16];
    int fams[4];
    int n = warp_dns_parse_answers(resp, rl, 0xABCD, 1, ips, fams, 4);
    CHECK(n == 1, "A answer parsed (count=1)");
    CHECK(n == 1 && fams[0] == 4 && memcmp(ips[0], a4, 4) == 0, "A rdata + family correct");

    /* AAAA answer with compression pointer name */
    uint8_t a6[16];
    inet_pton(AF_INET6, "2606:4700:4700::1111", a6);
    rl = build_response(q, (size_t)qlen, 0xABCD, 0, 28, 1, a6, sizeof(a6), resp,
                        sizeof(resp));
    CHECK(rl > 0, "AAAA response built");
    n = warp_dns_parse_answers(resp, rl, 0xABCD, 28, ips, fams, 4);
    CHECK(n == 1 && fams[0] == 6 && memcmp(ips[0], a6, 16) == 0,
          "AAAA via compressed name parsed");

    /* CNAME then A: CNAME skipped, A kept */
    uint8_t cname_rdata[64];
    size_t cn = enc_qname("cdn.example", cname_rdata, sizeof(cname_rdata));
    /* build manually: CNAME answer followed by A answer */
    rl = 0;
    {
        uint8_t tmp[512];
        size_t p = 0;
        tmp[p++] = 0xAB; tmp[p++] = 0xCD;
        put_u16(tmp + p, 0x8180); p += 2;
        put_u16(tmp + p, 1); p += 2; /* qd */
        put_u16(tmp + p, 2); p += 2; /* an = 2 */
        put_u16(tmp + p, 0); p += 2;
        put_u16(tmp + p, 0); p += 2;
        p += 12 - 12;
        memcpy(tmp + p, q + 12, (size_t)qlen - 12);
        p += (size_t)qlen - 12;
        tmp[p++] = 0xC0; tmp[p++] = 0x0C; /* CNAME name pointer */
        put_u16(tmp + p, 5); p += 2;      /* type CNAME */
        put_u16(tmp + p, 1); p += 2;
        put_u16(tmp + p, 300); p += 2;
        put_u16(tmp + p, 0); p += 2;
        put_u16(tmp + p, (uint16_t)cn); p += 2;
        memcpy(tmp + p, cname_rdata, cn);
        p += cn;
        tmp[p++] = 0xC0; tmp[p++] = 0x0C; /* A name pointer */
        put_u16(tmp + p, 1); p += 2;      /* type A */
        put_u16(tmp + p, 1); p += 2;
        put_u16(tmp + p, 300); p += 2;
        put_u16(tmp + p, 0); p += 2;
        put_u16(tmp + p, 4); p += 2;
        memcpy(tmp + p, a4, 4);
        p += 4;
        rl = p;
        memcpy(resp, tmp, p);
    }
    n = warp_dns_parse_answers(resp, rl, 0xABCD, 1, ips, fams, 4);
    CHECK(n == 1 && fams[0] == 4 && memcmp(ips[0], a4, 4) == 0,
          "CNAME skipped, A answer kept");

    /* NXDOMAIN */
    rl = build_response(q, (size_t)qlen, 0xABCD, 3, 0, 0, NULL, 0, resp, sizeof(resp));
    n = warp_dns_parse_answers(resp, rl, 0xABCD, 1, ips, fams, 4);
    CHECK(n == -1, "NXDOMAIN rcode rejected");

    /* id mismatch */
    rl = build_response(q, (size_t)qlen, 0x1111, 0, 1, 0, a4, sizeof(a4), resp,
                        sizeof(resp));
    n = warp_dns_parse_answers(resp, rl, 0xABCD, 1, ips, fams, 4);
    CHECK(n == -1, "id mismatch rejected");

    /* wrong qtype filter: ask A, response has AAAA only */
    rl = build_response(q, (size_t)qlen, 0xABCD, 0, 28, 0, a6, sizeof(a6), resp,
                        sizeof(resp));
    n = warp_dns_parse_answers(resp, rl, 0xABCD, 1, ips, fams, 4);
    CHECK(n == 0, "qtype mismatch yields no answers");
}

static void test_literals(void) {
    uint8_t ip[16];
    int fam = 0;
    char err[256] = {0};
    int r = warp_resolve("93.184.216.34", 0, ip, &fam, 1000, err, sizeof(err));
    CHECK(r == 0 && fam == 4 && ip[0] == 93 && ip[3] == 34, "literal IPv4 short-circuit");
    r = warp_resolve("2606:4700:4700::1111", 6, ip, &fam, 1000, err, sizeof(err));
    CHECK(r == 0 && fam == 6 && ip[0] == 0x26 && ip[1] == 0x06, "literal IPv6 short-circuit");
    r = warp_resolve("1.1.1.1", 6, ip, &fam, 1000, err, sizeof(err));
    CHECK(r == 0, "literal v4 with v6 preference yields no answers (0, not error)");
}

static void show_ips(const char *tag, int n, uint8_t ips[][16], int *fams) {
    printf("  %s: %d address(es):", tag, n);
    for (int i = 0; i < n; i++) {
        char buf[64];
        inet_ntop(fams[i] == 6 ? AF_INET6 : AF_INET, ips[i], buf, sizeof(buf));
        printf(" %s", buf);
    }
    printf("\n");
}

static void test_live(void) {
    uint8_t ips[4][16];
    int fams[4];
    char err[256] = {0};

    /* system backend */
    warp_dns_configure(NULL); /* defaults: system mode */
    int n = warp_resolve_list("example.com", 0, ips, fams, 4, 8000, err, sizeof(err));
    CHECK(n > 0, "system backend resolves example.com (%s)", n > 0 ? "ok" : err);
    if (n > 0) show_ips("system", n, ips, fams);

    /* DoH backend */
    warp_dns_config cfg;
    warp_dns_defaults(&cfg);
    cfg.mode = WARP_DNS_MODE_DOH;
    warp_dns_configure(&cfg);
    warp_dns_cache_clear();
    n = warp_resolve_list("example.com", 0, ips, fams, 4, 10000, err, sizeof(err));
    CHECK(n > 0, "DoH backend resolves example.com (%s)", n > 0 ? "ok" : err);
    if (n > 0) show_ips("doh", n, ips, fams);

    /* cache: second lookup must produce additional hits. Counters are
     * relative because a single DoH resolve also internally resolves the DoH
     * host (twice: AAAA query + A query), which itself gets cached. */
    warp_dns_cache_clear();
    n = warp_resolve_list("example.com", 0, ips, fams, 4, 10000, err, sizeof(err));
    long hits0 = 0, misses0 = 0;
    int entries0 = 0;
    warp_dns_cache_counters(&hits0, &misses0, &entries0);
    CHECK(n > 0 && misses0 >= 1 && entries0 >= 1,
          "first DoH lookup misses cache and populates it (misses=%ld entries=%d)",
          misses0, entries0);
    n = warp_resolve_list("example.com", 0, ips, fams, 4, 10000, err, sizeof(err));
    long hits1 = 0, misses1 = 0;
    int entries1 = 0;
    warp_dns_cache_counters(&hits1, &misses1, &entries1);
    CHECK(n > 0 && hits1 > hits0, "second DoH lookup hits cache (hits %ld -> %ld)", hits0,
          hits1);

    /* explicit server backend (UDP, TCP fallback inside) */
    cfg.mode = WARP_DNS_MODE_SERVER;
    warp_dns_configure(&cfg);
    warp_dns_cache_clear();
    n = warp_resolve_list("example.com", 0, ips, fams, 4, 10000, err, sizeof(err));
    CHECK(n > 0, "server backend (1.1.1.1:53) resolves example.com (%s)",
          n > 0 ? "ok" : err);
    if (n > 0) show_ips("server", n, ips, fams);

    /* auto backend */
    cfg.mode = WARP_DNS_MODE_AUTO;
    warp_dns_configure(&cfg);
    warp_dns_cache_clear();
    n = warp_resolve_list("example.com", 6, ips, fams, 4, 10000, err, sizeof(err));
    CHECK(n > 0, "auto backend resolves example.com AAAA (%s)", n > 0 ? "ok" : err);

    /* NXDOMAIN under DoH must not fabricate addresses */
    cfg.mode = WARP_DNS_MODE_DOH;
    warp_dns_configure(&cfg);
    warp_dns_cache_clear();
    n = warp_resolve_list("warp-c-nonexistent-host.invalid", 0, ips, fams, 4, 10000, err,
                          sizeof(err));
    CHECK(n <= 0, "NXDOMAIN .invalid yields no addresses (n=%d err=%s)", n, err);

    /* tunnel flag plumbing */
    cfg.tunnel = 1;
    warp_dns_configure(&cfg);
    CHECK(warp_dns_use_tunnel() == 1, "tunnel flag visible via warp_dns_use_tunnel");
    cfg.tunnel = 0;
    warp_dns_configure(&cfg);
    CHECK(warp_dns_use_tunnel() == 0, "tunnel flag cleared");
}

int main(void) {
    printf("== offline tests ==\n");
    test_query_build();
    test_parse();
    test_literals();
    printf("== live tests ==\n");
    test_live();
    printf("%s\n", g_fail ? "RESULT: FAIL" : "RESULT: PASS");
    return g_fail;
}