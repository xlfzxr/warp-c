#include <stdio.h>
#include <string.h>

#include "../src/masque.h"
#include "../src/util.h"

#include <openssl/bytestring.h>
#include <openssl/evp.h>

static int failures = 0;

#define CHECK(cond, name)                     \
    do {                                       \
        if (cond) {                           \
            printf("ok %s\n", name);         \
        } else {                               \
            printf("FAIL %s (line %d)\n", name, __LINE__); \
            failures++;                       \
        }                                      \
    } while (0)

int main(void) {
    /* 1. QUIC varint boundaries */
    struct {
        uint64_t v;
        size_t len;
        uint8_t first;
    } vt[] = {
        {0, 1, 0x00},
        {63, 1, 0x3f},
        {64, 2, 0x40},
        {16383, 2, 0x7f},
        {16384, 4, 0x80},
        {1073741823ull, 4, 0xbf},
        {1073741824ull, 8, 0xc0},
        {4611686018427387903ull, 8, 0xff},
    };
    for (size_t i = 0; i < sizeof(vt) / sizeof(vt[0]); i++) {
        uint8_t buf[8];
        size_t n = warp_masque_varint_encode(buf, sizeof(buf), vt[i].v);
        uint64_t out = 0;
        size_t used = 0;
        int d = warp_masque_varint_decode(buf, n, &out, &used);
        char name[64];
        snprintf(name, sizeof(name), "varint/%llu", (unsigned long long)vt[i].v);
        CHECK(n == vt[i].len && buf[0] == vt[i].first && d == 1 && out == vt[i].v &&
                  used == n,
              name);
    }
    CHECK(warp_masque_varint_len(4611686018427387904ull) == 0, "varint/too-large-len");
    uint8_t tiny[1] = {0x40};
    uint64_t vout = 0;
    CHECK(warp_masque_varint_encode(tiny, 1, 64) == 0, "varint/cap-too-small");
    CHECK(warp_masque_varint_decode(tiny, 1, &vout, NULL) == 0, "varint/truncated");
    CHECK(warp_masque_varint_decode(tiny, 0, &vout, NULL) == 0, "varint/empty");

    /* 2. HTTP capsule framing */
    uint8_t cbuf[512];
    const uint8_t pkt[] = {0x45, 0x00, 0x00, 0x14, 1, 2, 3};
    size_t n = warp_masque_capsule_encode(cbuf, sizeof(cbuf), 0, pkt, sizeof(pkt));
    uint64_t ctype = 99;
    const uint8_t *payload = NULL;
    size_t plen = 0, consumed = 0;
    int r = warp_masque_capsule_decode(cbuf, n, &ctype, &payload, &plen, &consumed);
    CHECK(n == 2 + sizeof(pkt) && r == 1 && ctype == 0 && plen == sizeof(pkt) &&
              payload == cbuf + 2 && memcmp(payload, pkt, sizeof(pkt)) == 0 &&
              consumed == n,
          "capsule/roundtrip");

    n = warp_masque_capsule_encode(cbuf, sizeof(cbuf), 0, NULL, 0);
    r = warp_masque_capsule_decode(cbuf, n, &ctype, &payload, &plen, &consumed);
    CHECK(n == 2 && r == 1 && ctype == 0 && plen == 0 && consumed == 2,
          "capsule/zero-length");

    uint8_t big[100];
    memset(big, 0xAB, sizeof(big));
    n = warp_masque_capsule_encode(cbuf, sizeof(cbuf), 0, big, sizeof(big));
    r = warp_masque_capsule_decode(cbuf, n, &ctype, &payload, &plen, &consumed);
    CHECK(n == 1 + 2 + 100 && r == 1 && ctype == 0 && plen == 100 &&
              consumed == n,
          "capsule/2-byte-length");

    CHECK(warp_masque_capsule_encode(cbuf, 3, 0, pkt, sizeof(pkt)) == 0,
          "capsule/cap-too-small");
    CHECK(warp_masque_capsule_decode(cbuf, 5, &ctype, &payload, &plen, &consumed) == 0,
          "capsule/incomplete");
    CHECK(warp_masque_capsule_decode(cbuf, 0, &ctype, &payload, &plen, &consumed) == 0,
          "capsule/empty");
    CHECK(warp_masque_capsule_encode(cbuf, sizeof(cbuf), 0, NULL, 4) == 0,
          "capsule/null-payload-nonzero-len");

    /* capsule stream: two capsules back to back, second incomplete */
    uint8_t stream[512];
    size_t sl = 0;
    sl += warp_masque_capsule_encode(stream + sl, sizeof(stream) - sl, 0, pkt,
                                     sizeof(pkt));
    size_t first_len = sl;
    sl += warp_masque_capsule_encode(stream + sl, sizeof(stream) - sl, 2, big, 70);
    size_t off = 0;
    int got = 0;
    while (off < sl) {
        int rr = warp_masque_capsule_decode(stream + off, sl - off, &ctype, &payload,
                                            &plen, &consumed);
        if (rr != 1) break;
        got++;
        off += consumed;
    }
    CHECK(got == 2 && off == sl, "capsule/stream-two");
    CHECK(warp_masque_capsule_decode(stream, sl - 1, &ctype, &payload, &plen,
                                     &consumed) == 1 &&
              consumed == first_len,
          "capsule/partial-second");

    /* 3. ECDSA P-256 key generation */
    char priv1[512], pub1[512], priv2[512], pub2[512], err[256] = {0};
    int rc1 = warp_masque_generate_key(priv1, sizeof(priv1), pub1, sizeof(pub1), err,
                                       sizeof(err));
    int rc2 = warp_masque_generate_key(priv2, sizeof(priv2), pub2, sizeof(pub2), err,
                                       sizeof(err));
    CHECK(rc1 == 0 && rc2 == 0 && strcmp(pub1, pub2) != 0, "key/generate-unique");
    CHECK(strcmp(priv1, priv2) != 0, "key/private-unique");

    uint8_t spki[256], pkcs8[512];
    ssize_t spki_len = base64_decode(pub1, strlen(pub1), spki, sizeof(spki));
    ssize_t pkcs8_len = base64_decode(priv1, strlen(priv1), pkcs8, sizeof(pkcs8));
    printf("info spki_len=%zd pkcs8_len=%zd\n", spki_len, pkcs8_len);
    CHECK(spki_len == 91 && spki[0] == 0x30 && spki[1] == 0x59, "key/spki-format");
    CBS cbs;
    CBS_init(&cbs, pkcs8, (size_t)pkcs8_len);
    EVP_PKEY *pk = EVP_parse_private_key(&cbs);
    CHECK(pk != NULL, "key/pkcs8-parses");
    EVP_PKEY_free(pk);

    err[0] = 0;
    CHECK(warp_masque_generate_key(NULL, 0, pub1, sizeof(pub1), err, sizeof(err)) == -1,
          "key/null-output");
    CHECK(warp_masque_generate_key(priv1, 8, pub1, sizeof(pub1), err, sizeof(err)) == -1,
          "key/cap-too-small");

    /* 4. warp_masque_connect error paths (no network) */
    warp_masque_identity bad;
    char cerr[256] = {0};
    memset(&bad, 0, sizeof(bad));
    CHECK(warp_masque_connect(&bad, cerr, sizeof(cerr)) == NULL &&
              strstr(cerr, "missing MASQUE identity") != NULL,
          "connect/empty-identity");

    memset(&bad, 0, sizeof(bad));
    snprintf(bad.private_key_b64, sizeof(bad.private_key_b64), "not-base64!!!");
    snprintf(bad.endpoint_pubkey_pem, sizeof(bad.endpoint_pubkey_pem), "garbage");
    cerr[0] = 0;
    CHECK(warp_masque_connect(&bad, cerr, sizeof(cerr)) == NULL &&
              strstr(cerr, "invalid MASQUE private key") != NULL,
          "connect/invalid-key");

    memset(&bad, 0, sizeof(bad));
    snprintf(bad.private_key_b64, sizeof(bad.private_key_b64), "%s", priv1);
    snprintf(bad.endpoint_pubkey_pem, sizeof(bad.endpoint_pubkey_pem), "not a pem");
    cerr[0] = 0;
    CHECK(warp_masque_connect(&bad, cerr, sizeof(cerr)) == NULL &&
              strstr(cerr, "invalid endpoint public key PEM") != NULL,
          "connect/invalid-pem");

    if (failures == 0) {
        printf("MASQUE TEST OK\n");
        return 0;
    }
    printf("MASQUE TEST FAILED: %d\n", failures);
    return 1;
}
