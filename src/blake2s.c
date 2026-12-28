/* BLAKE2s implementation following RFC 7693. */
#include "blake2s.h"

#include <string.h>

static const uint32_t blake2s_iv[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
};

static const uint8_t blake2s_sigma[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
};

static uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static uint32_t load32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

#define G(r, i, a, b, c, d)                                                    \
    do {                                                                       \
        a = a + b + m[blake2s_sigma[r][2 * i + 0]];                            \
        d = rotr32(d ^ a, 16);                                                 \
        c = c + d;                                                             \
        b = rotr32(b ^ c, 12);                                                 \
        a = a + b + m[blake2s_sigma[r][2 * i + 1]];                            \
        d = rotr32(d ^ a, 8);                                                  \
        c = c + d;                                                             \
        b = rotr32(b ^ c, 7);                                                  \
    } while (0)

static void blake2s_compress(blake2s_ctx *ctx, const uint8_t block[64]) {
    uint32_t m[16];
    uint32_t v[16];
    for (int i = 0; i < 16; i++) m[i] = load32_le(block + i * 4);
    for (int i = 0; i < 8; i++) {
        v[i] = ctx->h[i];
        v[i + 8] = blake2s_iv[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    v[14] ^= ctx->f[0];
    v[15] ^= ctx->f[1];

    for (int r = 0; r < 10; r++) {
        G(r, 0, v[0], v[4], v[8], v[12]);
        G(r, 1, v[1], v[5], v[9], v[13]);
        G(r, 2, v[2], v[6], v[10], v[14]);
        G(r, 3, v[3], v[7], v[11], v[15]);
        G(r, 4, v[0], v[5], v[10], v[15]);
        G(r, 5, v[1], v[6], v[11], v[12]);
        G(r, 6, v[2], v[7], v[8], v[13]);
        G(r, 7, v[3], v[4], v[9], v[14]);
    }
    for (int i = 0; i < 8; i++) ctx->h[i] ^= v[i] ^ v[i + 8];
}

void blake2s_init(blake2s_ctx *ctx, size_t outlen, const void *key, size_t keylen) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->outlen = outlen;
    for (int i = 0; i < 8; i++) ctx->h[i] = blake2s_iv[i];
    ctx->h[0] ^= 0x01010000u ^ ((uint32_t)keylen << 8) ^ (uint32_t)outlen;
    if (keylen > 0) {
        uint8_t block[64];
        memset(block, 0, sizeof(block));
        if (keylen > 64) keylen = 64;
        memcpy(block, key, keylen);
        blake2s_update(ctx, block, 64);
        memset(block, 0, sizeof(block));
    }
}

void blake2s_update(blake2s_ctx *ctx, const void *data, size_t len) {
    const uint8_t *in = data;
    if (len == 0) return;
    if (ctx->buflen + len > 64) {
        size_t fill = 64 - ctx->buflen;
        memcpy(ctx->buf + ctx->buflen, in, fill);
        ctx->t[0] += 64;
        if (ctx->t[0] < 64) ctx->t[1]++;
        blake2s_compress(ctx, ctx->buf);
        in += fill;
        len -= fill;
        ctx->buflen = 0;
        while (len > 64) {
            ctx->t[0] += 64;
            if (ctx->t[0] < 64) ctx->t[1]++;
            blake2s_compress(ctx, in);
            in += 64;
            len -= 64;
        }
    }
    memcpy(ctx->buf + ctx->buflen, in, len);
    ctx->buflen += len;
}

void blake2s_final(blake2s_ctx *ctx, void *out) {
    ctx->t[0] += (uint32_t)ctx->buflen;
    if (ctx->t[0] < ctx->buflen) ctx->t[1]++;
    ctx->f[0] = 0xFFFFFFFFu;
    memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
    blake2s_compress(ctx, ctx->buf);
    uint8_t full[32];
    for (int i = 0; i < 8; i++) store32_le(full + i * 4, ctx->h[i]);
    memcpy(out, full, ctx->outlen);
}

void blake2s_256(void *out32, const void *data, size_t len) {
    blake2s_ctx ctx;
    blake2s_init(&ctx, 32, NULL, 0);
    blake2s_update(&ctx, data, len);
    blake2s_final(&ctx, out32);
}

void blake2s_keyed(void *out, size_t outlen, const void *key, size_t keylen,
                   const void *data, size_t len) {
    blake2s_ctx ctx;
    blake2s_init(&ctx, outlen, key, keylen);
    blake2s_update(&ctx, data, len);
    blake2s_final(&ctx, out);
}

void blake2s_hmac(void *out32, const void *key, size_t keylen,
                  const void *data, size_t len) {
    uint8_t k[64];
    memset(k, 0, sizeof(k));
    if (keylen > 64) {
        blake2s_256(k, key, keylen);
    } else {
        memcpy(k, key, keylen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    blake2s_ctx ctx;
    uint8_t inner[32];
    blake2s_init(&ctx, 32, NULL, 0);
    blake2s_update(&ctx, ipad, 64);
    blake2s_update(&ctx, data, len);
    blake2s_final(&ctx, inner);
    blake2s_init(&ctx, 32, NULL, 0);
    blake2s_update(&ctx, opad, 64);
    blake2s_update(&ctx, inner, 32);
    blake2s_final(&ctx, out32);
}
