#ifndef WARP_BLAKE2S_H
#define WARP_BLAKE2S_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint32_t t[2];
    uint32_t f[2];
    uint8_t buf[64];
    size_t buflen;
    size_t outlen;
} blake2s_ctx;

void blake2s_init(blake2s_ctx *ctx, size_t outlen, const void *key, size_t keylen);
void blake2s_update(blake2s_ctx *ctx, const void *data, size_t len);
void blake2s_final(blake2s_ctx *ctx, void *out);

void blake2s_256(void *out32, const void *data, size_t len);
void blake2s_keyed(void *out, size_t outlen, const void *key, size_t keylen,
                   const void *data, size_t len);

/* HMAC-BLAKE2s-256 (RFC 2104 style, block size 64). */
void blake2s_hmac(void *out32, const void *key, size_t keylen,
                  const void *data, size_t len);

#endif
