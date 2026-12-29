#ifndef WARP_REG_H
#define WARP_REG_H

#include <stddef.h>
#include <stdint.h>

#define WARP_MAX_ENDPOINTS 32

typedef struct {
    char id[128];
    char token[1024];
    char private_key_b64[64];
    char public_key_b64[64];
    char peer_public_key_b64[64];
    char address_v4[64];
    char address_v6[64];
    char endpoint[128];
    char endpoints[WARP_MAX_ENDPOINTS][128];
    int endpoint_count;
    uint8_t private_key[32];
    uint8_t public_key[32];
    uint8_t peer_public_key[32];
} warp_registration;

/* Register a new WARP device and enable it. On rate limit returns -1 and sets
 * *retry_after_sec (if non-NULL) to the Cloudflare requested pause. */
int warp_register(warp_registration *out, int *retry_after_sec, char *err, size_t errlen);

/* Send one JSON request to the Cloudflare WARP API (same retry/rate-limit
 * handling as registration). Used for MASQUE key enrollment. */
int warp_api_json(const char *method, const char *path, const char *token,
                   const char *body, size_t body_len, int *status_out,
                   char **resp_body, int *retry_after_sec, char *err, size_t errlen);

#endif
