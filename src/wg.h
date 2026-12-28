#ifndef WARP_WG_H
#define WARP_WG_H

#include <stddef.h>
#include <stdint.h>

#define WG_INITIATION_SIZE 148
#define WG_RESPONSE_SIZE 92
#define WG_COOKIE_REPLY_SIZE 64
#define WG_KEEPALIVE_SIZE 32

typedef int (*wg_recv_cb)(void *ctx, const uint8_t *packet, size_t len);
typedef struct wg_state wg_state;

/* wg_handle_packet bitmask */
#define WG_EVENT_NONE 0
#define WG_EVENT_SESSION 1   /* a new transport session was installed */
#define WG_EVENT_COOKIE 2    /* cookie reply consumed; re-send initiation */

wg_state *wg_new(const uint8_t local_priv[32], const uint8_t peer_pub[32]);
void wg_free(wg_state *wg);
void wg_set_recv_cb(wg_state *wg, wg_recv_cb cb, void *ctx);

int wg_build_initiation(wg_state *wg, uint8_t out[WG_INITIATION_SIZE], uint64_t now_ms);
int wg_handle_packet(wg_state *wg, const uint8_t *pkt, size_t len, uint64_t now_ms);
/* Returns 1 and fills out on success, 0 when no valid session/key. */
int wg_build_transport(wg_state *wg, const uint8_t *inner, size_t inner_len,
                       uint8_t *out, size_t outcap, uint64_t now_ms);

int wg_has_session(const wg_state *wg);
uint32_t wg_handshake_index(const wg_state *wg);
int wg_handshake_in_progress(const wg_state *wg);
uint64_t wg_handshake_last_sent(const wg_state *wg);
int wg_session_age_ms(const wg_state *wg, uint64_t now_ms);
uint64_t wg_last_send_ms(const wg_state *wg);
void wg_force_new_handshake(wg_state *wg);
void wg_drop_session(wg_state *wg);

#endif
