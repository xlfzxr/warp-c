#include "wg.h"
#include "blake2s.h"
#include "util.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/aead.h>
#include <openssl/curve25519.h>

#define REPLAY_WINDOW_BITS 2048
#define REPLAY_WORDS (REPLAY_WINDOW_BITS / 64)

enum { HS_IDLE = 0, HS_CREATED = 1 };

typedef struct {
    int valid;
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint32_t local_index;
    uint32_t remote_index;
    uint64_t send_counter;
    uint64_t recv_max;
    uint64_t replay_bitmap[REPLAY_WORDS];
    uint64_t created_ms;
} wg_keypair;

struct wg_state {
    uint8_t local_priv[32];
    uint8_t local_pub[32];
    uint8_t peer_pub[32];
    uint8_t psk[32];

    uint8_t init_hash[32];
    uint8_t init_chain[32];
    uint8_t mac1_key[32];
    uint8_t mac2_key[32];

    int hs_state;
    uint8_t hs_hash[32];
    uint8_t hs_chain[32];
    uint8_t hs_eph_priv[32];
    uint8_t hs_eph_pub[32];
    uint32_t local_index;
    uint64_t hs_last_sent_ms;
    int hs_attempts;

    uint8_t last_mac1[16];
    int cookie_valid;
    uint64_t cookie_set_ms;
    uint8_t cookie[16];

    wg_keypair current;
    wg_keypair previous;

    uint64_t last_send_ms;
    uint64_t last_recv_ms;
    uint64_t last_session_ms;

    wg_recv_cb recv_cb;
    void *recv_ctx;
};

static const uint8_t wg_construction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const uint8_t wg_identifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const uint8_t wg_label_mac1[] = "mac1----";
static const uint8_t wg_label_cookie[] = "cookie--";

static uint32_t load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t load_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void store_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static void hash_parts(uint8_t out[32], const uint8_t *a, size_t alen,
                       const uint8_t *b, size_t blen) {
    blake2s_ctx ctx;
    blake2s_init(&ctx, 32, NULL, 0);
    if (a && alen) blake2s_update(&ctx, a, alen);
    if (b && blen) blake2s_update(&ctx, b, blen);
    blake2s_final(&ctx, out);
}

static void mix_hash(uint8_t h[32], const void *data, size_t len) {
    uint8_t out[32];
    hash_parts(out, h, 32, data, len);
    memcpy(h, out, 32);
}

/* KDF1(t0, key, input): t0 = HMAC(prk, 0x01), prk = HMAC(key, input) */
static void kdf1(uint8_t t0[32], const uint8_t key[32], const void *input, size_t len) {
    uint8_t prk[32];
    blake2s_hmac(prk, key, 32, input, len);
    uint8_t one = 0x01;
    blake2s_hmac(t0, prk, 32, &one, 1);
}

static void kdf2(uint8_t t0[32], uint8_t t1[32], const uint8_t key[32],
                 const void *input, size_t len) {
    uint8_t prk[32];
    blake2s_hmac(prk, key, 32, input, len);
    uint8_t one = 0x01, two = 0x02;
    uint8_t tmp[33];
    blake2s_hmac(t0, prk, 32, &one, 1);
    memcpy(tmp, t0, 32);
    tmp[32] = two;
    blake2s_hmac(t1, prk, 32, tmp, 33);
}

static void kdf3(uint8_t t0[32], uint8_t t1[32], uint8_t t2[32], const uint8_t key[32],
                 const void *input, size_t len) {
    uint8_t prk[32];
    blake2s_hmac(prk, key, 32, input, len);
    uint8_t one = 0x01, two = 0x02, three = 0x03;
    uint8_t tmp[33];
    blake2s_hmac(t0, prk, 32, &one, 1);
    memcpy(tmp, t0, 32);
    tmp[32] = two;
    blake2s_hmac(t1, prk, 32, tmp, 33);
    memcpy(tmp, t1, 32);
    tmp[32] = three;
    blake2s_hmac(t2, prk, 32, tmp, 33);
}

static void mix_key(uint8_t chain[32], const void *data, size_t len) {
    uint8_t out[32];
    kdf1(out, chain, data, len);
    memcpy(chain, out, 32);
}

static int x25519_ss(uint8_t ss[32], const uint8_t priv[32], const uint8_t pub[32]) {
    if (X25519(ss, priv, pub) != 1) return 0;
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= ss[i];
    return acc != 0;
}

static void x25519_pub(uint8_t pub[32], const uint8_t priv[32]) {
    static const uint8_t basepoint[32] = {9};
    X25519(pub, priv, basepoint);
}

static int aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *in, size_t inlen, const uint8_t *ad, size_t adlen,
                     uint8_t *out, size_t *outlen) {
    EVP_AEAD_CTX ctx;
    const EVP_AEAD *aead = EVP_aead_chacha20_poly1305();
    if (!EVP_AEAD_CTX_init(&ctx, aead, key, 32, EVP_AEAD_DEFAULT_TAG_LENGTH, NULL))
        return 0;
    size_t n = 0;
    int ok = EVP_AEAD_CTX_seal(&ctx, out, &n, inlen + 16, nonce, 12, in, inlen, ad, adlen);
    EVP_AEAD_CTX_cleanup(&ctx);
    if (!ok) return 0;
    if (outlen) *outlen = n;
    return 1;
}

static int aead_open(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *in, size_t inlen, const uint8_t *ad, size_t adlen,
                     uint8_t *out, size_t *outlen) {
    EVP_AEAD_CTX ctx;
    const EVP_AEAD *aead = EVP_aead_chacha20_poly1305();
    if (!EVP_AEAD_CTX_init(&ctx, aead, key, 32, EVP_AEAD_DEFAULT_TAG_LENGTH, NULL))
        return 0;
    size_t n = 0;
    int ok = EVP_AEAD_CTX_open(&ctx, out, &n, inlen, nonce, 12, in, inlen, ad, adlen);
    EVP_AEAD_CTX_cleanup(&ctx);
    if (!ok) return 0;
    if (outlen) *outlen = n;
    return 1;
}

static void mac_keyed16(uint8_t out[16], const uint8_t key[32], const uint8_t *msg, size_t len) {
    blake2s_keyed(out, 16, key, 32, msg, len);
}

static uint32_t random_index(void) {
    uint32_t v = 0;
    while (v == 0) random_bytes(&v, sizeof(v));
    return v;
}

wg_state *wg_new(const uint8_t local_priv[32], const uint8_t peer_pub[32]) {
    wg_state *wg = calloc(1, sizeof(*wg));
    if (!wg) return NULL;
    memcpy(wg->local_priv, local_priv, 32);
    x25519_pub(wg->local_pub, wg->local_priv);
    memcpy(wg->peer_pub, peer_pub, 32);

    blake2s_256(wg->init_chain, wg_construction, sizeof(wg_construction) - 1);
    hash_parts(wg->init_hash, wg->init_chain, 32, wg_identifier,
               sizeof(wg_identifier) - 1);

    uint8_t mac1_in[8 + 32];
    memcpy(mac1_in, wg_label_mac1, 8);
    memcpy(mac1_in + 8, wg->peer_pub, 32);
    blake2s_256(wg->mac1_key, mac1_in, sizeof(mac1_in));

    uint8_t mac2_in[8 + 32];
    memcpy(mac2_in, wg_label_cookie, 8);
    memcpy(mac2_in + 8, wg->peer_pub, 32);
    blake2s_256(wg->mac2_key, mac2_in, sizeof(mac2_in));

    return wg;
}

void wg_free(wg_state *wg) {
    if (!wg) return;
    memset(wg, 0, sizeof(*wg));
    free(wg);
}

void wg_set_recv_cb(wg_state *wg, wg_recv_cb cb, void *ctx) {
    wg->recv_cb = cb;
    wg->recv_ctx = ctx;
}

static void tai64n_now(uint8_t out[12]) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t secs = 0x400000000000000aull + (uint64_t)ts.tv_sec;
    uint32_t nano = (uint32_t)ts.tv_nsec & ~0xFFFFFFu;
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(secs >> (56 - 8 * i));
    for (int i = 0; i < 4; i++) out[8 + i] = (uint8_t)(nano >> (24 - 8 * i));
}

int wg_build_initiation(wg_state *wg, uint8_t out[WG_INITIATION_SIZE], uint64_t now_ms) {
    memset(out, 0, WG_INITIATION_SIZE);
    store_le32(out, 1);
    uint32_t idx = random_index();
    wg->local_index = idx;
    store_le32(out + 4, idx);

    memcpy(wg->hs_hash, wg->init_hash, 32);
    memcpy(wg->hs_chain, wg->init_chain, 32);

    random_bytes(wg->hs_eph_priv, 32);
    wg->hs_eph_priv[0] &= 248;
    wg->hs_eph_priv[31] = (wg->hs_eph_priv[31] & 127) | 64;
    x25519_pub(wg->hs_eph_pub, wg->hs_eph_priv);

    mix_hash(wg->hs_hash, wg->peer_pub, 32);
    memcpy(out + 8, wg->hs_eph_pub, 32);
    mix_key(wg->hs_chain, wg->hs_eph_pub, 32);
    mix_hash(wg->hs_hash, wg->hs_eph_pub, 32);

    uint8_t ss[32], key[32], zero_nonce[12] = {0};
    if (!x25519_ss(ss, wg->hs_eph_priv, wg->peer_pub)) return 0;
    uint8_t new_chain[32];
    kdf2(new_chain, key, wg->hs_chain, ss, 32);
    memcpy(wg->hs_chain, new_chain, 32);
    size_t slen = 0;
    if (!aead_seal(key, zero_nonce, wg->local_pub, 32, wg->hs_hash, 32, out + 40, &slen) ||
        slen != 48)
        return 0;
    mix_hash(wg->hs_hash, out + 40, 48);

    if (!x25519_ss(ss, wg->local_priv, wg->peer_pub)) return 0;
    kdf2(new_chain, key, wg->hs_chain, ss, 32);
    memcpy(wg->hs_chain, new_chain, 32);
    uint8_t ts[12];
    tai64n_now(ts);
    size_t tlen = 0;
    if (!aead_seal(key, zero_nonce, ts, 12, wg->hs_hash, 32, out + 88, &tlen) || tlen != 28)
        return 0;
    mix_hash(wg->hs_hash, out + 88, 28);

    /* MAC1 over bytes [0, 116). */
    mac_keyed16(out + 116, wg->mac1_key, out, 116);
    memcpy(wg->last_mac1, out + 116, 16);

    /* MAC2 over bytes [0, 132), only with a fresh cookie. */
    if (wg->cookie_valid && now_ms - wg->cookie_set_ms < 120000) {
        mac_keyed16(out + 132, wg->cookie, out, 132);
    }

    wg->hs_state = HS_CREATED;
    wg->hs_last_sent_ms = now_ms;
    wg->hs_attempts++;
    return 1;
}

static void install_keypair(wg_state *wg, const uint8_t send_key[32],
                            const uint8_t recv_key[32], uint32_t local_idx,
                            uint32_t remote_idx, uint64_t now_ms) {
    wg_keypair kp;
    memset(&kp, 0, sizeof(kp));
    kp.valid = 1;
    memcpy(kp.send_key, send_key, 32);
    memcpy(kp.recv_key, recv_key, 32);
    kp.local_index = local_idx;
    kp.remote_index = remote_idx;
    kp.created_ms = now_ms;
    if (wg->current.valid) {
        wg->previous = wg->current;
    }
    wg->current = kp;
    wg->last_session_ms = now_ms;
    wg->last_send_ms = now_ms;
    wg->last_recv_ms = now_ms;
    wg->hs_state = HS_IDLE;
    wg->hs_attempts = 0;
}

static int handle_response(wg_state *wg, const uint8_t *pkt, size_t len, uint64_t now_ms) {
    if (len != WG_RESPONSE_SIZE) return WG_EVENT_NONE;
    if (load_le32(pkt + 8) != wg->local_index) return WG_EVENT_NONE;
    if (wg->hs_state != HS_CREATED) return WG_EVENT_NONE;

    /* Verify MAC1 keyed with our static public key. */
    uint8_t mac1_key[32], mac1[16];
    uint8_t in[8 + 32];
    memcpy(in, wg_label_mac1, 8);
    memcpy(in + 8, wg->local_pub, 32);
    blake2s_256(mac1_key, in, sizeof(in));
    mac_keyed16(mac1, mac1_key, pkt, 60);
    if (memcmp(mac1, pkt + 60, 16) != 0) return WG_EVENT_NONE;

    uint8_t hash[32], chain[32];
    memcpy(hash, wg->hs_hash, 32);
    memcpy(chain, wg->hs_chain, 32);

    mix_hash(hash, pkt + 12, 32);
    mix_key(chain, pkt + 12, 32);

    uint8_t ss[32], new_chain[32], tau[32], key[32];
    if (!x25519_ss(ss, wg->hs_eph_priv, pkt + 12)) return WG_EVENT_NONE;
    mix_key(chain, ss, 32);
    if (!x25519_ss(ss, wg->local_priv, pkt + 12)) return WG_EVENT_NONE;
    mix_key(chain, ss, 32);

    kdf3(new_chain, tau, key, chain, wg->psk, 32);
    memcpy(chain, new_chain, 32);
    mix_hash(hash, tau, 32);

    uint8_t dummy[16];
    size_t dlen = 0;
    if (!aead_open(key, (const uint8_t *)"\0\0\0\0\0\0\0\0\0\0\0\0\0", pkt + 44, 16,
                   hash, 32, dummy, &dlen) ||
        dlen != 0)
        return WG_EVENT_NONE;
    mix_hash(hash, pkt + 44, 16);

    uint8_t send_key[32], recv_key[32];
    kdf2(send_key, recv_key, chain, NULL, 0);

    uint32_t remote_idx = load_le32(pkt + 4);
    install_keypair(wg, send_key, recv_key, wg->local_index, remote_idx, now_ms);
    return WG_EVENT_SESSION;
}

static int handle_cookie(wg_state *wg, const uint8_t *pkt, size_t len, uint64_t now_ms) {
    if (len != WG_COOKIE_REPLY_SIZE) return WG_EVENT_NONE;
    if (load_le32(pkt + 4) != wg->local_index) return WG_EVENT_NONE;
    EVP_AEAD_CTX ctx;
    const EVP_AEAD *aead = EVP_aead_xchacha20_poly1305();
    if (!EVP_AEAD_CTX_init(&ctx, aead, wg->mac2_key, 32, EVP_AEAD_DEFAULT_TAG_LENGTH, NULL))
        return WG_EVENT_NONE;
    uint8_t cookie[16];
    size_t clen = 0;
    int ok = EVP_AEAD_CTX_open(&ctx, cookie, &clen, sizeof(cookie), pkt + 8, 24,
                               pkt + 32, 32, wg->last_mac1, 16);
    EVP_AEAD_CTX_cleanup(&ctx);
    if (!ok || clen != 16) return WG_EVENT_NONE;
    memcpy(wg->cookie, cookie, 16);
    wg->cookie_set_ms = now_ms;
    wg->cookie_valid = 1;
    return WG_EVENT_COOKIE;
}

static int replay_check(const wg_keypair *kp, uint64_t counter) {
    if (counter > kp->recv_max) return 1;
    uint64_t age = kp->recv_max - counter;
    if (age >= REPLAY_WINDOW_BITS) return 0;
    uint64_t word = kp->replay_bitmap[age / 64];
    return ((word >> (age % 64)) & 1) == 0;
}

static void replay_commit(wg_keypair *kp, uint64_t counter) {
    if (counter > kp->recv_max) {
        uint64_t diff = counter - kp->recv_max;
        if (diff >= REPLAY_WINDOW_BITS) {
            memset(kp->replay_bitmap, 0, sizeof(kp->replay_bitmap));
        } else if (diff > 0) {
            unsigned word_shift = (unsigned)(diff / 64);
            unsigned bit_shift = (unsigned)(diff % 64);
            for (int i = REPLAY_WORDS - 1; i >= 0; i--) {
                uint64_t v = 0;
                int src = i - (int)word_shift;
                if (src >= 0) {
                    v = kp->replay_bitmap[src] << bit_shift;
                    if (bit_shift && src - 1 >= 0)
                        v |= kp->replay_bitmap[src - 1] >> (64 - bit_shift);
                }
                kp->replay_bitmap[i] = v;
            }
        }
        kp->recv_max = counter;
        kp->replay_bitmap[0] |= 1;
    } else {
        uint64_t age = kp->recv_max - counter;
        if (age < REPLAY_WINDOW_BITS)
            kp->replay_bitmap[age / 64] |= 1ull << (age % 64);
    }
}

static int handle_transport(wg_state *wg, const uint8_t *pkt, size_t len, uint64_t now_ms) {
    if (len < 32) return WG_EVENT_NONE;
    uint32_t receiver = load_le32(pkt + 4);
    uint64_t counter = load_le64(pkt + 8);
    wg_keypair *kp = NULL;
    if (wg->current.valid && wg->current.local_index == receiver) kp = &wg->current;
    else if (wg->previous.valid && wg->previous.local_index == receiver) kp = &wg->previous;
    if (!kp) return WG_EVENT_NONE;
    if (!replay_check(kp, counter)) return WG_EVENT_NONE;

    size_t clen = len - 16;
    if (clen < 16 || clen > 65536 + 64) return WG_EVENT_NONE;
    uint8_t *plain = malloc(clen);
    if (!plain) return WG_EVENT_NONE;
    uint8_t nonce[12] = {0};
    store_le64(nonce + 4, counter);
    size_t plen = 0;
    if (!aead_open(kp->recv_key, nonce, pkt + 16, clen, NULL, 0, plain, &plen)) {
        free(plain);
        return WG_EVENT_NONE;
    }
    replay_commit(kp, counter);
    wg->last_recv_ms = now_ms;
    (void)now_ms;
    if (plen > 0) {
        if (wg->recv_cb) wg->recv_cb(wg->recv_ctx, plain, plen);
    }
    free(plain);
    return WG_EVENT_NONE;
}

int wg_handle_packet(wg_state *wg, const uint8_t *pkt, size_t len, uint64_t now_ms) {
    if (!wg || !pkt || len < 4) return WG_EVENT_NONE;
    uint32_t type = load_le32(pkt);
    switch (type) {
        case 2: return handle_response(wg, pkt, len, now_ms);
        case 3: return handle_cookie(wg, pkt, len, now_ms);
        case 4: return handle_transport(wg, pkt, len, now_ms);
        default: return WG_EVENT_NONE;
    }
}

int wg_build_transport(wg_state *wg, const uint8_t *inner, size_t inner_len,
                       uint8_t *out, size_t outcap, uint64_t now_ms) {
    if (!wg->current.valid) return 0;
    if (now_ms - wg->current.created_ms >= 180000) {
        wg->current.valid = 0;
        return 0;
    }
    if (outcap < 16 + inner_len + 16) return 0;
    store_le32(out, 4);
    store_le32(out + 4, wg->current.remote_index);
    uint64_t counter = wg->current.send_counter++;
    store_le64(out + 8, counter);
    uint8_t nonce[12] = {0};
    store_le64(nonce + 4, counter);
    size_t slen = 0;
    if (!aead_seal(wg->current.send_key, nonce, inner, inner_len, NULL, 0, out + 16, &slen))
        return 0;
    wg->last_send_ms = now_ms;
    return (int)(16 + slen);
}

int wg_has_session(const wg_state *wg) { return wg && wg->current.valid; }
uint32_t wg_handshake_index(const wg_state *wg) { return wg ? wg->local_index : 0; }
int wg_handshake_in_progress(const wg_state *wg) { return wg && wg->hs_state == HS_CREATED; }
uint64_t wg_handshake_last_sent(const wg_state *wg) { return wg ? wg->hs_last_sent_ms : 0; }
int wg_session_age_ms(const wg_state *wg, uint64_t now_ms) {
    if (!wg || !wg->current.valid) return -1;
    return (int)(now_ms - wg->current.created_ms);
}
uint64_t wg_last_send_ms(const wg_state *wg) { return wg ? wg->last_send_ms : 0; }

void wg_force_new_handshake(wg_state *wg) {
    if (!wg) return;
    wg->hs_state = HS_IDLE;
    wg->hs_attempts = 0;
    wg->hs_last_sent_ms = 0;
}

void wg_drop_session(wg_state *wg) {
    if (!wg) return;
    wg->current.valid = 0;
    wg->previous.valid = 0;
}
