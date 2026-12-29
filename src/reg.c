#include "reg.h"
#include "json.h"
#include "tls_http.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/curve25519.h>

static const char *api_base_real = "api.cloudflareclient.com";
static const char *api_prefix = "/v0i1909051800";
static const char *default_peer_b64 = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

static const char *fallback_endpoints[] = {
    "162.159.192.1:2408",
    "[2606:4700:d0::a29f:c001]:2408",
    "162.159.193.1:2408",
    "engage.cloudflareclient.com:2408",
};

static void set_err(char *err, size_t errlen, const char *msg) {
    if (!err || errlen == 0) return;
    snprintf(err, errlen, "%s", msg);
}

static void sleep_ms(int ms) {
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static int parse_retry_after(const char *value) {
    if (!value || !*value) return 0;
    char *endp = NULL;
    long secs = strtol(value, &endp, 10);
    if (endp && *endp == 0 && secs > 0) return (int)secs;
    return 0;
}

static int do_json(const char *method, const char *path, const char *token,
                   const char *body, size_t body_len, int *status_out,
                   char **resp_body, int *retry_after_sec, char *err, size_t errlen) {
    *status_out = 0;
    *resp_body = NULL;
    if (retry_after_sec) *retry_after_sec = 0;
    char headers[2048];
    int n = snprintf(headers, sizeof(headers),
                     "Content-Type: application/json\r\n"
                     "CF-Client-Version: a-6.10-2158\r\n"
                     "User-Agent: okhttp/3.12.1\r\n"
                     "Accept: application/json\r\n%s%s",
                     token ? "Authorization: Bearer " : "", token ? token : "");
    if (n < 0 || (size_t)n >= sizeof(headers)) {
        set_err(err, errlen, "header overflow");
        return -1;
    }
    char fullpath[512];
    snprintf(fullpath, sizeof(fullpath), "%s%s", api_prefix, path);
    http_response resp;
    char local_err[256] = {0};
    int debug = getenv("WARP_DEBUG") != NULL;
    for (int attempt = 0; attempt < 4; attempt++) {
        if (attempt > 0) sleep_ms(2000 << (attempt - 1));
        uint64_t t0 = now_ms();
        if (https_request_direct(api_base_real, 443, method, fullpath, headers, body,
                                 body_len, 15000, &resp, local_err,
                                 sizeof(local_err)) < 0) {
            if (debug)
                fprintf(stderr, "[reg] %s %s attempt=%d failed after %llums: %s\n",
                        method, path, attempt, (unsigned long long)(now_ms() - t0),
                        local_err);
            set_err(err, errlen, local_err);
            continue;
        }
        if (debug)
            fprintf(stderr, "[reg] %s %s attempt=%d status=%d len=%zu in %llums\n",
                    method, path, attempt, resp.status, resp.body_len,
                    (unsigned long long)(now_ms() - t0));
        *status_out = resp.status;
        if (resp.status == 429) {
            int pause = parse_retry_after(resp.retry_after);
            if (pause <= 0) pause = 12;
            if (pause > 300) pause = 300;
            if (retry_after_sec) *retry_after_sec = pause;
            http_response_free(&resp);
            snprintf(err, errlen, "Cloudflare rate limit (%ds)", pause);
            return -1;
        }
        if (resp.status < 200 || resp.status >= 300) {
            int st = resp.status;
            if (debug && resp.body)
                fprintf(stderr, "[reg] error body: %.300s\n", resp.body);
            http_response_free(&resp);
            snprintf(err, errlen, "Cloudflare API HTTP %d", st);
            if (st < 500) return -1;
            continue;
        }
        *resp_body = resp.body;
        resp.body = NULL;
        http_response_free(&resp);
        return 0;
    }
    if (!err[0]) set_err(err, errlen, "Cloudflare API request failed");
    return -1;
}

int warp_api_json(const char *method, const char *path, const char *token,
                   const char *body, size_t body_len, int *status_out,
                   char **resp_body, int *retry_after_sec, char *err, size_t errlen) {
    return do_json(method, path, token, body, body_len, status_out, resp_body,
                    retry_after_sec, err, errlen);
}

static int endpoint_port_present(const int *ports, int count, int port) {
    for (int i = 0; i < count; i++)
        if (ports[i] == port) return 1;
    return 0;
}

static void replace_endpoint_port(const char *base, int port, char *out, size_t outcap) {
    if (!base || !*base) {
        out[0] = 0;
        return;
    }
    char hostbuf[128];
    if (base[0] == '[') {
        const char *close = strchr(base, ']');
        if (close) {
            size_t n = (size_t)(close - base - 1);
            if (n >= sizeof(hostbuf)) n = sizeof(hostbuf) - 1;
            memcpy(hostbuf, base + 1, n);
            hostbuf[n] = 0;
            snprintf(out, outcap, "[%s]:%d", hostbuf, port);
            return;
        }
    }
    const char *colon = strrchr(base, ':');
    if (colon && strchr(base, ':') == colon) {
        size_t n = (size_t)(colon - base);
        if (n >= sizeof(hostbuf)) n = sizeof(hostbuf) - 1;
        memcpy(hostbuf, base, n);
        hostbuf[n] = 0;
        snprintf(out, outcap, "%s:%d", hostbuf, port);
        return;
    }
    snprintf(out, outcap, "%s:%d", base, port);
}

static void add_endpoint(warp_registration *reg, const char *ep) {
    if (!ep || !*ep) return;
    /* Skip entries with an unspecified (zero) port. */
    const char *colon = strrchr(ep, ':');
    if (colon && strcmp(colon + 1, "0") == 0) return;
    for (int i = 0; i < reg->endpoint_count; i++) {
        if (strcmp(reg->endpoints[i], ep) == 0) return;
    }
    if (reg->endpoint_count >= WARP_MAX_ENDPOINTS) return;
    snprintf(reg->endpoints[reg->endpoint_count], sizeof(reg->endpoints[0]), "%s", ep);
    reg->endpoint_count++;
}

int warp_register(warp_registration *out, int *retry_after_sec, char *err, size_t errlen) {
    memset(out, 0, sizeof(*out));
    if (err && errlen) err[0] = 0;

    uint8_t priv[32], pub[32];
    random_bytes(priv, 32);
    priv[0] &= 248;
    priv[31] = (priv[31] & 127) | 64;
    static const uint8_t basepoint[32] = {9};
    X25519(pub, priv, basepoint);
    memcpy(out->private_key, priv, 32);
    memcpy(out->public_key, pub, 32);
    base64_encode(priv, 32, out->private_key_b64, sizeof(out->private_key_b64));
    base64_encode(pub, 32, out->public_key_b64, sizeof(out->public_key_b64));

    char body[1024];
    snprintf(body, sizeof(body),
             "{\"key\":\"%s\",\"install_id\":\"\",\"fcm_token\":\"\","
             "\"tos\":\"2021-09-14T17:00:00.000+00:00\",\"model\":\"PC\","
             "\"serial_number\":\"\",\"locale\":\"en_US\"}",
             out->public_key_b64);
    int status = 0;
    char *resp = NULL;
    if (do_json("POST", "/reg", NULL, body, strlen(body), &status, &resp,
                retry_after_sec, err, errlen) < 0)
        return -1;

    json_value *root = json_parse(resp, strlen(resp));
    free(resp);
    if (!root) {
        set_err(err, errlen, "decode /reg response: invalid JSON");
        return -1;
    }
    const json_value *result = json_obj_get(root, "result");
    const char *id = json_obj_str(result, "id");
    const char *token = json_obj_str(result, "token");
    if (!id || !token || !*id || !*token) {
        json_free(root);
        set_err(err, errlen, "create WARP device: response omitted id or token");
        return -1;
    }
    snprintf(out->id, sizeof(out->id), "%s", id);
    snprintf(out->token, sizeof(out->token), "%s", token);
    if (getenv("WARP_DEBUG"))
        fprintf(stderr, "[reg] created id=%s token=%s key=%s\n", out->id, out->token,
                out->public_key_b64);
    json_free(root);

    /* Enable WARP on the device. */
    const char *enable_body = "{\"warp_enabled\":true}";
    char path[256];
    snprintf(path, sizeof(path), "/reg/%s", out->id);
    char inner_err[256] = {0};
    if (do_json("PATCH", path, out->token, enable_body, strlen(enable_body), &status,
                &resp, retry_after_sec, inner_err, sizeof(inner_err)) < 0) {
        snprintf(err, errlen, "enable WARP device: %s", inner_err);
        return -1;
    }
    free(resp);

    inner_err[0] = 0;
    if (do_json("GET", path, out->token, NULL, 0, &status, &resp, retry_after_sec,
                inner_err, sizeof(inner_err)) < 0) {
        snprintf(err, errlen, "read WARP device: %s", inner_err);
        return -1;
    }
    root = json_parse(resp, strlen(resp));
    free(resp);
    if (!root) {
        set_err(err, errlen, "decode WARP device: invalid JSON");
        return -1;
    }
    result = json_obj_get(root, "result");
    if (!json_obj_bool(result, "warp_enabled", 0)) {
        json_free(root);
        set_err(err, errlen, "read WARP device: WARP is not enabled");
        return -1;
    }
    const json_value *config = json_obj_get(result, "config");
    const json_value *iface = json_obj_get(config, "interface");
    const json_value *addresses = json_obj_get(iface, "addresses");
    const char *v4 = json_obj_str(addresses, "v4");
    const char *v6 = json_obj_str(addresses, "v6");
    if (v4) snprintf(out->address_v4, sizeof(out->address_v4), "%s", v4);
    if (v6) snprintf(out->address_v6, sizeof(out->address_v6), "%s", v6);
    if (!out->address_v4[0] && !out->address_v6[0]) {
        json_free(root);
        set_err(err, errlen, "read WARP device: config omitted both IP addresses");
        return -1;
    }
    const json_value *peers = json_obj_get(config, "peers");
    const json_value *peer = json_arr_get(peers, 0);
    const char *peer_pub = json_obj_str(peer, "public_key");
    if (peer_pub && *peer_pub) {
        snprintf(out->peer_public_key_b64, sizeof(out->peer_public_key_b64), "%s", peer_pub);
    } else {
        snprintf(out->peer_public_key_b64, sizeof(out->peer_public_key_b64), "%s",
                 default_peer_b64);
    }
    if (base64_decode(out->peer_public_key_b64, strlen(out->peer_public_key_b64),
                      out->peer_public_key, 32) != 32) {
        json_free(root);
        set_err(err, errlen, "decode WARP peer public key failed");
        return -1;
    }

    if (peer) {
        const json_value *endpoint = json_obj_get(peer, "endpoint");
        const char *v4ep = json_obj_str(endpoint, "v4");
        const char *v6ep = json_obj_str(endpoint, "v6");
        const char *host = json_obj_str(endpoint, "host");
        const char *bases[3] = {v4ep, v6ep, host};
        int ports[16] = {2408};
        int nports = 1;
        const json_value *jports = json_obj_get(endpoint, "ports");
        if (jports && jports->type == JSON_ARR) {
            for (size_t i = 0; i < jports->count && nports < 16; i++) {
                const json_value *pv = json_arr_get(jports, i);
                if (!pv || pv->type != JSON_NUM) continue;
                int port = (int)pv->number;
                if (port <= 0 || port > 65535) continue;
                if (port == 2408 || endpoint_port_present(ports, nports, port)) continue;
                ports[nports++] = port;
            }
        }
        char epbuf[160];
        for (int pi = 0; pi < nports; pi++) {
            for (int bi = 0; bi < 3; bi++) {
                if (!bases[bi] || !*bases[bi]) continue;
                replace_endpoint_port(bases[bi], ports[pi], epbuf, sizeof(epbuf));
                add_endpoint(out, epbuf);
            }
        }
        for (int bi = 0; bi < 3; bi++) {
            if (bases[bi] && *bases[bi]) add_endpoint(out, bases[bi]);
        }
    }
    json_free(root);
    for (size_t i = 0; i < sizeof(fallback_endpoints) / sizeof(fallback_endpoints[0]); i++)
        add_endpoint(out, fallback_endpoints[i]);
    if (out->endpoint_count > 0)
        snprintf(out->endpoint, sizeof(out->endpoint), "%s", out->endpoints[0]);
    return 0;
}
