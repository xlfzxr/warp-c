#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/api.h"
#include "../src/json.h"

static int failures = 0;

#define CHECK(cond, name)                                 \
    do {                                                   \
        if (cond) {                                       \
            printf("ok %s\n", name);                     \
        } else {                                           \
            printf("FAIL %s (line %d)\n", name, __LINE__); \
            failures++;                                   \
        }                                                  \
    } while (0)

static int g_calls = 0;
static char g_seen[16][64];
static char g_last_body[65536];
static const char *g_fail_models[8];
static int g_nfail = 0;
static int g_fail_all = 0;
static int g_force_status = 0;
static int g_transport_fail = 0;

static const char *SSE_OK =
    "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"},\"finish_reason\":\"stop\",\"index\":0}]}\n"
    "\n"
    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":1}}\n"
    "\n"
    "data: [DONE]\n";

static void mock_reset(void) {
    g_calls = 0;
    g_nfail = 0;
    g_fail_all = 0;
    g_force_status = 0;
    g_transport_fail = 0;
    memset(g_seen, 0, sizeof(g_seen));
    memset(g_last_body, 0, sizeof(g_last_body));
}

static int should_fail(const char *model) {
    if (g_fail_all) return 1;
    for (int i = 0; i < g_nfail; i++)
        if (strcmp(g_fail_models[i], model) == 0) return 1;
    return 0;
}

static int mock_upstream(warp_pool *pool, const char *body, size_t body_len,
                          int *out_status, char **out_body, size_t *out_len, char *err,
                          size_t errlen) {
    (void)pool;
    int call_index = g_calls++;
    if (g_transport_fail) {
        snprintf(err, errlen, "mock transport failure");
        return -1;
    }
    size_t blen = body_len < sizeof(g_last_body) - 1 ? body_len : sizeof(g_last_body) - 1;
    memcpy(g_last_body, body, blen);
    g_last_body[blen] = 0;

    char model[64] = {0};
    json_value *j = json_parse(body, body_len);
    const char *m = j ? json_obj_str(j, "model") : NULL;
    if (m) snprintf(model, sizeof(model), "%s", m);
    if (j) json_free(j);
    if (call_index < 16) snprintf(g_seen[call_index], 64, "%s", model);

    if (g_force_status) {
        *out_status = g_force_status;
        *out_body = strdup("{\"error\":\"forced\"}");
        *out_len = strlen(*out_body);
        return 0;
    }
    if (should_fail(model)) {
        *out_status = 429;
        const char *b =
            "{\"type\":\"error\",\"error\":{\"type\":\"FreeUsageLimitError\","
            "\"message\":\"Free usage limit reached\"}}";
        *out_body = strdup(b);
        *out_len = strlen(*out_body);
        return 0;
    }
    *out_status = 200;
    *out_body = strdup(SSE_OK);
    *out_len = strlen(*out_body);
    return 0;
}

static const char *REQ_BIG =
    "{\"model\":\"big-pickle\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],"
    "\"max_tokens\":8,\"stream\":false}";
static const char *REQ_MUSE =
    "{\"model\":\"muse-ember-1.1-free\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],"
    "\"max_tokens\":8,\"stream\":false}";
static const char *REQ_CUSTOM =
    "{\"model\":\"custom-model\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],"
    "\"max_tokens\":8,\"stream\":false}";

int main(void) {
    char err[256] = {0};
    int status = 0;
    char *up_body = NULL;
    size_t up_len = 0;
    shape_result *result = NULL;

    /* 1. happy path: requested model answers 200, no failover */
    mock_reset();
    int rc = warp_api_call_with_failover(NULL, mock_upstream, REQ_BIG, strlen(REQ_BIG),
                                         "big-pickle", 1, &status, &up_body, &up_len,
                                         &result, err, sizeof(err));
    CHECK(rc == 0 && status == 200 && g_calls == 1 && result != NULL,
          "happy/200-no-failover");
    CHECK(strcmp(g_seen[0], "big-pickle") == 0, "happy/requested-model-used");
    CHECK(strstr(g_last_body, "\"max_completion_tokens\":32000") != NULL &&
              strstr(g_last_body, "\"stream\":true") != NULL,
          "happy/shaped-body");
    if (up_body) free(up_body);
    if (result) shape_result_free(result);

    /* 2. 429 on requested model -> failover to next /v1/models entry */
    mock_reset();
    g_fail_models[g_nfail++] = "muse-ember-1.1-free";
    err[0] = 0;
    rc = warp_api_call_with_failover(NULL, mock_upstream, REQ_MUSE, strlen(REQ_MUSE),
                                     "muse-ember-1.1-free", 1, &status, &up_body, &up_len,
                                     &result, err, sizeof(err));
    CHECK(rc == 0 && status == 200 && g_calls == 2 && result != NULL,
          "failover/429-to-200");
    CHECK(strcmp(g_seen[0], "muse-ember-1.1-free") == 0 &&
              strcmp(g_seen[1], "flint-v1.1-free") == 0,
          "failover/next-model-order");
    CHECK(strstr(g_last_body, "\"model\":\"flint-v1.1-free\"") != NULL,
          "failover/shaped-body-uses-fallback-model");
    if (up_body) free(up_body);
    if (result) shape_result_free(result);

    /* 3. allow_failover=0 -> 429 returned after first model only */
    mock_reset();
    g_fail_models[g_nfail++] = "muse-ember-1.1-free";
    err[0] = 0;
    up_body = NULL;
    result = NULL;
    rc = warp_api_call_with_failover(NULL, mock_upstream, REQ_MUSE, strlen(REQ_MUSE),
                                     "muse-ember-1.1-free", 0, &status, &up_body, &up_len,
                                     &result, err, sizeof(err));
    CHECK(rc == 0 && status == 429 && g_calls == 1 && result == NULL && up_body == NULL,
          "no-failover/returns-429");
    CHECK(strstr(err, "upstream status 429") != NULL, "no-failover/error-message");

    /* 4. every model 429 -> tries all 8, returns 429 */
    mock_reset();
    g_fail_all = 1;
    err[0] = 0;
    up_body = NULL;
    result = NULL;
    rc = warp_api_call_with_failover(NULL, mock_upstream, REQ_MUSE, strlen(REQ_MUSE),
                                     "muse-ember-1.1-free", 1, &status, &up_body, &up_len,
                                     &result, err, sizeof(err));
    CHECK(rc == 0 && status == 429 && g_calls == 8 && result == NULL,
          "all-fail/tries-all-8");
    CHECK(strstr(err, "upstream status 429") != NULL, "all-fail/error-message");

    /* 5. non-failover status (400) stops after the first model */
    mock_reset();
    g_force_status = 400;
    err[0] = 0;
    up_body = NULL;
    result = NULL;
    rc = warp_api_call_with_failover(NULL, mock_upstream, REQ_BIG, strlen(REQ_BIG),
                                     "big-pickle", 1, &status, &up_body, &up_len, &result,
                                     err, sizeof(err));
    CHECK(rc == 0 && status == 400 && g_calls == 1 && result == NULL,
          "non-failover-status/400");
    CHECK(strstr(err, "upstream status 400") != NULL, "non-failover-status/error-message");

    /* 6. transport failure -> -2, no failover */
    mock_reset();
    g_transport_fail = 1;
    err[0] = 0;
    up_body = NULL;
    result = NULL;
    rc = warp_api_call_with_failover(NULL, mock_upstream, REQ_BIG, strlen(REQ_BIG),
                                     "big-pickle", 1, &status, &up_body, &up_len, &result,
                                     err, sizeof(err));
    CHECK(rc == -2 && g_calls == 1 && result == NULL &&
              strstr(err, "mock transport failure") != NULL,
          "transport-failure/rc-2");

    /* 7. invalid request body -> -1 */
    mock_reset();
    err[0] = 0;
    const char *bad = "{";
    rc = warp_api_call_with_failover(NULL, mock_upstream, bad, strlen(bad), "big-pickle",
                                     1, &status, &up_body, &up_len, &result, err,
                                     sizeof(err));
    CHECK(rc == -1 && g_calls == 0 && strstr(err, "JSON object") != NULL,
          "invalid-body/rc-minus-1");

    /* 8. requested model not in /v1/models -> falls back to the first listed model */
    mock_reset();
    g_fail_models[g_nfail++] = "custom-model";
    err[0] = 0;
    up_body = NULL;
    result = NULL;
    rc = warp_api_call_with_failover(NULL, mock_upstream, REQ_CUSTOM, strlen(REQ_CUSTOM),
                                     "custom-model", 1, &status, &up_body, &up_len,
                                     &result, err, sizeof(err));
    CHECK(rc == 0 && status == 200 && g_calls == 2 && result != NULL &&
              strcmp(g_seen[0], "custom-model") == 0 &&
              strcmp(g_seen[1], "muse-ember-1.1-free") == 0,
          "unknown-requested-model/fallback-first-listed");
    if (up_body) free(up_body);
    if (result) shape_result_free(result);

    /* 9. json_obj_set_str: replace existing and add new key */
    json_value *jo = json_parse("{\"a\":\"x\"}", 9);
    CHECK(jo && json_obj_set_str(jo, "a", "y") == 0 &&
              json_obj_set_str(jo, "b", "z") == 0 &&
              !strcmp(json_obj_str(jo, "a"), "y") && !strcmp(json_obj_str(jo, "b"), "z") &&
              jo->count == 2,
          "json/obj_set_str-replace-and-add");
    if (jo) json_free(jo);
    json_value *jo2 = json_parse("{\"a\":\"x\"}", 9);
    CHECK(json_obj_set_str(jo2, "a", "y") == 0 && jo2->count == 1,
          "json/obj_set_str-no-dup-key");
    if (jo2) json_free(jo2);
    CHECK(json_obj_set_str(NULL, "a", "b") == -1, "json/obj_set_str-null");

    /* 10. session-class rejection: FreeUsageLimitError must keep the stable
     * session (no fresh session minting on 429 quota answers). */
    const char *fl =
        "{\"type\":\"error\",\"error\":{\"type\":\"FreeUsageLimitError\",\"message\":\"Free usage limit reached\"}}";
    const char *over = "{\"error\":{\"message\":\"server overloaded, try later\"}}";
    const char *other429 = "{\"error\":{\"message\":\"rate limit exceeded\"}}";
    const char *ft = "{\"type\":\"error\",\"error\":{\"type\":\"FreeTierError\"}}";
    CHECK(warp_api_session_class_rejection(429, fl, strlen(fl)) == 0,
          "session/429-free-limit-keeps-session");
    CHECK(warp_api_session_class_rejection(429, over, strlen(over)) == 0,
          "session/429-overloaded-keeps-session");
    CHECK(warp_api_session_class_rejection(429, other429, strlen(other429)) == 1,
          "session/429-other-is-session-reject");
    CHECK(warp_api_session_class_rejection(429, "", 0) == 1, "session/429-empty-body-reject");
    CHECK(warp_api_session_class_rejection(403, ft, strlen(ft)) == 1,
          "session/403-is-session-reject");
    CHECK(warp_api_session_class_rejection(500, "err", 3) == 0, "session/500-keeps-session");
    CHECK(warp_api_session_class_rejection(401, "err", 3) == 0, "session/401-keeps-session");
    CHECK(warp_api_session_class_rejection(200, "", 0) == 0, "session/200-keeps-session");

    if (failures == 0) {
        printf("FAILOVER TEST OK\n");
        return 0;
    }
    printf("FAILOVER TEST FAILED: %d\n", failures);
    return 1;
}
