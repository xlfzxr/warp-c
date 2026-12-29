#include <stdio.h>
#include <string.h>

#include "../src/json.h"
#include "../src/shape.h"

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

static const char *official_order[] = {"edit",     "glob",   "grep",     "question",
                                       "read",     "shell",  "skill",    "subagent",
                                       "webfetch", "websearch", "write", "execute"};

static int tools_are_golden(const json_value *root) {
    const json_value *tools = json_obj_get(root, "tools");
    if (!tools || tools->type != JSON_ARR || tools->count != 12) return 0;
    for (size_t i = 0; i < 12; i++) {
        const json_value *t = json_arr_get(tools, i);
        const json_value *fn = t ? json_obj_get(t, "function") : NULL;
        const char *name = fn ? json_obj_str(fn, "name") : NULL;
        if (!name || strcmp(name, official_order[i]) != 0) return 0;
    }
    return 1;
}

static int history_has_tool_name(const json_value *root, const char *want) {
    const json_value *messages = json_obj_get(root, "messages");
    if (!messages || messages->type != JSON_ARR) return 0;
    for (size_t i = 0; i < messages->count; i++) {
        const json_value *msg = json_arr_get(messages, i);
        const json_value *calls = msg ? json_obj_get(msg, "tool_calls") : NULL;
        if (!calls || calls->type != JSON_ARR) continue;
        for (size_t j = 0; j < calls->count; j++) {
            const json_value *fn = json_obj_get(json_arr_get(calls, j), "function");
            const char *name = fn ? json_obj_str(fn, "name") : NULL;
            if (name && strcmp(name, want) == 0) return 1;
        }
    }
    return 0;
}

static int history_has_tool_msg(const json_value *root, const char *id) {
    const json_value *messages = json_obj_get(root, "messages");
    if (!messages || messages->type != JSON_ARR) return 0;
    for (size_t i = 0; i < messages->count; i++) {
        const json_value *msg = json_arr_get(messages, i);
        const char *role = msg ? json_obj_str(msg, "role") : NULL;
        const char *tid = msg ? json_obj_str(msg, "tool_call_id") : NULL;
        if (role && !strcmp(role, "tool") && tid && !strcmp(tid, id)) return 1;
    }
    return 0;
}

static int run_shape(const char *body, char **shaped, size_t *shaped_len,
                      shape_result **res, char *err, size_t errlen) {
    json_value *payload = json_parse(body, strlen(body));
    if (!payload) return -1;
    int rc = shape_chat_request(payload, "big-pickle", shaped, shaped_len, res, err, errlen);
    json_free(payload);
    return rc;
}

int main(void) {
    char err[256] = {0};
    char *shaped = NULL;
    size_t shaped_len = 0;
    shape_result *res = NULL;

    /* 1. omp-style tools: map onto official set, history translated, unknown dropped */
    const char *omp_body =
        "{\"model\":\"big-pickle\",\"messages\":["
        "{\"role\":\"user\",\"content\":\"hi\"},"
        "{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":["
        "{\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"ls\\\"}\"}},"
        "{\"id\":\"call_2\",\"type\":\"function\",\"function\":{\"name\":\"todo\",\"arguments\":\"{}\"}}]},"
        "{\"role\":\"tool\",\"tool_call_id\":\"call_1\",\"content\":\"ok\"},"
        "{\"role\":\"tool\",\"tool_call_id\":\"call_2\",\"content\":\"todo ok\"}"
        "],\"tools\":["
        "{\"type\":\"function\",\"function\":{\"name\":\"bash\",\"description\":\"run\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"read\",\"description\":\"read\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"web_search\",\"description\":\"search\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"web_fetch\",\"description\":\"fetch\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"task\",\"description\":\"task\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"ask\",\"description\":\"ask\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"todo\",\"description\":\"todo\",\"parameters\":{\"type\":\"object\"}}}"
        "]}";
    CHECK(run_shape(omp_body, &shaped, &shaped_len, &res, err, sizeof(err)) == 0,
          "shape/omp-request-ok");
    json_value *root = shaped ? json_parse(shaped, shaped_len) : NULL;
    CHECK(root != NULL, "shape/omp-json");
    if (root) {
        CHECK(tools_are_golden(root), "shape/omp-golden-12-tools");
        CHECK(shaped && strstr(shaped, "mcp_") == NULL, "shape/omp-no-mcp-tools");
        CHECK(history_has_tool_name(root, "shell"), "shape/omp-bash-to-shell");
        CHECK(!history_has_tool_name(root, "bash"), "shape/omp-no-bash-left");
        CHECK(history_has_tool_msg(root, "call_1"), "shape/omp-mapped-tool-msg-kept");
        CHECK(!history_has_tool_msg(root, "call_2"), "shape/omp-unmapped-tool-msg-dropped");
        CHECK(!history_has_tool_name(root, "todo"), "shape/omp-todo-call-dropped");
        json_free(root);
    }
    /* response rewrite maps official names back to client names */
    const char *sse =
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\","
        "\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"{}\"}}]},"
        "\"finish_reason\":null}]}\n\n"
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"c2\","
        "\"type\":\"function\",\"function\":{\"name\":\"websearch\",\"arguments\":\"{}\"}}]},"
        "\"finish_reason\":null}]}\n\n"
        "data: [DONE]\n";
    char *rw = NULL;
    size_t rw_len = 0;
    CHECK(shape_rewrite_sse(res, sse, strlen(sse), &rw, &rw_len, err, sizeof(err)) == 0,
          "rewrite/ok");
    CHECK(rw && strstr(rw, "\"name\":\"bash\"") != NULL &&
              strstr(rw, "\"name\":\"web_search\"") != NULL,
          "rewrite/official-to-client-names");
    free(rw);
    shape_result_free(res);
    free(shaped);
    shaped = NULL;
    res = NULL;

    /* 2. official-only declaration: verbatim tools, no history rewrite */
    const char *official_body =
        "{\"model\":\"big-pickle\",\"messages\":["
        "{\"role\":\"user\",\"content\":\"hi\"},"
        "{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":["
        "{\"id\":\"call_9\",\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"{}\"}}]},"
        "{\"role\":\"tool\",\"tool_call_id\":\"call_9\",\"content\":\"ok\"}],"
        "\"tools\":["
        "{\"type\":\"function\",\"function\":{\"name\":\"read\",\"description\":\"r\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"shell\",\"description\":\"s\",\"parameters\":{\"type\":\"object\"}}}]}";
    CHECK(run_shape(official_body, &shaped, &shaped_len, &res, err, sizeof(err)) == 0,
          "shape/official-request-ok");
    root = shaped ? json_parse(shaped, shaped_len) : NULL;
    CHECK(root && tools_are_golden(root), "shape/official-golden-12-tools");
    CHECK(root && history_has_tool_name(root, "shell"), "shape/official-history-unchanged");
    if (root) json_free(root);
    if (res) shape_result_free(res);
    free(shaped);
    shaped = NULL;
    res = NULL;

    /* 3. alias/case/underscore mapping */
    const char *alias_body =
        "{\"model\":\"big-pickle\",\"messages\":["
        "{\"role\":\"user\",\"content\":\"hi\"},"
        "{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":["
        "{\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"Bash\",\"arguments\":\"{}\"}},"
        "{\"id\":\"c2\",\"type\":\"function\",\"function\":{\"name\":\"Web_Search\",\"arguments\":\"{}\"}},"
        "{\"id\":\"c3\",\"type\":\"function\",\"function\":{\"name\":\"web-Fetch\",\"arguments\":\"{}\"}},"
        "{\"id\":\"c4\",\"type\":\"function\",\"function\":{\"name\":\"TASK\",\"arguments\":\"{}\"}},"
        "{\"id\":\"c5\",\"type\":\"function\",\"function\":{\"name\":\"Ask\",\"arguments\":\"{}\"}}]}],"
        "\"tools\":["
        "{\"type\":\"function\",\"function\":{\"name\":\"Bash\",\"description\":\"\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"Web_Search\",\"description\":\"\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"web-Fetch\",\"description\":\"\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"TASK\",\"description\":\"\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"Ask\",\"description\":\"\",\"parameters\":{\"type\":\"object\"}}}]}";
    CHECK(run_shape(alias_body, &shaped, &shaped_len, &res, err, sizeof(err)) == 0,
          "shape/alias-request-ok");
    root = shaped ? json_parse(shaped, shaped_len) : NULL;
    CHECK(root && tools_are_golden(root), "shape/alias-golden-12-tools");
    CHECK(root && history_has_tool_name(root, "shell"), "shape/alias-bash-to-shell");
    CHECK(root && history_has_tool_name(root, "websearch"), "shape/alias-websearch");
    CHECK(root && history_has_tool_name(root, "webfetch"), "shape/alias-webfetch");
    CHECK(root && history_has_tool_name(root, "subagent"), "shape/alias-subagent");
    CHECK(root && history_has_tool_name(root, "question"), "shape/alias-question");
    if (root) json_free(root);
    if (res) shape_result_free(res);
    free(shaped);
    shaped = NULL;
    res = NULL;

    /* 4. only unmappable tools: still golden tools, no crash, history dropped */
    const char *unmapped_body =
        "{\"model\":\"big-pickle\",\"messages\":["
        "{\"role\":\"user\",\"content\":\"hi\"},"
        "{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":["
        "{\"id\":\"u1\",\"type\":\"function\",\"function\":{\"name\":\"todo\",\"arguments\":\"{}\"}}]},"
        "{\"role\":\"tool\",\"tool_call_id\":\"u1\",\"content\":\"ok\"}],"
        "\"tools\":["
        "{\"type\":\"function\",\"function\":{\"name\":\"todo\",\"description\":\"\",\"parameters\":{\"type\":\"object\"}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"goal\",\"description\":\"\",\"parameters\":{\"type\":\"object\"}}}]}";
    CHECK(run_shape(unmapped_body, &shaped, &shaped_len, &res, err, sizeof(err)) == 0,
          "shape/unmapped-request-ok");
    root = shaped ? json_parse(shaped, shaped_len) : NULL;
    CHECK(root && tools_are_golden(root), "shape/unmapped-golden-12-tools");
    CHECK(root && !history_has_tool_name(root, "todo"), "shape/unmapped-history-dropped");
    if (root) json_free(root);
    if (res) shape_result_free(res);
    free(shaped);
    shaped = NULL;
    res = NULL;

    /* 5. no tools from client: golden 12 tools still emitted */
    const char *notools_body =
        "{\"model\":\"big-pickle\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}";
    CHECK(run_shape(notools_body, &shaped, &shaped_len, &res, err, sizeof(err)) == 0,
          "shape/no-tools-request-ok");
    root = shaped ? json_parse(shaped, shaped_len) : NULL;
    CHECK(root && tools_are_golden(root), "shape/no-tools-golden-12-tools");
    if (root) json_free(root);
    if (res) shape_result_free(res);
    free(shaped);

    if (failures == 0) {
        printf("SHAPE TOOLS TEST OK\n");
        return 0;
    }
    printf("SHAPE TOOLS TEST FAILED: %d\n", failures);
    return 1;
}
