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

static char *sse_tool_args_for(const char *sse, const char *want_name) {
    const char *p = sse;
    while ((p = strstr(p, "data: ")) != NULL) {
        const char *line_end = strchr(p, '\n');
        size_t n = line_end ? (size_t)(line_end - (p + 6)) : strlen(p + 6);
        json_value *j = json_parse(p + 6, n);
        p = line_end ? line_end + 1 : p + strlen(p);
        if (!j) continue;
        const json_value *choices = json_obj_get(j, "choices");
        const json_value *ch = json_arr_get(choices, 0);
        const json_value *delta = ch ? json_obj_get(ch, "delta") : NULL;
        const json_value *tcs = delta ? json_obj_get(delta, "tool_calls") : NULL;
        const json_value *tc = json_arr_get(tcs, 0);
        const json_value *fn = tc ? json_obj_get(tc, "function") : NULL;
        const char *name = fn ? json_obj_str(fn, "name") : NULL;
        const char *args = fn ? json_obj_str(fn, "arguments") : NULL;
        if (name && args && strcmp(name, want_name) == 0) {
            char *copy = strdup(args);
            json_free(j);
            return copy;
        }
        json_free(j);
    }
    return NULL;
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

    /* 6. omp-style client schema: translate edit args to @@ script and
     * subagent args to batch task in SSE, plus JSON response path */
    const char *omp_schema_body =
        "{\"model\":\"big-pickle\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"tools\":["
        "{\"type\":\"function\",\"function\":{\"name\":\"edit\",\"description\":\"Edit\",\"parameters\":{\"type\":\"object\",\"properties\":{\"input\":{\"type\":\"string\"}},\"required\":[\"input\"]}}},"
        "{\"type\":\"function\",\"function\":{\"name\":\"task\",\"description\":\"Task\",\"parameters\":{\"type\":\"object\",\"properties\":{\"context\":{\"type\":\"string\"},\"tasks\":{\"type\":\"array\"}},\"required\":[\"context\",\"tasks\"]}}}]}";
    CHECK(run_shape(omp_schema_body, &shaped, &shaped_len, &res, err, sizeof(err)) == 0,
          "translate/request-ok");

    {
        const char *sse_edit =
            "data: {\"id\":\"cmpl_1\",\"model\":\"big-pickle\",\"object\":\"chat.completion.chunk\",\"created\":123,\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"/tmp/x.txt\\\",\\\"oldString\\\":\\\"hello\\\"\"}}]},\"finish_reason\":null}]}\n"
            "\n"
            "data: {\"id\":\"cmpl_1\",\"model\":\"big-pickle\",\"object\":\"chat.completion.chunk\",\"created\":123,\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\",\\\"newString\\\":\\\"world\\\",\\\"replaceAll\\\":false}\"}}]},\"finish_reason\":null}]}\n"
            "\n"
            "data: {\"id\":\"cmpl_1\",\"model\":\"big-pickle\",\"object\":\"chat.completion.chunk\",\"created\":123,\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n"
            "\n"
            "data: [DONE]\n";
        char *rw = NULL;
        size_t rw_len = 0;
        CHECK(shape_rewrite_sse(res, sse_edit, strlen(sse_edit), &rw, &rw_len, err,
                                 sizeof(err)) == 0,
              "translate/edit-sse-ok");
        char *args = rw ? sse_tool_args_for(rw, "edit") : NULL;
        json_value *aj = args ? json_parse(args, strlen(args)) : NULL;
        const char *script = aj ? json_obj_str(aj, "input") : NULL;
        CHECK(script &&
                  strstr(script,
                         "@@:open /tmp/x.txt\n@@:find\nhello\n@@:rep\nworld") != NULL,
              "translate/edit-script");
        if (aj) json_free(aj);
        free(args);
        free(rw);

        const char *sse_task =
            "data: {\"id\":\"cmpl_2\",\"model\":\"big-pickle\",\"object\":\"chat.completion.chunk\",\"created\":124,\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_2\",\"type\":\"function\",\"function\":{\"name\":\"subagent\",\"arguments\":\"{\\\"agent\\\":\\\"explore\\\",\\\"description\\\":\\\"desc\\\",\\\"prompt\\\":\\\"do it\\\"}\"}}]},\"finish_reason\":null}]}\n"
            "\n"
            "data: {\"id\":\"cmpl_2\",\"model\":\"big-pickle\",\"object\":\"chat.completion.chunk\",\"created\":124,\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n"
            "\n"
            "data: [DONE]\n";
        rw = NULL;
        rw_len = 0;
        CHECK(shape_rewrite_sse(res, sse_task, strlen(sse_task), &rw, &rw_len, err,
                                 sizeof(err)) == 0,
              "translate/task-sse-ok");
        args = rw ? sse_tool_args_for(rw, "task") : NULL;
        json_value *tj = args ? json_parse(args, strlen(args)) : NULL;
        const json_value *tasks = tj ? json_obj_get(tj, "tasks") : NULL;
        const json_value *t0 = json_arr_get(tasks, 0);
        CHECK(tj && !strcmp(json_obj_str(tj, "context"), "desc") && tasks &&
                  tasks->count == 1 && t0 &&
                  !strcmp(json_obj_str(t0, "task"), "do it") &&
                  !strcmp(json_obj_str(t0, "solutionSpace"), "Open-ended") &&
                  json_obj_get(t0, "agent") == NULL,
              "translate/task-batch-args");
        if (tj) json_free(tj);
        free(args);
        free(rw);

        /* JSON (non-SSE) response path: replaceAll -> @@:repn and header
         * escaping in body rows */
        const char *json_resp =
            "{\"id\":\"cmpl_3\",\"model\":\"big-pickle\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{\"id\":\"call_3\",\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"/tmp/x.txt\\\",\\\"oldString\\\":\\\"line1\\\\n@@:open decoy\\\\nline3\\\",\\\"newString\\\":\\\"new1\\\\n@@:find\\\\nnew3\\\",\\\"replaceAll\\\":true}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}";
        char *rwj = NULL;
        size_t rwj_len = 0;
        CHECK(shape_rewrite_json(res, json_resp, strlen(json_resp), &rwj, &rwj_len, err,
                                  sizeof(err)) == 0,
              "translate/json-ok");
        json_value *rj = rwj ? json_parse(rwj, rwj_len) : NULL;
        const json_value *rch = rj ? json_arr_get(json_obj_get(rj, "choices"), 0) : NULL;
        const json_value *rmsg = rch ? json_obj_get(rch, "message") : NULL;
        const json_value *rcalls = rmsg ? json_obj_get(rmsg, "tool_calls") : NULL;
        const json_value *rc0 = json_arr_get(rcalls, 0);
        const json_value *rfn = rc0 ? json_obj_get(rc0, "function") : NULL;
        const char *rargs = rfn ? json_obj_str(rfn, "arguments") : NULL;
        json_value *raj = rargs ? json_parse(rargs, strlen(rargs)) : NULL;
        const char *rscript = raj ? json_obj_str(raj, "input") : NULL;
        const char *expect =
            "@@:open /tmp/x.txt\n@@:find\nline1\n\\@@:open decoy\nline3\n"
            "@@:repn\nnew1\n\\@@:find\nnew3\n";
        CHECK(rscript && strcmp(rscript, expect) == 0, "translate/json-edit-script");
        if (raj) json_free(raj);
        if (rj) json_free(rj);
        free(rwj);
    }
    if (res) shape_result_free(res);
    free(shaped);
    shaped = NULL;
    res = NULL;

    /* 7. official edit schema (path/oldString/newString): no translation */
    const char *off_edit_body =
        "{\"model\":\"big-pickle\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"tools\":["
        "{\"type\":\"function\",\"function\":{\"name\":\"edit\",\"description\":\"Edit\",\"parameters\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"oldString\":{\"type\":\"string\"},\"newString\":{\"type\":\"string\"}}}}}]}";
    CHECK(run_shape(off_edit_body, &shaped, &shaped_len, &res, err, sizeof(err)) == 0,
          "no-translate/request-ok");
    const char *json_off =
        "{\"id\":\"cmpl_4\",\"model\":\"big-pickle\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{\"id\":\"call_4\",\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"/a\\\",\\\"oldString\\\":\\\"x\\\",\\\"newString\\\":\\\"y\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}";
    char *rwo = NULL;
    size_t rwo_len = 0;
    CHECK(shape_rewrite_json(res, json_off, strlen(json_off), &rwo, &rwo_len, err,
                              sizeof(err)) == 0,
          "no-translate/json-ok");
    json_value *roj = rwo ? json_parse(rwo, rwo_len) : NULL;
    const json_value *och = roj ? json_arr_get(json_obj_get(roj, "choices"), 0) : NULL;
    const json_value *omsg = och ? json_obj_get(och, "message") : NULL;
    const json_value *ocalls = omsg ? json_obj_get(omsg, "tool_calls") : NULL;
    const json_value *oc0 = json_arr_get(ocalls, 0);
    const json_value *ofn = oc0 ? json_obj_get(oc0, "function") : NULL;
    const char *oargs = ofn ? json_obj_str(ofn, "arguments") : NULL;
    CHECK(oargs && strstr(oargs, "\"input\"") == NULL &&
              strstr(oargs, "\"oldString\":\"x\"") != NULL,
          "no-translate/official-args-unchanged");
    if (roj) json_free(roj);
    free(rwo);
    if (res) shape_result_free(res);
    free(shaped);

    if (failures == 0) {
        printf("SHAPE TOOLS TEST OK\n");
        return 0;
    }
    printf("SHAPE TOOLS TEST FAILED: %d\n", failures);
    return 1;
}
