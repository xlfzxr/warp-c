#include <stdio.h>
#include <string.h>

#include "../src/anthropic.h"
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

static const char *SSE_TEXT =
    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Think\",\"role\":\"assistant\"},\"finish_reason\":null,\"index\":0}]}\n"
    "\n"
    "data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"},\"finish_reason\":null,\"index\":0}]}\n"
    "\n"
    "data: {\"choices\":[{\"delta\":{\"content\":\"world\"},\"finish_reason\":\"stop\",\"index\":0}]}\n"
    "\n"
    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":5,"
    "\"prompt_tokens_details\":{\"cached_tokens\":20}}}\n"
    "\n"
    "data: [DONE]\n";

static const char *SSE_TOOL =
    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\","
    "\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\"}}]},"
    "\"finish_reason\":null,\"index\":0}]}\n"
    "\n"
    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,"
    "\"function\":{\"arguments\":\"\\\"/etc/hosts\\\"}\"}}]},"
    "\"finish_reason\":\"tool_calls\",\"index\":0}]}\n"
    "\n"
    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":7}}\n"
    "\n"
    "data: [DONE]\n";

static const char *SSE_EMPTY_TEXT =
    "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"},\"finish_reason\":\"stop\",\"index\":0}]}\n"
    "\n"
    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":0}}\n"
    "\n"
    "data: [DONE]\n";

int main(void) {
    char err[256] = {0};
    char *out = NULL;
    size_t out_len = 0;

    /* 1. simple Anthropic request -> OpenAI chat */
    const char *req1 =
        "{\"model\":\"flint-v1.1-free\",\"max_tokens\":100,"
        "\"system\":\"You are helpful.\","
        "\"messages\":[{\"role\":\"user\",\"content\":\"Hello\"}]}";
    CHECK(anthropic_to_chat_request(req1, strlen(req1), &out, &out_len, err, sizeof(err)) == 0,
          "request/simple-ok");
    json_value *j1 = out ? json_parse(out, out_len) : NULL;
    CHECK(j1 != NULL, "request/simple-json");
    if (j1) {
        const json_value *msgs = json_obj_get(j1, "messages");
        const json_value *m0 = json_arr_get(msgs, 0);
        const json_value *m1 = json_arr_get(msgs, 1);
        CHECK(!strcmp(json_obj_str(j1, "model"), "flint-v1.1-free"), "request/model");
        CHECK(msgs && json_obj_get(msgs, "x") == NULL && msgs->type == JSON_ARR && msgs->count == 2,
              "request/two-messages");
        CHECK(m0 && !strcmp(json_obj_str(m0, "role"), "system") &&
                  !strcmp(json_obj_str(m0, "content"), "You are helpful."),
              "request/system-message");
        CHECK(m1 && !strcmp(json_obj_str(m1, "role"), "user") &&
                  !strcmp(json_obj_str(m1, "content"), "Hello"),
              "request/user-message");
        CHECK(json_obj_int(j1, "max_tokens", -1) == 100, "request/max-tokens");
        CHECK(json_obj_bool(j1, "stream", -1) == 0, "request/stream-default-false");
        CHECK(json_obj_get(j1, "tools") == NULL, "request/no-tools-key");
        json_free(j1);
    }
    free(out);
    out = NULL;

    /* 2. system array, content blocks (tool_use + tool_result), tools, params */
    const char *req2 =
        "{\"model\":\"m\",\"max_tokens\":50,"
        "\"system\":[{\"type\":\"text\",\"text\":\"A\"},{\"type\":\"text\",\"text\":\"B\"}],"
        "\"messages\":["
        "{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]},"
        "{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"let me read\"},"
        "{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read\",\"input\":{\"path\":\"/x\"}}]},"
        "{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"toolu_1\","
        "\"content\":\"file data\"},{\"type\":\"text\",\"text\":\"thanks\"}]}],"
        "\"tools\":[{\"name\":\"read\",\"description\":\"read a file\","
        "\"input_schema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}}],"
        "\"stream\":true,\"temperature\":0.5,\"stop_sequences\":[\"END\"]}";
    CHECK(anthropic_to_chat_request(req2, strlen(req2), &out, &out_len, err, sizeof(err)) == 0,
          "request/blocks-ok");
    json_value *j2 = out ? json_parse(out, out_len) : NULL;
    CHECK(j2 != NULL, "request/blocks-json");
    if (j2) {
        const json_value *msgs = json_obj_get(j2, "messages");
        CHECK(msgs && msgs->count == 5, "request/blocks-5-messages");
        const json_value *ms0 = json_arr_get(msgs, 0);
        CHECK(!strcmp(json_obj_str(ms0, "content"), "A\nB"), "request/system-array-join");
        const json_value *ms2 = json_arr_get(msgs, 2);
        const json_value *tcs = json_obj_get(ms2, "tool_calls");
        const json_value *tc0 = json_arr_get(tcs, 0);
        const json_value *fn0 = tc0 ? json_obj_get(tc0, "function") : NULL;
        CHECK(!strcmp(json_obj_str(ms2, "role"), "assistant") &&
                  !strcmp(json_obj_str(ms2, "content"), "let me read"),
              "request/assistant-text");
        CHECK(tcs && tcs->type == JSON_ARR && tcs->count == 1 &&
                  !strcmp(json_obj_str(tc0, "id"), "toolu_1") &&
                  !strcmp(json_obj_str(tc0, "type"), "function") &&
                  fn0 && !strcmp(json_obj_str(fn0, "name"), "read") &&
                  !strcmp(json_obj_str(fn0, "arguments"), "{\"path\":\"/x\"}"),
              "request/tool-use-block");
        const json_value *ms3 = json_arr_get(msgs, 3);
        const json_value *ms4 = json_arr_get(msgs, 4);
        CHECK(!strcmp(json_obj_str(ms3, "role"), "tool") &&
                  !strcmp(json_obj_str(ms3, "tool_call_id"), "toolu_1") &&
                  !strcmp(json_obj_str(ms3, "content"), "file data"),
              "request/tool-result-block");
        CHECK(!strcmp(json_obj_str(ms4, "role"), "user") &&
                  !strcmp(json_obj_str(ms4, "content"), "thanks"),
              "request/text-after-tool-result");
        const json_value *tools = json_obj_get(j2, "tools");
        const json_value *tool0 = json_arr_get(tools, 0);
        const json_value *tfn = tool0 ? json_obj_get(tool0, "function") : NULL;
        const json_value *params = tfn ? json_obj_get(tfn, "parameters") : NULL;
        const json_value *props = params ? json_obj_get(params, "properties") : NULL;
        const json_value *path = props ? json_obj_get(props, "path") : NULL;
        CHECK(tools && tools->count == 1 && tool0 &&
                  !strcmp(json_obj_str(tool0, "type"), "function") && tfn &&
                  !strcmp(json_obj_str(tfn, "name"), "read") &&
                  !strcmp(json_obj_str(tfn, "description"), "read a file") && path &&
                  !strcmp(json_obj_str(path, "type"), "string"),
              "request/tools-schema");
        CHECK(json_obj_bool(j2, "stream", -1) == 1, "request/stream-true");
        json_free(j2);
    }
    free(out);
    out = NULL;

    /* 3. validation errors */
    const char *bad_json = "{";
    CHECK(anthropic_to_chat_request(bad_json, strlen(bad_json), &out, &out_len, err,
                                     sizeof(err)) == -1 &&
              strstr(err, "JSON object") != NULL,
          "request/invalid-json");
    const char *no_model = "{\"messages\":[{\"role\":\"user\",\"content\":\"x\"}]}";
    err[0] = 0;
    CHECK(anthropic_to_chat_request(no_model, strlen(no_model), &out, &out_len, err,
                                     sizeof(err)) == -1 &&
              strstr(err, "model is required") != NULL,
          "request/missing-model");
    const char *no_msgs = "{\"model\":\"m\"}";
    err[0] = 0;
    CHECK(anthropic_to_chat_request(no_msgs, strlen(no_msgs), &out, &out_len, err,
                                     sizeof(err)) == -1 &&
              strstr(err, "messages") != NULL,
          "request/missing-messages");
    const char *empty_msgs = "{\"model\":\"m\",\"messages\":[]}";
    err[0] = 0;
    CHECK(anthropic_to_chat_request(empty_msgs, strlen(empty_msgs), &out, &out_len, err,
                                     sizeof(err)) == -1 &&
              strstr(err, "non-empty") != NULL,
          "request/empty-messages");
    const char *bad_msgs = "{\"model\":\"m\",\"messages\":\"nope\"}";
    err[0] = 0;
    CHECK(anthropic_to_chat_request(bad_msgs, strlen(bad_msgs), &out, &out_len, err,
                                     sizeof(err)) == -1,
          "request/messages-not-array");

    /* 4. SSE text -> Anthropic JSON message */
    err[0] = 0;
    CHECK(anthropic_message_from_openai(SSE_TEXT, strlen(SSE_TEXT), "flint-v1.1-free", &out,
                                        &out_len, err, sizeof(err)) == 0,
          "response/message-ok");
    json_value *r1 = out ? json_parse(out, out_len) : NULL;
    CHECK(r1 != NULL, "response/message-json");
    if (r1) {
        const json_value *content = json_obj_get(r1, "content");
        const json_value *c0 = json_arr_get(content, 0);
        const json_value *usage = json_obj_get(r1, "usage");
        const char *id = json_obj_str(r1, "id");
        CHECK(!strcmp(json_obj_str(r1, "type"), "message") &&
                  !strcmp(json_obj_str(r1, "role"), "assistant") &&
                  !strcmp(json_obj_str(r1, "model"), "flint-v1.1-free"),
              "response/message-fields");
        CHECK(id && strncmp(id, "msg_", 4) == 0, "response/message-id-prefix");
        CHECK(content && content->count == 1 && c0 &&
                  !strcmp(json_obj_str(c0, "type"), "text") &&
                  !strcmp(json_obj_str(c0, "text"), "Hello world"),
              "response/message-text");
        CHECK(!strcmp(json_obj_str(r1, "stop_reason"), "end_turn"), "response/stop-reason-end-turn");
        CHECK(usage && json_obj_int(usage, "input_tokens", -1) == 80 &&
                  json_obj_int(usage, "output_tokens", -1) == 5 &&
                  json_obj_int(usage, "cache_read_input_tokens", -1) == 20,
              "response/usage");
        json_free(r1);
    }
    free(out);
    out = NULL;

    /* 5. SSE text -> Anthropic SSE stream */
    err[0] = 0;
    CHECK(anthropic_sse_from_openai(SSE_TEXT, strlen(SSE_TEXT), "flint-v1.1-free", &out,
                                    &out_len, err, sizeof(err)) == 0,
          "sse/stream-ok");
    if (out) {
        CHECK(strstr(out, "event: message_start") != NULL, "sse/message-start");
        CHECK(strstr(out, "event: content_block_start") != NULL, "sse/content-block-start");
        CHECK(strstr(out, "event: content_block_delta") != NULL, "sse/content-block-delta");
        CHECK(strstr(out, "\"text\":\"Hello world\"") != NULL, "sse/text-delta");
        CHECK(strstr(out, "event: content_block_stop") != NULL, "sse/content-block-stop");
        CHECK(strstr(out, "event: message_delta") != NULL, "sse/message-delta");
        CHECK(strstr(out, "event: message_stop") != NULL, "sse/message-stop");
        CHECK(strstr(out, "\"stop_reason\":\"end_turn\"") != NULL, "sse/stop-reason");
        CHECK(strstr(out, "\"output_tokens\":5") != NULL, "sse/output-tokens");
        int events = 0;
        const char *p = out;
        while ((p = strstr(p, "event: ")) != NULL) {
            events++;
            p += 7;
        }
        CHECK(events == 6, "sse/six-events");
    }
    free(out);
    out = NULL;

    /* 6. tool calls from SSE -> Anthropic JSON + SSE */
    err[0] = 0;
    CHECK(anthropic_message_from_openai(SSE_TOOL, strlen(SSE_TOOL), "m", &out, &out_len,
                                        err, sizeof(err)) == 0,
          "tool/message-ok");
    json_value *r2 = out ? json_parse(out, out_len) : NULL;
    if (r2) {
        const json_value *content = json_obj_get(r2, "content");
        const json_value *c0 = json_arr_get(content, 0);
        const json_value *input = c0 ? json_obj_get(c0, "input") : NULL;
        CHECK(content && content->count == 1 && c0 &&
                  !strcmp(json_obj_str(c0, "type"), "tool_use") &&
                  !strcmp(json_obj_str(c0, "id"), "call_1") &&
                  !strcmp(json_obj_str(c0, "name"), "read") && input &&
                  !strcmp(json_obj_str(input, "path"), "/etc/hosts"),
              "tool/message-tool-use");
        CHECK(!strcmp(json_obj_str(r2, "stop_reason"), "tool_use"),
              "tool/message-stop-reason");
        json_free(r2);
    }
    free(out);
    out = NULL;

    err[0] = 0;
    CHECK(anthropic_sse_from_openai(SSE_TOOL, strlen(SSE_TOOL), "m", &out, &out_len, err,
                                    sizeof(err)) == 0,
          "tool/sse-ok");
    if (out) {
        CHECK(strstr(out, "\"type\":\"tool_use\"") != NULL, "tool/sse-block-start");
        CHECK(strstr(out, "\"type\":\"input_json_delta\"") != NULL, "tool/sse-input-delta");
        CHECK(strstr(out, "\"stop_reason\":\"tool_use\"") != NULL, "tool/sse-stop-reason");
    }
    free(out);
    out = NULL;

    /* 7. empty text + no tools still yields a text block */
    err[0] = 0;
    CHECK(anthropic_message_from_openai(SSE_EMPTY_TEXT, strlen(SSE_EMPTY_TEXT), "m", &out,
                                        &out_len, err, sizeof(err)) == 0,
          "response/empty-text-ok");
    json_value *r3 = out ? json_parse(out, out_len) : NULL;
    if (r3) {
        const json_value *c0 = json_arr_get(json_obj_get(r3, "content"), 0);
        CHECK(c0 && !strcmp(json_obj_str(c0, "type"), "text") &&
                  !strcmp(json_obj_str(c0, "text"), ""),
              "response/empty-text-block");
        json_free(r3);
    }
    free(out);
    out = NULL;

    /* 8. plain JSON upstream body + length stop reason */
    const char *json_body =
        "{\"id\":\"x\",\"choices\":[{\"message\":{\"role\":\"assistant\","
        "\"content\":\"JSON reply\"},\"finish_reason\":\"length\"}],"
        "\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}";
    err[0] = 0;
    CHECK(anthropic_message_from_openai(json_body, strlen(json_body), "m", &out, &out_len,
                                        err, sizeof(err)) == 0,
          "response/json-body-ok");
    json_value *r4 = out ? json_parse(out, out_len) : NULL;
    if (r4) {
        const json_value *c0 = json_arr_get(json_obj_get(r4, "content"), 0);
        CHECK(c0 && !strcmp(json_obj_str(c0, "text"), "JSON reply"), "response/json-body-text");
        CHECK(!strcmp(json_obj_str(r4, "stop_reason"), "max_tokens"), "response/length-stop");
        json_free(r4);
    }
    free(out);
    out = NULL;

    /* 9. response error cases */
    err[0] = 0;
    CHECK(anthropic_message_from_openai("", 0, "m", &out, &out_len, err, sizeof(err)) == -1 &&
              strstr(err, "empty upstream response") != NULL,
          "response/empty-body");
    const char *no_data = "event: ping\n\n";
    err[0] = 0;
    CHECK(anthropic_message_from_openai(no_data, strlen(no_data), "m", &out, &out_len, err,
                                        sizeof(err)) == -1 &&
              strstr(err, "no data chunks") != NULL,
          "response/sse-no-chunks");
    const char *bad_up = "{not json";
    err[0] = 0;
    CHECK(anthropic_message_from_openai(bad_up, strlen(bad_up), "m", &out, &out_len, err,
                                        sizeof(err)) == -1 &&
              strstr(err, "invalid upstream JSON") != NULL,
          "response/invalid-json");

    /* 10. error type mapping */
    CHECK(!strcmp(anthropic_error_type(400), "invalid_request_error"), "error-type/400");
    CHECK(!strcmp(anthropic_error_type(401), "authentication_error"), "error-type/401");
    CHECK(!strcmp(anthropic_error_type(403), "permission_error"), "error-type/403");
    CHECK(!strcmp(anthropic_error_type(404), "not_found_error"), "error-type/404");
    CHECK(!strcmp(anthropic_error_type(413), "request_too_large"), "error-type/413");
    CHECK(!strcmp(anthropic_error_type(429), "rate_limit_error"), "error-type/429");
    CHECK(!strcmp(anthropic_error_type(529), "overloaded_error"), "error-type/529");
    CHECK(!strcmp(anthropic_error_type(500), "api_error"), "error-type/500");
    CHECK(!strcmp(anthropic_error_type(502), "api_error"), "error-type/502");

    if (failures == 0) {
        printf("ANTHROPIC TEST OK\n");
        return 0;
    }
    printf("ANTHROPIC TEST FAILED: %d\n", failures);
    return 1;
}
