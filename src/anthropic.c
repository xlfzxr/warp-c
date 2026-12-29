/* Anthropic Messages API compatibility for warp-c's OpenAI gateway.
 *
 * Ported from the request/response translation approach used by
 * bigdata2211it-web/opencode-free-proxy (server.mjs: anthropicToOpenAI,
 * openAIToAnthropic, pipeZenAsAnthropic) and the stop_reason/error mapping in
 * jasonxu114514/opencode2api (internal/protocol/response.go).
 */
#include "anthropic.h"
#include "json.h"
#include "util.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- small string builder ---------------- */

typedef struct {
    char *data;
    size_t len, cap;
    int oom;
} asb;

static void asb_reserve(asb *b, size_t extra) {
    if (b->oom) return;
    if (b->len + extra + 1 <= b->cap) return;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->len + extra + 1) cap *= 2;
    char *n = realloc(b->data, cap);
    if (!n) {
        b->oom = 1;
        return;
    }
    b->data = n;
    b->cap = cap;
}

static void asb_mem(asb *b, const char *s, size_t n) {
    if (b->oom || n == 0) return;
    asb_reserve(b, n);
    if (b->oom) return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = 0;
}

static void asb_str(asb *b, const char *s) {
    if (s) asb_mem(b, s, strlen(s));
}

static void asb_fmt(asb *b, const char *fmt, ...) {
    char tmp[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    size_t len = (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1;
    asb_mem(b, tmp, len);
}

static void asb_json_string_n(asb *b, const char *s, size_t n) {
    asb_mem(b, "\"", 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"': asb_mem(b, "\\\"", 2); break;
            case '\\': asb_mem(b, "\\\\", 2); break;
            case '\b': asb_mem(b, "\\b", 2); break;
            case '\f': asb_mem(b, "\\f", 2); break;
            case '\n': asb_mem(b, "\\n", 2); break;
            case '\r': asb_mem(b, "\\r", 2); break;
            case '\t': asb_mem(b, "\\t", 2); break;
            default:
                if (c < 0x20) {
                    char tmp[8];
                    snprintf(tmp, sizeof(tmp), "\\u%04x", c);
                    asb_mem(b, tmp, 6);
                } else {
                    asb_mem(b, (const char *)&c, 1);
                }
        }
    }
    asb_mem(b, "\"", 1);
}

static void asb_json_string(asb *b, const char *s) {
    asb_json_string_n(b, s ? s : "", s ? strlen(s) : 0);
}

static void set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static void make_prefixed_id(const char *prefix, char *out, size_t cap) {
    uint8_t rnd[16];
    char hex[33];
    random_bytes(rnd, sizeof(rnd));
    hex_encode(rnd, sizeof(rnd), hex);
    snprintf(out, cap, "%s%s", prefix, hex);
}

/* ---------------- generic JSON value dump ---------------- */

static void dump_json(asb *b, const json_value *v) {
    if (!v) {
        asb_str(b, "null");
        return;
    }
    switch (v->type) {
        case JSON_NULL:
            asb_str(b, "null");
            break;
        case JSON_BOOL:
            asb_str(b, v->boolean ? "true" : "false");
            break;
        case JSON_NUM: {
            char tmp[64];
            double d = v->number;
            if (d == (double)(long long)d)
                snprintf(tmp, sizeof(tmp), "%lld", (long long)d);
            else
                snprintf(tmp, sizeof(tmp), "%.15g", d);
            asb_str(b, tmp);
            break;
        }
        case JSON_STR:
            asb_json_string(b, v->str);
            break;
        case JSON_ARR:
            asb_str(b, "[");
            for (size_t i = 0; i < v->count; i++) {
                if (i) asb_str(b, ",");
                dump_json(b, v->items[i]);
            }
            asb_str(b, "]");
            break;
        case JSON_OBJ:
            asb_str(b, "{");
            for (size_t i = 0; i < v->count; i++) {
                if (i) asb_str(b, ",");
                asb_json_string(b, v->keys[i]);
                asb_str(b, ":");
                dump_json(b, v->vals[i]);
            }
            asb_str(b, "}");
            break;
    }
}

/* ---------------- Anthropic Messages -> OpenAI chat request ---------------- */

static void append_system_text(asb *b, const json_value *system) {
    if (!system) return;
    if (system->type == JSON_STR) {
        asb_str(b, system->str);
    } else if (system->type == JSON_ARR) {
        for (size_t i = 0; i < system->count; i++) {
            const json_value *blk = json_arr_get(system, i);
            if (!blk || blk->type != JSON_OBJ) continue;
            const char *text = json_obj_str(blk, "text");
            if (!text) continue;
            if (b->len > 0) asb_str(b, "\n");
            asb_str(b, text);
        }
    }
}

static void emit_text_message(asb *b, int *first, const char *role, const char *text) {
    if (!*first) asb_str(b, ",");
    *first = 0;
    asb_str(b, "{\"role\":");
    asb_json_string(b, role ? role : "user");
    asb_str(b, ",\"content\":");
    asb_json_string(b, text ? text : "");
    asb_str(b, "}");
}

static void emit_tool_message(asb *b, int *first, const char *tool_call_id,
                               const char *content) {
    if (!*first) asb_str(b, ",");
    *first = 0;
    asb_str(b, "{\"role\":\"tool\",\"tool_call_id\":");
    asb_json_string(b, tool_call_id ? tool_call_id : "");
    asb_str(b, ",\"content\":");
    asb_json_string(b, content ? content : "");
    asb_str(b, "}");
}

static void collect_text_blocks(const json_value *content, asb *text) {
    for (size_t i = 0; i < content->count; i++) {
        const json_value *blk = json_arr_get(content, i);
        if (!blk || blk->type != JSON_OBJ) continue;
        const char *type = json_obj_str(blk, "type");
        if (!type || strcmp(type, "text") != 0) continue;
        const char *t = json_obj_str(blk, "text");
        if (!t) continue;
        if (text->len > 0) asb_str(text, "\n");
        asb_str(text, t);
    }
}

static void collect_tool_result_text(const json_value *blk, asb *out) {
    const json_value *c = json_obj_get(blk, "content");
    if (!c) return;
    if (c->type == JSON_STR) {
        asb_str(out, c->str);
    } else if (c->type == JSON_ARR) {
        for (size_t i = 0; i < c->count; i++) {
            const json_value *sub = json_arr_get(c, i);
            if (!sub || sub->type != JSON_OBJ) continue;
            const char *t = json_obj_str(sub, "text");
            if (!t) continue;
            if (out->len > 0) asb_str(out, "\n");
            asb_str(out, t);
        }
    }
}

int anthropic_to_chat_request(const char *body, size_t body_len, char **out,
                               size_t *out_len, char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    json_value *root = json_parse(body, body_len);
    if (!root || root->type != JSON_OBJ) {
        if (root) json_free(root);
        set_err(err, errlen, "request body must be a JSON object");
        return -1;
    }
    const char *model = json_obj_str(root, "model");
    if (!model || !*model) {
        json_free(root);
        set_err(err, errlen, "model is required");
        return -1;
    }
    const json_value *messages = json_obj_get(root, "messages");
    if (!messages || messages->type != JSON_ARR || messages->count == 0) {
        json_free(root);
        set_err(err, errlen, "messages must be a non-empty array");
        return -1;
    }

    asb b = {0};
    asb_str(&b, "{\"model\":");
    asb_json_string(&b, model);
    asb_str(&b, ",\"messages\":[");
    int first = 1;

    const json_value *system = json_obj_get(root, "system");
    if (system) {
        asb sysbuf = {0};
        append_system_text(&sysbuf, system);
        if (sysbuf.len > 0) {
            if (!first) asb_str(&b, ",");
            first = 0;
            asb_str(&b, "{\"role\":\"system\",\"content\":");
            asb_json_string_n(&b, sysbuf.data, sysbuf.len);
            asb_str(&b, "}");
        }
        free(sysbuf.data);
    }

    for (size_t i = 0; i < messages->count; i++) {
        const json_value *msg = json_arr_get(messages, i);
        if (!msg || msg->type != JSON_OBJ) continue;
        const char *role = json_obj_str(msg, "role");
        if (!role || !*role) role = "user";
        const json_value *content = json_obj_get(msg, "content");
        if (!content) continue;
        if (content->type == JSON_STR) {
            emit_text_message(&b, &first, role, content->str);
            continue;
        }
        if (content->type != JSON_ARR) continue;

        asb text = {0};
        collect_text_blocks(content, &text);

        int has_tool_use = 0, has_tool_result = 0;
        for (size_t k = 0; k < content->count; k++) {
            const json_value *blk = json_arr_get(content, k);
            if (!blk || blk->type != JSON_OBJ) continue;
            const char *t = json_obj_str(blk, "type");
            if (!t) continue;
            if (strcmp(t, "tool_use") == 0) has_tool_use = 1;
            if (strcmp(t, "tool_result") == 0) has_tool_result = 1;
        }

        if (has_tool_use) {
            if (!first) asb_str(&b, ",");
            first = 0;
            asb_str(&b, "{\"role\":");
            asb_json_string(&b, role);
            asb_str(&b, ",\"content\":");
            asb_json_string(&b, text.data ? text.data : "");
            asb_str(&b, ",\"tool_calls\":[");
            int tf = 1;
            for (size_t k = 0; k < content->count; k++) {
                const json_value *blk = json_arr_get(content, k);
                if (!blk || blk->type != JSON_OBJ) continue;
                const char *t = json_obj_str(blk, "type");
                if (!t || strcmp(t, "tool_use") != 0) continue;
                const char *name = json_obj_str(blk, "name");
                if (!name || !*name) continue;
                const char *id = json_obj_str(blk, "id");
                char gen_id[48];
                if (!id || !*id) {
                    make_prefixed_id("toolu_", gen_id, sizeof(gen_id));
                    id = gen_id;
                }
                asb args = {0};
                const json_value *input = json_obj_get(blk, "input");
                if (input && input->type == JSON_OBJ)
                    dump_json(&args, input);
                else
                    asb_str(&args, "{}");
                if (!tf) asb_str(&b, ",");
                tf = 0;
                asb_str(&b, "{\"id\":");
                asb_json_string(&b, id);
                asb_str(&b, ",\"type\":\"function\",\"function\":{\"name\":");
                asb_json_string(&b, name);
                asb_str(&b, ",\"arguments\":");
                asb_json_string_n(&b, args.data ? args.data : "{}", args.len ? args.len : 2);
                asb_str(&b, "}}");
                free(args.data);
            }
            asb_str(&b, "]}");
        } else if (has_tool_result) {
            for (size_t k = 0; k < content->count; k++) {
                const json_value *blk = json_arr_get(content, k);
                if (!blk || blk->type != JSON_OBJ) continue;
                const char *t = json_obj_str(blk, "type");
                if (!t || strcmp(t, "tool_result") != 0) continue;
                const char *tid = json_obj_str(blk, "tool_use_id");
                asb result_text = {0};
                collect_tool_result_text(blk, &result_text);
                emit_tool_message(&b, &first, tid, result_text.data ? result_text.data : "");
                free(result_text.data);
            }
            if (text.len > 0) emit_text_message(&b, &first, role, text.data);
        } else {
            emit_text_message(&b, &first, role, text.data);
        }
        free(text.data);
    }
    asb_str(&b, "]");

    const json_value *tools = json_obj_get(root, "tools");
    if (tools && tools->type == JSON_ARR && tools->count > 0) {
        asb tools_buf = {0};
        int tf = 1;
        for (size_t i = 0; i < tools->count; i++) {
            const json_value *tool = json_arr_get(tools, i);
            if (!tool || tool->type != JSON_OBJ) continue;
            const char *name = json_obj_str(tool, "name");
            if (!name || !*name) continue;
            if (!tf) asb_str(&tools_buf, ",");
            tf = 0;
            asb_str(&tools_buf, "{\"type\":\"function\",\"function\":{\"name\":");
            asb_json_string(&tools_buf, name);
            asb_str(&tools_buf, ",\"description\":");
            asb_json_string(&tools_buf, json_obj_str(tool, "description"));
            asb_str(&tools_buf, ",\"parameters\":");
            const json_value *schema = json_obj_get(tool, "input_schema");
            if (schema && schema->type == JSON_OBJ)
                dump_json(&tools_buf, schema);
            else
                asb_str(&tools_buf, "{\"type\":\"object\",\"properties\":{}}");
            asb_str(&tools_buf, "}}");
        }
        if (tools_buf.len > 0) {
            asb_str(&b, ",\"tools\":[");
            asb_mem(&b, tools_buf.data, tools_buf.len);
            asb_str(&b, "]");
        }
        free(tools_buf.data);
    }

    const json_value *mt = json_obj_get(root, "max_tokens");
    if (mt && mt->type == JSON_NUM) {
        asb_str(&b, ",\"max_tokens\":");
        asb_fmt(&b, "%.0f", mt->number);
    }
    const json_value *temp = json_obj_get(root, "temperature");
    if (temp && temp->type == JSON_NUM) {
        asb_str(&b, ",\"temperature\":");
        dump_json(&b, temp);
    }
    const json_value *topp = json_obj_get(root, "top_p");
    if (topp && topp->type == JSON_NUM) {
        asb_str(&b, ",\"top_p\":");
        dump_json(&b, topp);
    }
    const json_value *stop = json_obj_get(root, "stop_sequences");
    if (stop && stop->type == JSON_ARR && stop->count > 0) {
        asb_str(&b, ",\"stop\":");
        dump_json(&b, stop);
    }
    asb_str(&b, ",\"stream\":");
    asb_str(&b, json_obj_bool(root, "stream", 0) ? "true" : "false");
    asb_str(&b, "}");

    json_free(root);
    if (b.oom) {
        free(b.data);
        set_err(err, errlen, "out of memory");
        return -1;
    }
    *out = b.data;
    *out_len = b.len;
    return 0;
}

/* ---------------- OpenAI response (JSON or SSE) -> Anthropic ---------------- */

typedef struct {
    long index;
    char *id;
    char *name;
    char *args;
    size_t args_len, args_cap;
} oai_tool_call;

typedef struct {
    char *text;
    size_t text_len, text_cap;
    oai_tool_call *tools;
    size_t ntools;
    char finish_reason[64];
    long prompt_tokens;
    long completion_tokens;
    long cached_tokens;
    int chunks;
} oai_result;

static void append_buf(char **buf, size_t *len, size_t *cap, const char *s, size_t n) {
    if (n == 0) return;
    if (*len + n + 1 > *cap) {
        size_t c = *cap ? *cap : 128;
        while (c < *len + n + 1) c *= 2;
        char *nb = realloc(*buf, c);
        if (!nb) return;
        *buf = nb;
        *cap = c;
    }
    memcpy(*buf + *len, s, n);
    *len += n;
    (*buf)[*len] = 0;
}

static void append_text(oai_result *r, const char *s, size_t n) {
    append_buf(&r->text, &r->text_len, &r->text_cap, s, n);
}

static oai_tool_call *ensure_tool(oai_result *r, long idx) {
    if (idx < 0) idx = 0;
    if ((size_t)idx >= r->ntools) {
        size_t old = r->ntools;
        size_t n = (size_t)idx + 1;
        oai_tool_call *nt = realloc(r->tools, n * sizeof(*nt));
        if (!nt) return NULL;
        memset(nt + old, 0, (n - old) * sizeof(*nt));
        for (size_t i = old; i < n; i++) nt[i].index = (long)i;
        r->tools = nt;
        r->ntools = n;
    }
    return &r->tools[idx];
}

static void free_oai_result(oai_result *r) {
    free(r->text);
    for (size_t i = 0; i < r->ntools; i++) {
        free(r->tools[i].id);
        free(r->tools[i].name);
        free(r->tools[i].args);
    }
    free(r->tools);
    memset(r, 0, sizeof(*r));
}

static void process_tool_call(oai_result *r, const json_value *tc, long fallback_index) {
    if (!tc || tc->type != JSON_OBJ) return;
    long idx = json_obj_int(tc, "index", fallback_index);
    oai_tool_call *t = ensure_tool(r, idx);
    if (!t) return;
    const char *id = json_obj_str(tc, "id");
    if (id && *id) {
        free(t->id);
        t->id = strdup(id);
    }
    const json_value *fn = json_obj_get(tc, "function");
    if (fn && fn->type == JSON_OBJ) {
        const char *name = json_obj_str(fn, "name");
        if (name && *name) {
            free(t->name);
            t->name = strdup(name);
        }
        const char *args = json_obj_str(fn, "arguments");
        if (args && *args) {
            size_t n = strlen(args);
            append_buf(&t->args, &t->args_len, &t->args_cap, args, n);
        }
    }
}

static void process_usage(oai_result *r, const json_value *usage) {
    if (!usage || usage->type != JSON_OBJ) return;
    r->prompt_tokens = json_obj_int(usage, "prompt_tokens", r->prompt_tokens);
    r->completion_tokens = json_obj_int(usage, "completion_tokens", r->completion_tokens);
    const json_value *details = json_obj_get(usage, "prompt_tokens_details");
    if (details && details->type == JSON_OBJ)
        r->cached_tokens = json_obj_int(details, "cached_tokens", r->cached_tokens);
}

static void process_openai_chunk(const json_value *chunk, oai_result *r) {
    r->chunks++;
    process_usage(r, json_obj_get(chunk, "usage"));
    const json_value *choices = json_obj_get(chunk, "choices");
    if (!choices || choices->type != JSON_ARR || choices->count == 0) return;
    const json_value *choice = json_arr_get(choices, 0);
    if (!choice) return;
    const char *fr = json_obj_str(choice, "finish_reason");
    if (fr && *fr) snprintf(r->finish_reason, sizeof(r->finish_reason), "%s", fr);
    const json_value *delta = json_obj_get(choice, "delta");
    if (!delta || delta->type != JSON_OBJ) return;
    const char *content = json_obj_str(delta, "content");
    if (content && *content) append_text(r, content, strlen(content));
    const json_value *tcs = json_obj_get(delta, "tool_calls");
    if (tcs && tcs->type == JSON_ARR) {
        for (size_t i = 0; i < tcs->count; i++)
            process_tool_call(r, json_arr_get(tcs, i), (long)i);
    }
}

static void process_openai_json(const json_value *root, oai_result *r) {
    r->chunks++;
    process_usage(r, json_obj_get(root, "usage"));
    const json_value *choices = json_obj_get(root, "choices");
    if (!choices || choices->type != JSON_ARR || choices->count == 0) return;
    const json_value *choice = json_arr_get(choices, 0);
    if (!choice) return;
    const char *fr = json_obj_str(choice, "finish_reason");
    if (fr && *fr) snprintf(r->finish_reason, sizeof(r->finish_reason), "%s", fr);
    const json_value *msg = json_obj_get(choice, "message");
    if (!msg || msg->type != JSON_OBJ) return;
    const char *content = json_obj_str(msg, "content");
    if (content && *content) append_text(r, content, strlen(content));
    const json_value *tcs = json_obj_get(msg, "tool_calls");
    if (tcs && tcs->type == JSON_ARR) {
        for (size_t i = 0; i < tcs->count; i++)
            process_tool_call(r, json_arr_get(tcs, i), (long)i);
    }
}

static int parse_sse_into(const char *body, size_t len, oai_result *r, char *err,
                           size_t errlen) {
    size_t pos = 0;
    while (pos < len) {
        size_t eol = pos;
        while (eol < len && body[eol] != '\n') eol++;
        const char *line = body + pos;
        size_t line_len = eol - pos;
        pos = eol < len ? eol + 1 : len;
        while (line_len > 0 && line[line_len - 1] == '\r') line_len--;
        if (line_len < 5 || memcmp(line, "data:", 5) != 0) continue;
        const char *p = line + 5;
        size_t plen = line_len - 5;
        while (plen > 0 && (*p == ' ' || *p == '\t')) {
            p++;
            plen--;
        }
        if (plen == 6 && memcmp(p, "[DONE]", 6) == 0) break;
        json_value *chunk = json_parse(p, plen);
        if (!chunk) continue;
        process_openai_chunk(chunk, r);
        json_free(chunk);
    }
    if (r->chunks == 0) {
        set_err(err, errlen, "upstream SSE had no data chunks");
        return -1;
    }
    return 0;
}

static int parse_openai_body(const char *body, size_t body_len, oai_result *r, char *err,
                              size_t errlen) {
    memset(r, 0, sizeof(*r));
    if (!body || body_len == 0) {
        set_err(err, errlen, "empty upstream response");
        return -1;
    }
    size_t i = 0;
    while (i < body_len && (body[i] == ' ' || body[i] == '\t' || body[i] == '\r' ||
                             body[i] == '\n'))
        i++;
    if (i < body_len && body[i] == '{') {
        json_value *root = json_parse(body, body_len);
        if (!root) {
            set_err(err, errlen, "invalid upstream JSON");
            return -1;
        }
        process_openai_json(root, r);
        json_free(root);
        return 0;
    }
    return parse_sse_into(body, body_len, r, err, errlen);
}

static const char *anthropic_stop_reason(const char *finish_reason) {
    if (!finish_reason || !*finish_reason) return "end_turn";
    if (!strcmp(finish_reason, "tool_calls") || !strcmp(finish_reason, "function_call"))
        return "tool_use";
    if (!strcmp(finish_reason, "length")) return "max_tokens";
    if (!strcmp(finish_reason, "stop_sequence")) return "stop_sequence";
    return "end_turn";
}

const char *anthropic_error_type(int status) {
    if (status == 400 || status == 422) return "invalid_request_error";
    if (status == 401) return "authentication_error";
    if (status == 403) return "permission_error";
    if (status == 404) return "not_found_error";
    if (status == 413) return "request_too_large";
    if (status == 429) return "rate_limit_error";
    if (status == 529) return "overloaded_error";
    if (status >= 500) return "api_error";
    return "api_error";
}

static int tool_args_are_object(const char *args) {
    if (!args || !*args) return 0;
    json_value *v = json_parse(args, strlen(args));
    int ok = v && v->type == JSON_OBJ;
    if (v) json_free(v);
    return ok;
}

int anthropic_message_from_openai(const char *body, size_t body_len, const char *model,
                                   char **out, size_t *out_len, char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    oai_result r;
    if (parse_openai_body(body, body_len, &r, err, errlen) < 0) return -1;

    char msgid[48];
    make_prefixed_id("msg_", msgid, sizeof(msgid));
    int have_tools = 0;
    for (size_t i = 0; i < r.ntools; i++)
        if (r.tools[i].name) have_tools = 1;

    asb b = {0};
    asb_str(&b, "{\"id\":");
    asb_json_string(&b, msgid);
    asb_str(&b, ",\"type\":\"message\",\"role\":\"assistant\",\"model\":");
    asb_json_string(&b, model ? model : "");
    asb_str(&b, ",\"content\":[");
    int first_block = 1;
    if (r.text_len > 0 || !have_tools) {
        asb_str(&b, "{\"type\":\"text\",\"text\":");
        asb_json_string(&b, r.text ? r.text : "");
        asb_str(&b, "}");
        first_block = 0;
    }
    for (size_t i = 0; i < r.ntools; i++) {
        oai_tool_call *t = &r.tools[i];
        if (!t->name) continue;
        if (!first_block) asb_str(&b, ",");
        first_block = 0;
        char tid[48];
        if (t->id && *t->id)
            snprintf(tid, sizeof(tid), "%s", t->id);
        else
            make_prefixed_id("toolu_", tid, sizeof(tid));
        asb_str(&b, "{\"type\":\"tool_use\",\"id\":");
        asb_json_string(&b, tid);
        asb_str(&b, ",\"name\":");
        asb_json_string(&b, t->name);
        asb_str(&b, ",\"input\":");
        if (tool_args_are_object(t->args))
            asb_str(&b, t->args);
        else
            asb_str(&b, "{}");
        asb_str(&b, "}");
    }
    asb_str(&b, "],\"stop_reason\":");
    asb_json_string(&b, anthropic_stop_reason(r.finish_reason));
    asb_str(&b, ",\"stop_sequence\":null,\"usage\":{\"input_tokens\":");
    long input_tokens = r.prompt_tokens - r.cached_tokens;
    if (input_tokens < 0) input_tokens = 0;
    asb_fmt(&b, "%ld", input_tokens);
    asb_str(&b, ",\"output_tokens\":");
    asb_fmt(&b, "%ld", r.completion_tokens);
    if (r.cached_tokens > 0) {
        asb_str(&b, ",\"cache_read_input_tokens\":");
        asb_fmt(&b, "%ld", r.cached_tokens);
    }
    asb_str(&b, "}}");
    free_oai_result(&r);
    if (b.oom) {
        free(b.data);
        set_err(err, errlen, "out of memory");
        return -1;
    }
    *out = b.data;
    *out_len = b.len;
    return 0;
}

int anthropic_sse_from_openai(const char *body, size_t body_len, const char *model,
                               char **out, size_t *out_len, char *err, size_t errlen) {
    if (err && errlen) err[0] = 0;
    oai_result r;
    if (parse_openai_body(body, body_len, &r, err, errlen) < 0) return -1;

    char msgid[48];
    make_prefixed_id("msg_", msgid, sizeof(msgid));
    long input_tokens = r.prompt_tokens - r.cached_tokens;
    if (input_tokens < 0) input_tokens = 0;
    int have_tools = 0;
    for (size_t i = 0; i < r.ntools; i++)
        if (r.tools[i].name) have_tools = 1;

    asb b = {0};
    asb_str(&b, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":");
    asb_json_string(&b, msgid);
    asb_str(&b, ",\"type\":\"message\",\"role\":\"assistant\",\"model\":");
    asb_json_string(&b, model ? model : "");
    asb_str(&b,
            ",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":"
            "{\"input_tokens\":");
    asb_fmt(&b, "%ld", input_tokens);
    asb_str(&b, ",\"output_tokens\":0}}}\n\n");

    int index = 0;
    if (r.text_len > 0 || !have_tools) {
        asb_fmt(&b,
                "event: content_block_start\ndata: {\"type\":\"content_block_start\","
                "\"index\":%d,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                index);
        if (r.text_len > 0) {
            asb_fmt(&b,
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\","
                    "\"index\":%d,\"delta\":{\"type\":\"text_delta\",\"text\":",
                    index);
            asb_json_string(&b, r.text);
            asb_str(&b, "}}\n\n");
        }
        asb_fmt(&b,
                "event: content_block_stop\ndata: {\"type\":\"content_block_stop\","
                "\"index\":%d}\n\n",
                index);
        index++;
    }
    for (size_t i = 0; i < r.ntools; i++) {
        oai_tool_call *t = &r.tools[i];
        if (!t->name) continue;
        char tid[48];
        if (t->id && *t->id)
            snprintf(tid, sizeof(tid), "%s", t->id);
        else
            make_prefixed_id("toolu_", tid, sizeof(tid));
        asb_fmt(&b,
                "event: content_block_start\ndata: {\"type\":\"content_block_start\","
                "\"index\":%d,\"content_block\":{\"type\":\"tool_use\",\"id\":",
                index);
        asb_json_string(&b, tid);
        asb_str(&b, ",\"name\":");
        asb_json_string(&b, t->name);
        asb_str(&b, ",\"input\":{}}}\n\n");
        if (t->args && t->args_len > 0) {
            asb_fmt(&b,
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\","
                    "\"index\":%d,\"delta\":{\"type\":\"input_json_delta\","
                    "\"partial_json\":",
                    index);
            asb_json_string_n(&b, t->args, t->args_len);
            asb_str(&b, "}}\n\n");
        }
        asb_fmt(&b,
                "event: content_block_stop\ndata: {\"type\":\"content_block_stop\","
                "\"index\":%d}\n\n",
                index);
        index++;
    }

    asb_str(&b,
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":"
            "{\"stop_reason\":");
    asb_json_string(&b, anthropic_stop_reason(r.finish_reason));
    asb_str(&b, ",\"stop_sequence\":null},\"usage\":{\"output_tokens\":");
    asb_fmt(&b, "%ld", r.completion_tokens);
    asb_str(&b, "}}\n\n");
    asb_str(&b, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");

    free_oai_result(&r);
    if (b.oom) {
        free(b.data);
        set_err(err, errlen, "out of memory");
        return -1;
    }
    *out = b.data;
    *out_len = b.len;
    return 0;
}
