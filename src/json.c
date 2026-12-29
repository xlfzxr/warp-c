#include "json.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *p;
    const char *end;
    int depth;
} parser;

static void skip_ws(parser *ps) {
    while (ps->p < ps->end &&
           (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r')) {
        ps->p++;
    }
}

static json_value *parse_value(parser *ps);

static json_value *new_value(json_type type) {
    json_value *v = calloc(1, sizeof(*v));
    if (v) v->type = type;
    return v;
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static char *parse_string_raw(parser *ps) {
    if (ps->p >= ps->end || *ps->p != '"') return NULL;
    ps->p++;
    size_t cap = 64, len = 0;
    char *out = malloc(cap);
    if (!out) return NULL;
    while (ps->p < ps->end) {
        unsigned char c = (unsigned char)*ps->p++;
        if (c == '"') {
            out[len] = 0;
            return out;
        }
        if (c == '\\') {
            if (ps->p >= ps->end) break;
            char e = *ps->p++;
            char tmp[4];
            size_t tlen = 0;
            switch (e) {
                case '"': tmp[0] = '"'; tlen = 1; break;
                case '\\': tmp[0] = '\\'; tlen = 1; break;
                case '/': tmp[0] = '/'; tlen = 1; break;
                case 'b': tmp[0] = '\b'; tlen = 1; break;
                case 'f': tmp[0] = '\f'; tlen = 1; break;
                case 'n': tmp[0] = '\n'; tlen = 1; break;
                case 'r': tmp[0] = '\r'; tlen = 1; break;
                case 't': tmp[0] = '\t'; tlen = 1; break;
                case 'u': {
                    if (ps->end - ps->p < 4) goto fail;
                    unsigned cp = 0;
                    for (int i = 0; i < 4; i++) {
                        int d = hex_digit(ps->p[i]);
                        if (d < 0) goto fail;
                        cp = (cp << 4) | (unsigned)d;
                    }
                    ps->p += 4;
                    if (cp < 0x80) {
                        tmp[0] = (char)cp;
                        tlen = 1;
                    } else if (cp < 0x800) {
                        tmp[0] = (char)(0xC0 | (cp >> 6));
                        tmp[1] = (char)(0x80 | (cp & 0x3F));
                        tlen = 2;
                    } else {
                        tmp[0] = (char)(0xE0 | (cp >> 12));
                        tmp[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        tmp[2] = (char)(0x80 | (cp & 0x3F));
                        tlen = 3;
                    }
                    break;
                }
                default:
                    goto fail;
            }
            if (len + tlen + 1 > cap) {
                while (len + tlen + 1 > cap) cap *= 2;
                char *n = realloc(out, cap);
                if (!n) goto fail;
                out = n;
            }
            memcpy(out + len, tmp, tlen);
            len += tlen;
        } else {
            if (len + 2 > cap) {
                cap *= 2;
                char *n = realloc(out, cap);
                if (!n) goto fail;
                out = n;
            }
            out[len++] = (char)c;
        }
    }
fail:
    free(out);
    return NULL;
}

static json_value *parse_number(parser *ps) {
    const char *start = ps->p;
    if (ps->p < ps->end && (*ps->p == '-' || *ps->p == '+')) ps->p++;
    while (ps->p < ps->end &&
           (isdigit((unsigned char)*ps->p) || *ps->p == '.' || *ps->p == 'e' ||
            *ps->p == 'E' || *ps->p == '+' || *ps->p == '-')) {
        ps->p++;
    }
    size_t n = (size_t)(ps->p - start);
    if (n == 0 || n > 63) return NULL;
    char buf[64];
    memcpy(buf, start, n);
    buf[n] = 0;
    char *endp = NULL;
    double d = strtod(buf, &endp);
    if (!endp || *endp != 0) return NULL;
    json_value *v = new_value(JSON_NUM);
    if (!v) return NULL;
    v->number = d;
    return v;
}

static void free_value_fields(json_value *v) {
    if (!v) return;
    free(v->str);
    if (v->items) {
        for (size_t i = 0; i < v->count; i++) json_free(v->items[i]);
        free(v->items);
    }
    if (v->keys) {
        for (size_t i = 0; i < v->count; i++) {
            free(v->keys[i]);
            json_free(v->vals[i]);
        }
        free(v->keys);
        free(v->vals);
    }
    free(v);
}

void json_free(json_value *v) { free_value_fields(v); }

static json_value *parse_array(parser *ps) {
    ps->p++; /* '[' */
    json_value *arr = new_value(JSON_ARR);
    if (!arr) return NULL;
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == ']') {
        ps->p++;
        return arr;
    }
    size_t cap = 0;
    for (;;) {
        skip_ws(ps);
        json_value *item = parse_value(ps);
        if (!item) goto fail;
        if (arr->count == cap) {
            size_t ncap = cap ? cap * 2 : 4;
            json_value **ni = realloc(arr->items, ncap * sizeof(*ni));
            if (!ni) {
                json_free(item);
                goto fail;
            }
            arr->items = ni;
            cap = ncap;
        }
        arr->items[arr->count++] = item;
        skip_ws(ps);
        if (ps->p >= ps->end) goto fail;
        if (*ps->p == ',') {
            ps->p++;
            continue;
        }
        if (*ps->p == ']') {
            ps->p++;
            return arr;
        }
        goto fail;
    }
fail:
    json_free(arr);
    return NULL;
}

static json_value *parse_object(parser *ps) {
    ps->p++; /* '{' */
    json_value *obj = new_value(JSON_OBJ);
    if (!obj) return NULL;
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == '}') {
        ps->p++;
        return obj;
    }
    size_t cap = 0;
    for (;;) {
        skip_ws(ps);
        char *key = parse_string_raw(ps);
        if (!key) goto fail;
        skip_ws(ps);
        if (ps->p >= ps->end || *ps->p != ':') {
            free(key);
            goto fail;
        }
        ps->p++;
        skip_ws(ps);
        json_value *val = parse_value(ps);
        if (!val) {
            free(key);
            goto fail;
        }
        if (obj->count == cap) {
            size_t ncap = cap ? cap * 2 : 4;
            char **nk = realloc(obj->keys, ncap * sizeof(*nk));
            if (!nk) {
                free(key);
                json_free(val);
                goto fail;
            }
            obj->keys = nk;
            json_value **nv = realloc(obj->vals, ncap * sizeof(*nv));
            if (!nv) {
                free(key);
                json_free(val);
                goto fail;
            }
            obj->vals = nv;
            cap = ncap;
        }
        obj->keys[obj->count] = key;
        obj->vals[obj->count] = val;
        obj->count++;
        skip_ws(ps);
        if (ps->p >= ps->end) goto fail;
        if (*ps->p == ',') {
            ps->p++;
            continue;
        }
        if (*ps->p == '}') {
            ps->p++;
            return obj;
        }
        goto fail;
    }
fail:
    json_free(obj);
    return NULL;
}

static json_value *parse_value(parser *ps) {
    skip_ws(ps);
    if (ps->p >= ps->end) return NULL;
    if (++ps->depth > 64) return NULL;
    json_value *result = NULL;
    char c = *ps->p;
    if (c == '{') {
        result = parse_object(ps);
    } else if (c == '[') {
        result = parse_array(ps);
    } else if (c == '"') {
        char *s = parse_string_raw(ps);
        if (s) {
            result = new_value(JSON_STR);
            if (result) {
                result->str = s;
            } else {
                free(s);
            }
        }
    } else if (c == 't' && ps->end - ps->p >= 4 && memcmp(ps->p, "true", 4) == 0) {
        ps->p += 4;
        result = new_value(JSON_BOOL);
        if (result) result->boolean = 1;
    } else if (c == 'f' && ps->end - ps->p >= 5 && memcmp(ps->p, "false", 5) == 0) {
        ps->p += 5;
        result = new_value(JSON_BOOL);
        if (result) result->boolean = 0;
    } else if (c == 'n' && ps->end - ps->p >= 4 && memcmp(ps->p, "null", 4) == 0) {
        ps->p += 4;
        result = new_value(JSON_NULL);
    } else {
        result = parse_number(ps);
    }
    ps->depth--;
    return result;
}

json_value *json_parse(const char *text, size_t len) {
    parser ps = {text, text + len, 0};
    json_value *v = parse_value(&ps);
    if (!v) return NULL;
    skip_ws(&ps);
    if (ps.p != ps.end) {
        json_free(v);
        return NULL;
    }
    return v;
}

const json_value *json_obj_get(const json_value *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJ) return NULL;
    for (size_t i = 0; i < obj->count; i++) {
        if (strcmp(obj->keys[i], key) == 0) return obj->vals[i];
    }
    return NULL;
}

const json_value *json_arr_get(const json_value *arr, size_t index) {
    if (!arr || arr->type != JSON_ARR || index >= arr->count) return NULL;
    return arr->items[index];
}

const char *json_obj_str(const json_value *obj, const char *key) {
    const json_value *v = json_obj_get(obj, key);
    if (!v || v->type != JSON_STR) return NULL;
    return v->str;
}

long json_obj_int(const json_value *obj, const char *key, long fallback) {
    const json_value *v = json_obj_get(obj, key);
    if (!v || v->type != JSON_NUM) return fallback;
    return (long)v->number;
}

int json_obj_bool(const json_value *obj, const char *key, int fallback) {
    const json_value *v = json_obj_get(obj, key);
    if (!v || v->type != JSON_BOOL) return fallback;
    return v->boolean;
}

int json_obj_set_str(json_value *obj, const char *key, const char *value) {
    if (!obj || obj->type != JSON_OBJ || !key) return -1;
    json_value *nv = calloc(1, sizeof(*nv));
    if (!nv) return -1;
    nv->type = JSON_STR;
    nv->str = strdup(value ? value : "");
    if (!nv->str) {
        free(nv);
        return -1;
    }
    for (size_t i = 0; i < obj->count; i++) {
        if (strcmp(obj->keys[i], key) == 0) {
            json_free(obj->vals[i]);
            obj->vals[i] = nv;
            return 0;
        }
    }
    char **nk = realloc(obj->keys, (obj->count + 1) * sizeof(*nk));
    if (!nk) {
        json_free(nv);
        return -1;
    }
    obj->keys = nk;
    json_value **nvls = realloc(obj->vals, (obj->count + 1) * sizeof(*nvls));
    if (!nvls) {
        json_free(nv);
        return -1;
    }
    obj->vals = nvls;
    obj->keys[obj->count] = strdup(key);
    if (!obj->keys[obj->count]) {
        json_free(nv);
        return -1;
    }
    obj->vals[obj->count] = nv;
    obj->count++;
    return 0;
}
