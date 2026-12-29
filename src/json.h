#ifndef WARP_JSON_H
#define WARP_JSON_H

#include <stddef.h>

typedef enum {
    JSON_NULL,
    JSON_BOOL,
    JSON_NUM,
    JSON_STR,
    JSON_ARR,
    JSON_OBJ
} json_type;

typedef struct json_value json_value;
struct json_value {
    json_type type;
    int boolean;
    double number;
    char *str;
    json_value **items;
    size_t count;
    char **keys;
    json_value **vals;
};

json_value *json_parse(const char *text, size_t len);
void json_free(json_value *v);
const json_value *json_obj_get(const json_value *obj, const char *key);
const json_value *json_arr_get(const json_value *arr, size_t index);
const char *json_obj_str(const json_value *obj, const char *key);
long json_obj_int(const json_value *obj, const char *key, long fallback);
int json_obj_bool(const json_value *obj, const char *key, int fallback);
/* Replace obj[key] with a string value (adds the key when absent). Returns 0 on success. */
int json_obj_set_str(json_value *obj, const char *key, const char *value);

#endif
