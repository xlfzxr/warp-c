#ifndef WARP_SHAPE_H
#define WARP_SHAPE_H

#include <stddef.h>

#include "json.h"

/* Shape an OpenAI chat completions request body for the free tier and take
 * ownership of payload (json_value tree). Returns 0 on success. Outputs a
 * caller-owned rename table used to restore tool names in the response. */
typedef struct shape_result shape_result;

int shape_chat_request(json_value *payload, const char *model, char **body_out,
                       size_t *body_len_out, shape_result **result_out,
                       char *err, size_t errlen);

/* Rewrite SSE tool function names in body using result. Returns 0 on success. */
int shape_rewrite_sse(shape_result *result, const char *in, size_t in_len,
                      char **out, size_t *out_len, char *err, size_t errlen);

int shape_rewrite_json(shape_result *result, const char *in, size_t in_len,
                       char **out, size_t *out_len, char *err, size_t errlen);

void shape_result_free(shape_result *result);

#endif
