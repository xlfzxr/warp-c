#ifndef WARP_ANTHROPIC_H
#define WARP_ANTHROPIC_H

#include <stddef.h>

/* Convert an Anthropic Messages API request (JSON) into an OpenAI chat
 * completions request (JSON) that shape_chat_request() accepts.
 * Returns 0 on success; the caller frees *out. */
int anthropic_to_chat_request(const char *body, size_t body_len, char **out,
                               size_t *out_len, char *err, size_t errlen);

/* Convert an OpenAI chat response body (JSON or SSE, e.g. warp-c upstream
 * after shape_rewrite_sse) into an Anthropic Messages JSON response. */
int anthropic_message_from_openai(const char *body, size_t body_len, const char *model,
                                   char **out, size_t *out_len, char *err, size_t errlen);

/* Convert an OpenAI chat response body (JSON or SSE) into an Anthropic
 * Messages SSE stream (message_start ... message_stop). */
int anthropic_sse_from_openai(const char *body, size_t body_len, const char *model,
                               char **out, size_t *out_len, char *err, size_t errlen);

/* Anthropic error type for an HTTP status code. */
const char *anthropic_error_type(int status);

#endif
