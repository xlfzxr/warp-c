#ifndef WARP_API_H
#define WARP_API_H

#include <signal.h>

#include "pool.h"
#include "shape.h"

typedef struct api_server api_server;

/* Upstream call injection point: production passes call_upstream(), tests can
 * pass a mock. */
typedef int (*api_upstream_fn)(warp_pool *pool, const char *body, size_t body_len,
                                int *out_status, char **out_body, size_t *out_len,
                                char *err, size_t errlen);

/* Shape + call upstream for the requested model, failing over to the other
 * /v1/models entries on 429/403/5xx. Returns 0 when an upstream response was
 * obtained (status in *out_status; *out_result only set when status == 200),
 * -1 for an unshapeable request, -2 for a transport failure. */
int warp_api_call_with_failover(warp_pool *pool, api_upstream_fn upstream,
                                 const char *req_body, size_t req_len,
                                 const char *requested_model, int allow_failover,
                                 int *out_status, char **out_body, size_t *out_len,
                                 shape_result **out_result, char *err, size_t errlen);

/* Classifies whether an upstream status/body is a session-class rejection
 * (403, or 429 that is neither "overloaded" nor FreeUsageLimitError).
Exposed for tests. */
int warp_api_session_class_rejection(int status, const char *body, size_t len);

api_server *api_start(warp_pool *pool, int port, volatile sig_atomic_t *stop, char *err,
                      size_t errlen);
void api_stop(api_server *server);

#endif
