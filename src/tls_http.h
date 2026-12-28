#ifndef WARP_TLS_HTTP_H
#define WARP_TLS_HTTP_H

#include <stddef.h>
#include <sys/types.h>

typedef struct http_transport {
    void *ctx;
    ssize_t (*read)(void *ctx, void *buf, size_t len, int timeout_ms);
    ssize_t (*write)(void *ctx, const void *buf, size_t len, int timeout_ms);
    void (*close)(void *ctx);
} http_transport;

typedef struct {
    int status;
    char *body;
    size_t body_len;
    size_t header_len;
    char retry_after[64];
} http_response;

/* HTTPS request over a caller supplied byte transport (TLS handled here). */
int https_request(const http_transport *tr, const char *host, int port,
                  const char *method, const char *path, const char *extra_headers,
                  const char *body, size_t body_len, int timeout_ms,
                  http_response *resp, char *err, size_t errlen);

int https_request_ex(const http_transport *tr, const char *host, int port,
                     const char *method, const char *path, const char *extra_headers,
                     const char *body, size_t body_len, int timeout_ms, int golden,
                     http_response *resp, char *err, size_t errlen);

/* Direct TCP transport to host:port (blocking connect with timeout). */
int http_transport_direct(const char *host, int port, int timeout_ms,
                          http_transport *out, char *err, size_t errlen);

int https_request_direct(const char *host, int port, const char *method,
                         const char *path, const char *extra_headers,
                         const char *body, size_t body_len, int timeout_ms,
                         http_response *resp, char *err, size_t errlen);

void http_response_free(http_response *resp);

#endif
