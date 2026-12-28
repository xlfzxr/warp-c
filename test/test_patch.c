#include <stdio.h>
#include <string.h>
#include "../src/tls_http.h"

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <id> <token>\n", argv[0]);
        return 2;
    }
    char path[512], headers[1024], body[64];
    snprintf(path, sizeof(path), "/v0i1909051800/reg/%s", argv[1]);
    snprintf(headers, sizeof(headers),
             "Content-Type: application/json\r\nCF-Client-Version: a-6.10-2158\r\n"
             "User-Agent: okhttp/3.12.1\r\nAccept: application/json\r\n"
             "Authorization: Bearer %s\r\n", argv[2]);
    snprintf(body, sizeof(body), "{\"warp_enabled\":true}");
    http_response resp;
    char err[256] = {0};
    int r = https_request_direct("api.cloudflareclient.com", 443, "PATCH", path, headers,
                                 body, strlen(body), 30000, &resp, err, sizeof(err));
    if (r < 0) {
        printf("ERR: %s\n", err);
        return 1;
    }
    printf("status=%d len=%zu\n%.200s\n", resp.status, resp.body_len, resp.body);
    http_response_free(&resp);
    return 0;
}
