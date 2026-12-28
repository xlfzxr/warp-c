#include <stdio.h>
#include "../src/tls_http.h"

int main(int argc, char **argv) {
    const char *url_host = argc > 1 ? argv[1] : "1.1.1.1";
    const char *path = argc > 2 ? argv[2] : "/cdn-cgi/trace";
    http_response resp;
    char err[256] = {0};
    int r = https_request_direct(url_host, 443, "GET", path, "User-Agent: test/1.0\r\n",
                                 NULL, 0, 15000, &resp, err, sizeof(err));
    if (r < 0) {
        printf("ERR: %s\n", err);
        return 1;
    }
    printf("status=%d len=%zu retry=%s\n", resp.status, resp.body_len, resp.retry_after);
    fwrite(resp.body, 1, resp.body_len > 800 ? 800 : resp.body_len, stdout);
    printf("\n");
    http_response_free(&resp);
    return 0;
}
