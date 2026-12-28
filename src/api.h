#ifndef WARP_API_H
#define WARP_API_H

#include <signal.h>

#include "pool.h"

typedef struct api_server api_server;

api_server *api_start(warp_pool *pool, int port, volatile sig_atomic_t *stop, char *err,
                      size_t errlen);
void api_stop(api_server *server);

#endif
