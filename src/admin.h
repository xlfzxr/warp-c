#ifndef WARP_ADMIN_H
#define WARP_ADMIN_H

#include <signal.h>
#include <stddef.h>

#include "pool.h"

typedef struct admin_server admin_server;

/* Start the loopback-only JSON admin server on 127.0.0.1:port.
 * Returns NULL on bind/listen/thread failure (err filled). */
admin_server *admin_start(warp_pool *pool, int port, volatile sig_atomic_t *stop,
                          char *err, size_t errlen);
void admin_stop(admin_server *srv);

#endif
