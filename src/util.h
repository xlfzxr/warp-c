#ifndef WARP_UTIL_H
#define WARP_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

uint64_t now_ms(void);
uint64_t now_realtime_ms(void);
void random_bytes(void *buf, size_t n);
int set_nonblocking(int fd);

size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t outcap);
ssize_t base64_decode(const char *in, size_t len, uint8_t *out, size_t outcap);
void hex_encode(const uint8_t *in, size_t len, char *out);

int parse_ip_addr(const char *s, int *family, uint8_t *addr16);
void format_ip_addr(int family, const uint8_t *addr, char *out, size_t outcap);

#endif
