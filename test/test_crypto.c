#include <stdio.h>
#include <string.h>
#include "../src/blake2s.h"

static void dump(const char *label, const uint8_t *b, size_t n) {
    printf("%s ", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(void) {
    uint8_t out[32];
    blake2s_256(out, "abc", 3);
    dump("b2s-abc", out, 32);
    uint8_t key[32];
    memset(key, 0x0b, sizeof(key));
    blake2s_keyed(out, 16, key, 32, "abc", 3);
    dump("b2s-keyed-abc", out, 16);
    blake2s_keyed(out, 32, "key", 3, "The quick brown fox jumps over the lazy dog", 43);
    dump("b2s-keyed2", out, 32);
    blake2s_hmac(out, key, 32, "abc", 3);
    dump("hmac-abc", out, 32);
    return 0;
}
