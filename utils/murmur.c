#include "murmur.h"

uint32_t murmurHash2WithKey(const void *key, uint32_t length, uint32_t seed) {
    const uint32_t m = 0x5bd1e995;
    const int32_t r = 24;

    uint32_t h = seed ^ (uint32_t)length;

    const uint8_t *data = (const uint8_t *)key;

    while (length >= 4) {
        uint32_t k = *(const uint32_t *)data;

        k *= m;
        k ^= k >> r;
        k *= m;

        h *= m;
        h ^= k;

        data += 4;
        length -= 4;
    }

    switch (length) {
        case 3:
            h ^= data[2] << 16;
            /* fall through */
        case 2:
            h ^= data[1] << 8;
            /* fall through */
        case 1:
            h ^= data[0];
            h *= m;
            break;
    }

    h ^= h >> 13;
    h *= m;
    h ^= h >> 15;

    return h;
}