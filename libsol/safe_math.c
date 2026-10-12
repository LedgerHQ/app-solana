#include "sol/safe_math.h"
#include <limits.h>

int safe_mul_bps_div10000(uint64_t a, uint16_t b, uint64_t *result) {
    // a * b can reach 2^80: split a into 32-bit halves, each partial product is less than 2^48
    uint64_t prod_lo = (uint64_t) (uint32_t) a * b;
    uint64_t prod_hi = (a >> 32) * b;

    // Divide prod_hi * 2^32 + prod_lo by 10000 as q_hi * 2^32 + (r_hi * 2^32 + prod_lo) / 10000
    uint64_t q_hi = prod_hi / 10000;
    uint64_t r_hi = prod_hi % 10000;

    // q_hi << 32 must not overflow u64
    if (q_hi > UINT32_MAX) {
        return -1;
    }

    uint64_t hi_part = q_hi << 32;
    uint64_t lo_part = ((r_hi << 32) + prod_lo) / 10000;

    // Final addition must not overflow u64
    if (lo_part > UINT64_MAX - hi_part) {
        return -1;
    }

    *result = hi_part + lo_part;
    return 0;
}
