/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_FIELD_INNER8X52_IMPL_H
#define SECP384K1_FIELD_INNER8X52_IMPL_H

#include <stdint.h>

#include "int128.h"
#include "util.h"

#define VERIFY_BITS(x, n) VERIFY_CHECK(((x) >> (n)) == 0)
#define VERIFY_BITS_128(x, n) VERIFY_CHECK(secp384k1_u128_check_bits((x), (n)))

SECP384K1_FORCE_INLINE static void secp384k1_fe_mul_inner(uint64_t *r, const uint64_t *a, const uint64_t * SECP384K1_RESTRICT b) {
    secp384k1_uint128 c, d;
    uint64_t t5, t6, t7, tx, u0, p13_lo, c14;
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], a5 = a[5], a6 = a[6], a7 = a[7];
    const uint64_t M = (uint64_t)0xFFFFFFFFFFFFFULL;
    const uint64_t C0 = (uint64_t)0x18467B5ULL;
    const uint64_t R = C0 << 32; /* 2^(8*52) = 2^416 == 2^32 * C0 (mod p) */

    VERIFY_BITS(a[0], 56);
    VERIFY_BITS(a[1], 56);
    VERIFY_BITS(a[2], 56);
    VERIFY_BITS(a[3], 56);
    VERIFY_BITS(a[4], 56);
    VERIFY_BITS(a[5], 56);
    VERIFY_BITS(a[6], 56);
    VERIFY_BITS(a[7], 24);
    VERIFY_BITS(b[0], 56);
    VERIFY_BITS(b[1], 56);
    VERIFY_BITS(b[2], 56);
    VERIFY_BITS(b[3], 56);
    VERIFY_BITS(b[4], 56);
    VERIFY_BITS(b[5], 56);
    VERIFY_BITS(b[6], 56);
    VERIFY_BITS(b[7], 24);
    VERIFY_CHECK(r != b);
    VERIFY_CHECK(a != b);

    /* Compute top columns p13 (at limb 13) and p14 (at limb 14) first so they fold into t5, t6. */
    secp384k1_u128_mul(&c, a6, b[7]);
    secp384k1_u128_accum_mul(&c, a7, b[6]);
    VERIFY_BITS_128(&c, 81);
    p13_lo = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(p13_lo, 52);
    VERIFY_BITS_128(&c, 29);
    secp384k1_u128_accum_mul(&c, a7, b[7]);
    VERIFY_BITS_128(&c, 49);
    c14 = secp384k1_u128_to_u64(&c);
    VERIFY_BITS(c14, 49);

    /* Limb 5: p5 + p13_lo * R */
    secp384k1_u128_mul(&d, a0, b[5]);
    secp384k1_u128_accum_mul(&d, a1, b[4]);
    secp384k1_u128_accum_mul(&d, a2, b[3]);
    secp384k1_u128_accum_mul(&d, a3, b[2]);
    secp384k1_u128_accum_mul(&d, a4, b[1]);
    secp384k1_u128_accum_mul(&d, a5, b[0]);
    secp384k1_u128_accum_mul(&d, p13_lo, R);
    VERIFY_BITS_128(&d, 115);
    t5 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t5, 52);
    VERIFY_BITS_128(&d, 63);

    /* Limb 6: d + p6 + c14 * R */
    secp384k1_u128_accum_mul(&d, a0, b[6]);
    secp384k1_u128_accum_mul(&d, a1, b[5]);
    secp384k1_u128_accum_mul(&d, a2, b[4]);
    secp384k1_u128_accum_mul(&d, a3, b[3]);
    secp384k1_u128_accum_mul(&d, a4, b[2]);
    secp384k1_u128_accum_mul(&d, a5, b[1]);
    secp384k1_u128_accum_mul(&d, a6, b[0]);
    secp384k1_u128_accum_mul(&d, c14, R);
    VERIFY_BITS_128(&d, 115);
    t6 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t6, 52);
    VERIFY_BITS_128(&d, 63);

    /* Limb 7: d + p7 */
    secp384k1_u128_accum_mul(&d, a0, b[7]);
    secp384k1_u128_accum_mul(&d, a1, b[6]);
    secp384k1_u128_accum_mul(&d, a2, b[5]);
    secp384k1_u128_accum_mul(&d, a3, b[4]);
    secp384k1_u128_accum_mul(&d, a4, b[3]);
    secp384k1_u128_accum_mul(&d, a5, b[2]);
    secp384k1_u128_accum_mul(&d, a6, b[1]);
    secp384k1_u128_accum_mul(&d, a7, b[0]);
    VERIFY_BITS_128(&d, 115);
    t7 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t7, 52);
    VERIFY_BITS_128(&d, 63);
    tx = t7 >> 20; t7 &= (M >> 32);
    VERIFY_BITS(tx, 32);
    VERIFY_BITS(t7, 20);

    /* Limb 0 & p8 */
    secp384k1_u128_mul(&c, a0, b[0]);
    VERIFY_BITS_128(&c, 112);
    secp384k1_u128_accum_mul(&d, a1, b[7]);
    secp384k1_u128_accum_mul(&d, a2, b[6]);
    secp384k1_u128_accum_mul(&d, a3, b[5]);
    secp384k1_u128_accum_mul(&d, a4, b[4]);
    secp384k1_u128_accum_mul(&d, a5, b[3]);
    secp384k1_u128_accum_mul(&d, a6, b[2]);
    secp384k1_u128_accum_mul(&d, a7, b[1]);
    VERIFY_BITS_128(&d, 115);
    u0 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(u0, 52);
    VERIFY_BITS_128(&d, 63);
    secp384k1_u128_accum_mul(&c, tx, C0);
    secp384k1_u128_accum_mul(&c, u0, R);
    VERIFY_BITS_128(&c, 113);
    r[0] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[0], 52);
    VERIFY_BITS_128(&c, 61);

    /* Limb 1 & p9 */
    secp384k1_u128_accum_mul(&c, a0, b[1]);
    secp384k1_u128_accum_mul(&c, a1, b[0]);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a2, b[7]);
    secp384k1_u128_accum_mul(&d, a3, b[6]);
    secp384k1_u128_accum_mul(&d, a4, b[5]);
    secp384k1_u128_accum_mul(&d, a5, b[4]);
    secp384k1_u128_accum_mul(&d, a6, b[3]);
    secp384k1_u128_accum_mul(&d, a7, b[2]);
    VERIFY_BITS_128(&d, 115);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 114);
    VERIFY_BITS_128(&d, 63);
    r[1] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[1], 52);
    VERIFY_BITS_128(&c, 62);

    /* Limb 2 & p10 */
    secp384k1_u128_accum_mul(&c, a0, b[2]);
    secp384k1_u128_accum_mul(&c, a1, b[1]);
    secp384k1_u128_accum_mul(&c, a2, b[0]);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a3, b[7]);
    secp384k1_u128_accum_mul(&d, a4, b[6]);
    secp384k1_u128_accum_mul(&d, a5, b[5]);
    secp384k1_u128_accum_mul(&d, a6, b[4]);
    secp384k1_u128_accum_mul(&d, a7, b[3]);
    VERIFY_BITS_128(&d, 114);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 62);
    r[2] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[2], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 3 & p11 */
    secp384k1_u128_accum_mul(&c, a0, b[3]);
    secp384k1_u128_accum_mul(&c, a1, b[2]);
    secp384k1_u128_accum_mul(&c, a2, b[1]);
    secp384k1_u128_accum_mul(&c, a3, b[0]);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a4, b[7]);
    secp384k1_u128_accum_mul(&d, a5, b[6]);
    secp384k1_u128_accum_mul(&d, a6, b[5]);
    secp384k1_u128_accum_mul(&d, a7, b[4]);
    VERIFY_BITS_128(&d, 114);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 62);
    r[3] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[3], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 4 & p12 */
    secp384k1_u128_accum_mul(&c, a0, b[4]);
    secp384k1_u128_accum_mul(&c, a1, b[3]);
    secp384k1_u128_accum_mul(&c, a2, b[2]);
    secp384k1_u128_accum_mul(&c, a3, b[1]);
    secp384k1_u128_accum_mul(&c, a4, b[0]);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a5, b[7]);
    secp384k1_u128_accum_mul(&d, a6, b[6]);
    secp384k1_u128_accum_mul(&d, a7, b[5]);
    VERIFY_BITS_128(&d, 113);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 61);
    r[4] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[4], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limbs 5, 6, 7 */
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d), R);
    secp384k1_u128_accum_u64(&c, t5);
    VERIFY_BITS_128(&c, 118);
    r[5] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[5], 52);
    VERIFY_BITS_128(&c, 66);

    secp384k1_u128_accum_u64(&c, t6);
    VERIFY_BITS_128(&c, 66);
    r[6] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[6], 52);
    VERIFY_BITS_128(&c, 14);

    r[7] = secp384k1_u128_to_u64(&c) + t7;
    VERIFY_BITS(r[7], 21);
}

SECP384K1_FORCE_INLINE static void secp384k1_fe_sqr_inner(uint64_t *r, const uint64_t *a) {
    secp384k1_uint128 c, d;
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], a5 = a[5], a6 = a[6], a7 = a[7];
    uint64_t t5, t6, t7, tx, u0, p13_lo, c14;
    const uint64_t M = (uint64_t)0xFFFFFFFFFFFFFULL;
    const uint64_t C0 = (uint64_t)0x18467B5ULL;
    const uint64_t R = C0 << 32;

    VERIFY_BITS(a[0], 56);
    VERIFY_BITS(a[1], 56);
    VERIFY_BITS(a[2], 56);
    VERIFY_BITS(a[3], 56);
    VERIFY_BITS(a[4], 56);
    VERIFY_BITS(a[5], 56);
    VERIFY_BITS(a[6], 56);
    VERIFY_BITS(a[7], 24);

    secp384k1_u128_mul(&c, a6 * 2, a7);
    VERIFY_BITS_128(&c, 81);
    p13_lo = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(p13_lo, 52);
    VERIFY_BITS_128(&c, 29);
    secp384k1_u128_accum_mul(&c, a7, a7);
    VERIFY_BITS_128(&c, 49);
    c14 = secp384k1_u128_to_u64(&c);
    VERIFY_BITS(c14, 49);

    /* Limb 5: p5 + p13_lo * R */
    secp384k1_u128_mul(&d, a0 * 2, a5);
    secp384k1_u128_accum_mul(&d, a1 * 2, a4);
    secp384k1_u128_accum_mul(&d, a2 * 2, a3);
    secp384k1_u128_accum_mul(&d, p13_lo, R);
    VERIFY_BITS_128(&d, 115);
    t5 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t5, 52);
    VERIFY_BITS_128(&d, 63);

    /* Limb 6: d + p6 + c14 * R */
    secp384k1_u128_accum_mul(&d, a0 * 2, a6);
    secp384k1_u128_accum_mul(&d, a1 * 2, a5);
    secp384k1_u128_accum_mul(&d, a2 * 2, a4);
    secp384k1_u128_accum_mul(&d, a3, a3);
    secp384k1_u128_accum_mul(&d, c14, R);
    VERIFY_BITS_128(&d, 115);
    t6 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t6, 52);
    VERIFY_BITS_128(&d, 63);

    /* Limb 7: d + p7 */
    a7 *= 2;
    secp384k1_u128_accum_mul(&d, a0, a7);
    secp384k1_u128_accum_mul(&d, a1 * 2, a6);
    secp384k1_u128_accum_mul(&d, a2 * 2, a5);
    secp384k1_u128_accum_mul(&d, a3 * 2, a4);
    VERIFY_BITS_128(&d, 115);
    t7 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t7, 52);
    VERIFY_BITS_128(&d, 63);
    tx = t7 >> 20; t7 &= (M >> 32);
    VERIFY_BITS(tx, 32);
    VERIFY_BITS(t7, 20);

    /* Limb 0 & p8 */
    secp384k1_u128_mul(&c, a0, a0);
    VERIFY_BITS_128(&c, 112);
    secp384k1_u128_accum_mul(&d, a1, a7);
    secp384k1_u128_accum_mul(&d, a2 * 2, a6);
    secp384k1_u128_accum_mul(&d, a3 * 2, a5);
    secp384k1_u128_accum_mul(&d, a4, a4);
    VERIFY_BITS_128(&d, 115);
    u0 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(u0, 52);
    VERIFY_BITS_128(&d, 63);
    secp384k1_u128_accum_mul(&c, tx, C0);
    secp384k1_u128_accum_mul(&c, u0, R);
    VERIFY_BITS_128(&c, 113);
    r[0] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[0], 52);
    VERIFY_BITS_128(&c, 61);

    /* Limb 1 & p9 */
    a0 *= 2;
    secp384k1_u128_accum_mul(&c, a0, a1);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a2, a7);
    secp384k1_u128_accum_mul(&d, a3 * 2, a6);
    secp384k1_u128_accum_mul(&d, a4 * 2, a5);
    VERIFY_BITS_128(&d, 115);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 114);
    VERIFY_BITS_128(&d, 63);
    r[1] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[1], 52);
    VERIFY_BITS_128(&c, 62);

    /* Limb 2 & p10 */
    secp384k1_u128_accum_mul(&c, a0, a2);
    secp384k1_u128_accum_mul(&c, a1, a1);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a3, a7);
    secp384k1_u128_accum_mul(&d, a4 * 2, a6);
    secp384k1_u128_accum_mul(&d, a5, a5);
    VERIFY_BITS_128(&d, 114);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 62);
    r[2] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[2], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 3 & p11 */
    a1 *= 2;
    secp384k1_u128_accum_mul(&c, a0, a3);
    secp384k1_u128_accum_mul(&c, a1, a2);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a4, a7);
    secp384k1_u128_accum_mul(&d, a5 * 2, a6);
    VERIFY_BITS_128(&d, 114);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 62);
    r[3] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[3], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 4 & p12 */
    secp384k1_u128_accum_mul(&c, a0, a4);
    secp384k1_u128_accum_mul(&c, a1, a3);
    secp384k1_u128_accum_mul(&c, a2, a2);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a5, a7);
    secp384k1_u128_accum_mul(&d, a6, a6);
    VERIFY_BITS_128(&d, 113);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 61);
    r[4] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[4], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limbs 5, 6, 7 */
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d), R);
    secp384k1_u128_accum_u64(&c, t5);
    VERIFY_BITS_128(&c, 118);
    r[5] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[5], 52);
    VERIFY_BITS_128(&c, 66);

    secp384k1_u128_accum_u64(&c, t6);
    VERIFY_BITS_128(&c, 66);
    r[6] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[6], 52);
    VERIFY_BITS_128(&c, 14);

    r[7] = secp384k1_u128_to_u64(&c) + t7;
    VERIFY_BITS(r[7], 21);
}

#undef VERIFY_BITS
#undef VERIFY_BITS_128

#endif /* SECP384K1_FIELD_INNER8X52_IMPL_H */
