/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_FIELD_REPR_IMPL_H
#define SECP384K1_FIELD_REPR_IMPL_H

#include "checkmem.h"
#include "util.h"
#include "field.h"
#include "modinv32_impl.h"

/* p = 2^384 - 0x18467B5:
 * limb 0 = 0x27B984B, limbs 1..13 = 0x3FFFFFF, limb 14 = 0x00FFFFF */

#ifdef VERIFY
static void secp384k1_fe_impl_verify(const secp384k1_fe *a) {
    const uint32_t *d = a->n;
    int m = a->normalized ? 1 : 2 * a->magnitude;
    int i;
    for (i = 0; i < 14; i++) {
        VERIFY_CHECK(d[i] <= 0x3FFFFFFUL * m);
    }
    VERIFY_CHECK(d[14] <= 0x00FFFFFUL * m);
    if (a->normalized) {
        if (d[14] == 0x00FFFFFUL) {
            uint32_t mid = d[13] & d[12] & d[11] & d[10] & d[9] & d[8] & d[7] &
                           d[6] & d[5] & d[4] & d[3] & d[2] & d[1];
            if (mid == 0x3FFFFFFUL) {
                VERIFY_CHECK(d[0] < 0x27B984BUL);
            }
        }
    }
}
#endif

static void secp384k1_fe_impl_get_bounds(secp384k1_fe *r, int m) {
    int i;
    for (i = 0; i < 14; i++) {
        r->n[i] = 0x3FFFFFFUL * 2 * m;
    }
    r->n[14] = 0x00FFFFFUL * 2 * m;
}

static void secp384k1_fe_impl_normalize(secp384k1_fe *r) {
    uint32_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3], t4 = r->n[4],
             t5 = r->n[5], t6 = r->n[6], t7 = r->n[7], t8 = r->n[8], t9 = r->n[9],
             t10 = r->n[10], t11 = r->n[11], t12 = r->n[12], t13 = r->n[13], t14 = r->n[14];
    uint32_t m;
    uint64_t acc;
    uint32_t x = t14 >> 20; t14 &= 0x00FFFFFUL;

    acc = (uint64_t)t0 + (uint64_t)x * 0x18467B5UL;
    t0 = (uint32_t)acc & 0x3FFFFFFUL;
    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL; m = t1;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL; m &= t2;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL; m &= t3;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL; m &= t4;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL; m &= t5;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL; m &= t6;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL; m &= t7;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL; m &= t8;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL; m &= t9;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL; m &= t10;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL; m &= t11;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL; m &= t12;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL; m &= t13;

    VERIFY_CHECK(t14 >> 21 == 0);

    x = (t14 >> 20) | ((t14 == 0x00FFFFFUL) & (m == 0x3FFFFFFUL) & (t0 >= 0x27B984BUL));

    t0 += x * 0x18467B5UL;
    t1 += (t0 >> 26); t0 &= 0x3FFFFFFUL;
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL;

    VERIFY_CHECK(t14 >> 20 == x);

    t14 &= 0x00FFFFFUL;

    r->n[0] = t0; r->n[1] = t1; r->n[2] = t2; r->n[3] = t3; r->n[4] = t4;
    r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8; r->n[9] = t9;
    r->n[10] = t10; r->n[11] = t11; r->n[12] = t12; r->n[13] = t13; r->n[14] = t14;
}

static void secp384k1_fe_impl_normalize_weak(secp384k1_fe *r) {
    uint32_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3], t4 = r->n[4],
             t5 = r->n[5], t6 = r->n[6], t7 = r->n[7], t8 = r->n[8], t9 = r->n[9],
             t10 = r->n[10], t11 = r->n[11], t12 = r->n[12], t13 = r->n[13], t14 = r->n[14];
    uint64_t acc;
    uint32_t x = t14 >> 20; t14 &= 0x00FFFFFUL;

    acc = (uint64_t)t0 + (uint64_t)x * 0x18467B5UL;
    t0 = (uint32_t)acc & 0x3FFFFFFUL;
    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL;

    VERIFY_CHECK(t14 >> 21 == 0);

    r->n[0] = t0; r->n[1] = t1; r->n[2] = t2; r->n[3] = t3; r->n[4] = t4;
    r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8; r->n[9] = t9;
    r->n[10] = t10; r->n[11] = t11; r->n[12] = t12; r->n[13] = t13; r->n[14] = t14;
}

static void secp384k1_fe_impl_normalize_var(secp384k1_fe *r) {
    uint32_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3], t4 = r->n[4],
             t5 = r->n[5], t6 = r->n[6], t7 = r->n[7], t8 = r->n[8], t9 = r->n[9],
             t10 = r->n[10], t11 = r->n[11], t12 = r->n[12], t13 = r->n[13], t14 = r->n[14];
    uint32_t m;
    uint64_t acc;
    uint32_t x = t14 >> 20; t14 &= 0x00FFFFFUL;

    acc = (uint64_t)t0 + (uint64_t)x * 0x18467B5UL;
    t0 = (uint32_t)acc & 0x3FFFFFFUL;
    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL; m = t1;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL; m &= t2;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL; m &= t3;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL; m &= t4;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL; m &= t5;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL; m &= t6;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL; m &= t7;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL; m &= t8;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL; m &= t9;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL; m &= t10;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL; m &= t11;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL; m &= t12;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL; m &= t13;

    VERIFY_CHECK(t14 >> 21 == 0);

    x = (t14 >> 20) | ((t14 == 0x00FFFFFUL) & (m == 0x3FFFFFFUL) & (t0 >= 0x27B984BUL));

    if (x) {
        t0 += 0x18467B5UL;
        t1 += (t0 >> 26); t0 &= 0x3FFFFFFUL;
        t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL;
        t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL;
        t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL;
        t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL;
        t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL;
        t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL;
        t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL;
        t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL;
        t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL;
        t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL;
        t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL;
        t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL;
        t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL;

        VERIFY_CHECK(t14 >> 20 == x);

        t14 &= 0x00FFFFFUL;
    }

    r->n[0] = t0; r->n[1] = t1; r->n[2] = t2; r->n[3] = t3; r->n[4] = t4;
    r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8; r->n[9] = t9;
    r->n[10] = t10; r->n[11] = t11; r->n[12] = t12; r->n[13] = t13; r->n[14] = t14;
}

static int secp384k1_fe_impl_normalizes_to_zero(const secp384k1_fe *r) {
    uint32_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3], t4 = r->n[4],
             t5 = r->n[5], t6 = r->n[6], t7 = r->n[7], t8 = r->n[8], t9 = r->n[9],
             t10 = r->n[10], t11 = r->n[11], t12 = r->n[12], t13 = r->n[13], t14 = r->n[14];
    uint32_t z0, z1;
    uint64_t acc;
    uint32_t x = t14 >> 20; t14 &= 0x00FFFFFUL;

    acc = (uint64_t)t0 + (uint64_t)x * 0x18467B5UL;
    t0 = (uint32_t)acc & 0x3FFFFFFUL; z0 = t0; z1 = t0 ^ 0x18467B4UL;
    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL; z0 |= t1; z1 &= t1;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL; z0 |= t2; z1 &= t2;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL; z0 |= t3; z1 &= t3;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL; z0 |= t4; z1 &= t4;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL; z0 |= t5; z1 &= t5;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL; z0 |= t6; z1 &= t6;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL; z0 |= t7; z1 &= t7;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL; z0 |= t8; z1 &= t8;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL; z0 |= t9; z1 &= t9;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL; z0 |= t10; z1 &= t10;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL; z0 |= t11; z1 &= t11;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL; z0 |= t12; z1 &= t12;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL; z0 |= t13; z1 &= t13;
                                            z0 |= t14; z1 &= t14 ^ 0x3F00000UL;

    VERIFY_CHECK(t14 >> 21 == 0);

    return (z0 == 0) | (z1 == 0x3FFFFFFUL);
}

static int secp384k1_fe_impl_normalizes_to_zero_var(const secp384k1_fe *r) {
    uint32_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14;
    uint32_t z0, z1;
    uint32_t x;
    uint64_t acc;

    t0 = r->n[0];
    t14 = r->n[14];

    x = t14 >> 20;
    acc = (uint64_t)t0 + (uint64_t)x * 0x18467B5UL;

    z0 = (uint32_t)acc & 0x3FFFFFFUL;
    z1 = z0 ^ 0x18467B4UL;

    if ((z0 != 0UL) & (z1 != 0x3FFFFFFUL)) {
        return 0;
    }

    t1 = r->n[1]; t2 = r->n[2]; t3 = r->n[3]; t4 = r->n[4];
    t5 = r->n[5]; t6 = r->n[6]; t7 = r->n[7]; t8 = r->n[8];
    t9 = r->n[9]; t10 = r->n[10]; t11 = r->n[11]; t12 = r->n[12]; t13 = r->n[13];

    t14 &= 0x00FFFFFUL;

    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL; z0 |= t1; z1 &= t1;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL; z0 |= t2; z1 &= t2;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL; z0 |= t3; z1 &= t3;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL; z0 |= t4; z1 &= t4;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL; z0 |= t5; z1 &= t5;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL; z0 |= t6; z1 &= t6;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL; z0 |= t7; z1 &= t7;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL; z0 |= t8; z1 &= t8;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL; z0 |= t9; z1 &= t9;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL; z0 |= t10; z1 &= t10;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL; z0 |= t11; z1 &= t11;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL; z0 |= t12; z1 &= t12;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL; z0 |= t13; z1 &= t13;
                                            z0 |= t14; z1 &= t14 ^ 0x3F00000UL;

    VERIFY_CHECK(t14 >> 21 == 0);

    return (z0 == 0) | (z1 == 0x3FFFFFFUL);
}

SECP384K1_INLINE static void secp384k1_fe_impl_set_int_unchecked(secp384k1_fe *r, int a) {
    int i;
    r->n[0] = a;
    for (i = 1; i < 15; i++) {
        r->n[i] = 0;
    }
}

SECP384K1_INLINE static int secp384k1_fe_impl_is_zero(const secp384k1_fe *a) {
    const uint32_t *t = a->n;
    return (t[0] | t[1] | t[2] | t[3] | t[4] | t[5] | t[6] | t[7] |
            t[8] | t[9] | t[10] | t[11] | t[12] | t[13] | t[14]) == 0;
}

SECP384K1_INLINE static int secp384k1_fe_impl_is_odd(const secp384k1_fe *a) {
    return a->n[0] & 1;
}

static int secp384k1_fe_impl_cmp_var(const secp384k1_fe *a, const secp384k1_fe *b) {
    int i;
    for (i = 14; i >= 0; i--) {
        if (a->n[i] > b->n[i]) {
            return 1;
        }
        if (a->n[i] < b->n[i]) {
            return -1;
        }
    }
    return 0;
}

static void secp384k1_fe_impl_set_b48_mod(secp384k1_fe *r, const unsigned char *a) {
    r->n[0]  = (uint32_t)a[47] | ((uint32_t)a[46] << 8) | ((uint32_t)a[45] << 16) | ((uint32_t)(a[44] & 0x3) << 24);
    r->n[1]  = (uint32_t)((a[44] >> 2) & 0x3f) | ((uint32_t)a[43] << 6) | ((uint32_t)a[42] << 14) | ((uint32_t)(a[41] & 0xf) << 22);
    r->n[2]  = (uint32_t)((a[41] >> 4) & 0xf) | ((uint32_t)a[40] << 4) | ((uint32_t)a[39] << 12) | ((uint32_t)(a[38] & 0x3f) << 20);
    r->n[3]  = (uint32_t)((a[38] >> 6) & 0x3) | ((uint32_t)a[37] << 2) | ((uint32_t)a[36] << 10) | ((uint32_t)a[35] << 18);

    r->n[4]  = (uint32_t)a[34] | ((uint32_t)a[33] << 8) | ((uint32_t)a[32] << 16) | ((uint32_t)(a[31] & 0x3) << 24);
    r->n[5]  = (uint32_t)((a[31] >> 2) & 0x3f) | ((uint32_t)a[30] << 6) | ((uint32_t)a[29] << 14) | ((uint32_t)(a[28] & 0xf) << 22);
    r->n[6]  = (uint32_t)((a[28] >> 4) & 0xf) | ((uint32_t)a[27] << 4) | ((uint32_t)a[26] << 12) | ((uint32_t)(a[25] & 0x3f) << 20);
    r->n[7]  = (uint32_t)((a[25] >> 6) & 0x3) | ((uint32_t)a[24] << 2) | ((uint32_t)a[23] << 10) | ((uint32_t)a[22] << 18);

    r->n[8]  = (uint32_t)a[21] | ((uint32_t)a[20] << 8) | ((uint32_t)a[19] << 16) | ((uint32_t)(a[18] & 0x3) << 24);
    r->n[9]  = (uint32_t)((a[18] >> 2) & 0x3f) | ((uint32_t)a[17] << 6) | ((uint32_t)a[16] << 14) | ((uint32_t)(a[15] & 0xf) << 22);
    r->n[10] = (uint32_t)((a[15] >> 4) & 0xf) | ((uint32_t)a[14] << 4) | ((uint32_t)a[13] << 12) | ((uint32_t)(a[12] & 0x3f) << 20);
    r->n[11] = (uint32_t)((a[12] >> 6) & 0x3) | ((uint32_t)a[11] << 2) | ((uint32_t)a[10] << 10) | ((uint32_t)a[9] << 18);

    r->n[12] = (uint32_t)a[8] | ((uint32_t)a[7] << 8) | ((uint32_t)a[6] << 16) | ((uint32_t)(a[5] & 0x3) << 24);
    r->n[13] = (uint32_t)((a[5] >> 2) & 0x3f) | ((uint32_t)a[4] << 6) | ((uint32_t)a[3] << 14) | ((uint32_t)(a[2] & 0xf) << 22);
    r->n[14] = (uint32_t)((a[2] >> 4) & 0xf) | ((uint32_t)a[1] << 4) | ((uint32_t)a[0] << 12);
}

static int secp384k1_fe_impl_set_b48_limit(secp384k1_fe *r, const unsigned char *a) {
    secp384k1_fe_impl_set_b48_mod(r, a);
    return !((r->n[14] == 0x00FFFFFUL) &
             ((r->n[13] & r->n[12] & r->n[11] & r->n[10] & r->n[9] & r->n[8] & r->n[7] &
               r->n[6] & r->n[5] & r->n[4] & r->n[3] & r->n[2] & r->n[1]) == 0x3FFFFFFUL) &
             (r->n[0] >= 0x27B984BUL));
}

static void secp384k1_fe_impl_get_b48(unsigned char *r, const secp384k1_fe *a) {
    secp384k1_write_be32(&r[0],  (a->n[14] << 12) | (a->n[13] >> 14));
    secp384k1_write_be32(&r[4],  (a->n[13] << 18) | (a->n[12] >> 8));
    secp384k1_write_be32(&r[8],  (a->n[12] << 24) | (a->n[11] >> 2));
    secp384k1_write_be32(&r[12], (a->n[11] << 30) | (a->n[10] << 4) | (a->n[9] >> 22));
    secp384k1_write_be32(&r[16], (a->n[9]  << 10) | (a->n[8]  >> 16));
    secp384k1_write_be32(&r[20], (a->n[8]  << 16) | (a->n[7]  >> 10));
    secp384k1_write_be32(&r[24], (a->n[7]  << 22) | (a->n[6]  >> 4));
    secp384k1_write_be32(&r[28], (a->n[6]  << 28) | (a->n[5]  << 2) | (a->n[4] >> 24));
    secp384k1_write_be32(&r[32], (a->n[4]  << 8)  | (a->n[3]  >> 18));
    secp384k1_write_be32(&r[36], (a->n[3]  << 14) | (a->n[2]  >> 12));
    secp384k1_write_be32(&r[40], (a->n[2]  << 20) | (a->n[1]  >> 6));
    secp384k1_write_be32(&r[44], (a->n[1]  << 26) | a->n[0]);
}

SECP384K1_INLINE static void secp384k1_fe_impl_negate_unchecked(secp384k1_fe *r, const secp384k1_fe *a, int m) {
    /* Represent 2 * (m + 1) * p borrowing b1 = (3 * m + 1) >> 2 from limb 1 into limb 0
     * so every limb minuend lies in [2 * m * M_i, 2 * (m + 1) * M_i] for all m in [0..31]. */
    const uint32_t b1 = (uint32_t)(3 * m + 1) >> 2;
    const uint32_t B0 = 0x27B984BUL * 2 * (uint32_t)(m + 1) + (b1 << 26);
    const uint32_t B1 = 0x3FFFFFFUL * 2 * (uint32_t)(m + 1) - b1;
    const uint32_t BM = 0x3FFFFFFUL * 2 * (uint32_t)(m + 1);
    const uint32_t BT = 0x00FFFFFUL * 2 * (uint32_t)(m + 1);

    VERIFY_CHECK(B0 >= 0x3FFFFFFUL * 2 * (uint32_t)m && B0 <= BM);
    VERIFY_CHECK(B1 >= 0x3FFFFFFUL * 2 * (uint32_t)m && B1 <= BM);

    r->n[0]  = B0 - a->n[0];
    r->n[1]  = B1 - a->n[1];
    r->n[2]  = BM - a->n[2];
    r->n[3]  = BM - a->n[3];
    r->n[4]  = BM - a->n[4];
    r->n[5]  = BM - a->n[5];
    r->n[6]  = BM - a->n[6];
    r->n[7]  = BM - a->n[7];
    r->n[8]  = BM - a->n[8];
    r->n[9]  = BM - a->n[9];
    r->n[10] = BM - a->n[10];
    r->n[11] = BM - a->n[11];
    r->n[12] = BM - a->n[12];
    r->n[13] = BM - a->n[13];
    r->n[14] = BT - a->n[14];
}

SECP384K1_INLINE static void secp384k1_fe_impl_mul_int_unchecked(secp384k1_fe *r, int a) {
    int i;
    for (i = 0; i < 15; i++) {
        r->n[i] *= a;
    }
}

SECP384K1_INLINE static void secp384k1_fe_impl_add(secp384k1_fe *r, const secp384k1_fe *a) {
    int i;
    for (i = 0; i < 15; i++) {
        r->n[i] += a->n[i];
    }
}

SECP384K1_INLINE static void secp384k1_fe_impl_add_int(secp384k1_fe *r, int a) {
    r->n[0] += a;
}

#define VERIFY_BITS(x, n) VERIFY_CHECK(((x) >> (n)) == 0)

SECP384K1_INLINE static void secp384k1_fe_mul_inner(uint32_t *r, const uint32_t *a, const uint32_t * SECP384K1_RESTRICT b) {
    uint64_t c, d;
    uint64_t u0, u1, u2, u3, u4, u5, u6, u7, u8, u9, u10, u11, u12, u13;
    uint32_t t14, t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12;
    const uint32_t M = 0x3FFFFFFUL;
    const uint32_t C0 = 0x18467B5UL;
    const uint32_t R0 = 0x119ED40UL; /* (C0 << 6) & M */
    const uint32_t R1 = 0x18UL;      /* (C0 << 6) >> 26 */
    int i;

    for (i = 0; i < 14; i++) {
        VERIFY_BITS(a[i], 30);
        VERIFY_BITS(b[i], 30);
    }
    VERIFY_BITS(a[14], 24);
    VERIFY_BITS(b[14], 24);

    d  = (uint64_t)a[0] * b[14] + (uint64_t)a[1] * b[13] + (uint64_t)a[2] * b[12]
       + (uint64_t)a[3] * b[11] + (uint64_t)a[4] * b[10] + (uint64_t)a[5] * b[9]
       + (uint64_t)a[6] * b[8]  + (uint64_t)a[7] * b[7]  + (uint64_t)a[8] * b[6]
       + (uint64_t)a[9] * b[5]  + (uint64_t)a[10] * b[4] + (uint64_t)a[11] * b[3]
       + (uint64_t)a[12] * b[2] + (uint64_t)a[13] * b[1] + (uint64_t)a[14] * b[0];
    t14 = (uint32_t)d & M; d >>= 26;

    c  = (uint64_t)a[0] * b[0];
    d += (uint64_t)a[1] * b[14] + (uint64_t)a[2] * b[13] + (uint64_t)a[3] * b[12]
       + (uint64_t)a[4] * b[11] + (uint64_t)a[5] * b[10] + (uint64_t)a[6] * b[9]
       + (uint64_t)a[7] * b[8]  + (uint64_t)a[8] * b[7]  + (uint64_t)a[9] * b[6]
       + (uint64_t)a[10] * b[5] + (uint64_t)a[11] * b[4] + (uint64_t)a[12] * b[3]
       + (uint64_t)a[13] * b[2] + (uint64_t)a[14] * b[1];
    u0 = d & M; d >>= 26; c += u0 * R0;
    t0 = (uint32_t)c & M; c >>= 26; c += u0 * R1;

    c += (uint64_t)a[0] * b[1] + (uint64_t)a[1] * b[0];
    d += (uint64_t)a[2] * b[14] + (uint64_t)a[3] * b[13] + (uint64_t)a[4] * b[12]
       + (uint64_t)a[5] * b[11] + (uint64_t)a[6] * b[10] + (uint64_t)a[7] * b[9]
       + (uint64_t)a[8] * b[8]  + (uint64_t)a[9] * b[7]  + (uint64_t)a[10] * b[6]
       + (uint64_t)a[11] * b[5] + (uint64_t)a[12] * b[4] + (uint64_t)a[13] * b[3]
       + (uint64_t)a[14] * b[2];
    u1 = d & M; d >>= 26; c += u1 * R0;
    t1 = (uint32_t)c & M; c >>= 26; c += u1 * R1;

    c += (uint64_t)a[0] * b[2] + (uint64_t)a[1] * b[1] + (uint64_t)a[2] * b[0];
    d += (uint64_t)a[3] * b[14] + (uint64_t)a[4] * b[13] + (uint64_t)a[5] * b[12]
       + (uint64_t)a[6] * b[11] + (uint64_t)a[7] * b[10] + (uint64_t)a[8] * b[9]
       + (uint64_t)a[9] * b[8]  + (uint64_t)a[10] * b[7] + (uint64_t)a[11] * b[6]
       + (uint64_t)a[12] * b[5] + (uint64_t)a[13] * b[4] + (uint64_t)a[14] * b[3];
    u2 = d & M; d >>= 26; c += u2 * R0;
    t2 = (uint32_t)c & M; c >>= 26; c += u2 * R1;

    c += (uint64_t)a[0] * b[3] + (uint64_t)a[1] * b[2] + (uint64_t)a[2] * b[1] + (uint64_t)a[3] * b[0];
    d += (uint64_t)a[4] * b[14] + (uint64_t)a[5] * b[13] + (uint64_t)a[6] * b[12]
       + (uint64_t)a[7] * b[11] + (uint64_t)a[8] * b[10] + (uint64_t)a[9] * b[9]
       + (uint64_t)a[10] * b[8] + (uint64_t)a[11] * b[7] + (uint64_t)a[12] * b[6]
       + (uint64_t)a[13] * b[5] + (uint64_t)a[14] * b[4];
    u3 = d & M; d >>= 26; c += u3 * R0;
    t3 = (uint32_t)c & M; c >>= 26; c += u3 * R1;

    c += (uint64_t)a[0] * b[4] + (uint64_t)a[1] * b[3] + (uint64_t)a[2] * b[2] + (uint64_t)a[3] * b[1] + (uint64_t)a[4] * b[0];
    d += (uint64_t)a[5] * b[14] + (uint64_t)a[6] * b[13] + (uint64_t)a[7] * b[12]
       + (uint64_t)a[8] * b[11] + (uint64_t)a[9] * b[10] + (uint64_t)a[10] * b[9]
       + (uint64_t)a[11] * b[8] + (uint64_t)a[12] * b[7] + (uint64_t)a[13] * b[6]
       + (uint64_t)a[14] * b[5];
    u4 = d & M; d >>= 26; c += u4 * R0;
    t4 = (uint32_t)c & M; c >>= 26; c += u4 * R1;

    c += (uint64_t)a[0] * b[5] + (uint64_t)a[1] * b[4] + (uint64_t)a[2] * b[3]
       + (uint64_t)a[3] * b[2] + (uint64_t)a[4] * b[1] + (uint64_t)a[5] * b[0];
    d += (uint64_t)a[6] * b[14] + (uint64_t)a[7] * b[13] + (uint64_t)a[8] * b[12]
       + (uint64_t)a[9] * b[11] + (uint64_t)a[10] * b[10] + (uint64_t)a[11] * b[9]
       + (uint64_t)a[12] * b[8] + (uint64_t)a[13] * b[7] + (uint64_t)a[14] * b[6];
    u5 = d & M; d >>= 26; c += u5 * R0;
    t5 = (uint32_t)c & M; c >>= 26; c += u5 * R1;

    c += (uint64_t)a[0] * b[6] + (uint64_t)a[1] * b[5] + (uint64_t)a[2] * b[4]
       + (uint64_t)a[3] * b[3] + (uint64_t)a[4] * b[2] + (uint64_t)a[5] * b[1] + (uint64_t)a[6] * b[0];
    d += (uint64_t)a[7] * b[14] + (uint64_t)a[8] * b[13] + (uint64_t)a[9] * b[12]
       + (uint64_t)a[10] * b[11] + (uint64_t)a[11] * b[10] + (uint64_t)a[12] * b[9]
       + (uint64_t)a[13] * b[8] + (uint64_t)a[14] * b[7];
    u6 = d & M; d >>= 26; c += u6 * R0;
    t6 = (uint32_t)c & M; c >>= 26; c += u6 * R1;

    c += (uint64_t)a[0] * b[7] + (uint64_t)a[1] * b[6] + (uint64_t)a[2] * b[5] + (uint64_t)a[3] * b[4]
       + (uint64_t)a[4] * b[3] + (uint64_t)a[5] * b[2] + (uint64_t)a[6] * b[1] + (uint64_t)a[7] * b[0];
    d += (uint64_t)a[8] * b[14] + (uint64_t)a[9] * b[13] + (uint64_t)a[10] * b[12]
       + (uint64_t)a[11] * b[11] + (uint64_t)a[12] * b[10] + (uint64_t)a[13] * b[9]
       + (uint64_t)a[14] * b[8];
    u7 = d & M; d >>= 26; c += u7 * R0;
    t7 = (uint32_t)c & M; c >>= 26; c += u7 * R1;

    c += (uint64_t)a[0] * b[8] + (uint64_t)a[1] * b[7] + (uint64_t)a[2] * b[6]
       + (uint64_t)a[3] * b[5] + (uint64_t)a[4] * b[4] + (uint64_t)a[5] * b[3]
       + (uint64_t)a[6] * b[2] + (uint64_t)a[7] * b[1] + (uint64_t)a[8] * b[0];
    d += (uint64_t)a[9] * b[14] + (uint64_t)a[10] * b[13] + (uint64_t)a[11] * b[12]
       + (uint64_t)a[12] * b[11] + (uint64_t)a[13] * b[10] + (uint64_t)a[14] * b[9];
    u8 = d & M; d >>= 26; c += u8 * R0;
    t8 = (uint32_t)c & M; c >>= 26; c += u8 * R1;

    c += (uint64_t)a[0] * b[9] + (uint64_t)a[1] * b[8] + (uint64_t)a[2] * b[7] + (uint64_t)a[3] * b[6]
       + (uint64_t)a[4] * b[5] + (uint64_t)a[5] * b[4] + (uint64_t)a[6] * b[3] + (uint64_t)a[7] * b[2]
       + (uint64_t)a[8] * b[1] + (uint64_t)a[9] * b[0];
    d += (uint64_t)a[10] * b[14] + (uint64_t)a[11] * b[13] + (uint64_t)a[12] * b[12]
       + (uint64_t)a[13] * b[11] + (uint64_t)a[14] * b[10];
    u9 = d & M; d >>= 26; c += u9 * R0;
    t9 = (uint32_t)c & M; c >>= 26; c += u9 * R1;

    c += (uint64_t)a[0] * b[10] + (uint64_t)a[1] * b[9] + (uint64_t)a[2] * b[8] + (uint64_t)a[3] * b[7]
       + (uint64_t)a[4] * b[6]  + (uint64_t)a[5] * b[5] + (uint64_t)a[6] * b[4] + (uint64_t)a[7] * b[3]
       + (uint64_t)a[8] * b[2]  + (uint64_t)a[9] * b[1] + (uint64_t)a[10] * b[0];
    d += (uint64_t)a[11] * b[14] + (uint64_t)a[12] * b[13] + (uint64_t)a[13] * b[12] + (uint64_t)a[14] * b[11];
    u10 = d & M; d >>= 26; c += u10 * R0;
    t10 = (uint32_t)c & M; c >>= 26; c += u10 * R1;

    c += (uint64_t)a[0] * b[11] + (uint64_t)a[1] * b[10] + (uint64_t)a[2] * b[9] + (uint64_t)a[3] * b[8]
       + (uint64_t)a[4] * b[7]  + (uint64_t)a[5] * b[6]  + (uint64_t)a[6] * b[5] + (uint64_t)a[7] * b[4]
       + (uint64_t)a[8] * b[3]  + (uint64_t)a[9] * b[2]  + (uint64_t)a[10] * b[1] + (uint64_t)a[11] * b[0];
    d += (uint64_t)a[12] * b[14] + (uint64_t)a[13] * b[13] + (uint64_t)a[14] * b[12];
    u11 = d & M; d >>= 26; c += u11 * R0;
    t11 = (uint32_t)c & M; c >>= 26; c += u11 * R1;

    c += (uint64_t)a[0] * b[12] + (uint64_t)a[1] * b[11] + (uint64_t)a[2] * b[10] + (uint64_t)a[3] * b[9]
       + (uint64_t)a[4] * b[8]  + (uint64_t)a[5] * b[7]  + (uint64_t)a[6] * b[6]  + (uint64_t)a[7] * b[5]
       + (uint64_t)a[8] * b[4]  + (uint64_t)a[9] * b[3]  + (uint64_t)a[10] * b[2] + (uint64_t)a[11] * b[1]
       + (uint64_t)a[12] * b[0];
    d += (uint64_t)a[13] * b[14] + (uint64_t)a[14] * b[13];
    u12 = d & M; d >>= 26; c += u12 * R0;
    t12 = (uint32_t)c & M; c >>= 26; c += u12 * R1;

    c += (uint64_t)a[0] * b[13] + (uint64_t)a[1] * b[12] + (uint64_t)a[2] * b[11] + (uint64_t)a[3] * b[10]
       + (uint64_t)a[4] * b[9]  + (uint64_t)a[5] * b[8]  + (uint64_t)a[6] * b[7]  + (uint64_t)a[7] * b[6]
       + (uint64_t)a[8] * b[5]  + (uint64_t)a[9] * b[4]  + (uint64_t)a[10] * b[3] + (uint64_t)a[11] * b[2]
       + (uint64_t)a[12] * b[1] + (uint64_t)a[13] * b[0];
    d += (uint64_t)a[14] * b[14];
    u13 = d & M; d >>= 26; c += u13 * R0;
    VERIFY_CHECK(c <= (uint64_t)0xE00467795FFFFFFFULL);

    r[3] = t3; r[4] = t4; r[5] = t5; r[6] = t6; r[7] = t7;
    r[8] = t8; r[9] = t9; r[10] = t10; r[11] = t11; r[12] = t12;

    r[13] = (uint32_t)c & M; c >>= 26; c += u13 * R1;
    VERIFY_BITS(c, 38);
    c += d * R0 + t14;
    VERIFY_BITS(c, 47);
    r[14] = (uint32_t)c & (M >> 6); c >>= 20; c += d * (R1 << 6);
    VERIFY_BITS(r[14], 20);
    VERIFY_BITS(c, 33);

    d = c * C0 + t0;
    VERIFY_BITS(d, 58);
    r[0] = (uint32_t)d & M; d >>= 26;
    d += t1;
    VERIFY_BITS(d, 32);
    r[1] = (uint32_t)d & M; d >>= 26;
    d += t2;
    VERIFY_CHECK(d <= 0x4000024ULL);
    r[2] = (uint32_t)d;
}

SECP384K1_INLINE static void secp384k1_fe_sqr_inner(uint32_t *r, const uint32_t *a) {
    uint64_t c, d;
    uint64_t u0, u1, u2, u3, u4, u5, u6, u7, u8, u9, u10, u11, u12, u13;
    uint32_t t14, t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12;
    const uint32_t M = 0x3FFFFFFUL;
    const uint32_t C0 = 0x18467B5UL;
    const uint32_t R0 = 0x119ED40UL;
    const uint32_t R1 = 0x18UL;
    int i;

    for (i = 0; i < 14; i++) {
        VERIFY_BITS(a[i], 30);
    }
    VERIFY_BITS(a[14], 24);

    d  = (uint64_t)(a[0] * 2) * a[14] + (uint64_t)(a[1] * 2) * a[13]
       + (uint64_t)(a[2] * 2) * a[12] + (uint64_t)(a[3] * 2) * a[11]
       + (uint64_t)(a[4] * 2) * a[10] + (uint64_t)(a[5] * 2) * a[9]
       + (uint64_t)(a[6] * 2) * a[8]  + (uint64_t)a[7] * a[7];
    t14 = (uint32_t)d & M; d >>= 26;

    c  = (uint64_t)a[0] * a[0];
    d += (uint64_t)(a[1] * 2) * a[14] + (uint64_t)(a[2] * 2) * a[13]
       + (uint64_t)(a[3] * 2) * a[12] + (uint64_t)(a[4] * 2) * a[11]
       + (uint64_t)(a[5] * 2) * a[10] + (uint64_t)(a[6] * 2) * a[9]
       + (uint64_t)(a[7] * 2) * a[8];
    u0 = d & M; d >>= 26; c += u0 * R0;
    t0 = (uint32_t)c & M; c >>= 26; c += u0 * R1;

    c += (uint64_t)(a[0] * 2) * a[1];
    d += (uint64_t)(a[2] * 2) * a[14] + (uint64_t)(a[3] * 2) * a[13]
       + (uint64_t)(a[4] * 2) * a[12] + (uint64_t)(a[5] * 2) * a[11]
       + (uint64_t)(a[6] * 2) * a[10] + (uint64_t)(a[7] * 2) * a[9]
       + (uint64_t)a[8] * a[8];
    u1 = d & M; d >>= 26; c += u1 * R0;
    t1 = (uint32_t)c & M; c >>= 26; c += u1 * R1;

    c += (uint64_t)(a[0] * 2) * a[2] + (uint64_t)a[1] * a[1];
    d += (uint64_t)(a[3] * 2) * a[14] + (uint64_t)(a[4] * 2) * a[13]
       + (uint64_t)(a[5] * 2) * a[12] + (uint64_t)(a[6] * 2) * a[11]
       + (uint64_t)(a[7] * 2) * a[10] + (uint64_t)(a[8] * 2) * a[9];
    u2 = d & M; d >>= 26; c += u2 * R0;
    t2 = (uint32_t)c & M; c >>= 26; c += u2 * R1;

    c += (uint64_t)(a[0] * 2) * a[3] + (uint64_t)(a[1] * 2) * a[2];
    d += (uint64_t)(a[4] * 2) * a[14] + (uint64_t)(a[5] * 2) * a[13]
       + (uint64_t)(a[6] * 2) * a[12] + (uint64_t)(a[7] * 2) * a[11]
       + (uint64_t)(a[8] * 2) * a[10] + (uint64_t)a[9] * a[9];
    u3 = d & M; d >>= 26; c += u3 * R0;
    t3 = (uint32_t)c & M; c >>= 26; c += u3 * R1;

    c += (uint64_t)(a[0] * 2) * a[4] + (uint64_t)(a[1] * 2) * a[3] + (uint64_t)a[2] * a[2];
    d += (uint64_t)(a[5] * 2) * a[14] + (uint64_t)(a[6] * 2) * a[13]
       + (uint64_t)(a[7] * 2) * a[12] + (uint64_t)(a[8] * 2) * a[11]
       + (uint64_t)(a[9] * 2) * a[10];
    u4 = d & M; d >>= 26; c += u4 * R0;
    t4 = (uint32_t)c & M; c >>= 26; c += u4 * R1;

    c += (uint64_t)(a[0] * 2) * a[5] + (uint64_t)(a[1] * 2) * a[4] + (uint64_t)(a[2] * 2) * a[3];
    d += (uint64_t)(a[6] * 2) * a[14] + (uint64_t)(a[7] * 2) * a[13]
       + (uint64_t)(a[8] * 2) * a[12] + (uint64_t)(a[9] * 2) * a[11]
       + (uint64_t)a[10] * a[10];
    u5 = d & M; d >>= 26; c += u5 * R0;
    t5 = (uint32_t)c & M; c >>= 26; c += u5 * R1;

    c += (uint64_t)(a[0] * 2) * a[6] + (uint64_t)(a[1] * 2) * a[5]
       + (uint64_t)(a[2] * 2) * a[4] + (uint64_t)a[3] * a[3];
    d += (uint64_t)(a[7] * 2) * a[14] + (uint64_t)(a[8] * 2) * a[13]
       + (uint64_t)(a[9] * 2) * a[12] + (uint64_t)(a[10] * 2) * a[11];
    u6 = d & M; d >>= 26; c += u6 * R0;
    t6 = (uint32_t)c & M; c >>= 26; c += u6 * R1;

    c += (uint64_t)(a[0] * 2) * a[7] + (uint64_t)(a[1] * 2) * a[6]
       + (uint64_t)(a[2] * 2) * a[5] + (uint64_t)(a[3] * 2) * a[4];
    d += (uint64_t)(a[8] * 2) * a[14] + (uint64_t)(a[9] * 2) * a[13]
       + (uint64_t)(a[10] * 2) * a[12] + (uint64_t)a[11] * a[11];
    u7 = d & M; d >>= 26; c += u7 * R0;
    t7 = (uint32_t)c & M; c >>= 26; c += u7 * R1;

    c += (uint64_t)(a[0] * 2) * a[8] + (uint64_t)(a[1] * 2) * a[7]
       + (uint64_t)(a[2] * 2) * a[6] + (uint64_t)(a[3] * 2) * a[5] + (uint64_t)a[4] * a[4];
    d += (uint64_t)(a[9] * 2) * a[14] + (uint64_t)(a[10] * 2) * a[13]
       + (uint64_t)(a[11] * 2) * a[12];
    u8 = d & M; d >>= 26; c += u8 * R0;
    t8 = (uint32_t)c & M; c >>= 26; c += u8 * R1;

    c += (uint64_t)(a[0] * 2) * a[9] + (uint64_t)(a[1] * 2) * a[8]
       + (uint64_t)(a[2] * 2) * a[7] + (uint64_t)(a[3] * 2) * a[6] + (uint64_t)(a[4] * 2) * a[5];
    d += (uint64_t)(a[10] * 2) * a[14] + (uint64_t)(a[11] * 2) * a[13] + (uint64_t)a[12] * a[12];
    u9 = d & M; d >>= 26; c += u9 * R0;
    t9 = (uint32_t)c & M; c >>= 26; c += u9 * R1;

    c += (uint64_t)(a[0] * 2) * a[10] + (uint64_t)(a[1] * 2) * a[9] + (uint64_t)(a[2] * 2) * a[8]
       + (uint64_t)(a[3] * 2) * a[7]  + (uint64_t)(a[4] * 2) * a[6] + (uint64_t)a[5] * a[5];
    d += (uint64_t)(a[11] * 2) * a[14] + (uint64_t)(a[12] * 2) * a[13];
    u10 = d & M; d >>= 26; c += u10 * R0;
    t10 = (uint32_t)c & M; c >>= 26; c += u10 * R1;

    c += (uint64_t)(a[0] * 2) * a[11] + (uint64_t)(a[1] * 2) * a[10] + (uint64_t)(a[2] * 2) * a[9]
       + (uint64_t)(a[3] * 2) * a[8]  + (uint64_t)(a[4] * 2) * a[7]  + (uint64_t)(a[5] * 2) * a[6];
    d += (uint64_t)(a[12] * 2) * a[14] + (uint64_t)a[13] * a[13];
    u11 = d & M; d >>= 26; c += u11 * R0;
    t11 = (uint32_t)c & M; c >>= 26; c += u11 * R1;

    c += (uint64_t)(a[0] * 2) * a[12] + (uint64_t)(a[1] * 2) * a[11] + (uint64_t)(a[2] * 2) * a[10]
       + (uint64_t)(a[3] * 2) * a[9]  + (uint64_t)(a[4] * 2) * a[8]  + (uint64_t)(a[5] * 2) * a[7]
       + (uint64_t)a[6] * a[6];
    d += (uint64_t)(a[13] * 2) * a[14];
    u12 = d & M; d >>= 26; c += u12 * R0;
    t12 = (uint32_t)c & M; c >>= 26; c += u12 * R1;

    c += (uint64_t)(a[0] * 2) * a[13] + (uint64_t)(a[1] * 2) * a[12] + (uint64_t)(a[2] * 2) * a[11]
       + (uint64_t)(a[3] * 2) * a[10] + (uint64_t)(a[4] * 2) * a[9]  + (uint64_t)(a[5] * 2) * a[8]
       + (uint64_t)(a[6] * 2) * a[7];
    d += (uint64_t)a[14] * a[14];
    u13 = d & M; d >>= 26; c += u13 * R0;
    VERIFY_CHECK(c <= (uint64_t)0xE00467795FFFFFFFULL);

    r[3] = t3; r[4] = t4; r[5] = t5; r[6] = t6; r[7] = t7;
    r[8] = t8; r[9] = t9; r[10] = t10; r[11] = t11; r[12] = t12;

    r[13] = (uint32_t)c & M; c >>= 26; c += u13 * R1;
    VERIFY_BITS(c, 38);
    c += d * R0 + t14;
    VERIFY_BITS(c, 47);
    r[14] = (uint32_t)c & (M >> 6); c >>= 20; c += d * (R1 << 6);
    VERIFY_BITS(r[14], 20);
    VERIFY_BITS(c, 33);

    d = c * C0 + t0;
    VERIFY_BITS(d, 58);
    r[0] = (uint32_t)d & M; d >>= 26;
    d += t1;
    VERIFY_BITS(d, 32);
    r[1] = (uint32_t)d & M; d >>= 26;
    d += t2;
    VERIFY_CHECK(d <= 0x4000024ULL);
    r[2] = (uint32_t)d;
}

#undef VERIFY_BITS

SECP384K1_INLINE static void secp384k1_fe_impl_mul(secp384k1_fe *r, const secp384k1_fe *a, const secp384k1_fe * SECP384K1_RESTRICT b) {
    secp384k1_fe_mul_inner(r->n, a->n, b->n);
}

SECP384K1_INLINE static void secp384k1_fe_impl_sqr(secp384k1_fe *r, const secp384k1_fe *a) {
    secp384k1_fe_sqr_inner(r->n, a->n);
}

SECP384K1_INLINE static void secp384k1_fe_impl_cmov(secp384k1_fe *r, const secp384k1_fe *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    for (i = 0; i < 15; i++) {
        r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
    }
}

static SECP384K1_INLINE void secp384k1_fe_impl_half(secp384k1_fe *r) {
    uint32_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3], t4 = r->n[4],
             t5 = r->n[5], t6 = r->n[6], t7 = r->n[7], t8 = r->n[8], t9 = r->n[9],
             t10 = r->n[10], t11 = r->n[11], t12 = r->n[12], t13 = r->n[13], t14 = r->n[14];
    uint32_t one = (uint32_t)1;
    uint32_t mask = -(t0 & one) >> 6;

    t0 += 0x27B984BUL & mask;
    t1 += mask;
    t2 += mask;
    t3 += mask;
    t4 += mask;
    t5 += mask;
    t6 += mask;
    t7 += mask;
    t8 += mask;
    t9 += mask;
    t10 += mask;
    t11 += mask;
    t12 += mask;
    t13 += mask;
    t14 += mask >> 6;

    VERIFY_CHECK((t0 & one) == 0);

    r->n[0]  = (t0 >> 1)  + ((t1 & one) << 25);
    r->n[1]  = (t1 >> 1)  + ((t2 & one) << 25);
    r->n[2]  = (t2 >> 1)  + ((t3 & one) << 25);
    r->n[3]  = (t3 >> 1)  + ((t4 & one) << 25);
    r->n[4]  = (t4 >> 1)  + ((t5 & one) << 25);
    r->n[5]  = (t5 >> 1)  + ((t6 & one) << 25);
    r->n[6]  = (t6 >> 1)  + ((t7 & one) << 25);
    r->n[7]  = (t7 >> 1)  + ((t8 & one) << 25);
    r->n[8]  = (t8 >> 1)  + ((t9 & one) << 25);
    r->n[9]  = (t9 >> 1)  + ((t10 & one) << 25);
    r->n[10] = (t10 >> 1) + ((t11 & one) << 25);
    r->n[11] = (t11 >> 1) + ((t12 & one) << 25);
    r->n[12] = (t12 >> 1) + ((t13 & one) << 25);
    r->n[13] = (t13 >> 1) + ((t14 & one) << 25);
    r->n[14] = (t14 >> 1);
}

static SECP384K1_INLINE void secp384k1_fe_storage_cmov(secp384k1_fe_storage *r, const secp384k1_fe_storage *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    for (i = 0; i < 12; i++) {
        r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
    }
}

static void secp384k1_fe_impl_to_storage(secp384k1_fe_storage *r, const secp384k1_fe *a) {
    r->n[0]  = a->n[0] | (a->n[1] << 26);
    r->n[1]  = (a->n[1] >> 6) | (a->n[2] << 20);
    r->n[2]  = (a->n[2] >> 12) | (a->n[3] << 14);
    r->n[3]  = (a->n[3] >> 18) | (a->n[4] << 8);
    r->n[4]  = (a->n[4] >> 24) | (a->n[5] << 2) | (a->n[6] << 28);
    r->n[5]  = (a->n[6] >> 4) | (a->n[7] << 22);
    r->n[6]  = (a->n[7] >> 10) | (a->n[8] << 16);
    r->n[7]  = (a->n[8] >> 16) | (a->n[9] << 10);
    r->n[8]  = (a->n[9] >> 22) | (a->n[10] << 4) | (a->n[11] << 30);
    r->n[9]  = (a->n[11] >> 2) | (a->n[12] << 24);
    r->n[10] = (a->n[12] >> 8) | (a->n[13] << 18);
    r->n[11] = (a->n[13] >> 14) | (a->n[14] << 12);
}

static SECP384K1_INLINE void secp384k1_fe_impl_from_storage(secp384k1_fe *r, const secp384k1_fe_storage *a) {
    r->n[0]  = a->n[0] & 0x3FFFFFFUL;
    r->n[1]  = (a->n[0] >> 26) | ((a->n[1] << 6) & 0x3FFFFFFUL);
    r->n[2]  = (a->n[1] >> 20) | ((a->n[2] << 12) & 0x3FFFFFFUL);
    r->n[3]  = (a->n[2] >> 14) | ((a->n[3] << 18) & 0x3FFFFFFUL);
    r->n[4]  = (a->n[3] >> 8) | ((a->n[4] << 24) & 0x3FFFFFFUL);
    r->n[5]  = (a->n[4] >> 2) & 0x3FFFFFFUL;
    r->n[6]  = (a->n[4] >> 28) | ((a->n[5] << 4) & 0x3FFFFFFUL);
    r->n[7]  = (a->n[5] >> 22) | ((a->n[6] << 10) & 0x3FFFFFFUL);
    r->n[8]  = (a->n[6] >> 16) | ((a->n[7] << 16) & 0x3FFFFFFUL);
    r->n[9]  = (a->n[7] >> 10) | ((a->n[8] << 22) & 0x3FFFFFFUL);
    r->n[10] = (a->n[8] >> 4) & 0x3FFFFFFUL;
    r->n[11] = (a->n[8] >> 30) | ((a->n[9] << 2) & 0x3FFFFFFUL);
    r->n[12] = (a->n[9] >> 24) | ((a->n[10] << 8) & 0x3FFFFFFUL);
    r->n[13] = (a->n[10] >> 18) | ((a->n[11] << 14) & 0x3FFFFFFUL);
    r->n[14] = a->n[11] >> 12;
}

static void secp384k1_fe_from_signed30(secp384k1_fe *r, const secp384k1_modinv32_signed30 *a) {
    const uint32_t M26 = UINT32_MAX >> 6;
    const uint32_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], a4 = a->v[4],
                   a5 = a->v[5], a6 = a->v[6], a7 = a->v[7], a8 = a->v[8], a9 = a->v[9],
                   a10 = a->v[10], a11 = a->v[11], a12 = a->v[12];
    int i;

    for (i = 0; i < 12; i++) {
        VERIFY_CHECK(((uint32_t)a->v[i] >> 30) == 0);
    }
    VERIFY_CHECK((a12 >> 24) == 0);

    r->n[0]  =  a0                      & M26;
    r->n[1]  = (a0 >> 26 | a1 <<  4)    & M26;
    r->n[2]  = (a1 >> 22 | a2 <<  8)    & M26;
    r->n[3]  = (a2 >> 18 | a3 << 12)    & M26;
    r->n[4]  = (a3 >> 14 | a4 << 16)    & M26;
    r->n[5]  = (a4 >> 10 | a5 << 20)    & M26;
    r->n[6]  = (a5 >>  6 | a6 << 24)    & M26;
    r->n[7]  = (a6 >>  2)               & M26;
    r->n[8]  = (a6 >> 28 | a7 <<  2)    & M26;
    r->n[9]  = (a7 >> 24 | a8 <<  6)    & M26;
    r->n[10] = (a8 >> 20 | a9 << 10)    & M26;
    r->n[11] = (a9 >> 16 | a10 << 14)   & M26;
    r->n[12] = (a10 >> 12 | a11 << 18)  & M26;
    r->n[13] = (a11 >> 8 | a12 << 22)   & M26;
    r->n[14] = (a12 >> 4);
}

static void secp384k1_fe_to_signed30(secp384k1_modinv32_signed30 *r, const secp384k1_fe *a) {
    const uint32_t M30 = UINT32_MAX >> 2;
    const uint32_t a0 = a->n[0], a1 = a->n[1], a2 = a->n[2], a3 = a->n[3], a4 = a->n[4],
                   a5 = a->n[5], a6 = a->n[6], a7 = a->n[7], a8 = a->n[8], a9 = a->n[9],
                   a10 = a->n[10], a11 = a->n[11], a12 = a->n[12], a13 = a->n[13], a14 = a->n[14];

    r->v[0]  = (a0        | a1 << 26)              & M30;
    r->v[1]  = (a1 >>  4  | a2 << 22)              & M30;
    r->v[2]  = (a2 >>  8  | a3 << 18)              & M30;
    r->v[3]  = (a3 >> 12  | a4 << 14)              & M30;
    r->v[4]  = (a4 >> 16  | a5 << 10)              & M30;
    r->v[5]  = (a5 >> 20  | a6 <<  6)              & M30;
    r->v[6]  = (a6 >> 24  | a7 <<  2 | a8 << 28)   & M30;
    r->v[7]  = (a8 >>  2  | a9 << 24)              & M30;
    r->v[8]  = (a9 >>  6  | a10 << 20)             & M30;
    r->v[9]  = (a10 >> 10 | a11 << 16)             & M30;
    r->v[10] = (a11 >> 14 | a12 << 12)             & M30;
    r->v[11] = (a12 >> 18 | a13 <<  8)             & M30;
    r->v[12] = (a13 >> 22 | a14 <<  4);
}

static const secp384k1_modinv32_modinfo secp384k1_const_modinfo_fe = {
    {{-0x18467B5L, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16777216L}},
    0x21117163UL
};

static void secp384k1_fe_impl_inv(secp384k1_fe *r, const secp384k1_fe *x) {
    secp384k1_fe tmp = *x;
    secp384k1_modinv32_signed30 s;

    secp384k1_fe_normalize(&tmp);
    secp384k1_fe_to_signed30(&s, &tmp);
    secp384k1_modinv32(&s, &secp384k1_const_modinfo_fe);
    secp384k1_fe_from_signed30(r, &s);
}

static void secp384k1_fe_impl_inv_var(secp384k1_fe *r, const secp384k1_fe *x) {
    secp384k1_fe tmp = *x;
    secp384k1_modinv32_signed30 s;

    secp384k1_fe_normalize_var(&tmp);
    secp384k1_fe_to_signed30(&s, &tmp);
    secp384k1_modinv32_var(&s, &secp384k1_const_modinfo_fe);
    secp384k1_fe_from_signed30(r, &s);
}

static int secp384k1_fe_impl_is_square_var(const secp384k1_fe *x) {
    secp384k1_fe tmp;
    secp384k1_modinv32_signed30 s;
    int jac, ret;

    tmp = *x;
    secp384k1_fe_normalize_var(&tmp);
    if (secp384k1_fe_is_zero(&tmp)) return 1;
    secp384k1_fe_to_signed30(&s, &tmp);
    jac = secp384k1_jacobi32_maybe_var(&s, &secp384k1_const_modinfo_fe);
    if (jac == 0) {
        secp384k1_fe dummy;
        ret = secp384k1_fe_sqrt(&dummy, &tmp);
    } else {
        ret = jac >= 0;
    }
    return ret;
}

#endif /* SECP384K1_FIELD_REPR_IMPL_H */
