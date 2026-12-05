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
#include "modinv64_impl.h"

#include "field_8x52_int128_impl.h"

/* p = 2^384 - 0x18467B5:
 * limb 0 = 0xFFFFFFE7B984B, limbs 1..6 = 0xFFFFFFFFFFFFF, limb 7 = 0xFFFFF */

#ifdef VERIFY
static void secp384k1_fe_impl_verify(const secp384k1_fe *a) {
    const uint64_t *d = a->n;
    int m = a->normalized ? 1 : 2 * a->magnitude;
    VERIFY_CHECK(d[0] <= (uint64_t)0xFFFFFFFFFFFFFULL * m);
    VERIFY_CHECK(d[1] <= (uint64_t)0xFFFFFFFFFFFFFULL * m);
    VERIFY_CHECK(d[2] <= (uint64_t)0xFFFFFFFFFFFFFULL * m);
    VERIFY_CHECK(d[3] <= (uint64_t)0xFFFFFFFFFFFFFULL * m);
    VERIFY_CHECK(d[4] <= (uint64_t)0xFFFFFFFFFFFFFULL * m);
    VERIFY_CHECK(d[5] <= (uint64_t)0xFFFFFFFFFFFFFULL * m);
    VERIFY_CHECK(d[6] <= (uint64_t)0xFFFFFFFFFFFFFULL * m);
    VERIFY_CHECK(d[7] <= (uint64_t)0xFFFFFULL * m);
    if (a->normalized) {
        if ((d[7] == (uint64_t)0xFFFFFULL) &&
            ((d[6] & d[5] & d[4] & d[3] & d[2] & d[1]) == (uint64_t)0xFFFFFFFFFFFFFULL)) {
            VERIFY_CHECK(d[0] < (uint64_t)0xFFFFFFE7B984BULL);
        }
    }
}
#endif

static void secp384k1_fe_impl_get_bounds(secp384k1_fe *r, int m) {
    r->n[0] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * m;
    r->n[1] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * m;
    r->n[2] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * m;
    r->n[3] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * m;
    r->n[4] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * m;
    r->n[5] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * m;
    r->n[6] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * m;
    r->n[7] = (uint64_t)0xFFFFFULL * 2 * m;
}

static void secp384k1_fe_impl_normalize(secp384k1_fe *r) {
    uint64_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3],
             t4 = r->n[4], t5 = r->n[5], t6 = r->n[6], t7 = r->n[7];
    uint64_t m;
    uint64_t x = t7 >> 20; t7 &= (uint64_t)0xFFFFFULL;

    t0 += x * (uint64_t)0x18467B5ULL;
    t1 += (t0 >> 52); t0 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t2 += (t1 >> 52); t1 &= (uint64_t)0xFFFFFFFFFFFFFULL; m = t1;
    t3 += (t2 >> 52); t2 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t2;
    t4 += (t3 >> 52); t3 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t3;
    t5 += (t4 >> 52); t4 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t4;
    t6 += (t5 >> 52); t5 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t5;
    t7 += (t6 >> 52); t6 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t6;

    VERIFY_CHECK(t7 >> 21 == 0);

    x = (t7 >> 20) | ((t7 == (uint64_t)0xFFFFFULL) & (m == (uint64_t)0xFFFFFFFFFFFFFULL)
        & (t0 >= (uint64_t)0xFFFFFFE7B984BULL));

    t0 += x * (uint64_t)0x18467B5ULL;
    t1 += (t0 >> 52); t0 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t2 += (t1 >> 52); t1 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t3 += (t2 >> 52); t2 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t4 += (t3 >> 52); t3 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t5 += (t4 >> 52); t4 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t6 += (t5 >> 52); t5 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t7 += (t6 >> 52); t6 &= (uint64_t)0xFFFFFFFFFFFFFULL;

    VERIFY_CHECK(t7 >> 20 == x);

    t7 &= (uint64_t)0xFFFFFULL;

    r->n[0] = t0; r->n[1] = t1; r->n[2] = t2; r->n[3] = t3;
    r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7;
}

static void secp384k1_fe_impl_normalize_weak(secp384k1_fe *r) {
    uint64_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3],
             t4 = r->n[4], t5 = r->n[5], t6 = r->n[6], t7 = r->n[7];
    uint64_t x = t7 >> 20; t7 &= (uint64_t)0xFFFFFULL;

    t0 += x * (uint64_t)0x18467B5ULL;
    t1 += (t0 >> 52); t0 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t2 += (t1 >> 52); t1 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t3 += (t2 >> 52); t2 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t4 += (t3 >> 52); t3 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t5 += (t4 >> 52); t4 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t6 += (t5 >> 52); t5 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t7 += (t6 >> 52); t6 &= (uint64_t)0xFFFFFFFFFFFFFULL;

    VERIFY_CHECK(t7 >> 21 == 0);

    r->n[0] = t0; r->n[1] = t1; r->n[2] = t2; r->n[3] = t3;
    r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7;
}

static void secp384k1_fe_impl_normalize_var(secp384k1_fe *r) {
    uint64_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3],
             t4 = r->n[4], t5 = r->n[5], t6 = r->n[6], t7 = r->n[7];
    uint64_t m;
    uint64_t x = t7 >> 20; t7 &= (uint64_t)0xFFFFFULL;

    t0 += x * (uint64_t)0x18467B5ULL;
    t1 += (t0 >> 52); t0 &= (uint64_t)0xFFFFFFFFFFFFFULL;
    t2 += (t1 >> 52); t1 &= (uint64_t)0xFFFFFFFFFFFFFULL; m = t1;
    t3 += (t2 >> 52); t2 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t2;
    t4 += (t3 >> 52); t3 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t3;
    t5 += (t4 >> 52); t4 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t4;
    t6 += (t5 >> 52); t5 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t5;
    t7 += (t6 >> 52); t6 &= (uint64_t)0xFFFFFFFFFFFFFULL; m &= t6;

    VERIFY_CHECK(t7 >> 21 == 0);

    x = (t7 >> 20) | ((t7 == (uint64_t)0xFFFFFULL) & (m == (uint64_t)0xFFFFFFFFFFFFFULL)
        & (t0 >= (uint64_t)0xFFFFFFE7B984BULL));

    if (x) {
        t0 += (uint64_t)0x18467B5ULL;
        t1 += (t0 >> 52); t0 &= (uint64_t)0xFFFFFFFFFFFFFULL;
        t2 += (t1 >> 52); t1 &= (uint64_t)0xFFFFFFFFFFFFFULL;
        t3 += (t2 >> 52); t2 &= (uint64_t)0xFFFFFFFFFFFFFULL;
        t4 += (t3 >> 52); t3 &= (uint64_t)0xFFFFFFFFFFFFFULL;
        t5 += (t4 >> 52); t4 &= (uint64_t)0xFFFFFFFFFFFFFULL;
        t6 += (t5 >> 52); t5 &= (uint64_t)0xFFFFFFFFFFFFFULL;
        t7 += (t6 >> 52); t6 &= (uint64_t)0xFFFFFFFFFFFFFULL;

        VERIFY_CHECK(t7 >> 20 == x);

        t7 &= (uint64_t)0xFFFFFULL;
    }

    r->n[0] = t0; r->n[1] = t1; r->n[2] = t2; r->n[3] = t3;
    r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7;
}

static int secp384k1_fe_impl_normalizes_to_zero(const secp384k1_fe *r) {
    uint64_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3],
             t4 = r->n[4], t5 = r->n[5], t6 = r->n[6], t7 = r->n[7];
    uint64_t z0, z1;
    uint64_t x = t7 >> 20; t7 &= (uint64_t)0xFFFFFULL;

    t0 += x * (uint64_t)0x18467B5ULL;
    t1 += (t0 >> 52); t0 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0  = t0; z1  = t0 ^ (uint64_t)0x18467B4ULL;
    t2 += (t1 >> 52); t1 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t1; z1 &= t1;
    t3 += (t2 >> 52); t2 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t2; z1 &= t2;
    t4 += (t3 >> 52); t3 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t3; z1 &= t3;
    t5 += (t4 >> 52); t4 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t4; z1 &= t4;
    t6 += (t5 >> 52); t5 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t5; z1 &= t5;
    t7 += (t6 >> 52); t6 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t6; z1 &= t6;
                                                          z0 |= t7; z1 &= t7 ^ (uint64_t)0xFFFFFFFF00000ULL;

    VERIFY_CHECK(t7 >> 21 == 0);

    return (z0 == 0) | (z1 == (uint64_t)0xFFFFFFFFFFFFFULL);
}

static int secp384k1_fe_impl_normalizes_to_zero_var(const secp384k1_fe *r) {
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7;
    uint64_t z0, z1;
    uint64_t x;

    t0 = r->n[0];
    t7 = r->n[7];

    x = t7 >> 20;
    t0 += x * (uint64_t)0x18467B5ULL;

    z0 = t0 & (uint64_t)0xFFFFFFFFFFFFFULL;
    z1 = z0 ^ (uint64_t)0x18467B4ULL;

    if ((z0 != 0ULL) & (z1 != (uint64_t)0xFFFFFFFFFFFFFULL)) {
        return 0;
    }

    t1 = r->n[1];
    t2 = r->n[2];
    t3 = r->n[3];
    t4 = r->n[4];
    t5 = r->n[5];
    t6 = r->n[6];

    t7 &= (uint64_t)0xFFFFFULL;

    t1 += (t0 >> 52);
    t2 += (t1 >> 52); t1 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t1; z1 &= t1;
    t3 += (t2 >> 52); t2 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t2; z1 &= t2;
    t4 += (t3 >> 52); t3 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t3; z1 &= t3;
    t5 += (t4 >> 52); t4 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t4; z1 &= t4;
    t6 += (t5 >> 52); t5 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t5; z1 &= t5;
    t7 += (t6 >> 52); t6 &= (uint64_t)0xFFFFFFFFFFFFFULL; z0 |= t6; z1 &= t6;
                                                          z0 |= t7; z1 &= t7 ^ (uint64_t)0xFFFFFFFF00000ULL;

    VERIFY_CHECK(t7 >> 21 == 0);

    return (z0 == 0) | (z1 == (uint64_t)0xFFFFFFFFFFFFFULL);
}

SECP384K1_INLINE static void secp384k1_fe_impl_set_int_unchecked(secp384k1_fe *r, int a) {
    r->n[0] = a;
    r->n[1] = r->n[2] = r->n[3] = r->n[4] = r->n[5] = r->n[6] = r->n[7] = 0;
}

SECP384K1_INLINE static int secp384k1_fe_impl_is_zero(const secp384k1_fe *a) {
    const uint64_t *t = a->n;
    return (t[0] | t[1] | t[2] | t[3] | t[4] | t[5] | t[6] | t[7]) == 0;
}

SECP384K1_INLINE static int secp384k1_fe_impl_is_odd(const secp384k1_fe *a) {
    return a->n[0] & 1;
}

static int secp384k1_fe_impl_cmp_var(const secp384k1_fe *a, const secp384k1_fe *b) {
    int i;
    for (i = 7; i >= 0; i--) {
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
    r->n[0] = (uint64_t)a[47]
            | ((uint64_t)a[46] << 8)
            | ((uint64_t)a[45] << 16)
            | ((uint64_t)a[44] << 24)
            | ((uint64_t)a[43] << 32)
            | ((uint64_t)a[42] << 40)
            | ((uint64_t)(a[41] & 0xF) << 48);
    r->n[1] = (uint64_t)((a[41] >> 4) & 0xF)
            | ((uint64_t)a[40] << 4)
            | ((uint64_t)a[39] << 12)
            | ((uint64_t)a[38] << 20)
            | ((uint64_t)a[37] << 28)
            | ((uint64_t)a[36] << 36)
            | ((uint64_t)a[35] << 44);
    r->n[2] = (uint64_t)a[34]
            | ((uint64_t)a[33] << 8)
            | ((uint64_t)a[32] << 16)
            | ((uint64_t)a[31] << 24)
            | ((uint64_t)a[30] << 32)
            | ((uint64_t)a[29] << 40)
            | ((uint64_t)(a[28] & 0xF) << 48);
    r->n[3] = (uint64_t)((a[28] >> 4) & 0xF)
            | ((uint64_t)a[27] << 4)
            | ((uint64_t)a[26] << 12)
            | ((uint64_t)a[25] << 20)
            | ((uint64_t)a[24] << 28)
            | ((uint64_t)a[23] << 36)
            | ((uint64_t)a[22] << 44);
    r->n[4] = (uint64_t)a[21]
            | ((uint64_t)a[20] << 8)
            | ((uint64_t)a[19] << 16)
            | ((uint64_t)a[18] << 24)
            | ((uint64_t)a[17] << 32)
            | ((uint64_t)a[16] << 40)
            | ((uint64_t)(a[15] & 0xF) << 48);
    r->n[5] = (uint64_t)((a[15] >> 4) & 0xF)
            | ((uint64_t)a[14] << 4)
            | ((uint64_t)a[13] << 12)
            | ((uint64_t)a[12] << 20)
            | ((uint64_t)a[11] << 28)
            | ((uint64_t)a[10] << 36)
            | ((uint64_t)a[9] << 44);
    r->n[6] = (uint64_t)a[8]
            | ((uint64_t)a[7] << 8)
            | ((uint64_t)a[6] << 16)
            | ((uint64_t)a[5] << 24)
            | ((uint64_t)a[4] << 32)
            | ((uint64_t)a[3] << 40)
            | ((uint64_t)(a[2] & 0xF) << 48);
    r->n[7] = (uint64_t)((a[2] >> 4) & 0xF)
            | ((uint64_t)a[1] << 4)
            | ((uint64_t)a[0] << 12);
}

static int secp384k1_fe_impl_set_b48_limit(secp384k1_fe *r, const unsigned char *a) {
    secp384k1_fe_impl_set_b48_mod(r, a);
    return !((r->n[7] == (uint64_t)0xFFFFFULL) &
             ((r->n[6] & r->n[5] & r->n[4] & r->n[3] & r->n[2] & r->n[1]) == (uint64_t)0xFFFFFFFFFFFFFULL) &
             (r->n[0] >= (uint64_t)0xFFFFFFE7B984BULL));
}

static void secp384k1_fe_impl_get_b48(unsigned char *r, const secp384k1_fe *a) {
    secp384k1_write_be64(&r[0],  (a->n[7] << 44) | (a->n[6] >> 8));
    secp384k1_write_be64(&r[8],  (a->n[6] << 56) | (a->n[5] << 4) | (a->n[4] >> 48));
    secp384k1_write_be64(&r[16], (a->n[4] << 16) | (a->n[3] >> 36));
    secp384k1_write_be64(&r[24], (a->n[3] << 28) | (a->n[2] >> 24));
    secp384k1_write_be64(&r[32], (a->n[2] << 40) | (a->n[1] >> 12));
    secp384k1_write_be64(&r[40], (a->n[1] << 52) | a->n[0]);
}

SECP384K1_INLINE static void secp384k1_fe_impl_negate_unchecked(secp384k1_fe *r, const secp384k1_fe *a, int m) {
    VERIFY_CHECK((uint64_t)0xFFFFFFE7B984BULL * 2 * (m + 1) >= (uint64_t)0xFFFFFFFFFFFFFULL * 2 * m);
    VERIFY_CHECK((uint64_t)0xFFFFFFFFFFFFFULL * 2 * (m + 1) >= (uint64_t)0xFFFFFFFFFFFFFULL * 2 * m);
    VERIFY_CHECK((uint64_t)0xFFFFFULL * 2 * (m + 1) >= (uint64_t)0xFFFFFULL * 2 * m);

    r->n[0] = (uint64_t)0xFFFFFFE7B984BULL * 2 * (m + 1) - a->n[0];
    r->n[1] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * (m + 1) - a->n[1];
    r->n[2] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * (m + 1) - a->n[2];
    r->n[3] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * (m + 1) - a->n[3];
    r->n[4] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * (m + 1) - a->n[4];
    r->n[5] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * (m + 1) - a->n[5];
    r->n[6] = (uint64_t)0xFFFFFFFFFFFFFULL * 2 * (m + 1) - a->n[6];
    r->n[7] = (uint64_t)0xFFFFFULL * 2 * (m + 1) - a->n[7];
}

SECP384K1_INLINE static void secp384k1_fe_impl_mul_int_unchecked(secp384k1_fe *r, int a) {
    r->n[0] *= a;
    r->n[1] *= a;
    r->n[2] *= a;
    r->n[3] *= a;
    r->n[4] *= a;
    r->n[5] *= a;
    r->n[6] *= a;
    r->n[7] *= a;
}

SECP384K1_INLINE static void secp384k1_fe_impl_add_int(secp384k1_fe *r, int a) {
    r->n[0] += a;
}

SECP384K1_INLINE static void secp384k1_fe_impl_add(secp384k1_fe *r, const secp384k1_fe *a) {
    r->n[0] += a->n[0];
    r->n[1] += a->n[1];
    r->n[2] += a->n[2];
    r->n[3] += a->n[3];
    r->n[4] += a->n[4];
    r->n[5] += a->n[5];
    r->n[6] += a->n[6];
    r->n[7] += a->n[7];
}

SECP384K1_FORCE_INLINE static void secp384k1_fe_impl_mul(secp384k1_fe *r, const secp384k1_fe *a, const secp384k1_fe * SECP384K1_RESTRICT b) {
    secp384k1_fe_mul_inner(r->n, a->n, b->n);
}

SECP384K1_FORCE_INLINE static void secp384k1_fe_impl_sqr(secp384k1_fe *r, const secp384k1_fe *a) {
    secp384k1_fe_sqr_inner(r->n, a->n);
}

SECP384K1_INLINE static void secp384k1_fe_impl_cmov(secp384k1_fe *r, const secp384k1_fe *a, int flag) {
    uint64_t mask0, mask1;
    volatile int vflag = flag;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = vflag + ~((uint64_t)0);
    mask1 = ~mask0;
    r->n[0] = (r->n[0] & mask0) | (a->n[0] & mask1);
    r->n[1] = (r->n[1] & mask0) | (a->n[1] & mask1);
    r->n[2] = (r->n[2] & mask0) | (a->n[2] & mask1);
    r->n[3] = (r->n[3] & mask0) | (a->n[3] & mask1);
    r->n[4] = (r->n[4] & mask0) | (a->n[4] & mask1);
    r->n[5] = (r->n[5] & mask0) | (a->n[5] & mask1);
    r->n[6] = (r->n[6] & mask0) | (a->n[6] & mask1);
    r->n[7] = (r->n[7] & mask0) | (a->n[7] & mask1);
}

static SECP384K1_INLINE void secp384k1_fe_impl_half(secp384k1_fe *r) {
    uint64_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3],
             t4 = r->n[4], t5 = r->n[5], t6 = r->n[6], t7 = r->n[7];
    uint64_t one = (uint64_t)1;
    uint64_t mask = -(t0 & one) >> 12;

    t0 += (uint64_t)0xFFFFFFE7B984BULL & mask;
    t1 += mask;
    t2 += mask;
    t3 += mask;
    t4 += mask;
    t5 += mask;
    t6 += mask;
    t7 += mask >> 32;

    VERIFY_CHECK((t0 & one) == 0);

    r->n[0] = (t0 >> 1) + ((t1 & one) << 51);
    r->n[1] = (t1 >> 1) + ((t2 & one) << 51);
    r->n[2] = (t2 >> 1) + ((t3 & one) << 51);
    r->n[3] = (t3 >> 1) + ((t4 & one) << 51);
    r->n[4] = (t4 >> 1) + ((t5 & one) << 51);
    r->n[5] = (t5 >> 1) + ((t6 & one) << 51);
    r->n[6] = (t6 >> 1) + ((t7 & one) << 51);
    r->n[7] = (t7 >> 1);
}

static SECP384K1_INLINE void secp384k1_fe_storage_cmov(secp384k1_fe_storage *r, const secp384k1_fe_storage *a, int flag) {
    uint64_t mask0, mask1;
    volatile int vflag = flag;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = vflag + ~((uint64_t)0);
    mask1 = ~mask0;
    r->n[0] = (r->n[0] & mask0) | (a->n[0] & mask1);
    r->n[1] = (r->n[1] & mask0) | (a->n[1] & mask1);
    r->n[2] = (r->n[2] & mask0) | (a->n[2] & mask1);
    r->n[3] = (r->n[3] & mask0) | (a->n[3] & mask1);
    r->n[4] = (r->n[4] & mask0) | (a->n[4] & mask1);
    r->n[5] = (r->n[5] & mask0) | (a->n[5] & mask1);
}

static void secp384k1_fe_impl_to_storage(secp384k1_fe_storage *r, const secp384k1_fe *a) {
    r->n[0] = a->n[0] | (a->n[1] << 52);
    r->n[1] = (a->n[1] >> 12) | (a->n[2] << 40);
    r->n[2] = (a->n[2] >> 24) | (a->n[3] << 28);
    r->n[3] = (a->n[3] >> 36) | (a->n[4] << 16);
    r->n[4] = (a->n[4] >> 48) | (a->n[5] << 4) | (a->n[6] << 56);
    r->n[5] = (a->n[6] >> 8) | (a->n[7] << 44);
}

static SECP384K1_INLINE void secp384k1_fe_impl_from_storage(secp384k1_fe *r, const secp384k1_fe_storage *a) {
    const uint64_t M52 = (uint64_t)0xFFFFFFFFFFFFFULL;
    r->n[0] = a->n[0] & M52;
    r->n[1] = (a->n[0] >> 52) | ((a->n[1] << 12) & M52);
    r->n[2] = (a->n[1] >> 40) | ((a->n[2] << 24) & M52);
    r->n[3] = (a->n[2] >> 28) | ((a->n[3] << 36) & M52);
    r->n[4] = (a->n[3] >> 16) | ((a->n[4] << 48) & M52);
    r->n[5] = (a->n[4] >> 4) & M52;
    r->n[6] = (a->n[4] >> 56) | ((a->n[5] << 8) & M52);
    r->n[7] = a->n[5] >> 44;
}

static void secp384k1_fe_from_signed62(secp384k1_fe *r, const secp384k1_modinv64_signed62 *a) {
    const uint64_t M52 = UINT64_MAX >> 12;
    const uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3],
                   a4 = a->v[4], a5 = a->v[5], a6 = a->v[6];

    VERIFY_CHECK(a0 >> 62 == 0);
    VERIFY_CHECK(a1 >> 62 == 0);
    VERIFY_CHECK(a2 >> 62 == 0);
    VERIFY_CHECK(a3 >> 62 == 0);
    VERIFY_CHECK(a4 >> 62 == 0);
    VERIFY_CHECK(a5 >> 62 == 0);
    VERIFY_CHECK(a6 >> 12 == 0);

    r->n[0] =  a0                     & M52;
    r->n[1] = (a0 >> 52 | a1 << 10)   & M52;
    r->n[2] = (a1 >> 42 | a2 << 20)   & M52;
    r->n[3] = (a2 >> 32 | a3 << 30)   & M52;
    r->n[4] = (a3 >> 22 | a4 << 40)   & M52;
    r->n[5] = (a4 >> 12 | a5 << 50)   & M52;
    r->n[6] = (a5 >>  2)              & M52;
    r->n[7] = (a5 >> 54 | a6 <<  8);
}

static void secp384k1_fe_to_signed62(secp384k1_modinv64_signed62 *r, const secp384k1_fe *a) {
    const uint64_t M62 = UINT64_MAX >> 2;
    const uint64_t a0 = a->n[0], a1 = a->n[1], a2 = a->n[2], a3 = a->n[3],
                   a4 = a->n[4], a5 = a->n[5], a6 = a->n[6], a7 = a->n[7];

    r->v[0] = (a0       | a1 << 52)              & M62;
    r->v[1] = (a1 >> 10 | a2 << 42)              & M62;
    r->v[2] = (a2 >> 20 | a3 << 32)              & M62;
    r->v[3] = (a3 >> 30 | a4 << 22)              & M62;
    r->v[4] = (a4 >> 40 | a5 << 12)              & M62;
    r->v[5] = (a5 >> 50 | a6 <<  2 | a7 << 54)   & M62;
    r->v[6] =  a7 >> 8;
}

static const secp384k1_modinv64_modinfo secp384k1_const_modinfo_fe = {
    {{-(int64_t)0x18467B5LL, 0, 0, 0, 0, 0, 4096}},
    (uint64_t)0x0F2954B7E1117163ULL
};

static void secp384k1_fe_impl_inv(secp384k1_fe *r, const secp384k1_fe *x) {
    secp384k1_fe tmp = *x;
    secp384k1_modinv64_signed62 s;

    secp384k1_fe_normalize(&tmp);
    secp384k1_fe_to_signed62(&s, &tmp);
    secp384k1_modinv64(&s, &secp384k1_const_modinfo_fe);
    secp384k1_fe_from_signed62(r, &s);
}

static void secp384k1_fe_impl_inv_var(secp384k1_fe *r, const secp384k1_fe *x) {
    secp384k1_fe tmp = *x;
    secp384k1_modinv64_signed62 s;

    secp384k1_fe_normalize_var(&tmp);
    secp384k1_fe_to_signed62(&s, &tmp);
    secp384k1_modinv64_var(&s, &secp384k1_const_modinfo_fe);
    secp384k1_fe_from_signed62(r, &s);
}

static int secp384k1_fe_impl_is_square_var(const secp384k1_fe *x) {
    secp384k1_fe tmp;
    secp384k1_modinv64_signed62 s;
    int jac, ret;

    tmp = *x;
    secp384k1_fe_normalize_var(&tmp);
    if (secp384k1_fe_is_zero(&tmp)) return 1;
    secp384k1_fe_to_signed62(&s, &tmp);
    jac = secp384k1_jacobi64_maybe_var(&s, &secp384k1_const_modinfo_fe);
    if (jac == 0) {
        secp384k1_fe dummy;
        ret = secp384k1_fe_sqrt(&dummy, &tmp);
    } else {
        ret = jac >= 0;
    }
    return ret;
}

#endif /* SECP384K1_FIELD_REPR_IMPL_H */
