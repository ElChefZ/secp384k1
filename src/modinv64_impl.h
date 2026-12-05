/***********************************************************************
 * Copyright (c) 2020 Peter Dettman                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef SECP384K1_MODINV64_IMPL_H
#define SECP384K1_MODINV64_IMPL_H

#include "int128.h"
#include "modinv64.h"

/* This file implements modular inversion based on the paper "Fast constant-time gcd computation and
 * modular inversion" by Daniel J. Bernstein and Bo-Yin Yang.
 *
 * For an explanation of the algorithm, see doc/safegcd_implementation.md. This file contains an
 * implementation for N=62, using 7 62-bit signed limbs represented as int64_t (7 * 62 = 434 bits > 384).
 */

typedef struct {
    int64_t u, v, q, r;
} secp384k1_modinv64_trans2x2;

#ifdef VERIFY
static int64_t secp384k1_modinv64_abs(int64_t v) {
    VERIFY_CHECK(v > INT64_MIN);
    if (v < 0) return -v;
    return v;
}

static const secp384k1_modinv64_signed62 SECP384K1_SIGNED62_ONE = {{1}};

/* Compute a*factor and put it in r. All but the top limb in r will be in range [0,2^62). */
static void secp384k1_modinv64_mul_62(secp384k1_modinv64_signed62 *r, const secp384k1_modinv64_signed62 *a, int alen, int64_t factor) {
    const uint64_t M62 = UINT64_MAX >> 2;
    secp384k1_int128 c, d;
    int i;
    secp384k1_i128_from_i64(&c, 0);
    for (i = 0; i < 6; ++i) {
        if (i < alen) secp384k1_i128_accum_mul(&c, a->v[i], factor);
        r->v[i] = secp384k1_i128_to_u64(&c) & M62; secp384k1_i128_rshift(&c, 62);
    }
    if (6 < alen) secp384k1_i128_accum_mul(&c, a->v[6], factor);
    secp384k1_i128_from_i64(&d, secp384k1_i128_to_i64(&c));
    VERIFY_CHECK(secp384k1_i128_eq_var(&c, &d));
    r->v[6] = secp384k1_i128_to_i64(&c);
}

/* Return -1 for a<b*factor, 0 for a==b*factor, 1 for a>b*factor. A has alen limbs; b has 7. */
static int secp384k1_modinv64_mul_cmp_62(const secp384k1_modinv64_signed62 *a, int alen, const secp384k1_modinv64_signed62 *b, int64_t factor) {
    int i;
    secp384k1_modinv64_signed62 am, bm;
    secp384k1_modinv64_mul_62(&am, a, alen, 1);
    secp384k1_modinv64_mul_62(&bm, b, 7, factor);
    for (i = 0; i < 6; ++i) {
        VERIFY_CHECK(am.v[i] >> 62 == 0);
        VERIFY_CHECK(bm.v[i] >> 62 == 0);
    }
    for (i = 6; i >= 0; --i) {
        if (am.v[i] < bm.v[i]) return -1;
        if (am.v[i] > bm.v[i]) return 1;
    }
    return 0;
}

static int secp384k1_modinv64_det_check_pow2(const secp384k1_modinv64_trans2x2 *t, unsigned int n, int abs) {
    secp384k1_int128 a;
    secp384k1_i128_det(&a, t->u, t->v, t->q, t->r);
    if (secp384k1_i128_check_pow2(&a, n, 1)) return 1;
    if (abs && secp384k1_i128_check_pow2(&a, n, -1)) return 1;
    return 0;
}
#endif

static void secp384k1_modinv64_normalize_62(secp384k1_modinv64_signed62 *r, int64_t sign, const secp384k1_modinv64_modinfo *modinfo) {
    const int64_t M62 = (int64_t)(UINT64_MAX >> 2);
    int64_t r0 = r->v[0], r1 = r->v[1], r2 = r->v[2], r3 = r->v[3],
            r4 = r->v[4], r5 = r->v[5], r6 = r->v[6];
    int64_t cond_negate;
    volatile int64_t vcond_add, vcond_negate;

#ifdef VERIFY
    int i;
    for (i = 0; i < 7; ++i) {
        VERIFY_CHECK(r->v[i] >= -M62);
        VERIFY_CHECK(r->v[i] <= M62);
    }
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(r, 7, &modinfo->modulus, -2) > 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(r, 7, &modinfo->modulus, 1) < 0);
#endif

    vcond_add = r6 >> 63;
    r0 += modinfo->modulus.v[0] & vcond_add;
    r1 += modinfo->modulus.v[1] & vcond_add;
    r2 += modinfo->modulus.v[2] & vcond_add;
    r3 += modinfo->modulus.v[3] & vcond_add;
    r4 += modinfo->modulus.v[4] & vcond_add;
    r5 += modinfo->modulus.v[5] & vcond_add;
    r6 += modinfo->modulus.v[6] & vcond_add;
    vcond_negate = sign >> 63;
    cond_negate = vcond_negate;
    r0 = (r0 ^ cond_negate) - cond_negate;
    r1 = (r1 ^ cond_negate) - cond_negate;
    r2 = (r2 ^ cond_negate) - cond_negate;
    r3 = (r3 ^ cond_negate) - cond_negate;
    r4 = (r4 ^ cond_negate) - cond_negate;
    r5 = (r5 ^ cond_negate) - cond_negate;
    r6 = (r6 ^ cond_negate) - cond_negate;
    r1 += r0 >> 62; r0 &= M62;
    r2 += r1 >> 62; r1 &= M62;
    r3 += r2 >> 62; r2 &= M62;
    r4 += r3 >> 62; r3 &= M62;
    r5 += r4 >> 62; r4 &= M62;
    r6 += r5 >> 62; r5 &= M62;

    vcond_add = r6 >> 63;
    r0 += modinfo->modulus.v[0] & vcond_add;
    r1 += modinfo->modulus.v[1] & vcond_add;
    r2 += modinfo->modulus.v[2] & vcond_add;
    r3 += modinfo->modulus.v[3] & vcond_add;
    r4 += modinfo->modulus.v[4] & vcond_add;
    r5 += modinfo->modulus.v[5] & vcond_add;
    r6 += modinfo->modulus.v[6] & vcond_add;
    r1 += r0 >> 62; r0 &= M62;
    r2 += r1 >> 62; r1 &= M62;
    r3 += r2 >> 62; r2 &= M62;
    r4 += r3 >> 62; r3 &= M62;
    r5 += r4 >> 62; r4 &= M62;
    r6 += r5 >> 62; r5 &= M62;

    r->v[0] = r0;
    r->v[1] = r1;
    r->v[2] = r2;
    r->v[3] = r3;
    r->v[4] = r4;
    r->v[5] = r5;
    r->v[6] = r6;

    VERIFY_CHECK(r0 >> 62 == 0);
    VERIFY_CHECK(r1 >> 62 == 0);
    VERIFY_CHECK(r2 >> 62 == 0);
    VERIFY_CHECK(r3 >> 62 == 0);
    VERIFY_CHECK(r4 >> 62 == 0);
    VERIFY_CHECK(r5 >> 62 == 0);
    VERIFY_CHECK(r6 >> 62 == 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(r, 7, &modinfo->modulus, 0) >= 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(r, 7, &modinfo->modulus, 1) < 0);
}

static int64_t secp384k1_modinv64_divsteps_59(int64_t zeta, uint64_t f0, uint64_t g0, secp384k1_modinv64_trans2x2 *t) {
    uint64_t u = 8, v = 0, q = 0, r = 8;
    volatile uint64_t c1, c2;
    uint64_t mask1, mask2, f = f0, g = g0, x, y, z;
    int i;

    for (i = 3; i < 62; ++i) {
        VERIFY_CHECK((f & 1) == 1);
        VERIFY_CHECK((u * f0 + v * g0) == f << i);
        VERIFY_CHECK((q * f0 + r * g0) == g << i);
        c1 = zeta >> 63;
        mask1 = c1;
        c2 = g & 1;
        mask2 = -c2;
        x = (f ^ mask1) - mask1;
        y = (u ^ mask1) - mask1;
        z = (v ^ mask1) - mask1;
        g += x & mask2;
        q += y & mask2;
        r += z & mask2;
        mask1 &= mask2;
        zeta = (zeta ^ mask1) - 1;
        f += g & mask1;
        u += q & mask1;
        v += r & mask1;
        g >>= 1;
        u <<= 1;
        v <<= 1;
        /* Bounds on zeta that follow from the bounds on iteration count (max 15*59 = 885 divsteps). */
        VERIFY_CHECK(zeta >= -886 && zeta <= 886);
    }
    t->u = (int64_t)u;
    t->v = (int64_t)v;
    t->q = (int64_t)q;
    t->r = (int64_t)r;

    VERIFY_CHECK(secp384k1_modinv64_det_check_pow2(t, 65, 0));
    return zeta;
}

static int64_t secp384k1_modinv64_divsteps_62_var(int64_t eta, uint64_t f0, uint64_t g0, secp384k1_modinv64_trans2x2 *t) {
    uint64_t u = 1, v = 0, q = 0, r = 1;
    uint64_t f = f0, g = g0, m;
    uint32_t w;
    int i = 62, limit, zeros;

    for (;;) {
        zeros = secp384k1_ctz64_var(g | (UINT64_MAX << i));
        g >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta -= zeros;
        i -= zeros;
        if (i == 0) break;
        VERIFY_CHECK((f & 1) == 1);
        VERIFY_CHECK((g & 1) == 1);
        VERIFY_CHECK((u * f0 + v * g0) == f << (62 - i));
        VERIFY_CHECK((q * f0 + r * g0) == g << (62 - i));
        /* Bounds on eta that follow from the bounds on iteration count (max 19*62 = 1178 divsteps). */
        VERIFY_CHECK(eta >= -1179 && eta <= 1179);
        if (eta < 0) {
            uint64_t tmp;
            eta = -eta;
            tmp = f; f = g; g = -tmp;
            tmp = u; u = q; q = -tmp;
            tmp = v; v = r; r = -tmp;
            limit = ((int)eta + 1) > i ? i : ((int)eta + 1);
            VERIFY_CHECK(limit > 0 && limit <= 62);
            m = (UINT64_MAX >> (64 - limit)) & 63U;
            w = (f * g * (f * f - 2)) & m;
        } else {
            limit = ((int)eta + 1) > i ? i : ((int)eta + 1);
            VERIFY_CHECK(limit > 0 && limit <= 62);
            m = (UINT64_MAX >> (64 - limit)) & 15U;
            w = f + (((f + 1) & 4) << 1);
            w = (-w * g) & m;
        }
        g += f * w;
        q += u * w;
        r += v * w;
        VERIFY_CHECK((g & m) == 0);
    }
    t->u = (int64_t)u;
    t->v = (int64_t)v;
    t->q = (int64_t)q;
    t->r = (int64_t)r;

    VERIFY_CHECK(secp384k1_modinv64_det_check_pow2(t, 62, 0));
    return eta;
}

static int64_t secp384k1_modinv64_posdivsteps_62_var(int64_t eta, uint64_t f0, uint64_t g0, secp384k1_modinv64_trans2x2 *t, int *jacp) {
    uint64_t u = 1, v = 0, q = 0, r = 1;
    uint64_t f = f0, g = g0, m;
    uint32_t w;
    int i = 62, limit, zeros;
    int jac = *jacp;

    for (;;) {
        zeros = secp384k1_ctz64_var(g | (UINT64_MAX << i));
        g >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta -= zeros;
        i -= zeros;
        jac ^= (zeros & ((f >> 1) ^ (f >> 2)));
        if (i == 0) break;
        VERIFY_CHECK((f & 1) == 1);
        VERIFY_CHECK((g & 1) == 1);
        VERIFY_CHECK((u * f0 + v * g0) == f << (62 - i));
        VERIFY_CHECK((q * f0 + r * g0) == g << (62 - i));
        if (eta < 0) {
            uint64_t tmp;
            eta = -eta;
            tmp = f; f = g; g = tmp;
            tmp = u; u = q; q = tmp;
            tmp = v; v = r; r = tmp;
            jac ^= ((f & g) >> 1);
            limit = ((int)eta + 1) > i ? i : ((int)eta + 1);
            VERIFY_CHECK(limit > 0 && limit <= 62);
            m = (UINT64_MAX >> (64 - limit)) & 63U;
            w = (f * g * (f * f - 2)) & m;
        } else {
            limit = ((int)eta + 1) > i ? i : ((int)eta + 1);
            VERIFY_CHECK(limit > 0 && limit <= 62);
            m = (UINT64_MAX >> (64 - limit)) & 15U;
            w = f + (((f + 1) & 4) << 1);
            w = (-w * g) & m;
        }
        g += f * w;
        q += u * w;
        r += v * w;
        VERIFY_CHECK((g & m) == 0);
    }
    t->u = (int64_t)u;
    t->v = (int64_t)v;
    t->q = (int64_t)q;
    t->r = (int64_t)r;

    VERIFY_CHECK(secp384k1_modinv64_det_check_pow2(t, 62, 1));
    *jacp = jac;
    return eta;
}

static void secp384k1_modinv64_update_de_62(secp384k1_modinv64_signed62 *d, secp384k1_modinv64_signed62 *e, const secp384k1_modinv64_trans2x2 *t, const secp384k1_modinv64_modinfo* modinfo) {
    const uint64_t M62 = UINT64_MAX >> 2;
    const int64_t d0 = d->v[0], d1 = d->v[1], d2 = d->v[2], d3 = d->v[3], d4 = d->v[4], d5 = d->v[5], d6 = d->v[6];
    const int64_t e0 = e->v[0], e1 = e->v[1], e2 = e->v[2], e3 = e->v[3], e4 = e->v[4], e5 = e->v[5], e6 = e->v[6];
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    int64_t md, me, sd, se;
    secp384k1_int128 cd, ce;
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(d, 7, &modinfo->modulus, -2) > 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(d, 7, &modinfo->modulus, 1) < 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(e, 7, &modinfo->modulus, -2) > 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(e, 7, &modinfo->modulus, 1) < 0);
    VERIFY_CHECK(secp384k1_modinv64_abs(u) <= (((int64_t)1 << 62) - secp384k1_modinv64_abs(v)));
    VERIFY_CHECK(secp384k1_modinv64_abs(q) <= (((int64_t)1 << 62) - secp384k1_modinv64_abs(r)));

    sd = d6 >> 63;
    se = e6 >> 63;
    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);
    secp384k1_i128_mul(&cd, u, d0);
    secp384k1_i128_accum_mul(&cd, v, e0);
    secp384k1_i128_mul(&ce, q, d0);
    secp384k1_i128_accum_mul(&ce, r, e0);
    md -= (modinfo->modulus_inv62 * secp384k1_i128_to_u64(&cd) + md) & M62;
    me -= (modinfo->modulus_inv62 * secp384k1_i128_to_u64(&ce) + me) & M62;
    secp384k1_i128_accum_mul(&cd, modinfo->modulus.v[0], md);
    secp384k1_i128_accum_mul(&ce, modinfo->modulus.v[0], me);
    VERIFY_CHECK((secp384k1_i128_to_u64(&cd) & M62) == 0); secp384k1_i128_rshift(&cd, 62);
    VERIFY_CHECK((secp384k1_i128_to_u64(&ce) & M62) == 0); secp384k1_i128_rshift(&ce, 62);

    secp384k1_i128_accum_mul(&cd, u, d1);
    secp384k1_i128_accum_mul(&cd, v, e1);
    secp384k1_i128_accum_mul(&ce, q, d1);
    secp384k1_i128_accum_mul(&ce, r, e1);
    if (modinfo->modulus.v[1]) {
        secp384k1_i128_accum_mul(&cd, modinfo->modulus.v[1], md);
        secp384k1_i128_accum_mul(&ce, modinfo->modulus.v[1], me);
    }
    d->v[0] = secp384k1_i128_to_u64(&cd) & M62; secp384k1_i128_rshift(&cd, 62);
    e->v[0] = secp384k1_i128_to_u64(&ce) & M62; secp384k1_i128_rshift(&ce, 62);

    secp384k1_i128_accum_mul(&cd, u, d2);
    secp384k1_i128_accum_mul(&cd, v, e2);
    secp384k1_i128_accum_mul(&ce, q, d2);
    secp384k1_i128_accum_mul(&ce, r, e2);
    if (modinfo->modulus.v[2]) {
        secp384k1_i128_accum_mul(&cd, modinfo->modulus.v[2], md);
        secp384k1_i128_accum_mul(&ce, modinfo->modulus.v[2], me);
    }
    d->v[1] = secp384k1_i128_to_u64(&cd) & M62; secp384k1_i128_rshift(&cd, 62);
    e->v[1] = secp384k1_i128_to_u64(&ce) & M62; secp384k1_i128_rshift(&ce, 62);

    secp384k1_i128_accum_mul(&cd, u, d3);
    secp384k1_i128_accum_mul(&cd, v, e3);
    secp384k1_i128_accum_mul(&ce, q, d3);
    secp384k1_i128_accum_mul(&ce, r, e3);
    if (modinfo->modulus.v[3]) {
        secp384k1_i128_accum_mul(&cd, modinfo->modulus.v[3], md);
        secp384k1_i128_accum_mul(&ce, modinfo->modulus.v[3], me);
    }
    d->v[2] = secp384k1_i128_to_u64(&cd) & M62; secp384k1_i128_rshift(&cd, 62);
    e->v[2] = secp384k1_i128_to_u64(&ce) & M62; secp384k1_i128_rshift(&ce, 62);

    secp384k1_i128_accum_mul(&cd, u, d4);
    secp384k1_i128_accum_mul(&cd, v, e4);
    secp384k1_i128_accum_mul(&ce, q, d4);
    secp384k1_i128_accum_mul(&ce, r, e4);
    if (modinfo->modulus.v[4]) {
        secp384k1_i128_accum_mul(&cd, modinfo->modulus.v[4], md);
        secp384k1_i128_accum_mul(&ce, modinfo->modulus.v[4], me);
    }
    d->v[3] = secp384k1_i128_to_u64(&cd) & M62; secp384k1_i128_rshift(&cd, 62);
    e->v[3] = secp384k1_i128_to_u64(&ce) & M62; secp384k1_i128_rshift(&ce, 62);

    secp384k1_i128_accum_mul(&cd, u, d5);
    secp384k1_i128_accum_mul(&cd, v, e5);
    secp384k1_i128_accum_mul(&ce, q, d5);
    secp384k1_i128_accum_mul(&ce, r, e5);
    if (modinfo->modulus.v[5]) {
        secp384k1_i128_accum_mul(&cd, modinfo->modulus.v[5], md);
        secp384k1_i128_accum_mul(&ce, modinfo->modulus.v[5], me);
    }
    d->v[4] = secp384k1_i128_to_u64(&cd) & M62; secp384k1_i128_rshift(&cd, 62);
    e->v[4] = secp384k1_i128_to_u64(&ce) & M62; secp384k1_i128_rshift(&ce, 62);

    secp384k1_i128_accum_mul(&cd, u, d6);
    secp384k1_i128_accum_mul(&cd, v, e6);
    secp384k1_i128_accum_mul(&ce, q, d6);
    secp384k1_i128_accum_mul(&ce, r, e6);
    secp384k1_i128_accum_mul(&cd, modinfo->modulus.v[6], md);
    secp384k1_i128_accum_mul(&ce, modinfo->modulus.v[6], me);
    d->v[5] = secp384k1_i128_to_u64(&cd) & M62; secp384k1_i128_rshift(&cd, 62);
    e->v[5] = secp384k1_i128_to_u64(&ce) & M62; secp384k1_i128_rshift(&ce, 62);

    d->v[6] = secp384k1_i128_to_i64(&cd);
    e->v[6] = secp384k1_i128_to_i64(&ce);

    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(d, 7, &modinfo->modulus, -2) > 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(d, 7, &modinfo->modulus, 1) < 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(e, 7, &modinfo->modulus, -2) > 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(e, 7, &modinfo->modulus, 1) < 0);
}

static void secp384k1_modinv64_update_fg_62(secp384k1_modinv64_signed62 *f, secp384k1_modinv64_signed62 *g, const secp384k1_modinv64_trans2x2 *t) {
    const uint64_t M62 = UINT64_MAX >> 2;
    const int64_t f0 = f->v[0], f1 = f->v[1], f2 = f->v[2], f3 = f->v[3], f4 = f->v[4], f5 = f->v[5], f6 = f->v[6];
    const int64_t g0 = g->v[0], g1 = g->v[1], g2 = g->v[2], g3 = g->v[3], g4 = g->v[4], g5 = g->v[5], g6 = g->v[6];
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    secp384k1_int128 cf, cg;

    secp384k1_i128_mul(&cf, u, f0);
    secp384k1_i128_accum_mul(&cf, v, g0);
    secp384k1_i128_mul(&cg, q, f0);
    secp384k1_i128_accum_mul(&cg, r, g0);
    VERIFY_CHECK((secp384k1_i128_to_u64(&cf) & M62) == 0); secp384k1_i128_rshift(&cf, 62);
    VERIFY_CHECK((secp384k1_i128_to_u64(&cg) & M62) == 0); secp384k1_i128_rshift(&cg, 62);

    secp384k1_i128_accum_mul(&cf, u, f1);
    secp384k1_i128_accum_mul(&cf, v, g1);
    secp384k1_i128_accum_mul(&cg, q, f1);
    secp384k1_i128_accum_mul(&cg, r, g1);
    f->v[0] = secp384k1_i128_to_u64(&cf) & M62; secp384k1_i128_rshift(&cf, 62);
    g->v[0] = secp384k1_i128_to_u64(&cg) & M62; secp384k1_i128_rshift(&cg, 62);

    secp384k1_i128_accum_mul(&cf, u, f2);
    secp384k1_i128_accum_mul(&cf, v, g2);
    secp384k1_i128_accum_mul(&cg, q, f2);
    secp384k1_i128_accum_mul(&cg, r, g2);
    f->v[1] = secp384k1_i128_to_u64(&cf) & M62; secp384k1_i128_rshift(&cf, 62);
    g->v[1] = secp384k1_i128_to_u64(&cg) & M62; secp384k1_i128_rshift(&cg, 62);

    secp384k1_i128_accum_mul(&cf, u, f3);
    secp384k1_i128_accum_mul(&cf, v, g3);
    secp384k1_i128_accum_mul(&cg, q, f3);
    secp384k1_i128_accum_mul(&cg, r, g3);
    f->v[2] = secp384k1_i128_to_u64(&cf) & M62; secp384k1_i128_rshift(&cf, 62);
    g->v[2] = secp384k1_i128_to_u64(&cg) & M62; secp384k1_i128_rshift(&cg, 62);

    secp384k1_i128_accum_mul(&cf, u, f4);
    secp384k1_i128_accum_mul(&cf, v, g4);
    secp384k1_i128_accum_mul(&cg, q, f4);
    secp384k1_i128_accum_mul(&cg, r, g4);
    f->v[3] = secp384k1_i128_to_u64(&cf) & M62; secp384k1_i128_rshift(&cf, 62);
    g->v[3] = secp384k1_i128_to_u64(&cg) & M62; secp384k1_i128_rshift(&cg, 62);

    secp384k1_i128_accum_mul(&cf, u, f5);
    secp384k1_i128_accum_mul(&cf, v, g5);
    secp384k1_i128_accum_mul(&cg, q, f5);
    secp384k1_i128_accum_mul(&cg, r, g5);
    f->v[4] = secp384k1_i128_to_u64(&cf) & M62; secp384k1_i128_rshift(&cf, 62);
    g->v[4] = secp384k1_i128_to_u64(&cg) & M62; secp384k1_i128_rshift(&cg, 62);

    secp384k1_i128_accum_mul(&cf, u, f6);
    secp384k1_i128_accum_mul(&cf, v, g6);
    secp384k1_i128_accum_mul(&cg, q, f6);
    secp384k1_i128_accum_mul(&cg, r, g6);
    f->v[5] = secp384k1_i128_to_u64(&cf) & M62; secp384k1_i128_rshift(&cf, 62);
    g->v[5] = secp384k1_i128_to_u64(&cg) & M62; secp384k1_i128_rshift(&cg, 62);

    f->v[6] = secp384k1_i128_to_i64(&cf);
    g->v[6] = secp384k1_i128_to_i64(&cg);
}

static void secp384k1_modinv64_update_fg_62_var(int len, secp384k1_modinv64_signed62 *f, secp384k1_modinv64_signed62 *g, const secp384k1_modinv64_trans2x2 *t) {
    const uint64_t M62 = UINT64_MAX >> 2;
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    int64_t fi, gi;
    secp384k1_int128 cf, cg;
    int i;
    VERIFY_CHECK(len > 0);
    fi = f->v[0];
    gi = g->v[0];
    secp384k1_i128_mul(&cf, u, fi);
    secp384k1_i128_accum_mul(&cf, v, gi);
    secp384k1_i128_mul(&cg, q, fi);
    secp384k1_i128_accum_mul(&cg, r, gi);
    VERIFY_CHECK((secp384k1_i128_to_u64(&cf) & M62) == 0); secp384k1_i128_rshift(&cf, 62);
    VERIFY_CHECK((secp384k1_i128_to_u64(&cg) & M62) == 0); secp384k1_i128_rshift(&cg, 62);
    for (i = 1; i < len; ++i) {
        fi = f->v[i];
        gi = g->v[i];
        secp384k1_i128_accum_mul(&cf, u, fi);
        secp384k1_i128_accum_mul(&cf, v, gi);
        secp384k1_i128_accum_mul(&cg, q, fi);
        secp384k1_i128_accum_mul(&cg, r, gi);
        f->v[i - 1] = secp384k1_i128_to_u64(&cf) & M62; secp384k1_i128_rshift(&cf, 62);
        g->v[i - 1] = secp384k1_i128_to_u64(&cg) & M62; secp384k1_i128_rshift(&cg, 62);
    }
    f->v[len - 1] = secp384k1_i128_to_i64(&cf);
    g->v[len - 1] = secp384k1_i128_to_i64(&cg);
}

static void secp384k1_modinv64(secp384k1_modinv64_signed62 *x, const secp384k1_modinv64_modinfo *modinfo) {
    secp384k1_modinv64_signed62 d = {{0}};
    secp384k1_modinv64_signed62 e = {{1}};
    secp384k1_modinv64_signed62 f = modinfo->modulus;
    secp384k1_modinv64_signed62 g = *x;
    int i;
    int64_t zeta = -1;

    /* Do 15 iterations of 59 divsteps each = 885 divsteps. This suffices for 384-bit inputs. */
    for (i = 0; i < 15; ++i) {
        secp384k1_modinv64_trans2x2 t;
        zeta = secp384k1_modinv64_divsteps_59(zeta, f.v[0], g.v[0], &t);
        secp384k1_modinv64_update_de_62(&d, &e, &t, modinfo);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, 7, &modinfo->modulus, -1) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, 7, &modinfo->modulus, 1) <= 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, 7, &modinfo->modulus, -1) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, 7, &modinfo->modulus, 1) < 0);

        secp384k1_modinv64_update_fg_62(&f, &g, &t);

        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, 7, &modinfo->modulus, -1) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, 7, &modinfo->modulus, 1) <= 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, 7, &modinfo->modulus, -1) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, 7, &modinfo->modulus, 1) < 0);
    }

    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, 7, &SECP384K1_SIGNED62_ONE, 0) == 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, 7, &SECP384K1_SIGNED62_ONE, -1) == 0 ||
                 secp384k1_modinv64_mul_cmp_62(&f, 7, &SECP384K1_SIGNED62_ONE, 1) == 0 ||
                 (secp384k1_modinv64_mul_cmp_62(x, 7, &SECP384K1_SIGNED62_ONE, 0) == 0 &&
                  secp384k1_modinv64_mul_cmp_62(&d, 7, &SECP384K1_SIGNED62_ONE, 0) == 0 &&
                  secp384k1_modinv64_mul_cmp_62(&f, 7, &modinfo->modulus, 1) == 0));

    secp384k1_modinv64_normalize_62(&d, f.v[6], modinfo);
    *x = d;
}

static void secp384k1_modinv64_var(secp384k1_modinv64_signed62 *x, const secp384k1_modinv64_modinfo *modinfo) {
    secp384k1_modinv64_signed62 d = {{0}};
    secp384k1_modinv64_signed62 e = {{1}};
    secp384k1_modinv64_signed62 f = modinfo->modulus;
    secp384k1_modinv64_signed62 g = *x;
#ifdef VERIFY
    int i = 0;
#endif
    int j, len = 7;
    int64_t eta = -1;
    int64_t cond, fn, gn;

    while (1) {
        secp384k1_modinv64_trans2x2 t;
        eta = secp384k1_modinv64_divsteps_62_var(eta, f.v[0], g.v[0], &t);
        secp384k1_modinv64_update_de_62(&d, &e, &t, modinfo);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, len, &modinfo->modulus, -1) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, len, &modinfo->modulus, 1) <= 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, len, &modinfo->modulus, -1) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, len, &modinfo->modulus, 1) < 0);

        secp384k1_modinv64_update_fg_62_var(len, &f, &g, &t);
        if (g.v[0] == 0) {
            cond = 0;
            for (j = 1; j < len; ++j) {
                cond |= g.v[j];
            }
            if (cond == 0) break;
        }

        fn = f.v[len - 1];
        gn = g.v[len - 1];
        cond = ((int64_t)len - 2) >> 63;
        cond |= fn ^ (fn >> 63);
        cond |= gn ^ (gn >> 63);
        if (cond == 0) {
            f.v[len - 2] |= (uint64_t)fn << 62;
            g.v[len - 2] |= (uint64_t)gn << 62;
            --len;
        }

        VERIFY_CHECK(++i < 19); /* We should never need more than 19*62 = 1178 >= 1110 divsteps */
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, len, &modinfo->modulus, -1) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, len, &modinfo->modulus, 1) <= 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, len, &modinfo->modulus, -1) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, len, &modinfo->modulus, 1) < 0);
    }

    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, len, &SECP384K1_SIGNED62_ONE, 0) == 0);
    VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, len, &SECP384K1_SIGNED62_ONE, -1) == 0 ||
                 secp384k1_modinv64_mul_cmp_62(&f, len, &SECP384K1_SIGNED62_ONE, 1) == 0 ||
                 (secp384k1_modinv64_mul_cmp_62(x, 7, &SECP384K1_SIGNED62_ONE, 0) == 0 &&
                  secp384k1_modinv64_mul_cmp_62(&d, 7, &SECP384K1_SIGNED62_ONE, 0) == 0 &&
                  secp384k1_modinv64_mul_cmp_62(&f, len, &modinfo->modulus, 1) == 0));

    secp384k1_modinv64_normalize_62(&d, f.v[len - 1], modinfo);
    *x = d;
}

#ifdef VERIFY
#define JACOBI64_ITERATIONS 18
#else
#define JACOBI64_ITERATIONS 38
#endif

static int secp384k1_jacobi64_maybe_var(const secp384k1_modinv64_signed62 *x, const secp384k1_modinv64_modinfo *modinfo) {
    secp384k1_modinv64_signed62 f = modinfo->modulus;
    secp384k1_modinv64_signed62 g = *x;
    int j, len = 7;
    int64_t eta = -1;
    int64_t cond, fn, gn;
    int jac = 0;
    int count;

    VERIFY_CHECK(g.v[0] >= 0 && g.v[1] >= 0 && g.v[2] >= 0 && g.v[3] >= 0 && g.v[4] >= 0 && g.v[5] >= 0 && g.v[6] >= 0);
    VERIFY_CHECK((g.v[0] | g.v[1] | g.v[2] | g.v[3] | g.v[4] | g.v[5] | g.v[6]) != 0);

    for (count = 0; count < JACOBI64_ITERATIONS; ++count) {
        secp384k1_modinv64_trans2x2 t;
        eta = secp384k1_modinv64_posdivsteps_62_var(eta, f.v[0] | ((uint64_t)f.v[1] << 62), g.v[0] | ((uint64_t)g.v[1] << 62), &t, &jac);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, len, &modinfo->modulus, 0) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, len, &modinfo->modulus, 1) <= 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, len, &modinfo->modulus, 0) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, len, &modinfo->modulus, 1) < 0);

        secp384k1_modinv64_update_fg_62_var(len, &f, &g, &t);
        if (f.v[0] == 1) {
            cond = 0;
            for (j = 1; j < len; ++j) {
                cond |= f.v[j];
            }
            if (cond == 0) return 1 - 2*(jac & 1);
        }

        fn = f.v[len - 1];
        gn = g.v[len - 1];
        cond = ((int64_t)len - 2) >> 63;
        cond |= fn;
        cond |= gn;
        if (cond == 0) --len;

        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, len, &modinfo->modulus, 0) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&f, len, &modinfo->modulus, 1) <= 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, len, &modinfo->modulus, 0) > 0);
        VERIFY_CHECK(secp384k1_modinv64_mul_cmp_62(&g, len, &modinfo->modulus, 1) < 0);
    }

    return 0;
}

#endif /* SECP384K1_MODINV64_IMPL_H */
