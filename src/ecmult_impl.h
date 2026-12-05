/******************************************************************************
 * Copyright (c) 2013, 2014, 2017 Pieter Wuille, Andrew Poelstra, Jonas Nick  *
 * Distributed under the MIT software license, see the accompanying           *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.       *
 ******************************************************************************/

#ifndef SECP384K1_ECMULT_IMPL_H
#define SECP384K1_ECMULT_IMPL_H

#include <string.h>
#include <stdint.h>

#include "util.h"
#include "group.h"
#include "scalar.h"
#include "ecmult.h"
#include "precomputed_ecmult.h"

#if defined(EXHAUSTIVE_TEST_ORDER)
/* We need to lower these values for exhaustive tests because
 * the tables cannot have infinities in them (this breaks the
 * affine-isomorphism stuff which tracks z-ratios) */
#  if EXHAUSTIVE_TEST_ORDER > 128
#    define WINDOW_A 5
#  elif EXHAUSTIVE_TEST_ORDER > 8
#    define WINDOW_A 4
#  else
#    define WINDOW_A 2
#  endif
#else
/* optimal for 192-bit and 384-bit exponents. */
#  define WINDOW_A 5
#endif

#define WNAF_BITS 192
#define WNAF_SIZE_BITS(bits, w) CEIL_DIV(bits, w)
#define WNAF_SIZE(w) WNAF_SIZE_BITS(WNAF_BITS, w)

/* The number of objects allocated on the scratch space for ecmult_multi algorithms */
#define PIPPENGER_SCRATCH_OBJECTS 6
#define STRAUSS_SCRATCH_OBJECTS 5

#define PIPPENGER_MAX_BUCKET_WINDOW 12

/* Minimum number of points for which pippenger_wnaf is faster than strauss wnaf */
#define ECMULT_PIPPENGER_THRESHOLD 88

#define ECMULT_MAX_POINTS_PER_BATCH 5000000

/** Fill a table 'pre_a' with precomputed odd multiples of a.
 *  pre_a will contain [1*a,3*a,...,(2*n-1)*a], so it needs space for n group elements.
 *  zr needs space for n field elements.
 *
 *  Although pre_a is an array of _ge rather than _gej, it actually represents elements
 *  in Jacobian coordinates with their z coordinates omitted. The omitted z-coordinates
 *  can be recovered using z and zr. Using the notation z(b) to represent the omitted
 *  z coordinate of b:
 *  - z(pre_a[n-1]) = 'z'
 *  - z(pre_a[i-1]) = z(pre_a[i]) / zr[i] for n > i > 0
 *
 *  Lastly the zr[0] value, which isn't used above, is set so that:
 *  - a.z = z(pre_a[0]) / zr[0]
 */
static void secp384k1_ecmult_odd_multiples_table(size_t n, secp384k1_ge *pre_a, secp384k1_fe *zr, secp384k1_fe *z, const secp384k1_gej *a) {
    secp384k1_gej d, ai;
    secp384k1_ge d_ge;
    size_t i;

    VERIFY_CHECK(!secp384k1_gej_is_infinity(a));

    secp384k1_gej_double_var(&d, a, NULL);

    /*
     * Perform the additions using an isomorphic curve Y^2 = X^3 + 7*C^6 where C := d.z.
     * The isomorphism, phi, maps a secp384k1 point (x, y) to the point (x*C^2, y*C^3) on the other curve.
     * In Jacobian coordinates phi maps (x, y, z) to (x*C^2, y*C^3, z) or, equivalently to (x, y, z/C).
     *
     *     phi(x, y, z) = (x*C^2, y*C^3, z) = (x, y, z/C)
     *   d_ge := phi(d) = (d.x, d.y, 1)
     *     ai := phi(a) = (a.x*C^2, a.y*C^3, a.z)
     *
     * The group addition functions work correctly on these isomorphic curves.
     * In particular phi(d) is easy to represent in affine coordinates under this isomorphism.
     * This lets us use the faster secp384k1_gej_add_ge_var group addition function that we wouldn't be able to use otherwise.
     */
    secp384k1_ge_set_xy(&d_ge, &d.x, &d.y);
    secp384k1_ge_set_gej_zinv(&pre_a[0], a, &d.z);
    secp384k1_gej_set_ge(&ai, &pre_a[0]);
    ai.z = a->z;

    /* pre_a[0] is the point (a.x*C^2, a.y*C^3, a.z*C) which is equivalent to a.
     * Set zr[0] to C, which is the ratio between the omitted z(pre_a[0]) value and a.z.
     */
    zr[0] = d.z;

    for (i = 1; i < n; i++) {
        secp384k1_gej_add_ge_var(&ai, &ai, &d_ge, &zr[i]);
        secp384k1_ge_set_xy(&pre_a[i], &ai.x, &ai.y);
    }

    /* Multiply the last z-coordinate by C to undo the isomorphism.
     * Since the z-coordinates of the pre_a values are implied by the zr array of z-coordinate ratios,
     * undoing the isomorphism here undoes the isomorphism for all pre_a values.
     */
    secp384k1_fe_mul(z, &ai.z, &d.z);
}

SECP384K1_INLINE static void secp384k1_ecmult_table_verify(int n, int w) {
    (void)n;
    (void)w;
    VERIFY_CHECK(((n) & 1) == 1);
    VERIFY_CHECK((n) >= -((1 << ((w)-1)) - 1));
    VERIFY_CHECK((n) <=  ((1 << ((w)-1)) - 1));
}

SECP384K1_INLINE static void secp384k1_ecmult_table_get_ge(secp384k1_ge *r, const secp384k1_ge *pre, int n, int w) {
    secp384k1_ecmult_table_verify(n,w);
    if (n > 0) {
        *r = pre[(n-1)/2];
    } else {
        *r = pre[(-n-1)/2];
        secp384k1_fe_negate(&(r->y), &(r->y), 1);
    }
}

SECP384K1_INLINE static void secp384k1_ecmult_table_get_ge_lambda(secp384k1_ge *r, const secp384k1_ge *pre, const secp384k1_fe *x, int n, int w) {
    secp384k1_ecmult_table_verify(n,w);
    if (n > 0) {
        secp384k1_ge_set_xy(r, &x[(n-1)/2], &pre[(n-1)/2].y);
    } else {
        secp384k1_ge_set_xy(r, &x[(-n-1)/2], &pre[(-n-1)/2].y);
        secp384k1_fe_negate(&(r->y), &(r->y), 1);
    }
}

SECP384K1_INLINE static void secp384k1_ecmult_table_get_ge_storage(secp384k1_ge *r, const secp384k1_ge_storage *pre, int n, int w) {
    secp384k1_ecmult_table_verify(n,w);
    if (n > 0) {
        secp384k1_ge_from_storage(r, &pre[(n-1)/2]);
    } else {
        secp384k1_ge_from_storage(r, &pre[(-n-1)/2]);
        secp384k1_fe_negate(&(r->y), &(r->y), 1);
    }
}

/** Convert a number to WNAF notation. The number becomes represented by sum(2^i * wnaf[i], i=0..bits),
 *  with the following guarantees:
 *  - each wnaf[i] is either 0, or an odd integer between -(1<<(w-1) - 1) and (1<<(w-1) - 1)
 *  - two non-zero entries in wnaf are separated by at least w-1 zeroes.
 *  - the number of set values in wnaf is returned. This number is at most 384, and at most one more
 *    than the number of bits in the (absolute value) of the input.
 */
static int secp384k1_ecmult_wnaf(int *wnaf, int len, const secp384k1_scalar *a, int w) {
    secp384k1_scalar s;
    int last_set_bit = -1;
    int bit = 0;
    int sign = 1;
    int carry = 0;

    VERIFY_CHECK(wnaf != NULL);
    VERIFY_CHECK(0 <= len && len <= 384);
    VERIFY_CHECK(a != NULL);
    VERIFY_CHECK(2 <= w && w <= 31);

    for (bit = 0; bit < len; bit++) {
        wnaf[bit] = 0;
    }

    s = *a;
    if (secp384k1_scalar_get_bits_limb32(&s, 383, 1)) {
        secp384k1_scalar_negate(&s, &s);
        sign = -1;
    }

    bit = 0;
    while (bit < len) {
        int now;
        int word;
        if (secp384k1_scalar_get_bits_limb32(&s, bit, 1) == (unsigned int)carry) {
            bit++;
            continue;
        }

        now = w;
        if (now > len - bit) {
            now = len - bit;
        }

        word = secp384k1_scalar_get_bits_var(&s, bit, now) + carry;

        carry = (word >> (w-1)) & 1;
        word -= carry << w;

        wnaf[bit] = sign * word;
        last_set_bit = bit;

        bit += now;
    }
#ifdef VERIFY
    {
        int verify_bit = bit;

        VERIFY_CHECK(carry == 0);

        while (verify_bit < 384) {
            VERIFY_CHECK(secp384k1_scalar_get_bits_limb32(&s, verify_bit, 1) == 0);
            verify_bit++;
        }
    }
#endif
    return last_set_bit + 1;
}

/* Same as secp384k1_ecmult_wnaf, but stores to int8_t array. Requires w <= 8. */
static int secp384k1_ecmult_wnaf_small(int8_t *wnaf, int len, const secp384k1_scalar *a, int w) {
    int wnaf_tmp[384];
    int ret, i;

    VERIFY_CHECK(2 <= w && w <= 8);
    ret = secp384k1_ecmult_wnaf(wnaf_tmp, len, a, w);

    for (i = 0; i < len; i++) {
        wnaf[i] = (int8_t)wnaf_tmp[i];
    }

    return ret;
}

struct secp384k1_strauss_point_state {
    int8_t wnaf_na_1[193];
    int8_t wnaf_na_lam[193];
    int bits_na_1;
    int bits_na_lam;
};

struct secp384k1_strauss_state {
    /* aux is used to hold z-ratios, and then used to hold pre_a[i].x * BETA values. */
    secp384k1_fe* aux;
    secp384k1_ge* pre_a;
    struct secp384k1_strauss_point_state* ps;
};

static void secp384k1_ecmult_strauss_wnaf(const struct secp384k1_strauss_state *state, secp384k1_gej *r, size_t num, const secp384k1_gej *a, const secp384k1_scalar *na, const secp384k1_scalar *ng) {
    secp384k1_ge tmpa;
    secp384k1_fe Z;
    /* Split G factors. */
    secp384k1_scalar ng_1, ng_192;
    int wnaf_ng_1[193];
    int bits_ng_1 = 0;
    int wnaf_ng_192[193];
    int bits_ng_192 = 0;
    int i;
    int bits = 0;
    size_t np;
    size_t no = 0;

    secp384k1_fe_set_int(&Z, 1);
    for (np = 0; np < num; ++np) {
        secp384k1_gej tmp;
        secp384k1_scalar na_1, na_lam;
        if (secp384k1_scalar_is_zero(&na[np]) || secp384k1_gej_is_infinity(&a[np])) {
            continue;
        }
        /* split na into na_1 and na_lam (where na = na_1 + na_lam*lambda, and na_1 and na_lam are ~192 bit) */
        secp384k1_scalar_split_lambda(&na_1, &na_lam, &na[np]);

        /* build wnaf representation for na_1 and na_lam. */
        state->ps[no].bits_na_1   = secp384k1_ecmult_wnaf_small(state->ps[no].wnaf_na_1,   193, &na_1,   WINDOW_A);
        state->ps[no].bits_na_lam = secp384k1_ecmult_wnaf_small(state->ps[no].wnaf_na_lam, 193, &na_lam, WINDOW_A);
        VERIFY_CHECK(state->ps[no].bits_na_1 <= 193);
        VERIFY_CHECK(state->ps[no].bits_na_lam <= 193);
        if (state->ps[no].bits_na_1 > bits) {
            bits = state->ps[no].bits_na_1;
        }
        if (state->ps[no].bits_na_lam > bits) {
            bits = state->ps[no].bits_na_lam;
        }

        /* Calculate odd multiples of a.
         * All multiples are brought to the same Z 'denominator', which is stored
         * in Z. Due to secp384k1' isomorphism we can do all operations pretending
         * that the Z coordinate was 1, use affine addition formulae, and correct
         * the Z coordinate of the result once at the end.
         * The exception is the precomputed G table points, which are actually
         * affine. Compared to the base used for other points, they have a Z ratio
         * of 1/Z, so we can use secp384k1_gej_add_zinv_var, which uses the same
         * isomorphism to efficiently add with a known Z inverse.
         */
        tmp = a[np];
        if (no) {
            secp384k1_gej_rescale(&tmp, &Z);
        }
        secp384k1_ecmult_odd_multiples_table(ECMULT_TABLE_SIZE(WINDOW_A), state->pre_a + no * ECMULT_TABLE_SIZE(WINDOW_A), state->aux + no * ECMULT_TABLE_SIZE(WINDOW_A), &Z, &tmp);
        if (no) secp384k1_fe_mul(state->aux + no * ECMULT_TABLE_SIZE(WINDOW_A), state->aux + no * ECMULT_TABLE_SIZE(WINDOW_A), &(a[np].z));

        ++no;
    }

    /* Bring them to the same Z denominator. */
    if (no) {
        secp384k1_ge_table_set_globalz(ECMULT_TABLE_SIZE(WINDOW_A) * no, state->pre_a, state->aux);
    }

    for (np = 0; np < no; ++np) {
        size_t j;
        for (j = 0; j < ECMULT_TABLE_SIZE(WINDOW_A); j++) {
            secp384k1_fe_mul(&state->aux[np * ECMULT_TABLE_SIZE(WINDOW_A) + j], &state->pre_a[np * ECMULT_TABLE_SIZE(WINDOW_A) + j].x, &secp384k1_const_beta);
        }
    }

    if (ng) {
        /* split ng into ng_1 and ng_192 (where gn = gn_1 + gn_192*2^192, and gn_1 and gn_192 are ~192 bit) */
        secp384k1_scalar_split_192(&ng_1, &ng_192, ng);

        /* Build wnaf representation for ng_1 and ng_192 */
        bits_ng_1   = secp384k1_ecmult_wnaf(wnaf_ng_1,   193, &ng_1,   WINDOW_G);
        bits_ng_192 = secp384k1_ecmult_wnaf(wnaf_ng_192, 193, &ng_192, WINDOW_G);
        if (bits_ng_1 > bits) {
            bits = bits_ng_1;
        }
        if (bits_ng_192 > bits) {
            bits = bits_ng_192;
        }
    }

    secp384k1_gej_set_infinity(r);

    for (i = bits - 1; i >= 0; i--) {
        int n;
        secp384k1_gej_double_var(r, r, NULL);
        for (np = 0; np < no; ++np) {
            if (i < state->ps[np].bits_na_1 && (n = state->ps[np].wnaf_na_1[i])) {
                secp384k1_ecmult_table_get_ge(&tmpa, state->pre_a + np * ECMULT_TABLE_SIZE(WINDOW_A), n, WINDOW_A);
                secp384k1_gej_add_ge_var(r, r, &tmpa, NULL);
            }
            if (i < state->ps[np].bits_na_lam && (n = state->ps[np].wnaf_na_lam[i])) {
                secp384k1_ecmult_table_get_ge_lambda(&tmpa, state->pre_a + np * ECMULT_TABLE_SIZE(WINDOW_A), state->aux + np * ECMULT_TABLE_SIZE(WINDOW_A), n, WINDOW_A);
                secp384k1_gej_add_ge_var(r, r, &tmpa, NULL);
            }
        }
        if (i < bits_ng_1 && (n = wnaf_ng_1[i])) {
            secp384k1_ecmult_table_get_ge_storage(&tmpa, secp384k1_pre_g, n, WINDOW_G);
            secp384k1_gej_add_zinv_var(r, r, &tmpa, &Z);
        }
        if (i < bits_ng_192 && (n = wnaf_ng_192[i])) {
            secp384k1_ecmult_table_get_ge_storage(&tmpa, secp384k1_pre_g_192, n, WINDOW_G);
            secp384k1_gej_add_zinv_var(r, r, &tmpa, &Z);
        }
    }

    if (!secp384k1_gej_is_infinity(r)) {
        secp384k1_fe_mul(&r->z, &r->z, &Z);
    }
}

static void secp384k1_ecmult(secp384k1_gej *r, const secp384k1_gej *a, const secp384k1_scalar *na, const secp384k1_scalar *ng) {
    secp384k1_fe aux[ECMULT_TABLE_SIZE(WINDOW_A)];
    secp384k1_ge pre_a[ECMULT_TABLE_SIZE(WINDOW_A)];
    struct secp384k1_strauss_point_state ps[1];
    struct secp384k1_strauss_state state;

    state.aux = aux;
    state.pre_a = pre_a;
    state.ps = ps;
    secp384k1_ecmult_strauss_wnaf(&state, r, 1, a, na, ng);
}

static size_t secp384k1_strauss_scratch_size(size_t n_points) {
    static const size_t point_size = (sizeof(secp384k1_ge) + sizeof(secp384k1_fe)) * ECMULT_TABLE_SIZE(WINDOW_A) + sizeof(struct secp384k1_strauss_point_state) + sizeof(secp384k1_gej) + sizeof(secp384k1_scalar);
    return n_points*point_size;
}

static int secp384k1_ecmult_strauss_batch(const secp384k1_callback* error_callback, secp384k1_scratch *scratch, secp384k1_gej *r, const secp384k1_scalar *inp_g_sc, secp384k1_ecmult_multi_callback cb, void *cbdata, size_t n_points, size_t cb_offset) {
    secp384k1_gej* points;
    secp384k1_scalar* scalars;
    struct secp384k1_strauss_state state;
    size_t i;
    const size_t scratch_checkpoint = secp384k1_scratch_checkpoint(error_callback, scratch);

    secp384k1_gej_set_infinity(r);
    if (inp_g_sc == NULL && n_points == 0) {
        return 1;
    }

    /* We allocate STRAUSS_SCRATCH_OBJECTS objects on the scratch space. If these
     * allocations change, make sure to update the STRAUSS_SCRATCH_OBJECTS
     * constant and strauss_scratch_size accordingly. */
    points = (secp384k1_gej*)secp384k1_scratch_alloc(error_callback, scratch, n_points * sizeof(secp384k1_gej));
    scalars = (secp384k1_scalar*)secp384k1_scratch_alloc(error_callback, scratch, n_points * sizeof(secp384k1_scalar));
    state.aux = (secp384k1_fe*)secp384k1_scratch_alloc(error_callback, scratch, n_points * ECMULT_TABLE_SIZE(WINDOW_A) * sizeof(secp384k1_fe));
    state.pre_a = (secp384k1_ge*)secp384k1_scratch_alloc(error_callback, scratch, n_points * ECMULT_TABLE_SIZE(WINDOW_A) * sizeof(secp384k1_ge));
    state.ps = (struct secp384k1_strauss_point_state*)secp384k1_scratch_alloc(error_callback, scratch, n_points * sizeof(struct secp384k1_strauss_point_state));

    if (points == NULL || scalars == NULL || state.aux == NULL || state.pre_a == NULL || state.ps == NULL) {
        secp384k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
        return 0;
    }

    for (i = 0; i < n_points; i++) {
        secp384k1_ge point;
        if (!cb(&scalars[i], &point, i+cb_offset, cbdata)) {
            secp384k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
            return 0;
        }
        secp384k1_gej_set_ge(&points[i], &point);
    }
    secp384k1_ecmult_strauss_wnaf(&state, r, n_points, points, scalars, inp_g_sc);
    secp384k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
    return 1;
}

/* Wrapper for secp384k1_ecmult_multi_func interface */
static int secp384k1_ecmult_strauss_batch_single(const secp384k1_callback* error_callback, secp384k1_scratch *scratch, secp384k1_gej *r, const secp384k1_scalar *inp_g_sc, secp384k1_ecmult_multi_callback cb, void *cbdata, size_t n) {
    return secp384k1_ecmult_strauss_batch(error_callback, scratch, r, inp_g_sc, cb, cbdata, n, 0);
}

static size_t secp384k1_strauss_max_points(const secp384k1_callback* error_callback, secp384k1_scratch *scratch) {
    return secp384k1_scratch_max_allocation(error_callback, scratch, STRAUSS_SCRATCH_OBJECTS) / secp384k1_strauss_scratch_size(1);
}

/** Convert a number to WNAF notation.
 *  The number becomes represented by sum(2^{wi} * wnaf[i], i=0..WNAF_SIZE(w)+1) - return_val.
 *  It has the following guarantees:
 *  - each wnaf[i] is either 0 or an odd integer between -(1 << w) and (1 << w)
 *  - the number of words set is always WNAF_SIZE(w)
 *  - the returned skew is 0 or 1
 */
static int secp384k1_wnaf_fixed(int *wnaf, const secp384k1_scalar *s, int w) {
    int skew = 0;
    int pos;
    int max_pos;
    int last_w;
    const secp384k1_scalar *work = s;

    if (secp384k1_scalar_is_zero(s)) {
        for (pos = 0; pos < WNAF_SIZE(w); pos++) {
            wnaf[pos] = 0;
        }
        return 0;
    }

    if (secp384k1_scalar_is_even(s)) {
        skew = 1;
    }

    wnaf[0] = secp384k1_scalar_get_bits_var(work, 0, w) + skew;
    /* Compute last window size. Relevant when window size doesn't divide the
     * number of bits in the scalar */
    last_w = WNAF_BITS - (WNAF_SIZE(w) - 1) * w;

    /* Store the position of the first nonzero word in max_pos to allow
     * skipping leading zeros when calculating the wnaf. */
    for (pos = WNAF_SIZE(w) - 1; pos > 0; pos--) {
        int val = secp384k1_scalar_get_bits_var(work, pos * w, pos == WNAF_SIZE(w)-1 ? last_w : w);
        if(val != 0) {
            break;
        }
        wnaf[pos] = 0;
    }
    max_pos = pos;
    pos = 1;

    while (pos <= max_pos) {
        int val = secp384k1_scalar_get_bits_var(work, pos * w, pos == WNAF_SIZE(w)-1 ? last_w : w);
        if ((val & 1) == 0) {
            wnaf[pos - 1] -= (1 << w);
            wnaf[pos] = (val + 1);
        } else {
            wnaf[pos] = val;
        }
        /* Set a coefficient to zero if it is 1 or -1 and the proceeding digit
         * is strictly negative or strictly positive respectively. Only change
         * coefficients at previous positions because above code assumes that
         * wnaf[pos - 1] is odd.
         */
        if (pos >= 2 && ((wnaf[pos - 1] == 1 && wnaf[pos - 2] < 0) || (wnaf[pos - 1] == -1 && wnaf[pos - 2] > 0))) {
            if (wnaf[pos - 1] == 1) {
                wnaf[pos - 2] += 1 << w;
            } else {
                wnaf[pos - 2] -= 1 << w;
            }
            wnaf[pos - 1] = 0;
        }
        ++pos;
    }

    return skew;
}

struct secp384k1_pippenger_point_state {
    int skew_na;
    size_t input_pos;
};

struct secp384k1_pippenger_state {
    int *wnaf_na;
    struct secp384k1_pippenger_point_state* ps;
};

/*
 * pippenger_wnaf computes the result of a multi-point multiplication as
 * follows: The scalars are brought into wnaf with n_wnaf elements each. Then
 * for every i < n_wnaf, first each point is added to a "bucket" corresponding
 * to the point's wnaf[i]. Second, the buckets are added together such that
 * r += 1*bucket[0] + 3*bucket[1] + 5*bucket[2] + ...
 */
static int secp384k1_ecmult_pippenger_wnaf(secp384k1_gej *buckets, int bucket_window, struct secp384k1_pippenger_state *state, secp384k1_gej *r, const secp384k1_scalar *sc, const secp384k1_ge *pt, size_t num) {
    size_t n_wnaf = WNAF_SIZE(bucket_window+1);
    size_t np;
    size_t no = 0;
    int i;

    for (np = 0; np < num; ++np) {
        if (secp384k1_scalar_is_zero(&sc[np]) || secp384k1_ge_is_infinity(&pt[np])) {
            continue;
        }
        state->ps[no].input_pos = np;
        state->ps[no].skew_na = secp384k1_wnaf_fixed(&state->wnaf_na[no*n_wnaf], &sc[np], bucket_window+1);
        no++;
    }
    secp384k1_gej_set_infinity(r);

    if (no == 0) {
        return 1;
    }

    for (i = n_wnaf - 1; i >= 0; i--) {
        secp384k1_gej running_sum;
        int j;
        size_t buc;

        for (buc = 0; buc < ECMULT_TABLE_SIZE(bucket_window+2); buc++) {
            secp384k1_gej_set_infinity(&buckets[buc]);
        }

        for (np = 0; np < no; ++np) {
            int n = state->wnaf_na[np*n_wnaf + i];
            struct secp384k1_pippenger_point_state point_state = state->ps[np];
            secp384k1_ge tmp;

            if (i == 0) {
                /* correct for wnaf skew */
                int skew = point_state.skew_na;
                if (skew) {
                    secp384k1_ge_neg(&tmp, &pt[point_state.input_pos]);
                    secp384k1_gej_add_ge_var(&buckets[0], &buckets[0], &tmp, NULL);
                }
            }
            if (n > 0) {
                buc = (n - 1)/2;
                secp384k1_gej_add_ge_var(&buckets[buc], &buckets[buc], &pt[point_state.input_pos], NULL);
            } else if (n < 0) {
                buc = -(n + 1)/2;
                secp384k1_ge_neg(&tmp, &pt[point_state.input_pos]);
                secp384k1_gej_add_ge_var(&buckets[buc], &buckets[buc], &tmp, NULL);
            }
        }

        for (j = 0; j < bucket_window; j++) {
            secp384k1_gej_double_var(r, r, NULL);
        }

        secp384k1_gej_set_infinity(&running_sum);
        /* Accumulate the sum: bucket[0] + 3*bucket[1] + 5*bucket[2] + 7*bucket[3] + ...
         *                   = bucket[0] +   bucket[1] +   bucket[2] +   bucket[3] + ...
         *                   +         2 *  (bucket[1] + 2*bucket[2] + 3*bucket[3] + ...)
         * using an intermediate running sum:
         * running_sum = bucket[0] +   bucket[1] +   bucket[2] + ...
         *
         * The doubling is done implicitly by deferring the final window doubling (of 'r').
         */
        for (buc = ECMULT_TABLE_SIZE(bucket_window+2) - 1; buc > 0; buc--) {
            secp384k1_gej_add_var(&running_sum, &running_sum, &buckets[buc], NULL);
            secp384k1_gej_add_var(r, r, &running_sum, NULL);
        }

        secp384k1_gej_add_var(&running_sum, &running_sum, &buckets[0], NULL);
        secp384k1_gej_double_var(r, r, NULL);
        secp384k1_gej_add_var(r, r, &running_sum, NULL);
    }
    return 1;
}

/**
 * Returns optimal bucket_window (number of bits of a scalar represented by a
 * set of buckets) for a given number of points.
 */
static int secp384k1_pippenger_bucket_window(size_t n) {
    if (n <= 1) {
        return 1;
    } else if (n <= 4) {
        return 2;
    } else if (n <= 20) {
        return 3;
    } else if (n <= 57) {
        return 4;
    } else if (n <= 136) {
        return 5;
    } else if (n <= 235) {
        return 6;
    } else if (n <= 1260) {
        return 7;
    } else if (n <= 4420) {
        return 9;
    } else if (n <= 7880) {
        return 10;
    } else if (n <= 16050) {
        return 11;
    } else {
        return PIPPENGER_MAX_BUCKET_WINDOW;
    }
}

/**
 * Returns the maximum optimal number of points for a bucket_window.
 */
static size_t secp384k1_pippenger_bucket_window_inv(int bucket_window) {
    switch(bucket_window) {
        case 1: return 1;
        case 2: return 4;
        case 3: return 20;
        case 4: return 57;
        case 5: return 136;
        case 6: return 235;
        case 7: return 1260;
        case 8: return 1260;
        case 9: return 4420;
        case 10: return 7880;
        case 11: return 16050;
        case PIPPENGER_MAX_BUCKET_WINDOW: return SIZE_MAX;
    }
    return 0;
}


SECP384K1_INLINE static void secp384k1_ecmult_endo_split(secp384k1_scalar *s1, secp384k1_scalar *s2, secp384k1_ge *p1, secp384k1_ge *p2) {
    secp384k1_scalar tmp = *s1;
    secp384k1_scalar_split_lambda(s1, s2, &tmp);
    secp384k1_ge_mul_lambda(p2, p1);

    if (secp384k1_scalar_is_high(s1)) {
        secp384k1_scalar_negate(s1, s1);
        secp384k1_ge_neg(p1, p1);
    }
    if (secp384k1_scalar_is_high(s2)) {
        secp384k1_scalar_negate(s2, s2);
        secp384k1_ge_neg(p2, p2);
    }
}

/**
 * Returns the scratch size required for a given number of points (excluding
 * base point G) without considering alignment.
 */
static size_t secp384k1_pippenger_scratch_size(size_t n_points, int bucket_window) {
    size_t entries = 2*n_points + 2;
    size_t entry_size = sizeof(secp384k1_ge) + sizeof(secp384k1_scalar) + sizeof(struct secp384k1_pippenger_point_state) + (WNAF_SIZE(bucket_window+1)+1)*sizeof(int);
    return (sizeof(secp384k1_gej) << bucket_window) + sizeof(struct secp384k1_pippenger_state) + entries * entry_size;
}

static int secp384k1_ecmult_pippenger_batch(const secp384k1_callback* error_callback, secp384k1_scratch *scratch, secp384k1_gej *r, const secp384k1_scalar *inp_g_sc, secp384k1_ecmult_multi_callback cb, void *cbdata, size_t n_points, size_t cb_offset) {
    const size_t scratch_checkpoint = secp384k1_scratch_checkpoint(error_callback, scratch);
    /* Use 2(n+1) with the endomorphism, when calculating batch
     * sizes. The reason for +1 is that we add the G scalar to the list of
     * other scalars. */
    size_t entries = 2*n_points + 2;
    secp384k1_ge *points;
    secp384k1_scalar *scalars;
    secp384k1_gej *buckets;
    struct secp384k1_pippenger_state *state_space;
    size_t idx = 0;
    size_t point_idx = 0;
    int bucket_window;

    secp384k1_gej_set_infinity(r);
    if (inp_g_sc == NULL && n_points == 0) {
        return 1;
    }
    bucket_window = secp384k1_pippenger_bucket_window(n_points);

    /* We allocate PIPPENGER_SCRATCH_OBJECTS objects on the scratch space. If
     * these allocations change, make sure to update the
     * PIPPENGER_SCRATCH_OBJECTS constant and pippenger_scratch_size
     * accordingly. */
    points = (secp384k1_ge *) secp384k1_scratch_alloc(error_callback, scratch, entries * sizeof(*points));
    scalars = (secp384k1_scalar *) secp384k1_scratch_alloc(error_callback, scratch, entries * sizeof(*scalars));
    state_space = (struct secp384k1_pippenger_state *) secp384k1_scratch_alloc(error_callback, scratch, sizeof(*state_space));
    if (points == NULL || scalars == NULL || state_space == NULL) {
        secp384k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
        return 0;
    }
    state_space->ps = (struct secp384k1_pippenger_point_state *) secp384k1_scratch_alloc(error_callback, scratch, entries * sizeof(*state_space->ps));
    state_space->wnaf_na = (int *) secp384k1_scratch_alloc(error_callback, scratch, entries*(WNAF_SIZE(bucket_window+1)) * sizeof(int));
    buckets = (secp384k1_gej *) secp384k1_scratch_alloc(error_callback, scratch, ((size_t)1 << bucket_window) * sizeof(*buckets));
    if (state_space->ps == NULL || state_space->wnaf_na == NULL || buckets == NULL) {
        secp384k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
        return 0;
    }

    if (inp_g_sc != NULL) {
        scalars[0] = *inp_g_sc;
        points[0] = secp384k1_ge_const_g;
        idx++;
        secp384k1_ecmult_endo_split(&scalars[0], &scalars[1], &points[0], &points[1]);
        idx++;
    }

    while (point_idx < n_points) {
        if (!cb(&scalars[idx], &points[idx], point_idx + cb_offset, cbdata)) {
            secp384k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
            return 0;
        }
        idx++;
        secp384k1_ecmult_endo_split(&scalars[idx - 1], &scalars[idx], &points[idx - 1], &points[idx]);
        idx++;
        point_idx++;
    }

    secp384k1_ecmult_pippenger_wnaf(buckets, bucket_window, state_space, r, scalars, points, idx);
    secp384k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
    return 1;
}

/* Wrapper for secp384k1_ecmult_multi_func interface */
static int secp384k1_ecmult_pippenger_batch_single(const secp384k1_callback* error_callback, secp384k1_scratch *scratch, secp384k1_gej *r, const secp384k1_scalar *inp_g_sc, secp384k1_ecmult_multi_callback cb, void *cbdata, size_t n) {
    return secp384k1_ecmult_pippenger_batch(error_callback, scratch, r, inp_g_sc, cb, cbdata, n, 0);
}

/**
 * Returns the maximum number of points in addition to G that can be used with
 * a given scratch space. The function ensures that fewer points may also be
 * used.
 */
static size_t secp384k1_pippenger_max_points(const secp384k1_callback* error_callback, secp384k1_scratch *scratch) {
    size_t max_alloc = secp384k1_scratch_max_allocation(error_callback, scratch, PIPPENGER_SCRATCH_OBJECTS);
    int bucket_window;
    size_t res = 0;

    for (bucket_window = 1; bucket_window <= PIPPENGER_MAX_BUCKET_WINDOW; bucket_window++) {
        size_t n_points;
        size_t max_points = secp384k1_pippenger_bucket_window_inv(bucket_window);
        size_t space_for_points;
        size_t space_overhead;
        size_t entry_size = sizeof(secp384k1_ge) + sizeof(secp384k1_scalar) + sizeof(struct secp384k1_pippenger_point_state) + (WNAF_SIZE(bucket_window+1)+1)*sizeof(int);

        entry_size = 2*entry_size;
        space_overhead = (sizeof(secp384k1_gej) << bucket_window) + entry_size + sizeof(struct secp384k1_pippenger_state);
        if (space_overhead > max_alloc) {
            break;
        }
        space_for_points = max_alloc - space_overhead;

        n_points = space_for_points/entry_size;
        n_points = n_points > max_points ? max_points : n_points;
        if (n_points > res) {
            res = n_points;
        }
        if (n_points < max_points) {
            /* A larger bucket_window may support even more points. But if we
             * would choose that then the caller couldn't safely use any number
             * smaller than what this function returns */
            break;
        }
    }
    return res;
}

/* Computes ecmult_multi by simply multiplying and adding each point. Does not
 * require a scratch space */
static int secp384k1_ecmult_multi_simple_var(secp384k1_gej *r, const secp384k1_scalar *inp_g_sc, secp384k1_ecmult_multi_callback cb, void *cbdata, size_t n_points) {
    size_t point_idx;
    secp384k1_gej tmpj;

    secp384k1_gej_set_infinity(r);
    secp384k1_gej_set_infinity(&tmpj);
    /* r = inp_g_sc*G */
    secp384k1_ecmult(r, &tmpj, &secp384k1_scalar_zero, inp_g_sc);
    for (point_idx = 0; point_idx < n_points; point_idx++) {
        secp384k1_ge point;
        secp384k1_gej pointj;
        secp384k1_scalar scalar;
        if (!cb(&scalar, &point, point_idx, cbdata)) {
            return 0;
        }
        /* r += scalar*point */
        secp384k1_gej_set_ge(&pointj, &point);
        secp384k1_ecmult(&tmpj, &pointj, &scalar, NULL);
        secp384k1_gej_add_var(r, r, &tmpj, NULL);
    }
    return 1;
}

/* Compute the number of batches and the batch size given the maximum batch size and the
 * total number of points */
static int secp384k1_ecmult_multi_batch_size_helper(size_t *n_batches, size_t *n_batch_points, size_t max_n_batch_points, size_t n) {
    if (max_n_batch_points == 0) {
        return 0;
    }
    if (max_n_batch_points > ECMULT_MAX_POINTS_PER_BATCH) {
        max_n_batch_points = ECMULT_MAX_POINTS_PER_BATCH;
    }
    if (n == 0) {
        *n_batches = 0;
        *n_batch_points = 0;
        return 1;
    }
    /* Compute ceil(n/max_n_batch_points) and ceil(n/n_batches) */
    *n_batches = CEIL_DIV(n, max_n_batch_points);
    *n_batch_points = CEIL_DIV(n, *n_batches);
    return 1;
}

typedef int (*secp384k1_ecmult_multi_func)(const secp384k1_callback* error_callback, secp384k1_scratch*, secp384k1_gej*, const secp384k1_scalar*, secp384k1_ecmult_multi_callback cb, void*, size_t);
static int secp384k1_ecmult_multi_var(const secp384k1_callback* error_callback, secp384k1_scratch *scratch, secp384k1_gej *r, const secp384k1_scalar *inp_g_sc, secp384k1_ecmult_multi_callback cb, void *cbdata, size_t n) {
    size_t i;

    int (*f)(const secp384k1_callback* error_callback, secp384k1_scratch*, secp384k1_gej*, const secp384k1_scalar*, secp384k1_ecmult_multi_callback cb, void*, size_t, size_t);
    size_t n_batches;
    size_t n_batch_points;

    secp384k1_gej_set_infinity(r);
    if (inp_g_sc == NULL && n == 0) {
        return 1;
    } else if (n == 0) {
        secp384k1_ecmult(r, r, &secp384k1_scalar_zero, inp_g_sc);
        return 1;
    }
    if (scratch == NULL) {
        return secp384k1_ecmult_multi_simple_var(r, inp_g_sc, cb, cbdata, n);
    }

    /* Compute the batch sizes for Pippenger's algorithm given a scratch space. If it's greater than
     * a threshold use Pippenger's algorithm. Otherwise use Strauss' algorithm.
     * As a first step check if there's enough space for Pippenger's algo (which requires less space
     * than Strauss' algo) and if not, use the simple algorithm. */
    if (!secp384k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, secp384k1_pippenger_max_points(error_callback, scratch), n)) {
        return secp384k1_ecmult_multi_simple_var(r, inp_g_sc, cb, cbdata, n);
    }
    if (n_batch_points >= ECMULT_PIPPENGER_THRESHOLD) {
        f = secp384k1_ecmult_pippenger_batch;
    } else {
        if (!secp384k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, secp384k1_strauss_max_points(error_callback, scratch), n)) {
            return secp384k1_ecmult_multi_simple_var(r, inp_g_sc, cb, cbdata, n);
        }
        f = secp384k1_ecmult_strauss_batch;
    }
    for(i = 0; i < n_batches; i++) {
        size_t nbp = n < n_batch_points ? n : n_batch_points;
        size_t offset = n_batch_points*i;
        secp384k1_gej tmp;
        if (!f(error_callback, scratch, &tmp, i == 0 ? inp_g_sc : NULL, cb, cbdata, nbp, offset)) {
            return 0;
        }
        secp384k1_gej_add_var(r, r, &tmp, NULL);
        n -= nbp;
    }
    return 1;
}

#endif /* SECP384K1_ECMULT_IMPL_H */
