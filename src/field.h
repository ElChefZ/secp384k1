/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_FIELD_H
#define SECP384K1_FIELD_H

#include "util.h"

/* This file defines the generic interface for working with secp384k1_fe
 * objects, which represent field elements (integers modulo 2^384 - 25454517).
 *
 * The actual definition of the secp384k1_fe type depends on the chosen field
 * implementation; see the field_8x52.h and field_15x26.h files for details.
 *
 * All secp384k1_fe objects have implicit properties that determine what
 * operations are permitted on it. These are purely a function of what
 * secp384k1_fe_ operations are applied on it, generally (implicitly) fixed at
 * compile time, and do not depend on the chosen field implementation. Despite
 * that, what these properties actually entail for the field representation
 * values depends on the chosen field implementation. These properties are:
 * - magnitude: an integer in [0,32]
 * - normalized: 0 or 1; normalized=1 implies magnitude <= 1.
 *
 * In VERIFY mode, they are materialized explicitly as fields in the struct,
 * allowing run-time verification of these properties. In that case, the field
 * implementation also provides a secp384k1_fe_verify routine to verify that
 * these fields match the run-time value and perform internal consistency
 * checks. */
#ifdef VERIFY
#  define SECP384K1_FE_VERIFY_FIELDS \
    int magnitude; \
    int normalized;
#else
#  define SECP384K1_FE_VERIFY_FIELDS
#endif

#if defined(SECP384K1_WIDEMUL_INT128)
#include "field_8x52.h"
#elif defined(SECP384K1_WIDEMUL_INT64)
#include "field_15x26.h"
#else
#error "Please select wide multiplication implementation"
#endif

#ifdef VERIFY
/* Magnitude and normalized value for constants. */
#define SECP384K1_FE_VERIFY_CONST(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) \
    /* Magnitude is 0 for constant 0; 1 otherwise. */ \
    , (((d11) | (d10) | (d9) | (d8) | (d7) | (d6) | (d5) | (d4) | (d3) | (d2) | (d1) | (d0)) != 0) \
    /* Normalized is 1 unless sum(d_i<<(32*i) for i=0..11) >= field modulus p = 2^384 - 0x18467b5. */ \
    , (!((((d11) & (d10) & (d9) & (d8) & (d7) & (d6) & (d5) & (d4) & (d3) & (d2) & (d1)) == 0xfffffffful) && ((uint32_t)(d0) >= 0xfe7b984bul)))
#else
#define SECP384K1_FE_VERIFY_CONST(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0)
#endif

/** This expands to an initializer for a secp384k1_fe valued sum(2^(i*32) * d_i, i=0..11) mod p.
 *
 * It has magnitude 1, unless d_i are all 0, in which case the magnitude is 0.
 * It is normalized, unless sum(2^(i*32) * d_i, i=0..11) >= p.
 *
 * SECP384K1_FE_CONST_INNER is provided by the implementation.
 */
#define SECP384K1_FE_CONST(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) \
    {SECP384K1_FE_CONST_INNER((d11), (d10), (d9), (d8), (d7), (d6), (d5), (d4), (d3), (d2), (d1), (d0)) \
     SECP384K1_FE_VERIFY_CONST((d11), (d10), (d9), (d8), (d7), (d6), (d5), (d4), (d3), (d2), (d1), (d0)) }

static const secp384k1_fe secp384k1_fe_one = SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1);
static const secp384k1_fe secp384k1_const_beta = SECP384K1_FE_CONST(
    0xfd555c6aul, 0x4f68ff0cul, 0x6d755a83ul, 0x54984168ul,
    0xedfc9a3eul, 0x962a52f1ul, 0x71bf6ebeul, 0x1418be85ul,
    0xc51d1e52ul, 0xa9ff5c4ful, 0xdf2e6459ul, 0x20891f0dul
);

#ifndef VERIFY
/* In non-VERIFY mode, we #define the fe operations to be identical to their
 * internal field implementation, to avoid the potential overhead of a
 * function call (even though presumably inlinable). */
#  define secp384k1_fe_normalize secp384k1_fe_impl_normalize
#  define secp384k1_fe_normalize_weak secp384k1_fe_impl_normalize_weak
#  define secp384k1_fe_normalize_var secp384k1_fe_impl_normalize_var
#  define secp384k1_fe_normalizes_to_zero secp384k1_fe_impl_normalizes_to_zero
#  define secp384k1_fe_normalizes_to_zero_var secp384k1_fe_impl_normalizes_to_zero_var
#  define secp384k1_fe_set_int_unchecked secp384k1_fe_impl_set_int_unchecked
#  define secp384k1_fe_is_zero secp384k1_fe_impl_is_zero
#  define secp384k1_fe_is_odd secp384k1_fe_impl_is_odd
#  define secp384k1_fe_cmp_var secp384k1_fe_impl_cmp_var
#  define secp384k1_fe_set_b48_mod secp384k1_fe_impl_set_b48_mod
#  define secp384k1_fe_set_b48_limit secp384k1_fe_impl_set_b48_limit
#  define secp384k1_fe_get_b48 secp384k1_fe_impl_get_b48
#  define secp384k1_fe_negate_unchecked secp384k1_fe_impl_negate_unchecked
#  define secp384k1_fe_mul_int_unchecked secp384k1_fe_impl_mul_int_unchecked
#  define secp384k1_fe_add secp384k1_fe_impl_add
#  define secp384k1_fe_mul secp384k1_fe_impl_mul
#  define secp384k1_fe_sqr secp384k1_fe_impl_sqr
#  define secp384k1_fe_cmov secp384k1_fe_impl_cmov
#  define secp384k1_fe_to_storage secp384k1_fe_impl_to_storage
#  define secp384k1_fe_from_storage secp384k1_fe_impl_from_storage
#  define secp384k1_fe_inv secp384k1_fe_impl_inv
#  define secp384k1_fe_inv_var secp384k1_fe_impl_inv_var
#  define secp384k1_fe_get_bounds secp384k1_fe_impl_get_bounds
#  define secp384k1_fe_half secp384k1_fe_impl_half
#  define secp384k1_fe_add_int secp384k1_fe_impl_add_int
#  define secp384k1_fe_is_square_var secp384k1_fe_impl_is_square_var
#endif /* !defined(VERIFY) */

static void secp384k1_fe_normalize(secp384k1_fe *r);
static void secp384k1_fe_normalize_weak(secp384k1_fe *r);
static void secp384k1_fe_normalize_var(secp384k1_fe *r);
static int secp384k1_fe_normalizes_to_zero(const secp384k1_fe *r);
static int secp384k1_fe_normalizes_to_zero_var(const secp384k1_fe *r);

#define secp384k1_fe_set_int(r, a) ASSERT_INT_CONST_AND_DO(a, secp384k1_fe_set_int_unchecked(r, a))
static void secp384k1_fe_set_int_unchecked(secp384k1_fe *r, int a);
static void secp384k1_fe_clear(secp384k1_fe *a);
static int secp384k1_fe_is_zero(const secp384k1_fe *a);
static int secp384k1_fe_is_odd(const secp384k1_fe *a);
static int secp384k1_fe_equal(const secp384k1_fe *a, const secp384k1_fe *b);
static int secp384k1_fe_cmp_var(const secp384k1_fe *a, const secp384k1_fe *b);

/** Set a field element equal to the element represented by a provided 48-byte big endian value
 * interpreted modulo p.
 *
 * On input, r does not need to be initialized. a must be a pointer to an initialized 48-byte array.
 * On output, r = a (mod p). It will have magnitude 1, and not be normalized.
 */
static void secp384k1_fe_set_b48_mod(secp384k1_fe *r, const unsigned char *a);

/** Set a field element equal to a provided 48-byte big endian value, checking for overflow.
 *
 * On input, r does not need to be initialized. a must be a pointer to an initialized 48-byte array.
 * On output, r = a if (a < p), it will be normalized with magnitude 1, and 1 is returned.
 * If a >= p, 0 is returned, and r will be made invalid (and must not be used without overwriting).
 */
static int secp384k1_fe_set_b48_limit(secp384k1_fe *r, const unsigned char *a);

/** Convert a field element to 48-byte big endian byte array.
 * On input, a must be a valid normalized field element, and r a pointer to a 48-byte array.
 * On output, r = a (mod p).
 */
static void secp384k1_fe_get_b48(unsigned char *r, const secp384k1_fe *a);

#define secp384k1_fe_negate(r, a, m) ASSERT_INT_CONST_AND_DO(m, secp384k1_fe_negate_unchecked(r, a, m))
static void secp384k1_fe_negate_unchecked(secp384k1_fe *r, const secp384k1_fe *a, int m);
static void secp384k1_fe_add_int(secp384k1_fe *r, int a);
#define secp384k1_fe_mul_int(r, a) ASSERT_INT_CONST_AND_DO(a, secp384k1_fe_mul_int_unchecked(r, a))
static void secp384k1_fe_mul_int_unchecked(secp384k1_fe *r, int a);
static void secp384k1_fe_add(secp384k1_fe *r, const secp384k1_fe *a);
static void secp384k1_fe_mul(secp384k1_fe *r, const secp384k1_fe *a, const secp384k1_fe * SECP384K1_RESTRICT b);
static void secp384k1_fe_sqr(secp384k1_fe *r, const secp384k1_fe *a);

/** Compute a square root of a field element.
 *
 * On input, a must be a valid field element with magnitude<=8; r need not be initialized.
 * If sqrt(a) exists, performs {r = sqrt(a)} (the principal square root, which is itself a square)
 * and returns 1.
 * Otherwise, sqrt(-a) exists; performs {r = -sqrt(-a)} (so r^2 = -a) and returns 0.
 * Variables r and a must not point to the same object.
 * On output, r will have magnitude 1 but will not be normalized.
 */
static int secp384k1_fe_sqrt(secp384k1_fe * SECP384K1_RESTRICT r, const secp384k1_fe * SECP384K1_RESTRICT a);

static void secp384k1_fe_inv(secp384k1_fe *r, const secp384k1_fe *a);
static void secp384k1_fe_inv_var(secp384k1_fe *r, const secp384k1_fe *a);
static void secp384k1_fe_to_storage(secp384k1_fe_storage *r, const secp384k1_fe *a);
static void secp384k1_fe_from_storage(secp384k1_fe *r, const secp384k1_fe_storage *a);
static void secp384k1_fe_storage_cmov(secp384k1_fe_storage *r, const secp384k1_fe_storage *a, int flag);
static void secp384k1_fe_cmov(secp384k1_fe *r, const secp384k1_fe *a, int flag);
static void secp384k1_fe_half(secp384k1_fe *r);
static void secp384k1_fe_get_bounds(secp384k1_fe *r, int m);
static int secp384k1_fe_is_square_var(const secp384k1_fe *a);

static void secp384k1_fe_verify(const secp384k1_fe *a);
#define SECP384K1_FE_VERIFY(a) secp384k1_fe_verify(a)

static void secp384k1_fe_verify_magnitude(const secp384k1_fe *a, int m);
#define SECP384K1_FE_VERIFY_MAGNITUDE(a, m) secp384k1_fe_verify_magnitude(a, m)

#endif /* SECP384K1_FIELD_H */
