/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_SCALAR_REPR_IMPL_H
#define SECP384K1_SCALAR_REPR_IMPL_H

#include "checkmem.h"
#include "modinv32_impl.h"
#include "util.h"

/* Limbs of the secp384k1 order n. */
#define SECP384K1_N_0  ((uint32_t)0x1B3D1467UL)
#define SECP384K1_N_1  ((uint32_t)0x3B7DDDC7UL)
#define SECP384K1_N_2  ((uint32_t)0x9496B499UL)
#define SECP384K1_N_3  ((uint32_t)0x8E671161UL)
#define SECP384K1_N_4  ((uint32_t)0x8D057D60UL)
#define SECP384K1_N_5  ((uint32_t)0x86E73471UL)
#define SECP384K1_N_6  ((uint32_t)0xFFFFFFFEUL)
#define SECP384K1_N_7  ((uint32_t)0xFFFFFFFFUL)
#define SECP384K1_N_8  ((uint32_t)0xFFFFFFFFUL)
#define SECP384K1_N_9  ((uint32_t)0xFFFFFFFFUL)
#define SECP384K1_N_10 ((uint32_t)0xFFFFFFFFUL)
#define SECP384K1_N_11 ((uint32_t)0xFFFFFFFFUL)

/* Limbs of 2^384 minus the secp384k1 order (193 bits, N_C_6 = 1). */
#define SECP384K1_N_C_0 (~SECP384K1_N_0 + 1)
#define SECP384K1_N_C_1 (~SECP384K1_N_1)
#define SECP384K1_N_C_2 (~SECP384K1_N_2)
#define SECP384K1_N_C_3 (~SECP384K1_N_3)
#define SECP384K1_N_C_4 (~SECP384K1_N_4)
#define SECP384K1_N_C_5 (~SECP384K1_N_5)
#define SECP384K1_N_C_6 (1)

/* Limbs of half the secp384k1 order (n // 2). */
#define SECP384K1_N_H_0  ((uint32_t)0x8D9E8A33UL)
#define SECP384K1_N_H_1  ((uint32_t)0x9DBEEEE3UL)
#define SECP384K1_N_H_2  ((uint32_t)0xCA4B5A4CUL)
#define SECP384K1_N_H_3  ((uint32_t)0x473388B0UL)
#define SECP384K1_N_H_4  ((uint32_t)0xC682BEB0UL)
#define SECP384K1_N_H_5  ((uint32_t)0x43739A38UL)
#define SECP384K1_N_H_6  ((uint32_t)0xFFFFFFFFUL)
#define SECP384K1_N_H_7  ((uint32_t)0xFFFFFFFFUL)
#define SECP384K1_N_H_8  ((uint32_t)0xFFFFFFFFUL)
#define SECP384K1_N_H_9  ((uint32_t)0xFFFFFFFFUL)
#define SECP384K1_N_H_10 ((uint32_t)0xFFFFFFFFUL)
#define SECP384K1_N_H_11 ((uint32_t)0x7FFFFFFFUL)

SECP384K1_INLINE static void secp384k1_scalar_set_int(secp384k1_scalar *r, unsigned int v) {
    int i;
    r->d[0] = v;
    for (i = 1; i < 12; i++) {
        r->d[i] = 0;
    }

    SECP384K1_SCALAR_VERIFY(r);
}

SECP384K1_INLINE static uint32_t secp384k1_scalar_get_bits_limb32(const secp384k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP384K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK(offset <= 384 - count);
    VERIFY_CHECK((offset + count - 1) >> 5 == offset >> 5);

    return (a->d[offset >> 5] >> (offset & 0x1F)) & (0xFFFFFFFFU >> (32 - count));
}

SECP384K1_INLINE static uint32_t secp384k1_scalar_get_bits_var(const secp384k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP384K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK(offset <= 384 - count);

    if ((offset + count - 1) >> 5 == offset >> 5) {
        return secp384k1_scalar_get_bits_limb32(a, offset, count);
    } else {
        VERIFY_CHECK((offset >> 5) + 1 < 12);
        return ((a->d[offset >> 5] >> (offset & 0x1F)) | (a->d[(offset >> 5) + 1] << (32 - (offset & 0x1F)))) & (0xFFFFFFFFU >> (32 - count));
    }
}

SECP384K1_INLINE static int secp384k1_scalar_check_overflow(const secp384k1_scalar *a) {
    int yes = 0;
    int no = 0;
    no |= (a->d[11] < SECP384K1_N_11);
    no |= (a->d[10] < SECP384K1_N_10);
    no |= (a->d[9]  < SECP384K1_N_9);
    no |= (a->d[8]  < SECP384K1_N_8);
    no |= (a->d[7]  < SECP384K1_N_7);
    no |= (a->d[6]  < SECP384K1_N_6);
    yes |= (a->d[6] > SECP384K1_N_6) & ~no;
    no |= (a->d[5]  < SECP384K1_N_5) & ~yes;
    yes |= (a->d[5] > SECP384K1_N_5) & ~no;
    no |= (a->d[4]  < SECP384K1_N_4) & ~yes;
    yes |= (a->d[4] > SECP384K1_N_4) & ~no;
    no |= (a->d[3]  < SECP384K1_N_3) & ~yes;
    yes |= (a->d[3] > SECP384K1_N_3) & ~no;
    no |= (a->d[2]  < SECP384K1_N_2) & ~yes;
    yes |= (a->d[2] > SECP384K1_N_2) & ~no;
    no |= (a->d[1]  < SECP384K1_N_1) & ~yes;
    yes |= (a->d[1] > SECP384K1_N_1) & ~no;
    yes |= (a->d[0] >= SECP384K1_N_0) & ~no;
    return yes;
}

SECP384K1_INLINE static int secp384k1_scalar_reduce(secp384k1_scalar *r, uint32_t overflow) {
    uint64_t t;
    VERIFY_CHECK(overflow <= 1);

    t = (uint64_t)r->d[0] + (uint64_t)overflow * SECP384K1_N_C_0;
    r->d[0] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[1] + (uint64_t)overflow * SECP384K1_N_C_1;
    r->d[1] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[2] + (uint64_t)overflow * SECP384K1_N_C_2;
    r->d[2] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[3] + (uint64_t)overflow * SECP384K1_N_C_3;
    r->d[3] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[4] + (uint64_t)overflow * SECP384K1_N_C_4;
    r->d[4] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[5] + (uint64_t)overflow * SECP384K1_N_C_5;
    r->d[5] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[6] + (uint64_t)overflow * SECP384K1_N_C_6;
    r->d[6] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[7];
    r->d[7] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[8];
    r->d[8] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[9];
    r->d[9] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[10];
    r->d[10] = t & 0xFFFFFFFFUL; t >>= 32;
    t += (uint64_t)r->d[11];
    r->d[11] = t & 0xFFFFFFFFUL;

    SECP384K1_SCALAR_VERIFY(r);
    return overflow;
}

static int secp384k1_scalar_add(secp384k1_scalar *r, const secp384k1_scalar *a, const secp384k1_scalar *b) {
    int overflow, i;
    uint64_t t = 0;
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_SCALAR_VERIFY(b);

    for (i = 0; i < 12; i++) {
        t += (uint64_t)a->d[i] + b->d[i];
        r->d[i] = (uint32_t)t;
        t >>= 32;
    }
    overflow = (int)t + secp384k1_scalar_check_overflow(r);
    VERIFY_CHECK(overflow == 0 || overflow == 1);
    secp384k1_scalar_reduce(r, overflow);

    SECP384K1_SCALAR_VERIFY(r);
    return overflow;
}

static void secp384k1_scalar_cadd_bit(secp384k1_scalar *r, unsigned int bit, int flag) {
    uint64_t t = 0;
    volatile int vflag = flag;
    unsigned int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(bit < 384);

    bit += ((uint32_t)vflag - 1) & 0x200; /* forcing (bit >> 5) > 11 makes this a noop */
    for (i = 0; i < 12; i++) {
        t += (uint64_t)r->d[i] + (((uint32_t)((bit >> 5) == i)) << (bit & 0x1F));
        r->d[i] = (uint32_t)t;
        t >>= 32;
    }

    SECP384K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(t == 0);
}

static void secp384k1_scalar_set_b48(secp384k1_scalar *r, const unsigned char *b48, int *overflow) {
    int over, i;
    for (i = 0; i < 12; i++) {
        r->d[i] = secp384k1_read_be32(&b48[44 - 4 * i]);
    }
    over = secp384k1_scalar_reduce(r, secp384k1_scalar_check_overflow(r));
    if (overflow) {
        *overflow = over;
    }

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_get_b48(unsigned char *bin, const secp384k1_scalar *a) {
    int i;
    SECP384K1_SCALAR_VERIFY(a);

    for (i = 0; i < 12; i++) {
        secp384k1_write_be32(&bin[4 * i], a->d[11 - i]);
    }
}

SECP384K1_INLINE static int secp384k1_scalar_is_zero(const secp384k1_scalar *a) {
    SECP384K1_SCALAR_VERIFY(a);

    return (a->d[0] | a->d[1] | a->d[2] | a->d[3] | a->d[4] | a->d[5] |
            a->d[6] | a->d[7] | a->d[8] | a->d[9] | a->d[10] | a->d[11]) == 0;
}

static void secp384k1_scalar_negate(secp384k1_scalar *r, const secp384k1_scalar *a) {
    uint32_t nonzero = 0xFFFFFFFFUL * (secp384k1_scalar_is_zero(a) == 0);
    uint64_t t = (uint64_t)(~a->d[0]) + SECP384K1_N_0 + 1;
    SECP384K1_SCALAR_VERIFY(a);

    r->d[0] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[1]) + SECP384K1_N_1;
    r->d[1] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[2]) + SECP384K1_N_2;
    r->d[2] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[3]) + SECP384K1_N_3;
    r->d[3] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[4]) + SECP384K1_N_4;
    r->d[4] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[5]) + SECP384K1_N_5;
    r->d[5] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[6]) + SECP384K1_N_6;
    r->d[6] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[7]) + SECP384K1_N_7;
    r->d[7] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[8]) + SECP384K1_N_8;
    r->d[8] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[9]) + SECP384K1_N_9;
    r->d[9] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[10]) + SECP384K1_N_10;
    r->d[10] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(~a->d[11]) + SECP384K1_N_11;
    r->d[11] = (uint32_t)t & nonzero;

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_half(secp384k1_scalar *r, const secp384k1_scalar *a) {
    uint32_t mask = -(uint32_t)(a->d[0] & 1U);
    uint64_t t = (uint32_t)((a->d[0] >> 1) | (a->d[1] << 31));
    SECP384K1_SCALAR_VERIFY(a);

    t += (SECP384K1_N_H_0 + 1U) & mask;
    r->d[0] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[1] >> 1) | (a->d[2] << 31));
    t += SECP384K1_N_H_1 & mask;
    r->d[1] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[2] >> 1) | (a->d[3] << 31));
    t += SECP384K1_N_H_2 & mask;
    r->d[2] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[3] >> 1) | (a->d[4] << 31));
    t += SECP384K1_N_H_3 & mask;
    r->d[3] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[4] >> 1) | (a->d[5] << 31));
    t += SECP384K1_N_H_4 & mask;
    r->d[4] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[5] >> 1) | (a->d[6] << 31));
    t += SECP384K1_N_H_5 & mask;
    r->d[5] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[6] >> 1) | (a->d[7] << 31));
    t += SECP384K1_N_H_6 & mask;
    r->d[6] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[7] >> 1) | (a->d[8] << 31));
    t += SECP384K1_N_H_7 & mask;
    r->d[7] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[8] >> 1) | (a->d[9] << 31));
    t += SECP384K1_N_H_8 & mask;
    r->d[8] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[9] >> 1) | (a->d[10] << 31));
    t += SECP384K1_N_H_9 & mask;
    r->d[9] = (uint32_t)t; t >>= 32;
    t += (uint32_t)((a->d[10] >> 1) | (a->d[11] << 31));
    t += SECP384K1_N_H_10 & mask;
    r->d[10] = (uint32_t)t; t >>= 32;
    r->d[11] = (uint32_t)t + (uint32_t)(a->d[11] >> 1) + (SECP384K1_N_H_11 & mask);

    VERIFY_CHECK(((t + (a->d[11] >> 1) + (SECP384K1_N_H_11 & mask)) >> 32) == 0);

    SECP384K1_SCALAR_VERIFY(r);
}

SECP384K1_INLINE static int secp384k1_scalar_is_one(const secp384k1_scalar *a) {
    SECP384K1_SCALAR_VERIFY(a);

    return ((a->d[0] ^ 1) | a->d[1] | a->d[2] | a->d[3] | a->d[4] | a->d[5] |
            a->d[6] | a->d[7] | a->d[8] | a->d[9] | a->d[10] | a->d[11]) == 0;
}

static int secp384k1_scalar_is_high(const secp384k1_scalar *a) {
    int yes = 0;
    int no = 0;
    SECP384K1_SCALAR_VERIFY(a);

    no |= (a->d[11] < SECP384K1_N_H_11);
    yes |= (a->d[11] > SECP384K1_N_H_11) & ~no;
    no |= (a->d[10] < SECP384K1_N_H_10) & ~yes;
    no |= (a->d[9]  < SECP384K1_N_H_9)  & ~yes;
    no |= (a->d[8]  < SECP384K1_N_H_8)  & ~yes;
    no |= (a->d[7]  < SECP384K1_N_H_7)  & ~yes;
    no |= (a->d[6]  < SECP384K1_N_H_6)  & ~yes;
    no |= (a->d[5]  < SECP384K1_N_H_5)  & ~yes;
    yes |= (a->d[5] > SECP384K1_N_H_5)  & ~no;
    no |= (a->d[4]  < SECP384K1_N_H_4)  & ~yes;
    yes |= (a->d[4] > SECP384K1_N_H_4)  & ~no;
    no |= (a->d[3]  < SECP384K1_N_H_3)  & ~yes;
    yes |= (a->d[3] > SECP384K1_N_H_3)  & ~no;
    no |= (a->d[2]  < SECP384K1_N_H_2)  & ~yes;
    yes |= (a->d[2] > SECP384K1_N_H_2)  & ~no;
    no |= (a->d[1]  < SECP384K1_N_H_1)  & ~yes;
    yes |= (a->d[1] > SECP384K1_N_H_1)  & ~no;
    yes |= (a->d[0] > SECP384K1_N_H_0)  & ~no;
    return yes;
}

static int secp384k1_scalar_cond_negate(secp384k1_scalar *r, int flag) {
    volatile int vflag = flag;
    uint32_t mask = -(uint32_t)vflag;
    uint32_t nonzero = 0xFFFFFFFFUL * (secp384k1_scalar_is_zero(r) == 0);
    uint64_t t = (uint64_t)(r->d[0] ^ mask) + ((SECP384K1_N_0 + 1) & mask);
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_SCALAR_VERIFY(r);

    r->d[0] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[1] ^ mask) + (SECP384K1_N_1 & mask);
    r->d[1] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[2] ^ mask) + (SECP384K1_N_2 & mask);
    r->d[2] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[3] ^ mask) + (SECP384K1_N_3 & mask);
    r->d[3] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[4] ^ mask) + (SECP384K1_N_4 & mask);
    r->d[4] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[5] ^ mask) + (SECP384K1_N_5 & mask);
    r->d[5] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[6] ^ mask) + (SECP384K1_N_6 & mask);
    r->d[6] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[7] ^ mask) + (SECP384K1_N_7 & mask);
    r->d[7] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[8] ^ mask) + (SECP384K1_N_8 & mask);
    r->d[8] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[9] ^ mask) + (SECP384K1_N_9 & mask);
    r->d[9] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[10] ^ mask) + (SECP384K1_N_10 & mask);
    r->d[10] = (uint32_t)t & nonzero; t >>= 32;
    t += (uint64_t)(r->d[11] ^ mask) + (SECP384K1_N_11 & mask);
    r->d[11] = (uint32_t)t & nonzero;

    SECP384K1_SCALAR_VERIFY(r);
    return 2 * (mask == 0) - 1;
}

#define muladd(a,b) { \
    uint32_t tl, th; \
    { \
        uint64_t t = (uint64_t)(a) * (b); \
        th = (uint32_t)(t >> 32); \
        tl = (uint32_t)t; \
    } \
    c0 += tl; \
    th += (c0 < tl); \
    c1 += th; \
    c2 += (c1 < th); \
    VERIFY_CHECK((c1 >= th) || (c2 != 0)); \
}

#define muladd_fast(a,b) { \
    uint32_t tl, th; \
    { \
        uint64_t t = (uint64_t)(a) * (b); \
        th = (uint32_t)(t >> 32); \
        tl = (uint32_t)t; \
    } \
    c0 += tl; \
    th += (c0 < tl); \
    c1 += th; \
    VERIFY_CHECK(c1 >= th); \
}

#define sumadd(a) { \
    unsigned int over; \
    c0 += (a); \
    over = (c0 < (a)); \
    c1 += over; \
    c2 += (c1 < over); \
}

#define sumadd_fast(a) { \
    c0 += (a); \
    c1 += (c0 < (a)); \
    VERIFY_CHECK((c1 != 0) | (c0 >= (a))); \
    VERIFY_CHECK(c2 == 0); \
}

#define extract(n) { \
    (n) = c0; \
    c0 = c1; \
    c1 = c2; \
    c2 = 0; \
}

#define extract_fast(n) { \
    (n) = c0; \
    c0 = c1; \
    c1 = 0; \
    VERIFY_CHECK(c2 == 0); \
}

static void secp384k1_scalar_reduce_768(secp384k1_scalar *r, const uint32_t *l) {
    uint64_t c;
    uint32_t n0 = l[12], n1 = l[13], n2 = l[14], n3 = l[15], n4 = l[16], n5 = l[17],
             n6 = l[18], n7 = l[19], n8 = l[20], n9 = l[21], n10 = l[22], n11 = l[23];
    uint32_t m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15, m16, m17, m18;
    uint32_t p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12;
    uint32_t c0, c1, c2;

    /* Reduce 768 bits into 577: m[0..18] = l[0..11] + n[0..11] * SECP384K1_N_C. */
    c0 = l[0]; c1 = 0; c2 = 0;
    muladd_fast(n0, SECP384K1_N_C_0);
    extract_fast(m0);
    sumadd_fast(l[1]);
    muladd(n1, SECP384K1_N_C_0);
    muladd(n0, SECP384K1_N_C_1);
    extract(m1);
    sumadd(l[2]);
    muladd(n2, SECP384K1_N_C_0);
    muladd(n1, SECP384K1_N_C_1);
    muladd(n0, SECP384K1_N_C_2);
    extract(m2);
    sumadd(l[3]);
    muladd(n3, SECP384K1_N_C_0);
    muladd(n2, SECP384K1_N_C_1);
    muladd(n1, SECP384K1_N_C_2);
    muladd(n0, SECP384K1_N_C_3);
    extract(m3);
    sumadd(l[4]);
    muladd(n4, SECP384K1_N_C_0);
    muladd(n3, SECP384K1_N_C_1);
    muladd(n2, SECP384K1_N_C_2);
    muladd(n1, SECP384K1_N_C_3);
    muladd(n0, SECP384K1_N_C_4);
    extract(m4);
    sumadd(l[5]);
    muladd(n5, SECP384K1_N_C_0);
    muladd(n4, SECP384K1_N_C_1);
    muladd(n3, SECP384K1_N_C_2);
    muladd(n2, SECP384K1_N_C_3);
    muladd(n1, SECP384K1_N_C_4);
    muladd(n0, SECP384K1_N_C_5);
    extract(m5);
    sumadd(l[6]);
    muladd(n6, SECP384K1_N_C_0);
    muladd(n5, SECP384K1_N_C_1);
    muladd(n4, SECP384K1_N_C_2);
    muladd(n3, SECP384K1_N_C_3);
    muladd(n2, SECP384K1_N_C_4);
    muladd(n1, SECP384K1_N_C_5);
    sumadd(n0);
    extract(m6);
    sumadd(l[7]);
    muladd(n7, SECP384K1_N_C_0);
    muladd(n6, SECP384K1_N_C_1);
    muladd(n5, SECP384K1_N_C_2);
    muladd(n4, SECP384K1_N_C_3);
    muladd(n3, SECP384K1_N_C_4);
    muladd(n2, SECP384K1_N_C_5);
    sumadd(n1);
    extract(m7);
    sumadd(l[8]);
    muladd(n8, SECP384K1_N_C_0);
    muladd(n7, SECP384K1_N_C_1);
    muladd(n6, SECP384K1_N_C_2);
    muladd(n5, SECP384K1_N_C_3);
    muladd(n4, SECP384K1_N_C_4);
    muladd(n3, SECP384K1_N_C_5);
    sumadd(n2);
    extract(m8);
    sumadd(l[9]);
    muladd(n9, SECP384K1_N_C_0);
    muladd(n8, SECP384K1_N_C_1);
    muladd(n7, SECP384K1_N_C_2);
    muladd(n6, SECP384K1_N_C_3);
    muladd(n5, SECP384K1_N_C_4);
    muladd(n4, SECP384K1_N_C_5);
    sumadd(n3);
    extract(m9);
    sumadd(l[10]);
    muladd(n10, SECP384K1_N_C_0);
    muladd(n9,  SECP384K1_N_C_1);
    muladd(n8,  SECP384K1_N_C_2);
    muladd(n7,  SECP384K1_N_C_3);
    muladd(n6,  SECP384K1_N_C_4);
    muladd(n5,  SECP384K1_N_C_5);
    sumadd(n4);
    extract(m10);
    sumadd(l[11]);
    muladd(n11, SECP384K1_N_C_0);
    muladd(n10, SECP384K1_N_C_1);
    muladd(n9,  SECP384K1_N_C_2);
    muladd(n8,  SECP384K1_N_C_3);
    muladd(n7,  SECP384K1_N_C_4);
    muladd(n6,  SECP384K1_N_C_5);
    sumadd(n5);
    extract(m11);
    muladd(n11, SECP384K1_N_C_1);
    muladd(n10, SECP384K1_N_C_2);
    muladd(n9,  SECP384K1_N_C_3);
    muladd(n8,  SECP384K1_N_C_4);
    muladd(n7,  SECP384K1_N_C_5);
    sumadd(n6);
    extract(m12);
    muladd(n11, SECP384K1_N_C_2);
    muladd(n10, SECP384K1_N_C_3);
    muladd(n9,  SECP384K1_N_C_4);
    muladd(n8,  SECP384K1_N_C_5);
    sumadd(n7);
    extract(m13);
    muladd(n11, SECP384K1_N_C_3);
    muladd(n10, SECP384K1_N_C_4);
    muladd(n9,  SECP384K1_N_C_5);
    sumadd(n8);
    extract(m14);
    muladd(n11, SECP384K1_N_C_4);
    muladd(n10, SECP384K1_N_C_5);
    sumadd(n9);
    extract(m15);
    muladd(n11, SECP384K1_N_C_5);
    sumadd(n10);
    extract(m16);
    sumadd_fast(n11);
    extract_fast(m17);
    VERIFY_CHECK(c0 <= 1);
    m18 = c0;

    /* Reduce 577 bits into 386: p[0..12] = m[0..11] + m[12..18] * SECP384K1_N_C. */
    c0 = m0; c1 = 0; c2 = 0;
    muladd_fast(m12, SECP384K1_N_C_0);
    extract_fast(p0);
    sumadd_fast(m1);
    muladd(m13, SECP384K1_N_C_0);
    muladd(m12, SECP384K1_N_C_1);
    extract(p1);
    sumadd(m2);
    muladd(m14, SECP384K1_N_C_0);
    muladd(m13, SECP384K1_N_C_1);
    muladd(m12, SECP384K1_N_C_2);
    extract(p2);
    sumadd(m3);
    muladd(m15, SECP384K1_N_C_0);
    muladd(m14, SECP384K1_N_C_1);
    muladd(m13, SECP384K1_N_C_2);
    muladd(m12, SECP384K1_N_C_3);
    extract(p3);
    sumadd(m4);
    muladd(m16, SECP384K1_N_C_0);
    muladd(m15, SECP384K1_N_C_1);
    muladd(m14, SECP384K1_N_C_2);
    muladd(m13, SECP384K1_N_C_3);
    muladd(m12, SECP384K1_N_C_4);
    extract(p4);
    sumadd(m5);
    muladd(m17, SECP384K1_N_C_0);
    muladd(m16, SECP384K1_N_C_1);
    muladd(m15, SECP384K1_N_C_2);
    muladd(m14, SECP384K1_N_C_3);
    muladd(m13, SECP384K1_N_C_4);
    muladd(m12, SECP384K1_N_C_5);
    extract(p5);
    sumadd(m6);
    muladd(m18, SECP384K1_N_C_0);
    muladd(m17, SECP384K1_N_C_1);
    muladd(m16, SECP384K1_N_C_2);
    muladd(m15, SECP384K1_N_C_3);
    muladd(m14, SECP384K1_N_C_4);
    muladd(m13, SECP384K1_N_C_5);
    sumadd(m12);
    extract(p6);
    sumadd(m7);
    muladd(m18, SECP384K1_N_C_1);
    muladd(m17, SECP384K1_N_C_2);
    muladd(m16, SECP384K1_N_C_3);
    muladd(m15, SECP384K1_N_C_4);
    muladd(m14, SECP384K1_N_C_5);
    sumadd(m13);
    extract(p7);
    sumadd(m8);
    muladd(m18, SECP384K1_N_C_2);
    muladd(m17, SECP384K1_N_C_3);
    muladd(m16, SECP384K1_N_C_4);
    muladd(m15, SECP384K1_N_C_5);
    sumadd(m14);
    extract(p8);
    sumadd(m9);
    muladd(m18, SECP384K1_N_C_3);
    muladd(m17, SECP384K1_N_C_4);
    muladd(m16, SECP384K1_N_C_5);
    sumadd(m15);
    extract(p9);
    sumadd(m10);
    muladd(m18, SECP384K1_N_C_4);
    muladd(m17, SECP384K1_N_C_5);
    sumadd(m16);
    extract(p10);
    sumadd_fast(m11);
    muladd_fast(m18, SECP384K1_N_C_5);
    sumadd_fast(m17);
    extract_fast(p11);
    p12 = c0 + m18;
    VERIFY_CHECK(p12 <= 3);

    /* Reduce 386 bits into 384: r[0..11] = p[0..11] + p[12] * SECP384K1_N_C. */
    c = p0 + (uint64_t)SECP384K1_N_C_0 * p12;
    r->d[0] = (uint32_t)c; c >>= 32;
    c += p1 + (uint64_t)SECP384K1_N_C_1 * p12;
    r->d[1] = (uint32_t)c; c >>= 32;
    c += p2 + (uint64_t)SECP384K1_N_C_2 * p12;
    r->d[2] = (uint32_t)c; c >>= 32;
    c += p3 + (uint64_t)SECP384K1_N_C_3 * p12;
    r->d[3] = (uint32_t)c; c >>= 32;
    c += p4 + (uint64_t)SECP384K1_N_C_4 * p12;
    r->d[4] = (uint32_t)c; c >>= 32;
    c += p5 + (uint64_t)SECP384K1_N_C_5 * p12;
    r->d[5] = (uint32_t)c; c >>= 32;
    c += p6 + (uint64_t)p12;
    r->d[6] = (uint32_t)c; c >>= 32;
    c += p7;
    r->d[7] = (uint32_t)c; c >>= 32;
    c += p8;
    r->d[8] = (uint32_t)c; c >>= 32;
    c += p9;
    r->d[9] = (uint32_t)c; c >>= 32;
    c += p10;
    r->d[10] = (uint32_t)c; c >>= 32;
    c += p11;
    r->d[11] = (uint32_t)c; c >>= 32;

    secp384k1_scalar_reduce(r, (uint32_t)c + secp384k1_scalar_check_overflow(r));
}

static void secp384k1_scalar_mul_768(uint32_t *l, const secp384k1_scalar *a, const secp384k1_scalar *b) {
    uint32_t c0 = 0, c1 = 0, c2 = 0;
    int k, i;

    muladd_fast(a->d[0], b->d[0]);
    extract_fast(l[0]);
    for (k = 1; k < 22; k++) {
        int i_min = k > 11 ? k - 11 : 0;
        int i_max = k < 11 ? k : 11;
        for (i = i_min; i <= i_max; i++) {
            muladd(a->d[i], b->d[k - i]);
        }
        extract(l[k]);
    }
    muladd_fast(a->d[11], b->d[11]);
    extract_fast(l[22]);
    VERIFY_CHECK(c1 == 0);
    l[23] = c0;
}

#undef sumadd
#undef sumadd_fast
#undef muladd
#undef muladd_fast
#undef extract
#undef extract_fast

static void secp384k1_scalar_mul(secp384k1_scalar *r, const secp384k1_scalar *a, const secp384k1_scalar *b) {
    uint32_t l[24];
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_SCALAR_VERIFY(b);

    secp384k1_scalar_mul_768(l, a, b);
    secp384k1_scalar_reduce_768(r, l);

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_split_192(secp384k1_scalar *r1, secp384k1_scalar *r2, const secp384k1_scalar *k) {
    int i;
    SECP384K1_SCALAR_VERIFY(k);

    for (i = 0; i < 6; i++) {
        r1->d[i] = k->d[i];
        r1->d[i + 6] = 0;
        r2->d[i] = k->d[i + 6];
        r2->d[i + 6] = 0;
    }

    SECP384K1_SCALAR_VERIFY(r1);
    SECP384K1_SCALAR_VERIFY(r2);
}

SECP384K1_INLINE static int secp384k1_scalar_eq(const secp384k1_scalar *a, const secp384k1_scalar *b) {
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_SCALAR_VERIFY(b);

    return ((a->d[0] ^ b->d[0]) | (a->d[1] ^ b->d[1]) | (a->d[2] ^ b->d[2]) | (a->d[3] ^ b->d[3]) |
            (a->d[4] ^ b->d[4]) | (a->d[5] ^ b->d[5]) | (a->d[6] ^ b->d[6]) | (a->d[7] ^ b->d[7]) |
            (a->d[8] ^ b->d[8]) | (a->d[9] ^ b->d[9]) | (a->d[10] ^ b->d[10]) | (a->d[11] ^ b->d[11])) == 0;
}

SECP384K1_INLINE static void secp384k1_scalar_mul_shift_var(secp384k1_scalar *r, const secp384k1_scalar *a, const secp384k1_scalar *b, unsigned int shift) {
    uint32_t l[24];
    unsigned int shiftlimbs;
    unsigned int shiftlow;
    unsigned int shifthigh;
    unsigned int i;
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_SCALAR_VERIFY(b);
    VERIFY_CHECK(shift >= 384);

    secp384k1_scalar_mul_768(l, a, b);
    shiftlimbs = shift >> 5;
    shiftlow = shift & 0x1F;
    shifthigh = 32 - shiftlow;
    for (i = 0; i < 12; i++) {
        unsigned int bit_pos = shift + 32 * i;
        if (bit_pos < 768) {
            r->d[i] = l[i + shiftlimbs] >> shiftlow;
            if (bit_pos < 736 && shiftlow) {
                r->d[i] |= l[i + 1 + shiftlimbs] << shifthigh;
            }
        } else {
            r->d[i] = 0;
        }
    }
    secp384k1_scalar_cadd_bit(r, 0, (l[(shift - 1) >> 5] >> ((shift - 1) & 0x1f)) & 1);

    SECP384K1_SCALAR_VERIFY(r);
}

static SECP384K1_INLINE void secp384k1_scalar_cmov(secp384k1_scalar *r, const secp384k1_scalar *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_CHECKMEM_CHECK_VERIFY(r->d, sizeof(r->d));

    mask0 = vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    for (i = 0; i < 12; i++) {
        r->d[i] = (r->d[i] & mask0) | (a->d[i] & mask1);
    }

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_from_signed30(secp384k1_scalar *r, const secp384k1_modinv32_signed30 *a) {
    const uint32_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], a4 = a->v[4],
                   a5 = a->v[5], a6 = a->v[6], a7 = a->v[7], a8 = a->v[8], a9 = a->v[9],
                   a10 = a->v[10], a11 = a->v[11], a12 = a->v[12];
    int i;

    for (i = 0; i < 12; i++) {
        VERIFY_CHECK(((uint32_t)a->v[i] >> 30) == 0);
    }
    VERIFY_CHECK((a12 >> 24) == 0);

    r->d[0]  = a0        | (a1 << 30);
    r->d[1]  = (a1 >> 2)  | (a2 << 28);
    r->d[2]  = (a2 >> 4)  | (a3 << 26);
    r->d[3]  = (a3 >> 6)  | (a4 << 24);
    r->d[4]  = (a4 >> 8)  | (a5 << 22);
    r->d[5]  = (a5 >> 10) | (a6 << 20);
    r->d[6]  = (a6 >> 12) | (a7 << 18);
    r->d[7]  = (a7 >> 14) | (a8 << 16);
    r->d[8]  = (a8 >> 16) | (a9 << 14);
    r->d[9]  = (a9 >> 18) | (a10 << 12);
    r->d[10] = (a10 >> 20) | (a11 << 10);
    r->d[11] = (a11 >> 22) | (a12 << 8);

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_to_signed30(secp384k1_modinv32_signed30 *r, const secp384k1_scalar *a) {
    const uint32_t M30 = UINT32_MAX >> 2;
    const uint32_t a0 = a->d[0], a1 = a->d[1], a2 = a->d[2], a3 = a->d[3],
                   a4 = a->d[4], a5 = a->d[5], a6 = a->d[6], a7 = a->d[7],
                   a8 = a->d[8], a9 = a->d[9], a10 = a->d[10], a11 = a->d[11];
    SECP384K1_SCALAR_VERIFY(a);

    r->v[0]  =  a0                       & M30;
    r->v[1]  = ((a0 >> 30)  | (a1 << 2))  & M30;
    r->v[2]  = ((a1 >> 28)  | (a2 << 4))  & M30;
    r->v[3]  = ((a2 >> 26)  | (a3 << 6))  & M30;
    r->v[4]  = ((a3 >> 24)  | (a4 << 8))  & M30;
    r->v[5]  = ((a4 >> 22)  | (a5 << 10)) & M30;
    r->v[6]  = ((a5 >> 20)  | (a6 << 12)) & M30;
    r->v[7]  = ((a6 >> 18)  | (a7 << 14)) & M30;
    r->v[8]  = ((a7 >> 16)  | (a8 << 16)) & M30;
    r->v[9]  = ((a8 >> 14)  | (a9 << 18)) & M30;
    r->v[10] = ((a9 >> 12)  | (a10 << 20)) & M30;
    r->v[11] = ((a10 >> 10) | (a11 << 22)) & M30;
    r->v[12] =  a11 >> 8;
}

static const secp384k1_modinv32_modinfo secp384k1_const_modinfo_scalar = {
    {{0x1B3D1467L, 0x2DF7771CL, 0x096B4993L, 0x19C45865L, 0x057D608EL, 0x1CD1C634L,
      0x3FFFE86EL, 0x3FFFFFFFL, 0x3FFFFFFFL, 0x3FFFFFFFL, 0x3FFFFFFFL, 0x3FFFFFFFL, 0x00FFFFFFL}},
    0x144EC757UL
};

static void secp384k1_scalar_inverse(secp384k1_scalar *r, const secp384k1_scalar *x) {
    secp384k1_modinv32_signed30 s;
#ifdef VERIFY
    int zero_in = secp384k1_scalar_is_zero(x);
#endif
    SECP384K1_SCALAR_VERIFY(x);

    secp384k1_scalar_to_signed30(&s, x);
    secp384k1_modinv32(&s, &secp384k1_const_modinfo_scalar);
    secp384k1_scalar_from_signed30(r, &s);

    SECP384K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(secp384k1_scalar_is_zero(r) == zero_in);
}

static void secp384k1_scalar_inverse_var(secp384k1_scalar *r, const secp384k1_scalar *x) {
    secp384k1_modinv32_signed30 s;
#ifdef VERIFY
    int zero_in = secp384k1_scalar_is_zero(x);
#endif
    SECP384K1_SCALAR_VERIFY(x);

    secp384k1_scalar_to_signed30(&s, x);
    secp384k1_modinv32_var(&s, &secp384k1_const_modinfo_scalar);
    secp384k1_scalar_from_signed30(r, &s);

    SECP384K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(secp384k1_scalar_is_zero(r) == zero_in);
}

SECP384K1_INLINE static int secp384k1_scalar_is_even(const secp384k1_scalar *a) {
    SECP384K1_SCALAR_VERIFY(a);

    return !(a->d[0] & 1);
}

#endif /* SECP384K1_SCALAR_REPR_IMPL_H */
