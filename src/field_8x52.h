/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_FIELD_REPR_H
#define SECP384K1_FIELD_REPR_H

#include <stdint.h>

/** This field implementation represents the value as 8 uint64_t limbs in base
 *  2^52 (7 * 52 + 20 = 384 bits). */
typedef struct {
    /* A field element f represents the sum(i=0..7, f.n[i] << (i*52)) mod p,
     * where p is the field modulus, 2^384 - 25454517.
     *
     * Magnitude m requires:
     *     n[i] <= 2 * m * (2^52 - 1) for i=0..6
     *     n[7] <= 2 * m * (2^20 - 1)
     *
     * Normalized requires:
     *     n[i] <= (2^52 - 1) for i=0..6
     *     sum(i=0..7, n[i] << (i*52)) < p
     *     (together these imply n[7] <= 2^20 - 1)
     */
    uint64_t n[8];
    SECP384K1_FE_VERIFY_FIELDS
} secp384k1_fe;

/* Unpacks a 384-bit constant (12 uint32_t words) into 8 52-bit limbs. */
#define SECP384K1_FE_CONST_INNER(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) { \
    (uint64_t)(d0) | (((uint64_t)(d1) & 0xFFFFFUL) << 32), \
    ((uint64_t)(d1) >> 20) | (((uint64_t)(d2)) << 12) | (((uint64_t)(d3) & 0xFFUL) << 44), \
    ((uint64_t)(d3) >> 8) | (((uint64_t)(d4) & 0xFFFFFFFUL) << 24), \
    ((uint64_t)(d4) >> 28) | (((uint64_t)(d5)) << 4) | (((uint64_t)(d6) & 0xFFFFUL) << 36), \
    ((uint64_t)(d6) >> 16) | (((uint64_t)(d7)) << 16) | (((uint64_t)(d8) & 0xFUL) << 48), \
    ((uint64_t)(d8) >> 4) | (((uint64_t)(d9) & 0xFFFFFFUL) << 28), \
    ((uint64_t)(d9) >> 24) | (((uint64_t)(d10)) << 8) | (((uint64_t)(d11) & 0xFFFUL) << 40), \
    ((uint64_t)(d11) >> 12) \
}

typedef struct {
    uint64_t n[6];
} secp384k1_fe_storage;

#define SECP384K1_FE_STORAGE_CONST(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (uint64_t)(d0) | (((uint64_t)(d1)) << 32), \
    (uint64_t)(d2) | (((uint64_t)(d3)) << 32), \
    (uint64_t)(d4) | (((uint64_t)(d5)) << 32), \
    (uint64_t)(d6) | (((uint64_t)(d7)) << 32), \
    (uint64_t)(d8) | (((uint64_t)(d9)) << 32), \
    (uint64_t)(d10) | (((uint64_t)(d11)) << 32) \
}}

#define SECP384K1_FE_STORAGE_CONST_GET(d) \
    (uint32_t)((d).n[5] >> 32), (uint32_t)(d).n[5], \
    (uint32_t)((d).n[4] >> 32), (uint32_t)(d).n[4], \
    (uint32_t)((d).n[3] >> 32), (uint32_t)(d).n[3], \
    (uint32_t)((d).n[2] >> 32), (uint32_t)(d).n[2], \
    (uint32_t)((d).n[1] >> 32), (uint32_t)(d).n[1], \
    (uint32_t)((d).n[0] >> 32), (uint32_t)(d).n[0]

#endif /* SECP384K1_FIELD_REPR_H */
