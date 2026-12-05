/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_FIELD_REPR_H
#define SECP384K1_FIELD_REPR_H

#include <stdint.h>

/** This field implementation represents the value as 15 uint32_t limbs in base
 *  2^26 (14 * 26 + 20 = 384 bits). */
typedef struct {
    /* A field element f represents the sum(i=0..14, f.n[i] << (i*26)) mod p,
     * where p is the field modulus, 2^384 - 25454517.
     *
     * Magnitude m requires:
     *     n[i] <= 2 * m * (2^26 - 1) for i=0..13
     *     n[14] <= 2 * m * (2^20 - 1)
     *
     * Normalized requires:
     *     n[i] <= (2^26 - 1) for i=0..13
     *     sum(i=0..14, n[i] << (i*26)) < p
     *     (together these imply n[14] <= 2^20 - 1)
     */
    uint32_t n[15];
    SECP384K1_FE_VERIFY_FIELDS
} secp384k1_fe;

/* Unpacks a 384-bit constant (12 uint32_t words) into 15 26-bit limbs. */
#define SECP384K1_FE_CONST_INNER(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) { \
    ((uint32_t)(d0)) & 0x3FFFFFFUL, \
    (((uint32_t)(d0)) >> 26) | (((uint32_t)(d1) & 0xFFFFFUL) << 6), \
    (((uint32_t)(d1)) >> 20) | (((uint32_t)(d2) & 0x3FFFUL) << 12), \
    (((uint32_t)(d2)) >> 14) | (((uint32_t)(d3) & 0xFFUL) << 18), \
    (((uint32_t)(d3)) >> 8) | (((uint32_t)(d4) & 0x3UL) << 24), \
    (((uint32_t)(d4)) >> 2) & 0x3FFFFFFUL, \
    (((uint32_t)(d4)) >> 28) | (((uint32_t)(d5) & 0x3FFFFFUL) << 4), \
    (((uint32_t)(d5)) >> 22) | (((uint32_t)(d6) & 0xFFFFUL) << 10), \
    (((uint32_t)(d6)) >> 16) | (((uint32_t)(d7) & 0x3FFUL) << 16), \
    (((uint32_t)(d7)) >> 10) | (((uint32_t)(d8) & 0xFUL) << 22), \
    (((uint32_t)(d8)) >> 4) & 0x3FFFFFFUL, \
    (((uint32_t)(d8)) >> 30) | (((uint32_t)(d9) & 0xFFFFFFUL) << 2), \
    (((uint32_t)(d9)) >> 24) | (((uint32_t)(d10) & 0x3FFFFUL) << 8), \
    (((uint32_t)(d10)) >> 18) | (((uint32_t)(d11) & 0xFFFUL) << 14), \
    (((uint32_t)(d11)) >> 12) \
}

typedef struct {
    uint32_t n[12];
} secp384k1_fe_storage;

#define SECP384K1_FE_STORAGE_CONST(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7), (d8), (d9), (d10), (d11) \
}}

#define SECP384K1_FE_STORAGE_CONST_GET(d) \
    (d).n[11], (d).n[10], (d).n[9], (d).n[8], (d).n[7], (d).n[6], \
    (d).n[5], (d).n[4], (d).n[3], (d).n[2], (d).n[1], (d).n[0]

#endif /* SECP384K1_FIELD_REPR_H */
