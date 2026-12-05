/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_SCALAR_REPR_H
#define SECP384K1_SCALAR_REPR_H

#include <stdint.h>

/** A scalar modulo the group order of the secp384k1 curve. */
typedef struct {
    uint64_t d[6];
} secp384k1_scalar;

#define SECP384K1_SCALAR_CONST(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    ((uint64_t)(d1)) << 32 | (uint64_t)(d0), \
    ((uint64_t)(d3)) << 32 | (uint64_t)(d2), \
    ((uint64_t)(d5)) << 32 | (uint64_t)(d4), \
    ((uint64_t)(d7)) << 32 | (uint64_t)(d6), \
    ((uint64_t)(d9)) << 32 | (uint64_t)(d8), \
    ((uint64_t)(d11)) << 32 | (uint64_t)(d10) \
}}

#endif /* SECP384K1_SCALAR_REPR_H */
