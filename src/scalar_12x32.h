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
    uint32_t d[12];
} secp384k1_scalar;

#define SECP384K1_SCALAR_CONST(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7), (d8), (d9), (d10), (d11) \
}}

#endif /* SECP384K1_SCALAR_REPR_H */
