/*****************************************************************************************************
 * Copyright (c) 2013, 2014, 2017, 2021 Pieter Wuille, Andrew Poelstra, Jonas Nick, Russell O'Connor *
 * Distributed under the MIT software license, see the accompanying                                  *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.                              *
 *****************************************************************************************************/

#ifndef SECP384K1_ECMULT_COMPUTE_TABLE_H
#define SECP384K1_ECMULT_COMPUTE_TABLE_H

/* Construct table of all odd multiples of gen in range 1..(2**(window_g-1)-1). */
static void secp384k1_ecmult_compute_table(secp384k1_ge_storage* table, int window_g, const secp384k1_gej* gen);

/* Like secp384k1_ecmult_compute_table, but one for both gen and gen*2^192. */
static void secp384k1_ecmult_compute_two_tables(secp384k1_ge_storage* table, secp384k1_ge_storage* table_192, int window_g, const secp384k1_ge* gen);

#endif /* SECP384K1_ECMULT_COMPUTE_TABLE_H */
