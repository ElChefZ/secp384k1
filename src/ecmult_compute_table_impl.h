/*****************************************************************************************************
 * Copyright (c) 2013, 2014, 2017, 2021 Pieter Wuille, Andrew Poelstra, Jonas Nick, Russell O'Connor *
 * Distributed under the MIT software license, see the accompanying                                  *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.                              *
 *****************************************************************************************************/

#ifndef SECP384K1_ECMULT_COMPUTE_TABLE_IMPL_H
#define SECP384K1_ECMULT_COMPUTE_TABLE_IMPL_H

#include "ecmult_compute_table.h"
#include "group_impl.h"
#include "field_impl.h"
#include "ecmult.h"
#include "util.h"

static void secp384k1_ecmult_compute_table(secp384k1_ge_storage* table, int window_g, const secp384k1_gej* gen) {
    secp384k1_gej gj;
    secp384k1_ge ge, dgen;
    size_t j;

    gj = *gen;
    secp384k1_ge_set_gej_var(&ge, &gj);
    secp384k1_ge_to_storage(&table[0], &ge);

    secp384k1_gej_double_var(&gj, gen, NULL);
    secp384k1_ge_set_gej_var(&dgen, &gj);

    for (j = 1; j < ECMULT_TABLE_SIZE(window_g); ++j) {
        secp384k1_gej_set_ge(&gj, &ge);
        secp384k1_gej_add_ge_var(&gj, &gj, &dgen, NULL);
        secp384k1_ge_set_gej_var(&ge, &gj);
        secp384k1_ge_to_storage(&table[j], &ge);
    }
}

/* Like secp384k1_ecmult_compute_table, but one for both gen and gen*2^192. */
static void secp384k1_ecmult_compute_two_tables(secp384k1_ge_storage* table, secp384k1_ge_storage* table_192, int window_g, const secp384k1_ge* gen) {
    secp384k1_gej gj;
    int i;

    secp384k1_gej_set_ge(&gj, gen);
    secp384k1_ecmult_compute_table(table, window_g, &gj);
    for (i = 0; i < 192; ++i) {
        secp384k1_gej_double_var(&gj, &gj, NULL);
    }
    secp384k1_ecmult_compute_table(table_192, window_g, &gj);
}

#endif /* SECP384K1_ECMULT_COMPUTE_TABLE_IMPL_H */
