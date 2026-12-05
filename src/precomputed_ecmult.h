/*****************************************************************************************************
 * Copyright (c) 2013, 2014, 2017, 2021 Pieter Wuille, Andrew Poelstra, Jonas Nick, Russell O'Connor *
 * Distributed under the MIT software license, see the accompanying                                  *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.                              *
 *****************************************************************************************************/

#ifndef SECP384K1_PRECOMPUTED_ECMULT_H
#define SECP384K1_PRECOMPUTED_ECMULT_H

#ifdef __cplusplus
extern "C" {
#endif

#include "ecmult.h"
#include "group.h"
#include "util_local_visibility.h"

#if defined(EXHAUSTIVE_TEST_ORDER)
#    if EXHAUSTIVE_TEST_ORDER == 7
#        define WINDOW_G 3
#    elif EXHAUSTIVE_TEST_ORDER == 13
#        define WINDOW_G 4
#    elif EXHAUSTIVE_TEST_ORDER == 37
#        define WINDOW_G 6
#    elif EXHAUSTIVE_TEST_ORDER == 751
#        define WINDOW_G 10
#    else
#        error No known generator for the specified exhaustive test group order.
#    endif
static secp384k1_ge_storage secp384k1_pre_g[ECMULT_TABLE_SIZE(WINDOW_G)];
static secp384k1_ge_storage secp384k1_pre_g_192[ECMULT_TABLE_SIZE(WINDOW_G)];
#else /* !defined(EXHAUSTIVE_TEST_ORDER) */
#    define WINDOW_G ECMULT_WINDOW_SIZE
SECP384K1_LOCAL_VAR const secp384k1_ge_storage secp384k1_pre_g[ECMULT_TABLE_SIZE(WINDOW_G)];
SECP384K1_LOCAL_VAR const secp384k1_ge_storage secp384k1_pre_g_192[ECMULT_TABLE_SIZE(WINDOW_G)];
#endif /* defined(EXHAUSTIVE_TEST_ORDER) */

#ifdef __cplusplus
}
#endif

#endif /* SECP384K1_PRECOMPUTED_ECMULT_H */
