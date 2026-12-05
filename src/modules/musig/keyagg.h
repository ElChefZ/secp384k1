/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_MUSIG_KEYAGG_H
#define SECP384K1_MODULE_MUSIG_KEYAGG_H

#include "../../../include/secp384k1.h"
#include "../../../include/secp384k1_musig.h"

#include "../../group.h"
#include "../../scalar.h"

typedef struct {
    secp384k1_ge pk;
    /* If there is no "second" public key, second_pk is set to the point at
     * infinity */
    secp384k1_ge second_pk;
    unsigned char pks_hash[48];
    /* tweak is identical to value tacc[v] in the specification. */
    secp384k1_scalar tweak;
    /* parity_acc corresponds to (1 - gacc[v])/2 in the spec. So if gacc[v] is
     * -1, parity_acc is 1. Otherwise, parity_acc is 0. */
    int parity_acc;
} secp384k1_keyagg_cache_internal;

static int secp384k1_keyagg_cache_load(const secp384k1_context* ctx, secp384k1_keyagg_cache_internal *cache_i, const secp384k1_musig_keyagg_cache *cache);

static void secp384k1_musig_keyaggcoef(const secp384k1_hash_ctx *hash_ctx, secp384k1_scalar *r, const secp384k1_keyagg_cache_internal *cache_i, secp384k1_ge *pk);

#endif
