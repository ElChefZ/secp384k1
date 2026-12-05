/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_MUSIG_SESSION_H
#define SECP384K1_MODULE_MUSIG_SESSION_H

#include "../../../include/secp384k1.h"
#include "../../../include/secp384k1_musig.h"

#include "../../scalar.h"

typedef struct {
    int fin_nonce_parity;
    unsigned char fin_nonce[48];
    secp384k1_scalar noncecoef;
    secp384k1_scalar challenge;
    secp384k1_scalar s_part;
} secp384k1_musig_session_internal;

static int secp384k1_musig_session_load(const secp384k1_context* ctx, secp384k1_musig_session_internal *session_i, const secp384k1_musig_session *session);

#endif
