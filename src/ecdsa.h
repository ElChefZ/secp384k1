/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_ECDSA_H
#define SECP384K1_ECDSA_H

#include <stddef.h>

#include "scalar.h"
#include "group.h"
#include "ecmult.h"

static int secp384k1_ecdsa_sig_parse(secp384k1_scalar *r, secp384k1_scalar *s, const unsigned char *sig, size_t size);
static int secp384k1_ecdsa_sig_serialize(unsigned char *sig, size_t *size, const secp384k1_scalar *r, const secp384k1_scalar *s);
static int secp384k1_ecdsa_sig_verify(const secp384k1_scalar* r, const secp384k1_scalar* s, const secp384k1_ge *pubkey, const secp384k1_scalar *message);
static int secp384k1_ecdsa_sig_sign(const secp384k1_ecmult_gen_context *ecmult_gen_ctx, secp384k1_scalar *r, secp384k1_scalar *s, const secp384k1_scalar *seckey, const secp384k1_scalar *message, const secp384k1_scalar *nonce, int *recid);

#endif /* SECP384K1_ECDSA_H */
