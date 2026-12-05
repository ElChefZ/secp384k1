#ifndef SECP384K1_SCHNORRSIG_H
#define SECP384K1_SCHNORRSIG_H

#include "secp384k1.h"
#include "secp384k1_extrakeys.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module implements the 384-bit / SHA-384 Schnorr signature analog of
 *  Bitcoin Improvement Proposal 340 ("BIP0340-384").
 */

/** A pointer to a function to deterministically generate a nonce.
 *
 *  Returns: 1 if a nonce was successfully generated. 0 will cause signing to
 *           return an error.
 *  Out:  nonce48: pointer to a 48-byte array to be filled by the function
 *  In:       msg: the message being verified. Is NULL if and only if msglen
 *                 is 0.
 *         msglen: the length of the message
 *          key48: pointer to a 48-byte secret key (will not be NULL)
 *     xonly_pk48: the 48-byte serialized xonly pubkey corresponding to key48
 *                 (will not be NULL)
 *           algo: pointer to an array describing the signature
 *                 algorithm (will not be NULL)
 *        algolen: the length of the algo array
 *           data: arbitrary data pointer that is passed through
 */
typedef int (*secp384k1_nonce_function_hardened)(
    unsigned char *nonce48,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *key48,
    const unsigned char *xonly_pk48,
    const unsigned char *algo,
    size_t algolen,
    void *data
);

/** An implementation of the BIP-340-384 nonce generation function.
 *
 *  If a data pointer is passed, it is assumed to be a pointer to 48 bytes of
 *  auxiliary random data. If the data pointer is NULL, the auxiliary random
 *  data is set to 48 zero bytes. The algo argument must be non-NULL, otherwise
 *  the function will fail and return 0. To create BIP-340-384 signatures, algo
 *  must be set to "BIP0340-384/nonce" and algolen to 17.
 */
SECP384K1_API const secp384k1_nonce_function_hardened secp384k1_nonce_function_bip340;

/** Data structure that contains additional arguments for schnorrsig_sign_custom. */
typedef struct secp384k1_schnorrsig_extraparams {
    unsigned char magic[4];
    secp384k1_nonce_function_hardened noncefp;
    void *ndata;
} secp384k1_schnorrsig_extraparams;

#define SECP384K1_SCHNORRSIG_EXTRAPARAMS_MAGIC { 0xda, 0x6f, 0xb3, 0x8c }
#define SECP384K1_SCHNORRSIG_EXTRAPARAMS_INIT {\
    SECP384K1_SCHNORRSIG_EXTRAPARAMS_MAGIC,\
    NULL,\
    NULL\
}

/** Create a Schnorr signature on a 48-byte message.
 *
 *  Returns 1 on success, 0 on failure.
 *  Args:    ctx: pointer to a context object (not secp384k1_context_static).
 *  Out:   sig96: pointer to a 96-byte array to store the serialized signature.
 *  In:    msg48: the 48-byte message being signed.
 *       keypair: pointer to an initialized keypair.
 *    aux_rand48: 48 bytes of fresh randomness (can be NULL).
 */
SECP384K1_API int secp384k1_schnorrsig_sign48(
    const secp384k1_context *ctx,
    unsigned char *sig96,
    const unsigned char *msg48,
    const secp384k1_keypair *keypair,
    const unsigned char *aux_rand48
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(3) SECP384K1_ARG_NONNULL(4);

/** Create a Schnorr signature with a more flexible API.
 *
 *  Returns 1 on success, 0 on failure.
 *  Args:   ctx: pointer to a context object (not secp384k1_context_static).
 *  Out:  sig96: pointer to a 96-byte array to store the serialized signature.
 *  In:     msg: the message being signed. Can only be NULL if msglen is 0.
 *       msglen: length of the message.
 *      keypair: pointer to an initialized keypair.
 *  extraparams: pointer to an extraparams object (can be NULL).
 */
SECP384K1_API int secp384k1_schnorrsig_sign_custom(
    const secp384k1_context *ctx,
    unsigned char *sig96,
    const unsigned char *msg,
    size_t msglen,
    const secp384k1_keypair *keypair,
    secp384k1_schnorrsig_extraparams *extraparams
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(5);

/** Verify a Schnorr signature.
 *
 *  Returns: 1: correct signature
 *           0: incorrect signature
 *  Args:    ctx: pointer to a context object.
 *  In:    sig96: pointer to the 96-byte signature to verify.
 *           msg: the message being verified. Can only be NULL if msglen is 0.
 *        msglen: length of the message
 *        pubkey: pointer to an x-only public key to verify with
 */
SECP384K1_API SECP384K1_WARN_UNUSED_RESULT int secp384k1_schnorrsig_verify(
    const secp384k1_context *ctx,
    const unsigned char *sig96,
    const unsigned char *msg,
    size_t msglen,
    const secp384k1_xonly_pubkey *pubkey
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(5);

#ifdef __cplusplus
}
#endif

#endif /* SECP384K1_SCHNORRSIG_H */
