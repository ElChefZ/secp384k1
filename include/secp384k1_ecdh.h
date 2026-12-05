#ifndef SECP384K1_ECDH_H
#define SECP384K1_ECDH_H

#include "secp384k1.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A pointer to a function that hashes an EC point to obtain an ECDH secret
 *
 *  Returns: 1 if the point was successfully hashed.
 *           0 will cause secp384k1_ecdh to fail and return 0.
 *           Other return values are not allowed, and the behaviour of
 *           secp384k1_ecdh is undefined for other return values.
 *  Out:     output:     pointer to an array to be filled by the function
 *  In:      x48:        pointer to a 48-byte x coordinate
 *           y48:        pointer to a 48-byte y coordinate
 *           data:       arbitrary data pointer that is passed through
 */
typedef int (*secp384k1_ecdh_hash_function)(
  unsigned char *output,
  const unsigned char *x48,
  const unsigned char *y48,
  void *data
);

/** An implementation of SHA384 hash function that applies to compressed public key.
 * Populates the output parameter with 48 bytes. */
SECP384K1_API const secp384k1_ecdh_hash_function secp384k1_ecdh_hash_function_sha384;

/** A default ECDH hash function (currently equal to secp384k1_ecdh_hash_function_sha384).
 * Populates the output parameter with 48 bytes. */
SECP384K1_API const secp384k1_ecdh_hash_function secp384k1_ecdh_hash_function_default;

/** Compute an EC Diffie-Hellman secret in constant time
 *
 *  Returns: 1: exponentiation was successful
 *           0: scalar was invalid (zero or overflow) or hashfp returned 0
 *  Args:    ctx:        pointer to a context object.
 *  Out:     output:     pointer to an array to be filled by hashfp.
 *  In:      pubkey:     pointer to a secp384k1_pubkey containing an initialized public key.
 *           seckey:     a 48-byte scalar with which to multiply the point.
 *           hashfp:     pointer to a hash function. If NULL,
 *                       secp384k1_ecdh_hash_function_sha384 is used
 *                       (in which case, 48 bytes will be written to output).
 *           data:       arbitrary data pointer that is passed through to hashfp
 *                       (can be NULL for secp384k1_ecdh_hash_function_sha384).
 */
SECP384K1_API SECP384K1_WARN_UNUSED_RESULT int secp384k1_ecdh(
  const secp384k1_context *ctx,
  unsigned char *output,
  const secp384k1_pubkey *pubkey,
  const unsigned char *seckey,
  secp384k1_ecdh_hash_function hashfp,
  void *data
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(3) SECP384K1_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* SECP384K1_ECDH_H */
