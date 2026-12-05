#ifndef SECP384K1_SILENTPAYMENTS_H
#define SECP384K1_SILENTPAYMENTS_H

#include <stdint.h>
#include "secp384k1.h"
#include "secp384k1_extrakeys.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module provides an implementation for a 384-bit SHA-384 analog of
 *  Silent Payments (BIP352) over secp384k1.
 */

/* Maximum number of Silent Payments recipients per group (i.e.
 * recipients sharing the same scan public key) as per BIP-352 */
#define SECP384K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT 2323

/** The data from a single recipient address */
typedef struct secp384k1_silentpayments_recipient {
    secp384k1_pubkey scan_pubkey;
    secp384k1_pubkey spend_pubkey;
    size_t index;
} secp384k1_silentpayments_recipient;

/** Create Silent Payments outputs for recipient(s).
 *
 *  `outpoint_smallest52` refers to the 52-byte smallest outpoint lexicographically
 *  from the transaction inputs (48-byte SHA-384 txid + 4-byte little-endian vout).
 */
SECP384K1_API SECP384K1_WARN_UNUSED_RESULT int secp384k1_silentpayments_sender_create_outputs(
    const secp384k1_context *ctx,
    secp384k1_xonly_pubkey **generated_outputs,
    const secp384k1_silentpayments_recipient **recipients,
    size_t n_recipients,
    const unsigned char *outpoint_smallest52,
    const secp384k1_keypair * const *keypairs,
    size_t n_keypairs,
    const unsigned char * const *seckeys,
    size_t n_seckeys
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(3) SECP384K1_ARG_NONNULL(5);

/** Opaque data structure that holds a Silent Payments label.
 *
 *  Guaranteed to be 100 bytes in size. Serialized and parsed with
 *  `secp384k1_silentpayments_recipient_label_serialize` and
 *  `secp384k1_silentpayments_recipient_label_parse`.
 */
typedef struct secp384k1_silentpayments_label {
    unsigned char data[100];
} secp384k1_silentpayments_label;

/** Parse a Silent Payments label.
 *
 *  Returns: 1 when the label could be parsed, 0 otherwise.
 *  Args:    ctx: pointer to a context object
 *  Out:   label: pointer to a label object
 *  In:     in49: pointer to the 49-byte label to be parsed
 */
SECP384K1_API SECP384K1_WARN_UNUSED_RESULT int secp384k1_silentpayments_recipient_label_parse(
    const secp384k1_context *ctx,
    secp384k1_silentpayments_label *label,
    const unsigned char *in49
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(3);

/** Serialize a Silent Payments label
 *
 *  Returns: 1 always
 *  Args:    ctx: pointer to a context object
 *  Out:   out49: pointer to a 49-byte array to store the serialized label
 *  In:    label: pointer to the label
 */
SECP384K1_API int secp384k1_silentpayments_recipient_label_serialize(
    const secp384k1_context *ctx,
    unsigned char *out49,
    const secp384k1_silentpayments_label *label
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(3);

/** Create Silent Payments label tweak and label.
 *
 *  Given a recipient's 48 byte scan key and a label integer m, calculate the
 *  corresponding label tweak and label:
 *
 *      label_tweak = hash(scan_key || m)
 *            label = label_tweak * G
 */
SECP384K1_API SECP384K1_WARN_UNUSED_RESULT int secp384k1_silentpayments_recipient_label_create(
    const secp384k1_context *ctx,
    secp384k1_silentpayments_label *label,
    unsigned char *label_tweak48,
    const unsigned char *scan_key48,
    uint32_t m
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(3) SECP384K1_ARG_NONNULL(4);

/** Create Silent Payments labeled spend public key. */
SECP384K1_API SECP384K1_WARN_UNUSED_RESULT int secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(
    const secp384k1_context *ctx,
    secp384k1_pubkey *labeled_spend_pubkey,
    const secp384k1_pubkey *unlabeled_spend_pubkey,
    const secp384k1_silentpayments_label *label
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(3) SECP384K1_ARG_NONNULL(4);

/** Opaque data structure that holds Silent Payments prevouts summary data.
 *
 *  Guaranteed to be 149 bytes in size, and can be safely copied/moved.
 *  This structure does not contain secret data. It can be created with
 *  `secp384k1_silentpayments_recipient_prevouts_summary_create`.
 */
typedef struct secp384k1_silentpayments_prevouts_summary {
    unsigned char data[149];
} secp384k1_silentpayments_prevouts_summary;

/** Compute Silent Payments prevouts summary from prevout public keys and transaction
 *  inputs.
 */
SECP384K1_API SECP384K1_WARN_UNUSED_RESULT int secp384k1_silentpayments_recipient_prevouts_summary_create(
    const secp384k1_context *ctx,
    secp384k1_silentpayments_prevouts_summary *prevouts_summary,
    const unsigned char *outpoint_smallest52,
    const secp384k1_xonly_pubkey * const *xonly_pubkeys,
    size_t n_xonly_pubkeys,
    const secp384k1_pubkey * const *pubkeys,
    size_t n_pubkeys
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(2) SECP384K1_ARG_NONNULL(3);

/** Type of callback function for label lookups
 *
 *  Returns: pointer to the 48-byte label tweak if there is a match.
 *           NULL pointer if there is no match.
 *  In:       label49: pointer to the serialized 49-byte label to check
 *      label_context: pointer to the recipient's label cache.
 */
typedef const unsigned char* (*secp384k1_silentpayments_label_lookup)(const unsigned char* label49, const void* label_context);

/** Found outputs struct */
typedef struct secp384k1_silentpayments_found_output {
    secp384k1_xonly_pubkey output;
    unsigned char tweak[48];
    int found_with_label;
    secp384k1_silentpayments_label label;
} secp384k1_silentpayments_found_output;

/** Scan for Silent Payments transaction outputs. */
SECP384K1_API SECP384K1_WARN_UNUSED_RESULT int secp384k1_silentpayments_recipient_scan_outputs(
    const secp384k1_context *ctx,
    secp384k1_silentpayments_found_output **found_outputs,
    uint32_t *n_found_outputs,
    const secp384k1_xonly_pubkey * const *tx_outputs,
    size_t n_tx_outputs,
    const unsigned char *scan_key48,
    const secp384k1_silentpayments_prevouts_summary *prevouts_summary,
    const secp384k1_pubkey *unlabeled_spend_pubkey,
    secp384k1_silentpayments_label_lookup label_lookup,
    const void *label_context
) SECP384K1_ARG_NONNULL(1) SECP384K1_ARG_NONNULL(3) SECP384K1_ARG_NONNULL(6) SECP384K1_ARG_NONNULL(7) SECP384K1_ARG_NONNULL(8);

#ifdef __cplusplus
}
#endif

#endif /* SECP384K1_SILENTPAYMENTS_H */
