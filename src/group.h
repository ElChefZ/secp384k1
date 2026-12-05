/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_GROUP_H
#define SECP384K1_GROUP_H

#include "field.h"

/** A group element in affine coordinates on the secp384k1 curve,
 *  or occasionally on an isomorphic curve of the form y^2 = x^3 + 10*t^6.
 *  Note: For exhaustive test mode, secp384k1 is replaced by a small subgroup of a different curve.
 */
typedef struct {
    secp384k1_fe x;
    secp384k1_fe y;
    int infinity; /* whether this represents the point at infinity */
} secp384k1_ge;

#define SECP384K1_GE_CONST(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, y0, y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11) {SECP384K1_FE_CONST((x0),(x1),(x2),(x3),(x4),(x5),(x6),(x7),(x8),(x9),(x10),(x11)), SECP384K1_FE_CONST((y0),(y1),(y2),(y3),(y4),(y5),(y6),(y7),(y8),(y9),(y10),(y11)), 0}

/** A group element of the secp384k1 curve, in jacobian coordinates.
 *  Note: For exhastive test mode, secp384k1 is replaced by a small subgroup of a different curve.
 */
typedef struct {
    secp384k1_fe x; /* actual X: x/z^2 */
    secp384k1_fe y; /* actual Y: y/z^3 */
    secp384k1_fe z;
    int infinity; /* whether this represents the point at infinity */
} secp384k1_gej;

#define SECP384K1_GEJ_CONST(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, y0, y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11) {SECP384K1_FE_CONST((x0),(x1),(x2),(x3),(x4),(x5),(x6),(x7),(x8),(x9),(x10),(x11)), SECP384K1_FE_CONST((y0),(y1),(y2),(y3),(y4),(y5),(y6),(y7),(y8),(y9),(y10),(y11)), SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1), 0}
#define SECP384K1_GEJ_CONST_INFINITY {SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), SECP384K1_FE_CONST(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), 1}

typedef struct {
    secp384k1_fe_storage x;
    secp384k1_fe_storage y;
} secp384k1_ge_storage;

#define SECP384K1_GE_STORAGE_CONST(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, y0, y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11) {SECP384K1_FE_STORAGE_CONST((x0),(x1),(x2),(x3),(x4),(x5),(x6),(x7),(x8),(x9),(x10),(x11)), SECP384K1_FE_STORAGE_CONST((y0),(y1),(y2),(y3),(y4),(y5),(y6),(y7),(y8),(y9),(y10),(y11))}

#define SECP384K1_GE_STORAGE_CONST_GET(t) SECP384K1_FE_STORAGE_CONST_GET(t.x), SECP384K1_FE_STORAGE_CONST_GET(t.y)

/** Maximum allowed magnitudes for group element coordinates
 *  in affine (x, y) and jacobian (x, y, z) representation. */
#define SECP384K1_GE_X_MAGNITUDE_MAX  4
#define SECP384K1_GE_Y_MAGNITUDE_MAX  3
#define SECP384K1_GEJ_X_MAGNITUDE_MAX 4
#define SECP384K1_GEJ_Y_MAGNITUDE_MAX 4
#define SECP384K1_GEJ_Z_MAGNITUDE_MAX 1

/** Set a group element equal to the point with given X and Y coordinates */
static void secp384k1_ge_set_xy(secp384k1_ge *r, const secp384k1_fe *x, const secp384k1_fe *y);

/** Set a group element (affine) equal to the point with the given X coordinate, and given oddness
 *  for Y. Return value indicates whether the result is valid. */
static int secp384k1_ge_set_xo_var(secp384k1_ge *r, const secp384k1_fe *x, int odd);

/** Determine whether x is a valid X coordinate on the curve. */
static int secp384k1_ge_x_on_curve_var(const secp384k1_fe *x);

/** Determine whether fraction xn/xd is a valid X coordinate on the curve (xd != 0). */
static int secp384k1_ge_x_frac_on_curve_var(const secp384k1_fe *xn, const secp384k1_fe *xd);

/** Check whether a group element is the point at infinity. */
static int secp384k1_ge_is_infinity(const secp384k1_ge *a);

/** Check whether a group element is valid (i.e., on the curve). */
static int secp384k1_ge_is_valid_var(const secp384k1_ge *a);

/** Set r equal to the inverse of a (i.e., mirrored around the X axis) */
static void secp384k1_ge_neg(secp384k1_ge *r, const secp384k1_ge *a);

/** Set a group element equal to another which is given in jacobian coordinates. Constant time. */
static void secp384k1_ge_set_gej(secp384k1_ge *r, secp384k1_gej *a);

/** Set a group element equal to another which is given in jacobian coordinates. */
static void secp384k1_ge_set_gej_var(secp384k1_ge *r, secp384k1_gej *a);

/** Set group elements r[0:len] (affine) equal to group elements a[0:len] (jacobian).
 * None of the group elements in a[0:len] may be infinity. Constant time. */
static void secp384k1_ge_set_all_gej(secp384k1_ge *r, const secp384k1_gej *a, size_t len);

/** Set group elements r[0:len] (affine) equal to group elements a[0:len] (jacobian). */
static void secp384k1_ge_set_all_gej_var(secp384k1_ge *r, const secp384k1_gej *a, size_t len);


/** Set r to the affine coordinates of the Jacobian point (a.x, a.y, 1/zi).
 *  a must not be infinity. */
static void secp384k1_ge_set_ge_zinv(secp384k1_ge *r, const secp384k1_ge *a, const secp384k1_fe *zi);

/** Set r to the affine coordinates of the Jacobian point (a.x, a.y, 1/zi), ignoring a.z.
 *  a must not be infinity. */
static void secp384k1_ge_set_gej_zinv(secp384k1_ge *r, const secp384k1_gej *a, const secp384k1_fe *zi);

/** Bring a batch of inputs to the same global z "denominator", based on ratios between
 *  (omitted) z coordinates of adjacent elements.
 *
 *  Although the elements a[i] are _ge rather than _gej, they actually represent elements
 *  in Jacobian coordinates with their z coordinates omitted.
 *
 *  Using the notation z(b) to represent the omitted z coordinate of b, the array zr of
 *  z coordinate ratios must satisfy zr[i] == z(a[i]) / z(a[i-1]) for 0 < 'i' < len.
 *  The zr[0] value is unused.
 *
 *  This function adjusts the coordinates of 'a' in place so that for all 'i', z(a[i]) == z(a[len-1]).
 *  In other words, the initial value of z(a[len-1]) becomes the global z "denominator". Only the
 *  a[i].x and a[i].y coordinates are explicitly modified; the adjustment of the omitted z coordinate is
 *  implicit.
 *
 *  The coordinates of the final element a[len-1] are not changed.
 */
static void secp384k1_ge_table_set_globalz(size_t len, secp384k1_ge *a, const secp384k1_fe *zr);

/** Check two group elements (affine) for equality in variable time. */
static int secp384k1_ge_eq_var(const secp384k1_ge *a, const secp384k1_ge *b);

/** Set a group element (affine) equal to the point at infinity. */
static void secp384k1_ge_set_infinity(secp384k1_ge *r);

/** Set a group element (jacobian) equal to the point at infinity. */
static void secp384k1_gej_set_infinity(secp384k1_gej *r);

/** Set a group element (jacobian) equal to another which is given in affine coordinates. */
static void secp384k1_gej_set_ge(secp384k1_gej *r, const secp384k1_ge *a);

/** Check two group elements (jacobian) for equality in variable time. */
static int secp384k1_gej_eq_var(const secp384k1_gej *a, const secp384k1_gej *b);

/** Check two group elements (jacobian and affine) for equality in variable time. */
static int secp384k1_gej_eq_ge_var(const secp384k1_gej *a, const secp384k1_ge *b);

/** Compare the X coordinate of a group element (jacobian).
  * The magnitude of the group element's X coordinate must not exceed 31. */
static int secp384k1_gej_eq_x_var(const secp384k1_fe *x, const secp384k1_gej *a);

/** Set r equal to the inverse of a (i.e., mirrored around the X axis) */
static void secp384k1_gej_neg(secp384k1_gej *r, const secp384k1_gej *a);

/** Check whether a group element is the point at infinity. */
static int secp384k1_gej_is_infinity(const secp384k1_gej *a);

/** Set r equal to the double of a. Constant time. */
static void secp384k1_gej_double(secp384k1_gej *r, const secp384k1_gej *a);

/** Set r equal to the double of a. If rzr is not-NULL this sets *rzr such that r->z == a->z * *rzr (where infinity means an implicit z = 0). */
static void secp384k1_gej_double_var(secp384k1_gej *r, const secp384k1_gej *a, secp384k1_fe *rzr);

/** Set r equal to the sum of a and b. If rzr is non-NULL this sets *rzr such that r->z == a->z * *rzr (a cannot be infinity in that case). */
static void secp384k1_gej_add_var(secp384k1_gej *r, const secp384k1_gej *a, const secp384k1_gej *b, secp384k1_fe *rzr);

/** Set r equal to the sum of a and b (with b given in affine coordinates, and not infinity). */
static void secp384k1_gej_add_ge(secp384k1_gej *r, const secp384k1_gej *a, const secp384k1_ge *b);

/** Set r equal to the sum of a and b (with b given in affine coordinates). This is more efficient
    than secp384k1_gej_add_var. It is identical to secp384k1_gej_add_ge but without constant-time
    guarantee, and b is allowed to be infinity. If rzr is non-NULL this sets *rzr such that r->z == a->z * *rzr (a cannot be infinity in that case). */
static void secp384k1_gej_add_ge_var(secp384k1_gej *r, const secp384k1_gej *a, const secp384k1_ge *b, secp384k1_fe *rzr);

/** Set r equal to the sum of a and b (with the inverse of b's Z coordinate passed as bzinv). */
static void secp384k1_gej_add_zinv_var(secp384k1_gej *r, const secp384k1_gej *a, const secp384k1_ge *b, const secp384k1_fe *bzinv);

/** Set r to be equal to lambda times a, where lambda is chosen in a way such that this is very fast. */
static void secp384k1_ge_mul_lambda(secp384k1_ge *r, const secp384k1_ge *a);

/** Clear a secp384k1_gej to prevent leaking sensitive information. */
static void secp384k1_gej_clear(secp384k1_gej *r);

/** Clear a secp384k1_ge to prevent leaking sensitive information. */
static void secp384k1_ge_clear(secp384k1_ge *r);

/** Convert a group element to the storage type. */
static void secp384k1_ge_to_storage(secp384k1_ge_storage *r, const secp384k1_ge *a);

/** Convert a group element back from the storage type. */
static void secp384k1_ge_from_storage(secp384k1_ge *r, const secp384k1_ge_storage *a);

/** If flag is 1, set *r equal to *a; if flag is 0, leave it. Constant-time.
 * Both *r and *a must be initialized. Flag must be 0 or 1. */
static void secp384k1_gej_cmov(secp384k1_gej *r, const secp384k1_gej *a, int flag);

/** If flag is 1, set *r equal to *a; if flag is 0, leave it. Constant-time.
 * Both *r and *a must be initialized. Flag must be 0 or 1. */
static void secp384k1_ge_storage_cmov(secp384k1_ge_storage *r, const secp384k1_ge_storage *a, int flag);

/** Rescale a jacobian point by b which must be non-zero. Constant-time. */
static void secp384k1_gej_rescale(secp384k1_gej *r, const secp384k1_fe *b);

/** Convert a group element that is not infinity to a 96-byte array. The output
 *  array is platform-dependent. */
static void secp384k1_ge_to_bytes(unsigned char *buf, const secp384k1_ge *a);

/** Convert a 96-byte array into group element. This function assumes that the
 *  provided buffer correctly encodes a group element. */
static void secp384k1_ge_from_bytes(secp384k1_ge *r, const unsigned char *buf);

/** Convert a group element (that is allowed to be infinity) to a 96-byte
 *  array. The output array is platform-dependent. */
static void secp384k1_ge_to_bytes_ext(unsigned char *data, const secp384k1_ge *ge);

/** Convert a 96-byte array into a group element. This function assumes that the
 *  provided buffer is the output of secp384k1_ge_to_bytes_ext. */
static void secp384k1_ge_from_bytes_ext(secp384k1_ge *ge, const unsigned char *data);

/** Parse a group element from a 49-byte compressed public key (prefix byte is 0x02 or 0x03). */
static int secp384k1_ge_parse49(secp384k1_ge *elem, const unsigned char *pub);

/** Parse a group element from a 97-byte uncompressed public key (prefix byte is 0x04). */
static int secp384k1_ge_parse97(secp384k1_ge *elem, const unsigned char *pub);

/** Parse a group element from a 97-byte uncompressed or hybrid public key (prefix byte is 0x04, 0x06 or 0x07).
 *  Only intended for legacy public APIs that must accept hybrid keys. */
static int secp384k1_ge_parse_with_hybrid97(secp384k1_ge *elem, const unsigned char *pub);

/** Serialize a group element (that is not allowed to be infinity) to a compressed public key (49 bytes). */
static void secp384k1_ge_serialize49(secp384k1_ge *elem, unsigned char *pub49);

/** Serialize a group element (that is not allowed to be infinity) to an uncompressed public key (97 bytes). */
static void secp384k1_ge_serialize97(secp384k1_ge *elem, unsigned char *pub97);

/** Outputs 49 zero bytes if the given group element is the point at infinity and
 *  otherwise outputs the compressed serialization */
static void secp384k1_ge_serialize_ext49(unsigned char *out49, secp384k1_ge *ge);

/** Outputs the point at infinity if the given byte array is all zero, otherwise
 *  attempts to parse compressed point serialization. */
static int secp384k1_ge_parse_ext49(secp384k1_ge *ge, const unsigned char *in49);

/** Determine if a point (which is assumed to be on the curve) is in the correct (sub)group of the curve.
 *
 * In normal mode, the used group is secp384k1, which has cofactor=1 meaning that every point on the curve is in the
 * group, and this function returns always true.
 *
 * When compiling in exhaustive test mode, a slightly different curve equation is used, leading to a group with a
 * (very) small subgroup, and that subgroup is what is used for all cryptographic operations. In that mode, this
 * function checks whether a point that is on the curve is in fact also in that subgroup.
 */
static int secp384k1_ge_is_in_correct_subgroup(const secp384k1_ge* ge);

/** Check invariants on an affine group element (no-op unless VERIFY is enabled). */
static void secp384k1_ge_verify(const secp384k1_ge *a);
#define SECP384K1_GE_VERIFY(a) secp384k1_ge_verify(a)

/** Check invariants on a Jacobian group element (no-op unless VERIFY is enabled). */
static void secp384k1_gej_verify(const secp384k1_gej *a);
#define SECP384K1_GEJ_VERIFY(a) secp384k1_gej_verify(a)

#endif /* SECP384K1_GROUP_H */
