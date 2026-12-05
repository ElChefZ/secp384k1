/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_ELLSWIFT_MAIN_H
#define SECP384K1_MODULE_ELLSWIFT_MAIN_H

#include "../../../include/secp384k1.h"
#include "../../../include/secp384k1_ellswift.h"
#include "../../eckey.h"
#include "../../hash.h"

/** c1 = (sqrt(-3)-1)/2 */
static const secp384k1_fe secp384k1_ellswift_c1 = SECP384K1_FE_CONST(0xfd555c6a, 0x4f68ff0c, 0x6d755a83, 0x54984168, 0xedfc9a3e, 0x962a52f1, 0x71bf6ebe, 0x1418be85, 0xc51d1e52, 0xa9ff5c4f, 0xdf2e6459, 0x20891f0d);
/** c2 = (-sqrt(-3)-1)/2 = -(c1+1) */
static const secp384k1_fe secp384k1_ellswift_c2 = SECP384K1_FE_CONST(0x02aaa395, 0xb09700f3, 0x928aa57c, 0xab67be97, 0x120365c1, 0x69d5ad0e, 0x8e409141, 0xebe7417a, 0x3ae2e1ad, 0x5600a3b0, 0x20d19ba6, 0xddf2793d);
/** c3 = (-sqrt(-3)+1)/2 = -c1 = c2+1 */
static const secp384k1_fe secp384k1_ellswift_c3 = SECP384K1_FE_CONST(0x02aaa395, 0xb09700f3, 0x928aa57c, 0xab67be97, 0x120365c1, 0x69d5ad0e, 0x8e409141, 0xebe7417a, 0x3ae2e1ad, 0x5600a3b0, 0x20d19ba6, 0xddf2793e);
/** c4 = (sqrt(-3)+1)/2 = -c2 = c1+1 */
static const secp384k1_fe secp384k1_ellswift_c4 = SECP384K1_FE_CONST(0xfd555c6a, 0x4f68ff0c, 0x6d755a83, 0x54984168, 0xedfc9a3e, 0x962a52f1, 0x71bf6ebe, 0x1418be85, 0xc51d1e52, 0xa9ff5c4f, 0xdf2e6459, 0x20891f0e);

/** Decode ElligatorSwift encoding (u, t) to a fraction xn/xd representing a curve X coordinate. */
static void secp384k1_ellswift_xswiftec_frac_var(secp384k1_fe *xn, secp384k1_fe *xd, const secp384k1_fe *u, const secp384k1_fe *t) {
    /* The implemented algorithm is the following (all operations in GF(p)):
     *
     * - Let c0 = sqrt(-3) = 0xfaaab8d49ed1fe18daeab506a93082d1dbf9347d2c54a5e2e37edd7c28317d0b8a3a3ca553feb89fbe5cc8b24296a5d0.
     * - If u = 0, set u = 1.
     * - If t = 0, set t = 1.
     * - If u^3+B+t^2 = 0, set t = 2*t.
     * - Let X = (u^3+B-t^2)/(2*t).
     * - Let Y = (X+t)/(c0*u).
     * - If x3 = u+4*Y^2 is a valid x coordinate, return it.
     * - If x2 = (-X/Y-u)/2 is a valid x coordinate, return it.
     * - Return x1 = (X/Y-u)/2 (which is now guaranteed to be a valid x coordinate).
     *
     * Introducing s=t^2, g=u^3+B, and simplifying x1=-(x2+u) we get:
     *
     * - Let c1 = (c0-1)/2.
     * - Let c2 = (-c0-1)/2.
     * - If u = 0, set u = 1.
     * - If t = 0, set s = 1, else set s = t^2.
     * - Let g = u^3+B.
     * - If g+s = 0, set s = 4*s.
     * - If x3 = (3*s*u^3-(g+s)^2)/(3*s*u^2) is a valid x coordinate, return it.
     * - If x2 = u*(c1*s+c2*g)/(g+s) is a valid x coordinate, return it.
     * - Return x1 = -(x2+u).
     */
    secp384k1_fe u1, s, g, p, d, n, l;
    u1 = *u;
    if (EXPECT(secp384k1_fe_normalizes_to_zero_var(&u1), 0)) u1 = secp384k1_fe_one;
    secp384k1_fe_sqr(&s, t);
    if (EXPECT(secp384k1_fe_normalizes_to_zero_var(t), 0)) s = secp384k1_fe_one;
    secp384k1_fe_sqr(&l, &u1);                                   /* l = u^2 */
    secp384k1_fe_mul(&g, &l, &u1);                               /* g = u^3 */
    secp384k1_fe_add_int(&g, SECP384K1_B);                       /* g = u^3 + B */
    p = g;                                                       /* p = g */
    secp384k1_fe_add(&p, &s);                                    /* p = g+s */
    if (EXPECT(secp384k1_fe_normalizes_to_zero_var(&p), 0)) {
        secp384k1_fe_mul_int(&s, 4);
        /* Recompute p = g+s */
        p = g;                                                   /* p = g */
        secp384k1_fe_add(&p, &s);                                /* p = g+s */
    }
    secp384k1_fe_mul(&d, &s, &l);                                /* d = s*u^2 */
    secp384k1_fe_mul_int(&d, 3);                                 /* d = 3*s*u^2 */
    secp384k1_fe_sqr(&l, &p);                                    /* l = (g+s)^2 */
    secp384k1_fe_negate(&l, &l, 1);                              /* l = -(g+s)^2 */
    secp384k1_fe_mul(&n, &d, &u1);                               /* n = 3*s*u^3 */
    secp384k1_fe_add(&n, &l);                                    /* n = 3*s*u^3-(g+s)^2 */
    if (secp384k1_ge_x_frac_on_curve_var(&n, &d)) {
        /* Return x3 = n/d = (3*s*u^3-(g+s)^2)/(3*s*u^2) */
        *xn = n;
        *xd = d;
        return;
    }
    *xd = p;
    secp384k1_fe_mul(&l, &secp384k1_ellswift_c1, &s);            /* l = c1*s */
    secp384k1_fe_mul(&n, &secp384k1_ellswift_c2, &g);            /* n = c2*g */
    secp384k1_fe_add(&n, &l);                                    /* n = c1*s+c2*g */
    secp384k1_fe_mul(&n, &n, &u1);                               /* n = u*(c1*s+c2*g) */
    /* Possible optimization: in the invocation below, p^2 = (g+s)^2 is computed,
     * which we already have computed above. This could be deduplicated. */
    if (secp384k1_ge_x_frac_on_curve_var(&n, &p)) {
        /* Return x2 = n/p = u*(c1*s+c2*g)/(g+s) */
        *xn = n;
        return;
    }
    secp384k1_fe_mul(&l, &p, &u1);                               /* l = u*(g+s) */
    secp384k1_fe_add(&n, &l);                                    /* n = u*(c1*s+c2*g)+u*(g+s) */
    secp384k1_fe_negate(xn, &n, 2);                              /* n = -u*(c1*s+c2*g)-u*(g+s) */

    VERIFY_CHECK(secp384k1_ge_x_frac_on_curve_var(xn, &p));
    /* Return x1 = n/p = -(u*(c1*s+c2*g)/(g+s)+u) */
}

/** Decode ElligatorSwift encoding (u, t) to X coordinate. */
static void secp384k1_ellswift_xswiftec_var(secp384k1_fe *x, const secp384k1_fe *u, const secp384k1_fe *t) {
    secp384k1_fe xn, xd;
    secp384k1_ellswift_xswiftec_frac_var(&xn, &xd, u, t);
    secp384k1_fe_inv_var(&xd, &xd);
    secp384k1_fe_mul(x, &xn, &xd);
}

/** Decode ElligatorSwift encoding (u, t) to point P. */
static void secp384k1_ellswift_swiftec_var(secp384k1_ge *p, const secp384k1_fe *u, const secp384k1_fe *t) {
    secp384k1_fe x;
    secp384k1_ellswift_xswiftec_var(&x, u, t);
    secp384k1_ge_set_xo_var(p, &x, secp384k1_fe_is_odd(t));
}

/* Try to complete an ElligatorSwift encoding (u, t) for X coordinate x, given u and x.
 *
 * There may be up to 8 distinct t values such that (u, t) decodes back to x, but also
 * fewer, or none at all. Each such partial inverse can be accessed individually using a
 * distinct input argument c (in range 0-7), and some or all of these may return failure.
 * The following guarantees exist:
 * - Given (x, u), no two distinct c values give the same successful result t.
 * - Every successful result maps back to x through secp384k1_ellswift_xswiftec_var.
 * - Given (x, u), all t values that map back to x can be reached by combining the
 *   successful results from this function over all c values, with the exception of:
 *   - this function cannot be called with u=0
 *   - no result with t=0 will be returned
 *   - no result for which u^3 + t^2 + B = 0 will be returned.
 *
 * The rather unusual encoding of bits in c (a large "if" based on the middle bit, and then
 * using the low and high bits to pick signs of square roots) is to match the paper's
 * encoding more closely: c=0 through c=3 match branches 1..4 in the paper, while c=4 through
 * c=7 are copies of those with an additional negation of sqrt(w).
 */
static int secp384k1_ellswift_xswiftec_inv_var(secp384k1_fe *t, const secp384k1_fe *x_in, const secp384k1_fe *u_in, int c) {
    /* The implemented algorithm is this (all arithmetic, except involving c, is mod p):
     *
     * - If (c & 2) = 0:
     *   - If (-x-u) is a valid X coordinate, fail.
     *   - Let s=-(u^3+B)/(u^2+u*x+x^2).
     *   - If s is not square, fail.
     *   - Let v=x.
     * - If (c & 2) = 2:
     *   - Let s=x-u.
     *   - If s is not square, fail.
     *   - Let r=sqrt(-s*(4*(u^3+B)+3*u^2*s)); fail if it doesn't exist.
     *   - If (c & 1) = 1 and r = 0, fail.
     *   - If s=0, fail.
     *   - Let v=(r/s-u)/2.
     * - Let w=sqrt(s).
     * - If (c & 5) = 0: return -w*(c3*u + v).
     * - If (c & 5) = 1: return  w*(c4*u + v).
     * - If (c & 5) = 4: return  w*(c3*u + v).
     * - If (c & 5) = 5: return -w*(c4*u + v).
     */
    secp384k1_fe x = *x_in, u = *u_in, g, v, s, m, r, q;
    int ret;

    secp384k1_fe_normalize_weak(&x);
    secp384k1_fe_normalize_weak(&u);

    VERIFY_CHECK(c >= 0 && c < 8);
    VERIFY_CHECK(secp384k1_ge_x_on_curve_var(&x));

    if (!(c & 2)) {
        /* c is in {0, 1, 4, 5}. In this case we look for an inverse under the x1 (if c=0 or
         * c=4) formula, or x2 (if c=1 or c=5) formula. */

        /* If -u-x is a valid X coordinate, fail. This would yield an encoding that roundtrips
         * back under the x3 formula instead (which has priority over x1 and x2, so the decoding
         * would not match x). */
        m = x;                                          /* m = x */
        secp384k1_fe_add(&m, &u);                       /* m = u+x */
        secp384k1_fe_negate(&m, &m, 2);                 /* m = -u-x */
        /* Test if (-u-x) is a valid X coordinate. If so, fail. */
        if (secp384k1_ge_x_on_curve_var(&m)) return 0;

        /* Let s = -(u^3 + B)/(u^2 + u*x + x^2) [first part] */
        secp384k1_fe_sqr(&s, &m);                       /* s = (u+x)^2 */
        secp384k1_fe_negate(&s, &s, 1);                 /* s = -(u+x)^2 */
        secp384k1_fe_mul(&m, &u, &x);                   /* m = u*x */
        secp384k1_fe_add(&s, &m);                       /* s = -(u^2 + u*x + x^2) */

        /* Note that at this point, s = 0 is impossible. If it were the case:
         *             s = -(u^2 + u*x + x^2) = 0
         * =>                 u^2 + u*x + x^2 = 0
         * =>   (u + 2*x) * (u^2 + u*x + x^2) = 0
         * => 2*x^3 + 3*x^2*u + 3*x*u^2 + u^3 = 0
         * =>                 (x + u)^3 + x^3 = 0
         * =>                             x^3 = -(x + u)^3
         * =>                         x^3 + B = (-u - x)^3 + B
         *
         * However, we know x^3 + B is square (because x is on the curve) and
         * that (-u-x)^3 + B is not square (the secp384k1_ge_x_on_curve_var(&m)
         * test above would have failed). This is a contradiction, and thus the
         * assumption s=0 is false. */
        VERIFY_CHECK(!secp384k1_fe_normalizes_to_zero_var(&s));

        /* If s is not square, fail. We have not fully computed s yet, but s is square iff
         * -(u^3+B)*(u^2+u*x+x^2) is square (because a/b is square iff a*b is square and b is
         * nonzero). */
        secp384k1_fe_sqr(&g, &u);                       /* g = u^2 */
        secp384k1_fe_mul(&g, &g, &u);                   /* g = u^3 */
        secp384k1_fe_add_int(&g, SECP384K1_B);          /* g = u^3+B */
        secp384k1_fe_mul(&m, &s, &g);                   /* m = -(u^3 + B)*(u^2 + u*x + x^2) */
        if (!secp384k1_fe_is_square_var(&m)) return 0;

        /* Let s = -(u^3 + B)/(u^2 + u*x + x^2) [second part] */
        secp384k1_fe_inv_var(&s, &s);                   /* s = -1/(u^2 + u*x + x^2) [no div by 0] */
        secp384k1_fe_mul(&s, &s, &g);                   /* s = -(u^3 + B)/(u^2 + u*x + x^2) */

        /* Let v = x. */
        v = x;
    } else {
        /* c is in {2, 3, 6, 7}. In this case we look for an inverse under the x3 formula. */

        /* Let s = x-u. */
        secp384k1_fe_negate(&m, &u, 1);                 /* m = -u */
        s = m;                                          /* s = -u */
        secp384k1_fe_add(&s, &x);                       /* s = x-u */

        /* If s is not square, fail. */
        if (!secp384k1_fe_is_square_var(&s)) return 0;

        /* Let r = sqrt(-s*(4*(u^3+B)+3*u^2*s)); fail if it doesn't exist. */
        secp384k1_fe_sqr(&g, &u);                       /* g = u^2 */
        secp384k1_fe_mul(&q, &s, &g);                   /* q = s*u^2 */
        secp384k1_fe_mul_int(&q, 3);                    /* q = 3*s*u^2 */
        secp384k1_fe_mul(&g, &g, &u);                   /* g = u^3 */
        secp384k1_fe_mul_int(&g, 4);                    /* g = 4*u^3 */
        secp384k1_fe_add_int(&g, 4 * SECP384K1_B);      /* g = 4*(u^3+B) */
        secp384k1_fe_add(&q, &g);                       /* q = 4*(u^3+B)+3*s*u^2 */
        secp384k1_fe_mul(&q, &q, &s);                   /* q = s*(4*(u^3+B)+3*u^2*s) */
        secp384k1_fe_negate(&q, &q, 1);                 /* q = -s*(4*(u^3+B)+3*u^2*s) */
        if (!secp384k1_fe_is_square_var(&q)) return 0;
        ret = secp384k1_fe_sqrt(&r, &q);                /* r = sqrt(-s*(4*(u^3+B)+3*u^2*s)) */
#ifdef VERIFY
        VERIFY_CHECK(ret);
#else
        (void)ret;
#endif

        /* If (c & 1) = 1 and r = 0, fail. */
        if (EXPECT((c & 1) && secp384k1_fe_normalizes_to_zero_var(&r), 0)) return 0;

        /* If s = 0, fail. */
        if (EXPECT(secp384k1_fe_normalizes_to_zero_var(&s), 0)) return 0;

        /* Let v = (r/s-u)/2. */
        secp384k1_fe_inv_var(&v, &s);                   /* v = 1/s [no div by 0] */
        secp384k1_fe_mul(&v, &v, &r);                   /* v = r/s */
        secp384k1_fe_add(&v, &m);                       /* v = r/s-u */
        secp384k1_fe_half(&v);                          /* v = (r/s-u)/2 */
    }

    /* Let w = sqrt(s). */
    ret = secp384k1_fe_sqrt(&m, &s);                    /* m = sqrt(s) = w */
    VERIFY_CHECK(ret);

    /* Return logic. */
    if ((c & 5) == 0 || (c & 5) == 5) {
        secp384k1_fe_negate(&m, &m, 1);                 /* m = -w */
    }
    /* Now m = {-w if c&5=0 or c&5=5; w otherwise}. */
    secp384k1_fe_mul(&u, &u, c&1 ? &secp384k1_ellswift_c4 : &secp384k1_ellswift_c3);
    /* u = {c4 if c&1=1; c3 otherwise}*u */
    secp384k1_fe_add(&u, &v);                           /* u = {c4 if c&1=1; c3 otherwise}*u + v */
    secp384k1_fe_mul(t, &m, &u);
    return 1;
}

/** Use SHA384 as a PRNG, returning SHA384(hasher || cnt).
 *
 * hasher is a SHA384 object to which an incrementing 4-byte counter is written to generate randomness.
 * Writing 21 minimum bytes (4 bytes for counter, plus >= 17 bytes for the SHA384 padding) cannot cross
 * a 128-byte block size boundary (to make sure it only triggers a single SHA384 compression). */
static void secp384k1_ellswift_prng(const secp384k1_hash_ctx *hash_ctx, unsigned char* out48, const secp384k1_sha384 *hasher, uint32_t cnt) {
    secp384k1_sha384 hash = *hasher;
    unsigned char buf4[4];
#ifdef VERIFY
    size_t blocks = hash.bytes >> 7;
#endif
    buf4[0] = cnt;
    buf4[1] = cnt >> 8;
    buf4[2] = cnt >> 16;
    buf4[3] = cnt >> 24;
    secp384k1_sha384_write(hash_ctx, &hash, buf4, 4);
    secp384k1_sha384_finalize(hash_ctx, &hash, out48);

    /* Writing and finalizing together should trigger exactly one SHA384 compression. */
    VERIFY_CHECK(((hash.bytes) >> 7) == (blocks + 1));
}

/** Find an ElligatorSwift encoding (u, t) for X coordinate x, and random Y coordinate.
 *
 * u48 is the 48-byte big endian encoding of u; t is the output field element t that still
 * needs encoding.
 *
 * hasher is a hasher in the secp384k1_ellswift_prng sense, with the same restrictions. */
static void secp384k1_ellswift_xelligatorswift_var(const secp384k1_context *ctx, unsigned char *u48, secp384k1_fe *t, const secp384k1_fe *x, const secp384k1_sha384 *hasher) {
    /* Pool of 3-bit branch values. */
    unsigned char branch_hash[48];
    /* Number of 3-bit values in branch_hash left. */
    int branches_left = 0;
    /* Field elements u and branch values are extracted from RNG based on hasher for consecutive
     * values of cnt. cnt==0 is first used to populate a pool of 96 4-bit branch values. The 96
     * cnt values that follow are used to generate field elements u. cnt==97 (and multiples
     * thereof) are used to repopulate the pool and start over, if that were ever necessary.
     * On average, 4 iterations are needed. */
    uint32_t cnt = 0;
    while (1) {
        int branch;
        secp384k1_fe u;
        /* If the pool of branch values is empty, populate it. */
        if (branches_left == 0) {
            secp384k1_ellswift_prng(&ctx->hash_ctx, branch_hash, hasher, cnt++);
            branches_left = 96;
        }
        /* Take a 3-bit branch value from the branch pool (top bit is discarded). */
        --branches_left;
        branch = (branch_hash[branches_left >> 1] >> ((branches_left & 1) << 2)) & 7;
        /* Compute a new u value by hashing. */
        secp384k1_ellswift_prng(&ctx->hash_ctx, u48, hasher, cnt++);
        /* overflow is not a problem (we prefer uniform u48 over uniform u). */
        secp384k1_fe_set_b48_mod(&u, u48);
        /* Since u is the output of a hash, it should practically never be 0. We could apply the
         * u=0 to u=1 correction here too to deal with that case still, but it's such a low
         * probability event that we do not bother. */
        VERIFY_CHECK(!secp384k1_fe_normalizes_to_zero_var(&u));

        /* Find a remainder t, and return it if found. */
        if (EXPECT(secp384k1_ellswift_xswiftec_inv_var(t, x, &u, branch), 0)) break;
    }
}

/** Find an ElligatorSwift encoding (u, t) for point P.
 *
 * This is similar secp384k1_ellswift_xelligatorswift_var, except it takes a full group element p
 * as input, and returns an encoding that matches the provided Y coordinate rather than a random
 * one.
 */
static void secp384k1_ellswift_elligatorswift_var(const secp384k1_context *ctx, unsigned char *u48, secp384k1_fe *t, const secp384k1_ge *p, const secp384k1_sha384 *hasher) {
    secp384k1_ellswift_xelligatorswift_var(ctx, u48, t, &p->x, hasher);
    secp384k1_fe_normalize_var(t);
    if (secp384k1_fe_is_odd(t) != secp384k1_fe_is_odd(&p->y)) {
        secp384k1_fe_negate(t, t, 1);
        secp384k1_fe_normalize_var(t);
    }
}

/** Set hash state to the TaggedHash384 prefix for "secp384k1_ellswift_encode". */
static void secp384k1_ellswift_sha384_init_encode(secp384k1_sha384* hash) {
    static const unsigned char prefix96[96] = {
        0xa0, 0x98, 0x12, 0xa5, 0x86, 0x0c, 0xe7, 0x46,
        0x18, 0x23, 0x81, 0x7c, 0xdb, 0x2a, 0xbd, 0xf0,
        0x0b, 0x86, 0x1b, 0xb0, 0x78, 0xdb, 0x83, 0x03,
        0x76, 0x47, 0xa1, 0x43, 0x04, 0x48, 0x6e, 0xaa,
        0x90, 0xc1, 0x48, 0xe4, 0x21, 0x29, 0xbf, 0x91,
        0x1b, 0x99, 0x5c, 0x3e, 0xf5, 0x00, 0x52, 0x99,
        0xa0, 0x98, 0x12, 0xa5, 0x86, 0x0c, 0xe7, 0x46,
        0x18, 0x23, 0x81, 0x7c, 0xdb, 0x2a, 0xbd, 0xf0,
        0x0b, 0x86, 0x1b, 0xb0, 0x78, 0xdb, 0x83, 0x03,
        0x76, 0x47, 0xa1, 0x43, 0x04, 0x48, 0x6e, 0xaa,
        0x90, 0xc1, 0x48, 0xe4, 0x21, 0x29, 0xbf, 0x91,
        0x1b, 0x99, 0x5c, 0x3e, 0xf5, 0x00, 0x52, 0x99
    };
    secp384k1_sha384_initialize_prefix96(hash, prefix96);
}

int secp384k1_ellswift_encode(const secp384k1_context *ctx, unsigned char *ell96, const secp384k1_pubkey *pubkey, const unsigned char *rnd48) {
    secp384k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(ell96 != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(rnd48 != NULL);

    if (secp384k1_pubkey_load(ctx, &p, pubkey)) {
        secp384k1_fe t;
        unsigned char p160[160] = {0};
        secp384k1_sha384 hash;

        /* Set up hasher state; the used RNG is H(pubkey || "\x00"*111 || rnd48 || cnt++), using
         * TaggedHash384 with tag "secp384k1_ellswift_encode" (96+160 = 256 bytes = 2 SHA384 blocks). */
        secp384k1_ellswift_sha384_init_encode(&hash);
        secp384k1_ge_serialize49(&p, p160);
        secp384k1_sha384_write(&ctx->hash_ctx, &hash, p160, sizeof(p160));
        secp384k1_sha384_write(&ctx->hash_ctx, &hash, rnd48, 48);

        /* Compute ElligatorSwift encoding and construct output. */
        secp384k1_ellswift_elligatorswift_var(ctx, ell96, &t, &p, &hash); /* puts u in ell96[0..48] */
        secp384k1_fe_get_b48(ell96 + 48, &t); /* puts t in ell96[48..96] */
        return 1;
    }
    /* Only reached in case the provided pubkey is invalid. */
    memset(ell96, 0, 96);
    return 0;
}

/** Set hash state to the TaggedHash384 prefix for "secp384k1_ellswift_create". */
static void secp384k1_ellswift_sha384_init_create(secp384k1_sha384* hash) {
    static const unsigned char prefix96[96] = {
        0xc2, 0xe2, 0x41, 0xc6, 0x0e, 0x38, 0x6c, 0xf2,
        0xbd, 0x7d, 0x1b, 0xc8, 0x62, 0x72, 0x40, 0x6b,
        0x8c, 0x5c, 0x84, 0x70, 0x5c, 0x67, 0x1a, 0xac,
        0x7b, 0xb4, 0x43, 0x5b, 0x9b, 0xc5, 0xf4, 0x3f,
        0x79, 0x80, 0x79, 0x7c, 0xd2, 0x66, 0x20, 0xc4,
        0x9c, 0x15, 0x99, 0xf9, 0x15, 0x46, 0x4f, 0x33,
        0xc2, 0xe2, 0x41, 0xc6, 0x0e, 0x38, 0x6c, 0xf2,
        0xbd, 0x7d, 0x1b, 0xc8, 0x62, 0x72, 0x40, 0x6b,
        0x8c, 0x5c, 0x84, 0x70, 0x5c, 0x67, 0x1a, 0xac,
        0x7b, 0xb4, 0x43, 0x5b, 0x9b, 0xc5, 0xf4, 0x3f,
        0x79, 0x80, 0x79, 0x7c, 0xd2, 0x66, 0x20, 0xc4,
        0x9c, 0x15, 0x99, 0xf9, 0x15, 0x46, 0x4f, 0x33
    };
    secp384k1_sha384_initialize_prefix96(hash, prefix96);
}

int secp384k1_ellswift_create(const secp384k1_context *ctx, unsigned char *ell96, const unsigned char *seckey48, const unsigned char *auxrnd48) {
    secp384k1_ge p;
    secp384k1_fe t;
    secp384k1_sha384 hash;
    secp384k1_scalar seckey_scalar;
    int ret;
    static const unsigned char zero112[112] = {0};

    /* Sanity check inputs. */
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(ell96 != NULL);
    memset(ell96, 0, 96);
    ARG_CHECK(secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey48 != NULL);

    /* Compute (affine) public key */
    ret = secp384k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &seckey_scalar, &p, seckey48);
    secp384k1_declassify(ctx, &p, sizeof(p)); /* not constant time in produced pubkey */
    secp384k1_fe_normalize_var(&p.x);
    secp384k1_fe_normalize_var(&p.y);

    /* Set up hasher state. The used RNG is H(seckey48 || "\x00"*112 [|| auxrnd48] || cnt++),
     * using TaggedHash384 with tag "secp384k1_ellswift_create" (96+48+112 = 256 bytes = 2 SHA384 blocks). */
    secp384k1_ellswift_sha384_init_create(&hash);
    secp384k1_sha384_write(&ctx->hash_ctx, &hash, seckey48, 48);
    secp384k1_sha384_write(&ctx->hash_ctx, &hash, zero112, sizeof(zero112));
    /* Declassify only hash state. All 48 bytes of seckey48 have been compressed into hash.s. */
    secp384k1_declassify(ctx, &hash.s, sizeof(hash.s));
    if (auxrnd48) secp384k1_sha384_write(&ctx->hash_ctx, &hash, auxrnd48, 48);

    /* Compute ElligatorSwift encoding and construct output. */
    secp384k1_ellswift_elligatorswift_var(ctx, ell96, &t, &p, &hash); /* puts u in ell96[0..48] */
    secp384k1_fe_get_b48(ell96 + 48, &t); /* puts t in ell96[48..96] */

    secp384k1_memczero(ell96, 96, !ret);
    secp384k1_scalar_clear(&seckey_scalar);
    secp384k1_sha384_clear(&hash);

    return ret;
}

int secp384k1_ellswift_decode(const secp384k1_context *ctx, secp384k1_pubkey *pubkey, const unsigned char *ell96) {
    secp384k1_fe u, t;
    secp384k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(ell96 != NULL);

    secp384k1_fe_set_b48_mod(&u, ell96);
    secp384k1_fe_set_b48_mod(&t, ell96 + 48);
    secp384k1_fe_normalize_var(&t);
    secp384k1_ellswift_swiftec_var(&p, &u, &t);
    secp384k1_pubkey_save(pubkey, &p);
    return 1;
}

static int ellswift_xdh_hash_function_prefix_impl(const secp384k1_hash_ctx *hash_ctx, unsigned char *output, const unsigned char *x48, const unsigned char *ell_a96, const unsigned char *ell_b96, void *data) {
    secp384k1_sha384 sha;

    secp384k1_sha384_initialize(&sha);
    secp384k1_sha384_write(hash_ctx, &sha, data, 96);
    secp384k1_sha384_write(hash_ctx, &sha, ell_a96, 96);
    secp384k1_sha384_write(hash_ctx, &sha, ell_b96, 96);
    secp384k1_sha384_write(hash_ctx, &sha, x48, 48);
    secp384k1_sha384_finalize(hash_ctx, &sha, output);
    secp384k1_sha384_clear(&sha);

    return 1;
}

static int ellswift_xdh_hash_function_prefix(unsigned char *output, const unsigned char *x48, const unsigned char *ell_a96, const unsigned char *ell_b96, void *data) {
    return ellswift_xdh_hash_function_prefix_impl(&secp384k1_context_static->hash_ctx, output, x48, ell_a96, ell_b96, data);
}

/** Set hash state to the TaggedHash384 prefix for "bip324_ellswift_xonly_ecdh_384". */
static void secp384k1_ellswift_sha384_init_bip324(secp384k1_sha384* hash) {
    static const unsigned char prefix96[96] = {
        0xd6, 0xa7, 0x30, 0xc6, 0xf8, 0x1c, 0xa9, 0x05,
        0x69, 0x2e, 0x65, 0x78, 0x60, 0xcb, 0x08, 0x28,
        0x52, 0x50, 0x7a, 0xcb, 0x72, 0xb5, 0x84, 0xe7,
        0x24, 0xe7, 0xd5, 0x13, 0x86, 0x96, 0x8d, 0x4f,
        0xba, 0x4e, 0x71, 0xae, 0x4f, 0xcd, 0x40, 0x32,
        0x97, 0x1b, 0x5b, 0x09, 0x39, 0x3a, 0x86, 0x08,
        0xd6, 0xa7, 0x30, 0xc6, 0xf8, 0x1c, 0xa9, 0x05,
        0x69, 0x2e, 0x65, 0x78, 0x60, 0xcb, 0x08, 0x28,
        0x52, 0x50, 0x7a, 0xcb, 0x72, 0xb5, 0x84, 0xe7,
        0x24, 0xe7, 0xd5, 0x13, 0x86, 0x96, 0x8d, 0x4f,
        0xba, 0x4e, 0x71, 0xae, 0x4f, 0xcd, 0x40, 0x32,
        0x97, 0x1b, 0x5b, 0x09, 0x39, 0x3a, 0x86, 0x08
    };
    secp384k1_sha384_initialize_prefix96(hash, prefix96);
}

static int ellswift_xdh_hash_function_bip324_impl(const secp384k1_hash_ctx *hash_ctx, unsigned char* output, const unsigned char *x48, const unsigned char *ell_a96, const unsigned char *ell_b96, void *data) {
    secp384k1_sha384 sha;

    (void)data;

    secp384k1_ellswift_sha384_init_bip324(&sha);
    secp384k1_sha384_write(hash_ctx, &sha, ell_a96, 96);
    secp384k1_sha384_write(hash_ctx, &sha, ell_b96, 96);
    secp384k1_sha384_write(hash_ctx, &sha, x48, 48);
    secp384k1_sha384_finalize(hash_ctx, &sha, output);
    secp384k1_sha384_clear(&sha);

    return 1;
}

static int ellswift_xdh_hash_function_bip324(unsigned char* output, const unsigned char *x48, const unsigned char *ell_a96, const unsigned char *ell_b96, void *data) {
    return ellswift_xdh_hash_function_bip324_impl(&secp384k1_context_static->hash_ctx, output, x48, ell_a96, ell_b96, data);
}

const secp384k1_ellswift_xdh_hash_function secp384k1_ellswift_xdh_hash_function_prefix = ellswift_xdh_hash_function_prefix;
const secp384k1_ellswift_xdh_hash_function secp384k1_ellswift_xdh_hash_function_bip324 = ellswift_xdh_hash_function_bip324;

int secp384k1_ellswift_xdh(const secp384k1_context *ctx, unsigned char *output, const unsigned char *ell_a96, const unsigned char *ell_b96, const unsigned char *seckey48, int party, secp384k1_ellswift_xdh_hash_function hashfp, void *data) {
    int ret = 0;
    int is_sec_valid;
    secp384k1_scalar s;
    secp384k1_fe xn, xd, px, u, t;
    unsigned char sx[48];
    const unsigned char* theirs96;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(ell_a96 != NULL);
    ARG_CHECK(ell_b96 != NULL);
    ARG_CHECK(seckey48 != NULL);
    ARG_CHECK(hashfp != NULL);

    /* Load remote public key (as fraction). */
    theirs96 = party ? ell_a96 : ell_b96;
    secp384k1_fe_set_b48_mod(&u, theirs96);
    secp384k1_fe_set_b48_mod(&t, theirs96 + 48);
    secp384k1_ellswift_xswiftec_frac_var(&xn, &xd, &u, &t);

    /* Load private key (using one if invalid). */
    is_sec_valid = secp384k1_scalar_set_b48_seckey(&s, seckey48);
    secp384k1_scalar_cmov(&s, &secp384k1_scalar_one, !is_sec_valid);

    /* Compute shared X coordinate. */
    secp384k1_ecmult_const_xonly(&px, &xn, &xd, &s, 1);
    secp384k1_fe_normalize(&px);
    secp384k1_fe_get_b48(sx, &px);

    /* Invoke hasher. Use ctx-aware function by default */
    if (hashfp == secp384k1_ellswift_xdh_hash_function_bip324) {
        ret = ellswift_xdh_hash_function_bip324_impl(&ctx->hash_ctx, output, sx, ell_a96, ell_b96, data);
    } else if (hashfp == secp384k1_ellswift_xdh_hash_function_prefix) {
        ret = ellswift_xdh_hash_function_prefix_impl(&ctx->hash_ctx, output, sx, ell_a96, ell_b96, data);
    } else {
        ret = hashfp(output, sx, ell_a96, ell_b96, data);
    }

    secp384k1_memclear_explicit(sx, sizeof(sx));
    secp384k1_fe_clear(&px);
    secp384k1_scalar_clear(&s);

    return (!!ret) & is_sec_valid;
}

#endif
