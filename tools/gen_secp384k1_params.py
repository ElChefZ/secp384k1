#!/usr/bin/env python3
# Copyright (c) 2026 The libsecp384k1 developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php.

"""Deterministic ("Nothing-Up-My-Sleeve") parameter & constant generator for secp384k1.

Usage:
  python3 tools/gen_secp384k1_params.py             # Verify & print full C/Sage constant summary
  python3 tools/gen_secp384k1_params.py --json      # Emit machine-readable JSON of all constants
  python3 tools/gen_secp384k1_params.py --search    # Re-run full NUMS search from c = 5 upward (~2 min)
"""

import argparse
from fractions import Fraction
import hashlib
import json
from math import gcd, isqrt
import sys

# Small odd primes for fast trial division
SMALL_PRIMES = [
    p for p in range(3, 50000, 2)
    if all(p % d != 0 for d in range(3, isqrt(p) + 1, 2))
]


def is_probable_prime(n: int) -> bool:
    """Deterministic Miller-Rabin for 64-bit, strong multi-base BPSW-grade MR for 384-bit.

    Note: True mathematical primality proofs (ECPP down to 2) are verified
    separately by tools/verify_secp384k1_certs.py.
    """
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    for sp in SMALL_PRIMES[:400]:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def cornacchia_4p(p: int) -> tuple[int, int]:
    """Solve A^2 + 3*B^2 = 4*p (A, B > 0) for prime p == 7 (mod 12)."""
    assert p % 12 == 7
    r = pow(p - 3, (p + 1) // 4, p)
    assert (r * r + 3) % p == 0
    if (r & 1) == 0:
        r = p - r
    a, b = 2 * p, r
    limit = isqrt(4 * p)
    while b > limit:
        a, b = b, a % b
    rem = 4 * p - b * b
    assert rem % 3 == 0
    B = isqrt(rem // 3)
    assert b * b + 3 * B * B == 4 * p
    return b, B


def ec_add(P, Q, p: int):
    """Affine point addition on y^2 = x^3 + b over F_p (a = 0)."""
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def ec_mul(k: int, P, p: int):
    """Double-and-add scalar multiplication on y^2 = x^3 + b over F_p."""
    if k < 0:
        assert P is not None
        P = (P[0], (-P[1]) % p)
        k = -k
    R = None
    Q = P
    while k > 0:
        if k & 1:
            R = ec_add(R, Q, p)
        Q = ec_add(Q, Q, p)
        k >>= 1
    return R


def lift_x_even(x: int, b: int, p: int):
    """Lift x to (x, y) on y^2 = x^3 + b with even y, or return None."""
    rhs = (pow(x, 3, p) + b) % p
    if rhs == 0:
        return (x % p, 0)
    y = pow(rhs, (p + 1) // 4, p)
    if (y * y) % p != rhs:
        return None
    if y & 1:
        y = p - y
    return (x % p, y)


def check_glv_babai_bounds(p: int, n: int) -> dict | None:
    """Compute GLV lattice constants and verify Lemmas 1-5 of src/scalar_impl.h."""
    t = p + 1 - n
    if t <= isqrt(p) + 2:
        return None
    rem = 4 * p - t * t
    if rem <= 0 or rem % 3 != 0:
        return None
    c_tof = isqrt(rem // 3)
    if c_tof * c_tof * 3 != rem:
        return None
    if c_tof >= isqrt(n):
        return None

    A1 = (t - c_tof) // 2 - 1
    B1 = -c_tof
    A2 = (t + c_tof) // 2 - 1
    B2 = (t - c_tof) // 2 - 1  # Note: negated from 1 - (t - c_tof)/2

    assert A1 * B2 - B1 * A2 == n
    assert 0 < B2 < isqrt(n)
    assert 0 < -B1 < isqrt(n)

    G1 = ((B2 << 577) + n) // (2 * n)
    G2 = (((-B1) << 577) + n) // (2 * n)
    if not (0 < G1 < n and 0 < G2 < n):
        return None

    eps1 = (1 << 384) * abs(Fraction(G1, 1 << 576) - Fraction(B2, n))
    eps2 = (1 << 384) * abs(Fraction(G2, 1 << 576) - Fraction(-B1, n))
    err_k1 = A1 * eps1 + A2 * eps2
    err_k2 = (-B1) * eps1 + B2 * eps2
    if not (err_k1 < Fraction(1, 2) and err_k2 < Fraction(1, 2)):
        return None

    k1_bound = (A1 + A2 + 1) // 2
    k2_bound = (-B1 + B2) // 2 + 1
    assert k1_bound < (1 << 192)
    assert k2_bound < (1 << 192)

    return {
        "t": t,
        "c_tof": c_tof,
        "A1": A1,
        "B1": B1,
        "A2": A2,
        "B2": B2,
        "minus_b1": -B1,
        "minus_b2_mod_n": (-B2) % n,
        "G1": G1,
        "G2": G2,
        "k1_bound": k1_bound,
        "k2_bound": k2_bound,
        "special_k": (1 << 575) // G2 if n * G2 > ((-B1) << 576) else (1 << 575) // G2 + 1,
        "err_k1": float(err_k1),
        "err_k2": float(err_k2),
    }


def check_mov_degree(p: int, mod: int, min_deg: int = 10000) -> bool:
    acc = 1
    for _ in range(1, min_deg + 1):
        acc = (acc * p) % mod
        if acc == 1:
            return False
    return True


def valid_traces_for_prime(p: int) -> dict[int, dict]:
    """Return {n: glv_info} for all valid traces on p == 7 (mod 12)."""
    if not is_probable_prime(p):
        return {}
    A, B = cornacchia_4p(p)
    sqrt_p = isqrt(p)
    traces = (A, -A, (A + 3 * B) // 2, -(A + 3 * B) // 2, (A - 3 * B) // 2, -(A - 3 * B) // 2)
    valid = {}
    for t in traces:
        if t <= sqrt_p + 2:
            continue
        n = p + 1 - t
        if n >= (1 << 384) or n % 3 != 1:
            continue
        nt = p + 1 + t
        if nt % 3 != 0:
            continue
        q_tw = nt // 3
        if any(n % sp == 0 or q_tw % sp == 0 for sp in SMALL_PRIMES[:400]):
            continue
        if not (is_probable_prime(n) and is_probable_prime(q_tw)):
            continue
        glv = check_glv_babai_bounds(p, n)
        if glv is None:
            continue
        if not (check_mov_degree(p, n) and check_mov_degree(p, q_tw)):
            continue
        glv["q_twist"] = q_tw
        valid[n] = glv
    return valid


def find_minimal_b_for_valid_orders(p: int, valid_orders: dict[int, dict]) -> tuple[int, int]:
    """Iterate b = 1, 2, 3, ... and return (b, n) for the smallest b whose order is in valid_orders."""
    for b in range(1, 10000):
        for x in range(1, 500):
            pt = lift_x_even(x, b, p)
            if pt is not None:
                for n_cand in valid_orders:
                    if ec_mul(n_cand, pt, p) is None:
                        return b, n_cand
                break
    raise RuntimeError("Failed to match curve order for any b")


def run_nums_search() -> tuple[int, int, int, dict]:
    """Run the full deterministic NUMS search from c = 5 upward."""
    base = 1 << 384
    c_start = (base - 7) % 12 or 12
    for c in range(c_start, 30_000_000, 12):
        p = base - c
        valid = valid_traces_for_prime(p)
        if valid:
            b, n = find_minimal_b_for_valid_orders(p, valid)
            return c, b, n, valid[n]
    raise RuntimeError("No candidate found in range")


# Canonical NUMS solution verified by run_nums_search()
CANONICAL_C = 25454517  # 0x18467b5
CANONICAL_B = 10


def derive_nums_generator(p: int, b: int, n: int) -> tuple[int, int, int]:
    """Derive G = lift_x_even(SHA384('secp384k1 generator:<ctr>')) for minimal ctr >= 0."""
    for ctr in range(1000):
        digest = hashlib.sha384(f"secp384k1 generator:{ctr}".encode("ascii")).digest()
        gx = int.from_bytes(digest, "big")
        if 0 < gx < p:
            pt = lift_x_even(gx, b, p)
            if pt is not None:
                assert ec_mul(n, pt, p) is None
                return ctr, pt[0], pt[1]
    raise RuntimeError("Generator search failed")


def derive_endomorphism(p: int, n: int, G: tuple[int, int], glv: dict) -> tuple[int, int]:
    """Derive canonical (beta, lambda) matching positive c_tof GLV basis."""
    for g_n in range(2, 100):
        l1 = pow(g_n, (n - 1) // 3, n)
        if l1 != 1:
            break
    l2 = (l1 * l1) % n
    lam = l1 if (glv["A1"] + l1 * glv["B1"]) % n == 0 else l2
    assert (glv["A1"] + lam * glv["B1"]) % n == 0
    assert (glv["A2"] + lam * glv["B2"]) % n == 0
    assert (lam * lam + lam + 1) % n == 0

    for g_p in range(2, 100):
        b1 = pow(g_p, (p - 1) // 3, p)
        if b1 != 1:
            break
    b2 = (b1 * b1) % p
    beta = b1 if ec_mul(lam, G, p) == ((b1 * G[0]) % p, G[1]) else b2
    assert (beta * beta + beta + 1) % p == 0
    assert ec_mul(lam, G, p) == ((beta * G[0]) % p, G[1])

    # Verify GLV split round-trip on edge-case scalars
    G1, G2 = glv["G1"], glv["G2"]
    mb1, mb2 = glv["minus_b1"], glv["minus_b2_mod_n"]

    def rnddiv2(v: int) -> int:
        return (v + 1) >> 1 if (v & 1) else (v >> 1)

    def split_lambda(k: int) -> tuple[int, int]:
        c1 = rnddiv2((k * G1) >> 575)
        c2 = rnddiv2((k * G2) >> 575)
        r2 = (c1 * mb1 + c2 * mb2) % n
        r1 = (k + r2 * (n - lam)) % n
        return r1, r2

    for k_test in (0, 1, 2, n - 1, n // 2, glv["special_k"], glv["special_k"] - 1):
        k_mod = k_test % n
        r1, r2 = split_lambda(k_mod)
        assert (r1 + lam * r2) % n == k_mod
        abs_r1 = r1 if r1 < (1 << 192) else n - r1
        abs_r2 = r2 if r2 < (1 << 192) else n - r2
        assert abs_r1 < glv["k1_bound"] < (1 << 192)
        assert abs_r2 < glv["k2_bound"] < (1 << 192)

    assert split_lambda(glv["special_k"]) != split_lambda(glv["special_k"] + n)
    return beta, lam


def derive_exhaustive_subgroups(p: int, n_real: int, beta: int, max_order: int = 1000) -> dict:
    """Replicate sage/gen_exhaustive_groups.sage over F_p in pure Python."""
    A, B = cornacchia_4p(p)
    all_orders = [
        p + 1 - A,
        p + 1 + A,
        p + 1 - (A + 3 * B) // 2,
        p + 1 + (A + 3 * B) // 2,
        p + 1 - (A - 3 * B) // 2,
        p + 1 + (A - 3 * B) // 2,
    ]
    orders_done = set()
    solutions = {}  # f -> list of (b_val, hx, hy, gx, gy, lam_f)

    for b_val in range(1, 200):
        if len(orders_done) == 6:
            break
        # Determine which of the 6 orders E_b: y^2 = x^3 + b_val has
        sample_pts = []
        for x in range(1, 400):
            pt = lift_x_even(x, b_val, p)
            if pt is not None:
                sample_pts.append(pt)
                if len(sample_pts) >= 6:
                    break
        matched_ord = None
        for cand_ord in all_orders:
            if all(ec_mul(cand_ord, pt, p) is None for pt in sample_pts):
                matched_ord = cand_ord
                break
        assert matched_ord is not None
        if matched_ord in orders_done:
            continue
        orders_done.add(matched_ord)
        if matched_ord == n_real:
            continue

        # Find prime divisors 4 <= f <= max_order of matched_ord
        rem = matched_ord
        prime_factors = []
        for f in range(4, max_order + 1):
            if rem % f == 0 and is_probable_prime(f):
                cnt = 0
                while rem % f == 0:
                    rem //= f
                    cnt += 1
                prime_factors.append((f, cnt))

        for f, mult in prime_factors:
            if f % 3 != 1:
                continue  # Must admit cube root of unity mod f for GLV
            assert mult == 1, f"Non-cyclic f={f} subgroup requires 2-gen search"
            cbrts = sorted(c for c in range(2, f) if pow(c, 3, f) == 1)
            cofactor = matched_ord // f
            # Find a generator of the unique cyclic subgroup of order f
            sub_gen = None
            for x in range(1, 1000):
                pt = lift_x_even(x, b_val, p)
                if pt is not None:
                    g_cand = ec_mul(cofactor, pt, p)
                    if g_cand is not None:
                        assert ec_mul(f, g_cand, p) is None
                        sub_gen = g_cand
                        break
            assert sub_gen is not None
            # Enumerate all f - 1 non-zero points in the subgroup (as HALF_G)
            cur = None
            for j in range(1, f):
                cur = ec_add(cur, sub_gen, p)
                lam_f = None
                target_endo = ((beta * cur[0]) % p, cur[1])
                for l_cand in cbrts:
                    if ec_mul(l_cand, cur, p) == target_endo:
                        lam_f = l_cand
                        break
                if lam_f is not None:
                    full_g = ec_add(cur, cur, p)
                    solutions.setdefault(f, []).append(
                        (b_val, cur[0], cur[1], full_g[0], full_g[1], lam_f)
                    )

    chosen = {}
    for f in sorted(solutions.keys()):
        b_val, hx, hy, gx, gy, lam_f = min(solutions[f])
        chosen[f] = {
            "b": b_val,
            "half_g": (hx, hy),
            "g": (gx, gy),
            "lambda": lam_f,
        }
    return chosen


TAGGED_HASH_TAGS = [
    # schnorrsig
    "BIP0340-384/nonce",
    "BIP0340-384/aux",
    "BIP0340-384/challenge",
    # musig
    "KeyAgg-384 list",
    "KeyAgg-384 coefficient",
    "MuSig-384/aux",
    "MuSig-384/nonce",
    "MuSig-384/noncecoef",
    # ellswift
    "secp384k1_ellswift_encode",
    "secp384k1_ellswift_create",
    "bip324_ellswift_xonly_ecdh_384",
    # silentpayments
    "BIP0352-384/Inputs",
    "BIP0352-384/SharedSecret",
    "BIP0352-384/Label",
]


def u384_to_u32_be12(val: int) -> list[int]:
    """Return 12 big-endian uint32 words [d11, d10, ..., d0] for FE_CONST / SCALAR_CONST."""
    assert 0 <= val < (1 << 384)
    return [(val >> (32 * (11 - i))) & 0xFFFFFFFF for i in range(12)]


def to_signed_limbs(val: int, bits: int, count: int) -> list[int]:
    """Pack non-negative integer into `count` limbs of `bits` bits each."""
    mask = (1 << bits) - 1
    return [(val >> (bits * i)) & mask for i in range(count)]


def build_all_constants(verify_search: bool = False) -> dict:
    if verify_search:
        c, b, n_found, glv = run_nums_search()
        assert (c, b) == (CANONICAL_C, CANONICAL_B)
        p = (1 << 384) - c
        n = n_found
    else:
        c = CANONICAL_C
        b = CANONICAL_B
        p = (1 << 384) - c
        valid = valid_traces_for_prime(p)
        b_chk, n = find_minimal_b_for_valid_orders(p, valid)
        assert b_chk == b
        glv = valid[n]

    ctr, gx, gy = derive_nums_generator(p, b, n)
    beta, lam = derive_endomorphism(p, n, (gx, gy), glv)
    exhaustive = derive_exhaustive_subgroups(p, n, beta)

    # ElligatorSwift constants: c0 = (-3)^((p+1)/4) mod p (canonical QR root)
    c0 = pow(p - 3, (p + 1) // 4, p)
    assert (c0 * c0 + 3) % p == 0
    assert pow(c0, (p - 1) // 2, p) == 1
    inv2 = (p + 1) // 2
    ellswift_c1 = ((c0 - 1) * inv2) % p
    ellswift_c2 = ((-c0 - 1) * inv2) % p
    ellswift_c3 = (-ellswift_c1) % p
    ellswift_c4 = (-ellswift_c2) % p
    assert ellswift_c1 == beta

    # ecmult_const_K = (2^l - 2^193 - 1) * (1 + lambda) mod n
    ecmult_const_K = {}
    for l_bits in (193, 194, 195, 196, 198):
        ecmult_const_K[l_bits] = (((1 << l_bits) - (1 << 193) - 1) * (1 + lam)) % n

    # TaggedHash384 96-byte prefixes & BIP0340-384 ZERO_MASK
    tag_prefixes = {}
    for tag in TAGGED_HASH_TAGS:
        th = hashlib.sha384(tag.encode("ascii")).digest()
        tag_prefixes[tag] = (th + th).hex()
    aux_th = hashlib.sha384(b"BIP0340-384/aux").digest()
    zero_mask = hashlib.sha384(aux_th + aux_th + b"\x00" * 48).digest()

    return {
        "c": c,
        "b": b,
        "p": f"0x{p:096x}",
        "p_u32_be12": [f"0x{w:08x}" for w in u384_to_u32_be12(p)],
        "n": f"0x{n:096x}",
        "n_u32_be12": [f"0x{w:08x}" for w in u384_to_u32_be12(n)],
        "n_u64_le6": [f"0x{(n >> (64 * i)) & ((1 << 64) - 1):016x}" for i in range(6)],
        "two384_minus_n": f"0x{(1 << 384) - n:050x}",
        "n_c_u64_le4": [
            f"0x{(((1 << 384) - n) >> (64 * i)) & ((1 << 64) - 1):016x}" for i in range(4)
        ],
        "n_half_u64_le6": [
            f"0x{((n >> 1) >> (64 * i)) & ((1 << 64) - 1):016x}" for i in range(6)
        ],
        "p_minus_n": f"0x{p - n:096x}",
        "q_twist": f"0x{glv['q_twist']:096x}",
        "generator_ctr": ctr,
        "Gx": f"0x{gx:096x}",
        "Gy": f"0x{gy:096x}",
        "beta": f"0x{beta:096x}",
        "lambda": f"0x{lam:096x}",
        "glv": {
            "minus_b1": f"0x{glv['minus_b1']:096x}",
            "minus_b2_mod_n": f"0x{glv['minus_b2_mod_n']:096x}",
            "g1": f"0x{glv['G1']:096x}",
            "g2": f"0x{glv['G2']:096x}",
            "k1_bound": f"0x{glv['k1_bound']:096x}",
            "k2_bound": f"0x{glv['k2_bound']:096x}",
            "special_k": f"0x{glv['special_k']:096x}",
            "err_k1": glv["err_k1"],
            "err_k2": glv["err_k2"],
        },
        "modinv": {
            "fe_signed62": [f"0x{v:016x}" for v in to_signed_limbs(p, 62, 7)],
            "fe_inv62": f"0x{pow(p, -1, 1 << 62):016x}",
            "fe_signed30": [f"0x{v:08x}" for v in to_signed_limbs(p, 30, 13)],
            "fe_inv30": f"0x{pow(p, -1, 1 << 30):08x}",
            "scalar_signed62": [f"0x{v:016x}" for v in to_signed_limbs(n, 62, 7)],
            "scalar_inv62": f"0x{pow(n, -1, 1 << 62):016x}",
            "scalar_signed30": [f"0x{v:08x}" for v in to_signed_limbs(n, 30, 13)],
            "scalar_inv30": f"0x{pow(n, -1, 1 << 30):08x}",
        },
        "ecmult_const_K": {str(k): f"0x{v:096x}" for k, v in ecmult_const_K.items()},
        "ellswift": {
            "c0": f"0x{c0:096x}",
            "c1": f"0x{ellswift_c1:096x}",
            "c2": f"0x{ellswift_c2:096x}",
            "c3": f"0x{ellswift_c3:096x}",
            "c4": f"0x{ellswift_c4:096x}",
        },
        "exhaustive_subgroups": {
            str(f): {
                "b": info["b"],
                "lambda": info["lambda"],
                "gx": f"0x{info['g'][0]:096x}",
                "gy": f"0x{info['g'][1]:096x}",
            }
            for f, info in exhaustive.items()
        },
        "tagged_hash384_prefixes96": tag_prefixes,
        "bip340_384_zero_mask48": zero_mask.hex(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--search", action="store_true", help="Run full NUMS search from c=5")
    args = parser.parse_args()

    data = build_all_constants(verify_search=args.search)
    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    print("=== secp384k1 Canonical Domain Parameters & Derived Constants ===")
    print(f"p        = {data['p']} (2^384 - {data['c']})")
    print(f"b        = {data['b']} (y^2 = x^3 + {data['b']})")
    print(f"n        = {data['n']}")
    print(f"2^384-n  = {data['two384_minus_n']}")
    print(f"q_twist  = {data['q_twist']} (n_twist = 3 * q_twist)")
    print(f"G (ctr={data['generator_ctr']}):")
    print(f"  Gx     = {data['Gx']}")
    print(f"  Gy     = {data['Gy']}")
    print(f"beta     = {data['beta']}")
    print(f"lambda   = {data['lambda']}")
    print(f"GLV Babai errors: err_k1={data['glv']['err_k1']:.6f} (< 0.5), err_k2={data['glv']['err_k2']:.6f} (< 0.5)")
    print(f"Exhaustive subgroup orders (< 1000): {list(data['exhaustive_subgroups'].keys())}")
    for order_str, info in data["exhaustive_subgroups"].items():
        print(f"  order {order_str:>3s}: B={info['b']}, lambda={info['lambda']}")
    print("All algebraic, GLV, MOV (>10,000), and ElligatorSwift invariants verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
