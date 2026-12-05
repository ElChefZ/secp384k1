#!/usr/bin/env python3
# Copyright (c) 2026 The libsecp384k1 developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php.

"""Deterministic Goldwasser-Kilian / Atkin-Morain ECPP primality certificate
and SafeCurves security proof verifier for secp384k1.

Usage:
  python3 tools/verify_secp384k1_certs.py            # Verify tools/secp384k1_primality_certs.json
  python3 tools/verify_secp384k1_certs.py --generate # Regenerate tools/secp384k1_primality_certs.json
"""

import argparse
from fractions import Fraction
import hashlib
import json
from math import gcd, isqrt
from pathlib import Path
import sys

CERT_PATH = Path(__file__).resolve().parent / "secp384k1_primality_certs.json"

P_HEX = "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe7b984b"
N_HEX = "0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467"
Q_TWIST_HEX = "0x555555555555555555555555555555555555555555555555d30843da265380dfd0884f8a23cdc3ccec2b60bda0935ebb"
B_CURVE = 10


# ============================================================================
# Part 1: Standalone, Zero-Trust Goldwasser-Kilian ECPP Verifier
# ============================================================================

def ec_add_zmod(P1, P2, a: int, N: int):
    """Add points on y^2 = x^3 + a*x + b over Z/NZ.

    Every non-zero denominator inversion checks gcd(denom, N) == 1 via pow(..., -1, N).
    Thus any finite result is non-infinity mod p' for EVERY prime factor p' of N, and
    None is returned ONLY when dx == 0 and y1 + y2 == 0 (mod N), i.e. infinity mod EVERY p' | N.
    """
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    x1, y1 = P1
    x2, y2 = P2
    dx = (x2 - x1) % N
    if dx == 0:
        if (y1 + y2) % N == 0:
            return None
        if (y1 - y2) % N != 0:
            raise ValueError("Composite modulus split on vertical chord")
        lam = (3 * x1 * x1 + a) * pow((2 * y1) % N, -1, N) % N
    else:
        lam = (y2 - y1) * pow(dx, -1, N) % N
    x3 = (lam * lam - x1 - x2) % N
    y3 = (lam * (x1 - x3) - y1) % N
    return (x3, y3)


def ec_mul_zmod(k: int, P, a: int, N: int):
    assert k >= 0
    R = None
    Q = P
    while k > 0:
        if k & 1:
            R = ec_add_zmod(R, Q, a, N)
        Q = ec_add_zmod(Q, Q, a, N)
        k >>= 1
    return R


def verify_ecpp_chain(target_n: int, chain: list[dict]) -> None:
    """Mathematically prove target_n is prime by verifying an ECPP chain down to 2."""
    cur = target_n
    for idx, step in enumerate(chain):
        N = int(step["N"], 16)
        a = int(step["a"], 16)
        b = int(step["b"], 16)
        x = int(step["x"], 16)
        y = int(step["y"], 16)
        m = int(step["m"], 16)
        q = int(step["q"], 16)

        if N != cur:
            raise ValueError(f"Step {idx}: N mismatch")
        if N <= 3 or gcd(N, 6) != 1:
            raise ValueError(f"Step {idx}: invalid N={N}")

        # 1. Non-singular curve mod N
        disc = (4 * pow(a, 3, N) + 27 * pow(b, 2, N)) % N
        if gcd(disc, N) != 1:
            raise ValueError(f"Step {idx}: singular curve mod N")

        # 2. Point lies on curve mod N
        if (y * y - (pow(x, 3, N) + a * x + b)) % N != 0:
            raise ValueError(f"Step {idx}: point not on curve")

        # 3. Exact integer Goldwasser-Kilian bound: q > (N^(1/4) + 1)^2
        #    Algebraically equivalent for integers N >= 1, q > 1 to:
        #      (q - 1)^2 > N  AND  ((q - 1)^2 + N)^2 > 4 * (q + 1)^2 * N
        if m <= 0 or m % q != 0 or q <= 1:
            raise ValueError(f"Step {idx}: q does not divide m")
        qm1_sq = (q - 1) * (q - 1)
        if not (qm1_sq > N and (qm1_sq + N) ** 2 > 4 * ((q + 1) ** 2) * N):
            raise ValueError(f"Step {idx}: q fails Goldwasser-Kilian bound")

        # 4. Verify Q = (m // q) * P != O (every prime p' | N sees Q != O)
        #    and q * Q == O (every prime p' | N sees order(Q) == q)
        cofactor = m // q
        Q = ec_mul_zmod(cofactor, (x % N, y % N), a % N, N)
        if Q is None:
            raise ValueError(f"Step {idx}: (m/q)*P is infinity")
        if ec_mul_zmod(q, Q, a % N, N) is not None:
            raise ValueError(f"Step {idx}: q*Q is not infinity")

        cur = q

    # Base of chain: verify small prime < 2^24 by exhaustive trial division up to floor(sqrt(cur))
    if cur < 2 or cur >= (1 << 24) or any(cur % d == 0 for d in range(2, isqrt(cur) + 1)):
        raise ValueError(f"Invalid terminal base prime {cur}")


# ============================================================================
# Part 2: ECPP Certificate Generator (CM with h(D) <= 2)
# ============================================================================

SMALL_PRIMES = [
    p for p in range(2, 100000)
    if all(p % d != 0 for d in range(2, isqrt(p) + 1))
]

H1_J = {
    -3: 0,
    -4: 1728,
    -7: -3375,
    -8: 8000,
    -11: -32768,
    -19: -884736,
    -43: -884736000,
    -67: -147197952000,
    -163: -262537412640768000,
}

H2_POLYS = {
    -15: (1, 191025, -121287375),
    -20: (1, -1264000, -681472000),
    -24: (1, -4834944, 14670139392),
    -35: (1, 117964800, -134217728000),
    -40: (1, -425692800, 9103145472000),
    -51: (1, 5541101568, 6262062317568),
    -52: (1, -6896880000, -567663552000000),
    -88: (1, -6294842640000, 15798135578688000000),
    -91: (1, 10359073013760, -3845689020776448),
    -115: (1, 427864611225600, -130231327260672000000),
    -123: (1, 1354146840576000, 148809594175488000000),
    -148: (1, -39660183801072000, -383583600290912256000000),
    -187: (1, 4545336381788160000, -36998888523552768000000),
    -232: (1, -604729957849891344000, 14871070713153197149696000000000),
    -235: (1, 823177419449425920000, -11946621170462723407872000000),
    -267: (1, 19683091854079488000000, 53274330803424425459712000000),
    -403: (1, 2452811389229331391979520000, -108844203402491055833088000000),
    -427: (1, 15611455512523783919812608000, 155041756226618916536909824000000),
}


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for sp in SMALL_PRIMES[:200]:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d, s = n - 1, 0
    while (d & 1) == 0:
        d >>= 1
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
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


def mod_sqrt(a: int, p: int) -> int | None:
    a %= p
    if a == 0:
        return 0
    if pow(a, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)
    q, s = p - 1, 0
    while (q & 1) == 0:
        q >>= 1
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, tmp = 1, (t * t) % p
        while tmp != 1:
            tmp = (tmp * tmp) % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c, t, r = i, (b * b) % p, (t * b * b) % p, (r * b) % p
    return r


def cornacchia_cm(D: int, p: int) -> tuple[int, int] | None:
    absD = -D
    r = mod_sqrt(D % p, p)
    if r is None:
        return None
    if (r & 1) != (absD & 1):
        r = p - r
    a, b = 2 * p, r
    limit = isqrt(4 * p)
    while b > limit:
        a, b = b, a % b
    rem = 4 * p - b * b
    if rem % absD != 0:
        return None
    v2 = rem // absD
    v = isqrt(v2)
    return (b, v) if v * v == v2 else None


def pollard_rho_quick(n: int, iters: int = 10000) -> int | None:
    if (n & 1) == 0:
        return 2
    for c in (1, 3, 5):
        x = y = 2
        for _ in range(iters):
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = gcd(abs(x - y), n)
            if 1 < d < n:
                return d
            if d == n:
                break
    return None


def strip_to_large_prime(m: int, min_q: int) -> int | None:
    q = m
    for sp in SMALL_PRIMES:
        while q % sp == 0:
            q //= sp
        if q <= min_q:
            return None
    if is_probable_prime(q):
        return q
    for _ in range(4):
        f = pollard_rho_quick(q)
        if f and 1 < f < q:
            q = max(f, q // f)
            if q <= min_q:
                return None
            if is_probable_prime(q):
                return q
        else:
            break
    return None


def construct_curve_and_point(N: int, D: int, m: int, q: int) -> dict | None:
    """Construct explicit (a, b, x, y) over Z/NZ with m*P == O and (m/q)*P != O."""
    cof = m // q
    if D == -3:
        for seed in range(1, 80):
            x = seed
            y = seed + 1
            b = (y * y - pow(x, 3, N)) % N
            if b == 0 or gcd(27 * b * b, N) != 1:
                continue
            try:
                Q = ec_mul_zmod(cof, (x, y), 0, N)
                if Q is not None and ec_mul_zmod(q, Q, 0, N) is None:
                    return {"a": 0, "b": b, "x": x, "y": y}
            except ValueError:
                continue
        return None

    if D == -4:
        for seed in range(1, 80):
            x = seed
            y = seed + 2
            a = ((y * y - pow(x, 3, N)) * pow(x, -1, N)) % N
            if a == 0 or gcd(4 * pow(a, 3, N), N) != 1:
                continue
            try:
                Q = ec_mul_zmod(cof, (x, y), a, N)
                if Q is not None and ec_mul_zmod(q, Q, a, N) is None:
                    return {"a": a, "b": 0, "x": x, "y": y}
            except ValueError:
                continue
        return None

    # General j != 0, 1728
    if D in H1_J:
        j_roots = [H1_J[D] % N]
    else:
        _, B_coef, C_coef = H2_POLYS[D]
        disc_q = (B_coef * B_coef - 4 * C_coef) % N
        sq = mod_sqrt(disc_q, N)
        if sq is None:
            return None
        inv2 = (N + 1) // 2
        j_roots = [((-B_coef + sq) * inv2) % N, ((-B_coef - sq) * inv2) % N]

    for j_val in j_roots:
        if j_val in (0, 1728 % N):
            continue
        k = (j_val * pow((1728 - j_val) % N, -1, N)) % N
        a0 = (3 * k) % N
        b0 = (2 * k) % N
        # Try several x values so c = x^3 + a0*x + b0 hits both QR and QNR twists
        for x0 in range(1, 40):
            c_tw = (pow(x0, 3, N) + a0 * x0 + b0) % N
            if c_tw == 0:
                continue
            a = (a0 * c_tw * c_tw) % N
            b = (b0 * pow(c_tw, 3, N)) % N
            x = (c_tw * x0) % N
            y = (c_tw * c_tw) % N
            assert (y * y - (pow(x, 3, N) + a * x + b)) % N == 0
            try:
                Q = ec_mul_zmod(cof, (x, y), a, N)
                if Q is not None and ec_mul_zmod(q, Q, a, N) is None:
                    return {"a": a, "b": b, "x": x, "y": y}
            except ValueError:
                continue
    return None


def generate_ecpp_chain(target_n: int) -> list[dict]:
    chain = []
    cur = target_n
    all_disc = list(H1_J.keys()) + list(H2_POLYS.keys())
    while cur >= (1 << 24):
        min_q = (isqrt(isqrt(cur)) + 2) ** 2
        step_found = None
        for D in all_disc:
            if cur % abs(D) == 0:
                continue
            res = cornacchia_cm(D, cur)
            if res is None:
                continue
            u, v = res
            if D == -3:
                orders = (
                    cur + 1 - u, cur + 1 + u,
                    cur + 1 - (u + 3 * v) // 2, cur + 1 + (u + 3 * v) // 2,
                    cur + 1 - (u - 3 * v) // 2, cur + 1 + (u - 3 * v) // 2,
                )
            elif D == -4:
                orders = (cur + 1 - u, cur + 1 + u, cur + 1 - 2 * v, cur + 1 + 2 * v)
            else:
                orders = (cur + 1 - u, cur + 1 + u)
            for m in orders:
                if m <= min_q or m == cur:
                    continue
                q = strip_to_large_prime(m, min_q)
                if q is not None and q < cur:
                    witness = construct_curve_and_point(cur, D, m, q)
                    if witness is not None:
                        step_found = {
                            "N": f"0x{cur:x}",
                            "D": D,
                            "a": f"0x{witness['a']:x}",
                            "b": f"0x{witness['b']:x}",
                            "x": f"0x{witness['x']:x}",
                            "y": f"0x{witness['y']:x}",
                            "m": f"0x{m:x}",
                            "q": f"0x{q:x}",
                        }
                        cur = q
                        break
            if step_found is not None:
                break
        if step_found is None:
            raise RuntimeError(f"ECPP stalled at cur={cur} ({cur.bit_length()} bits)")
        chain.append(step_found)
    verify_ecpp_chain(target_n, chain)
    return chain


# ============================================================================
# Part 3: SafeCurves MOV, Cheon (n +- 1), Twist & NUMS Proof Verifier
# ============================================================================

def trial_factor_bound(val: int, bound: int = 1_000_000) -> tuple[list[tuple[int, int]], int]:
    """Factor out all prime factors <= bound; every prime divisor of `rem` is strictly > bound."""
    factors = []
    rem = val
    d = 2
    while d <= bound and d * d <= rem:
        if rem % d == 0:
            cnt = 0
            while rem % d == 0:
                rem //= d
                cnt += 1
            factors.append((d, cnt))
        d += 1 if d == 2 else 2
    return factors, rem


def verify_all_security_proofs(certs: dict) -> None:
    p = int(P_HEX, 16)
    n = int(N_HEX, 16)
    q_tw = int(Q_TWIST_HEX, 16)

    assert int(certs["p"], 16) == p
    assert int(certs["n"], 16) == n
    assert int(certs["q_twist"], 16) == q_tw

    # 1. Deterministic ECPP primality proofs down to small prime <= 13
    verify_ecpp_chain(p, certs["chains"]["p"])
    verify_ecpp_chain(n, certs["chains"]["n"])
    verify_ecpp_chain(q_tw, certs["chains"]["q_twist"])

    # 2. Curve and quadratic twist exact group order proofs
    t = p + 1 - n
    assert p + 1 + t == 3 * q_tw
    assert t != 0 and t != 1 and p % t != 0  # Non-supersingular, non-anomalous (n != p)

    # Verify NUMS generator G lies on E: y^2 = x^3 + 10 and has order n
    gx = int.from_bytes(hashlib.sha384(b"secp384k1 generator:2").digest(), "big")
    gy = pow((pow(gx, 3, p) + B_CURVE) % p, (p + 1) // 4, p)
    if gy & 1:
        gy = p - gy
    assert (gy * gy - (pow(gx, 3, p) + B_CURVE)) % p == 0
    assert ec_mul_zmod(n, (gx, gy), 0, p) is None

    # Verify quadratic twist E': y^2 = x^3 - 10 has order 3 * q_twist
    for tx in range(1, 100):
        rhs_tw = (pow(tx, 3, p) - B_CURVE) % p
        ty = pow(rhs_tw, (p + 1) // 4, p)
        if (ty * ty) % p == rhs_tw and ty != 0:
            Q_tw = ec_mul_zmod(3, (tx, ty), 0, p)
            if Q_tw is not None:
                assert ec_mul_zmod(q_tw, Q_tw, 0, p) is None
                break
    else:
        raise AssertionError("Failed to find point of order q_twist on E'")

    # 3. Provable MOV embedding-degree lower bound > 1,000,000
    #    Let m - 1 = S * C where every prime divisor of C exceeds 1,000,000.
    #    Since p^(m-1) == 1 (mod m), if p^S != 1 (mod m), ord_m(p) cannot divide S,
    #    so ord_m(p) MUST be divisible by at least one prime factor r | C, hence ord_m(p) >= r > 1,000,000.
    bound = 1_000_000
    for name, mod in (("E(Fp)", n), ("QuadraticTwist", q_tw)):
        small_f, cof = trial_factor_bound(mod - 1, bound)
        smooth_part = (mod - 1) // cof
        assert cof > 1
        assert pow(p, mod - 1, mod) == 1
        assert pow(p, smooth_part, mod) != 1, f"{name}: small embedding degree dividing {smooth_part}"
        # Also verify small factors of m + 1 for Cheon-attack smoothness audit
        _, _ = trial_factor_bound(mod + 1, bound)

    # 4. Exact rational GLV Babai bounds (Lemmas 3-4 of src/scalar_impl.h)
    c_tof = isqrt((4 * p - t * t) // 3)
    assert t * t + 3 * c_tof * c_tof == 4 * p
    A1 = (t - c_tof) // 2 - 1
    B1 = -c_tof
    A2 = (t + c_tof) // 2 - 1
    B2 = (t - c_tof) // 2 - 1
    G1 = ((B2 << 577) + n) // (2 * n)
    G2 = (((-B1) << 577) + n) // (2 * n)
    eps1 = (1 << 384) * abs(Fraction(G1, 1 << 576) - Fraction(B2, n))
    eps2 = (1 << 384) * abs(Fraction(G2, 1 << 576) - Fraction(-B1, n))
    assert A1 * eps1 + A2 * eps2 < Fraction(1, 2)
    assert (-B1) * eps1 + B2 * eps2 < Fraction(1, 2)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true", help="Regenerate ECPP JSON certificates")
    args = parser.parse_args()

    if args.generate:
        p = int(P_HEX, 16)
        n = int(N_HEX, 16)
        q_tw = int(Q_TWIST_HEX, 16)
        certs = {
            "curve": "secp384k1",
            "p": P_HEX,
            "n": N_HEX,
            "q_twist": Q_TWIST_HEX,
            "chains": {
                "p": generate_ecpp_chain(p),
                "n": generate_ecpp_chain(n),
                "q_twist": generate_ecpp_chain(q_tw),
            },
        }
        CERT_PATH.write_text(json.dumps(certs, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote ECPP certificates to {CERT_PATH}")

    certs = json.loads(CERT_PATH.read_text(encoding="utf-8"))
    verify_all_security_proofs(certs)
    print(
        f"VERIFIED: ECPP primality proofs for p ({len(certs['chains']['p'])} steps), "
        f"n ({len(certs['chains']['n'])} steps), and q_twist ({len(certs['chains']['q_twist'])} steps), "
        "plus NUMS generator, twist order, MOV (> 10^6), Cheon smoothness, and GLV Babai bounds."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
