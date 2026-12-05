#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php.
"""Deterministically generate Wycheproof-style ECDH edge-case test vectors for secp384k1."""

import hashlib

from wycheproof_utils import to_c_array

P = (1 << 384) - 25454517
N = 0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467
B = 10
Gx = 0xa7b1e206f9d3d7f8a4f19de3de57a6692a6877201701c7af742de371bcbba9c4e77634f3ff4ad0c4a2ba9c395c21b3b7
Gy = 0xb0e851823f76687991bef698cf98c23c01a852af26ff38e5fb3bf83731a9ae40599818792cf1a1952592789ca35e1abc
G = (Gx, Gy)


def is_square(a: int) -> bool:
    a %= P
    return a == 0 or pow(a, (P - 1) // 2, P) == 1


def fp_sqrt(a: int):
    a %= P
    if not is_square(a):
        return None
    return pow(a, (P + 1) // 4, P)


def pt_add(P1, P2):
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    x1, y1 = P1
    x2, y2 = P2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def pt_mul(k: int, Pt):
    k %= N
    R = None
    Q = Pt
    while k > 0:
        if k & 1:
            R = pt_add(R, Q)
        Q = pt_add(Q, Q)
        k >>= 1
    return R


def enc_compressed(Pt) -> bytes:
    return bytes([0x03 if (Pt[1] & 1) else 0x02]) + Pt[0].to_bytes(48, "big")


def enc_uncompressed(Pt) -> bytes:
    return b"\x04" + Pt[0].to_bytes(48, "big") + Pt[1].to_bytes(48, "big")


def enc_hybrid(Pt) -> bytes:
    return bytes([0x07 if (Pt[1] & 1) else 0x06]) + Pt[0].to_bytes(48, "big") + Pt[1].to_bytes(48, "big")


def point_at_x(x_start: int):
    x = x_start
    while True:
        y = fp_sqrt(pow(x, 3, P) + B)
        if y is not None:
            return (x, y)
        x += 1


def twist_x(x_start: int) -> int:
    x = x_start
    while True:
        rhs = (pow(x, 3, P) + B) % P
        if rhs != 0 and not is_square(rhs):
            return x
        x += 1


def build_vectors():
    vectors = []

    def add(pk_bytes: bytes, sk_int: int, valid: int, comment: str):
        sk_bytes = sk_int.to_bytes(48, "big")
        if valid:
            # Verify point is genuinely on E(F_p)
            if len(pk_bytes) == 49:
                x = int.from_bytes(pk_bytes[1:], "big")
                y = fp_sqrt(pow(x, 3, P) + B)
                assert y is not None
                if (y & 1) != (pk_bytes[0] & 1):
                    y = P - y
                Pt = (x, y)
            else:
                assert len(pk_bytes) == 97
                Pt = (int.from_bytes(pk_bytes[1:49], "big"), int.from_bytes(pk_bytes[49:], "big"))
                assert (Pt[1] * Pt[1] - pow(Pt[0], 3, P) - B) % P == 0
            S = pt_mul(sk_int, Pt)
            assert S is not None
            shared = S[0].to_bytes(48, "big")
        else:
            shared = b""
        vectors.append((pk_bytes, sk_bytes, shared, valid, comment))

    sk_rand1 = int.from_bytes(hashlib.sha384(b"secp384k1-wycheproof-ecdh-1").digest(), "big") % (N - 1) + 1
    sk_rand2 = int.from_bytes(hashlib.sha384(b"secp384k1-wycheproof-ecdh-2").digest(), "big") % (N - 1) + 1
    P_rand = pt_mul(sk_rand2, G)
    P_even = P_rand if (P_rand[1] & 1) == 0 else (P_rand[0], P - P_rand[1])
    P_odd = (P_even[0], P - P_even[1])
    P_small_x = point_at_x(1)
    P_large_x = point_at_x(N + 1)

    # 1. Valid vectors across encodings & boundary scalars
    add(enc_uncompressed(G), 1, 1, "valid uncompressed generator G with sk = 1")
    add(enc_compressed(G), 1, 1, "valid compressed generator G with sk = 1")
    add(enc_uncompressed(G), 2, 1, "valid uncompressed generator G with sk = 2")
    add(enc_uncompressed(G), N - 1, 1, "valid uncompressed generator G with sk = n - 1 (yields -G, same x)")
    add(enc_compressed(P_even), sk_rand1, 1, "valid compressed even-Y public key (0x02)")
    add(enc_compressed(P_odd), sk_rand1, 1, "valid compressed odd-Y public key (0x03)")
    add(enc_uncompressed(P_even), sk_rand1, 1, "valid uncompressed even-Y public key (0x04)")
    add(enc_uncompressed(P_odd), sk_rand1, 1, "valid uncompressed odd-Y public key (0x04)")
    add(enc_hybrid(P_even), sk_rand1, 1, "valid hybrid even-Y public key (0x06)")
    add(enc_hybrid(P_odd), sk_rand1, 1, "valid hybrid odd-Y public key (0x07)")
    add(enc_compressed(P_small_x), sk_rand1, 1, f"valid point with minimal x = {P_small_x[0]}")
    add(enc_uncompressed(P_large_x), sk_rand1, 1, "valid point with x in [n, p)")
    add(enc_compressed(P_even), 1 << 192, 1, "valid GLV split boundary scalar sk = 2^192")
    add(enc_compressed(P_even), (1 << 192) - 1, 1, "valid GLV split boundary scalar sk = 2^192 - 1")
    add(enc_compressed(P_even), (1 << 192) + 1, 1, "valid GLV split boundary scalar sk = 2^192 + 1")

    # 2. Invalid public key lengths & tags
    add(b"", sk_rand1, 0, "empty public key")
    add(b"\x00", sk_rand1, 0, "single 0x00 byte (SEC1 infinity tag)")
    add(b"\x00" * 49, sk_rand1, 0, "49 zero bytes")
    add(b"\x00" * 97, sk_rand1, 0, "97 zero bytes")
    add(enc_compressed(P_even)[:33], sk_rand1, 0, "truncated 33-byte secp256k1-sized compressed key")
    add(enc_compressed(P_even)[:48], sk_rand1, 0, "truncated 48-byte compressed key")
    add(enc_compressed(P_even) + b"\x00", sk_rand1, 0, "overlong 50-byte compressed key")
    add(enc_uncompressed(P_even)[:65], sk_rand1, 0, "truncated 65-byte secp256k1-sized uncompressed key")
    add(enc_uncompressed(P_even)[:96], sk_rand1, 0, "truncated 96-byte uncompressed key")
    add(enc_uncompressed(P_even) + b"\x00", sk_rand1, 0, "overlong 98-byte uncompressed key")

    for bad_tag in [0x01, 0x04, 0x05, 0x06, 0x07, 0x08, 0xff]:
        add(bytes([bad_tag]) + P_even[0].to_bytes(48, "big"), sk_rand1, 0, f"invalid 49-byte prefix tag 0x{bad_tag:02x}")
    for bad_tag in [0x01, 0x02, 0x03, 0x05, 0x08, 0xff]:
        add(bytes([bad_tag]) + P_even[0].to_bytes(48, "big") + P_even[1].to_bytes(48, "big"), sk_rand1, 0, f"invalid 97-byte prefix tag 0x{bad_tag:02x}")

    # 3. Hybrid parity mismatch rejections
    add(b"\x07" + P_even[0].to_bytes(48, "big") + P_even[1].to_bytes(48, "big"), sk_rand1, 0, "hybrid prefix 0x07 with even Y rejected")
    add(b"\x06" + P_odd[0].to_bytes(48, "big") + P_odd[1].to_bytes(48, "big"), sk_rand1, 0, "hybrid prefix 0x06 with odd Y rejected")

    # 4. Quadratic twist & invalid-curve attacks
    # x = 0 gives x^3 + 10 = 10, which is non-square mod p (corresponds to order-3 subgroup on quadratic twist h' = 3!)
    assert not is_square(B)
    add(b"\x02" + (0).to_bytes(48, "big"), sk_rand1, 0, "order-3 quadratic twist point x = 0 (compressed 0x02)")
    add(b"\x03" + (0).to_bytes(48, "big"), sk_rand1, 0, "order-3 quadratic twist point x = 0 (compressed 0x03)")
    add(b"\x04" + (0).to_bytes(48, "big") + (0).to_bytes(48, "big"), sk_rand1, 0, "invalid uncompressed point (0, 0)")

    tx1 = twist_x(2)
    tx2 = twist_x(1 << 255)
    add(b"\x02" + tx1.to_bytes(48, "big"), sk_rand1, 0, f"quadratic twist x = {tx1} (compressed 0x02)")
    add(b"\x03" + tx1.to_bytes(48, "big"), sk_rand1, 0, f"quadratic twist x = {tx1} (compressed 0x03)")
    add(b"\x02" + tx2.to_bytes(48, "big"), sk_rand1, 0, "quadratic twist 256-bit x (compressed 0x02)")

    # Uncompressed invalid-curve points (y^2 = x^3 + b' for b' != 10, e.g., b' = 0, b' = 7, perturbed y)
    add(b"\x04" + P_even[0].to_bytes(48, "big") + (0).to_bytes(48, "big"), sk_rand1, 0, "invalid-curve uncompressed point (x, 0) on y^2 = x^3 + 0")
    add(b"\x04" + (1).to_bytes(48, "big") + (1).to_bytes(48, "big"), sk_rand1, 0, "invalid-curve singular/cusp point (1, 1) on y^2 = x^3")
    add(b"\x04" + P_even[0].to_bytes(48, "big") + ((P_even[1] + 1) % P).to_bytes(48, "big"), sk_rand1, 0, "perturbed y + 1 off-curve point")
    # Point on y^2 = x^3 + 7 over F_p
    for x7 in range(1, 100):
        y7 = fp_sqrt(pow(x7, 3, P) + 7)
        if y7 is not None:
            add(b"\x04" + x7.to_bytes(48, "big") + y7.to_bytes(48, "big"), sk_rand1, 0, "point on wrong curve y^2 = x^3 + 7 rejected")
            break

    # 5. Unreduced field element coordinates (x >= p or y >= p)
    for bad_x, desc in [
        (P, "x = p"),
        (P + 1, "x = p + 1"),
        (P + P_small_x[0], "x = p + valid_x (unreduced alias)"),
        ((1 << 384) - 1, "x = 2^384 - 1"),
    ]:
        if bad_x < (1 << 384):
            add(b"\x02" + bad_x.to_bytes(48, "big"), sk_rand1, 0, f"unreduced compressed coordinate {desc}")
            add(b"\x04" + bad_x.to_bytes(48, "big") + P_small_x[1].to_bytes(48, "big"), sk_rand1, 0, f"unreduced uncompressed coordinate {desc}")

    for bad_y, desc in [
        (P, "y = p"),
        (P + 1, "y = p + 1"),
        (P + P_small_x[1], "y = p + valid_y (unreduced alias)"),
        ((1 << 384) - 1, "y = 2^384 - 1"),
    ]:
        if bad_y < (1 << 384):
            add(b"\x04" + P_small_x[0].to_bytes(48, "big") + bad_y.to_bytes(48, "big"), sk_rand1, 0, f"unreduced uncompressed coordinate {desc}")

    return vectors


def main():
    vectors = build_vectors()
    num_vectors = 0
    offset_sk_running = 0
    offset_pk_running = 0
    offset_shared = 0
    test_vectors_out = ""
    private_keys = ""
    shared_secrets = ""
    public_keys = ""
    cache_sks = {}
    cache_public_keys = {}

    for tcid, (pk_bytes, sk_bytes, shared_bytes, expected_result, comment) in enumerate(vectors, start=1):
        pk_hex = pk_bytes.hex()
        sk_hex = sk_bytes.hex()
        shared_hex = shared_bytes.hex()
        pk_size = len(pk_bytes)
        sk_size = len(sk_bytes)
        shared_size = len(shared_bytes)

        new_sk = False
        sk_c = to_c_array(sk_hex)
        sk_offset = offset_sk_running
        if sk_hex not in cache_sks:
            if private_keys and sk_size != 0:
                private_keys += ",\n  "
            cache_sks[sk_hex] = offset_sk_running
            private_keys += sk_c
            new_sk = True
        else:
            sk_offset = cache_sks[sk_hex]

        new_pk = False
        pk_c = to_c_array(pk_hex)
        pk_offset = offset_pk_running
        if pk_hex not in cache_public_keys:
            if public_keys and pk_size != 0:
                public_keys += ",\n  "
            cache_public_keys[pk_hex] = offset_pk_running
            public_keys += pk_c
            new_pk = True
        else:
            pk_offset = cache_public_keys[pk_hex]

        if shared_size:
            if shared_secrets:
                shared_secrets += ",\n  "
            shared_secrets += to_c_array(shared_hex)

        test_vectors_out += f"  /* tcId: {tcid}. {comment} */\n"
        test_vectors_out += (
            f"  {{{pk_offset}, {pk_size}, {sk_offset}, {sk_size}, "
            f"{offset_shared}, {shared_size}, {expected_result}, {tcid} }},\n"
        )
        if new_sk:
            offset_sk_running += sk_size
        if new_pk:
            offset_pk_running += pk_size
        offset_shared += shared_size
        num_vectors += 1

    print("/* Note: this file was autogenerated using tests_edgecases_generate_ecdh.py. Do not edit. */")
    print(f"#define SECP384K1_ECDH_WYCHEPROOF_NUMBER_TESTVECTORS ({num_vectors})")
    print(
        """
typedef struct {
    size_t pk_offset;
    size_t pk_len;
    size_t sk_offset;
    size_t sk_len;
    size_t shared_offset;
    size_t shared_len;
    int expected_result;
    int wycheproof_tcid;
} wycheproof_ecdh_testvector;
"""
    )
    print("static const unsigned char wycheproof_ecdh_private_keys[]    = { " + private_keys + "};\n")
    print("static const unsigned char wycheproof_ecdh_public_keys[] = { " + public_keys + "};\n")
    print("static const unsigned char wycheproof_ecdh_shared_secrets[]  = { " + shared_secrets + "};\n")
    print("static const wycheproof_ecdh_testvector testvectors[SECP384K1_ECDH_WYCHEPROOF_NUMBER_TESTVECTORS] = {")
    print(test_vectors_out, end="")
    print("};")


if __name__ == "__main__":
    main()
