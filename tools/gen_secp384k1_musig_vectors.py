#!/usr/bin/env python3
"""Deterministically generate BIP327-384 MuSig2 test vectors for secp384k1."""

import hashlib

P = (1 << 384) - 25454517
N = 0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467
B = 10
Gx = 0xa7b1e206f9d3d7f8a4f19de3de57a6692a6877201701c7af742de371bcbba9c4e77634f3ff4ad0c4a2ba9c395c21b3b7
Gy = 0xb0e851823f76687991bef698cf98c23c01a852af26ff38e5fb3bf83731a9ae40599818792cf1a1952592789ca35e1abc
G = (Gx, Gy)


def tagged_hash384(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha384(tag.encode()).digest()
    return hashlib.sha384(th + th + msg).digest()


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


def pt_neg(Pt):
    if Pt is None:
        return None
    return (Pt[0], (-Pt[1]) % P)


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


def cbytes(Pt) -> bytes:
    assert Pt is not None
    return bytes([0x03 if (Pt[1] & 1) else 0x02]) + Pt[0].to_bytes(48, "big")


def cbytes_ext(Pt) -> bytes:
    if Pt is None:
        return b"\x00" * 49
    return cbytes(Pt)


def cpoint(bs: bytes):
    assert len(bs) == 49
    if bs[0] not in (0x02, 0x03):
        return None
    x = int.from_bytes(bs[1:], "big")
    if x >= P:
        return None
    y = fp_sqrt(pow(x, 3, P) + B)
    if y is None:
        return None
    if (y & 1) != (bs[0] & 1):
        y = P - y
    return (x, y)


def cpoint_ext(bs: bytes):
    if bs == b"\x00" * 49:
        return None
    return cpoint(bs)


def key_agg_list_hash(pks_bytes) -> bytes:
    return tagged_hash384("KeyAgg-384 list", b"".join(pks_bytes))


def get_second_key(pks_bytes):
    for pk in pks_bytes[1:]:
        if pk != pks_bytes[0]:
            return pk
    return None


def key_agg_coeff(pks_bytes, pk_bytes: bytes) -> int:
    second = get_second_key(pks_bytes)
    if second is not None and pk_bytes == second:
        return 1
    L = key_agg_list_hash(pks_bytes)
    return int.from_bytes(tagged_hash384("KeyAgg-384 coefficient", L + pk_bytes), "big") % N


def key_agg_and_tweak(pks_bytes, tweaks=()):
    pts = [cpoint(pk) for pk in pks_bytes]
    assert all(pt is not None for pt in pts)
    Q = None
    for pk_b, pt in zip(pks_bytes, pts):
        a = key_agg_coeff(pks_bytes, pk_b)
        Q = pt_add(Q, pt_mul(a, pt))
    assert Q is not None
    gacc = 1
    tacc = 0
    for tw_bytes, is_xonly in tweaks:
        t = int.from_bytes(tw_bytes, "big")
        if t >= N:
            return None
        g = (N - 1) if (is_xonly and (Q[1] & 1)) else 1
        Q = pt_add(pt_mul(g, Q), pt_mul(t, G))
        if Q is None:
            return None
        gacc = (g * gacc) % N
        tacc = (t + g * tacc) % N
    return Q, gacc, tacc


def nonce_helper(prefix_size: int, data) -> bytes:
    if data is None:
        return b"\x00" * prefix_size
    return (b"\x00" * (prefix_size - 1)) + bytes([len(data)]) + data


def musig_nonce_gen(rand48: bytes, sk48, pk49: bytes, aggpk48, msg48, extra_in48):
    if sk48 is not None:
        h_aux = tagged_hash384("MuSig-384/aux", rand48)
        rand = bytes(a ^ b for a, b in zip(sk48, h_aux))
    else:
        rand = rand48
    buf = (
        rand
        + nonce_helper(1, pk49)
        + nonce_helper(1, aggpk48)
        + (b"\x01" + nonce_helper(8, msg48) if msg48 is not None else b"\x00")
        + nonce_helper(4, extra_in48)
    )
    k0 = int.from_bytes(tagged_hash384("MuSig-384/nonce", buf + b"\x00"), "big") % N
    k1 = int.from_bytes(tagged_hash384("MuSig-384/nonce", buf + b"\x01"), "big") % N
    assert k0 != 0 and k1 != 0
    R0 = pt_mul(k0, G)
    R1 = pt_mul(k1, G)
    secnonce = k0.to_bytes(48, "big") + k1.to_bytes(48, "big") + pk49
    pubnonce = cbytes(R0) + cbytes(R1)
    return secnonce, pubnonce, (k0, k1), (R0, R1)


def musig_nonce_process(aggnonce98: bytes, agg_pk_pt, gacc: int, tacc: int, msg48: bytes):
    R0 = cpoint_ext(aggnonce98[:49])
    R1 = cpoint_ext(aggnonce98[49:])
    agg_pk48 = agg_pk_pt[0].to_bytes(48, "big")
    b = int.from_bytes(tagged_hash384("MuSig-384/noncecoef", aggnonce98 + agg_pk48 + msg48), "big") % N
    R = pt_add(R0, pt_mul(b, R1))
    if R is None:
        R = G
    fin_nonce = R[0].to_bytes(48, "big")
    fin_parity = R[1] & 1
    e = int.from_bytes(tagged_hash384("BIP0340-384/challenge", fin_nonce + agg_pk48 + msg48), "big") % N
    s_part = 0
    if tacc != 0:
        e_tmp = (e * tacc) % N
        if agg_pk_pt[1] & 1:
            e_tmp = (-e_tmp) % N
        s_part = e_tmp
    return fin_nonce, fin_parity, b, e, s_part


def musig_partial_sign(k0: int, k1: int, sk_int: int, pk49: bytes, pks_bytes, agg_pk_pt, gacc: int, fin_parity: int, b: int, e: int) -> int:
    d = sk_int
    parity_acc = 1 if gacc == N - 1 else 0
    if (agg_pk_pt[1] & 1) != parity_acc:
        d = (-d) % N
    mu = key_agg_coeff(pks_bytes, pk49)
    d = (d * mu) % N
    if fin_parity:
        k0 = (-k0) % N
        k1 = (-k1) % N
    return (e * d + k0 + b * k1) % N


def schnorr_verify(sig96: bytes, msg48: bytes, xonly48: bytes) -> bool:
    r = int.from_bytes(sig96[:48], "big")
    s = int.from_bytes(sig96[48:], "big")
    if r >= P or s >= N:
        return False
    P_pt = cpoint(b"\x02" + xonly48)
    if P_pt is None:
        return False
    e = int.from_bytes(tagged_hash384("BIP0340-384/challenge", sig96[:48] + xonly48 + msg48), "big") % N
    R = pt_add(pt_mul(s, G), pt_mul((-e) % N, P_pt))
    return R is not None and (R[1] & 1) == 0 and R[0] == r


def c_arr(bs: bytes) -> str:
    return "{ " + ", ".join(f"0x{b:02X}" for b in bs) + " }"


def find_invalid_x() -> int:
    for x in range(1, 100):
        if not is_square(pow(x, 3, P) + B):
            return x
    raise RuntimeError("unreachable")


def det_sk(label: str, want_odd=None) -> int:
    for ctr in range(1000):
        sk = int.from_bytes(hashlib.sha384(f"{label}:{ctr}".encode()).digest(), "big") % (N - 1) + 1
        pt = pt_mul(sk, G)
        if want_odd is None or (pt[1] & 1) == want_odd:
            return sk
    raise RuntimeError("unreachable")


def main():
    bad_x = find_invalid_x()
    # 1. key_agg_vector
    sks_ka = [det_sk("ka0", 0), det_sk("ka1", 1), det_sk("ka2", 0), det_sk("ka6", 1)]
    pk0 = cbytes(pt_mul(sks_ka[0], G))
    pk1 = cbytes(pt_mul(sks_ka[1], G))
    pk2 = cbytes(pt_mul(sks_ka[2], G))
    pk3 = b"\x02" + bad_x.to_bytes(48, "big")
    pk4 = b"\x02" + P.to_bytes(48, "big")
    pk5 = b"\x04" + pk0[1:]
    pk6 = cbytes(pt_mul(sks_ka[3], G))
    ka_pubkeys = [pk0, pk1, pk2, pk3, pk4, pk5, pk6]

    mu6 = key_agg_coeff([pk6], pk6)
    tw_cancel = ((-mu6 * sks_ka[3]) % N).to_bytes(48, "big")
    assert key_agg_and_tweak([pk6], [(tw_cancel, False)]) is None
    ka_tweaks = [N.to_bytes(48, "big"), tw_cancel]

    ka_valid_indices = [[0, 1, 2], [2, 1, 0], [0, 0, 0], [0, 0, 1, 1]]
    ka_valid = []
    for idxs in ka_valid_indices:
        Q, _, _ = key_agg_and_tweak([ka_pubkeys[i] for i in idxs])
        ka_valid.append((idxs, Q[0].to_bytes(48, "big")))

    # 2. nonce_gen_vector
    rand_ng = b"\x0f" * 48
    sk_ng = b"\x02" * 48
    pk_ng0 = cbytes(pt_mul(int.from_bytes(sk_ng, "big"), G))
    # Find valid x-only aggpk
    for agg_b in range(1, 256):
        cand = bytes([agg_b]) * 48
        if cpoint(b"\x02" + cand) is not None:
            aggpk_ng = cand
            break
    msg_ng = b"\x01" * 48
    extra_ng = b"\x08" * 48
    sn0, pn0, _, _ = musig_nonce_gen(rand_ng, sk_ng, pk_ng0, aggpk_ng, msg_ng, extra_ng)
    sn1, pn1, _, _ = musig_nonce_gen(rand_ng, None, pk0, None, None, None)

    # 3. nonce_agg_vector
    r_pts = [pt_mul(det_sk(f"na:{i}"), G) for i in range(4)]
    pna0 = cbytes(r_pts[0]) + cbytes(r_pts[1])
    pna1 = cbytes(r_pts[2]) + cbytes(r_pts[3])
    pna2 = cbytes(r_pts[0]) + cbytes(G)
    pna3 = cbytes(r_pts[2]) + cbytes(pt_neg(G))
    pna4 = b"\x04" + pna1[1:]
    pna5 = pna1[:49] + b"\x02" + bad_x.to_bytes(48, "big")
    pna6 = pna1[:49] + b"\x02" + P.to_bytes(48, "big")
    na_pnonces = [pna0, pna1, pna2, pna3, pna4, pna5, pna6]
    na_exp0 = cbytes_ext(pt_add(r_pts[0], r_pts[2])) + cbytes_ext(pt_add(r_pts[1], r_pts[3]))
    na_exp1 = cbytes_ext(pt_add(r_pts[0], r_pts[2])) + cbytes_ext(None)

    # 4. sign_verify_vector
    sv_sk_int = det_sk("sv_sk", 1)
    sv_sk = sv_sk_int.to_bytes(48, "big")
    sv_pk0 = cbytes(pt_mul(sv_sk_int, G))
    sv_pk1 = pk0
    sv_pk2 = pk1
    sv_pk3 = pk3
    sv_pubkeys = [sv_pk0, sv_pk1, sv_pk2, sv_pk3]

    sv_k0 = det_sk("sv_k0")
    sv_k1 = det_sk("sv_k1")
    sv_secnonce0 = sv_k0.to_bytes(48, "big") + sv_k1.to_bytes(48, "big") + sv_pk0
    sv_secnonce1 = (b"\x00" * 96) + sv_pk0
    sv_pn0_pts = (pt_mul(sv_k0, G), pt_mul(sv_k1, G))
    sv_pn1_pts = (pt_mul(det_sk("sv_pn1_0"), G), pt_mul(det_sk("sv_pn1_1"), G))
    sv_pn2_pts = (pt_mul(det_sk("sv_pn2_0"), G), pt_mul(det_sk("sv_pn2_1"), G))
    sv_pn0 = cbytes(sv_pn0_pts[0]) + cbytes(sv_pn0_pts[1])
    sv_pn1 = cbytes(sv_pn1_pts[0]) + cbytes(sv_pn1_pts[1])
    sv_pn2 = cbytes(sv_pn2_pts[0]) + cbytes(sv_pn2_pts[1])
    sv_pn3 = cbytes(sv_pn0_pts[0]) + cbytes(pt_neg(sv_pn0_pts[1]))
    sv_pn4 = b"\x02" + bad_x.to_bytes(48, "big") + sv_pn0[49:]
    sv_pubnonces = [sv_pn0, sv_pn1, sv_pn2, sv_pn3, sv_pn4]

    agg_r0 = pt_add(pt_add(sv_pn0_pts[0], sv_pn1_pts[0]), sv_pn2_pts[0])
    agg_r1 = pt_add(pt_add(sv_pn0_pts[1], sv_pn1_pts[1]), sv_pn2_pts[1])
    sv_an0 = cbytes_ext(agg_r0) + cbytes_ext(agg_r1)
    sv_an1 = b"\x00" * 98
    sv_an2 = b"\x04" + sv_an0[1:]
    sv_an3 = sv_an0[:49] + b"\x02" + bad_x.to_bytes(48, "big")
    sv_an4 = sv_an0[:49] + b"\x02" + P.to_bytes(48, "big")
    sv_aggnonces = [sv_an0, sv_an1, sv_an2, sv_an3, sv_an4]
    sv_msg0 = hashlib.sha384(b"secp384k1 musig sign_verify msg").digest()

    sv_valid_specs = [
        ([0, 1, 2], 0, 0, 0),
        ([1, 0, 2], 0, 0, 1),
        ([1, 2, 0], 0, 0, 2),
        ([0, 1], 1, 0, 0),
    ]
    sv_valid = []
    for k_idxs, an_idx, m_idx, s_idx in sv_valid_specs:
        pks_b = [sv_pubkeys[i] for i in k_idxs]
        Q, gacc, tacc = key_agg_and_tweak(pks_b)
        _, fin_par, b_val, e_val, _ = musig_nonce_process(sv_aggnonces[an_idx], Q, gacc, tacc, sv_msg0)
        s_val = musig_partial_sign(sv_k0, sv_k1, sv_sk_int, sv_pk0, pks_b, Q, gacc, fin_par, b_val, e_val)
        sv_valid.append((k_idxs, an_idx, m_idx, s_idx, s_val.to_bytes(48, "big")))

    sig_valid0 = sv_valid[0][4]
    sig_bad0 = ((N - int.from_bytes(sig_valid0, "big")) % N).to_bytes(48, "big")

    # 5. tweak_vector
    tw_pubkeys = [sv_pk0, sv_pk1, sv_pk2]
    tw_pubnonces = [sv_pn0, sv_pn1, sv_pn2]
    tw_aggnonce = cbytes_ext(pt_add(pt_add(sv_pn1_pts[0], sv_pn2_pts[0]), sv_pn0_pts[0])) + cbytes_ext(
        pt_add(pt_add(sv_pn1_pts[1], sv_pn2_pts[1]), sv_pn0_pts[1])
    )
    tw_tweaks = [det_sk(f"tw:{i}").to_bytes(48, "big") for i in range(4)] + [N.to_bytes(48, "big")]
    tw_specs = [
        ([1, 2, 0], [1, 2, 0], [0], [1], 2),
        ([1, 2, 0], [1, 2, 0], [0], [0], 2),
        ([1, 2, 0], [1, 2, 0], [0, 1], [0, 1], 2),
        ([1, 2, 0], [1, 2, 0], [0, 1, 2, 3], [0, 0, 1, 1], 2),
        ([1, 2, 0], [1, 2, 0], [0, 1, 2, 3], [1, 0, 1, 0], 2),
    ]
    tw_valid = []
    for k_idxs, n_idxs, t_idxs, x_flags, s_idx in tw_specs:
        pks_b = [tw_pubkeys[i] for i in k_idxs]
        tw_list = [(tw_tweaks[ti], bool(xf)) for ti, xf in zip(t_idxs, x_flags)]
        Q, gacc, tacc = key_agg_and_tweak(pks_b, tw_list)
        _, fin_par, b_val, e_val, _ = musig_nonce_process(tw_aggnonce, Q, gacc, tacc, sv_msg0)
        s_val = musig_partial_sign(sv_k0, sv_k1, sv_sk_int, sv_pk0, pks_b, Q, gacc, fin_par, b_val, e_val)
        tw_valid.append((k_idxs, n_idxs, t_idxs, x_flags, s_idx, s_val.to_bytes(48, "big")))

    # 6. sig_agg_vector
    sa_sks = [det_sk(f"sa_sk:{i}") for i in range(4)]
    sa_pubkeys = [cbytes(pt_mul(sk, G)) for sk in sa_sks]
    sa_tweaks = [det_sk(f"sa_tw:{i}").to_bytes(48, "big") for i in range(3)]
    sa_msg = hashlib.sha384(b"secp384k1 musig sig_agg msg").digest()
    sa_specs = [
        ([0, 1], [], [], [0, 1]),
        ([0, 2], [], [], [2, 3]),
        ([0, 2], [0], [0], [4, 5]),
        ([0, 3], [0, 1, 2], [1, 0, 1], [6, 7]),
    ]
    sa_psigs = []
    sa_valid = []
    for case_i, (k_idxs, t_idxs, x_flags, p_idxs) in enumerate(sa_specs):
        pks_b = [sa_pubkeys[i] for i in k_idxs]
        tw_list = [(sa_tweaks[ti], bool(xf)) for ti, xf in zip(t_idxs, x_flags)]
        Q, gacc, tacc = key_agg_and_tweak(pks_b, tw_list)
        ks = [(det_sk(f"sa_k:{case_i}:{j}:0"), det_sk(f"sa_k:{case_i}:{j}:1")) for j in range(2)]
        R0 = pt_add(pt_mul(ks[0][0], G), pt_mul(ks[1][0], G))
        R1 = pt_add(pt_mul(ks[0][1], G), pt_mul(ks[1][1], G))
        an = cbytes_ext(R0) + cbytes_ext(R1)
        fin_nonce, fin_par, b_val, e_val, s_part = musig_nonce_process(an, Q, gacc, tacc, sa_msg)
        s_sum = s_part
        for j, ki in enumerate(k_idxs):
            ps = musig_partial_sign(ks[j][0], ks[j][1], sa_sks[ki], sa_pubkeys[ki], pks_b, Q, gacc, fin_par, b_val, e_val)
            sa_psigs.append(ps.to_bytes(48, "big"))
            s_sum = (s_sum + ps) % N
        final_sig = fin_nonce + s_sum.to_bytes(48, "big")
        assert schnorr_verify(final_sig, sa_msg, Q[0].to_bytes(48, "big"))
        sa_valid.append((k_idxs, t_idxs, x_flags, an, p_idxs, final_sig))
    sa_psigs.append(N.to_bytes(48, "big"))

    # Also compute static nonce_gen_counter test values for printing
    cnt_sk = hashlib.sha384(b"secp384k1_musig_static_counter_sk").digest()
    cnt_pk = cbytes(pt_mul(int.from_bytes(cnt_sk, "big"), G))
    cnt_sn, cnt_pn, _, _ = musig_nonce_gen(b"\x00" * 48, cnt_sk, cnt_pk, None, None, None)

    lines = [
        "/**",
        " * Automatically generated by ./tools/gen_secp384k1_musig_vectors.py.",
        " *",
        " * The test vectors for the KeySort function can be found in",
        " * src/modules/extrakeys/tests_impl.h. */",
        "",
        "enum MUSIG_ERROR {",
        "    MUSIG_PUBKEY,",
        "    MUSIG_TWEAK,",
        "    MUSIG_PUBNONCE,",
        "    MUSIG_AGGNONCE,",
        "    MUSIG_SECNONCE,",
        "    MUSIG_SIG,",
        "    MUSIG_SIG_VERIFY,",
        "    MUSIG_OTHER",
        "};",
        "",
        "struct musig_key_agg_valid_test_case {",
        "    size_t key_indices_len;",
        "    size_t key_indices[4];",
        "    unsigned char expected[48];",
        "};",
        "",
        "struct musig_key_agg_error_test_case {",
        "    size_t key_indices_len;",
        "    size_t key_indices[4];",
        "    size_t tweak_indices_len;",
        "    size_t tweak_indices[1];",
        "    int is_xonly[1];",
        "    enum MUSIG_ERROR error;",
        "};",
        "",
        "struct musig_key_agg_vector {",
        "    unsigned char pubkeys[7][49];",
        "    unsigned char tweaks[2][48];",
        "    struct musig_key_agg_valid_test_case valid_case[4];",
        "    struct musig_key_agg_error_test_case error_case[5];",
        "};",
        "",
        "static const struct musig_key_agg_vector musig_key_agg_vector = {",
        "    {",
    ]
    for i, pk in enumerate(ka_pubkeys):
        lines.append(f"        {c_arr(pk)}" + ("," if i + 1 < len(ka_pubkeys) else ""))
    lines += ["    },", "    {"]
    for i, tw in enumerate(ka_tweaks):
        lines.append(f"        {c_arr(tw)}" + ("," if i + 1 < len(ka_tweaks) else ""))
    lines += ["    },", "    {"]
    for idxs, exp in ka_valid:
        lines.append(f"        {{ {len(idxs)}, {{ {', '.join(map(str, idxs))} }}, {c_arr(exp)} }},")
    lines += [
        "    },",
        "    {",
        "        { 2, { 0, 3 }, 0, { 0 }, { 0 }, MUSIG_PUBKEY },",
        "        { 2, { 0, 4 }, 0, { 0 }, { 0 }, MUSIG_PUBKEY },",
        "        { 2, { 5, 0 }, 0, { 0 }, { 0 }, MUSIG_PUBKEY },",
        "        { 2, { 0, 1 }, 1, { 0 }, { 1 }, MUSIG_TWEAK },",
        "        { 1, { 6 }, 1, { 1 }, { 0 }, MUSIG_TWEAK },",
        "    },",
        "};",
        "",
        "struct musig_nonce_gen_test_case {",
        "    unsigned char rand_[48];",
        "    int has_sk;",
        "    unsigned char sk[48];",
        "    unsigned char pk[49];",
        "    int has_aggpk;",
        "    unsigned char aggpk[48];",
        "    int has_msg;",
        "    unsigned char msg[48];",
        "    int has_extra_in;",
        "    unsigned char extra_in[48];",
        "    unsigned char expected_secnonce[145];",
        "    unsigned char expected_pubnonce[98];",
        "};",
        "",
        "struct musig_nonce_gen_vector {",
        "    struct musig_nonce_gen_test_case test_case[2];",
        "};",
        "",
        "static const struct musig_nonce_gen_vector musig_nonce_gen_vector = {",
        "    {",
        f"        {{ {c_arr(rand_ng)}, 1, {c_arr(sk_ng)}, {c_arr(pk_ng0)}, 1, {c_arr(aggpk_ng)}, 1, {c_arr(msg_ng)}, 1, {c_arr(extra_ng)}, {c_arr(sn0)}, {c_arr(pn0)} }},",
        f"        {{ {c_arr(rand_ng)}, 0, {{ 0 }}, {c_arr(pk0)}, 0, {{ 0 }}, 0, {{ 0 }}, 0, {{ 0 }}, {c_arr(sn1)}, {c_arr(pn1)} }},",
        "    },",
        "};",
        "",
        "struct musig_nonce_agg_test_case {",
        "    size_t pnonce_indices[2];",
        "    unsigned char expected[98];",
        "    int invalid_nonce_idx;",
        "};",
        "",
        "struct musig_nonce_agg_vector {",
        "    unsigned char pnonces[7][98];",
        "    struct musig_nonce_agg_test_case valid_case[2];",
        "    struct musig_nonce_agg_test_case error_case[3];",
        "};",
        "",
        "static const struct musig_nonce_agg_vector musig_nonce_agg_vector = {",
        "    {",
    ]
    for i, pn in enumerate(na_pnonces):
        lines.append(f"        {c_arr(pn)}" + ("," if i + 1 < len(na_pnonces) else ""))
    lines += [
        "    },",
        "    {",
        f"        {{ {{ 0, 1 }}, {c_arr(na_exp0)}, 0 }},",
        f"        {{ {{ 2, 3 }}, {c_arr(na_exp1)}, 0 }},",
        "    },",
        "    {",
        "        { { 0, 4 }, { 0 }, 1 },",
        "        { { 5, 1 }, { 0 }, 0 },",
        "        { { 6, 1 }, { 0 }, 0 },",
        "    },",
        "};",
        "",
        "struct musig_valid_case {",
        "    size_t key_indices_len;",
        "    size_t key_indices[3];",
        "    size_t aggnonce_index;",
        "    size_t msg_index;",
        "    size_t signer_index;",
        "    unsigned char expected[48];",
        "};",
        "",
        "struct musig_sign_error_case {",
        "    size_t key_indices_len;",
        "    size_t key_indices[3];",
        "    size_t aggnonce_index;",
        "    size_t msg_index;",
        "    size_t secnonce_index;",
        "    enum MUSIG_ERROR error;",
        "};",
        "",
        "struct musig_verify_fail_error_case {",
        "    unsigned char sig[48];",
        "    size_t key_indices_len;",
        "    size_t key_indices[3];",
        "    size_t nonce_indices_len;",
        "    size_t nonce_indices[3];",
        "    size_t msg_index;",
        "    size_t signer_index;",
        "    enum MUSIG_ERROR error;",
        "};",
        "",
        "struct musig_sign_verify_vector {",
        "    unsigned char sk[48];",
        "    unsigned char pubkeys[4][49];",
        "    unsigned char secnonces[2][145];",
        "    unsigned char pubnonces[5][98];",
        "    unsigned char aggnonces[5][98];",
        "    unsigned char msgs[1][48];",
        "    struct musig_valid_case valid_case[4];",
        "    struct musig_sign_error_case sign_error_case[6];",
        "    struct musig_verify_fail_error_case verify_fail_case[3];",
        "    struct musig_verify_fail_error_case verify_error_case[2];",
        "};",
        "",
        "static const struct musig_sign_verify_vector musig_sign_verify_vector = {",
        f"    {c_arr(sv_sk)},",
        "    {",
    ]
    for i, pk in enumerate(sv_pubkeys):
        lines.append(f"        {c_arr(pk)}" + ("," if i + 1 < len(sv_pubkeys) else ""))
    lines += [
        "    },",
        "    {",
        f"        {c_arr(sv_secnonce0)},",
        f"        {c_arr(sv_secnonce1)}",
        "    },",
        "    {",
    ]
    for i, pn in enumerate(sv_pubnonces):
        lines.append(f"        {c_arr(pn)}" + ("," if i + 1 < len(sv_pubnonces) else ""))
    lines += ["    },", "    {"]
    for i, an in enumerate(sv_aggnonces):
        lines.append(f"        {c_arr(an)}" + ("," if i + 1 < len(sv_aggnonces) else ""))
    lines += [
        "    },",
        f"    {{ {c_arr(sv_msg0)} }},",
        "    {",
    ]
    for k_idxs, an_idx, m_idx, s_idx, exp in sv_valid:
        lines.append(f"        {{ {len(k_idxs)}, {{ {', '.join(map(str, k_idxs))} }}, {an_idx}, {m_idx}, {s_idx}, {c_arr(exp)} }},")
    lines += [
        "    },",
        "    {",
        "        { 2, { 1, 2 }, 0, 0, 0, MUSIG_PUBKEY },",
        "        { 3, { 1, 0, 3 }, 0, 0, 0, MUSIG_PUBKEY },",
        "        { 3, { 1, 2, 0 }, 2, 0, 0, MUSIG_AGGNONCE },",
        "        { 3, { 1, 2, 0 }, 3, 0, 0, MUSIG_AGGNONCE },",
        "        { 3, { 1, 2, 0 }, 4, 0, 0, MUSIG_AGGNONCE },",
        "        { 3, { 0, 1, 2 }, 0, 0, 1, MUSIG_SECNONCE },",
        "    },",
        "    {",
        f"        {{ {c_arr(sig_bad0)}, 3, {{ 0, 1, 2 }}, 3, {{ 0, 1, 2 }}, 0, 0, MUSIG_SIG_VERIFY }},",
        f"        {{ {c_arr(sig_valid0)}, 3, {{ 0, 1, 2 }}, 3, {{ 0, 1, 2 }}, 0, 1, MUSIG_SIG_VERIFY }},",
        f"        {{ {c_arr(N.to_bytes(48, 'big'))}, 3, {{ 0, 1, 2 }}, 3, {{ 0, 1, 2 }}, 0, 0, MUSIG_SIG }},",
        "    },",
        "    {",
        f"        {{ {c_arr(sig_valid0)}, 3, {{ 0, 1, 2 }}, 3, {{ 4, 1, 2 }}, 0, 0, MUSIG_PUBNONCE }},",
        f"        {{ {c_arr(sig_valid0)}, 3, {{ 3, 1, 2 }}, 3, {{ 0, 1, 2 }}, 0, 0, MUSIG_PUBKEY }},",
        "    },",
        "};",
        "",
        "struct musig_tweak_case {",
        "    size_t key_indices_len;",
        "    size_t key_indices[3];",
        "    size_t nonce_indices_len;",
        "    size_t nonce_indices[3];",
        "    size_t tweak_indices_len;",
        "    size_t tweak_indices[4];",
        "    int is_xonly[4];",
        "    size_t signer_index;",
        "    unsigned char expected[48];",
        "};",
        "",
        "struct musig_tweak_vector {",
        "    unsigned char sk[48];",
        "    unsigned char secnonce[145];",
        "    unsigned char aggnonce[98];",
        "    unsigned char msg[48];",
        "    unsigned char pubkeys[3][49];",
        "    unsigned char pubnonces[3][98];",
        "    unsigned char tweaks[5][48];",
        "    struct musig_tweak_case valid_case[5];",
        "    struct musig_tweak_case error_case[1];",
        "};",
        "",
        "static const struct musig_tweak_vector musig_tweak_vector = {",
        f"    {c_arr(sv_sk)},",
        f"    {c_arr(sv_secnonce0)},",
        f"    {c_arr(tw_aggnonce)},",
        f"    {c_arr(sv_msg0)},",
        "    {",
    ]
    for i, pk in enumerate(tw_pubkeys):
        lines.append(f"        {c_arr(pk)}" + ("," if i + 1 < len(tw_pubkeys) else ""))
    lines += ["    },", "    {"]
    for i, pn in enumerate(tw_pubnonces):
        lines.append(f"        {c_arr(pn)}" + ("," if i + 1 < len(tw_pubnonces) else ""))
    lines += ["    },", "    {"]
    for i, tw in enumerate(tw_tweaks):
        lines.append(f"        {c_arr(tw)}" + ("," if i + 1 < len(tw_tweaks) else ""))
    lines += ["    },", "    {"]
    for k_idxs, n_idxs, t_idxs, x_flags, s_idx, exp in tw_valid:
        lines.append(
            f"        {{ {len(k_idxs)}, {{ {', '.join(map(str, k_idxs))} }}, {len(n_idxs)}, {{ {', '.join(map(str, n_idxs))} }}, {len(t_idxs)}, {{ {', '.join(map(str, t_idxs))} }}, {{ {', '.join(map(str, x_flags))} }}, {s_idx}, {c_arr(exp)} }},"
        )
    lines += [
        "    },",
        "    {",
        "        { 3, { 1, 2, 0 }, 3, { 1, 2, 0 }, 1, { 4 }, { 0 }, 2, { 0 } },",
        "    },",
        "};",
        "",
        "struct musig_sig_agg_case {",
        "    size_t key_indices_len;",
        "    size_t key_indices[2];",
        "    size_t tweak_indices_len;",
        "    size_t tweak_indices[3];",
        "    int is_xonly[3];",
        "    unsigned char aggnonce[98];",
        "    size_t psig_indices_len;",
        "    size_t psig_indices[2];",
        "    unsigned char expected[96];",
        "    int invalid_sig_idx;",
        "};",
        "",
        "struct musig_sig_agg_vector {",
        "    unsigned char pubkeys[4][49];",
        "    unsigned char tweaks[3][48];",
        "    unsigned char psigs[9][48];",
        "    unsigned char msg[48];",
        "    struct musig_sig_agg_case valid_case[4];",
        "    struct musig_sig_agg_case error_case[1];",
        "};",
        "",
        "static const struct musig_sig_agg_vector musig_sig_agg_vector = {",
        "    {",
    ]
    for i, pk in enumerate(sa_pubkeys):
        lines.append(f"        {c_arr(pk)}" + ("," if i + 1 < len(sa_pubkeys) else ""))
    lines += ["    },", "    {"]
    for i, tw in enumerate(sa_tweaks):
        lines.append(f"        {c_arr(tw)}" + ("," if i + 1 < len(sa_tweaks) else ""))
    lines += ["    },", "    {"]
    for i, ps in enumerate(sa_psigs):
        lines.append(f"        {c_arr(ps)}" + ("," if i + 1 < len(sa_psigs) else ""))
    lines += [
        "    },",
        f"    {c_arr(sa_msg)},",
        "    {",
    ]
    for k_idxs, t_idxs, x_flags, an, p_idxs, exp in sa_valid:
        t_str = f"{len(t_idxs)}, {{ {', '.join(map(str, t_idxs)) if t_idxs else '0'} }}, {{ {', '.join(map(str, x_flags)) if x_flags else '0'} }}"
        lines.append(
            f"        {{ {len(k_idxs)}, {{ {', '.join(map(str, k_idxs))} }}, {t_str}, {c_arr(an)}, {len(p_idxs)}, {{ {', '.join(map(str, p_idxs))} }}, {c_arr(exp)}, 0 }},"
        )
    an_err = sa_valid[3][3]
    lines += [
        "    },",
        "    {",
        f"        {{ 2, {{ 0, 3 }}, 3, {{ 0, 1, 2 }}, {{ 1, 0, 1 }}, {c_arr(an_err)}, 2, {{ 7, 8 }}, {{ 0 }}, 1 }},",
        "    },",
        "};",
        "enum { MUSIG_VECTORS_MAX_PUBKEYS = 7 };",
        "",
    ]

    with open("src/modules/musig/vectors.h", "w") as f:
        f.write("\n".join(lines))

    print("Wrote src/modules/musig/vectors.h")
    print("cnt_sk:", c_arr(cnt_sk))
    print("cnt_sn96:", c_arr(cnt_sn[:96]))
    print("cnt_pn98:", c_arr(cnt_pn))


if __name__ == "__main__":
    main()
