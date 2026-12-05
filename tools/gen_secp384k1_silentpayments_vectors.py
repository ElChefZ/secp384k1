#!/usr/bin/env python3
"""Deterministically generate BIP352-384 Silent Payments test vectors for secp384k1."""

import hashlib
import itertools
import sys

P = (1 << 384) - 25454517
N = 0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467
B = 10
Gx = 0xa7b1e206f9d3d7f8a4f19de3de57a6692a6877201701c7af742de371bcbba9c4e77634f3ff4ad0c4a2ba9c395c21b3b7
Gy = 0xb0e851823f76687991bef698cf98c23c01a852af26ff38e5fb3bf83731a9ae40599818792cf1a1952592789ca35e1abc
G = (Gx, Gy)

MAX_INPUTS_PER_TEST_CASE = 3
MAX_OUTPUTS_PER_TEST_CASE = 2324
MAX_RECIPIENT_ENTRIES_PER_TEST_CASE = 4
MAX_LABELS_PER_TEST_CASE = 4
MAX_PERMUTATIONS_PER_SENDING_TEST_CASE = 12
MAX_RECEIVE_SUBTESTS = 2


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


def det_sk(label: str, want_odd=None) -> int:
    for ctr in range(1000):
        sk = int.from_bytes(hashlib.sha384(f"{label}:{ctr}".encode()).digest(), "big") % (N - 1) + 1
        pt = pt_mul(sk, G)
        if want_odd is None or (pt[1] & 1) == want_odd:
            return sk
    raise RuntimeError("unreachable")


def schnorr_sign48(msg48: bytes, seckey_int: int, aux48: bytes) -> bytes:
    d0 = seckey_int % N
    assert d0 != 0
    P_pt = pt_mul(d0, G)
    d = (N - d0) if (P_pt[1] & 1) else d0
    t = bytes(a ^ b for a, b in zip(d.to_bytes(48, "big"), tagged_hash384("BIP0340-384/aux", aux48)))
    pk_x = P_pt[0].to_bytes(48, "big")
    k0 = int.from_bytes(tagged_hash384("BIP0340-384/nonce", t + pk_x + msg48), "big") % N
    assert k0 != 0
    R = pt_mul(k0, G)
    k = (N - k0) if (R[1] & 1) else k0
    r_bytes = R[0].to_bytes(48, "big")
    e = int.from_bytes(tagged_hash384("BIP0340-384/challenge", r_bytes + pk_x + msg48), "big") % N
    s = (k + e * d) % N
    return r_bytes + s.to_bytes(48, "big")


def sp_label_create(scan_sk_int: int, m: int):
    tweak_bytes = tagged_hash384("BIP0352-384/Label", scan_sk_int.to_bytes(48, "big") + m.to_bytes(4, "big"))
    tweak_int = int.from_bytes(tweak_bytes, "big")
    assert 0 < tweak_int < N
    return tweak_int, pt_mul(tweak_int, G)


def sp_input_hash(outpoint52: bytes, pubkey_sum_pt) -> int:
    h = tagged_hash384("BIP0352-384/Inputs", outpoint52 + cbytes(pubkey_sum_pt))
    ih = int.from_bytes(h, "big")
    assert 0 < ih < N
    return ih


def sp_output_tweak(shared_pt, k: int) -> int:
    h = tagged_hash384("BIP0352-384/SharedSecret", cbytes(shared_pt) + k.to_bytes(4, "big"))
    tk = int.from_bytes(h, "big")
    assert 0 < tk < N
    return tk


def sp_send(plain_sks, taproot_sks, outpoint52: bytes, recipients):
    """recipients is list of (scan_pk_bytes, spend_pk_bytes, count)."""
    if not plain_sks and not taproot_sks:
        return None
    a_sum = 0
    for sk in plain_sks:
        a_sum = (a_sum + sk) % N
    for sk in taproot_sks:
        pt = pt_mul(sk, G)
        a_sum = (a_sum + ((N - sk) if (pt[1] & 1) else sk)) % N
    if a_sum == 0:
        return None
    A_sum = pt_mul(a_sum, G)
    ih = sp_input_hash(outpoint52, A_sum)
    sec_comp = (a_sum * ih) % N

    expanded = []
    idx = 0
    for scan_b, spend_b, cnt in recipients:
        for _ in range(cnt):
            expanded.append((scan_b, spend_b, idx))
            idx += 1
    expanded.sort(key=lambda item: (item[0], item[2]))

    out_by_idx = {}
    cur_scan = None
    k = 0
    shared_pt = None
    for scan_b, spend_b, orig_idx in expanded:
        if cur_scan != scan_b:
            cur_scan = scan_b
            k = 0
            shared_pt = pt_mul(sec_comp, cpoint(scan_b))
        tk = sp_output_tweak(shared_pt, k)
        out_pt = pt_add(cpoint(spend_b), pt_mul(tk, G))
        assert out_pt is not None
        out_by_idx[orig_idx] = (out_pt[0].to_bytes(48, "big"), tk)
        k += 1
    return [out_by_idx[i] for i in range(len(expanded))]


def c_arr(bs: bytes) -> str:
    return "{" + ",".join(f"0x{b:02x}" for b in bs) + "}"


def main():
    msg48 = hashlib.sha384(b"message").digest()
    aux48 = hashlib.sha384(b"random auxiliary data").digest()

    # Constants for tests_impl.h
    alice_sk = det_sk("alice_sk", 0)
    bob_scan_sk = det_sk("bob_scan_sk", 0)    # 0x02 even Y so p + lift_x(p) = 2*p != 0!
    bob_spend_sk = det_sk("bob_spend_sk", 0)
    carol_scan_sk = det_sk("carol_scan_sk", 1)  # 0x03 odd Y so BOB_ADDRESS[0] < CAROL_ADDRESS[0]
    carol_spend_sk = det_sk("carol_spend_sk", 1)

    bob_scan_pk = cbytes(pt_mul(bob_scan_sk, G))
    bob_spend_pk = cbytes(pt_mul(bob_spend_sk, G))
    carol_scan_pk = cbytes(pt_mul(carol_scan_sk, G))
    carol_spend_pk = cbytes(pt_mul(carol_spend_sk, G))
    assert bob_scan_pk[0] == 0x02 and carol_scan_pk[0] == 0x03
    assert bob_scan_pk < carol_scan_pk

    smallest_outpoint = hashlib.sha384(b"secp384k1_sp_smallest_outpoint").digest() + (0).to_bytes(4, "little")
    assert len(smallest_outpoint) == 52

    res_sort = sp_send(
        [alice_sk],
        [],
        smallest_outpoint,
        [(bob_scan_pk, bob_spend_pk, 1), (carol_scan_pk, carol_spend_pk, 2)],
    )
    bob_output = res_sort[0][0]
    carol_output_one = res_sort[1][0]
    carol_output_two = res_sort[2][0]
    malformed_spend_key = res_sort[0][1].to_bytes(48, "big")

    # OUTPUT_TWEAK: scan_key = alice_sk, prevouts = [p=bob_scan_pk, t=xonly(bob_scan_pk)] -> sum = 2 * bob_scan_pt
    bob_scan_pt = cpoint(bob_scan_pk)
    prevout_sum_bob = pt_add(bob_scan_pt, bob_scan_pt)
    ih_bob = sp_input_hash(smallest_outpoint, prevout_sum_bob)
    ss_bob = pt_mul((alice_sk * ih_bob) % N, prevout_sum_bob)
    output_tweak = sp_output_tweak(ss_bob, 0).to_bytes(48, "big")

    # expected labeled spend pubkey for BOB_ADDRESS[1] + label_create(ALICE_SECKEY, 1)
    _, label_alice_1 = sp_label_create(alice_sk, 1)
    expected_labeled_spend = cbytes(pt_add(cpoint(bob_spend_pk), label_alice_1))

    # Build 12 test vectors
    vectors = []

    def make_vec(comment, plain_sks, tap_sks, outpoint, rec_specs, recv_specs):
        plain_pks = [cbytes(pt_mul(sk, G)) for sk in plain_sks]
        tap_xonly = [pt_mul(sk, G)[0].to_bytes(48, "big") for sk in tap_sks]
        send_res = sp_send(plain_sks, tap_sks, outpoint, [(r[0], r[1], r[2]) for r in rec_specs])
        if send_res is None:
            output_sets = []
        else:
            base_outs = [x[0] for x in send_res]
            if len(base_outs) <= 3:
                perms = sorted(set(itertools.permutations(base_outs)))[:MAX_PERMUTATIONS_PER_SENDING_TEST_CASE]
                output_sets = [list(p) for p in perms]
            else:
                output_sets = [base_outs]

        recv_list = []
        for scan_sk, spend_sk, labels, extra_outs, full_check in recv_specs:
            # Determine what scan_outputs finds
            scan_pk = cbytes(pt_mul(scan_sk, G))
            spend_pt = pt_mul(spend_sk, G)
            to_scan = ([x[0] for x in send_res] if send_res is not None else []) + extra_outs
            found_pks = []
            found_tweaks = []
            found_sigs = []
            if send_res is not None and len(to_scan) > 0:
                a_sum = 0
                for sk in plain_sks:
                    a_sum = (a_sum + sk) % N
                for sk in tap_sks:
                    pt = pt_mul(sk, G)
                    a_sum = (a_sum + ((N - sk) if (pt[1] & 1) else sk)) % N
                A_sum = pt_mul(a_sum, G)
                ih = sp_input_hash(outpoint, A_sum)
                shared_pt = pt_mul((scan_sk * ih) % N, A_sum)
                label_map = {}
                for m in labels:
                    lt_int, l_pt = sp_label_create(scan_sk, m)
                    label_map[cbytes(l_pt)] = lt_int
                k = 0
                while k < min(len(to_scan), 2323):
                    tk = sp_output_tweak(shared_pt, k)
                    unlabeled_pt = pt_add(spend_pt, pt_mul(tk, G))
                    unlabeled_neg = (unlabeled_pt[0], (-unlabeled_pt[1]) % P)
                    unlabeled_x = unlabeled_pt[0].to_bytes(48, "big")
                    matched = None
                    # Match exact scan order of secp384k1_silentpayments_recipient_scan_outputs
                    for ox in to_scan:
                        if ox == unlabeled_x:
                            matched = (ox, tk)
                            break
                        if labels:
                            ox_pt = cpoint(b"\x02" + ox)
                            cand1 = cbytes(pt_add(ox_pt, unlabeled_neg))
                            cand2 = cbytes(pt_add((ox_pt[0], (-ox_pt[1]) % P), unlabeled_neg))
                            if cand1 in label_map:
                                matched = (ox, (tk + label_map[cand1]) % N)
                                break
                            if cand2 in label_map:
                                matched = (ox, (tk + label_map[cand2]) % N)
                                break
                    if matched is None:
                        break
                    ox, final_tw = matched
                    found_pks.append(ox)
                    found_tweaks.append(final_tw.to_bytes(48, "big"))
                    full_sk = (spend_sk + final_tw) % N
                    found_sigs.append(schnorr_sign48(msg48, full_sk, aux48))
                    k += 1
            recv_list.append((scan_sk, spend_sk, to_scan, labels, full_check, found_pks, found_tweaks, found_sigs))
        vectors.append((comment, plain_sks, plain_pks, tap_sks, tap_xonly, outpoint, rec_specs, output_sets, recv_list))

    op1 = hashlib.sha384(b"sp_vec_op1").digest() + (1).to_bytes(4, "little")
    op2 = hashlib.sha384(b"sp_vec_op2").digest() + (2).to_bytes(4, "little")

    r1_scan, r1_spend = det_sk("v_r1_scan"), det_sk("v_r1_spend")
    r2_scan, r2_spend = det_sk("v_r2_scan"), det_sk("v_r2_spend")
    r1_scan_pk, r1_spend_pk = cbytes(pt_mul(r1_scan, G)), cbytes(pt_mul(r1_spend, G))
    r2_scan_pk, r2_spend_pk = cbytes(pt_mul(r2_scan, G)), cbytes(pt_mul(r2_spend, G))

    # 1. Simple send: two plain inputs
    make_vec(
        "Simple send: two plain inputs",
        [det_sk("v1_p0"), det_sk("v1_p1")],
        [],
        op1,
        [(r1_scan_pk, r1_spend_pk, 1)],
        [(r1_scan, r1_spend, [], [], 1)],
    )
    # 2. Taproot input with even Y + plain input
    make_vec(
        "Taproot even-Y input + plain input",
        [det_sk("v2_p0")],
        [det_sk("v2_t0", 0)],
        op1,
        [(r1_scan_pk, r1_spend_pk, 1)],
        [(r1_scan, r1_spend, [], [], 1)],
    )
    # 3. Taproot input with odd Y (tests secret key negation)
    make_vec(
        "Taproot odd-Y input",
        [],
        [det_sk("v3_t0", 1)],
        op2,
        [(r1_scan_pk, r1_spend_pk, 1)],
        [(r1_scan, r1_spend, [], [], 1)],
    )
    # 4. Multiple taproot inputs with mixed Y parities
    make_vec(
        "Multiple taproot inputs (even + odd Y)",
        [],
        [det_sk("v4_t0", 0), det_sk("v4_t1", 1), det_sk("v4_t2", 1)],
        op2,
        [(r1_scan_pk, r1_spend_pk, 1)],
        [(r1_scan, r1_spend, [], [], 1)],
    )
    # 5. Multiple recipients with distinct scan keys
    make_vec(
        "Two recipients with distinct scan keys",
        [det_sk("v5_p0")],
        [det_sk("v5_t0", 1)],
        op1,
        [(r1_scan_pk, r1_spend_pk, 1), (r2_scan_pk, r2_spend_pk, 1)],
        [(r1_scan, r1_spend, [], [], 1), (r2_scan, r2_spend, [], [], 1)],
    )
    # 6. Multiple outputs to same recipient (count = 3)
    make_vec(
        "Multiple outputs to same recipient (k = 0, 1, 2)",
        [det_sk("v6_p0")],
        [],
        op1,
        [(r1_scan_pk, r1_spend_pk, 3)],
        [(r1_scan, r1_spend, [], [], 1)],
    )
    # 7. Labeled outputs: change label m=0 + labels m=1, m=2
    _, lbl0 = sp_label_create(r1_scan, 0)
    _, lbl1 = sp_label_create(r1_scan, 1)
    _, lbl2 = sp_label_create(r1_scan, 2)
    r1_spend_lbl0 = cbytes(pt_add(pt_mul(r1_spend, G), lbl0))
    r1_spend_lbl1 = cbytes(pt_add(pt_mul(r1_spend, G), lbl1))
    r1_spend_lbl2 = cbytes(pt_add(pt_mul(r1_spend, G), lbl2))
    make_vec(
        "Labeled outputs (m=0, m=1, m=2) and unlabeled scan subtest",
        [det_sk("v7_p0")],
        [det_sk("v7_t0", 1)],
        op2,
        [(r1_scan_pk, r1_spend_lbl0, 1), (r1_scan_pk, r1_spend_lbl1, 1), (r1_scan_pk, r1_spend_lbl2, 1)],
        [(r1_scan, r1_spend, [0, 1, 2], [], 1), (r1_scan, r1_spend, [], [], 1)],
    )
    # 8. Mixed unlabeled + labeled outputs to same scan key
    make_vec(
        "Mixed unlabeled and labeled outputs to same recipient",
        [det_sk("v8_p0")],
        [],
        op1,
        [(r1_scan_pk, r1_spend_pk, 1), (r1_scan_pk, r1_spend_lbl1, 1), (r2_scan_pk, r2_spend_pk, 1)],
        [(r1_scan, r1_spend, [1, 5], [], 1), (r2_scan, r2_spend, [], [], 1)],
    )
    # 9. Plain input keys summing to zero
    sk_z = det_sk("v9_z")
    make_vec(
        "Plain input keys summing to zero",
        [sk_z, (N - sk_z) % N],
        [],
        op1,
        [(r1_scan_pk, r1_spend_pk, 1)],
        [(r1_scan, r1_spend, [], [pt_mul(det_sk("v9_dummy"), G)[0].to_bytes(48, "big")], 1)],
    )
    # 10. Zero eligible inputs
    make_vec(
        "No eligible inputs",
        [],
        [],
        op1,
        [(r1_scan_pk, r1_spend_pk, 1)],
        [(r1_scan, r1_spend, [], [pt_mul(det_sk("v10_dummy"), G)[0].to_bytes(48, "big")], 1)],
    )
    # 11. Recipient scan with no matching outputs
    make_vec(
        "Recipient scan with zero matching outputs",
        [det_sk("v11_p0")],
        [],
        op1,
        [(r1_scan_pk, r1_spend_pk, 2)],
        [(r2_scan, r2_spend, [0, 1], [], 1)],
    )
    # 12. Multi-output non-full_check test (20 outputs to same scan key)
    make_vec(
        "Batch recipient scan with 20 outputs (full_check = 0)",
        [det_sk("v12_p0")],
        [],
        op2,
        [(r1_scan_pk, r1_spend_lbl0, 20)],
        [(r1_scan, r1_spend, [0], [], 0)],
    )

    lines = [
        "/* Note: this file was autogenerated using tools/gen_secp384k1_silentpayments_vectors.py. Do not edit. */",
        "",
        "#include <stddef.h>",
        "",
        f"#define MAX_INPUTS_PER_TEST_CASE  {MAX_INPUTS_PER_TEST_CASE}",
        f"#define MAX_OUTPUTS_PER_TEST_CASE {MAX_OUTPUTS_PER_TEST_CASE}",
        f"#define MAX_RECIPIENT_ENTRIES_PER_TEST_CASE {MAX_RECIPIENT_ENTRIES_PER_TEST_CASE}",
        f"#define MAX_LABELS_PER_TEST_CASE  {MAX_LABELS_PER_TEST_CASE}",
        f"#define MAX_PERMUTATIONS_PER_SENDING_TEST_CASE {MAX_PERMUTATIONS_PER_SENDING_TEST_CASE}",
        f"#define MAX_RECEIVE_SUBTESTS {MAX_RECEIVE_SUBTESTS}",
        "",
        "struct bip352_recipient_addressdata {",
        "    unsigned char scan_pubkey[49];",
        "    unsigned char spend_pubkey[49];",
        "    size_t count;",
        "};",
        "",
        "struct bip352_receive_subtest {",
        "    /* Given recipient data */",
        "    unsigned char scan_seckey[48];",
        "    unsigned char spend_seckey[48];",
        "    size_t num_to_scan_outputs;",
        "    unsigned char to_scan_outputs[MAX_OUTPUTS_PER_TEST_CASE][48];",
        "    size_t num_labels;",
        "    unsigned int label_integers[MAX_LABELS_PER_TEST_CASE];",
        "",
        "    /* Expected recipient data */",
        "    size_t full_check;",
        "    size_t num_found_output_pubkeys;",
        "    unsigned char found_output_pubkeys[MAX_OUTPUTS_PER_TEST_CASE][48];",
        "    unsigned char found_seckey_tweaks[MAX_OUTPUTS_PER_TEST_CASE][48];",
        "    unsigned char found_signatures[MAX_OUTPUTS_PER_TEST_CASE][96];",
        "};",
        "",
        "struct bip352_test_vector {",
        "    /* Inputs (private keys / public keys + smallest outpoint) */",
        "    size_t num_plain_inputs;",
        "    unsigned char plain_seckeys[MAX_INPUTS_PER_TEST_CASE][48];",
        "    unsigned char plain_pubkeys[MAX_INPUTS_PER_TEST_CASE][49];",
        "    size_t num_taproot_inputs;",
        "    unsigned char taproot_seckeys[MAX_INPUTS_PER_TEST_CASE][48];",
        "    unsigned char xonly_pubkeys[MAX_INPUTS_PER_TEST_CASE][48];",
        "    unsigned char outpoint_smallest[52];",
        "",
        "    /* Given sender data */",
        "    size_t num_outputs;",
        "    size_t num_recipient_entries;",
        "    struct bip352_recipient_addressdata recipient_pubkeys[MAX_RECIPIENT_ENTRIES_PER_TEST_CASE];",
        "",
        "    /* Expected sender data */",
        "    size_t num_output_sets;",
        "    size_t num_recipient_outputs;",
        "    unsigned char recipient_outputs[MAX_PERMUTATIONS_PER_SENDING_TEST_CASE][MAX_OUTPUTS_PER_TEST_CASE][48];",
        "",
        "    size_t num_receive_subtests;",
        "    struct bip352_receive_subtest receive_subtests[MAX_RECEIVE_SUBTESTS];",
        "};",
        "",
        f"#define SECP384K1_SILENTPAYMENTS_NUMBER_TESTVECTORS {len(vectors)}",
        "",
        "static const struct bip352_test_vector bip352_test_vectors[SECP384K1_SILENTPAYMENTS_NUMBER_TESTVECTORS] = {",
    ]

    def fmt_list(arr_bytes, empty='""'):
        if not arr_bytes:
            return f"{{ {empty} }}"
        return "{\n" + "\n".join(f"            {c_arr(b)}," for b in arr_bytes) + "\n        }"

    for idx, (comment, p_sks, p_pks, t_sks, t_xonly, outpoint, rec_specs, out_sets, recv_list) in enumerate(vectors):
        lines.append(f"    /* ----- {comment} ({idx + 1}) ----- */")
        lines.append("    {")
        lines.append(f"        {len(p_sks)},")
        lines.append(f"        {fmt_list([s.to_bytes(48, 'big') for s in p_sks])},")
        lines.append(f"        {fmt_list(p_pks)},")
        lines.append(f"        {len(t_sks)},")
        lines.append(f"        {fmt_list([s.to_bytes(48, 'big') for s in t_sks])},")
        lines.append(f"        {fmt_list(t_xonly)},")
        lines.append(f"        {c_arr(outpoint)},")
        num_outputs = sum(r[2] for r in rec_specs)
        lines.append(f"        {num_outputs},")
        lines.append(f"        {len(rec_specs)},")
        lines.append("        {")
        for ri in range(MAX_RECIPIENT_ENTRIES_PER_TEST_CASE):
            if ri < len(rec_specs):
                lines.append(f"            {{ {c_arr(rec_specs[ri][0])}, {c_arr(rec_specs[ri][1])}, {rec_specs[ri][2]} }},")
            else:
                lines.append('            { "", "", 0 },')
        lines.append("        },")
        if out_sets:
            lines.append(f"        {len(out_sets)},")
            lines.append(f"        {len(out_sets[0])},")
            lines.append("        {")
            for oset in out_sets:
                lines.append("            {")
                for ob in oset:
                    lines.append(f"                {c_arr(ob)},")
                lines.append("            },")
            lines.append("        },")
        else:
            lines.append("        0,")
            lines.append("        0,")
            lines.append('        { { "" } },')

        lines.append(f"        {len(recv_list)},")
        lines.append("        {")
        for scan_sk, spend_sk, to_scan, labels, full_check, f_pks, f_tws, f_sigs in recv_list:
            lines.append("            {")
            lines.append(f"                {c_arr(scan_sk.to_bytes(48, 'big'))},")
            lines.append(f"                {c_arr(spend_sk.to_bytes(48, 'big'))},")
            lines.append(f"                {len(to_scan)},")
            lines.append(f"                {fmt_list(to_scan)},")
            lbl_padded = [str(labels[li]) if li < len(labels) else "0xffffffff" for li in range(MAX_LABELS_PER_TEST_CASE)]
            lines.append(f"                {len(labels)}, {{ {', '.join(lbl_padded)} }},")
            lines.append(f"                {full_check},")
            lines.append(f"                {len(f_pks)},")
            if full_check:
                lines.append(f"                {fmt_list(f_pks)},")
                lines.append(f"                {fmt_list(f_tws)},")
                lines.append(f"                {fmt_list(f_sigs)},")
            else:
                lines.append('                { "" },')
                lines.append('                { "" },')
                lines.append('                { "" },')
            lines.append("            },")
        for _ in range(len(recv_list), MAX_RECEIVE_SUBTESTS):
            lines.append('            { "", "", 0, {""}, 0, {0}, 0, 0, {""}, {""}, {""} },')
        lines.append("        },")
        lines.append("    },")

    lines.append("};")
    lines.append("")

    if "--stdout" in sys.argv[1:]:
        sys.stdout.write("\n".join(lines))
        return

    with open("src/modules/silentpayments/vectors.h", "w") as f:
        f.write("\n".join(lines))

    print("Wrote src/modules/silentpayments/vectors.h")
    print("BOB_SCAN:", c_arr(bob_scan_pk))
    print("BOB_SPEND:", c_arr(bob_spend_pk))
    print("CAROL_SCAN:", c_arr(carol_scan_pk))
    print("CAROL_SPEND:", c_arr(carol_spend_pk))
    print("BOB_OUTPUT:", c_arr(bob_output))
    print("CAROL_OUTPUT_ONE:", c_arr(carol_output_one))
    print("CAROL_OUTPUT_TWO:", c_arr(carol_output_two))
    print("SMALLEST_OUTPOINT:", c_arr(smallest_outpoint))
    print("ALICE_SECKEY:", c_arr(alice_sk.to_bytes(48, "big")))
    print("OUTPUT_TWEAK:", c_arr(output_tweak))
    print("MALFORMED_SPEND_KEY:", c_arr(malformed_spend_key))
    print("EXPECTED_LABELED_SPEND:", c_arr(expected_labeled_spend))
    print("MSG48:", c_arr(msg48))
    print("AUX48:", c_arr(aux48))


if __name__ == "__main__":
    main()
