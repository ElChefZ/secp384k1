# `libsecp384k1` Implementation & Migration Plan

This document specifies the end-to-end cryptographic, mathematical, and software architecture plan for porting `libsecp256k1` (256-bit ECC, ~128-bit classical security) to **`libsecp384k1`** (384-bit ECC, ~192-bit classical security).

---

## 1. Scope & Fixed Design Decisions

1. **Target Security Level:** ~192-bit classical ECDLP security over a 384-bit prime field $\mathbb{F}_p$ with prime-order group $n < 2^{384}$ (cofactor $h = 1$).
2. **Curve Family:** A custom 384-bit $j$-invariant $0$ (Koblitz / Gallant–Lambert–Vanstone) short Weierstrass curve
   $$E(\mathbb{F}_p): y^2 = x^3 + b$$
   generated via a rigid, reproducible **Nothing-Up-My-Sleeve (NUMS)** search. Preserving $a = 0$ retains `libsecp256k1`'s complete/Jacobian group formulas, GLV endomorphism speedup, and `ellswift` decoding algebra.
3. **Hash Primitive:** Replace internal `SHA-256` (128-bit collision resistance, 32-byte output) with **`SHA-384`** (192-bit collision resistance, 48-byte output, built on the 64-bit `SHA-512` compression function with 128-byte blocks).
4. **API Rename & Module Coverage:** Rename public symbols, types, macros, headers, and build artifacts from `secp256k1` / `SECP256K1` to `secp384k1` / `SECP384K1`, and port **all 7 optional modules**:
   - `ecdh`
   - `recovery`
   - `extrakeys`
   - `schnorrsig` (48-byte / SHA-384 analog of BIP-340)
   - `musig` (48-byte / SHA-384 analog of BIP-327 MuSig2)
   - `ellswift` (96-byte / SHA-384 analog of BIP-324 ElligatorSwift)
   - `silentpayments` (48-byte / SHA-384 analog of BIP-352 Silent Payments)

### 1.1 Minimal-Deviation & Auditability Principles

To maximize reviewer confidence and preserve every security guarantee already vetted in `libsecp256k1`:

- **Zero New Algorithms or Implementation Concepts in `src/`:** Every data representation, arithmetic algorithm, and side-channel countermeasure stays **1-to-1 structurally isomorphic** to `libsecp256k1`: radix-52 (`uint64_t`) and radix-26 (`uint32_t`) lazy-reduced field limbs with explicit `magnitude` bounds; packed `uint64_t` / `uint32_t` scalars with 3-fold $2^{384}-n$ reduction; Bernstein–Yang half-delta `SafeGCD` and `posdivsteps` Jacobi; identical $a = 0$ Jacobian/affine group formulas; Eisenstein lattice GLV decomposition with fixed-point Babai rounding; Hamburg signed-digit `ecmult_const`, multi-comb `ecmult_gen` with projective + scalar blinding, and Strauss/Pippenger WNAF `ecmult`; and unmodified RFC 6979, ECDSA, BIP-340, MuSig2, ElligatorSwift, and Silent Payments protocol flows.
- **Offline Proofs Add Zero Runtime Complexity:** Primality certificates, twist-security checks, MOV/Cheon factorizations, and NUMS derivations live strictly in `sage/` and `tools/` — they add zero lines of C code or new branches to the library.
- **Irreducible Cryptographic Delta:** Only two assumptions scale to reach ~192-bit security, both staying within the **exact same primitive families** already used by `libsecp256k1`:
  1. *Concrete group instance:* `secp384k1` ($j = 0$, $p \equiv 7 \pmod{12}$, prime order, $D = -3$) in place of `secp256k1`.
  2. *SHA-2 word width:* FIPS 180-4 `SHA-384` (64-bit SHA-2) in place of `SHA-256` (32-bit SHA-2) — required because 256-bit hashes cap signature collision resistance at 128 bits, cannot sample unbiased 384-bit nonces in a single output, and fall short of the $2\lambda = 384$-bit Random Oracle challenge space required by Schnorr/MuSig2 proofs.
- **Isolated Mechanical Rename Commit (Applied After Logic Porting):** Port all 384-bit arithmetic, tests, and all 7 optional modules in-place under existing `secp256k1_*` names first (Milestones M1–M6) so every logic commit produces a minimal, surgical `git diff` directly comparable against upstream `master`; then apply the global `secp256k1` $\rightarrow$ `secp384k1` identifier/file rename in **one dedicated, script-reproducible commit with zero logic edits** (Milestone M7).

---

## 2. Phase 1: Rigid ("Nothing-Up-My-Sleeve") Curve & Constant Selection

### 2.1 Algebraic Requirements & Subtle Pitfalls

Designing a 384-bit $j = 0$ curve compatible with `libsecp256k1`'s algorithms requires enforcing six mathematical constraints simultaneously. Omitting any of the last four causes subtle correctness or security failures:

1. **Field Congruence $p \equiv 7 \pmod{12}$:**
   - $p \equiv 1 \pmod 3$ ensures $\mathbb{F}_p^\times$ contains a primitive cube root of unity $\beta$ ($\beta^2 + \beta + 1 \equiv 0 \pmod p$) for the GLV endomorphism $\phi(x, y) = (\beta x, y)$, and satisfies the $q \equiv 1 \pmod 3$ precondition of `ellswift` (`doc/ellswift.md`, Section 2).
   - $p \equiv 3 \pmod 4$ enables constant-time square roots via a single exponentiation $a^{(p+1)/4} \bmod p$ (`secp384k1_fe_sqrt`), which also guarantees that the computed root is itself a quadratic residue.
2. **Single-Limb Pseudo-Mersenne Shape $p = 2^{384} - c$ with $c < 2^{26}$:**
   - `secp256k1` used $p = 2^{256} - 2^{32} - 977$, whose reduction constant $2^{32} + 977$ spans two 26-bit limbs on 32-bit platforms (`t0 += x * 0x3D1UL; t1 += (x << 6);` in `src/field_10x26_impl.h`).
   - Choosing pure Crandall/pseudo-Mersenne form $p = 2^{384} - c$ with $c < 2^{26}$ means $2^{384} \equiv c \pmod p$ fits in **a single limb** on *both* 64-bit (`8x52`, $c < 2^{52}$) and 32-bit (`15x26`, $c < 2^{26}$) backends, simplifying multiplication folding and final normalization to single-limb comparisons.
3. **Strict 384-Bit Scalar Bound ($n < 2^{384}$):**
   - By Hasse's theorem, $\#E(\mathbb{F}_p) = n = p + 1 - t$ with $|t| \le 2\sqrt{p} \approx 2^{193}$.
   - If $t \le c$, then $n \ge 2^{384}$, causing scalars in $[2^{384}, n)$ to overflow 48-byte big-endian encodings (`b48`), `6x64`/`12x32` limb structs, and `COMB_RANGE = 384`. We must require $t > c$.
4. **GLV Lattice & Babai Multiplier Bound ($t > \lfloor\sqrt{p}\rfloor + 2$):**
   - Using Cornacchia / Eisenstein decomposition $4p = t^2 + 3c_{\text{tof}}^2$ (`sage/gen_split_lambda_constants.sage`), the Babai rounding multipliers in `scalar_split_lambda` are:
     $$B_2 = \frac{t - c_{\text{tof}}}{2} - 1, \quad -B_1 = c_{\text{tof}}, \quad G_1 = \operatorname{round}\!\left(\frac{2^{576} B_2}{n}\right), \quad G_2 = \operatorname{round}\!\left(\frac{2^{576} (-B_1)}{n}\right)$$
   - If $0 < t \le \sqrt{p}$, then $3c_{\text{tof}}^2 = 4p - t^2 \ge 3p \implies c_{\text{tof}} \ge \sqrt{p} \approx 2^{192}$, which makes $B_2 \le 0$ ($G_1 < 0$), causes $G_2$ to overflow 384 bits ($G_2 > n$), and allows decomposed half-scalars to exceed $2^{192}$.
   - Enforcing **$t > \lfloor\sqrt{p}\rfloor + 2$** guarantees $c_{\text{tof}} < \sqrt{n} < 2^{192}$, $0 < G_1 < n$, $0 < G_2 < n$, and $|r_1|, |r_2| < \sqrt{n} < 2^{192}$ for all $k \in [0, n)$.
5. **Optimal Quadratic Twist Security ($n' = 3 \cdot q_{\text{twist}}$ with $q_{\text{twist}}$ Prime):**
   - Whenever $p \equiv 7 \pmod{12}$ and $n = p + 1 - t$ is prime ($n > 3$), the GLV eigenvalue existence forces $n \equiv 1 \pmod 3 \implies t \equiv 1 \pmod 3$.
   - Consequently, the quadratic twist $E'(\mathbb{F}_p): y^2 = x^3 - b$ has order:
     $$n' = p + 1 + t \equiv 1 + 1 + 1 \equiv 0 \pmod 3$$
     identically (witnessed by the $\mathbb{F}_p$-rational 3-torsion subgroup $\{\mathcal{O}, (0, \pm\sqrt{-b})\}$ on $E'$).
   - Thus $n'$ can *never* be prime; the **theoretical minimum twist cofactor is $h' = 3$**. Requiring $n' = 3 \cdot q_{\text{twist}}$ with $q_{\text{twist}}$ a 383-bit prime yields **~191.2-bit twist security** (eliminating `secp256k1`'s composite-twist weakness under SafeCurves criteria).
6. **ECDLP Side-Condition Checks:**
   - Cofactor $h = 1$ ($n$ prime), non-anomalous ($t \neq 1$, $n \neq p$), and large MOV embedding degree ($\operatorname{ord}_n(p) > 10{,}000$ and $\operatorname{ord}_{q_{\text{twist}}}(p) > 10{,}000$; in practice $\approx n - 1$).
   - *(Inherent property: all $j = 0$ curves have CM discriminant $D = -3$, trading $\frac{1}{2}\log_2(6) \approx 1.29$ bits of Pollard-rho security for the GLV endomorphism speedup, leaving ~190.7 bits of classical security.)*

### 2.2 Deterministic NUMS Search Algorithm

To ensure zero degrees of freedom ("nothing up my sleeve"), `(p, b, G)` are defined as **the unique first output** of the following deterministic procedure:

1. Iterate positive integers $c = 9, 21, 33, \dots$ ($c \equiv 9 \pmod{12}$, so $p = 2^{384} - c \equiv 7 \pmod{12}$).
2. Test whether $p = 2^{384} - c$ is prime. If not, continue.
3. Solve $4p = A^2 + 3B^2$ ($A, B > 0$) via Cornacchia's algorithm in $O(\log^2 p)$ steps.
4. Enumerate the six sextic-twist Frobenius traces $t \in \{\pm A, \pm\frac{A + 3B}{2}, \pm\frac{A - 3B}{2}\}$, keeping the set $\mathcal{T}_{\text{valid}}$ of traces that satisfy **all** of:
   - $t > \lfloor\sqrt{p}\rfloor + 2$
   - $n = p + 1 - t$ is prime and $c_{\text{tof}} = +\sqrt{(4p - t^2)/3} < \lfloor\sqrt{n}\rfloor$
   - Exact rational Babai GLV error bounds (`src/scalar_impl.h`, Lemmas 3–4): with $A_1 = \frac{t - c_{\text{tof}}}{2} - 1$, $B_1 = -c_{\text{tof}}$, $A_2 = \frac{t + c_{\text{tof}}}{2} - 1$, $B_2 = \frac{t - c_{\text{tof}}}{2} - 1$, $G_1 = \operatorname{round}(2^{576} B_2 / n)$, $G_2 = \operatorname{round}(2^{576} (-B_1) / n)$, and $\epsilon_1 = 2^{384}|G_1/2^{576} - B_2/n|$, $\epsilon_2 = 2^{384}|G_2/2^{576} - (-B_1)/n|$, both $A_1 \epsilon_1 + A_2 \epsilon_2 < \frac{1}{2}$ and $(-B_1)\epsilon_1 + B_2 \epsilon_2 < \frac{1}{2}$ hold
   - $n' = p + 1 + t$ satisfies $3 \mid n'$ and $q_{\text{twist}} = n' / 3$ is prime
   - $\operatorname{ord}_n(p) > 10{,}000$ and $\operatorname{ord}_{q_{\text{twist}}}(p) > 10{,}000$ (strengthened in Section 2.4 to exact SafeCurves MOV proof $\ge (n-1)/100$).
5. **Unambiguous $b$ Tie-Breaking:** If $\mathcal{T}_{\text{valid}}$ is non-empty at this minimal $c$, iterate $b = 1, 2, 3, \dots$ and pick the **smallest positive integer $b$** whose curve $E_b: y^2 = x^3 + b$ has order $\#E_b(\mathbb{F}_p) = p + 1 - t$ for some $t \in \mathcal{T}_{\text{valid}}$ (verified by lifting the smallest $x \ge 1$ with $(x^3 + b)^{(p-1)/2} \equiv 1 \pmod p$ and checking $(p + 1 - t) \cdot P = \mathcal{O}$), and halt.
6. **Base Point $G$:** Iterate `ctr = 0, 1, 2, ...`, compute `gx = int.from_bytes(SHA384(f"secp384k1 generator:{ctr}"), "big")`, and select the first `ctr` with $0 < g_x < p$ where $g_x^3 + b$ is a square mod $p$, taking the unique **even** root $g_y \in [0, p)$ (`gy & 1 == 0`, matching `secp256k1`'s even-$G_y$ convention).
7. **Canonical Endomorphism $(\beta, \lambda)$ & $\sqrt{-3}$:** Among the two primitive cube roots of unity in $\mathbb{Z}_n^\times$, pick $\lambda$ such that $A_1 + \lambda B_1 \equiv 0 \pmod n$ for positive $c_{\text{tof}} = +\sqrt{(4p - t^2)/3}$, and pick the unique $\beta \in \mathbb{F}_p^\times$ satisfying $\lambda G = (\beta G_x, G_y)$. For `ellswift`, define the canonical square root of $-3$ as the unique quadratic residue $c_0 = (-3)^{(p+1)/4} \bmod p$ (matching `secp256k1`).

### 2.3 Pre-Verified Canonical `secp384k1` Domain Parameters

Executing the deterministic algorithm in Section 2.2 yields the unique first solution at **`c = 25,454,517` (`0x18467b5`, 25 bits)** and **`b = 10`** (cross-verified with OpenSSL primality tests):

| Parameter | Value | Notes |
| :--- | :--- | :--- |
| **Field prime $p$** | `0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe7b984b` | $2^{384} - \text{0x18467b5}$, $p \equiv 7 \pmod{12}$ |
| **Curve equation** | $y^2 = x^3 + 10$ (`a = 0, b = 10`) | Cofactor $h = 1$ |
| **Group order $n$** | `0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467` | 384-bit prime ($n < 2^{384}$) |
| **$2^{384} - n$** | `0x17918cb8e72fa829f7198ee9e6b694b66c4822238e4c2eb99` | 193 bits (`N_C_3 = 1`, exact analog of `secp256k1`) |
| **$p - n$** | `0x17918cb8e72fa829f7198ee9e6b694b66c4822238e33e83e4` | For `ecdsa_const_p_minus_order` |
| **Twist prime $q_{\text{twist}}$** | `0x555555555555555555555555555555555555555555555555d30843da265380dfd0884f8a23cdc3ccec2b60bda0935ebb` | $n' = 3 \cdot q_{\text{twist}}$ ($h' = 3$, ~191.2-bit twist security) |
| **Generator $G_x$** | `0xa7b1e206f9d3d7f8a4f19de3de57a6692a6877201701c7af742de371bcbba9c4e77634f3ff4ad0c4a2ba9c395c21b3b7` | `SHA384("secp384k1 generator:2")` |
| **Generator $G_y$** | `0xb0e851823f76687991bef698cf98c23c01a852af26ff38e5fb3bf83731a9ae40599818792cf1a1952592789ca35e1abc` | Even $y$-coordinate |
| **Endomorphism $\beta$** | `0xfd555c6a4f68ff0c6d755a8354984168edfc9a3e962a52f171bf6ebe1418be85c51d1e52a9ff5c4fdf2e645920891f0d` | $\beta^3 \equiv 1 \pmod p$ |
| **Endomorphism $\lambda$** | `0x6417e77252cbc928b6a90cd652f36bb0b64eed39bcd29d27074e3e536baf28a67554cde7aae22ad4d7451e986aa807c8` | $\lambda G = (\beta G_x, G_y)$ |
| **GLV `-B1`** | `0x000000000000000000000000000000000000000000000000c7f39dec4ac71177d943d2b00d532c63d045304ad6b77699` | 192 bits ($< \sqrt{n}$) |
| **GLV `-B2 mod n`** | `0xfffffffffffffffffffffffffffffffffffffffffffffffe2e549da078ebc4ccc23c836a658ba517c15f64d014f98dc2` | $n - B_2$ |
| **GLV `G1`** | `0x589296d11419b893cc2a8df72f0b0f817a1e78f7064386a58278744590e329a67f37ef7adc72ed42055b165f78a37a92` | $\operatorname{round}(2^{576} B_2 / n)$, 383 bits |
| **GLV `G2`** | `0xc7f39dec4ac71177d943d2b00d532c63d045304ad6b7769a2689216539704a0228bfb509907ec54bb387d2ceaa0b4a23` | $\operatorname{round}(2^{576} (-B_1) / n)$, 384 bits ($< n$) |
| **GLV `k1_bound`** | `0xbc8c65c7397d414fb8cc774f35b4a5b36241111c719f41f2` | $(A_1 + A_2 + 1)/2 < 2^{192}$ ($A_1\epsilon_1 + A_2\epsilon_2 \approx 0.404 < 0.5$) |
| **GLV `k2_bound`** | `0x90431a5eaf706505d2b730539e2f1df2a531d4a0ee7d7ea0` | $(-B_1 + B_2)/2 + 1 < 2^{192}$ ($(-B_1)\epsilon_1 + B_2\epsilon_2 \approx 0.412 < 0.5$) |
| **`ellswift` $c_0 = \sqrt{-3}$** | `0xfaaab8d49ed1fe18daeab506a93082d1dbf9347d2c54a5e2e37edd7c28317d0b8a3a3ca553feb89fbe5cc8b24296a5d0` | $(-3)^{(p+1)/4} \bmod p$ (note $c_1 = (c_0 - 1)/2 = \beta$) |
| **`p^-1 mod 2^62` / `2^30`** | `0x0f2954b7e1117163` / `0x21117163` | For `modinv64` / `modinv32` field inversion |
| **`n^-1 mod 2^62` / `2^30`** | `0x25d8be43144ec757` / `0x144ec757` | For `modinv64` / `modinv32` scalar inversion |

### 2.4 Formal Curve Security Proof Checklist (SafeCurves + Attack Resistance)

Finding candidate parameters with Miller–Rabin and Cornacchia is necessary but **not sufficient** to *prove* curve security. Milestone M1 must generate and commit a self-verifying security proof bundle (`sage/prove_secp384k1_security.sage` + `tools/verify_secp384k1_certs.py`) establishing all seven cryptographic guarantees:

1. **Deterministic Primality Certificates (Zero Probabilistic Trust):**
   - Miller–Rabin and `openssl prime` are probabilistic compositeness tests, not proofs.
   - Generate and commit **verifiable primality certificates** (Pratt / Pocklington–Lehmer $N \mp 1$ partial-factorization certificates or Atkin–Morain ECPP certificates via Sage `pari.isprime(x, 2)` / Primo) for **$p$**, **$n$**, and **$q_{\text{twist}}$**, together with a short standalone verifier script in `tools/verify_secp384k1_certs.py`.
2. **Exact SafeCurves MOV / Frey–Rück Embedding-Degree Proof:**
   - Rather than merely checking $p^k \not\equiv 1 \pmod n$ up to $k = 10{,}000$, factor $n - 1$ and $q_{\text{twist}} - 1$ (via ECM/MPQS in Sage/PARI) far enough to extract large prime divisors (or complete factorizations) and **prove** $\operatorname{ord}_n(p) \ge (n - 1)/100$ and $\operatorname{ord}_{q_{\text{twist}}}(p) \ge (q_{\text{twist}} - 1)/100$, ruling out pairing/index-calculus transfers.
3. **Trace / Anomalous / Supersingular / GHS Weil-Descent Immunity:**
   - Prove $p$ is prime (ruling out GHS Weil descent over extension fields), $p \nmid t$ (ordinary, non-supersingular), and $t \neq 1 \implies n \neq p$ (immune to Smart–Satoh–Araki–Semaev linear-time $p$-adic anomalous curve attacks).
4. **Pollard-Rho & GLV Automorphism Exact Bit-Security Proof:**
   - Document the exact expected Pollard-rho cost accounting for the 6-element automorphism group $\langle -\operatorname{id}, \phi \rangle$ ($D = -3$):
     $$\log_2\!\left(\sqrt{\frac{\pi n}{12}}\right) \approx \mathbf{190.70\text{ bits}} \quad\text{on } E(\mathbb{F}_p), \qquad \log_2\!\left(\sqrt{\frac{\pi q_{\text{twist}}}{12}}\right) \approx \mathbf{189.91\text{ bits}} \quad\text{on } E'(\mathbb{F}_p)$$
   - Document why SafeCurves' CM discriminant heuristic ($|D| > 2^{100}$) fails by design for *every* $j = 0$ GLV curve (`secp256k1` included, $D = -3$), and cite current cryptanalytic state of the art showing CM discriminant size gives only the $\sqrt{6}$ automorphism speedup and no subexponential ECDLP attack.
5. **Brown–Gallant–Cheon ($n \pm 1$ Auxiliary-Input DLP) Audit:**
   - Factor $n - 1$, $n + 1$, $q_{\text{twist}} - 1$, and $q_{\text{twist}} + 1$ enough to verify there are no pathological smooth divisors of size $\approx n^{1/3}$ that could accelerate Cheon's attack in protocols using polynomial secret sharing, batch tweaking, or repeated key derivations (`musig`, `silentpayments`). *(Initial trial factoring up to $200{,}000$ already confirms only tiny factors: $n - 1 = 2 \cdot 3 \cdot 5 \cdot 19 \cdot 15013 \cdot C_{361\text{b}}$ and $n + 1 = 2^3 \cdot 37 \cdot 59 \cdot 8101 \cdot C_{357\text{b}}$; full ECM factorization will complete this proof in M1.)*
6. **Complete Twist & Invalid-Curve Threat Model:**
   - Record the prime factorizations of all **six** sextic twist orders over $\mathbb{F}_p$, proving that every $x \in \mathbb{F}_p$ lifts either to $E(\mathbb{F}_p)$ ($h = 1$, 190.7-bit security) or to its quadratic twist $E'(\mathbb{F}_p)$ ($h' = 3$, 189.9-bit security).
   - **Critical $a = 0$ invalid-curve invariant (Biehl–Meyer–Müller):** Because `gej_double` and `gej_add_*` for $a = 0$ never reference $b$, arbitrary off-curve points $(x, y)$ lie on $y^2 = x^3 + (y^2 - x^3)$ with potentially smooth order. Prove by code audit and negative tests that **every** point deserialization / lift entry point (`ge_set_xo_var`, `ge_parse49`, `ge_parse_with_hybrid97`, `ellswift_decode`) enforces $y^2 \equiv x^3 + 10 \pmod p$ and rejects infinity where required, and that `secp384k1_pubkey` cannot be constructed without passing curve validation.
7. **NUMS Rigidity & Zero-Entropy Audit:**
   - Prove that zero unexplained seeds or tunable degrees of freedom exist: $p$ and $b$ are the unique lexicographically minimal solution to Section 2.2, and $G$ is hashed from ASCII `"secp384k1 generator:2"` via FIPS 180-4 `SHA-384`.

### 2.5 Master Inventory of All Derived Constants Across the Codebase

Every constant below **must be machine-generated from a single source of truth** (`tools/gen_secp384k1_params.py` + `sage/secp384k1_params.sage`) with automated `assert` proofs — never hand-computed:

| Category | Target File(s) | Exact Constants to Generate & Prove |
| :--- | :--- | :--- |
| **Field prime & reduction** | `src/field_8x52*.h`, `src/field_15x26*.h` | Normalized $p$ limb masks, Crandall constant `C0 = 0x18467b5`, `fe_sqrt` addition chain for $(p+1)/4$ |
| **Field SafeGCD** | `src/field_8x52_impl.h`, `src/field_15x26_impl.h` | `secp384k1_const_modinfo_fe` (`signed62[7]` + `p^-1 mod 2^62`, and `signed30[13]` + `p^-1 mod 2^30`) |
| **Endomorphism $\beta$** | `src/field.h` | `secp384k1_const_beta` (12 $\times$ 32-bit `FE_CONST` words) |
| **Curve & exhaustive groups** | `src/group_impl.h`, `src/scalar_impl.h` | `SECP384K1_B = 10`, `SECP384K1_G`, plus small-order subgroups `SECP384K1_G_ORDER_{7,13,199}` (or nearest valid GLV subgroup orders over $p$), their `SECP384K1_B` values, and `EXHAUSTIVE_TEST_LAMBDA` |
| **Scalar order & reduction** | `src/scalar_6x64_impl.h`, `src/scalar_12x32_impl.h` | `N_0..N_5` / `N_0..N_11`, complement $2^{384}-n$ (`N_C_0..N_C_3`), half-order $\lfloor n/2 \rfloor$ (`N_H_0..N_H_5` / `N_H_0..N_H_11`) |
| **Scalar SafeGCD** | `src/scalar_6x64_impl.h`, `src/scalar_12x32_impl.h` | `secp384k1_const_modinfo_scalar` (`signed62[7]` + `n^-1 mod 2^62`, and `signed30[13]` + `n^-1 mod 2^30`) |
| **GLV decomposition** | `src/scalar_impl.h`, `src/tests.c` | `secp384k1_const_lambda`, `minus_b1`, `minus_b2`, `g1`, `g2`, `k1_bound`, `k2_bound`, and Babai rounding edge-case test scalar `SPECIAL = 2^575 // G2 + 1` |
| **ECDSA overflow** | `src/ecdsa_impl.h` | `secp384k1_ecdsa_const_order_as_fe` ($n$ in $\mathbb{F}_p$) and `secp384k1_ecdsa_const_p_minus_order` ($p - n$ in $\mathbb{F}_p$) |
| **`ecmult_const` offsets** | `src/ecmult_const_impl.h` | `S_OFFSET = 2^192`, `secp384k1_ecmult_const_K = (2^l - 2^193 - 1)*(1 + lambda) mod n` for $l \in \{193, 194, 195, 196, 198\}$ |
| **Precomputed tables** | `src/precomputed_ecmult*.c` | Regenerated odd-multiples of $G$ and $\lambda G$ (`precompute_ecmult`), and signed multi-comb tables (`precompute_ecmult_gen`) |
| **SHA-384 & `selftest`** | `src/hash_impl.h`, `src/selftest.h` | FIPS 180-4 SHA-384 64-bit IVs (`8` words), SHA-512 round constants `K[80]`, and FIPS 180-4 SHA-384 self-test vector |
| **All 14 `TaggedHash384` prefixes + `ZERO_MASK`** | `schnorrsig`, `musig`, `ellswift`, `silentpayments` | Precomputed 96-byte `SHA384(tag) || SHA384(tag)` prefixes (`bytes = 96`, exact unmodified BIP-340 formula) for explicit `-384` domain tags: `"BIP0340-384/nonce"`, `"BIP0340-384/aux"`, `"BIP0340-384/challenge"`, 48-byte `ZERO_MASK = TaggedHash384("BIP0340-384/aux", 0x00^48)`; `"KeyAgg-384 list"`, `"KeyAgg-384 coefficient"`, `"MuSig-384/aux"`, `"MuSig-384/nonce"`, `"MuSig-384/noncecoef"`; `"secp384k1_ellswift_encode"`, `"secp384k1_ellswift_create"`, `"bip324_ellswift_xonly_ecdh_384"`; `"BIP0352-384/Inputs"`, `"BIP0352-384/SharedSecret"`, `"BIP0352-384/Label"` |
| **`ellswift` $\mathbb{F}_p$ roots** | `src/modules/ellswift/main_impl.h` | `secp384k1_ellswift_c1..c4` derived from $c_0 = (-3)^{(p+1)/4} \bmod p$ |

---

## 3. Phase 2: Core Arithmetic, SafeGCD & Group Multiplication (`src/`)

### 3.1 Field Representation ($\mathbb{F}_p$)

| Component | Current (`secp256k1`) | Target (`secp384k1`) | Design Notes |
| :--- | :--- | :--- | :--- |
| **64-bit limb struct** | `field_5x52.h` (`uint64_t n[5]`) | `field_8x52.h` (`uint64_t n[8]`) | $7 \times 52 + 20 = 384$ bits. Limbs `n[0..6]` hold 52 bits; top limb `n[7]` holds 20 bits (44 bits of top headroom; 12+ bits of lazy-reduction headroom per limb in 128-bit accumulators). |
| **64-bit storage** | `uint64_t n[4]` (32 bytes) | `uint64_t n[6]` (48 bytes) | Packed 384-bit storage (`SECP384K1_FE_STORAGE_CONST` takes 12 `uint32_t` words `d11..d0`). |
| **32-bit limb struct** | `field_10x26.h` (`uint32_t n[10]`) | `field_15x26.h` (`uint32_t n[15]`) | $14 \times 26 + 20 = 384$ bits. Limbs `n[0..13]` hold 26 bits; top limb `n[14]` holds 20 bits. |
| **32-bit storage** | `uint32_t n[8]` (32 bytes) | `uint32_t n[12]` (48 bytes) | Packed 384-bit storage for 32-bit platforms. |
| **Reduction constant** | $R_0 = \text{0x1000003D1}$ | $C_0 = \text{0x18467B5}$ | Single-limb folding: `x = t7 >> 20; t0 += x * 0x18467B5ULL` (64-bit) and `x = t14 >> 20; t0 += x * 0x18467B5UL` (32-bit). |
| **Serialization** | `fe_set_b32_*` / `fe_get_b32` | `fe_set_b48_*` / `fe_get_b48` | Big-endian 48-byte field element encoding/decoding. |
| **ARM32 external ASM** | `src/asm/field_10x26_arm.s` | Remove permanently | Pure portable C (`C90 + __int128`) policy: delete `src/asm/field_10x26_arm.s` and ARM32 ASM build glue (`CMakeLists.txt`, `configure.ac`). |

**Field Square Root (`secp384k1_fe_sqrt` in `src/field_impl.h`):**
- Because $p \equiv 3 \pmod 4$, $\sqrt{a} = a^{(p+1)/4} \bmod p$, where:
  $$\frac{p + 1}{4} = 2^{382} - 6{,}363{,}629 = \texttt{0x3fff...ffff9ee613}$$
- Binary structure of $(p+1)/4$: a single contiguous **359-bit block of `1`s** (`bits 381..23`), followed by the 23-bit tail `0b001_1110_1110_0110_0001_0011` (`0x1ee613`).
- Build an addition chain for $x_{359} = a^{2^{359}-1}$ (`1 -> 2 -> 4 -> 5 -> 10 -> 20 -> 22 -> 44 -> 88 -> 176 -> 179 -> 358 -> 359` in 12 multiplications + 358 squarings), followed by 23 squarings and windowed/small-block multiplies for the 23-bit tail (~381 squarings + ~16 multiplications total).
- Verify input/output magnitude bounds (`SECP384K1_FE_VERIFY_MAGNITUDE`) across `field_impl.h` and `group_impl.h`.

### 3.2 Scalar Representation ($\mathbb{Z}_n$)

| Component | Current (`secp256k1`) | Target (`secp384k1`) | Design Notes |
| :--- | :--- | :--- | :--- |
| **64-bit scalar** | `scalar_4x64.h` (`uint64_t d[4]`) | `scalar_6x64.h` (`uint64_t d[6]`) | `SECP384K1_SCALAR_CONST(d11..d0)`. |
| **32-bit scalar** | `scalar_8x32.h` (`uint32_t d[8]`) | `scalar_12x32.h` (`uint32_t d[12]`) | Portable 32-bit backend using `uint64_t` wide multiplies. |
| **Order tail $2^{384} - n$** | `N_C_0, N_C_1, N_C_2 = 1` (129b) | `N_C_0, N_C_1, N_C_2, N_C_3 = 1` (193b) | Exact structural match to `scalar_4x64_impl.h`: `scalar_mul_512` / `scalar_reduce_512` generalize directly to **`scalar_mul_768` / `scalar_reduce_768`** (12 `uint64_t` intermediate limbs reduced in 3 folds). |
| **x86_64 inline ASM** | `USE_ASM_X86_64` in `scalar_4x64_impl.h` | Remove permanently | Pure portable C (`C90 + __int128`) policy: remove x86_64 inline scalar assembly and `--with-asm` / `SECP384K1_ASM` build options for minimal attack surface and straightforward auditing. |
| **GLV split** | `scalar_split_lambda` (384-bit shift) | `scalar_split_lambda` (**576-bit** shift) | `scalar_mul_shift_var` computes `round(k * G_i / 2^576)` (extracting bit 575 for rounding + bits `576..959` of the 768-bit product). |

### 3.3 SafeGCD Modular Inversion & Jacobi (`src/modinv64*`, `src/modinv32*`)

| Parameter | Current (256-bit) | Target (384-bit) | Mathematical Justification |
| :--- | :--- | :--- | :--- |
| **`modinv64` limbs** | `int64_t v[5]` ($5 \times 62 = 310$b) | `int64_t v[7]` ($7 \times 62 = 434$b) | Top limb `v[6]` holds 12 magnitude bits + 52 sign/overflow bits, cleanly accommodating $(-2M, M)$. |
| **`modinv64` ctime loop** | `10` iters $\times 59 = 590$ divsteps | **`15` iters $\times 59 = 885$ divsteps** | Half-delta SafeGCD bound: $\lfloor(45907 \times 384 + 26313)/19929\rfloor = 885$. |
| **`modinv64_var` max** | `12` iters $\times 62 = 744$ ($\ge 741$) | **`19` iters $\times 62 = 1178$ ($\ge 1110$)** | Full-delta Bernstein–Yang bound: $\lfloor(49 \times 384 + 57)/17\rfloor = 1110$. |
| **`modinv32` limbs** | `int32_t v[9]` ($9 \times 30 = 270$b) | `int32_t v[13]` ($13 \times 30 = 390$b) | $12 \times 30 + 24 = 384$ bits; top limb `v[12]` leaves 8 sign/headroom bits for $(-2M, M)$. |
| **`modinv32` ctime loop** | `20` iters $\times 30 = 600$ ($\ge 590$) | **`30` iters $\times 30 = 900$ ($\ge 885$)** | Covers the 885 half-delta divstep bound in 30-step batches. |
| **`modinv32_var` max** | `25` iters $\times 30 = 750$ ($\ge 741$) | **`38` iters $\times 30 = 1140$ ($\ge 1110$)** | Updates `VERIFY_CHECK(++i < 38)` in `modinv32_var`. |

### 3.4 Group Layer & Scalar Multiplication (`src/group*`, `src/ecmult*`)

1. **`src/group_impl.h`:**
   - Replace `SECP256K1_B` (`7`) with `SECP384K1_B` (`10`) and update `SECP384K1_G` and `secp384k1_const_beta`.
   - All `a = 0` Weierstrass Jacobian/affine addition and doubling formulas (`gej_double`, `gej_add_var`, `gej_add_ge`, `gej_add_zinv_var`) remain algebraically identical!
   - Update point serialization helpers: `ge_parse33` $\rightarrow$ `ge_parse49`, `ge_parse_with_hybrid65` $\rightarrow$ `ge_parse_with_hybrid97`, `ge_serialize33` $\rightarrow$ `ge_serialize49`, `ge_serialize65` $\rightarrow$ `ge_serialize97`, `ge_to_bytes` / `ge_from_bytes` (`64` $\rightarrow$ `96` bytes).
2. **`src/ecmult_gen.h` & Precomputed Generator Comb Table:**
   - Set `COMB_RANGE = 384` (non-exhaustive mode).
   - Because `sizeof(secp384k1_ge_storage) == 96` bytes (1.5$\times$ `secp256k1`'s 64 bytes), table memory is `COMB_BLOCKS * 2^(COMB_TEETH - 1) * 96` bytes:
     - Small preset (**`3` KB**): `COMB_BLOCKS = 2, COMB_TEETH = 5` ($2 \times 16 \times 96 = 3{,}072$ bytes, `COMB_SPACING = 39`)
     - Medium/default header preset (**`33` KB**): `COMB_BLOCKS = 11, COMB_TEETH = 6` ($11 \times 32 \times 96 = 33{,}792$ bytes, `COMB_SPACING = 6`)
     - Desktop CMake/Autotools default (**`192` KB**): `COMB_BLOCKS = 64, COMB_TEETH = 6` ($64 \times 32 \times 96 = 196{,}608$ bytes, `COMB_SPACING = 1`)
   - Update `SECP384K1_ECMULT_GEN_KB` valid options in `CMakeLists.txt` and `configure.ac` (`3, 33, 192`, default `192`), and update blinding seed derivation in `ecmult_gen_impl.h` to 48-byte `seed48` + SHA-384.
3. **`src/ecmult_const_impl.h`:**
   - Half-scalars after GLV splitting lie in $(-2^{192}, 2^{192})$, so `S_OFFSET = 2^192` (`d[3] = 1` in `6x64`).
   - Update `ECMULT_CONST_GROUPS = ((193 + ECMULT_CONST_GROUP_SIZE - 1) / ECMULT_CONST_GROUP_SIZE)` (for `GROUP_SIZE = 5`: `39` groups, `ECMULT_CONST_BITS = 195`).
   - Precompute `secp384k1_ecmult_const_K = (2^ECMULT_CONST_BITS - 2^193 - 1) * (1 + LAMBDA) mod n` for `ECMULT_CONST_BITS` $\in \{193, 194, 195, 196, 198\}$.
4. **`src/ecmult_impl.h` & Precomputed Verification Table:**
   - Update `WNAF_BITS` from `128` to **`192`** (matching GLV split bound).
   - Regenerate `src/precomputed_ecmult.c` and `src/precomputed_ecmult_gen.c` using the updated `precompute_ecmult` and `precompute_ecmult_gen` binaries.

---

## 4. Phase 3: Hash Layer Upgrade (`SHA-256` $\rightarrow$ `SHA-384`)

### 4.1 Core `SHA-384` / `HMAC-SHA384` / `RFC6979-HMAC-SHA384` (`src/hash.h`, `src/hash_impl.h`)

- **`secp384k1_sha384` state:**
  - `uint64_t s[8]` (initialized to FIPS 180-4 SHA-384 IVs)
  - `unsigned char buf[128]` (1024-bit block buffer)
  - `uint64_t bytes` (message byte counter; 128-bit length suffix in final padding; outputs 48 bytes = `s[0..5]` in big-endian).
- **Custom compression hook (`include/secp384k1.h`, `src/selftest.h`):**
  - Replace `secp256k1_context_set_sha256_compression` (`uint32_t state[8], const unsigned char chunk64[64]`) with `secp384k1_context_set_sha384_compression` (`uint64_t state[8], const unsigned char chunk128[128]`, i.e. the SHA-512 block compression function), and update `selftest.h` with FIPS 180-4 SHA-384 test vectors.
- **`secp384k1_hmac_sha384` & `secp384k1_rfc6979_hmac_sha384`:**
  - Block size `128` bytes, `v[48]` and `k[48]` state arrays in RFC 6979 (`qlen = 384` bits = 48 bytes; inputs `key48 || msg48`).

### 4.2 Unmodified BIP-340 Tagged Hashes (`TaggedHash384`)

To avoid introducing any custom padding or non-standard tagged-hash construction, keep BIP-340's **exact formula** with $H = \operatorname{SHA384}$:
$$\operatorname{TaggedHash384}(\text{tag}, m) = \operatorname{SHA384}\!\big(\operatorname{SHA384}(\text{tag}) \parallel \operatorname{SHA384}(\text{tag}) \parallel m\big)$$

Because $\operatorname{SHA384}(\text{tag}) \parallel \operatorname{SHA384}(\text{tag})$ is $48 + 48 = 96$ bytes (within SHA-384's 128-byte block), each hardcoded tag initializer simply sets the standard SHA-384 IVs, `memcpy`s the precomputed 96-byte `prefix96` into `hash->buf[0..95]`, and sets `hash->bytes = 96` — introducing **zero** new cryptographic constructions while keeping `ellswift_xdh_hash_function_prefix` (`prefix96`) 1-to-1 equivalent to `libsecp256k1`'s `prefix64`.

---

## 5. Phase 4: Public API, Struct Sizes & Global Rename (`include/`, `src/`)

### 5.1 Header & Symbol Renaming

- Rename all headers under `include/`:
  - `secp256k1.h` $\rightarrow$ `secp384k1.h`
  - `secp256k1_preallocated.h` $\rightarrow$ `secp384k1_preallocated.h`
  - `secp256k1_ecdh.h` $\rightarrow$ `secp384k1_ecdh.h`
  - `secp256k1_recovery.h` $\rightarrow$ `secp384k1_recovery.h`
  - `secp256k1_extrakeys.h` $\rightarrow$ `secp384k1_extrakeys.h`
  - `secp256k1_schnorrsig.h` $\rightarrow$ `secp384k1_schnorrsig.h`
  - `secp256k1_musig.h` $\rightarrow$ `secp384k1_musig.h`
  - `secp256k1_ellswift.h` $\rightarrow$ `secp384k1_ellswift.h`
  - `secp256k1_silentpayments.h` $\rightarrow$ `secp384k1_silentpayments.h`
- Rename `src/secp256k1.c` $\rightarrow$ `src/secp384k1.c` and `libsecp256k1.pc.in` $\rightarrow$ `libsecp384k1.pc.in`.
- Uniformly update width/hash suffixes in public and internal names (`*32` $\rightarrow$ `*48`, `*33` $\rightarrow$ `*49`, `*36` $\rightarrow$ `*52` for Silent Payments outpoints, `*64` $\rightarrow$ `*96`, `*65` $\rightarrow$ `*97`, `*66` $\rightarrow$ `*98`, `*sha256*` $\rightarrow$ `*sha384*` everywhere including `secp384k1_tagged_sha384`, `secp384k1_ecdh_hash_function_sha384`, `secp384k1_schnorrsig_sign48`, and `secp384k1_context_set_sha384_compression`).

### 5.2 Complete Opaque Struct & Wire Format Size Map

| Type / Wire Format | `secp256k1` Size | `secp384k1` Size | Internal Layout Breakdown |
| :--- | :---: | :---: | :--- |
| Secret key / scalar / digest / tweak | 32 B | **48 B** | Big-endian 384-bit scalar or SHA-384 output |
| Compressed pubkey | 33 B | **49 B** | `1B` parity tag (`0x02`/`0x03`) + `48B` $X$ |
| Uncompressed / hybrid pubkey | 65 B | **97 B** | `1B` tag (`0x04`/`0x06`/`0x07`) + `48B` $X$ + `48B` $Y$ |
| X-only pubkey (serialized) | 32 B | **48 B** | `48B` big-endian $X$ (even $Y$) |
| Compact ECDSA / Schnorr sig | 64 B | **96 B** | `48B` $r$ (or $R_x$) + `48B` $s$ |
| Max DER ECDSA sig | 72 B (71 B low-$S$) | **104 B (103 B low-$S$)** | `0x30` + `1B` len ($\le 102 < 128$, short-form!) + two `(0x02, len, <=49B)` ints |
| `secp384k1_pubkey` | `data[64]` | **`data[96]`** | `48B` $X$ + `48B` $Y$ (platform-endian internal bytes) |
| `secp384k1_ecdsa_signature` | `data[64]` | **`data[96]`** | `48B` $r$ + `48B` $s$ |
| `secp384k1_ecdsa_recoverable_signature` | `data[65]` | **`data[97]`** | `48B` $r$ + `48B` $s$ + `1B` `recid` |
| `secp384k1_xonly_pubkey` | `data[64]` | **`data[96]`** | `96B` internal `ge` representation |
| `secp384k1_keypair` | `data[96]` | **`data[144]`** | `48B` secret scalar + `96B` internal pubkey |
| `secp384k1_musig_keyagg_cache` | `data[197]` | **`data[293]`** | `4B` magic + `96B` `pk` + `96B` `second_pk` + `48B` `pks_hash` + `1B` parity + `48B` `tweak` |
| `secp384k1_musig_secnonce` | `data[132]` | **`data[196]`** | `4B` magic + `48B` $k_1$ + `48B` $k_2$ + `96B` `pk` |
| `secp384k1_musig_pubnonce` | `data[132]` | **`data[196]`** | `4B` magic + `96B` $R_1$ + `96B` $R_2$ (wire: **98 B** = $2 \times 49\text{B}$) |
| `secp384k1_musig_aggnonce` | `data[132]` | **`data[196]`** | `4B` magic + `96B` $R_1$ + `96B` $R_2$ (wire: **98 B** = $2 \times 49\text{B}$, `0x00^49` for $\mathcal{O}$) |
| `secp384k1_musig_session` | `data[133]` | **`data[197]`** | `4B` magic + `1B` parity + `48B` `fin_nonce` + `48B` $b$ + `48B` $e$ + `48B` $s_{\text{part}}$ |
| `secp384k1_musig_partial_sig` | `data[36]` | **`data[52]`** | `4B` magic + `48B` scalar (wire: **48 B**) |
| `secp384k1_silentpayments_label` | `data[68]` | **`data[100]`** | `4B` magic + `96B` internal `ge` (wire: **49 B** `in49`/`out49`) |
| `secp384k1_silentpayments_prevouts_summary` | `data[101]` | **`data[149]`** | `4B` magic + `1B` combined + `96B` `prevouts_pubkey_sum` + `48B` `input_hash` |
| `secp384k1_silentpayments_found_output` | `tweak[32]` | **`tweak[48]`** | Plus widened `secp384k1_xonly_pubkey` (`96B`) and `label` (`100B`) |
| Silent Payments outpoint | `36 B` | **`52 B`** | `outpoint_smallest52` (`48B` SHA-384 txid + `4B` vout) |
| ElligatorSwift encoding | 64 B | **96 B** | `48B` big-endian $u$ + `48B` big-endian $t$ |
| Context randomize seed | `seed32` (32 B) | **`seed48` (48 B)** | Passed to `secp384k1_context_randomize` |

---

## 6. Phase 5: Porting All 7 Optional Modules (`src/modules/`)

### 6.1 `ecdh` (`src/modules/ecdh/`)
- Callback `secp384k1_ecdh_hash_function` takes `x48` and `y48`.
- `secp384k1_ecdh_hash_function_sha384` (and `_default`) hashes the 49-byte compressed shared point `(0x02 | (y & 1)) || x48` with `SHA-384`, writing **48 bytes** to `output`.

### 6.2 `recovery` (`src/modules/recovery/`)
- Compact serialization uses `input96` / `output96` + `recid` (`0..3`).
- `recid & 2` handles the $X = r + n < p$ overflow branch: since $p - n = t - 1 \approx 2^{192.6}$, the probability of $X \ge n$ is $\approx 2^{-191.4}$ (tested explicitly via crafted edge-case signatures and exhaustive subgroup tests, using `secp384k1_ecdsa_const_order_as_fe` and `secp384k1_ecdsa_const_p_minus_order`).
- Note: Enable `SECP384K1_ENABLE_MODULE_RECOVERY=ON` in test configurations alongside the other 6 modules.

### 6.3 `extrakeys` (`src/modules/extrakeys/`)
- `xonly_pubkey_parse` / `serialize` operate on 48-byte X coordinates (`input48` / `output48`), lifting to even $Y$ via `fe_sqrt`.
- `keypair_create` / `keypair_sec` / `xonly_pubkey_tweak_add` accept 48-byte `seckey` / `tweak48` into 144-byte `secp384k1_keypair`.

### 6.4 `schnorrsig` (`src/modules/schnorrsig/` — "BIP-340-384")
- Define 384-bit BIP-340 Schnorr over `secp384k1`:
  - **Keys & Signatures:** 48-byte secret keys, 48-byte even-$Y$ x-only public keys, 96-byte signatures `R_x48 || s48`.
  - **Tagged hashes (via `TaggedHash384`):**
    - `"BIP0340-384/aux"` (masks 48-byte `aux_rand48` against `key48`; precompute 48-byte `ZERO_MASK`)
    - `"BIP0340-384/nonce"` (hashes `masked_key48 || xonly_pk48 || msg`)
    - `"BIP0340-384/challenge"` (hashes `R_x48 || xonly_pk48 || msg`, reduced mod $n$).
  - Support both fixed 48-byte messages (`sign48` / `verify`) and arbitrary-length messages (`sign_custom` / `verify` with `msglen`).

### 6.5 `musig` (`src/modules/musig/` — "MuSig2-384")
- Port BIP-327 MuSig2 to 48-byte scalars, 49-byte compressed pubkeys, 98-byte serialized nonces (`out98` / `in98`), and explicit `-384` `TaggedHash384` domain tags:
  - `"KeyAgg-384 list"`, `"KeyAgg-384 coefficient"`, `"MuSig-384/aux"`, `"MuSig-384/nonce"`, `"MuSig-384/noncecoef"`, and `"BIP0340-384/challenge"` (shared with `schnorrsig` so MuSig2 aggregate signatures verify under `secp384k1_schnorrsig_verify`).
- Update `tools/test_vectors_musig2_generate.py` to generate deterministic 384-bit MuSig2 vectors into `src/modules/musig/vectors.h`.

### 6.6 `ellswift` (`src/modules/ellswift/` — "ElligatorSwift-384")
- Algebraically valid out of the box because $p \equiv 1 \pmod 3$ and $a = 0$ (`SECP384K1_B = 10` replaces `SECP256K1_B = 7` in `src/modules/ellswift/main_impl.h`!).
- Recompute the four $\mathbb{F}_p$ constants from the canonical quadratic-residue root $c_0 = \sqrt{-3} \bmod p = (-3)^{(p+1)/4} \bmod p$ (matching `secp256k1` and `doc/ellswift.md`):
  - `c1 = (c0 - 1) / 2 mod p`
  - `c2 = (-c0 - 1) / 2 mod p`
  - `c3 = -c1 mod p`
  - `c4 = -c2 mod p`
- **Constant-time declassification block padding (critical security invariant):**
  - In `ellswift_create`, `seckey` is hashed after the 96-byte tag prefix and `hash.s` is declassified (`secp384k1_declassify(ctx, &hash.s, sizeof(hash.s))`) before variable-time ElligatorSwift encoding while `seckey` remains classified in `hash.buf`. After `96` tag bytes + `48` `seckey48` bytes (`144` bytes total = `128 + 16`), the last 16 bytes of `seckey48` sit in `hash.buf[0..15]`; therefore `seckey48` **must be followed by `zero112` (`112` zero bytes, $96 + 48 + 112 = 256 = 2 \times 128$)** so the second SHA-384 compression block absorbs all of `seckey48` into `hash.s` *before* declassification.
  - Similarly, in `ellswift_encode`, pad the 49-byte serialized pubkey into `p160[160]` ($96 + 49 + 111 = 256$ bytes) prior to appending `rnd48`.
- Widen encodings from `ell64` (`32B u || 32B t`) to **`ell96` (`48B u || 48B t`)**, `rnd32` $\rightarrow$ **`rnd48`**, `x32` $\rightarrow$ **`x48`**, `prefix64` $\rightarrow$ **`prefix96`**, and update `ellswift_xdh_hash_function_bip324` to output 48-byte shared secrets via `TaggedHash384("bip324_ellswift_xonly_ecdh_384", ell_a96 || ell_b96 || x48)`.

### 6.7 `silentpayments` (`src/modules/silentpayments/` — "BIP-352-384")
- Widen secret keys and scalar tweaks (`scan_key48`, `label_tweak48`, `tweak[48]`) from 32 bytes to **48 bytes**, compressed shared secrets / serialized labels & pubkeys (`label49`, `in49`, `out49`) from 33 bytes to **49 bytes**, transaction outpoint identifiers from `outpoint_smallest36` (36B) to **`outpoint_smallest52` (52B = 48B SHA-384 txid + 4B vout)**, `secp384k1_silentpayments_label` from 68B to **100B**, and `secp384k1_silentpayments_prevouts_summary` from 101B to **149B**.
- Update `TaggedHash384` prefixes for `"BIP0352-384/Inputs"`, `"BIP0352-384/SharedSecret"`, and `"BIP0352-384/Label"`.
- Update `tools/tests_silentpayments_generate.py` to regenerate `src/modules/silentpayments/vectors.h` for `secp384k1`.

---

## 7. Phase 6: Verification, Test Suites & Build Infrastructure

### 7.1 Formal Proofs: Curve Security vs. Implementation Correctness (`sage/`, `tools/`)
Security proofs split into two distinct layers that must both pass:
1. **Curve-Level Cryptographic Proofs (`sage/prove_secp384k1_security.sage`, `tools/verify_secp384k1_certs.py`):**
   - Generate and independently verify deterministic primality certificates (Pocklington/Pratt/ECPP) for $p$, $n$, and $q_{\text{twist}}$, exact SafeCurves MOV order bounds $\ge (n-1)/100$ and $\ge (q_{\text{twist}}-1)/100$, $n \pm 1$ and $q_{\text{twist}} \pm 1$ Cheon-attack factorizations, all 6 sextic twist orders, NUMS seed derivation, and exact rational GLV Babai error bounds (Section 2.4).
2. **Implementation-Level Symbolic & Bounds Proofs (`sage/`, `VERIFY` builds):**
   - Replace `sage/secp256k1_params.sage` with `sage/secp384k1_params.sage` and `tools/gen_secp384k1_params.py` generating every constant in Section 2.5 from a single source of truth.
   - Update `sage/gen_split_lambda_constants.sage` for the 576-bit Babai shift and assert Lemmas 1–5 (`src/scalar_impl.h`).
   - Update `sage/gen_exhaustive_groups.sage` to find small prime-order curves $E_B: y^2 = x^3 + B$ over $p = 2^{384} - 25454517$ admitting the GLV endomorphism $\lambda(x, y) = (\beta x, y)$, populating `EXHAUSTIVE_TEST_ORDER` constants in `src/group_impl.h` and `src/scalar_impl.h`.
   - Run `sage/prove_group_implementations.sage` and `sage/weierstrass_prover.sage` to symbolically prove completeness and exception-freeness of `group_impl.h` on `secp384k1`, alongside limb-magnitude (`SECP384K1_FE_VERIFY_MAGNITUDE`) and SafeGCD range (`(-2M, M)`) assertions.

### 7.2 C Test Suites, Constant-Time Checks & Vectors
- **`src/unit_test.c` & `src/tests.c`:** Port field (`8x52` / `15x26`), scalar (`6x64` / `12x32`), `modinv32` / `modinv64`, group, `ecmult*`, `hash` (SHA-384 / HMAC / RFC 6979), ECDSA (DER & compact), and all 7 module test suites.
- **Wycheproof replacement (`src/wycheproof/`):** Because Google Wycheproof only publishes vectors for standardized curves (`secp256k1`, `secp384r1`, etc.), replace `ecdh_secp256k1_test.h` and `ecdsa_secp256k1_sha256_bitcoin_test.h` with deterministic `secp384k1` edge-case vector generators (`tools/tests_edgecases_generate_ecdh.py` and `tools/tests_edgecases_generate_ecdsa.py`) covering malformed DER encodings, point-at-infinity/twist rejections, $r, s \in \{0, 1, n-1, n, p-n, p\}$, and high/low-$S$ boundaries.
- **`src/tests_exhaustive.c`:** Run full exhaustive verification across all small subgroup orders (`EXHAUSTIVE_TEST_ORDER`).
- **`src/ctime_tests.c`:** Update buffer sizes (`32` $\rightarrow$ `48`, `64` $\rightarrow$ `96`, etc.) to preserve Valgrind memcheck secret-branch/memory-access verification.
- **`examples/`:** Port all 6 example programs (`ecdsa.c`, `ecdh.c`, `schnorr.c`, `musig.c`, `ellswift.c`, `silentpayments.c`) to 48-byte keys and `secp384k1_*` APIs.

### 7.3 Build Systems & Packaging
- **Maintain CMake and GNU Autotools + pkg-config in lockstep:** Keep upstream default module flags (`ecdh`, `extrakeys`, `schnorrsig`, `musig`, `ellswift`, `silentpayments` `ON` by default; `recovery` `OFF` by default and `ON` in CI/tests).
- **Pure portable C (`C90 + __int128`) only:** Remove `src/asm/field_10x26_arm.s`, `cmake/CheckArm32Assembly.cmake`, `cmake/CheckX86_64Assembly.cmake`, and `--with-asm` / `SECP384K1_ASM` options across both `CMakeLists.txt` and `configure.ac` / `Makefile.am`.
- **Rename targets & checks (in Milestone M7):** Update `CMakeLists.txt`, `src/CMakeLists.txt`, `configure.ac`, `Makefile.am`, `libsecp384k1.pc.in`, `tools/symbol-check.py`, `tools/check-abi.sh`, `ci/ci.sh`, and `.github/workflows/ci.yml` (`ECMULT_GEN_KB` options `3, 33, 192`; `widemul=int128`, `int128_struct`, `int64`; `VERIFY` builds; `tests_exhaustive`; `ctime_tests`).

---

## 8. Staged Implementation Roadmap (Milestone Order)

To keep every logic diff minimal against upstream `master` and isolate mechanical renaming for effortless security review, implementation proceeds strictly in these eight milestones (all completed):

1. **[x] M1 — Parameter Generation, Primality Certificates & Security Proofs (`tools/`, `sage/`):**
   - Commit `tools/gen_secp384k1_params.py`, `tools/verify_secp384k1_certs.py`, `sage/secp384k1_params.sage`, and `sage/prove_secp384k1_security.sage` generating all constants in Section 2.5 plus deterministic primality certificates for $(p, n, q_{\text{twist}})$, exact MOV/Cheon factorizations, and rational GLV Babai error proofs.
2. **[x] M2 — SafeGCD, Hash Primitives & ASM Removal (`src/modinv*`, `src/hash*`, `src/selftest.h`):**
   - Remove ARM32/x86_64 ASM options, implement 7-limb `modinv64` (885/1178 divsteps), 13-limb `modinv32` (900/1140 divsteps), and `SHA-384` / `HMAC-SHA384` / `RFC6979-HMAC-SHA384` / `TaggedHash384` with standalone unit tests passing in both CMake and Autotools.
3. **[x] M3 — Field & Scalar Layers (`src/field*`, `src/scalar*`):**
   - Implement `field_8x52` (64-bit), `field_15x26` (32-bit), `fe_sqrt`, `scalar_6x64`, `scalar_12x32`, and 576-bit GLV `scalar_split_lambda` (retaining `secp256k1_*` symbol prefixes temporarily for clean diffs). Gate: field, scalar, and `modinv` unit tests pass under `int128`, `int128_struct`, and `int64` (`VERIFY` enabled).
4. **[x] M4 — Group, `ecmult*`, Precomputed Tables & Core ECDSA (`src/group*`, `src/ecmult*`, `src/ecdsa*`, `src/eckey*`):**
   - Port group operations (`B = 10`, 49B/97B serialization), `ecmult_gen` (`COMB_RANGE = 384`, `ECMULT_GEN_KB = 3/33/192`), `ecmult_const` (`193`-bit groups), `ecmult` (`WNAF_BITS = 192`), regenerate precomputed tables, and port core ECDSA + context API. Gate: core `tests` and `tests_exhaustive` pass.
5. **[x] M5 — Optional Modules Tier 1 (`ecdh`, `recovery`, `extrakeys`, `schnorrsig`):**
   - Port the four foundational modules (48B/96B wire formats, `"BIP0340-384/*"` tags) and pass their unit + exhaustive tests.
6. **[x] M6 — Optional Modules Tier 2 (`musig`, `ellswift`, `silentpayments`) & `examples/`:**
   - Port the three advanced protocol modules (`outpoint_smallest52`, `"KeyAgg-384*"`/`"MuSig-384/*"`/`"BIP0352-384/*"` tags, `zero112` declassification padding), regenerate Python-driven `vectors.h`, and port all 6 `examples/`.
7. **[x] M7 — Isolated Mechanical Global Rename (`secp256k1` $\rightarrow$ `secp384k1`):**
   - Run one deterministic, script-reproducible commit (`git mv` + identifier/macro/build rename across headers, `src/`, `examples/`, CMake, Autotools, pkg-config, and `symbol-check.py`) containing **zero logic changes**. Gate: both CMake and Autotools shared/static builds + `symbol-check.py` pass cleanly.
8. **[x] M8 — Edge-Case Vectors, Constant-Time Verification, Benchmarks & Docs:**
   - Generate deterministic ECDSA/ECDH edge-case test vectors (`src/wycheproof/ecdsa_secp384k1_sha384_bitcoin_test.h`, `src/wycheproof/ecdh_secp384k1_test.h`), port `ctime_tests`, `bench`, `bench_internal`, and `bench_ecmult`, and update `README.md`, `doc/ellswift.md`, `doc/musig.md`, and `doc/safegcd_implementation.md`.
