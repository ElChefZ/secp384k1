# Changelog

All notable changes to `libsecp384k1` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial 384-bit port of `libsecp256k1` (~128-bit classical security) to `libsecp384k1` (~192-bit classical security) on the custom Nothing-Up-My-Sleeve (NUMS) $j$-invariant $0$ GLV curve `secp384k1` ($y^2 = x^3 + 10$ over $\mathbb{F}_p$, $p = 2^{384} - 25454517$, prime order $n$, twist cofactor $h' = 3$).
- Deterministic NUMS parameter generator (`tools/gen_secp384k1_params.py`), ECPP primality certificates (`tools/secp384k1_primality_certs.json`, `tools/verify_secp384k1_certs.py`), and SageMath security/formula proofs (`sage/`).
- Portable C90 384-bit field (`8x52` and `15x26`), scalar (`6x64` and `12x32` with 576-bit Babai GLV split), half-delta `SafeGCD` (`modinv64` / `modinv32`), `SHA-384` / `HMAC-SHA384` / `RFC6979-HMAC-SHA384` / `TaggedHash384`, and `ecmult` / `ecmult_const` / `ecmult_gen` implementations.
- Core `secp384k1_*` ECDSA and key management API plus all 7 optional modules (`ecdh`, `recovery`, `extrakeys`, `schnorrsig` / `BIP0340-384`, `musig` / `MuSig-384`, `ellswift` / `bip324_ellswift_xonly_ecdh_384`, and `silentpayments` / `BIP0352-384`), example programs, benchmarks, constant-time tests, and edge-case test vectors.
