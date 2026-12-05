libsecp384k1
============

![Dependencies: None](https://img.shields.io/badge/dependencies-none-success)

High-performance high-assurance C library for digital signatures and other cryptographic primitives on the custom 384-bit GLV elliptic curve `secp384k1` ($y^2 = x^3 + 10$ over $\mathbb{F}_p$, $p = 2^{384} - 25454517$, providing ~192-bit classical security).

This library is a 384-bit port of `libsecp256k1`, preserving its 1-to-1 constant-time architecture, algebraic formulas, and misuse-resistant API design while widening keys/hashes from 256-bit/SHA-256 to 384-bit/SHA-384. See [doc/secp384k1_migration_plan.md](doc/secp384k1_migration_plan.md) for the curve generation, primality certificates, security proofs, and module specifications.

Features:
* secp384k1 ECDSA signing/verification and key generation (48-byte keys, 96-byte compact / DER signatures).
* Additive and multiplicative tweaking of secret/public keys.
* Serialization/parsing of secret keys, public keys (49-byte compressed / 97-byte uncompressed), and signatures.
* Constant time, constant memory access signing and public key generation.
* Derandomized ECDSA (via RFC6979-HMAC-SHA384 or with a caller provided function.)
* Very efficient implementation in portable C90 (with optional `__int128` 64-bit limb acceleration).
* Suitable for embedded systems.
* No runtime dependencies.
* Optional module for public key recovery.
* Optional module for ECDH key exchange (SHA-384).
* Optional module for 384-bit Schnorr signatures (`BIP0340-384`, 48-byte x-only pubkeys, 96-byte signatures) analogous to [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki).
* Optional module for 384-bit ElligatorSwift key exchange (96-byte encodings, `bip324_ellswift_xonly_ecdh_384`) analogous to [BIP-324](https://github.com/bitcoin/bips/blob/master/bip-0324.mediawiki).
* Optional module for 384-bit MuSig2 Schnorr multi-signatures (`MuSig-384` / `KeyAgg-384`) analogous to [BIP-327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki).
* Optional module for 384-bit Silent Payments sending and receiving (`BIP0352-384`, 52-byte outpoints) analogous to [BIP-352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki).

Implementation details
----------------------

* General
  * No runtime heap allocation.
  * Extensive testing infrastructure.
  * Structured to facilitate review and analysis.
  * Intended to be portable to any system with a C89 compiler and uint64_t support.
  * No use of floating types.
  * Expose only higher level interfaces to minimize the API surface and improve application security. ("Be difficult to use insecurely.")
* Field operations
  * Optimized implementation of arithmetic modulo the curve's field size ($2^{384} - \text{0x18467B5}$).
    * Using 8 52-bit limbs (relying on `__int128` support in the compiler).
    * Using 15 26-bit limbs (portable 32-bit fallback).
* Scalar operations
  * Optimized implementation without data-dependent branches of arithmetic modulo the curve's prime order $n$.
    * Using 6 64-bit limbs (relying on `__int128` support in the compiler).
    * Using 12 32-bit limbs (portable 32-bit fallback).
* Modular inverses (both field elements and scalars) based on [safegcd](https://gcd.cr.yp.to/index.html) with half-delta 384-bit bounds (885 / 900 divsteps), and a variable-time variant (by Peter Dettman).
* Group operations
  * Point addition formula specifically simplified for the $j = 0$ curve equation ($y^2 = x^3 + 10$).
  * Use addition between points in Jacobian and affine coordinates where possible.
  * Use a unified addition/doubling formula where necessary to avoid data-dependent branches.
  * Point/x comparison without a field inversion by comparison in the Jacobian coordinate space.
* Point multiplication for verification (a*P + b*G).
  * Use wNAF notation for point multiplicands.
  * Use a much larger window for multiples of G, using precomputed multiples.
  * Use Shamir's trick to do the multiplication with the public key and the generator simultaneously.
  * Use secp384k1's efficiently-computable GLV endomorphism to split the P multiplicand into 2 ~192-bit ones.
* Point multiplication for signing
  * Use a precomputed table of multiples of powers of 16 multiplied with the generator, so general multiplication becomes a series of additions.
  * Intended to be completely free of timing sidechannels for secret-key operations (on reasonable hardware/toolchains)
    * Access the table with branch-free conditional moves so memory access is uniform.
    * No data-dependent branches
  * Optional runtime blinding which attempts to frustrate differential power analysis.
  * The precomputed tables add and eventually subtract points for which no known scalar (secret key) is known, preventing even an attacker with control over the secret key used to control the data internally.

Curve parameters and verification
---------------------------------

`secp384k1` is a Nothing-Up-My-Sleeve (NUMS) $j$-invariant $0$ GLV curve $y^2 = x^3 + 10$ over $\mathbb{F}_p$:

* Field prime: $p = 2^{384} - 25454517$ (`c = 0x18467b5`, $p \equiv 7 \pmod{12}$)
* Group order: `n = 0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467` (prime, cofactor $h = 1$)
* Quadratic twist cofactor: $h' = 3$ (minimal for $j = 0, p \equiv 7 \pmod{12}$, `#E'(F_p) = 3 * q_twist`)
* Base point `G`: derived deterministically via `SHA-384("secp384k1 generator:2")` with even $y$-parity

To obtain the repository and independently verify all ECPP primality certificates, NUMS derivations, SafeCurves MOV/Cheon bounds, and GLV Babai bounds:

```
git clone https://github.com/callebtc/secp384k1
cd secp384k1
python3 tools/gen_secp384k1_params.py
python3 tools/verify_secp384k1_certs.py
```

Building with Autotools
-----------------------

    $ ./autogen.sh       # Generate a ./configure script
    $ ./configure        # Generate a build system
    $ make               # Run the actual build process
    $ make check         # Run the test suite
    $ sudo make install  # Install the library into the system (optional)

To compile optional modules (such as Schnorr signatures), you need to run `./configure` with additional flags (such as `--enable-module-schnorrsig`). Run `./configure --help` to see the full list of available flags.

Building with CMake
-------------------

To maintain a pristine source tree, CMake encourages to perform an out-of-source build by using a separate dedicated build tree.

### Building on POSIX systems

    $ cmake -B build              # Generate a build system in subdirectory "build"
    $ cmake --build build         # Run the actual build process
    $ ctest --test-dir build      # Run the test suite
    $ sudo cmake --install build  # Install the library into the system (optional)

To compile optional modules (such as recovery), you need to run `cmake` with additional flags (such as `-DSECP384K1_ENABLE_MODULE_RECOVERY=ON`). Run `cmake -B build -LH` or `ccmake -B build` to see the full list of available flags.

### Cross compiling

To alleviate issues with cross compiling, preconfigured toolchain files are available in the `cmake` directory.
For example, to cross compile for Windows:

    $ cmake -B build -DCMAKE_TOOLCHAIN_FILE=cmake/x86_64-w64-mingw32.toolchain.cmake

To cross compile for Android with [NDK](https://developer.android.com/ndk/guides/cmake) (using NDK's toolchain file, and assuming the `ANDROID_NDK_ROOT` environment variable has been set):

    $ cmake -B build -DCMAKE_TOOLCHAIN_FILE="${ANDROID_NDK_ROOT}/build/cmake/android.toolchain.cmake" -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=28

### Building on Windows

The following example assumes Visual Studio 2022. Using clang-cl is recommended.

In "Developer Command Prompt for VS 2022":

    >cmake -B build -T ClangCL
    >cmake --build build --config RelWithDebInfo

Usage examples
-----------
Usage examples can be found in the [examples](examples) directory. To compile them you need to configure with `--enable-examples`.
  * [ECDSA example](examples/ecdsa.c)
  * [Schnorr signatures example](examples/schnorr.c)
  * [Deriving a shared secret (ECDH) example](examples/ecdh.c)
  * [ElligatorSwift key exchange example](examples/ellswift.c)
  * [MuSig2 Schnorr multi-signatures example](examples/musig.c)
  * [Silent Payments send and receive example](examples/silentpayments.c)

To compile the examples, make sure the corresponding modules are enabled.

Benchmark
------------
If configured with `--enable-benchmark` (which is the default), binaries for benchmarking the libsecp384k1 functions will be present in the build directory after the build.

To print the benchmark result to the command line:

    $ ./bench_name

To create a CSV file for the benchmark result :

    $ ./bench_name | sed '2d;s/ \{1,\}//g' > bench_name.csv

Reporting a vulnerability
------------

See [SECURITY.md](SECURITY.md)

Contributing to libsecp384k1
------------

See [CONTRIBUTING.md](CONTRIBUTING.md)
