# Contributing to libsecp384k1

## Scope

`libsecp384k1` is a high-assurance C library for elliptic curve cryptography on the custom 384-bit GLV curve `secp384k1` ($y^2 = x^3 + 10$ over $\mathbb{F}_p$, $p = 2^{384} - 25454517$), not a general-purpose cryptography library.

## Adding new functionality or modules

The `libsecp384k1` project welcomes contributions in the form of bug fixes, optimizations, or modules within the project's scope.

Contributors are recommended to provide the following in addition to new code:

* **Specification:**
    A specification helps significantly in reviewing new code as it provides documentation and context.
    It may justify design decisions, give motivation, and outline security goals.
    If the specification contains pseudocode, a reference implementation, or test vectors, these can be used to compare with the proposed `libsecp384k1` code.
* **Security Arguments:**
    In addition to defining the security goals, it should be argued that the new functionality meets these goals while preserving the minimal-deviation and constant-time principles of `libsecp384k1`.

The proposed code must be of high quality, including API documentation and tests, as well as featuring a misuse-resistant API design.

## Communication channels

Communication about `libsecp384k1` occurs on the GitHub repository: https://github.com/callebtc/secp384k1 (issues and pull requests).

## Contributor workflow & peer review

### Coding conventions

`libsecp384k1` maintains the following coding conventions:

* No runtime heap allocation (e.g., no `malloc`) unless explicitly requested by the caller (via `secp384k1_context_create` or `secp384k1_scratch_space_create`, for example). Moreover, it should be possible to use the library without any heap allocations.
* The tests should cover all lines and branches of the library (see [Test coverage](#coverage)).
* Operations involving secret data should be tested for being constant time with respect to the secrets (see [src/ctime_tests.c](src/ctime_tests.c)).
* Local variables containing secret data should be cleared explicitly to try to delete secrets from memory.
* Default values for configuration options should target standard desktop machines, and tests should exercise the default configuration as well as portable 32-bit/64-bit limb backends.

#### Style conventions

* Commits should be atomic and diffs should be easy to read. Do not mix formatting fixes or code moves with logic changes. Make sure each individual commit builds cleanly without warnings, errors, regressions, or test failures.
* New code should adhere to the style of surrounding code.
* The code conforms to C89/C90. Most notably, only `/* ... */` comments are allowed (no `//` line comments), and any declarations in a `{ ... }` block must appear at the beginning of the block before any statements:
    ```C
    void secp384k1_foo(void) {
        unsigned int x;              /* declaration */
        int y = 2*x;                 /* declaration */
        x = 17;                      /* statement */
        {
            int a, b;                /* declaration */
            a = x + y;               /* statement */
            secp384k1_bar(x, &b);    /* statement */
        }
    }
    ```
* Use `unsigned int` instead of just `unsigned`.
* Use `void *ptr` instead of `void* ptr`.
* Arguments of the publicly-facing API must follow the order defined in [include/secp384k1.h](include/secp384k1.h).
* User-facing comment lines in headers should be limited to 80 chars if possible.
* All identifiers in file scope should start with `secp384k1_`.
* Avoid trailing whitespace.
* Use `EXIT_SUCCESS`/`EXIT_FAILURE` (defined in `stdlib.h`) to indicate program execution status for examples and other binaries.

### Tests

#### Coverage

This library aims to have full coverage of reachable lines and branches.

To create a test coverage report, configure with `--enable-coverage` (use of GCC is necessary):

    $ ./configure --enable-coverage

Run the tests:

    $ make check

To create a report, `gcovr` is recommended, as it includes branch coverage reporting:

    $ gcovr --gcov-ignore-parse-errors=all --merge-mode-functions=separate --exclude 'src/bench*' --exclude 'src/modules/.*/bench_impl.h' --print-summary

To create an HTML report with annotated source code:

    $ mkdir -p coverage
    $ gcovr --gcov-ignore-parse-errors=all --merge-mode-functions=separate --exclude 'src/bench*' --exclude 'src/modules/.*/bench_impl.h' --html --html-details -o coverage/coverage.html

#### Exhaustive tests

There are tests of several functions in which a small prime-order GLV subgroup over $\mathbb{F}_p$ replaces `secp384k1`.
These tests are *exhaustive* since they provide all elements and scalars of the small group as input arguments (see [src/tests_exhaustive.c](src/tests_exhaustive.c)).

### Benchmarks

See `src/bench*.c` for examples of benchmarks.
