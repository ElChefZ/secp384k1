# Release process

This document outlines the process for releasing `libsecp384k1` versions of the form `$MAJOR.$MINOR.$PATCH`.

We distinguish between two types of releases: *regular* and *maintenance* releases.
Regular releases are releases of a new major or minor version as well as patches of the most recent release.
Maintenance releases, on the other hand, are required for patches of older releases.

Coordinate on the release date, which will be part of the release entry in [CHANGELOG.md](../CHANGELOG.md) and should match the date of the tag and the GitHub release. In the case of a regular release, avoid modifying the `main` branch between merging the PR in step 1 and the PR in step 3.

## Sanity checks

Perform these checks when reviewing the release PR:

1. Ensure `make distcheck` doesn't fail.
   ```shell
   ./autogen.sh && ./configure --enable-dev-mode && make distcheck
   ```
2. Check installation with autotools:
   ```shell
   dir=$(mktemp -d)
   ./autogen.sh && ./configure --prefix=$dir && make clean && make install && ls -RlAh $dir
   gcc -o ecdsa examples/ecdsa.c $(PKG_CONFIG_PATH=$dir/lib/pkgconfig pkg-config --cflags --libs libsecp384k1) -Wl,-rpath,"$dir/lib" && ./ecdsa
   ```
3. Check installation with CMake:
   ```shell
   dir=$(mktemp -d)
   build=$(mktemp -d)
   cmake -B $build -DCMAKE_INSTALL_PREFIX=$dir && cmake --build $build && cmake --install $build && ls -RlAh $dir
   gcc -o ecdsa examples/ecdsa.c -I $dir/include -L $dir/lib*/ -l secp384k1 -Wl,-rpath,"$dir/lib",-rpath,"$dir/lib64" && ./ecdsa
   ```
4. Once a prior `v*.*.*` tag exists, use the [`check-abi.sh`](/tools/check-abi.sh) tool to verify that there are no unexpected ABI incompatibilities and that the version number and the release notes accurately reflect all potential ABI changes (`abi-dumper` and `abi-compliance-checker` required):
   ```shell
   tools/check-abi.sh
   ```

## Preparing and tagging a release

### Regular release

1. Open a PR to the `main` branch with a commit (using message `"release: prepare for $MAJOR.$MINOR.$PATCH"`, for example) that
   * finalizes the release notes in [CHANGELOG.md](../CHANGELOG.md) by
       * adding a section for the release,
       * removing the `[Unreleased]` section header,
       * ensuring that the release notes are not missing entries, and
       * including an entry for `### ABI Compatibility` if applicable,
   * sets `_PKG_VERSION_IS_RELEASE` to `true` in `configure.ac`, and,
   * if this is not a patch release,
       * updates `_PKG_VERSION_*` and `_LIB_VERSION_*` in `configure.ac`, and
       * updates `project(libsecp384k1 VERSION ...)` and `${PROJECT_NAME}_LIB_VERSION_*` in `CMakeLists.txt`.
2. Perform the [sanity checks](#sanity-checks) on the PR branch.
3. After the PR has been merged, tag the commit, and push the tag:
   ```
   RELEASE_COMMIT=<merge commit of step 1>
   git tag -s v$MAJOR.$MINOR.$PATCH -m "libsecp384k1 $MAJOR.$MINOR.$PATCH" $RELEASE_COMMIT
   git push git@github.com:callebtc/secp384k1.git v$MAJOR.$MINOR.$PATCH
   ```
4. Open a PR to the `main` branch with a commit (using message `"release cleanup: bump version after $MAJOR.$MINOR.$PATCH"`, for example) that
   * sets `_PKG_VERSION_IS_RELEASE` to `false` and increments `_PKG_VERSION_PATCH` and `_LIB_VERSION_REVISION` in `configure.ac`,
   * increments the `$PATCH` component of `project(libsecp384k1 VERSION ...)` and `${PROJECT_NAME}_LIB_VERSION_REVISION` in `CMakeLists.txt`, and
   * adds an `[Unreleased]` section header and link in [CHANGELOG.md](../CHANGELOG.md).

### Maintenance release

1. If there's no maintenance branch `$MAJOR.$MINOR`, create one:
   ```
   git checkout -b $MAJOR.$MINOR v$MAJOR.$MINOR.$((PATCH - 1))
   git push git@github.com:callebtc/secp384k1.git $MAJOR.$MINOR
   ```
2. Open a pull request to the `$MAJOR.$MINOR` branch that
   * includes the bug fixes,
   * finalizes the release notes similar to a regular release,
   * increments `_PKG_VERSION_PATCH` and `_LIB_VERSION_REVISION` in `configure.ac`
     and the `$PATCH` component of `project(libsecp384k1 VERSION ...)` and `${PROJECT_NAME}_LIB_VERSION_REVISION` in `CMakeLists.txt`.
3. Perform the [sanity checks](#sanity-checks) on the PR branch.
4. After the PR has been merged, update the release branch, tag the commit, and push the tag:
   ```
   git checkout $MAJOR.$MINOR && git pull
   git tag -s v$MAJOR.$MINOR.$PATCH -m "libsecp384k1 $MAJOR.$MINOR.$PATCH"
   git push git@github.com:callebtc/secp384k1.git v$MAJOR.$MINOR.$PATCH
   ```
5. Open a PR to the `main` branch that adds the release notes to [CHANGELOG.md](../CHANGELOG.md).

## Creating a tarball and announcing the release

1. Create a tarball and a detached GPG signature covering it:
   ```
   git archive --output "libsecp384k1-$MAJOR.$MINOR.$PATCH.tar.gz" --prefix "libsecp384k1-$MAJOR.$MINOR.$PATCH/" v$MAJOR.$MINOR.$PATCH
   gpg --detach-sign "libsecp384k1-$MAJOR.$MINOR.$PATCH.tar.gz"
   gpg --verify "libsecp384k1-$MAJOR.$MINOR.$PATCH.tar.gz.sig"
   ```
2. Create a new GitHub release at https://github.com/callebtc/secp384k1/releases with a link to the corresponding entry in [CHANGELOG.md](../CHANGELOG.md), and attach the tarball and detached signature.
