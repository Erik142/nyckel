#!/usr/bin/env bash
# Build the OpenSSH 8.4p1 client from source for the nightly / pre-release E2E (NFR-14).
# Decision record: docs/decisions/openssh-84-build.md (spike S3).
#
# Strategy: OpenSSH 8.4p1 predates OpenSSL 3, so it is linked statically against OpenSSL 1.1.1w
# built from source into a private prefix. Nothing from the distribution's libssl is used and
# nothing is installed system-wide.
#
# Usage: e2e/build-openssh-8.4.sh [PREFIX]     (default PREFIX: <repo>/.scratch/openssh-8.4p1)
# Output: $PREFIX/bin/{ssh,scp,sftp,ssh-keygen,ssh-add}; prints `E2E_OPENSSH84_BIN=<dir>` and, when
#         GITHUB_ENV is set, appends it there. scp execs the ssh configured at build time, which
#         is $PREFIX/bin/ssh, so put $E2E_OPENSSH84_BIN first on PATH (do not copy the binaries).
# Build deps (Debian/Ubuntu): build-essential zlib1g-dev perl curl ca-certificates make.
set -euo pipefail

OPENSSH_VERSION=8.4p1
OPENSSH_SHA256=5a01d22e407eb1c05ba8a8f7c654d388a13e9f226e4ed33bd38748dafa1d2b24
OPENSSH_URL="https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz"
OPENSSL_VERSION=1.1.1w
OPENSSL_SHA256=cf3098950cb4d853ad95c0841f1f9c6d3dc102dccfcacd521d93925208b76ac8
OPENSSL_URL="https://www.openssl.org/source/old/1.1.1/openssl-${OPENSSL_VERSION}.tar.gz"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
prefix="${1:-$here/../.scratch/openssh-8.4p1}"
mkdir -p "$prefix"
prefix="$(cd "$prefix" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
jobs="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)"

sha256_of() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
fetch() { # fetch <url> <sha256> <dest>
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$3" "$1"
    [ "$(sha256_of "$3")" = "$2" ] || { echo "build-openssh-8.4.sh: checksum mismatch for $1" >&2; exit 1; }
}

echo "== OpenSSL $OPENSSL_VERSION (static, private prefix)"
fetch "$OPENSSL_URL" "$OPENSSL_SHA256" "$work/openssl.tar.gz"
tar -C "$work" -xzf "$work/openssl.tar.gz"
(
    cd "$work/openssl-$OPENSSL_VERSION"
    ./config --prefix="$prefix/openssl" --openssldir="$prefix/openssl/ssl" --libdir=lib no-shared no-tests -fPIC >/dev/null
    make -j"$jobs" >/dev/null
    make install_sw >/dev/null
)

echo "== OpenSSH $OPENSSH_VERSION"
fetch "$OPENSSH_URL" "$OPENSSH_SHA256" "$work/openssh.tar.gz"
tar -C "$work" -xzf "$work/openssh.tar.gz"
(
    cd "$work/openssh-$OPENSSH_VERSION"
    # The zlib check of 8.4p1 wants three version numbers and takes "1.3" (Ubuntu 24.04) for too old.
    ./configure --prefix="$prefix" --sysconfdir="$prefix/etc" \
        --with-privsep-path="$prefix/empty" \
        --with-ssl-dir="$prefix/openssl" --without-zlib-version-check \
        --without-pam --without-selinux --without-kerberos5 --without-libedit >/dev/null
    make -j"$jobs" ssh scp sftp ssh-keygen ssh-add >/dev/null
    mkdir -p "$prefix/bin"
    cp ssh scp sftp ssh-keygen ssh-add "$prefix/bin/"
)

bin="$prefix/bin"
# ssh -V prints to stderr, e.g. "OpenSSH_8.4p1, OpenSSL 1.1.1w  11 Sep 2023".
version_line="$("$bin/ssh" -V 2>&1)"
echo "$version_line"
case "$version_line" in
    OpenSSH_8.4p1*) ;;
    *) echo "build-openssh-8.4.sh: unexpected client version: $version_line" >&2; exit 1 ;;
esac

echo "E2E_OPENSSH84_BIN=$bin"
if [ -n "${GITHUB_ENV:-}" ]; then echo "E2E_OPENSSH84_BIN=$bin" >>"$GITHUB_ENV"; fi
