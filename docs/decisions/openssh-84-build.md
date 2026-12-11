# S3: building the OpenSSH 8.4p1 client for NFR-14 (risk R3)

Date: 2026-12-11. Task: T-06. Status: decided, CONDITIONAL on the first nightly CI run.

## Question

Can an OpenSSH 8.4p1 client be built from source on the CI Linux image, given that 8.4 predates
OpenSSL 3 (the CI image ships OpenSSL 3.x)?

## Decision

Build OpenSSL 1.1.1w from source into a private prefix as a static library (`no-shared`), then
build OpenSSH 8.4p1 against it with `--with-ssl-dir`. Do not use the distribution's libssl and do
not install anything system-wide. Script: `e2e/build-openssh-8.4.sh`, called by
`.github/workflows/nightly.yml` on `ubuntu-24.04` (x86_64 only).

| Component | Version | Source | SHA-256 (verified by the script) |
|---|---|---|---|
| OpenSSH portable | 8.4p1 | `https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-8.4p1.tar.gz` | `5a01d22e407eb1c05ba8a8f7c654d388a13e9f226e4ed33bd38748dafa1d2b24` |
| OpenSSL | 1.1.1w | `https://www.openssl.org/source/old/1.1.1/openssl-1.1.1w.tar.gz` | `cf3098950cb4d853ad95c0841f1f9c6d3dc102dccfcacd521d93925208b76ac8` |

Both checksums were computed from the downloaded tarballs on 2026-12-11.

Configure options for OpenSSH: `--prefix=<P> --sysconfdir=<P>/etc --with-privsep-path=<P>/empty
--with-ssl-dir=<P>/openssl --without-pam --without-selinux --without-kerberos5 --without-libedit`.
Only the client programs are built (`ssh scp sftp ssh-keygen ssh-add`) and copied to `<P>/bin`.
`scp` runs the `ssh` path fixed at build time (`<P>/bin/ssh`), so the nightly job puts
`E2E_OPENSSH84_BIN` first on `PATH` and never copies the binaries elsewhere.
Build dependencies on the image: `build-essential zlib1g-dev perl curl ca-certificates`.

## Why this strategy

- 8.4p1 (Sep 2020) targets OpenSSL 1.0.1 to 1.1.1. OpenSSL 3.0 support arrived in later OpenSSH
  releases, so linking 8.4p1 against the image's OpenSSL 3 is the risky path. This is R3.
- 1.1.1w is the last 1.1.1 release (end of life, security fixes ended Sep 2023). That is acceptable
  here: the library is linked only into a test client, used against a loopback test container, never
  shipped and never exposed to untrusted input.
- A static private build is independent of the runner image's package set, so a runner image update
  cannot break it by removing an older libssl. It also keeps the system `ssh` (the distribution
  client of NFR-11) untouched.
- Alternatives rejected: a distro image that ships an old OpenSSL (a pinned old Ubuntu container adds
  a second image and its own glibc/runner constraints); `--without-openssl` (8.4p1 portable still
  needs libcrypto for the key exchange and host key algorithms ssh-pass E2E relies on).

## What was and was not verified (spike evidence)

- Verified: both tarballs download over HTTPS and match the checksums above.
- Verified: OpenSSL 1.1.1w configures and builds as a static library on macOS arm64 using the same
  script.
- Not a valid test: OpenSSH 8.4p1 fails to compile on macOS arm64 with a current SDK (clang errors
  in `openbsd-compat/bsd-snprintf.c`, `vsnprintf` macro handling). This is specific to the macOS
  SDK and is irrelevant for the Linux/glibc CI image; it is recorded so nobody tries this build
  locally on macOS.
- NOT verified: the build on the Linux CI image. No Linux host or running Docker daemon was
  available when this record was written. The nightly job is the test. Expected risks there, in
  order: (1) a new GCC default turning an old-code warning into an error (the job pins
  `ubuntu-24.04`, GCC 13, so a runner image bump is a deliberate change); (2) a `no-tests`/`no-shared` OpenSSL
  config issue. Fallback if the build fails on a newer runner image: add `-Wno-error` and
  `CFLAGS=-std=gnu11` to the OpenSSH configure step, or run the build in an `ubuntu:20.04`
  container (glibc 2.31, GCC 9).
- Verification needed: one green run of the `nightly` workflow (`workflow_dispatch`), whose first
  check is that `ssh -V` reports `OpenSSH_8.4p1`. Until then the result is CONDITIONAL.

## Consequences

- The nightly job takes roughly 3 to 6 minutes extra for the two builds (no caching, deliberately,
  so a poisoned cache cannot influence a protected run).
- Bumping the pinned versions means updating the script and this record together.
