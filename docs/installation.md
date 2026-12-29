# Installation

## Requirements

| | |
|---|---|
| System | macOS 14 or later, or Linux with glibc 2.31 or later; arm64 or x86_64 |
| OpenSSH | 8.4 or later, found as `ssh` in `PATH` |
| Password store | macOS: the default keychain. Linux: a Secret Service provider with a default collection, for example GNOME Keyring, on the D-Bus session bus |
| 1Password (optional) | the `op` command-line tool, version 2 or later: see [1Password entries](1password.md) |

The password store is needed only for entries that nyckel stores itself, not for 1Password entries.

## With Cargo

You need Rust 1.87 or later.

```sh
cargo install --git https://github.com/Erik142/nyckel --tag v0.4.0 --locked
```

This installs one release. The [releases page](https://github.com/Erik142/nyckel/releases) lists the
newest. Without `--tag`, Cargo builds the current `main` branch. nyckel is not on crates.io.

Cargo installs into `~/.cargo/bin`. This directory must be in `PATH`.

## Prebuilt binaries

Every [release](https://github.com/Erik142/nyckel/releases) has an archive for each system:

| System | Archive (release 0.4.0) |
|---|---|
| macOS, Apple silicon | `nyckel-0.4.0-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `nyckel-0.4.0-x86_64-apple-darwin.tar.gz` |
| Linux, arm64 | `nyckel-0.4.0-aarch64-unknown-linux-gnu.tar.gz` |
| Linux, x86_64 | `nyckel-0.4.0-x86_64-unknown-linux-gnu.tar.gz` |

For example, on a Mac with Apple silicon:

```sh
curl -fLO https://github.com/Erik142/nyckel/releases/download/v0.4.0/nyckel-0.4.0-aarch64-apple-darwin.tar.gz
curl -fLO https://github.com/Erik142/nyckel/releases/download/v0.4.0/SHA256SUMS
shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf nyckel-0.4.0-aarch64-apple-darwin.tar.gz
mkdir -p ~/.local/bin
install -m 755 nyckel-0.4.0-aarch64-apple-darwin/nyckel ~/.local/bin/
```

On Linux, use `sha256sum` in place of `shasum -a 256`. The check must print `OK` for the archive. The
target directory, here `~/.local/bin`, must be in `PATH`.

> [!NOTE]
> The macOS binaries are not signed with an Apple developer certificate and not notarized. macOS can
> refuse to run one that you downloaded with a browser. After you have checked its SHA-256 sum, remove
> the mark that the browser set: `xattr -d com.apple.quarantine <path>/nyckel`. Files from `curl` do
> not get this mark, and neither does a build with Cargo.

## Check the installation

```sh
nyckel --version
ssh -V
```

Then follow [Getting started](getting-started.md) from step 2.

## Update

Install the new release in the same way over the old one. With Cargo, change the tag. Entries and the
configuration stay.

On macOS the keychain knows which program stored an entry. After an update it can ask once more
whether `nyckel` may use the entry. Choose **Always Allow** if you want no question the next time.

If you used the program under its old name, see [Upgrading from ssh-pass](upgrading.md).

## Uninstall

1. Remove the entries: `nyckel ls` lists them, `nyckel rm <entry>` deletes one.
2. Remove the `nyckel --eval` line from the start file of your shell.
3. Remove the program: `cargo uninstall nyckel`, or delete the file.
4. Delete `~/.config/nyckel`.
