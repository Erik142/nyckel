# Building and testing

You need Rust 1.87 or later. On Linux you also need a C linker, for example from the package
`build-essential`.

```sh
git clone https://github.com/Erik142/ssh-pass
cd ssh-pass
cargo build --release --locked
```

The program is `target/release/ssh-pass`. `cargo install --path . --locked` installs it. A build of your own
prints the version in `Cargo.toml`; a released binary prints the version of the release.

## Test

```sh
cargo test --locked --features test-backend
```

The feature `test-backend` replaces the password store by a file, and `ssh` and `op` by stand-ins. These tests
touch no keychain, no 1Password and no network. The tests of the shell setup run in each of bash, zsh and fish
that is installed.

Before a commit, run what the pull request checks:

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets --features test-backend -- -D warnings
cargo clippy --locked -- -D warnings
cargo test --locked --features test-backend
```

> [!WARNING]
> Do not set `SSH_PASS_NATIVE_TESTS`, and do not run the ignored tests as a whole. The native tests replace the
> default keychain while they run, and belong on CI.

## Run a build by hand

`cargo test` without `--features test-backend` overwrites `target/debug/ssh-pass` with a build that has **no**
fake backend. Started by hand, that program uses your real keychain. Build into a directory of its own, and
check that the fake backend is in the program:

```sh
CARGO_TARGET_DIR=target/tb cargo build --features test-backend --bins
strings target/tb/debug/ssh-pass | grep -c SSH_PASS_TEST_BACKEND
```

The second command must print a number above 0. The fake backend is used only when `SSH_PASS_TEST_BACKEND` names
a file for its data:

```sh
env SSH_PASS_TEST_BACKEND=/tmp/ssh-pass-state target/tb/debug/ssh-pass ls
```

## Other checks

| Command | What it does | Needs |
|---|---|---|
| `scripts/e2e-local.sh` | Logs in to test servers with your `ssh` and the fake backend | Docker |
| `cargo deny check` | Checks licences and advisories of the dependencies | `cargo-deny` |
| `cargo +1.87.0 check --locked --all-targets --features test-backend` | Checks the oldest supported Rust | that toolchain |
| `scripts/bench.sh` | Measures the start-up time. **Uses your real login keychain** and asks for a confirmation in the environment | macOS |

## This documentation

The pages are the Markdown files in `docs/`, listed in `docs/SUMMARY.md`. [mdBook](https://rust-lang.github.io/mdBook/)
turns them into the site:

```sh
cargo install mdbook --version 0.5.4 --locked
mdbook serve --open
```

`mdbook build` writes the site to `target/book`. Markdown files in `docs/` that `SUMMARY.md` does not
list, such as the decision records, are not published. All other files in `docs/` are.
