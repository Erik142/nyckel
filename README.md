# ssh-pass

Supplies SSH passwords from the OS secret store (macOS Keychain, Linux Secret
Service) to OpenSSH through `SSH_ASKPASS`.

## Build and test

```sh
cargo build                              # ssh-pass only, native backend
cargo build --release                    # release binary, no fake backend
cargo test --features test-backend       # fake-backend suite (no keychain touched)
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
```

### Developer note: manual runs and the fake backend

Running `cargo test` without `--features test-backend` overwrites `target/debug/ssh-pass`
with a build that has NO fake backend. Running that binary by hand afterwards reaches the
real keychain. For manual runs, build with the feature into a separate target directory and
check that the binary contains the fake backend before using it:

```sh
CARGO_TARGET_DIR=target/tb cargo build --features test-backend --bins
strings target/tb/debug/ssh-pass | grep -c SSH_PASS_TEST_BACKEND   # must be non-zero
```

## Generic mode (`--`): trusted commands only

`ssh-pass --pass <entry> -- <command> ...` runs any command and hands the entry's secret to
every outermost `ssh` process that the command starts, one password attempt per process
(for example `git` over SSH, `scp`, or a script that calls `ssh` several times). The secret is
not tied to a host: if the command connects to a server other than the one you meant, that
server receives the password too. Use generic mode only with commands you trust. Binding the
entry to a host is planned for v0.2.

## License

Licensed under either of Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license
([LICENSE-MIT](LICENSE-MIT)) at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
