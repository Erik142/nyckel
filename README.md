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

## Generic mode (`--`): bound to hosts

`ssh-pass --pass <entry> -- <command> ...` runs any command that starts OpenSSH `ssh`, for example
`git` over SSH, `scp`, or a script that calls `ssh` several times. An `ssh` process that the
command starts gets the password of `<entry>` only if the first `[[host]]` rule in `config.toml`
that matches its destination names `<entry>`. The destination is the `user@hostname` that
`ssh -G` resolves from that process's own arguments, not the host named in the password prompt.
Any other `ssh` process does not get the password; its prompt goes to your original
`SSH_ASKPASS` or to the terminal. When ssh-pass checks a destination and it is not bound, or
cannot be determined, ssh-pass prints a line that says so. The `ssh` processes that `ProxyJump`
or `ProxyCommand` starts for a hop never get the password, and ssh-pass prints no line for them.
ssh-pass refuses to start (exit 9) when no rule names `<entry>`. The `default` entry is not used
in generic mode; add a rule with `match = "*"` to bind an entry to every host that no earlier rule
matches. `ssh-pass user@host` without `--pass` checks the destination of its `ssh` process in the
same way when a rule, not `default`, selected the entry; if that rule is `match = "*"`, every host
that no earlier rule matches passes the check.

Write exact hostnames, or suffix patterns that start with `*.`, such as `*.corp.example`. A `*`
that is not followed by `.` also matches other domains: `10.0.0.*` matches
`10.0.0.1.attacker.example`, and `*corp.example` matches `evilcorp.example`.

The binding protects against commands that connect to an unintended server. It binds names, not
addresses, and relies on OpenSSH's host-key check: keep `known_hosts` filled and do not set
`StrictHostKeyChecking` to `no` or `accept-new`. It does not notice an OpenSSH configuration whose
`ProxyCommand`, `ProxyJump` or `Match exec` sends a bound name to another machine. It does not
protect against other programs that run under your user account: they can change the
configuration or start `ssh` with ssh-pass themselves.

## License

Licensed under either of Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license
([LICENSE-MIT](LICENSE-MIT)) at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
