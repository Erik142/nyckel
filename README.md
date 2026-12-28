# ssh-pass

Supplies SSH passwords from the OS secret store (macOS Keychain, Linux Secret
Service) to OpenSSH through `SSH_ASKPASS`.

## Install

ssh-pass needs OpenSSH 8.4 or later. With Rust 1.87 or later:

```sh
cargo install --git https://github.com/Erik142/ssh-pass --locked
```

Add `--tag vX.Y.Z` to install one release. Each release also has prebuilt binaries for macOS 14 and
Linux (glibc 2.31), or later, on arm64 and x86_64. ssh-pass is not on crates.io.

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

### CI and releases

`.github/workflows/build.yml` runs every check, then builds the binaries:

- **Pull requests and pushes to `main`** keep the binaries as workflow artifacts. Nothing is tagged.
- **A manual run on `main`** also runs the OpenSSH 8.4p1 tests, then creates the `vX.Y.Z` tag and a
  GitHub release with the binaries and `SHA256SUMS`.

The version comes from the [Conventional Commits](https://www.conventionalcommits.org) since the
last `vX.Y.Z` tag: `feat` raises the minor version, `!` or a `BREAKING CHANGE:` footer the major
version, and anything else the patch version. A released binary prints that version for `--version`.
A local build prints the version in `Cargo.toml`.

## Shell setup

To use ssh-pass for `ssh`, `scp`, `sftp`, `rsync` and `git` without typing its name, add one line
to the start file of your shell. `ssh-pass` must be in `PATH`.

    ssh-pass --eval fish | source      # fish: ~/.config/fish/config.fish
    eval "$(ssh-pass --eval bash)"     # bash: ~/.bashrc
    eval "$(ssh-pass --eval zsh)"      # zsh:  ~/.zshrc

The code defines the shell functions `ssh`, `scp` and `sftp`, and exports `RSYNC_RSH`,
`GIT_SSH_COMMAND` and `GIT_SSH_VARIANT`. With `--no-git` it leaves git alone.

- `GIT_SSH_COMMAND` overrides `core.sshCommand` of your git config. To keep that setting, use
  `--no-git`.
- An `RSYNC_RSH` or `GIT_SSH_COMMAND` that is already set is kept; with `GIT_SSH` set, the code
  sets no git variable. An existing bash or zsh alias `ssh`, `scp` or `sftp` still wins when you
  type the name. In fish the new function replaces it.
- With a `default` entry in `config.toml`, `git` and `rsync` to a host without a rule get the
  `default` password if the server asks for one. This includes hosts that a submodule URL names.
- `sftp -b` and `scp -B` turn off password logins in OpenSSH, so ssh-pass cannot help there. For a
  batch file use `sftp -oBatchMode=no -b <file> <host>`, with that option first.
- Under `ssh-pass --pass <entry> -- <command> ...`, an `ssh-pass` that the command starts (through
  these settings) picks no entry of its own: it runs `ssh` under the binding of `<entry>`.

## Mapping mode (`ssh-pass user@host`)

`ssh-pass [ssh arguments]` picks the password entry from the `[[host]]` rules in `config.toml`:
the first rule that matches the `user@hostname` that `ssh -G` resolves from the arguments, or else
the `default` entry. When there is neither, ssh-pass runs `ssh` with your arguments and your
environment unchanged and reads no password: `ssh` then uses your keys, your agent or its own
password prompt, as it does without ssh-pass. `ssh-pass explain <ssh arguments>` shows which rule
applies. To use ssh-pass for every `ssh` command, define a shell function that passes `--ssh`,
for example in fish:

    function ssh; ssh-pass --ssh $argv; end

ssh-pass reads none of the arguments after `--ssh`, so `ssh -v host`, `ssh -V` and a host named
`ls` reach `ssh` unchanged. Without `--ssh`, a first argument such as `-v`, `-V`, `ls`, `rm` or
`explain` is an ssh-pass option or command.

Through the function, ssh-pass stops with its own exit status instead of running `ssh` in these
cases: 6 when `ssh` is not OpenSSH 8.4 or later, 10 when `config.toml` is invalid, and 11 when
`config.toml` has a rule or a `default` and `ssh -G` fails, for example for `ssh -h` or
`ssh -p 22` without a host, or when `Match exec` or hostname canonicalisation takes longer than 5 s.

A `match` value is a pattern such as `root@*.lab.example`, or an address range such as
`root@10.0.5.0/24` or `2001:db8:5::/48`. An address range matches only a numeric address that
`ssh -G` prints, never a name. `ssh -G` prints addresses in a normalised form: `10.0.5.7`, and
IPv6 in lowercase with `::` (`2001:db8:5::7`). An IPv6 address with a zone, such as
`fe80::1%en0`, matches no range, and `::ffff:10.0.5.7` matches IPv6 ranges only.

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
`10.0.0.1.attacker.example`, and `*corp.example` matches `evilcorp.example`. For numeric
addresses write an address range, such as `10.0.0.0/24`.

The binding protects against commands that connect to an unintended server. It binds the names
and addresses that `ssh -G` prints, not the machines behind them, and relies on OpenSSH's host-key
check: keep `known_hosts` filled and do not set `StrictHostKeyChecking` to `no` or `accept-new`.
It does not notice an OpenSSH configuration whose `ProxyCommand`, `ProxyJump` or `Match exec`
sends a bound name to another machine. It does not protect against other programs that run under
your user account: they can change the configuration or start `ssh` with ssh-pass themselves.

## Devices with changing addresses

Embedded Linux devices on DHCP often share one user and password, cannot hold SSH keys, and
get addresses that you do not know in advance. Write the rules so that they bind the password
to the devices and to nothing else.

- Prefer names. When the devices announce a name through mDNS (`<name>.local`) or register it in
  DNS through DHCP, write a suffix rule with the user: `root@*.local` or `root@*.lab.example`.
  Any machine on the local network can claim an mDNS name, so the host-key check below is still
  needed.
- Otherwise write an address range with the user that is not wider than the DHCP pool, such as
  `root@10.0.5.0/24`. Do not write `root@10.0.5.*`.
- Give the range an OpenSSH `Host` block for the host keys of reused addresses:

      Host 10.0.5.* *.local
          UserKnownHostsFile ~/.ssh/known_hosts_lab
          CheckHostIP no

  `UserKnownHostsFile` names a separate file for these devices. When a device is replaced, remove
  its old key with `ssh-keygen -R <address> -f ~/.ssh/known_hosts_lab`. Never set
  `StrictHostKeyChecking` to `no` or `accept-new` for the range: any machine that obtains an
  address in the range would then receive the password.

## Notes

- An IPv6 range also matches the IPv6 forms that embed an IPv4 address. `::/0` or
  `::ffff:0:0/96` matches `::ffff:192.0.2.1`, which ssh can reach over IPv4. The NAT64 range
  `64:ff9b::/96` and 6to4 behave the same way. An IPv4 range never matches these forms. Write
  IPv4 ranges for IPv4 devices.
- A range that does not match is not a deny. The destination falls through to the later rules,
  the `default` entry, or pass-through. Forms that ssh prints as names fall through too: an
  address with a zone index (`fe80::1%en0`) and a name with a trailing dot (`10.0.5.7.`). Put a
  catch-all `*` rule after a range only if you want it to apply to those destinations.
- Start ssh through ssh-pass with the `--ssh` form everywhere: the shell function or alias,
  `GIT_SSH_COMMAND` (`ssh-pass --ssh`) and `ProxyCommand`. Under an outer ssh-pass wrapper
  `SSH_PASS_ENTRY` is set, and a bare `ssh-pass <host>` with a single argument is read as
  askpass mode and does not connect. `--ssh` never selects askpass mode.

## 1Password entries

An entry name that starts with `op://` is a 1Password reference. ssh-pass then reads the password
from 1Password through the `op` command-line tool instead of the OS secret store. A reference has
one of two forms:

    op://<vault>/<item>/<field>
    op://<vault>/<item>/<section>/<field>

Each part is made of the characters `A-Z a-z 0-9 - _ .` and the space; a part does not start or
end with a space and holds no two spaces in a row. The whole reference, `op://` included, is at
most 512 bytes long. Any other character, such as `?`, `$`, `%` or a non-ASCII letter, makes the
reference invalid. A vault, item or field whose name has other characters is written as its
1Password ID. A reference with spaces must be quoted in the shell:
`ssh-pass --pass 'op://Private/Core switch/admin/password' admin@switch1`. ssh-pass compares references
as written, with letter case: `op://Infra/router/password` and `op://infra/router/password` are
two different entries, although `op` treats them as the same item.

A reference can be used after `--pass`, as `entry` of a `[[host]]` rule and as `default`. The host
binding and the host check work for references as for other entry names. As for native entries,
the `default` entry is unbound and gets no host check.

Prerequisites: `op` version 2 or later on `PATH`, and the 1Password desktop app with the CLI
integration turned on (or another `op` sign-in that you have set up). `op` gets your environment
unchanged, including every `OP_*` variable. Only `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE` and the
`SSH_PASS_*` variables are removed from it.

1Password is asked at the password prompt only, with `op read`. `explain` and `--dry-run` do not
ask 1Password. They check only that `op` is on `PATH` and executable, and the wrapper (without
`--dry-run`) also checks its version. When a check fails, ssh-pass stops with exit 5; `explain` and
`--dry-run` then report `entry status: unavailable`.
Neither checks that the reference names an existing field or that 1Password is unlocked, so when
the checks pass the report shows `entry status: not checked (1Password)`.

When the read fails, is dismissed or takes longer than 60 s, the connection is aborted with a line
that gives the reason. ssh-pass never sends an empty password instead.

ssh-pass only reads from 1Password. `add`, `set` and `rm` refuse references, and `ls` lists only
the entries that ssh-pass stores in the OS secret store.

While 1Password is authorised, other programs that run under your user account can read items
too. Lock 1Password before you leave the machine.

## License

Licensed under either of Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license
([LICENSE-MIT](LICENSE-MIT)) at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
