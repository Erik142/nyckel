# Usage

| Form | Use it for |
|---|---|
| [`nyckel user@host`](#mapping-mode-nyckel-userhost) | `ssh`; the configuration picks the entry |
| [`nyckel --pass <entry> user@host`](#one-ssh-run-with-an-entry-that-you-name) | `ssh` with an entry that you name, without a rule |
| [`nyckel --pass <entry> -- <command>`](#generic-mode----bound-to-hosts) | any command that starts `ssh`, such as `scp` or a script |
| [`nyckel explain user@host`](#check-without-connecting) | see which entry applies |
| [`nyckel add`, `set`, `rm`, `ls`](#store-passwords) | manage the stored passwords |

With the [shell setup](shell-setup.md) you type `ssh`, `scp`, `sftp`, `rsync` and `git` as before.

## Store passwords

```sh
nyckel add network/switches    # store a new entry; fails if it exists
nyckel set network/switches    # store or replace an entry
nyckel ls                      # list the entry names
nyckel rm network/switches     # delete an entry
```

An entry name has 1 to 128 characters from `A-Z a-z 0-9 . _ @ / + -` and does not start with `-`. The
name is free: `network/switches` is not a path. One entry can serve many hosts.

`add` and `set` ask for the password twice on the terminal. Without a terminal on standard input they
read one line from it, so another program can supply the password:

```sh
other-password-tool show switches | nyckel add network/switches
```

Do not write the password itself on the command line, where the shell history keeps it. A password has 1
to 1023 bytes and no line break.

nyckel sees only its own items: service `nyckel` in the macOS Keychain, or the attribute
`service=nyckel` in the default collection of the Secret Service. `ls` never shows other passwords.
[1Password entries](1password.md) are managed in 1Password.

## Mapping mode (`nyckel user@host`)

`nyckel [ssh arguments]` picks the password entry from the `[[host]]` rules in `config.toml`:
the first rule that matches the `user@hostname` that `ssh -G` resolves from the arguments, or else
the `default` entry. When there is neither, nyckel runs `ssh` with your arguments and your
environment unchanged and reads no password: `ssh` then uses your keys, your agent or its own
password prompt, as it does without nyckel. `nyckel explain <ssh arguments>` shows which rule
applies. To use nyckel for every `ssh` command, define a shell function that passes `--ssh`,
for example in fish:

    function ssh; nyckel --ssh $argv; end

nyckel reads none of the arguments after `--ssh`, so `ssh -v host`, `ssh -V` and a host named
`ls` reach `ssh` unchanged. Without `--ssh`, a first argument such as `-v`, `-V`, `ls`, `rm` or
`explain` is a nyckel option or command.

Through the function, nyckel stops with its own exit status instead of running `ssh` in these
cases: 6 when `ssh` is not OpenSSH 8.4 or later, 10 when `config.toml` is invalid, and 11 when
`config.toml` has a rule or a `default` and `ssh -G` fails, for example for `ssh -h` or
`ssh -p 22` without a host, or when `Match exec` or hostname canonicalisation takes longer than 5 s.

A `match` value is a pattern such as `root@*.lab.example`, or an address range such as
`root@10.0.5.0/24` or `2001:db8:5::/48`. An address range matches only a numeric address that
`ssh -G` prints, never a name. `ssh -G` prints addresses in a normalised form: `10.0.5.7`, and
IPv6 in lowercase with `::` (`2001:db8:5::7`). An IPv6 address with a zone, such as
`fe80::1%en0`, matches no range, and `::ffff:10.0.5.7` matches IPv6 ranges only.

## Generic mode (`--`): bound to hosts

`nyckel --pass <entry> -- <command> ...` runs any command that starts OpenSSH `ssh`, for example
`git` over SSH, `scp`, or a script that calls `ssh` several times. An `ssh` process that the
command starts gets the password of `<entry>` only if the first `[[host]]` rule in `config.toml`
that matches its destination names `<entry>`. The destination is the `user@hostname` that
`ssh -G` resolves from that process's own arguments, not the host named in the password prompt.
Any other `ssh` process does not get the password; its prompt goes to your original
`SSH_ASKPASS` or to the terminal. When nyckel checks a destination and it is not bound, or
cannot be determined, nyckel prints a line that says so. The `ssh` processes that `ProxyJump`
or `ProxyCommand` starts for a hop never get the password, and nyckel prints no line for them.
nyckel refuses to start (exit 9) when no rule names `<entry>`. The `default` entry is not used
in generic mode; add a rule with `match = "*"` to bind an entry to every host that no earlier rule
matches. `nyckel user@host` without `--pass` checks the destination of its `ssh` process in the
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
your user account: they can change the configuration or start `ssh` with nyckel themselves.

## One ssh run with an entry that you name

```sh
nyckel --pass network/switches admin@switch9.example.net
```

This form reads no configuration and needs no rule. **It has no host check:** the server that this `ssh`
connects to gets the password if it asks for one. The `ssh` processes of a `ProxyJump` or `ProxyCommand`
get nothing.

## Copy files and run other commands

```sh
nyckel --pass network/switches -- scp backup.cfg admin@sw1.switch.example.net:
nyckel --pass lab/boards -- rsync -a build/ root@10.0.5.7:/opt/app/
nyckel --pass lab/boards -- ./deploy.sh
```

This is generic mode, so a rule must bind the entry to each host.

## Check without connecting

`explain` prints what nyckel would do for the same `ssh` arguments:

```console
$ nyckel explain root@10.0.5.7
destination: root@10.0.5.7
rule: /home/you/.config/nyckel/config.toml:23 root@10.0.5.0/24
entry: lab/boards
host check: each password prompt
backend: Secret Service
entry status: exists
```

`--dry-run` works with every form that starts a program and adds the command:

```console
$ nyckel --dry-run --pass lab/boards -- scp app root@10.0.5.7:/tmp/
rule: --pass
binding: /home/you/.config/nyckel/config.toml:23 root@10.0.5.0/24
entry: lab/boards
host check: each password prompt
backend: Secret Service
entry status: exists
command: scp app root@10.0.5.7:/tmp/
```

Both check that the entry exists, which can open the unlock dialog of the password store. For a
[1Password entry](1password.md#when-1password-is-asked) they only look for `op`. Neither reads the password
or connects to the host. [Command line](command-line.md#the-report) explains each line.

`-v` as the first option writes what nyckel decides, also at the password prompt, to standard error.
The lines start with `nyckel: debug:` and never hold a password. `nyckel -v user@host` is the `-v` of
nyckel; for the one of `ssh`, write `nyckel --ssh -v user@host`.
