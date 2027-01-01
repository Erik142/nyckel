# Configuration

nyckel reads one TOML file. It maps hosts to entry names, can describe entries, and never holds a password.

## Location

`$XDG_CONFIG_HOME/nyckel/config.toml` if `XDG_CONFIG_HOME` is an absolute path, else
`~/.config/nyckel/config.toml`. This is the same on macOS and Linux.

If nothing exists at that path, nyckel reads the file of its old name from the same base directory, for
example `~/.config/ssh-pass/config.toml`. It never merges the two. If something is at the new path, even a
file that fails the checks below or a symbolic link to nothing, the old file is not read. Messages and
`explain` name the file that was read.

Without a file, nyckel has no rules, and `nyckel user@host` behaves like `ssh user@host`.

The file must be a regular file (a symbolic link to one is fine) that belongs to you or root, that
group and others cannot write, and that is at most 64 KiB large. Otherwise nyckel stops with
[exit status](command-line.md#exit-status) 10.

## Example

[config.example.toml](config.example.toml) is a complete file with comments. In short:

```toml
[[host]]
match = "admin@core.switch.example.net"
entry = "network/core-switch"

[[host]]
match = "admin@*.switch.example.net"
entry = "network/switches"

[[host]]
match = "root@10.0.5.0/24"
entry = "lab/boards"
```

## Keys

| Key | Required | Meaning |
|---|---|---|
| `unmatched` | no | What happens for a [host without a rule](#hosts-without-a-rule): `"ssh"` (the default) or `"pick"`. It stands above the first `[[host]]` |
| `[[host]]` | no | One rule. At most 1000. |
| `match` in `[[host]]` | yes | Which destinations the rule covers: a [pattern](#patterns) or an [address range](#address-ranges), 1 to 255 bytes |
| `entry` in `[[host]]` | yes | The entry with the password: an [entry name](usage.md#store-passwords) or a [1Password reference](1password.md) |
| `[[entry]]` | no | [Describes an entry](#descriptions-for-the-picker) for the picker. At most 1000. |
| `name` in `[[entry]]` | yes | An [entry name](usage.md#store-passwords) or a [1Password reference](1password.md), in only one table |
| `description` in `[[entry]]` | no | 1 to 255 bytes of text |

Any other key is an error, so a typing mistake cannot switch a rule off without notice. This includes
`unmatched` below a `[[host]]` or `[[entry]]` line, where TOML reads it as a key of that table.

## Which rule applies

nyckel compares `match` with the `user@hostname` that `ssh -G` prints for your arguments. That is the
result **after** your OpenSSH configuration: with `HostName 192.0.2.10` in the `Host` block of `nas`,
`nyckel nas` is compared as `192.0.2.10`, not as `nas`.

The first rule that matches wins, from top to bottom. Put exact hosts above patterns.

`nyckel explain <ssh arguments>` prints the destination, the rule with its line number, and the
entry.

## Patterns

`match` is `<user>@<host>`, or only `<host>` for every user.

- `*` stands for any number of characters, also none. `?` stands for exactly one.
- The user is compared with letter case, the host without.
- The pattern must cover the whole name.

| `match` | Covers | Does not cover |
|---|---|---|
| `admin@switch1.example.net` | that user on that host | `root@switch1.example.net` |
| `switch1.example.net` | every user on that host | |
| `root@*.lab.example` | `root` on every host below `lab.example` | `lab.example` itself |
| `*` | everything that no earlier rule matches | |

> [!WARNING]
> A `*` that no `.` follows also matches other domains: `10.0.0.*` matches `10.0.0.1.attacker.example`,
> and `*corp.example` matches `evilcorp.example`. Write `*.corp.example`, and use an address range for
> addresses. `explain` and `-v` print a warning for such a rule.

## Address ranges

A host part with a `/` is an address range: `root@10.0.5.0/24` or `2001:db8:5::/48`.

- A range matches only numeric addresses that `ssh -G` prints, never a name.
- The address must be the first of its range. `10.0.5.7/24` is an error; write `10.0.5.0/24`.
- IPv4 numbers have no leading zeros, and IPv6 addresses have no brackets and no zone.
- **A range that does not match is not a deny.** The destination goes on to the later rules, then to
  plain `ssh`. Some forms look like addresses but count as names: an address with a
  zone (`fe80::1%en0`) and one with a dot at the end (`10.0.5.7.`). Put a `*` rule after a range only
  if you want it to apply to those too.
- An IPv6 range also matches IPv6 forms that contain an IPv4 address. `::/0` and `::ffff:0:0/96` match
  `::ffff:192.0.2.1`, which `ssh` can reach over IPv4. The NAT64 range `64:ff9b::/96` and 6to4 behave
  the same way. An IPv4 range never matches these forms. Write IPv4 ranges for IPv4 devices.

[Devices with changing addresses](changing-addresses.md) shows how to use a range safely.

## Hosts without a rule

For a host that no rule matches, nyckel runs plain `ssh`. There are two ways to change that.

### Choose an entry at the prompt

```toml
unmatched = "pick"

[[host]]
match = "admin@core.switch.example.net"
entry = "network/core-switch"
```

When `ssh` asks for the password of a host without a rule, nyckel opens a list of entries in `fzf`, and you
choose one or type the password yourself. [The picker](usage.md#the-picker-for-a-host-without-a-rule)
describes it. There is no host check for your choice, see
[what this means](security-model.md#the-picker-for-a-host-without-a-rule).

`unmatched = "ssh"` is the same as no key. nyckel 0.4.0 and older refuse a file with `unmatched`.

### Give every other host one entry

Put a rule with `match = "*"` last:

```toml
[[host]]
match = "*"
entry = "lab/shared"
```

The first rule that matches wins, so a rule below this one is never used. Every host then has a rule, so
`unmatched = "pick"` has no effect.

> [!CAUTION]
> With this rule, nyckel answers the password prompt of **every** server that no earlier rule matches. The
> host check does not narrow this, because `*` covers every destination. With the [shell setup](shell-setup.md)
> this includes hosts that `git` takes from a submodule URL. Leave it out unless you need it. In
> [generic mode](usage.md#generic-mode----bound-to-hosts) the rule counts too.

The key `default` of nyckel 0.4.0 and older is an error now, see
[Upgrading](upgrading.md#from-nyckel-040-and-older).

## Descriptions for the picker

The pickers of [`nyckel fill`](usage.md#fill-a-password-into-a-tmux-pane) and of
[hosts without a rule](usage.md#the-picker-for-a-host-without-a-rule) show the description next to the name
and search both.

```toml
[[entry]]
name = "lab/boards"
description = "Lab boards, root on serial"

[[entry]]
name = "op://Infra/nas/password"
```

An `[[entry]]` table binds nothing: it does not give a host this password and changes no other mode. A
`name` that the password store does not have is not offered. A 1Password reference is offered, with or
without a description.

Descriptions are **not secret**: do not put a password in one. The picker shows control characters in a
visible form.

nyckel 0.4.0 and older refuse a file with an `[[entry]]` table.

## Errors

A file with a mistake stops nyckel before it connects. The message has the file, the line and the
reason; it has no line when nyckel refuses the whole file. Only `nyckel --pass <entry> user@host` does not read the file.

```text
nyckel: /home/you/.config/nyckel/config.toml:2: 'match' has host bits set beyond the prefix length
```

[Troubleshooting](troubleshooting.md#the-configuration-file) lists the reasons.
