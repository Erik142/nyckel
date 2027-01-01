# 1Password entries

An entry name that starts with `op://` is a 1Password reference. nyckel then reads the password from
1Password with the `op` command-line tool, and the OS password store is not used.

```toml
[[host]]
match = "backup@nas.example.net"
entry = "op://Infra/nas/password"
```

A reference works in every place that takes an entry: after `--pass` and as `entry` of a rule. The rules and
the host check treat it like any other entry.

The [picker for a host without a rule](usage.md#the-picker-for-a-host-without-a-rule) also offers every
reference that the configuration names, as `entry` of a rule or `name` of an `[[entry]]` table.

## Prerequisites

- `op` version 2 or later, in a directory of `PATH` that is written as an absolute path.
- The 1Password desktop app with the CLI integration turned on, or another `op` sign-in that you have set
  up.

`op` gets your environment, with every `OP_*` variable. nyckel removes only `SSH_ASKPASS`,
`SSH_ASKPASS_REQUIRE` and the `NYCKEL_*` variables.

## Write a reference

```text
op://<vault>/<item>/<field>
op://<vault>/<item>/<section>/<field>
```

- Each part has the characters `A-Z a-z 0-9 - _ .` and single spaces between them.
- For a vault, item or field with another character in its name, such as `ö` or `?`, write its 1Password
  ID.
- The whole reference has at most 512 bytes.
- Letter case counts: `op://Infra/router/password` and `op://infra/router/password` are two entries for
  nyckel, although `op` treats them as the same item. Write a reference the same way everywhere.
- Quote a reference with spaces in the shell:

```sh
nyckel --pass 'op://Private/Core switch/admin/password' admin@switch1.example.net
```

## When 1Password is asked

nyckel asks 1Password only when the server asks for the password. That is when 1Password can want your
fingerprint or password.

`explain` and `--dry-run` look only for an executable `op`. A real run also checks the version of `op`
before it starts `ssh`. None of them checks that the reference exists or that 1Password is unlocked, so the
report says:

```text
backend: 1Password
entry status: not checked (1Password)
```

If `op` is missing or too old, nyckel stops with exit status 5.

## When the read fails

If the read fails, if you dismiss the question, or if there is no answer within 60 seconds, nyckel ends
the connection and prints the reason. It never sends an empty password instead.

## Limits

- nyckel only reads from 1Password. `add`, `set` and `rm` refuse a reference, and `ls` lists only the
  entries that nyckel stores itself.
- While 1Password is authorised, other programs of your user account can read items too. Lock 1Password
  before you leave the machine.
