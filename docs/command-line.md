# Command line

`ssh-pass --help` prints the same forms in short.

## Forms

| Form | What it does |
|---|---|
| `ssh-pass [-v] [--dry-run] <ssh arguments>` | Mapping mode: the configuration picks the entry, then `ssh` runs |
| `ssh-pass [-v] [--dry-run] --ssh [<ssh arguments>]` | The same, but every word after `--ssh` goes to `ssh`. Use this form in functions, aliases and settings |
| `ssh-pass [-v] [--dry-run] --pass <entry> <ssh arguments>` | Runs `ssh` with the password of `<entry>`, without configuration and host check |
| `ssh-pass [-v] [--dry-run] --pass <entry> -- <command> [<arguments>]` | Generic mode: runs a command that starts `ssh`; rules must bind `<entry>` to the hosts |
| `ssh-pass [-v] explain <ssh arguments>` | Shows the destination, the rule and the entry |
| `ssh-pass add <entry>` | Stores a new entry |
| `ssh-pass set <entry>` | Stores or replaces an entry |
| `ssh-pass rm <entry>` | Deletes an entry |
| `ssh-pass ls` | Lists the entry names |
| `ssh-pass --eval <fish\|bash\|zsh> [--no-git]` | Prints the code for the [shell setup](shell-setup.md) |
| `ssh-pass --help`, `-h` | Prints the usage |
| `ssh-pass --version`, `-V` | Prints the version |

`--pass=<entry>` is the same as `--pass <entry>`.

## Options

| Option | Meaning |
|---|---|
| `-v` | Writes debug lines to standard error, also at the password prompt. Never a password |
| `--dry-run` | Runs the checks, prints the [report](#the-report) and does not start the program |

Options of ssh-pass stand first. Everything after the first other word belongs to `ssh` or to the command.

A host with the name of a command, such as `ls`, `add` or `explain`, needs `--ssh`: `ssh-pass --ssh ls`.

## The report

`explain` and `--dry-run` print these lines, as far as they apply:

| Line | Value |
|---|---|
| `destination:` | `user@hostname` from `ssh -G` |
| `rule:` | File, line and `match` of the rule; `default`; `--pass`; or `none (pass-through)` for plain `ssh` |
| `binding:` | Generic mode: a rule that names the entry, one line for each |
| `warning:` | The pattern can match hosts in other domains, see [Patterns](configuration.md#patterns) |
| `entry:` | The entry name, or `none` |
| `host check:` | `each password prompt`, `none (--pass)` or `none (default entry)` |
| `backend:` | `macOS Keychain`, `Secret Service` or `1Password` |
| `entry status:` | `exists`, `not found`, `locked`, `unavailable`, or `not checked (1Password)` |
| `command:` | `--dry-run` only: the command that would run |

The exit status is the one that a real run would stop with at that point, or 0.

## Exit status

After the checks, ssh-pass becomes the program that it starts. The exit status is then the one of `ssh` or
of the command. These are the ones of ssh-pass itself:

| Status | Meaning |
|---|---|
| 1 | Other failure |
| 2 | Wrong arguments |
| 3 | The entry does not exist |
| 4 | The password store is locked, or access was denied |
| 5 | The password store or `op` is not available |
| 6 | `ssh` is missing, older than 8.4, or did not report its version |
| 7 | `add`: the entry exists already |
| 8 | `add` or `set`: the password is empty, too long, has a forbidden byte, or the two answers differ |
| 9 | Generic mode: no rule names the entry |
| 10 | The configuration file has an error |
| 11 | `ssh -G` failed or took longer than 5 seconds |
| 126 | The command cannot be executed |
| 127 | The command was not found |

A signal during `add` or `set` gives 128 plus its number, for example 130 for Ctrl-C.

## Environment

ssh-pass reads:

| Variable | Use |
|---|---|
| `XDG_CONFIG_HOME`, `HOME` | [Location](configuration.md#location) of the configuration |
| `PATH` | Finds `ssh`, `op` and the command of generic mode |
| `SSH_ASKPASS` | Your own askpass program. It gets the prompts that ssh-pass does not answer; without one they go to the terminal |
| `XDG_RUNTIME_DIR`, else `TMPDIR` | Directory for the notes that a password was given to an `ssh` process. They hold no password |
| `DBUS_SESSION_BUS_ADDRESS` | Linux: the session bus of the Secret Service |

For the program that it starts, ssh-pass sets `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force` and variables that
start with `SSH_PASS_`. They hold the entry name and the rules, never a password. Do not set them yourself.
When no rule and no `default` applies, ssh-pass changes nothing in the environment.
