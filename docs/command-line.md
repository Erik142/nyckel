# Command line

`nyckel --help` prints the same forms in short.

## Forms

| Form | What it does |
|---|---|
| `nyckel [-v] [--dry-run] <ssh arguments>` | Mapping mode: the configuration picks the entry, then `ssh` runs |
| `nyckel [-v] [--dry-run] --ssh [<ssh arguments>]` | The same, but every word after `--ssh` goes to `ssh`. Use this form in functions, aliases and settings |
| `nyckel [-v] [--dry-run] --pass <entry> <ssh arguments>` | Runs `ssh` with the password of `<entry>`, without configuration and host check |
| `nyckel [-v] [--dry-run] --pass <entry> -- <command> [<arguments>]` | Generic mode: runs a command that starts `ssh`; rules must bind `<entry>` to the hosts |
| `nyckel [-v] explain <ssh arguments>` | Shows the destination, the rule and the entry |
| `nyckel add <entry>` | Stores a new entry |
| `nyckel set <entry>` | Stores or replaces an entry |
| `nyckel rm <entry>` | Deletes an entry |
| `nyckel ls` | Lists the entry names |
| `nyckel migrate [--delete-old]` | [`migrate`](upgrading.md#what-migrate-does): copy the entries stored by ssh-pass; `--delete-old` also deletes the old ones |
| `nyckel fill --pane <pane_id> [--no-enter]` | [Types a password that you pick](usage.md#fill-a-password-into-a-tmux-pane) into a tmux pane. `<pane_id>` is `%` and 1 to 10 digits. Each option at most once, in any order; `--no-enter` presses no Enter |
| `nyckel --eval <fish\|bash\|zsh> [--no-git]` | Prints the code for the [shell setup](shell-setup.md) |
| `nyckel --help`, `-h` | Prints the usage |
| `nyckel --version`, `-V` | Prints the version |

`--pass=<entry>` is the same as `--pass <entry>`.

## Options

| Option | Meaning |
|---|---|
| `-v` | Writes debug lines to standard error, also at the password prompt. Never a password |
| `--dry-run` | Runs the checks, prints the [report](#the-report) and does not start the program |

Options of nyckel stand first. Everything after the first other word belongs to `ssh` or to the command.

A host with the name of a command, such as `ls`, `add`, `migrate`, `fill` or `explain`, needs `--ssh`:
`nyckel --ssh ls`. A host named `fill` can also be written with a user: `nyckel admin@fill`. With the
[shell setup](shell-setup.md), `ssh fill` works as before.

`-v` and `--dry-run` cannot be used with `fill`.

## The report

`explain` and `--dry-run` print these lines, as far as they apply:

| Line | Value |
|---|---|
| `destination:` | `user@hostname` from `ssh -G` |
| `rule:` | File, line and `match` of the rule; `--pass`; `none (pass-through)` for plain `ssh`; or `none (picker)` |
| `binding:` | Generic mode: a rule that names the entry, one line for each |
| `warning:` | The pattern can match hosts in other domains, see [Patterns](configuration.md#patterns) |
| `entry:` | The entry name, `none`, or `chosen at the prompt` |
| `host check:` | `each password prompt`, `none (--pass)` or `none (chosen at the prompt)` |
| `backend:` | `macOS Keychain`, `Secret Service` or `1Password` |
| `entry status:` | `exists`, `not found`, `locked`, `unavailable`, or `not checked (1Password)` |
| `command:` | `--dry-run` only: the command that would run |

The exit status is the one that a real run would stop with at that point, or 0.

For a host that gets the [picker](usage.md#the-picker-for-a-host-without-a-rule), the report has no `backend:`
and no `entry status:` line. Without a usable terminal it is the pass-through report, and `-v` adds
`picker: off: no terminal` or `picker: off: SSH_ASKPASS_REQUIRE is set`. The `config:` line of `-v` ends in
`unmatched: ssh` or `unmatched: pick` when the file was read.

## Exit status

After the checks, nyckel becomes the program that it starts. The exit status is then the one of `ssh` or
of the command. These are the ones of nyckel itself. `fill` starts no program in its place; it exits with 0
when it typed the password, and also when you left the picker or answered no.

| Status | Meaning |
|---|---|
| 1 | Other failure. `fill`: for example no `TMUX`, no `fzf`, tmux older than 3.2, or the typing failed |
| 2 | Wrong arguments |
| 3 | The entry does not exist. `fill`: also nothing to choose from |
| 4 | The password store is locked, or access was denied |
| 5 | The password store or `op` is not available. `fill`: also `op read` failed |
| 6 | `ssh` is missing, older than 8.4, or did not report its version |
| 7 | `add`: the entry exists already |
| 8 | `add` or `set`: the password is empty, too long, has a forbidden byte, or the two answers differ. `fill`: the stored password is empty, longer than 1023 bytes or has a control character, so it is not typed |
| 9 | Generic mode: no rule names the entry |
| 10 | The configuration file has an error |
| 11 | `ssh -G` failed or took longer than 5 seconds. Mapping mode runs it when the file has a rule or `unmatched = "pick"`; `explain` always does |
| 12 | `fill`: the [pane cannot take the password](usage.md#when-nothing-is-typed), or changed |
| 126 | The command cannot be executed |
| 127 | The command was not found |

`migrate` exits with 0 when no entry failed and with 1 when one did.

A signal during `add`, `set`, `migrate` or `fill` gives 128 plus its number, for example 130 for Ctrl-C.

## Environment

nyckel reads:

| Variable | Use |
|---|---|
| `XDG_CONFIG_HOME`, `HOME` | [Location](configuration.md#location) of the configuration |
| `PATH` | Finds `ssh`, `op` and the command of generic mode; `fzf` for `fill` and the picker; `tmux` for `fill` |
| `TMUX` | `fill` only, required: names the tmux server |
| `SSH_ASKPASS` | Your own askpass program. It gets the prompts that nyckel does not answer; without one they go to the terminal. In a run [that can show the picker](usage.md#the-other-questions), only prompts that OpenSSH marks with `SSH_ASKPASS_PROMPT` go to your program |
| `SSH_ASKPASS_REQUIRE` | With `unmatched = "pick"`: `force` or `prefer` [turns the picker off](usage.md#when-there-is-no-picker), unless `SSH_ASKPASS` names nyckel |
| `XDG_RUNTIME_DIR`, else `TMPDIR` | Directory for the notes that a password was given to an `ssh` process, and for the lock by which pickers take turns. Neither holds a password. Without either, nyckel uses the temporary directory of the system. `fill` makes its FIFO there, or in `/tmp` without either |
| `DBUS_SESSION_BUS_ADDRESS` | Linux: the session bus of the Secret Service |

For the program that it starts, nyckel sets `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force` and variables that
start with `NYCKEL_`. They hold the entry name and the rules, never a password. Do not set them yourself.
For a host that gets the picker, `NYCKEL_ENTRY` is `?` and no rules are passed on. When no rule applies and
there is no picker, nyckel changes nothing in the environment. `fzf` gets no `FZF_*` variable.
