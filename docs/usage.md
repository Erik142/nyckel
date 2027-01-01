# Usage

| Form | Use it for |
|---|---|
| [`nyckel user@host`](#mapping-mode-nyckel-userhost) | `ssh`; the configuration picks the entry |
| [`nyckel --pass <entry> user@host`](#one-ssh-run-with-an-entry-that-you-name) | `ssh` with an entry that you name, without a rule |
| [`nyckel --pass <entry> -- <command>`](#generic-mode----bound-to-hosts) | any command that starts `ssh`, such as `scp` or a script |
| [`nyckel explain user@host`](#check-without-connecting) | see which entry applies |
| [`nyckel fill --pane <pane_id>`](#fill-a-password-into-a-tmux-pane) | type a password into a tmux pane, for `sudo` or a serial console |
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
the first rule that matches the `user@hostname` that `ssh -G` resolves from the arguments. When no
rule matches, nyckel runs `ssh` with your arguments and your environment unchanged and reads no
password: `ssh` then uses your keys, your agent or its own password prompt, as it does without
nyckel. With `unmatched = "pick"` in `config.toml` you choose an entry at the password prompt
instead. `nyckel explain <ssh arguments>` shows which rule applies. To use nyckel for every `ssh`
command, define a shell function that passes `--ssh`, for example in fish:

    function ssh; nyckel --ssh $argv; end

nyckel reads none of the arguments after `--ssh`, so `ssh -v host`, `ssh -V` and a host named
`ls` reach `ssh` unchanged. Without `--ssh`, a first argument such as `-v`, `-V`, `ls`, `rm` or
`explain` is a nyckel option or command.

Through the function, nyckel stops with its own exit status instead of running `ssh` in these
cases: 6 when `ssh` is not OpenSSH 8.4 or later, 10 when `config.toml` is invalid, and 11 when
`config.toml` has a rule or `unmatched = "pick"` and `ssh -G` fails, for example for `ssh -h` or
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
nyckel refuses to start (exit 9) when no rule names `<entry>`. Add a rule with `match = "*"` to
bind an entry to every host that no earlier rule matches. `nyckel user@host` without `--pass`
checks the destination of its `ssh` process in the same way when a rule selected the entry; if
that rule is `match = "*"`, every host that no earlier rule matches passes the check.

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

## The picker for a host without a rule

With `unmatched = "pick"` in `config.toml` (above the first `[[host]]`), you choose the entry at the password
prompt of a host that no rule matches. It needs `fzf` in an absolute directory of `PATH`; `tmux` is not needed.
Rules, `--pass` and [generic mode](#generic-mode----bound-to-hosts) work as without the key.

```console
$ nyckel explain admin@switch9.example.net
destination: admin@switch9.example.net
rule: none (picker)
entry: chosen at the prompt
host check: none (chosen at the prompt)
```

nyckel starts `ssh` with your arguments unchanged. When `ssh` asks for the password, a list opens on the
terminal.

### What it shows

- The lines `host:` and `user:`: the host and the user that `ssh -G` prints for the arguments of the `ssh`
  that asks. The host is **not proof of the machine** that `ssh` reached, see the
  [security model](security-model.md#the-picker-for-a-host-without-a-rule). The port is not shown.
- Nothing of the text of the prompt.
- Every character of the host and the user other than printable ASCII as `\u{...}`, so that look-alike and
  invisible characters are visible.
- The entries that [`fill`](#pick-an-entry) offers: those of the password store and the
  [1Password references](1password.md) in `config.toml`, with their descriptions. If the store cannot be
  listed, the references are still offered and the picker says why.
- As the first line, selected when the list opens, `(type the password yourself)`.

### Choose or leave

Move to an entry with the arrow keys, or type to search, and press Enter. nyckel then reads that entry and
answers `ssh`.

To type the password yourself, press Enter on the first line, press Esc or Ctrl-C, or press Enter when your
search matches nothing. nyckel then shows the prompt of `ssh` on the terminal and passes your answer on. When
`ssh` asks again, the picker opens again; you keep the number of tries that `ssh` gives. A Ctrl-C at that
prompt ends the connection.

**A wrong choice ends the connection.** `ssh` gets one stored password. When it asks again, nyckel ends the
connection without a second picker; start the command again. The server has received the password that you
chose. If the entry cannot be read, nyckel ends the connection as well.

### Keys that you typed before

A stray Enter does not send a password: the first line is no entry. A second one answers the prompt that
follows with an empty line, as it would with plain `ssh`.

Before it opens the list, nyckel discards what you have typed. If something was waiting, it goes on discarding
until no key has arrived for 500 ms. **This does not catch everything.** Keys that you type after that check,
also while `fzf` is still loading, or after a pause of more than 500 ms, reach the search field. The first line
protects only while the search field is empty: if you type a password there out of habit and it matches an
entry, Enter sends that entry.

### The other questions

The picker is for password prompts only. Host key questions, key passphrases, one-time codes and new passwords
are shown on the terminal, also when `SSH_ASKPASS` names another program. A prompt that OpenSSH marks as a
confirmation or a notice (`SSH_ASKPASS_PROMPT`) still goes to that program.

### When there is no picker

Without a usable terminal, nyckel runs `ssh` with your arguments and environment unchanged and prints nothing,
as for `unmatched = "ssh"`. That is so when `/dev/tty` cannot be opened, as in cron jobs, and when
`SSH_ASKPASS_REQUIRE` is `force` or `prefer` and `SSH_ASKPASS` does not name nyckel, as some IDEs set it.
`-v` then prints a `picker: off:` line. The picker also never opens when `ssh` asks for no password, as with a
key login or `BatchMode=yes`.

If the picker is due but cannot be shown, for example because `fzf` is missing or the terminal is too small to
show the host and the user completely, nyckel prints `nyckel: no picker: <reason>; prompt delegated` and shows
the prompt. [Troubleshooting](troubleshooting.md#the-picker) lists the reasons.

### Several questions at once

On one terminal, the runs for hosts without a rule take turns, for example with `git fetch --jobs=4`: while one
shows a picker or a question, the others wait. This also holds for their host key and other questions. After
60 seconds a waiting run shows its password prompt or question anyway, over the open picker. Runs on different
terminals do not wait for each other. Runs for hosts with a rule and plain `ssh` take no turn and can write over
an open picker.

A command in the background of a shell (`ssh host cmd &`) is stopped by the terminal when its picker is due,
as plain `ssh` is at its prompt. Until you continue or end it, the other runs on the terminal wait those 60
seconds at each question.

### Jump hosts

In such a run, an `ssh` that `ssh` itself starts for a jump host (`-J`, `ProxyJump`) gets its own picker, which
shows the jump host. No rule is used for it: if a rule matches the jump host, nyckel prints
`no picker: a rule matches ...` and you type the password.

This holds only when **no rule matches the target**. A rule for the target makes the run an ordinary one: a
jump host without a rule then gets no picker, and its prompt goes to your `SSH_ASKPASS` program or the
terminal. This also happens after you add the rule that nyckel suggests. To have a rule used for a jump host,
[write a `ProxyCommand`](shell-setup.md#programs-that-do-not-use-your-shell).

### The rule that skips the picker

After a choice, nyckel writes the rule for it to the terminal:

```text
nyckel: if this password was right, this rule in /home/you/.config/nyckel/config.toml skips the picker:
[[host]]
match = "admin@switch9.example.net"
entry = "network/switches"
```

nyckel does not know whether the password was right, and it never writes the configuration file. It shows no
rule for a jump host, while another run for a host without a rule has [its turn](#several-questions-at-once) at
the terminal, or when no rule would match exactly this user and host, for example a host with a zone such as
`fe80::1%en0`. Other programs on the terminal do not count: the rule can appear between the lines of a plain
`ssh`, of a run with a rule, or of a prompt that was shown after the wait of 60 seconds.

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

## Fill a password into a tmux pane

`nyckel fill --pane <pane_id> [--no-enter]` lets you pick an entry in `fzf` and types its password into
that pane, for prompts that do not reach `ssh`: `sudo` or a login on a serial console, on this machine,
over SSH or over a serial line. It starts only when you run it, and it has **no host binding**: check that
the pane shows the right prompt of the right machine. Read [what this means](security-model.md#nyckel-fill).

It needs tmux 3.2 or later, `fzf`, and a tmux client: without `TMUX` in the environment it stops.

Add this line to `~/.tmux.conf`. The key then opens a popup that types a stored password into the
pane where you pressed it:

```tmux
bind-key F run-shell -C "display-popup -EE 'nyckel fill --pane #{pane_id}'"
```

Keep the `run-shell -C`: a direct `bind-key F display-popup ...` does not expand `#{pane_id}`. The popup
closes when `fill` succeeds or you leave it, and stays open to show an error. If the tmux server does not
find `nyckel`, write its full path. `fill` looks for `tmux`, `fzf` and `op` in the absolute directories of
its `PATH`.

### Pick an entry

The list holds the entries of the password store and every [1Password reference](1password.md) in
`config.toml`. An [`[[entry]]` table](configuration.md#descriptions-for-the-picker) adds a description,
and you can search names and descriptions. If the store cannot be listed, the references are still offered
and the picker says why. nyckel starts `fzf` without your `FZF_*` variables.

Above the list the picker shows the pane ID, the program in the pane, the last line on its screen and
whether input there is hidden. Leaving the picker types nothing.

After the password nyckel presses Enter. With `--no-enter` it does not; add it to the command in the
binding.

### The confirmation

Before it reads the password, nyckel asks `[y/N]` when the pane may show what is typed. Only `y` or `Y`
types. The pane counts as a relay when its program is `ssh`, `mosh-client`, `telnet`, `picocom`, `minicom`,
`tio` or `cu`.

| The picker shows | When | Question |
|---|---|---|
| `hidden` | another program, at a password prompt (line input on, echo off) | no |
| `cannot be checked over <program>` | a relay, unless its terminal has line input and echo on | no |
| `NOT hidden` | a relay with line input and echo on, or another program not at a password prompt, such as a shell | yes |
| `unknown` | the terminal of the pane cannot be read | yes |

A connected `picocom`, `tio`, `minicom` or `cu` therefore does not ask. `screen` as a serial console asks
once in each `fill`, because nyckel cannot tell it from a local GNU screen. `sudo` that shows asterisks
(`pwfeedback`) may ask too.

### When nothing is typed

nyckel types only into the pane that it was given. It refuses, with exit status 12, a pane that is gone,
whose program has ended, that is in copy mode or another tmux mode, has `synchronize-panes` on or input
disabled, or already has a `pipe-pane`. It checks this before the picker and again before typing. At the
second check it also refuses when the program in the pane has changed, or when no question was asked and the
pane now needs one.

A password that is longer than 1023 bytes or holds a control character, such as a TAB, is not typed (exit
status 8).

### Known limits

- A pane that closes right after the typing, for example because its program exits when the password is
  right, makes nyckel report `the password may be incomplete in the pane`, although it arrived.
- A signal that arrives while nyckel types, for example because you close the popup, can take a few seconds
  to act.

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
