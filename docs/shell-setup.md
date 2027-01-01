# Shell setup

With one line in the start file of your shell, `ssh`, `scp`, `sftp`, `rsync` and `git` use nyckel and
you never type its name.

| Shell | File | Line |
|---|---|---|
| fish | `~/.config/fish/config.fish` | `nyckel --eval fish \| source` |
| bash | `~/.bashrc` | `eval "$(nyckel --eval bash)"` |
| zsh | `~/.zshrc` | `eval "$(nyckel --eval zsh)"` |

`nyckel` must be in `PATH` at that point, so put the line below the one that sets `PATH`. Then open a new
shell.

A host without a rule works as before, with your keys, your agent and the normal password prompt. With
[`unmatched = "pick"`](configuration.md#hosts-without-a-rule) the password prompt of such a host opens the
[picker](usage.md#the-picker-for-a-host-without-a-rule) instead.

## What the line does

`nyckel --eval <shell>` only prints code; run it to read what your shell gets. The code

- defines the shell functions `ssh`, `scp` and `sftp`,
- exports `RSYNC_RSH`, `GIT_SSH_COMMAND` and `GIT_SSH_VARIANT`.

## Leave git alone

```sh
nyckel --eval zsh --no-git
```

With `--no-git` the code sets nothing for `git`. Use it if your git configuration has a
`core.sshCommand` that you want to keep, because `GIT_SSH_COMMAND` overrides that setting.

## Good to know

- **Variables that you set yourself stay.** An `RSYNC_RSH` or `GIT_SSH_COMMAND` that is already set is
  kept. With `GIT_SSH` set, the code sets no git variable.
- **An alias can win.** An existing bash or zsh alias `ssh`, `scp` or `sftp` still applies when you type
  the name. In fish the new function replaces it.
- **A rule with `match = "*"` reaches further.** With such a [rule](configuration.md#hosts-without-a-rule), `git`
  and `rsync` to a host that no earlier rule matches get its password if the server asks for one. This includes
  hosts that a submodule URL names.
- **The picker reaches `git` and `rsync` too.** With `unmatched = "pick"`, a `git` or `rsync` run to a host
  without a rule opens the picker on your terminal. The host can come from a submodule URL, so read the `host:`
  line before you choose. A program that waits for the password prompt of `ssh` in a terminal, such as an
  `expect` script, sees the picker instead. Use `command ssh` there; for `git` and `rsync`, unset
  `GIT_SSH_COMMAND` and `RSYNC_RSH` for that program.
- **Batch mode has no passwords.** `sftp -b` and `scp -B` turn password logins off in OpenSSH. For a batch
  file use `sftp -oBatchMode=no -b <file> <host>`, with that option first.
- **Inside generic mode the outer entry counts.** Under `nyckel --pass <entry> -- <command>`, a
  `nyckel` that the command starts through these settings picks no entry of its own. It runs `ssh`
  under the binding of `<entry>`.
- **Completion.** Completion of host names works as before. Completion of remote paths (`scp host:<Tab>`)
  has not been tested. It can start `ssh` through nyckel.

## Programs that do not use your shell

`ssh`, `scp` and `sftp` are functions of your shell, so they work for commands that you type. A script, `make`
or `sudo` does not see them and runs the plain programs. `rsync` and `git` read the exported variables, so they
use nyckel there too.

For a whole script, use [generic mode](usage.md#generic-mode----bound-to-hosts):
`nyckel --pass <entry> -- ./deploy.sh`. In other places name nyckel yourself, always with `--ssh`:

| Place | Setting |
|---|---|
| git, for one repository | `git config core.sshCommand "nyckel --ssh"` and `git config ssh.variant ssh` |
| one command in a script | `nyckel --ssh admin@switch1.example.net` |
| rsync | `rsync -e "nyckel --ssh" ...` |

For a jump host with a password, write a `ProxyCommand` in the `Host` block of the hosts behind it. The block
must not match the jump host itself:

```text
Host *.inside.example.net
    ProxyCommand nyckel --ssh -W %h:%p jump.example.net
```

This is also the way to have a rule used for a jump host. Without it, `-J` and `ProxyJump` give a jump host a
[picker](usage.md#jump-hosts) only with `unmatched = "pick"` and only when no rule matches the target.

Do not leave out `--ssh`. A process that nyckel started has `NYCKEL_ENTRY` in its environment, and
there `nyckel <one argument>` means "answer this prompt" and does not connect.
