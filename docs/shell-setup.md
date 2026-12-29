# Shell setup

With one line in the start file of your shell, `ssh`, `scp`, `sftp`, `rsync` and `git` use ssh-pass and
you never type its name.

| Shell | File | Line |
|---|---|---|
| fish | `~/.config/fish/config.fish` | `ssh-pass --eval fish \| source` |
| bash | `~/.bashrc` | `eval "$(ssh-pass --eval bash)"` |
| zsh | `~/.zshrc` | `eval "$(ssh-pass --eval zsh)"` |

`ssh-pass` must be in `PATH` at that point, so put the line below the one that sets `PATH`. Then open a new
shell.

A host without a rule works as before, with your keys, your agent and the normal password prompt, unless
your configuration has a [`default`](configuration.md#the-default-entry) entry.

## What the line does

`ssh-pass --eval <shell>` only prints code; run it to read what your shell gets. The code

- defines the shell functions `ssh`, `scp` and `sftp`,
- exports `RSYNC_RSH`, `GIT_SSH_COMMAND` and `GIT_SSH_VARIANT`.

## Leave git alone

```sh
ssh-pass --eval zsh --no-git
```

With `--no-git` the code sets nothing for `git`. Use it if your git configuration has a
`core.sshCommand` that you want to keep, because `GIT_SSH_COMMAND` overrides that setting.

## Good to know

- **Variables that you set yourself stay.** An `RSYNC_RSH` or `GIT_SSH_COMMAND` that is already set is
  kept. With `GIT_SSH` set, the code sets no git variable.
- **An alias can win.** An existing bash or zsh alias `ssh`, `scp` or `sftp` still applies when you type
  the name. In fish the new function replaces it.
- **A `default` entry reaches further.** With a `default`, `git`
  and `rsync` to a host without a rule get that password if the server asks for one. This includes hosts
  that a submodule URL names.
- **Batch mode has no passwords.** `sftp -b` and `scp -B` turn password logins off in OpenSSH. For a batch
  file use `sftp -oBatchMode=no -b <file> <host>`, with that option first.
- **Inside generic mode the outer entry counts.** Under `ssh-pass --pass <entry> -- <command>`, an
  `ssh-pass` that the command starts through these settings picks no entry of its own. It runs `ssh`
  under the binding of `<entry>`.
- **Completion.** Completion of host names works as before. Completion of remote paths (`scp host:<Tab>`)
  has not been tested. It can start `ssh` through ssh-pass.

## Programs that do not use your shell

`ssh`, `scp` and `sftp` are functions of your shell, so they work for commands that you type. A script, `make`
or `sudo` does not see them and runs the plain programs. `rsync` and `git` read the exported variables, so they
use ssh-pass there too.

For a whole script, use [generic mode](usage.md#generic-mode----bound-to-hosts):
`ssh-pass --pass <entry> -- ./deploy.sh`. In other places name ssh-pass yourself, always with `--ssh`:

| Place | Setting |
|---|---|
| git, for one repository | `git config core.sshCommand "ssh-pass --ssh"` and `git config ssh.variant ssh` |
| one command in a script | `ssh-pass --ssh admin@switch1.example.net` |
| rsync | `rsync -e "ssh-pass --ssh" ...` |

For a jump host with a password, write a `ProxyCommand` in the `Host` block of the hosts behind it. The block
must not match the jump host itself:

```text
Host *.inside.example.net
    ProxyCommand ssh-pass --ssh -W %h:%p jump.example.net
```

Do not leave out `--ssh`. A process that ssh-pass started has `SSH_PASS_ENTRY` in its environment, and
there `ssh-pass <one argument>` means "answer this prompt" and does not connect.
