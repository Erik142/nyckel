# Upgrading from ssh-pass

nyckel is the new name of ssh-pass. The program, the variables (`SSH_PASS_*` is now `NYCKEL_*`), the store
service and the configuration directory have the new name. Your stored passwords stay under service
`ssh-pass` until you copy them. nyckel does not read them to log in.

## Steps

1. [Install nyckel](installation.md). Keep ssh-pass for now.
2. Copy the entries:

   ```sh
   nyckel migrate
   ```

3. [Replace the setup line](#the-setup-line) in the start file of your shell.
4. Start new shells.
5. Check with `nyckel ls` and one login.
6. Wait for every command that ssh-pass started to finish. Such a command fails at its next password prompt
   once the program is gone.
7. Remove the old program: `cargo uninstall ssh-pass`, or delete the file. Installing nyckel does not replace
   it. Do not put a link to nyckel or a copy of it at the old path: nyckel does not know the variables of
   ssh-pass, so a command that ssh-pass started would run nyckel with the password prompt as its arguments.
8. Move the configuration, if `~/.config/nyckel` does not exist yet:

   ```sh
   mv ~/.config/ssh-pass ~/.config/nyckel
   ```

   If `XDG_CONFIG_HOME` is set, the directories are `$XDG_CONFIG_HOME/ssh-pass` and
   `$XDG_CONFIG_HOME/nyckel` instead. Until then nyckel [reads the old file](configuration.md#location).
   ssh-pass needs it where it is.
9. Delete the old entries:

   ```sh
   nyckel migrate --delete-old
   ```

> [!WARNING]
> Do not run `ssh-pass set` while `nyckel migrate --delete-old` runs. A password that changes between the
> moment nyckel reads it and the moment it deletes it is lost.

## What `migrate` does

It copies each old entry that nyckel does not have yet. It never overwrites an entry of nyckel, and without
`--delete-old` it changes nothing under the old name, so you can run it again. It prints one line per entry,
such as `<entry>: copied` or `<entry>: already in nyckel`, or `nothing to migrate`.

With `--delete-old` it also deletes each old entry, after it has read the entry of nyckel and found the same
password. It prints `<entry>: copied, old entry deleted` or `<entry>: already in nyckel, old entry deleted`.

An entry that fails gives a line `nyckel: entry '<entry>': <reason>`, the other entries are still processed,
and the exit status is 1. The old entry is kept.

A store that is locked (exit status 4) or unavailable (5) stops the whole run instead. Entries that are
already copied stay; unlock the store and run `migrate` again. The store can also report one damaged entry as
"unavailable". That stops the run at this entry each time, so the entries after it are not copied. The message
does not name the entry: it is the next one, in alphabetical order with capitals first, after the last one
that `migrate` printed. Repair or delete it in Keychain Access or your keyring program, then run `migrate`
again.

On macOS, expect a dialog for each entry that nyckel reads, because another program stored it. Choose
**Allow**. Run `migrate` in a desktop session. `--delete-old` reads the old entries again, so the dialogs
come again.

You can run `nyckel migrate --delete-old` as the first command to see them only once. ssh-pass then finds no
entries, and every shell and script that still uses it stops with exit status 3. Do this only when nothing
uses ssh-pass any more.

Before you have copied an entry, nyckel stops with exit status 3:

```text
nyckel: entry 'router' not found; it is still stored under the old name ssh-pass: run 'nyckel migrate'
```

## The setup line

| Shell | Old line | New line |
|---|---|---|
| fish | `ssh-pass --eval fish \| source` | `nyckel --eval fish \| source` |
| bash | `eval "$(ssh-pass --eval bash)"` | `eval "$(nyckel --eval bash)"` |
| zsh | `eval "$(ssh-pass --eval zsh)"` | `eval "$(nyckel --eval zsh)"` |

If a start file still has the old line:

- While ssh-pass is installed, the shell uses ssh-pass and the old entries.
- After you remove it, each new shell prints "command not found" (fish: "Unknown command: ssh-pass"), defines
  nothing, and `ssh` asks for the password as usual.

A shell that ran the old line before you removed ssh-pass still calls it: `ssh`, `scp`, `sftp`, `rsync` and
`git` over SSH fail there. Start a new shell. `command ssh` works at once.

`RSYNC_RSH` and `GIT_SSH_COMMAND` are inherited, and the new line keeps values that are already set. A shell
started from an old session (tmux, an IDE, a desktop session) can therefore keep `ssh-pass --ssh`. Unset
`RSYNC_RSH`, `GIT_SSH_COMMAND` and `GIT_SSH_VARIANT` there and start a new shell, or restart the parent
program.

In tmux, every new window gets the variables that the tmux server started with, also after you unset them in a
shell. Remove them from the server, then open a new window:

```sh
tmux set-environment -g -u RSYNC_RSH
tmux set-environment -g -u GIT_SSH_COMMAND
tmux set-environment -g -u GIT_SSH_VARIANT
```

## Other places

Change the name wherever else you wrote it: scripts, aliases, `core.sshCommand`, `ProxyCommand`, `rsync -e`.
Scripts that read the `ssh-pass: ` prefix of messages or `SSH_PASS_*` variables need the new names.

> [!WARNING]
> Do not mix the two programs. Under a wrapper of one, the other does not see that wrapper and picks an entry
> itself, so it can send a password to a host that the outer program did not choose it for.

## When `--delete-old` keeps an entry

`the two stored passwords differ; old entry kept`: both are kept, and nyckel uses its own. The old one can be
the newer one, for example after `ssh-pass set` during the change. Delete nothing before you know which one
works. Log in once with `nyckel <host>`:

- It works: delete the old item in Keychain Access or your keyring program.
- It does not work: run `nyckel rm <entry>`, then `nyckel migrate` to copy the old one.

`more than one old item has this name; old entries kept` (Linux): nyckel has kept all of them. `migrate`
copied the one that ssh-pass used. Check it with a login, then delete the old items in your keyring program.

## Removing an entry

`nyckel rm` does not delete the old entry, so a later `migrate` can bring a removed entry back. To remove an
entry for good, run `nyckel migrate --delete-old` first.

## From nyckel 0.4.0 and older

The key `default` was removed. A configuration file that still has it stops nyckel with
[exit status](command-line.md#exit-status) 10. Through the [shell setup](shell-setup.md), `ssh`, `scp`, `sftp`,
`rsync` and `git` over SSH stop in the same way until you change the file. `command ssh` works meanwhile.

This also applies to a file that you [took over from ssh-pass](#steps). ssh-pass reads the changed file too,
while it is in the `ssh-pass` directory: it accepts the rule below, but refuses the key `unmatched` with
`unknown key`. Add that key only when nothing uses ssh-pass any more.

Before, above the first `[[host]]`:

```text
default = "lab/shared"
```

After, without that line, as the **last** rule of the file:

```toml
[[host]]
match = "*"
entry = "lab/shared"
```

The rule differs from `default` in two ways:

- nyckel now checks the host at the password prompt, as for every rule.
- The rule counts in [generic mode](usage.md#generic-mode----bound-to-hosts) too. So
  `nyckel --pass lab/shared -- <command>` is now allowed, and binds the entry to every host that no earlier
  rule matches.

See [Hosts without a rule](configuration.md#hosts-without-a-rule) before you add the rule. Leave it out if you
do not need it.

Instead of one entry for every host, you can choose at the password prompt. Write this above the first
`[[host]]`, and add no `*` rule:

```toml
unmatched = "pick"
```

nyckel 0.4.0 and older refuse a file with `unmatched`.
