# Security model

## What nyckel protects

**The password stays out of view.** It is never in the arguments or the environment of a process, in a file,
in a log or in a message. nyckel reads it only when `ssh` asks, writes it to `ssh` once, and overwrites its
own copies. There are two exceptions, `migrate` and `fill`. Core dumps are off in the nyckel processes that
hold it; nyckel does not change this for `ssh`. nyckel itself opens no
network connection.

The first exception is [`nyckel migrate`](upgrading.md#what-migrate-does), which reads passwords without `ssh`.
It reads each entry of the old name that nyckel does not have yet and writes it back to the same store. With
`--delete-old` it also reads the entries of both names to compare them before it deletes the old one. It gives
the passwords to no other program and does not show them.

The second exception is [`nyckel fill`](#nyckel-fill), which types a password into a tmux pane.

**Only the right process gets it.** For `ssh`, nyckel answers a password prompt only if

- the process that asks is an executable named `ssh`,
- this process comes from the nyckel that you started, without another `ssh` in between (except in the
  [picker](#the-picker-for-a-host-without-a-rule), where the `ssh` of a jump host can get an answer), and
- the prompt is a password prompt. Host keys, key passphrases and one-time codes go to you.

**Only the right host gets it.** When a rule picked the entry, and always in
[generic mode](usage.md#generic-mode----bound-to-hosts), nyckel asks `ssh -G` at the prompt where the
process connects to. The first rule that matches this destination must name the entry. The text of the
prompt does not count, because the server can choose it.

**Once.** An `ssh` process gets at most one answer. When it asks again, nyckel ends the connection. If the
password cannot be read, nyckel also ends the connection and does not send an empty one.

## Where there is no host check

- `nyckel --pass <entry> user@host`: you named the entry and the host yourself.
- [The picker](#the-picker-for-a-host-without-a-rule), with `unmatched = "pick"`: you choose the entry at the
  prompt.
- [`nyckel fill`](#nyckel-fill): whatever reads the input of the pane gets it.

## The picker for a host without a rule

With `unmatched = "pick"`, nyckel offers its entries at the password prompt of a host that no rule matches.

- **No host check.** Every entry can be sent to every such host. You alone decide, by the host shown.
- **What the host is.** It is the name or address that `ssh -G` prints for the arguments of `ssh`, not what the
  server claims. The prompt text is not shown. The name can come from a URL that someone else wrote, such as a
  submodule URL.
- **It is not proof of the machine.** With `ProxyCommand`, `ProxyJump` or `Match exec`, or with a forged name
  resolution, `ssh` can reach another machine. Only the host-key check of OpenSSH tells machines apart.
- **A wrong choice is not undone.** The server that gets it has the password. nyckel ends the connection when
  that server asks again.
- **The port is not shown.** Two servers on one host and different ports look the same. Rules do not use the
  port either.
- **Jump hosts.** An `ssh` that `ssh` itself starts (`-J`, `ProxyJump`) can get an answer only here, when no rule
  matches the target.
- **Typed input.** nyckel discards keys typed before the picker opens, but keys typed after that check, also
  while `fzf` is still loading, or after a pause of more than 500 ms, reach the
  [search field](usage.md#keys-that-you-typed-before).
- **What `fzf` gets:** the host, the user, the entry names and descriptions, and why the store could not be
  listed. Never a password.

## `nyckel fill`

- **No host binding.** You alone decide that the pane shows the right prompt of the right machine. nyckel
  cannot know which machine reads the input, and a remote machine can imitate a prompt.
- **The wrong moment.** A password that is sent at the wrong moment can be echoed, stay in the scrollback,
  or run as a command and enter the shell history.
- **The echo check covers local programs only.** For SSH, serial lines and the other
  [relays](usage.md#the-confirmation) nyckel sees only the terminal on this side. It asks when that one
  shows input, but it cannot check the far end.
- **The pane can change.** nyckel checks the pane again before it types, but a program can still change
  between that check and the typing. A second program with the same name, such as a new `ssh`, is not
  noticed. If you answered the question with yes, the echo state is not judged a second time.
- **Other hands.** The password passes through a FIFO, which stores nothing on disk, `/bin/cat` and the
  tmux server. nyckel cannot clear their memory, and the program in the pane receives the password as typed
  input. Other programs that run as you stay out of scope.

## What it relies on

- **Host keys.** nyckel binds a password to a name or an address, not to a machine. Only the host-key check
  of OpenSSH tells machines apart. Keep `known_hosts` filled, and do not set `StrictHostKeyChecking` to `no`
  or `accept-new`.
- **Your OpenSSH configuration.** nyckel does not notice a `ProxyCommand`, `ProxyJump` or `Match exec` that
  sends a bound name to another machine.
- **Your user account.** Other programs that run as you can change the configuration or start `ssh` through
  nyckel themselves. While 1Password is authorised, they can read its items too.
- **A record directory of your own.** nyckel notes in it which `ssh` process has had its answer, and uses it
  only if you own it and no one else can enter it. On Linux without `XDG_RUNTIME_DIR` and `TMPDIR` it is
  `/tmp/nyckel-<uid>`, which another local user can create first. nyckel then releases no password and ends the
  connection at the password prompt, with `unmatched = "pick"` before any picker.
  [Troubleshooting](troubleshooting.md#the-record-directory) has the remedy.

The server that you log in to sees the password, as with every password login. Use a different one for each
device where you can.

## Recommendations

- Name the user and an exact host, or a pattern that starts with `*.`. For addresses use a range.
- Avoid a [rule with `match = "*"`](configuration.md#hosts-without-a-rule): its password goes to any server that no
  earlier rule matches and that asks for one.
- With the picker, read the `host:` and `user:` lines before you choose.
- Prefer SSH keys wherever the device takes them.

The [security inspection notes](https://github.com/Erik142/nyckel/blob/main/docs/security-inspection.md) in
the repository go through the code path by path. They are written for developers.
