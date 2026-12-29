# Security model

## What ssh-pass protects

**The password stays out of view.** It is never in the arguments or the environment of a process, in a file,
in a log or in a message. ssh-pass reads it only when `ssh` asks, writes it to `ssh` once, and overwrites its
own copies. Core dumps are off in the ssh-pass processes that hold it; ssh-pass does not change this for `ssh`.
ssh-pass itself opens no network connection.

**Only the right process gets it.** ssh-pass answers a password prompt only if

- the process that asks is an executable named `ssh`,
- this process comes from the ssh-pass that you started, without another `ssh` in between, and
- the prompt is a password prompt. Host keys, key passphrases and one-time codes go to you.

**Only the right host gets it.** When a rule picked the entry, and always in
[generic mode](usage.md#generic-mode----bound-to-hosts), ssh-pass asks `ssh -G` at the prompt where the
process connects to. The first rule that matches this destination must name the entry. The text of the
prompt does not count, because the server can choose it.

**Once.** An `ssh` process gets at most one answer. When it asks again, ssh-pass ends the connection. If the
password cannot be read, ssh-pass also ends the connection and does not send an empty one.

## Where there is no host check

- `ssh-pass --pass <entry> user@host`: you named the entry and the host yourself.
- The [`default`](configuration.md#the-default-entry) entry: any server that no rule matches gets it.

## What it relies on

- **Host keys.** ssh-pass binds a password to a name or an address, not to a machine. Only the host-key check
  of OpenSSH tells machines apart. Keep `known_hosts` filled, and do not set `StrictHostKeyChecking` to `no`
  or `accept-new`.
- **Your OpenSSH configuration.** ssh-pass does not notice a `ProxyCommand`, `ProxyJump` or `Match exec` that
  sends a bound name to another machine.
- **Your user account.** Other programs that run as you can change the configuration or start `ssh` through
  ssh-pass themselves. While 1Password is authorised, they can read its items too.

The server that you log in to sees the password, as with every password login. Use a different one for each
device where you can.

## Recommendations

- Name the user and an exact host, or a pattern that starts with `*.`. For addresses use a range.
- Leave `default` out.
- Prefer SSH keys wherever the device takes them.

The [security inspection notes](https://github.com/Erik142/ssh-pass/blob/main/docs/security-inspection.md) in
the repository go through the code path by path. They are written for developers.
