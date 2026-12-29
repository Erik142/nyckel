# Security model

## What nyckel protects

**The password stays out of view.** It is never in the arguments or the environment of a process, in a file,
in a log or in a message. nyckel reads it only when `ssh` asks, writes it to `ssh` once, and overwrites its
own copies. Core dumps are off in the nyckel processes that hold it; nyckel does not change this for `ssh`.
nyckel itself opens no network connection.

The one exception is [`nyckel migrate`](upgrading.md#what-migrate-does), which reads passwords without `ssh`.
It reads each entry of the old name that nyckel does not have yet and writes it back to the same store. With
`--delete-old` it also reads the entries of both names to compare them before it deletes the old one. It gives
the passwords to no other program and does not show them.

**Only the right process gets it.** nyckel answers a password prompt only if

- the process that asks is an executable named `ssh`,
- this process comes from the nyckel that you started, without another `ssh` in between, and
- the prompt is a password prompt. Host keys, key passphrases and one-time codes go to you.

**Only the right host gets it.** When a rule picked the entry, and always in
[generic mode](usage.md#generic-mode----bound-to-hosts), nyckel asks `ssh -G` at the prompt where the
process connects to. The first rule that matches this destination must name the entry. The text of the
prompt does not count, because the server can choose it.

**Once.** An `ssh` process gets at most one answer. When it asks again, nyckel ends the connection. If the
password cannot be read, nyckel also ends the connection and does not send an empty one.

## Where there is no host check

- `nyckel --pass <entry> user@host`: you named the entry and the host yourself.
- The [`default`](configuration.md#the-default-entry) entry: any server that no rule matches gets it.

## What it relies on

- **Host keys.** nyckel binds a password to a name or an address, not to a machine. Only the host-key check
  of OpenSSH tells machines apart. Keep `known_hosts` filled, and do not set `StrictHostKeyChecking` to `no`
  or `accept-new`.
- **Your OpenSSH configuration.** nyckel does not notice a `ProxyCommand`, `ProxyJump` or `Match exec` that
  sends a bound name to another machine.
- **Your user account.** Other programs that run as you can change the configuration or start `ssh` through
  nyckel themselves. While 1Password is authorised, they can read its items too.

The server that you log in to sees the password, as with every password login. Use a different one for each
device where you can.

## Recommendations

- Name the user and an exact host, or a pattern that starts with `*.`. For addresses use a range.
- Leave `default` out.
- Prefer SSH keys wherever the device takes them.

The [security inspection notes](https://github.com/Erik142/nyckel/blob/main/docs/security-inspection.md) in
the repository go through the code path by path. They are written for developers.
