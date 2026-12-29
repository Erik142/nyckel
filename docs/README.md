# ssh-pass

ssh-pass logs in to SSH hosts that accept only a password. It takes the password from the macOS
Keychain, the Linux Secret Service or 1Password and hands it to OpenSSH through `SSH_ASKPASS`, the
interface that OpenSSH has for this.

![A terminal: a password is stored once, explain shows which rule applies, and ssh logs in without a prompt](images/demo.svg)

Use it for network devices, appliances and embedded boards that cannot hold an SSH key. Where a key
works, use a key.

## What it does

- **Picks the password by host.** Rules in one file map hosts to entry names. The file holds no
  passwords.
- **Leaves every other host alone.** For a host without a rule, ssh-pass runs plain `ssh` with your
  keys, your agent and its own prompt, unless you set a [`default`](configuration.md#the-default-entry)
  entry.
- **Works with your tools.** One line of [shell setup](shell-setup.md) covers `ssh`, `scp`, `sftp`,
  `rsync` and `git`.
- **Checks the host before it answers.** An `ssh` process gets a password only if a rule binds the
  password to the host that this process connects to. The exceptions are entries that you name with
  `--pass` for one `ssh` run, and the `default` entry.
- **Tries once.** ssh-pass never answers twice for the same connection, so a wrong password costs one
  attempt and not three.

## How it works

1. You run `ssh-pass user@host`, or `ssh` through the shell setup.
2. ssh-pass asks `ssh -G` which user and host name your arguments mean, and looks for a rule.
3. It starts `ssh` with itself as the askpass program. Only the *name* of the entry is passed on.
4. When the server asks for a password, `ssh` runs ssh-pass, which checks that it was started by that
   `ssh`, reads the password and writes it to `ssh`.

Every other question, such as a new host key, a key passphrase or a one-time code, goes to you.

## Where to go next

| You want to | Read |
|---|---|
| log in to the first host | [Getting started](getting-started.md) |
| install, update or remove it | [Installation](installation.md) |
| write rules | [Configuration](configuration.md) and the [example file](config.example.toml) |
| look up an option or an exit status | [Command line](command-line.md) |
| know what it protects against | [Security model](security-model.md) |
| find out why something fails | [Troubleshooting](troubleshooting.md) |
| change the code | [Building and testing](building.md) and [Contributing](contributing.md) |
