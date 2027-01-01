<div align="center">

# nyckel

**Log in to password-only SSH hosts without typing the password.**<br>
The password comes from the macOS Keychain, the Linux Secret Service or 1Password.

[![Build](https://github.com/Erik142/nyckel/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/Erik142/nyckel/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/Erik142/nyckel)](https://github.com/Erik142/nyckel/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

[Getting started](https://github.com/Erik142/nyckel/blob/main/docs/getting-started.md) ·
[Configuration](https://github.com/Erik142/nyckel/blob/main/docs/configuration.md) ·
[Usage](https://github.com/Erik142/nyckel/blob/main/docs/usage.md) ·
[Documentation site](https://erik142.github.io/nyckel/)

<img src="https://raw.githubusercontent.com/Erik142/nyckel/main/docs/images/demo.svg" width="820" alt="A terminal: nyckel add stores a password, nyckel explain shows which rule applies, and ssh logs in without a prompt">

</div>

nyckel is for network devices, appliances and embedded boards that cannot hold an SSH key. It hands the
password to OpenSSH through `SSH_ASKPASS`, the interface that OpenSSH has for this.

## Features

- **One file maps hosts to passwords.** It holds host patterns, address ranges and entry names, never a
  password.
- **Works with your tools.** One line in the start file of fish, bash or zsh covers `ssh`, `scp`, `sftp`,
  `rsync` and `git`.
- **Passwords for other prompts.** [`nyckel fill`](https://github.com/Erik142/nyckel/blob/main/docs/usage.md#fill-a-password-into-a-tmux-pane)
  types a password that you pick into a tmux pane, for `sudo` and serial console logins, without a host check.
- **Other hosts stay as they are.** Without a rule, a host gets plain `ssh`, with
  your keys, your agent and its own prompt. With `unmatched = "pick"` you can
  [choose an entry at its password prompt](https://github.com/Erik142/nyckel/blob/main/docs/usage.md#the-picker-for-a-host-without-a-rule) instead.
- **The password is bound to the host.** nyckel checks where the `ssh` process connects to before it
  answers. The exceptions are `nyckel --pass <entry> user@host`, `nyckel fill` and the picker, where you
  choose the entry and the host shown is not proof of the machine.
- **One attempt.** A wrong password ends the connection and is not sent again.
- **The password stays out of view.** It is never in an argument, the environment, a file or a log.

## Quick start

You need OpenSSH 8.4 or later, and Rust 1.87 or later to build it. There are also
[prebuilt binaries](https://github.com/Erik142/nyckel/releases/latest) for macOS 14+ and Linux (glibc 2.31+),
on arm64 and x86_64.

**1. Install**

```sh
cargo install --git https://github.com/Erik142/nyckel --tag v0.4.0 --locked
```

Used it under its old name? See
[Upgrading from ssh-pass](https://github.com/Erik142/nyckel/blob/main/docs/upgrading.md).

**2. Store a password**

```sh
nyckel add network/core-switch
```

**3. Write a rule** in `~/.config/nyckel/config.toml`

```toml
[[host]]
match = "admin@core.switch.example.net"
entry = "network/core-switch"
```

**4. Check it, then log in**

```sh
nyckel explain admin@core.switch.example.net
nyckel admin@core.switch.example.net
```

**5. Use it for every `ssh` that you type** with one line in the start file of your shell

```sh
nyckel --eval fish | source      # fish: ~/.config/fish/config.fish
eval "$(nyckel --eval bash)"     # bash: ~/.bashrc
eval "$(nyckel --eval zsh)"      # zsh:  ~/.zshrc
```

## Documentation

Read it at **[erik142.github.io/nyckel](https://erik142.github.io/nyckel/)**, with search, or page by page on GitHub:

| Page | Contents |
|---|---|
| [Getting started](https://github.com/Erik142/nyckel/blob/main/docs/getting-started.md) | From the installation to the first login |
| [Installation](https://github.com/Erik142/nyckel/blob/main/docs/installation.md) | Requirements, prebuilt binaries, update, uninstall |
| [Configuration](https://github.com/Erik142/nyckel/blob/main/docs/configuration.md) | Rules, patterns, address ranges, and an [example file](https://github.com/Erik142/nyckel/blob/main/docs/config.example.toml) |
| [Usage](https://github.com/Erik142/nyckel/blob/main/docs/usage.md) | Entries, mapping mode, generic mode, dry runs |
| [Shell setup](https://github.com/Erik142/nyckel/blob/main/docs/shell-setup.md) | `ssh`, `scp`, `sftp`, `rsync` and `git` without typing `nyckel` |
| [1Password entries](https://github.com/Erik142/nyckel/blob/main/docs/1password.md) | Passwords that stay in 1Password |
| [Devices with changing addresses](https://github.com/Erik142/nyckel/blob/main/docs/changing-addresses.md) | Boards on DHCP |
| [Command line](https://github.com/Erik142/nyckel/blob/main/docs/command-line.md) | Every option, exit status and variable |
| [Security model](https://github.com/Erik142/nyckel/blob/main/docs/security-model.md) | What it protects against, and what not |
| [Troubleshooting](https://github.com/Erik142/nyckel/blob/main/docs/troubleshooting.md) | Messages and their remedies |
| [Building](https://github.com/Erik142/nyckel/blob/main/docs/building.md) and [Contributing](https://github.com/Erik142/nyckel/blob/main/docs/contributing.md) | Tests, pull requests, releases |

> [!IMPORTANT]
> nyckel binds a password to a host name or address and relies on the host-key check of OpenSSH. Keep
> `known_hosts` filled, and do not set `StrictHostKeyChecking` to `no` or `accept-new`.

## License

Licensed under either of Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license
([LICENSE-MIT](LICENSE-MIT)) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by
you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or
conditions.
