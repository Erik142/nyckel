# Getting started

This page takes you from nothing to a login without a password prompt. The host `admin@switch1.example.net`
and the entry `network/switch1` are made up: use your own.

## 1. Install

You need OpenSSH 8.4 or later (`ssh -V` prints the version). With Rust 1.87 or later:

```sh
cargo install --git https://github.com/Erik142/ssh-pass --tag v0.3.0 --locked
```

[Installation](installation.md) has the prebuilt binaries and the other details.

## 2. Log in once with plain ssh

```sh
ssh admin@switch1.example.net
```

This puts the host key into `known_hosts`. Compare the fingerprint before you accept it: the check of
the host key is what keeps the password from going to another machine.

## 3. Store the password

```sh
ssh-pass add network/switch1
```

ssh-pass asks for the password twice and shows nothing while you type. The password goes to the macOS
Keychain or the Linux Secret Service. If it is in 1Password already, skip this step and use its
[reference](1password.md) as the entry name.

## 4. Write a rule

Create `~/.config/ssh-pass/config.toml`:

```toml
[[host]]
match = "admin@switch1.example.net"
entry = "network/switch1"
```

[Configuration](configuration.md) describes patterns and address ranges.

## 5. Check it

```sh
ssh-pass explain admin@switch1.example.net
```

```text
destination: admin@switch1.example.net
rule: /home/you/.config/ssh-pass/config.toml:1 admin@switch1.example.net
entry: network/switch1
host check: each password prompt
backend: Secret Service
entry status: exists
```

`explain` does not connect and does not read the password. If it prints `rule: none (pass-through)`,
the rule does not match the `destination` line.

## 6. Log in

```sh
ssh-pass admin@switch1.example.net
```

## 7. Leave out the name

With the [shell setup](shell-setup.md), plain `ssh`, `scp`, `sftp`, `rsync` and `git` use ssh-pass. Add
the line for your shell to its start file and open a new shell:

| Shell | File | Line |
|---|---|---|
| fish | `~/.config/fish/config.fish` | `ssh-pass --eval fish \| source` |
| bash | `~/.bashrc` | `eval "$(ssh-pass --eval bash)"` |
| zsh | `~/.zshrc` | `eval "$(ssh-pass --eval zsh)"` |

```sh
ssh admin@switch1.example.net
```
