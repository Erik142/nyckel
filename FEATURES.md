# nyckel: feature list (draft)

## Mechanism
`nyckel` is one binary with two modes:
- **Wrapper mode** (`nyckel --pass <entry> user@host [ssh args]`): sets `SSH_ASKPASS=<self>`, `SSH_ASKPASS_REQUIRE=force`, and `NYCKEL_ENTRY=<entry>` (the entry **name** only, never the secret), then execs `ssh`.
- **Askpass mode** (ssh calls it with the prompt in argv[1]): reads the password from the backend and writes it to stdout.
No pty scraping and no expect.

## MVP (v0.1)
1. `nyckel --pass <entry> [ssh args...]` passes everything after the entry name straight to `ssh`.
2. Generic exec: `nyckel --pass <entry> -- scp|sftp|rsync|git ...` (anything that spawns OpenSSH).
3. Prompt classification: only answer password and keyboard-interactive `Password:` prompts. Hand everything else (host-key yes/no, passphrase, OTP) to the user's original `SSH_ASKPASS` if one is set, otherwise to `/dev/tty`.
4. One attempt only: the wrapper injects `-o NumberOfPasswordPrompts=1`. Askpass mode also tracks attempts per ssh process and refuses a second ask. A wrong password fails fast with a clear error, so there's no lockout and no brute-force behaviour.
5. Backends: macOS Keychain (`security` / Security.framework) and Linux Secret Service (libsecret). One backend trait or interface.
6. Entry management: `nyckel add|set|rm|ls <entry>` for the native backends. Entries are namespaced under service `nyckel` so they don't mix with other keychain items.
7. Secret hygiene: the secret never goes into argv, env, temp files or logs. Zeroize buffers after the write. Exit codes distinguish auth failure, missing entry and backend locked.
8. OpenSSH version check: require ≥ 8.4 (`SSH_ASKPASS_REQUIRE`). Error clearly on older versions.

## v0.2: defaults and mapping
9. Config file (`~/.config/nyckel/config.toml`) mapping host patterns to entries. Glob on the `ssh -G`-resolved `user@hostname`, first match wins. Running `nyckel root@host` with no `--pass` uses the mapping.
10. Global `default` entry, opt-in (since removed; use a `match = "*"` rule or `unmatched = "pick"`). Never try more than one entry per connection.
11. `nyckel explain user@host` shows which entry and backend would be used, without fetching the secret.
12. `--dry-run` and `-v` (debug log of prompt classification, never values).

## v0.3: more backends
13. `pass`/gopass, Bitwarden (`rbw`), 1Password (`op read op://…`), KeePassXC (`keepassxc-cli`). Each is an exec adapter selected by an entry URI scheme, e.g. `--pass op://Infra/router/password`, `--pass pass:net/switch1`, bare name = native keychain.
14. Optional OTP: a second prompt matching `Verification code:` is answered from `op` TOTP or `pass otp`, only if configured per entry.

## Nice-to-have
15. Unlock gating: Touch ID / user-presence via Keychain ACL, cached for N minutes.
16. Shell completions (fish/zsh/bash) for entries and hosts from `~/.ssh/config`.
17. Audit log of host, entry, timestamp and result (no secrets).
18. Homebrew tap and static Linux builds.

## Non-goals
- Iterating over password lists or "try defaults until one works".
- SSH key or agent management (1Password and KeePassXC already do that).
- Storing secrets in the config file.
- Remote `sudo` password injection.

## Open decisions
- Language: Rust (`keyring` + `zeroize` crates, single static binary) or Go (`zalando/go-keyring`).
- MVP platforms: macOS only, or macOS + Linux.
- Name: `nyckel` (decided 2026-12-29), because `ssh-pass` is close to `sshpass`.
