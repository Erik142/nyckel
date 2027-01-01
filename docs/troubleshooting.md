# Troubleshooting

Start with these two. Neither connects to the host:

```sh
nyckel explain <the same arguments as for ssh>
nyckel -v --dry-run <the same arguments as for ssh>
```

To see the decisions at the password prompt, log in with `nyckel -v user@host`.

## ssh still asks for the password

| `explain` prints | Cause and remedy |
|---|---|
| `rule: none (pass-through)` | No rule matches the `destination` line. Compare `match` with that line, not with what you typed: `HostName` and `User` in `~/.ssh/config` change it |
| `rule: none (picker)` | No rule matches, and `unmatched = "pick"` is set: you get the [picker](usage.md#the-picker-for-a-host-without-a-rule) |
| the rule that you expect | You typed `ssh` and not `nyckel`. Add the [shell setup](shell-setup.md), or check with `type ssh` that the function is active |
| the rule that you expect, and the setup is active | nyckel answers `Password:`, `<user>@<host>'s password:` and `Password for <user>@<host>:`. It passes every other prompt on to you. `nyckel -v user@host` shows it as `other prompt` |

## Messages at the prompt

| Message | Cause and remedy |
|---|---|
| `Permission denied` from `ssh`, or `password requested again by the same ssh process` | The server refused the password. Store the right one with `nyckel set <entry>`, or correct it in 1Password |
| `entry '...' is not bound to ...; prompt delegated` | The first rule that matches this host names another entry, or no rule matches. Add a rule or change their order |
| `cannot determine the destination of ssh process ...` | `ssh -G` failed for the arguments of that process. The reason is in the message |
| `backend locked or access denied` | The unlock dialog was dismissed, or there was none |
| `1Password read failed: ...` | The text is from `op`. Try the same reference with `op read` |
| `1Password read timed out after 60 s` | 1Password got no answer in time. Log in again |

After a message with `aborting connection`, nyckel has stopped `ssh`.

## Messages before the connection

| Message | Cause and remedy |
|---|---|
| `entry '...' not found` | Store it with `nyckel add <entry>`, or correct the name in the rule |
| `entry '...' not found; it is still stored under the old name ssh-pass: run 'nyckel migrate'` | Run `nyckel migrate`, see [Upgrading](upgrading.md). `rm` prints `entry not found; ...` |
| `entry '...' is bound to no host in ...` | Generic mode needs a rule that names the entry. Add one |
| `found OpenSSH ..., but 8.4 or newer is required` | Install a newer OpenSSH and put it first in `PATH` |
| `cannot resolve the destination with ssh -G: ...` | `ssh` refuses the arguments or its configuration. Run `ssh -G <arguments>` to see why |
| `1Password unavailable: op not found` | Install `op`. Its directory must be an absolute path in `PATH` |
| `backend unavailable: Secret Service: ...` | Linux: no D-Bus session or no Secret Service provider. Common in a session without a desktop |
| `backend unavailable: Secret Service has no default collection` | Linux: create a default keyring in your keyring program |
| `backend locked` | See the next section |

## The picker

When nyckel cannot show the [picker](usage.md#the-picker-for-a-host-without-a-rule), it prints
`nyckel: no picker: <reason>; prompt delegated` and shows the prompt of `ssh`, where you can type the password.

| Reason | Cause and remedy |
|---|---|
| `fzf not found in PATH` | Install `fzf`. Its directory must be an absolute path in `PATH` |
| `fzf failed: ...` | `fzf` did not start, or ended with an error. The text after the colon says how |
| `no entries to choose from` | The store has no entry and `config.toml` has no 1Password reference |
| `backend locked`, `access denied`, `backend unavailable: ...` | The store cannot be listed and `config.toml` has no 1Password reference |
| `the terminal is too small to show the destination` | Make the window larger. It also applies when the window shrank while the picker was open |
| `a rule matches <user>@<host>` | A jump host with a rule, in a run for a target without one. Type the password, or see [Jump hosts](usage.md#jump-hosts) |
| `another question on this terminal took longer than 60 s` | Another run held the terminal, for example with an open picker. Type the password, or answer the other run and start again |
| `cannot lock the terminal: ...` | The lock file in the [record directory](#the-record-directory) cannot be used. The text says why |
| `cannot determine the destination of ssh process ...` | `ssh -G` failed for the arguments of that process. The reason is in the message |
| `<path>:<line>: ...` or `<path>: ...` | The configuration file [has an error](#the-configuration-file) by now |

No picker and no message: a rule may match the host (`explain` shows which one), the terminal may not be
usable (`-v` prints `picker: off:`, see [when there is no picker](usage.md#when-there-is-no-picker)), or `ssh`
may ask for no password.

## The record directory

`cannot record attempt: record directory ...; aborting connection` means that the directory in which nyckel
notes its answers is not safe to use: it belongs to another user, others can enter it, or it is a symbolic
link. nyckel then releases no password. This also ends password logins to hosts without a rule that would get
the picker.

The directory is `$XDG_RUNTIME_DIR/nyckel`, without that variable `$TMPDIR/nyckel-<uid>`, and without both
`nyckel-<uid>` in the temporary directory of the system (`/tmp` on Linux), where `<uid>` is your user ID.

- It is yours: remove it, nyckel creates it again with mode 0700.
- It belongs to another user, who can create `/tmp/nyckel-<uid>` before you: set `TMPDIR` to a directory that
  only you can write, or ask an administrator to remove the other one.

## The keychain is locked

When you log in to a Mac over SSH, macOS cannot show the dialog that unlocks the keychain, and nyckel stops
with exit status 4. Unlock it in that session:

```sh
security unlock-keychain
```

On Linux, unlock the keyring with its own program, or log in to the desktop session.

## macOS asks whether nyckel may use the entry

macOS asks when the program is not the one that stored the entry, for example after an update. Choose **Always
Allow** if you want no question the next time.

## macOS does not open the downloaded program

See the note in [Installation](installation.md#prebuilt-binaries).

## The configuration file

The message has the form `<file>:<line>: <reason>`, or `<file>: <reason>` when nyckel refuses the whole file:

| Reason | Remedy |
|---|---|
| `writable by group or others` | `chmod go-w ~/.config/nyckel/config.toml` |
| `cannot read: No such file or directory (os error 2)` | The new path, or its directory `nyckel`, is a symbolic link to a missing target, and an [old config file](configuration.md#location) exists. Repair or remove the link |
| `not owned by you or root` | Change the owner of the file |
| `unknown key` | Correct the key. `unmatched` must stand above the first `[[host]]` and `[[entry]]` line |
| `'unmatched' has the wrong type`, `'unmatched' is not "ssh" or "pick"` | Write `unmatched = "pick"` or `unmatched = "ssh"`, or remove the line |
| `'default' was removed: ...` | Remove the line. If hosts without a rule still need a password, add a last rule with `match = "*"`, or set `unmatched = "pick"`, see [Upgrading](upgrading.md#from-nyckel-040-and-older) |
| `'host' has the wrong type` | Write `[[host]]` with two brackets |
| `[[host]] without 'match'`, `[[host]] without 'entry'` | Every rule needs both keys |
| `'match' is not a valid address range` | A `/` in the host makes it a range: use `<address>/<prefix length>` |
| `'match' has an invalid prefix length` | 0 to 32 for IPv4, 0 to 128 for IPv6 |
| `'match' has host bits set beyond the prefix length` | Write the first address of the range: `10.0.5.0/24`, not `10.0.5.7/24` |
| `'entry' is not a valid entry name` | See [Store passwords](usage.md#store-passwords) |
| `'entry' is not a valid 1Password reference` | See [Write a reference](1password.md#write-a-reference) |
| `'name' is not a valid entry name`, `'name' is not a valid 1Password reference` | The same for `name` in [`[[entry]]`](configuration.md#descriptions-for-the-picker) |
| `[[entry]] without 'name'` | Every `[[entry]]` table needs a `name` |
| `'name' is the same as in an earlier [[entry]]` | Keep one table for each entry |
| `'description' is empty`, `'description' is longer than 255 bytes` | Use 1 to 255 bytes, or leave the key out |
| `more than 1000 [[entry]] tables` | Remove tables |
| `not valid TOML` | Check quotes and brackets on that line |

## Report a problem

Open an [issue](https://github.com/Erik142/nyckel/issues) with the output of `nyckel --version`, `ssh -V`
and the command with `-v`. The debug lines hold no password, but they do hold host names, user names and entry
names. Replace those first.
