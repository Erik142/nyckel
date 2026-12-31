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
| `unknown key` | Correct the key |
| `'default' was removed: ...` | Remove the line. If hosts without a rule still need that entry, add it as a last rule with `match = "*"`, see [Upgrading](upgrading.md#from-nyckel-040-and-older) |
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
