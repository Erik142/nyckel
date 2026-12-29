# Devices with changing addresses

Embedded Linux devices on DHCP often share one user and password, cannot hold SSH keys, and get addresses
that you do not know in advance. Write the rules so that they bind the password to the devices and to
nothing else.

## Prefer names

When the devices announce a name through mDNS (`<name>.local`) or register one in DNS through DHCP, write a
rule for the names, with the user:

```toml
[[host]]
match = "root@*.lab.example"
entry = "lab/boards"

[[host]]
match = "root@*.local"
entry = "lab/boards"
```

Any machine on the local network can claim an mDNS name, so the host keys below still matter.

## Otherwise use an address range

```toml
[[host]]
match = "root@10.0.5.0/24"
entry = "lab/boards"
```

Name the user, and make the range no wider than the DHCP pool. Do not write `root@10.0.5.*`: that pattern
also matches names in other domains.

## Host keys

An address that was one device yesterday can be another one today. Give these hosts a `known_hosts` file of
their own in `~/.ssh/config`:

```text
Host 10.0.5.* *.local
    UserKnownHostsFile ~/.ssh/known_hosts_lab
    CheckHostIP no
```

When a device is replaced, remove its old key:

```sh
ssh-keygen -R 10.0.5.7 -f ~/.ssh/known_hosts_lab
```

> [!CAUTION]
> Never set `StrictHostKeyChecking` to `no` or `accept-new` for these hosts. Any machine that obtains an
> address in the range would then receive the password.
