#!/bin/bash
# Container entrypoint: generate per-server host keys and the client keys for sshd-code, start the
# four sshd, then create the ready file: the keys exist (run.sh waits for the servers themselves).
# Logs go to /var/log/e2e/sshd-{pw,ki,jump,code}.log (bind-mounted to $E2E_LOG_DIR by run.sh).
set -eu

keys=/etc/sshd-e2e/keys
mkdir -p "$keys" /var/log/e2e /run/sshd
for name in pw ki jump code; do
    [ -f "$keys/${name}_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C "e2e-$name" -f "$keys/${name}_ed25519"
done

# run.sh copies the private keys to the tests. The passphrase is a fixture, not a secret.
new_client_key() { # new_client_key <name> <passphrase>
    [ -f "$keys/$1" ] || ssh-keygen -q -t ed25519 -N "$2" -C "e2e-$1" -f "$keys/$1"
}
new_client_key with-passphrase e2e-passphrase
new_client_key without-passphrase ''
cat "$keys/with-passphrase.pub" "$keys/without-passphrase.pub" >"$keys/authorized_keys"

pids=()
for name in pw ki jump code; do
    # sshd -E creates a missing log as root 0600, unreadable for the unprivileged test user on the
    # bind mount. Pre-create it world-readable and -writable (throwaway test logs, no secrets):
    # the tests read it and `run.sh reset-logs` truncates it from the host. An existing file keeps
    # this mode when sshd appends to it.
    log="/var/log/e2e/sshd-${name}.log"
    touch "$log"
    chmod 0666 "$log"
    # Only sshd-code has PAM rules of its own (see the Dockerfile).
    sshd=/usr/sbin/sshd
    if [ "$name" = code ]; then sshd=/usr/sbin/sshd-code; fi
    # -D: stay in foreground, -E: append the log to a file.
    "$sshd" -D -f "/etc/sshd-e2e/${name}.conf" -E "/var/log/e2e/sshd-${name}.log" &
    pids+=("$!")
done

trap 'kill "${pids[@]}" 2>/dev/null || true; exit 0' TERM INT
touch /run/e2e-ready
# Stop the container as soon as any server dies.
wait -n "${pids[@]}"
