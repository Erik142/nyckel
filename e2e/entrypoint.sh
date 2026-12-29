#!/bin/bash
# Container entrypoint: generate per-server host keys, start the three sshd, then create the ready
# file: the host keys exist (run.sh waits for the servers themselves).
# Logs go to /var/log/e2e/sshd-{pw,ki,jump}.log (bind-mounted to $E2E_LOG_DIR by run.sh).
set -eu

keys=/etc/sshd-e2e/keys
mkdir -p "$keys" /var/log/e2e /run/sshd
for name in pw ki jump; do
    [ -f "$keys/${name}_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C "e2e-$name" -f "$keys/${name}_ed25519"
done

pids=()
for name in pw ki jump; do
    # sshd -E creates a missing log as root 0600, unreadable for the unprivileged test user on the
    # bind mount. Pre-create it world-readable and -writable (throwaway test logs, no secrets):
    # the tests read it and `run.sh reset-logs` truncates it from the host. An existing file keeps
    # this mode when sshd appends to it.
    log="/var/log/e2e/sshd-${name}.log"
    touch "$log"
    chmod 0666 "$log"
    # -D: stay in foreground, -E: append the log to a file.
    /usr/sbin/sshd -D -f "/etc/sshd-e2e/${name}.conf" -E "/var/log/e2e/sshd-${name}.log" &
    pids+=("$!")
done

trap 'kill "${pids[@]}" 2>/dev/null || true; exit 0' TERM INT
touch /run/e2e-ready
# Stop the container as soon as any server dies.
wait -n "${pids[@]}"
