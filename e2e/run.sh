#!/usr/bin/env bash
# E2E sshd container control (T-06; consumed by T-12 and the CI workflows).
#
#   e2e/run.sh up          build the image, start the container, write known_hosts, ssh_config and the client keys
#   e2e/run.sh down        stop and remove the container
#   e2e/run.sh logs        print the sshd logs
#   e2e/run.sh reset-logs  truncate the sshd logs (use after probes, before the tests count lines)
#   e2e/run.sh resolver    map target.e2e.test to 127.0.0.1 in /etc/hosts (sudo; SC-143, C-17)
#   e2e/run.sh env         print `export` lines for the variables below
#
# Contract (PLAN A5): servers on 127.0.0.1:2201 (sshd-pw), :2202 (sshd-ki), :2203 (sshd-jump),
#   :2204 (sshd-code).
#   E2E_WORK_DIR     scratch dir (default: <repo>/.scratch/e2e, gitignored)
#   E2E_LOG_DIR      sshd-{pw,ki,jump,code}.log (default: $E2E_WORK_DIR/logs)
#   E2E_KNOWN_HOSTS  known_hosts with the host keys of all servers
#                    (entries for [localhost]:PORT and [127.0.0.1]:PORT)
#   E2E_SSH_CONFIG   convenience ssh_config pinning UserKnownHostsFile to E2E_KNOWN_HOSTS
#   E2E_KEY_DIR      private keys for sshd-code: with-passphrase, without-passphrase
# When GITHUB_ENV is set, `up` appends the variables to it for later workflow steps.
#
# Test fixtures only; the users and passwords are fixed by the spec (see e2e/Dockerfile).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"

: "${E2E_WORK_DIR:=$repo/.scratch/e2e}"
: "${E2E_LOG_DIR:=$E2E_WORK_DIR/logs}"
: "${E2E_KNOWN_HOSTS:=$E2E_WORK_DIR/known_hosts}"
: "${E2E_SSH_CONFIG:=$E2E_WORK_DIR/ssh_config}"
: "${E2E_KEY_DIR:=$E2E_WORK_DIR/keys}"
E2E_IMAGE="${E2E_IMAGE:-nyckel-e2e-sshd:local}"
E2E_CONTAINER="${E2E_CONTAINER:-nyckel-e2e-sshd}"

print_env() {
    printf 'E2E_WORK_DIR=%s\nE2E_LOG_DIR=%s\nE2E_KNOWN_HOSTS=%s\nE2E_SSH_CONFIG=%s\nE2E_KEY_DIR=%s\n' \
        "$E2E_WORK_DIR" "$E2E_LOG_DIR" "$E2E_KNOWN_HOSTS" "$E2E_SSH_CONFIG" "$E2E_KEY_DIR"
}

sends_ssh_banner() { # sends_ssh_banner <port>
    (
        exec 3<>"/dev/tcp/127.0.0.1/$1"
        IFS= read -r -t 3 banner <&3
        [[ "$banner" == SSH-2.0-* ]]
    ) 2>/dev/null
}

cmd_up() {
    command -v docker >/dev/null || { echo "run.sh: docker not found" >&2; exit 1; }
    docker rm -f "$E2E_CONTAINER" >/dev/null 2>&1 || true
    docker build -t "$E2E_IMAGE" "$here"

    mkdir -p "$E2E_LOG_DIR"
    chmod 0755 "$E2E_WORK_DIR" "$E2E_LOG_DIR"
    rm -f "$E2E_LOG_DIR"/sshd-*.log
    docker run -d --init --name "$E2E_CONTAINER" \
        -p 127.0.0.1:2201:2201 -p 127.0.0.1:2202:2202 -p 127.0.0.1:2203:2203 \
        -p 127.0.0.1:2204:2204 \
        -v "$E2E_LOG_DIR:/var/log/e2e" \
        "$E2E_IMAGE" >/dev/null

    local i
    for i in $(seq 1 60); do
        if docker exec "$E2E_CONTAINER" test -f /run/e2e-ready 2>/dev/null; then break; fi
        if [ "$i" = 60 ]; then
            echo "run.sh: container not ready after 60 s" >&2
            docker logs "$E2E_CONTAINER" >&2 || true
            exit 1
        fi
        sleep 1
    done

    : >"$E2E_KNOWN_HOSTS"
    local name port key
    for name in pw:2201 ki:2202 jump:2203 code:2204; do
        port="${name##*:}"
        key="$(docker exec "$E2E_CONTAINER" cat "/etc/sshd-e2e/keys/${name%%:*}_ed25519.pub" | cut -d' ' -f1,2)"
        printf '[localhost]:%s %s\n[127.0.0.1]:%s %s\n' "$port" "$key" "$port" "$key" >>"$E2E_KNOWN_HOSTS"
    done
    # ssh refuses a private key that others can read.
    mkdir -p "$E2E_KEY_DIR"
    for name in with-passphrase without-passphrase; do
        rm -f "$E2E_KEY_DIR/$name"
        (umask 077 && docker exec "$E2E_CONTAINER" cat "/etc/sshd-e2e/keys/$name" >"$E2E_KEY_DIR/$name")
    done
    cat >"$E2E_SSH_CONFIG" <<EOF
Host localhost 127.0.0.1
    UserKnownHostsFile $E2E_KNOWN_HOSTS
    GlobalKnownHostsFile /dev/null
    StrictHostKeyChecking yes
EOF

    # The ready file only says that the sshd processes were started, and Docker accepts connections
    # to a published port before anything listens on it. So wait until each server sends its banner.
    for port in 2201 2202 2203 2204; do
        for i in $(seq 1 30); do
            if sends_ssh_banner "$port"; then break; fi
            [ "$i" = 30 ] && { echo "run.sh: no SSH server answers on port $port" >&2; exit 1; }
            sleep 1
        done
    done

    if [ -n "${GITHUB_ENV:-}" ]; then print_env >>"$GITHUB_ENV"; fi
    print_env
}

# SC-143 needs a name that resolves to 127.0.0.1 and differs from the typed alias (REQS E2E
# environment, "resolver entry"). Idempotent; uses sudo when not root. CI runners only: it edits
# /etc/hosts, so it refuses to run on a developer machine (CI=true on common CI systems).
cmd_resolver() {
    [ -n "${CI:-}" ] || { echo "run.sh: resolver: CI only (it edits /etc/hosts)" >&2; exit 1; }
    local entry='127.0.0.1 target.e2e.test'
    if getent hosts target.e2e.test 2>/dev/null | grep -q '^127\.0\.0\.1[[:space:]]'; then return 0; fi
    if [ "$(id -u)" = 0 ]; then
        echo "$entry" >>/etc/hosts
    else
        echo "$entry" | sudo tee -a /etc/hosts >/dev/null
    fi
    getent hosts target.e2e.test | grep -q '^127\.0\.0\.1[[:space:]]' \
        || { echo "run.sh: target.e2e.test does not resolve to 127.0.0.1" >&2; exit 1; }
}

cmd_down() {
    docker rm -f "$E2E_CONTAINER" >/dev/null 2>&1 || true
}

cmd_logs() {
    local f
    for f in "$E2E_LOG_DIR"/sshd-*.log; do
        [ -e "$f" ] || continue
        echo "==> $f"
        cat "$f"
    done
}

cmd_reset_logs() {
    local f
    for f in "$E2E_LOG_DIR"/sshd-*.log; do
        [ -e "$f" ] && : >"$f"
    done
    return 0
}

case "${1:-}" in
    up) cmd_up ;;
    down) cmd_down ;;
    logs) cmd_logs ;;
    reset-logs) cmd_reset_logs ;;
    resolver) cmd_resolver ;;
    env) print_env | sed 's/^/export /' ;;
    *) echo "usage: $0 up|down|logs|reset-logs|resolver|env" >&2; exit 2 ;;
esac
