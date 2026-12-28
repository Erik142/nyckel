#!/usr/bin/env bash
# shellcheck disable=SC2329,SC2016  # functions are used via check(); askpass body is meant literal
# PLACEHOLDER TEST TARGET (T-06). Container smoke probe that stands in until T-12 adds
# `tests/e2e.rs` (SC-78..SC-85). Checks the container contract of PLAN A5 only; it does not
# exercise ssh-pass. Requires a running `e2e/run.sh up` and E2E_KNOWN_HOSTS in the environment
# (use `eval "$(e2e/run.sh env)"`).
#
# T-12: replace the CI call of this script by the real target
#   SSH_PASS_E2E=1 cargo test --features test-backend --test e2e -- --ignored
# (the workflows already run it when tests/e2e.rs exists). Keep this probe if useful, but note it
# writes successful logins into the sshd logs: it calls `run.sh reset-logs` at the end so tests
# that count log lines start clean.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${E2E_KNOWN_HOSTS:?E2E_KNOWN_HOSTS not set}"
container="${E2E_CONTAINER:-ssh-pass-e2e-sshd}"
fail=0
check() { # check <description> <command...>
    local d="$1"; shift
    if "$@" >/dev/null 2>&1; then echo "ok   $d"; else echo "FAIL $d"; fail=1; fi
}

ssh_opts=(-o "UserKnownHostsFile=$E2E_KNOWN_HOSTS" -o GlobalKnownHostsFile=/dev/null
    -o StrictHostKeyChecking=yes -o PubkeyAuthentication=no -o ConnectTimeout=10)

# 1. All three servers answer and refuse a non-interactive login (authentication failure message).
for port in 2201 2202 2203; do
    out="$(ssh -o BatchMode=yes "${ssh_opts[@]}" -p "$port" admin@127.0.0.1 true 2>&1 || true)"
    case "$out" in
        *"Permission denied"*) echo "ok   port $port answers (authentication refused)" ;;
        *) echo "FAIL port $port: unexpected output: $out"; fail=1 ;;
    esac
done

# 1b. Resolver entry for SC-143 (`e2e/run.sh resolver`): target.e2e.test must resolve to 127.0.0.1.
resolves() { getent hosts target.e2e.test | grep -q '^127\.0\.0\.1[[:space:]]'; }
check "resolver: target.e2e.test -> 127.0.0.1" resolves

# 2. Effective sshd configuration per server.
sshd_t() { docker exec "$container" /usr/sbin/sshd -T -f "/etc/sshd-e2e/$1.conf"; }
has() { grep -qx "$2" <<<"$1"; }
cfg_pw="$(sshd_t pw)"; cfg_ki="$(sshd_t ki)"; cfg_jump="$(sshd_t jump)"
check "sshd-pw: usepam no"                      has "$cfg_pw" 'usepam no'
check "sshd-pw: password auth"                  has "$cfg_pw" 'passwordauthentication yes'
check "sshd-pw: no keyboard-interactive"        has "$cfg_pw" 'kbdinteractiveauthentication no'
check "sshd-ki: usepam yes"                     has "$cfg_ki" 'usepam yes'
check "sshd-ki: password auth"                  has "$cfg_ki" 'passwordauthentication yes'
check "sshd-ki: keyboard-interactive"           has "$cfg_ki" 'kbdinteractiveauthentication yes'
check "sshd-jump: tcp forwarding allowed"       has "$cfg_jump" 'allowtcpforwarding yes'
check "sshd-jump: password auth"                has "$cfg_jump" 'passwordauthentication yes'
for s in pw ki jump; do
    cfg="cfg_$s"; check "sshd-$s: loglevel VERBOSE" has "${!cfg}" 'loglevel VERBOSE'
done

# 3. Users and fixed passwords, through SSH_ASKPASS (OpenSSH >= 8.4 honours SSH_ASKPASS_REQUIRE).
askpass="$(mktemp)"
trap 'rm -f "$askpass"' EXIT
printf '#!/bin/sh\nprintf "%%s\\n" "$E2E_PROBE_PW"\n' >"$askpass"
chmod 0700 "$askpass"
login() { # login <user> <password> <port>
    SSH_ASKPASS="$askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 E2E_PROBE_PW="$2" \
        ssh "${ssh_opts[@]}" -o NumberOfPasswordPrompts=1 -p "$3" "$1@127.0.0.1" true </dev/null
}
check "admin password on sshd-pw"     login admin canary-7f3a9c 2201
check "admin password on sshd-ki"     login admin canary-7f3a9c 2202
check "jumpuser password on sshd-jump" login jumpuser jump-pw-1 2203
check "longuser 1023-byte password on sshd-pw" login longuser "$(head -c 1023 /dev/zero | tr '\0' a)" 2201
not_login() { ! login "$@"; }
check "longuser 256-byte password refused on sshd-pw" not_login longuser "$(head -c 256 /dev/zero | tr '\0' a)" 2201

check "longuser 1022-byte password refused on sshd-pw" not_login longuser "$(head -c 1022 /dev/zero | tr '\0' a)" 2201
check "longuser password with a wrong last byte refused on sshd-pw" not_login longuser "$(head -c 1022 /dev/zero | tr '\0' a)b" 2201

"$here/run.sh" reset-logs
exit "$fail"
