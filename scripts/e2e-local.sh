#!/usr/bin/env bash
# Release checklist step (NFR-12): run the end-to-end scenarios SC-78 to SC-83, SC-202 and SC-357
# to SC-362 (pick runs) with the local OpenSSH client (on the macOS development machine: the 10.6p1
# that ships with the OS) against the E2E sshd container. Needs Docker running. nyckel uses the fake
# backend, never the Keychain.
#
#   scripts/e2e-local.sh            start the container, run, stop the container
#   E2E_KEEP_UP=1 scripts/e2e-local.sh   leave the container running afterwards
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

command -v ssh >/dev/null || { echo "e2e-local.sh: ssh not found" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "e2e-local.sh: the Docker daemon is not running" >&2; exit 1; }

echo "client under test: $(ssh -V 2>&1)"
if [ "${E2E_KEEP_UP:-}" != 1 ]; then
    trap 'e2e/run.sh down' EXIT
fi
e2e/run.sh up >/dev/null
eval "$(e2e/run.sh env)"
e2e/run.sh reset-logs

export NYCKEL_E2E=1
if ! cargo test --features test-backend --test e2e -- --ignored --test-threads=1 \
    sc_78 sc_79 sc_80 sc_81 sc_82 sc_83 sc_202 pick_; then
    echo "e2e-local.sh: failed; sshd logs follow" >&2
    e2e/run.sh logs >&2
    exit 1
fi
echo "e2e-local.sh: SC-78 to SC-83, SC-202 and SC-357 to SC-362 passed with $(ssh -V 2>&1)"
