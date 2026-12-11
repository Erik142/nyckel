#!/usr/bin/env bash
# Benchmark for NFR-01 and NFR-02 on the macOS development machine, with the native Keychain
# backend. Both are "Should" targets: a miss is printed as a FINDING and does not fail the script.
#
#   NFR-01  wrapper pre-exec overhead: process start to exec of the target, p95 <= 150 ms
#   NFR-02  askpass release latency: process start to exit 0 after the release, p95 <= 150 ms
#
# It uses the REAL login keychain: it creates one entry `ssh-pass-bench-<pid>` (a made-up
# password, not a secret), reads it 100+ times, and removes it on exit. It refuses to run
# unless you confirm that with SSH_PASS_BENCH_NATIVE=1. Keychain may ask once for access to the
# item; answer "Always Allow" or the first run will include the prompt time.
#
#   SSH_PASS_BENCH_NATIVE=1 scripts/bench.sh
#
# Method (per measurement 50 consecutive runs, wall clock of fork+exec+wait in perl):
#   wrapper: `ssh-pass --pass <entry> host` with a stub `ssh` first in PATH. The wrapper runs
#            `ssh -V` and the keychain existence check, then execs the stub, which exits at once.
#            Reported time = pre-exec overhead + the stub's own run; the stub alone is measured
#            as the baseline and subtracted from the median.
#   release: fake-ssh (a compiled stand-in named `ssh`, so process binding works) binds itself
#            and runs `ssh-pass` as askpass once. The same fake-ssh without a prompt is the
#            baseline. Estimate = p95(run with release) - median(baseline).
# fake-ssh comes from a separate `--features test-backend` build in target/bench-helpers; the
# ssh-pass under test is the default release build (no fake backend), run with
# SSH_PASS_TEST_BACKEND unset.
set -euo pipefail

runs="${BENCH_RUNS:-50}"
budget_ms="${BENCH_BUDGET_MS:-150}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

die() { echo "bench.sh: $*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || die "NFR-01/NFR-02 are measured on macOS with the native Keychain"
if [ "${SSH_PASS_BENCH_NATIVE:-}" != 1 ]; then
    sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    die "set SSH_PASS_BENCH_NATIVE=1 to run against your login keychain"
fi
command -v perl >/dev/null || die "perl is required for timing"
case "$runs" in '' | *[!0-9]*) die "BENCH_RUNS must be a number" ;; esac

cd "$repo"
cargo build --release --locked --bin ssh-pass
cargo build --release --locked --features test-backend --bin fake-ssh --target-dir target/bench-helpers
ssh_pass="$repo/target/release/ssh-pass"
fake_ssh="$repo/target/bench-helpers/release/fake-ssh"

work="$(mktemp -d "${TMPDIR:-/tmp}/ssh-pass-bench.XXXXXX")"
entry="ssh-pass-bench-$$"
secret="bench-password-$$"
unset SSH_PASS_TEST_BACKEND

entry_created=0
cleanup() {
    if [ "$entry_created" = 1 ]; then
        "$ssh_pass" rm "$entry" 2>/dev/null || echo "bench.sh: remove the entry by hand: ssh-pass rm $entry" >&2
    fi
    rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/stub" "$work/bin" "$work/tmp" "$work/rec"
# shellcheck disable=SC2016  # the stub's `$1` must stay literal
printf '#!/bin/sh\n[ "$1" = "-V" ] && echo "OpenSSH_9.9p1, bench stub" >&2\nexit 0\n' >"$work/stub/ssh"
chmod 0755 "$work/stub/ssh"
cp "$fake_ssh" "$work/bin/ssh"
printf '%s\n' "$secret" | TMPDIR="$work/tmp" "$ssh_pass" set "$entry"
entry_created=1

# time_runs <n> <command...>: one elapsed time in ms per line; fails when a run exits non-zero.
time_runs() {
    perl -MTime::HiRes=time -e '
        my $n = shift @ARGV;
        for (1 .. $n) {
            my $t0 = time;
            my $pid = fork() // die "fork: $!\n";
            if (!$pid) {
                open STDIN, "<", "/dev/null"; open STDOUT, ">", "/dev/null"; open STDERR, ">", "/dev/null";
                exec @ARGV or exit 127;
            }
            waitpid $pid, 0;
            my $ms = (time - $t0) * 1000;
            die "run failed with status " . ($? >> 8) . ": @ARGV\n" if $? != 0;
            printf "%.1f\n", $ms;
        }' "$@"
}

# pct <file> <min|median|p95|max>: nearest-rank percentiles over one value per line.
pct() {
    sort -n "$1" | awk -v what="$2" '
        { v[NR] = $1 }
        END {
            rank = (what == "median") ? 0.5 : (what == "p95") ? 0.95 : (what == "max") ? 1 : 0
            i = (rank == 0) ? 1 : int(rank * NR + 0.999999)
            printf "%.1f", v[i]
        }'
}

report() { # report <label> <file>
    printf '  %-34s min %6s  median %6s  p95 %6s  max %6s ms\n' "$1" \
        "$(pct "$2" min)" "$(pct "$2" median)" "$(pct "$2" p95)" "$(pct "$2" max)"
}

verdict() { # verdict <nfr> <estimate ms>
    if awk -v v="$2" -v b="$budget_ms" 'BEGIN { exit !(v <= b) }'; then
        echo "$1: p95 about $2 ms <= $budget_ms ms: met"
    else
        echo "FINDING: $1: p95 about $2 ms exceeds the $budget_ms ms target (Should, not a failure)"
    fi
}

export TMPDIR="$work/tmp"

echo "== NFR-01 wrapper pre-exec overhead ($runs runs) =="
(
    export PATH="$work/stub:$PATH"
    time_runs "$runs" "$work/stub/ssh" bench-host >"$work/stub-alone.ms"
    time_runs "$runs" "$ssh_pass" --pass "$entry" bench-host >"$work/wrapper.ms"
)
report "stub target alone (baseline)" "$work/stub-alone.ms"
report "ssh-pass --pass + stub target" "$work/wrapper.ms"
wrapper_p95="$(awk -v a="$(pct "$work/wrapper.ms" p95)" -v b="$(pct "$work/stub-alone.ms" median)" 'BEGIN { printf "%.1f", a - b }')"

echo "== NFR-02 askpass release latency ($runs runs) =="
(
    export FAKE_SSH_RECORD_DIR="$work/rec" FAKE_SSH_SELF_BIND=1 SSH_ASKPASS="$ssh_pass" SSH_PASS_ENTRY="$entry"
    time_runs "$runs" "$work/bin/ssh" admin@bench-host >"$work/fake-alone.ms"
    export FAKE_SSH_PROMPT="admin@bench-host's password: "
    time_runs 1 "$work/bin/ssh" admin@bench-host >/dev/null
    [ "$(cat "$work/rec/answer")" = "$secret" ] || die "the release did not return the stored password"
    time_runs "$runs" "$work/bin/ssh" admin@bench-host >"$work/release.ms"
)
report "fake ssh, no prompt (baseline)" "$work/fake-alone.ms"
report "fake ssh + askpass release" "$work/release.ms"
release_p95="$(awk -v a="$(pct "$work/release.ms" p95)" -v b="$(pct "$work/fake-alone.ms" median)" 'BEGIN { printf "%.1f", a - b }')"

echo "== result (p95 minus baseline median) =="
verdict "NFR-01" "$wrapper_p95"
verdict "NFR-02" "$release_p95"
