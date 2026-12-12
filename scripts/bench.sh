#!/usr/bin/env bash
# Benchmark for NFR-01, NFR-02 and NFR-16 to NFR-19 on the macOS development machine, with the
# native Keychain backend. All are "Should" targets: a miss is printed as a FINDING and does
# not fail the script.
#
#   NFR-01  wrapper pre-exec overhead (--pass): process start to exec of the target, p95 <= 150 ms
#   NFR-02  askpass release latency without a host check: start to exit 0, p95 <= 150 ms
#   NFR-16  mapping-mode pre-exec overhead (ssh -V, config file, ssh -G): p95 <= 200 ms
#   NFR-17  askpass release latency with the host check (generic mode, and mapping mode with a
#           matched rule; record lookup, argument read, ssh -G): p95 <= 200 ms
#   NFR-18  `ssh-pass explain` run time to exit 0: p95 <= 200 ms
#   NFR-19  pass-through pre-exec overhead (destination matched by no rule, no `default`; ssh -V,
#           config file, ssh -G, exec; no backend access): p95 <= 200 ms
#
# NFR-16 to NFR-18 run against a generated config file of 100 [[host]] rules, only the last of
# which matches, mode 0600, in a temporary XDG_CONFIG_HOME. The generated ssh has no `Match exec`
# and no hostname canonicalisation; no unlock dialog is expected (answer the keychain's first
# access prompt with "Always Allow", or the first run will include the prompt time).
# NFR-19 runs against its own 100-rule config (no rule matches the destination, no `default`,
# mode 0600, separate temporary XDG_CONFIG_HOME). Pass-through never touches the backend, so that
# measurement uses no keychain entry.
#
# It uses the REAL login keychain: it creates one entry `ssh-pass-bench-<pid>` (a made-up
# password, not a secret), reads it 100+ times, and removes it on exit. It refuses to run
# unless you confirm that with SSH_PASS_BENCH_NATIVE=1.
#
#   SSH_PASS_BENCH_NATIVE=1 scripts/bench.sh
#
# Environment: BENCH_RUNS (default 50), BENCH_BUDGET_MS (NFR-01/02, default 150),
# BENCH_BUDGET_V2_MS (NFR-16 to NFR-19, default 200).
#
# Method (per measurement BENCH_RUNS consecutive runs, wall clock of fork+exec+wait in perl,
# one unrecorded warm-up run first; estimate = p95 of the runs minus the median of the baseline):
#   NFR-01:  `ssh-pass --pass <entry> host` with a stub `ssh` first in PATH. The wrapper runs
#            `ssh -V` and the keychain existence check, then execs the stub, which exits at once.
#            Baseline: the stub alone. The stub answers `-V` and `-G` and does nothing else.
#   NFR-16:  `ssh-pass host` (mapping mode) with the same stub: `ssh -V`, the config file,
#            `ssh -G`, the existence check, exec. Baseline: the stub alone. The stub is a shell
#            script and runs three times (-V, -G, exec) but only one run is subtracted, so the
#            estimate is slightly pessimistic.
#   NFR-18:  `ssh-pass explain host` with the stub, same pre-flight and the warning check, no
#            exec. Baseline: the stub alone.
#   NFR-19:  `ssh-pass pt-host` and `ssh-pass --ssh pt-host` with the stub, the 100-rule config
#            of which none matches `pt-host` and no default: `ssh -V`, the config file, `ssh -G`,
#            exec of the stub, no existence check. Baseline: the stub alone (a shell script run
#            three times, one run subtracted: slightly pessimistic). Needs code with pass-through.
#   NFR-02:  fake-ssh (a compiled stand-in named `ssh`, so process binding works) binds itself
#            and runs `ssh-pass` as askpass once. Baseline: the same fake-ssh without a prompt.
#   NFR-17:  the wrapper execs fake-ssh, which asks for one password: `ssh-pass --pass <entry>
#            -- ssh user@host` (generic mode) and `ssh-pass user@host` (mapping mode). Binding
#            data is set, so each release runs the host check. Baseline: the same command
#            without the prompt, so the pre-exec part cancels. The `ssh -G` of the check is
#            answered by fake-ssh, which is cheaper than a real OpenSSH `ssh -G`: the estimate
#            is a lower bound for a real client configuration.
# fake-ssh comes from a separate `--features test-backend` build in target/bench-helpers; the
# ssh-pass under test is the default release build (no fake backend), run with
# SSH_PASS_TEST_BACKEND unset.
# shellcheck disable=SC2030,SC2031  # each measurement sets its environment in a subshell on purpose
set -euo pipefail

runs="${BENCH_RUNS:-50}"
budget_ms="${BENCH_BUDGET_MS:-150}"
budget_v2_ms="${BENCH_BUDGET_V2_MS:-200}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rules=100

die() { echo "bench.sh: $*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || die "NFR-01/NFR-02/NFR-16 to NFR-19 are measured on macOS with the native Keychain"
if [ "${SSH_PASS_BENCH_NATIVE:-}" != 1 ]; then
    awk '/^# Method/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "${BASH_SOURCE[0]}" >&2
    die "set SSH_PASS_BENCH_NATIVE=1 to run against your login keychain"
fi
command -v perl >/dev/null || die "perl is required for timing"
case "$runs" in '' | *[!0-9]* | 0) die "BENCH_RUNS must be a positive number" ;; esac

case "${TMPDIR:-/tmp}" in /*) ;; *) die "TMPDIR must be an absolute path" ;; esac
cd "$repo"
cargo build --release --locked --bin ssh-pass
cargo build --release --locked --features test-backend --bin fake-ssh --target-dir target/bench-helpers
ssh_pass="$repo/target/release/ssh-pass"
fake_ssh="$repo/target/bench-helpers/release/fake-ssh"

work="$(mktemp -d "${TMPDIR:-/tmp}/ssh-pass-bench.XXXXXX")"
entry="ssh-pass-bench-$$"
secret="bench-password-$$"
# A leftover SSH_PASS_ENTRY would turn `ssh-pass host` into askpass mode.
unset SSH_PASS_TEST_BACKEND SSH_PASS_ENTRY SSH_PASS_BINDING SSH_PASS_WRAPPER_PID \
    SSH_PASS_WRAPPER_START SSH_PASS_ORIG_ASKPASS SSH_PASS_VERBOSE SSH_ASKPASS

entry_created=0
cleanup() {
    if [ "$entry_created" = 1 ]; then
        "$ssh_pass" rm "$entry" 2>/dev/null || echo "bench.sh: remove the entry by hand: ssh-pass rm $entry" >&2
    fi
    rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/stub" "$work/bin" "$work/tmp" "$work/rec"
# The stub answers `-V` and `-G` and does nothing for anything else (the exec of the wrapper).
cat >"$work/stub/ssh" <<'STUB'
#!/bin/sh
case "$1" in
-V) echo "OpenSSH_9.9p1, bench stub" >&2 ;;
-G) printf 'host bench-host\nuser benchuser\nhostname bench-host\nport 22\n' ;;
esac
exit 0
STUB
chmod 0755 "$work/stub/ssh"
cp "$fake_ssh" "$work/bin/ssh"
printf '%s\n' "$secret" | TMPDIR="$work/tmp" "$ssh_pass" set "$entry"
entry_created=1

# write_config: $rules [[host]] rules in $work/xdg/ssh-pass/config.toml (mode 0600); rules 1 to
# $rules-1 never match, the last one names the benchmark entry and matches `bench-host`.
write_config() {
    local dir="$work/xdg/ssh-pass" i
    mkdir -p "$dir"
    (
        umask 077
        for ((i = 1; i < rules; i++)); do
            printf '[[host]]\nmatch = "nomatch-%03d.invalid"\nentry = "%s-other"\n\n' "$i" "$entry"
        done
        printf '[[host]]\nmatch = "bench-host"\nentry = "%s"\n' "$entry"
    ) >"$dir/config.toml"
    chmod 0600 "$dir/config.toml"
    [ "$(grep -c '^\[\[host\]\]' "$dir/config.toml")" = "$rules" ] || die "generated config has the wrong rule count"
}
write_config

# write_config_passthrough: $rules [[host]] rules in $work/xdg-pt/ssh-pass/config.toml (mode 0600),
# none of which matches `pt-host`, and no `default`.
write_config_passthrough() {
    local dir="$work/xdg-pt/ssh-pass" i
    mkdir -p "$dir"
    (
        umask 077
        for ((i = 1; i <= rules; i++)); do
            printf '[[host]]\nmatch = "nomatch-%03d.invalid"\nentry = "%s-other"\n\n' "$i" "$entry"
        done
    ) >"$dir/config.toml"
    chmod 0600 "$dir/config.toml"
    [ "$(grep -c '^\[\[host\]\]' "$dir/config.toml")" = "$rules" ] || die "generated pass-through config has the wrong rule count"
    ! grep -q '^default' "$dir/config.toml" || die "generated pass-through config has a default"
}
write_config_passthrough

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

# net_p95 <runs file> <baseline file>: p95 of the runs minus the median of the baseline.
net_p95() {
    awk -v a="$(pct "$1" p95)" -v b="$(pct "$2" median)" 'BEGIN { printf "%.1f", a - b }'
}

verdict() { # verdict <label> <estimate ms> <budget ms>
    if awk -v v="$2" -v b="$3" 'BEGIN { exit !(v <= b) }'; then
        echo "$1: p95 about $2 ms <= $3 ms: met"
    else
        echo "FINDING: $1: p95 about $2 ms exceeds the $3 ms target (Should, not a failure)"
    fi
}

# stub_overhead <name> <command...>: <name>.ms (the command) and <name>-alone.ms (the stub alone).
stub_overhead() {
    local name="$1"
    shift
    time_runs 1 "$@" >/dev/null
    time_runs "$runs" "$work/stub/ssh" bench-host >"$work/$name-alone.ms"
    time_runs "$runs" "$@" >"$work/$name.ms"
}

# release_runs <name> <command...>: <name>-alone.ms (no prompt) and <name>.ms (one release per
# run). Needs the fake-ssh environment of the caller; the first release is checked for the secret.
release_runs() {
    local name="$1"
    shift
    unset FAKE_SSH_PROMPT
    time_runs "$runs" "$@" >"$work/$name-alone.ms"
    export FAKE_SSH_PROMPT="admin@bench-host's password: "
    rm -f "$work/rec/answer"
    time_runs 1 "$@" >/dev/null
    [ "$(cat "$work/rec/answer" 2>/dev/null)" = "$secret" ] || die "$name: the release did not return the stored password"
    time_runs "$runs" "$@" >"$work/$name.ms"
}

export TMPDIR="$work/tmp"

echo "== NFR-01 wrapper pre-exec overhead ($runs runs) =="
(
    export PATH="$work/stub:$PATH"
    stub_overhead wrapper "$ssh_pass" --pass "$entry" bench-host
)
report "stub target alone (baseline)" "$work/wrapper-alone.ms"
report "ssh-pass --pass + stub target" "$work/wrapper.ms"

echo "== NFR-16 mapping-mode pre-exec overhead, $rules rules ($runs runs) =="
(
    export PATH="$work/stub:$PATH" XDG_CONFIG_HOME="$work/xdg"
    stub_overhead mapping "$ssh_pass" bench-host
)
report "stub target alone (baseline)" "$work/mapping-alone.ms"
report "ssh-pass bench-host + stub target" "$work/mapping.ms"

echo "== NFR-18 explain run time, $rules rules ($runs runs) =="
(
    export PATH="$work/stub:$PATH" XDG_CONFIG_HOME="$work/xdg"
    stub_overhead explain "$ssh_pass" explain bench-host
)
report "stub target alone (baseline)" "$work/explain-alone.ms"
report "ssh-pass explain bench-host" "$work/explain.ms"

echo "== NFR-19 pass-through pre-exec overhead, $rules rules, no match, no default ($runs runs) =="
(
    export PATH="$work/stub:$PATH" XDG_CONFIG_HOME="$work/xdg-pt"
    stub_overhead passthru "$ssh_pass" pt-host
    stub_overhead passthru-ssh "$ssh_pass" --ssh pt-host
)
report "stub target alone (baseline)" "$work/passthru-alone.ms"
report "ssh-pass pt-host + stub target" "$work/passthru.ms"
report "stub target alone (baseline)" "$work/passthru-ssh-alone.ms"
report "ssh-pass --ssh pt-host + stub" "$work/passthru-ssh.ms"

echo "== NFR-02 askpass release latency, no host check ($runs runs) =="
(
    export FAKE_SSH_RECORD_DIR="$work/rec" FAKE_SSH_SELF_BIND=1 SSH_ASKPASS="$ssh_pass" SSH_PASS_ENTRY="$entry"
    release_runs release "$work/bin/ssh" admin@bench-host
)
report "fake ssh, no prompt (baseline)" "$work/release-alone.ms"
report "fake ssh + askpass release" "$work/release.ms"

echo "== NFR-17 askpass release latency with the host check, $rules rules ($runs runs) =="
(
    export PATH="$work/bin:$PATH" XDG_CONFIG_HOME="$work/xdg" FAKE_SSH_RECORD_DIR="$work/rec"
    release_runs generic "$ssh_pass" --pass "$entry" -- ssh admin@bench-host
    release_runs bound "$ssh_pass" admin@bench-host
)
report "generic mode, no prompt (baseline)" "$work/generic-alone.ms"
report "generic mode + release and check" "$work/generic.ms"
report "mapping mode, no prompt (baseline)" "$work/bound-alone.ms"
report "mapping mode + release and check" "$work/bound.ms"

echo "== result (p95 minus baseline median) =="
verdict "NFR-01" "$(net_p95 "$work/wrapper.ms" "$work/wrapper-alone.ms")" "$budget_ms"
verdict "NFR-02" "$(net_p95 "$work/release.ms" "$work/release-alone.ms")" "$budget_ms"
verdict "NFR-16" "$(net_p95 "$work/mapping.ms" "$work/mapping-alone.ms")" "$budget_v2_ms"
verdict "NFR-17 generic mode" "$(net_p95 "$work/generic.ms" "$work/generic-alone.ms")" "$budget_v2_ms"
verdict "NFR-17 mapping mode" "$(net_p95 "$work/bound.ms" "$work/bound-alone.ms")" "$budget_v2_ms"
verdict "NFR-18" "$(net_p95 "$work/explain.ms" "$work/explain-alone.ms")" "$budget_v2_ms"
verdict "NFR-19 plain form" "$(net_p95 "$work/passthru.ms" "$work/passthru-alone.ms")" "$budget_v2_ms"
verdict "NFR-19 --ssh form" "$(net_p95 "$work/passthru-ssh.ms" "$work/passthru-ssh-alone.ms")" "$budget_v2_ms"
