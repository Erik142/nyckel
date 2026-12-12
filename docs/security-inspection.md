# Security inspection notes (v0.1)

Result of reading every path through which ssh-pass writes output, starts a process, writes a
file, holds a secret or opens a connection. It backs the requirements that tests can only
sample: no secret in arguments (FR-43), environment (FR-44), files (FR-45) or stderr/stdout
(FR-46); core dumps (FR-48 on macOS); signal handling in askpass mode (FR-70 to FR-72); one
backend interface (NFR-06); no IP sockets (NFR-10).

Line numbers refer to the tree this document was committed with (`src/`); re-run the commands
in "Reproduce" when the code moves. The tests named here are the executable half of each item;
the canary sweep (`tests/canary_sweep.rs`, SC-66) checks the same properties by observation.

## Where a secret exists

Only two kinds of process touch the stored secret:

| Process | Secret read | Where it lives |
|---|---|---|
| askpass for the bound ssh process | `askpass.rs:65-68` (`backend.read`) | `Secret` (`secret.rs:7`), copied to a `ProtectedLine` (`askpass.rs:91-103`), written once to stdout (`askpass.rs:71`) |
| `add`, `set` | `mgmt/input.rs:44-105` (terminal or pipe) | two `ProtectedLine`s, then one `Secret` (`mgmt/input.rs:105`), handed to `backend.write` (`mgmt.rs:44-51`) |

Wrapper mode never reads the secret: pre-flight calls `exists` only (`preflight.rs:67-76`,
`wrapper.rs:113-119`; SC-22 asserts read count 0). Delegation passes the operator's own answer
through (`delegate.rs:104`) or lets the original askpass write to our stdout directly
(`delegate.rs:53-64`); that is not the stored secret.

## FR-43: no secret in the arguments of a process ssh-pass starts

Every process-spawn site in non-test code:

| Site | Program and arguments | Secret? |
|---|---|---|
| `wrapper.rs:127-131` | `exec` of the target: the operator's own arguments, plus `-o NumberOfPasswordPrompts=1` in plain mode (`wrapper.rs:90-99`) | No: no secret has been read in this mode |
| `preflight.rs:79-80` | `<ssh> -V` | No |
| `delegate.rs:57` | original askpass with the prompt text as the only argument | No: the prompt is the server's text |

The native backends start no process: macOS calls Security.framework in process
(`backend/macos.rs:16`, no `security` command), Linux speaks D-Bus in process (`backend/linux.rs`).
`procinfo/mod.rs:152` and `wrapper.rs:241-270` spawn only inside `#[cfg(test)]`. `set` and `add`
reject a secret given as an argument and do not echo it (`cli.rs:109-110`; SC-60, test
`usage_errors_exit_2_and_do_not_echo_arguments`, `cli.rs:304`).

Result: pass.

## FR-44: no secret in the environment

Variables ssh-pass sets: `SSH_ASKPASS` (own path), `SSH_ASKPASS_REQUIRE`, `SSH_PASS_ENTRY`
(entry name), `SSH_PASS_WRAPPER_PID`, `SSH_PASS_WRAPPER_START` and, conditionally,
`SSH_PASS_ORIG_ASKPASS` (`wrapper.rs:73-85`). All are set before exec, in wrapper mode, where no
secret exists. There is no `set_var` or `remove_var` anywhere in `src/`; askpass mode sets no
variable, and the original askpass it starts inherits the environment unchanged
(`delegate.rs:57`). SC-17 and SC-13 pin the variable set.

Result: pass.

## FR-45: no secret in a file outside the backend

The only files ssh-pass creates:

| File | Content | Site |
|---|---|---|
| release record | boot ID, LF, entry name, LF; mode 0600, 256 bytes at most | `records.rs:125-139` |
| record directory | mode 0700 | `records.rs:143` ff. |
| fake backend state file | the test secret store; exists only with the `test-backend` feature | `backend/fake.rs:47-86`, selected at `backend/mod.rs:125-128` |

No temporary file, log file, history or cache is written. Core dumps, the one remaining way a
secret could reach disk, are disabled before any secret is read (FR-48 below). SC-30 asserts the
record has no canary; the canary sweep scans `HOME`, `TMPDIR` and `XDG_RUNTIME_DIR`.

Result: pass.

## FR-46: nothing secret on stderr; stdout only for a release

stderr writers (every one is `ssh-pass: <text>`, BR-09):

| Site | Text built from |
|---|---|
| `error.rs:42` (`Failure::report`) | fixed text, entry names, OS error strings, backend error text (`error.rs:49-58`, `backend/mod.rs:102`) |
| `abort.rs:153-157`, `:213-217`, `:219-221` | reason, entry name, PID, OS error |
| `process_guard.rs:240-248` | three fixed strings; written from the signal handler |

No message formats a `Secret` or a `ProtectedLine`: `Secret` has no `Debug`, `Clone` or
`Display` (`secret.rs:5-9`) and `ProtectedLine` implements none either (`process_guard.rs:53`).
Backend error text comes from the OS or the client library (`backend/macos.rs:53`,
`backend/linux.rs:38-39`), which are not given the secret in an error path. The unit test
`closed_stdout_fails_with_status_1_and_no_secret_in_the_message` (`askpass/tests.rs:245`) covers
the one error that occurs while the secret is staged.

stdout writers: the release (`askpass.rs:71`, the only write of the stored secret), the
operator's own answer to a delegated prompt (`delegate.rs:104`), help and version text
(`main.rs:30`), the entry listing (`mgmt.rs:56`). Prompts and the `\n` after an echo-less answer
go to `/dev/tty` only (`delegate.rs:83-101`, `mgmt/input.rs:59-62`).

One accepted behaviour: the standard panic hook prints a panic message to stderr. No `panic!`,
`unwrap` or `expect` in non-test code formats secret bytes, and `panic = "unwind"` is kept so the
Linux backend's `catch_unwind` (`backend/linux.rs:74-79`) turns a client panic into exit 5.

Result: pass. SC-66 is the observational check.

## FR-47: where the secret is held

Every secret byte lives in `Secret` or `ProtectedLine`, both zeroed on drop
(`secret.rs:30-34`, `process_guard.rs:116-123`). Known windows, none new in this task:

- `askpass.rs:65-70`: between `backend.read` and `drop(secret)` the secret is in a `Secret` that
  the signal handler does not know. A signal in that window ends the process with `_exit`
  (`process_guard.rs:193`), core dumps are off, and the OS frees the page; the `ProtectedLine`
  copy is zeroed by the handler.
- `mgmt/input.rs:105`: `Secret::new(bytes.to_vec())` exists while the two `ProtectedLine`s are
  still live; all three are zeroed on drop or by the handler (the `Secret` is not registered).
- Copies made inside Security.framework (`CFData`) and the D-Bus client (`zbus` message buffers)
  are outside ssh-pass's control and are not zeroed (see `docs/decisions/macos-backend.md`).

## FR-48: core dumps off, macOS inspection

`limit_core_dump` (`process_guard.rs:34-49`) reads the limit and sets the soft `RLIMIT_CORE` to 0
(`setrlimit` at `:45`); lowering a soft limit never fails for lack of privilege. It runs first
in askpass mode (`askpass.rs:155`) and before any input in `add`/`set` (`mgmt.rs:39`). On macOS
the call cannot be observed from a test; the inspection result is that the call is made on every
path that can hold a secret, before the secret exists. Linux: SC-68 reads `/proc/<pid>/limits`
(`tests/release_basic.rs`, `core_dumps_are_off_while_askpass_waits_for_the_backend`); unit test
`core_limit_helper_sets_the_soft_limit_to_zero` (`process_guard/tests.rs:194`) runs on both.

Result: pass; macOS by inspection only.

## FR-70 to FR-72: signals in askpass mode (spec note A7)

Askpass mode has no stable pause point for an automated test of every path, so this is
verified by unit tests of the signal path plus this reading:

1. The guard is installed before the backend is opened or read: `askpass.rs:123-124` precedes
   `backend::open()` (`:125`) and `backend.read` (`:67`). It also guards the terminal answer to a
   delegated prompt (`delegate.rs:41-42`).
2. SIGINT, SIGTERM and SIGHUP are handled (`process_guard.rs:23`, `:154-161`). The handler calls
   only async-signal-safe functions: atomics and volatile stores to zero every registered buffer
   (`:205-219`), `tcgetattr`/`tcsetattr` to restore ECHO (`:222-237`, FR-71), one `write` of a
   fixed notice (`:240-248`), then `_exit(128+n)` (`:193`, `:196-202`, FR-72). It writes nothing
   to stdout.
3. The staged answer is a `ProtectedLine` registered at creation (`process_guard.rs:65-86`,
   `askpass.rs:97-98`), so a signal during the write zeroes it. Windows: see FR-47.

Tests: `signals_zero_the_registered_buffer_and_exit_with_128_plus_signal`,
`sigint_uses_the_configured_status_and_other_signals_do_not`,
`signal_restores_a_changed_echo_state`, `handler_zeroing_reaches_a_protected_line_and_drop_unregisters_it`
(`process_guard/tests.rs:109-171`); end to end,
`sigterm_while_the_secret_is_being_fetched_exits_143_without_an_answer` (`tests/release_basic.rs`)
and SC-89 for `add`/`set` (`tests/mgmt_signals.rs`).

Result: pass.

## NFR-06: one backend interface

All secret-store operations go through `trait Backend` (`backend/mod.rs:111`). The only callers
that open a backend are `wrapper.rs:115`, `askpass.rs:125` and `mgmt.rs:26`, each through
`backend::open()` (`backend/mod.rs:125`). Implementations: `macos.rs` (`Keychain`), `linux.rs`
(`SecretService`), both selected by `cfg(target_os)`, and `fake.rs` compiled only with
`test-backend` (`backend/mod.rs:9-10`). Nothing outside `src/backend/` imports
`security_framework`, `secret_service` or `zbus` (`grep` below).

Result: pass.

## NFR-10: no IP network sockets

- `src/` contains no `std::net`, `TcpStream`, `TcpListener`, `UdpSocket` or `AF_INET` (`grep`
  below). The E2E tests use `TcpStream` to probe the test servers; that is test code.
- macOS normal dependency tree: `bitflags`, `core-foundation`, `core-foundation-sys`, `libc`,
  `security-framework`, `security-framework-sys`, `zeroize` (7 crates plus ssh-pass), no
  networking crate.
- Linux (`--target x86_64-unknown-linux-gnu`, 121 unique packages): no `socket2`, `mio`, `tokio`,
  `hyper`, `h2`, `reqwest`, `openssl`, `rustls`, `native-tls`. The D-Bus client `zbus` (through
  `secret-service`) is the only socket user. It connects to the session bus address, so the
  backend refuses any `DBUS_SESSION_BUS_ADDRESS` that is not Unix-domain
  (`backend/linux.rs:46-60`, covered by unit tests); the decision record is
  `docs/decisions/linux-backend.md`.
- CI enforces the dependency half on every pull request (`.github/workflows/ci.yml`, step
  "NFR-10, no networking crates in the dependency tree").

Result: pass by inspection and CI check; no run-time socket trace was made (`strace -e
socket` on Linux is the next step if a stronger statement is wanted).

## FR-148, E-62: the host check comes first, and no handler exists before the release state

Inspection items for the host check of BR-32 (generic mode, mapping mode with a matched rule).
Line numbers are those of the commit that added them.

1. Order in `askpass::run` (`src/askpass.rs`): `purge_stale` (`:329`), `binding::bind` and the host
   check inside `decide` (`:275-300`, called at `:341`), then `route` (`:342`). Only the `Route::Release`
   arm reaches `release_to_bound` (`:152`), and inside it `Release::run` (`:63`) creates the record
   (`create_record`, `:65`) before `backend.read` (`:66-68`). So the host check precedes the record
   creation and the backend read (FR-148). The check itself is
   `HostCheck::run` (`src/askpass/hostcheck.rs:96`): record lookup (`records.lookup`, `:102`), then the arguments of R, then `ssh -G`
   (`target.resolve` in `destination_and_rules`, `:162`), then the binding data.
2. No secret is in memory during the check: the secret exists only inside `Release::run`
   (`src/askpass.rs:66-72`), after the check. The `ssh -G` child therefore cannot inherit one.
3. E-62: the signal handlers are installed by `SignalGuard::install` in `release_to_bound`
   (`src/askpass.rs:162`), after the check. A signal during the check keeps its inherited
   disposition and ends the process; the requester then reads an empty answer (C-07). Accepted
   residual risk A-41 (Q29).
4. The record lookup (`RecordStore::lookup`, `src/records.rs`) opens nothing for writing and calls
   no `create`, `remove` or `set_permissions`; only `symlink_metadata`. Any failure other than
   "not found" is an error, which `decide` turns into a failed step 4 of BR-24 (`Release::
   create_record`, `src/askpass.rs:83`): fail closed (FR-185, FR-184, E-67).
5. Debug lines (FR-163, FR-174 to FR-176): every call site of the `log` closure is listed by
   `grep -n "log(\|\.log)(" src/askpass.rs src/askpass/hostcheck.rs`. Each writes a fixed text, the
   prompt in display form, a PID, a destination, a pattern, an entry name, a failure cause or an
   abort reason. None receives a `Secret`, a terminal answer or the original askpass's output
   (`delegate_prompt` logs only the label chosen from `SSH_PASS_ORIG_ASKPASS` and the hint).

Tests: `src/askpass/hostcheck/tests.rs`, `tests/hostcheck_generic.rs`,
`tests/hostcheck_mapping.rs`, `tests/hostcheck_debug.rs`, the `-v` rows of
`tests/canary_sweep.rs`.

Result: pass by inspection and tests. The Linux `/proc/<pid>/cmdline` read is checked on CI only.

## Reproduce

```sh
grep -rn -E "Command::new|\.exec\(|\.spawn\(" src --include=*.rs        # FR-43 spawn sites
grep -rn -E "set_var|remove_var|\.env\(" src --include=*.rs             # FR-44
grep -rn -E "OpenOptions|File::create|fs::write|create_new" src --include=*.rs   # FR-45
grep -rn -E "eprintln|writeln!|write_all|println|libc::write" src --include=*.rs # FR-46
grep -rn -E "backend::open|security_framework|secret_service|zbus" src --include=*.rs  # NFR-06
grep -rn -E "std::net|TcpStream|TcpListener|UdpSocket|AF_INET" src      # NFR-10
cargo tree -e normal --prefix none | sort -u
cargo tree -e normal --prefix none --target x86_64-unknown-linux-gnu | sort -u
```
