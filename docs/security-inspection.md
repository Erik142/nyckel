# Security inspection notes (v0.1 and v0.2)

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
| askpass for the bound ssh process | `askpass.rs:65-68` (`backend.read`) | `Secret` (`secret.rs:7`), copied to a `ProtectedLine` (`stage`, `askpass.rs:111-123`), written once to stdout (`askpass.rs:71`, `Release::run`) |
| `add`, `set` | `mgmt/input.rs:37-87` (`read_secret`; terminal or pipe) | two `ProtectedLine`s (`from_terminal`, `mgmt/input.rs:50-64`) or one (`from_pipe`, `:75-87`); `secret_from` (`:99-116`) moves the first into an `Answer`, which wraps that `ProtectedLine`; no `Secret` is created. `Answer::as_bytes` is passed to `backend.write` (`mgmt.rs:51-58`, `store`) |

Wrapper mode never reads the secret: pre-flight calls `exists` only (`preflight.rs:71-80` (`check_entry_exists`),
`preflight/plan.rs:310` (`confirmed`); SC-22 asserts read count 0). Delegation passes the operator's own answer
through (`delegate.rs:114`, `answer_on_terminal`) or lets the original askpass write to our stdout directly
(`delegate.rs:62-73`, `run_original`); that is not the stored secret.

## FR-43: no secret in the arguments of a process ssh-pass starts

Every process-spawn site in non-test code:

| Site | Program and arguments | Secret? |
|---|---|---|
| `wrapper.rs:150-154` (`replace_process`) | `exec` of the target: the operator's own arguments, plus `-o NumberOfPasswordPrompts=1` in plain mode (`wrapper.rs:113`, `program_and_args`) | No: no secret has been read in this mode |
| `preflight.rs:83-84` (`verify_ssh_version`) | `<ssh> -V` | No |
| `delegate.rs:66` (`run_original`) | original askpass with the prompt text as the only argument | No: the prompt is the server's text |
| `destination.rs:63-64` (`resolve_within`), spawned at `:108` (`run`) | `<ssh> -G <ssh_args>`: stdin on `/dev/null`, own process group, 5 s deadline | No: the arguments are those of the ssh process being inspected (`hostcheck.rs:151`); in the mapping-mode pre-flight (`preflight/plan.rs:335`, `mapping_in`) they are the operator's own ssh arguments from the command line, and no secret has been read at that point; in askpass mode the call is in the host check, before `Release::run` reads the secret (`askpass.rs:339`, `:62` (`Release::run`)) |
| `preflight/probe.rs:25-33` (`probe`) | the command passed in; its only non-test caller is `verify_ssh_version` (`preflight.rs:85`), so `<ssh> -V`; stdin on `/dev/null`, own process group | No |

The native backends start no process: macOS calls Security.framework in process
(`backend/macos.rs:16`, no `security` command), Linux speaks D-Bus in process (`backend/linux.rs`).
`procinfo/mod.rs:195-198` spawns only in a test. The `Command::new("ssh")` lines in `wrapper/tests.rs`
(`:108` to `:205`) only build a `Command` for `AskpassEnv::apply`; the file has no `spawn`, `status`,
`output` or `exec` call, so nothing is started there. `set` and `add`
reject a secret given as an argument and do not echo it (`cli.rs:203-204`, `management_mode`; SC-60, test
`management_commands_reject_wrong_argument_counts_without_echoing_them`, `cli/tests.rs:172`; also
`tests/skeleton.rs:170`, `usage_errors_exit_2_with_prefixed_diagnostic_and_start_nothing`).

Result: pass.

## FR-44: no secret in the environment

Variables ssh-pass sets: `SSH_ASKPASS` (own path), `SSH_ASKPASS_REQUIRE`, `SSH_PASS_ENTRY`
(entry name), `SSH_PASS_WRAPPER_PID`, `SSH_PASS_WRAPPER_START` and, conditionally,
`SSH_PASS_ORIG_ASKPASS`, `SSH_PASS_BINDING` (set only when the plan has binding data, else removed;
the encoded rules, i.e. patterns and entry names of the config, `config/binding_data.rs:1-6`) and
`SSH_PASS_VERBOSE` (`1` with `-v`, else removed) (`wrapper.rs:84-105`, `AskpassEnv::apply`). Neither of
the last two holds a secret (REQS A-11). All are set before exec, in wrapper mode, where no
secret exists. There is no `set_var` or `remove_var` anywhere in `src/`; askpass mode sets no
variable, and the original askpass it starts inherits the environment unchanged
(`delegate.rs:66`, `run_original`). SC-17 and SC-13 pin the variable set.

Result: pass.

## FR-45: no secret in a file outside the backend

The only files ssh-pass creates:

| File | Content | Site |
|---|---|---|
| release record | boot ID, LF, entry name, LF; mode 0600, 256 bytes at most | `records.rs:127-156` (`RecordStore::create`) |
| record directory | mode 0700 | `records.rs:179-197` (`ensure_dir`, `create_dir`) |
| fake backend state file | the test secret store; exists only with the `test-backend` feature | `backend/fake.rs:47-90` (`StateLock`, `load`, `save`), selected at `backend/mod.rs:132-138` (`open`) |

No temporary file, log file, history or cache is written. Core dumps, the one remaining way a
secret could reach disk, are disabled before any secret is read (FR-48 below). SC-30 asserts the
record has no canary; the canary sweep scans `HOME`, `TMPDIR` and `XDG_RUNTIME_DIR`.

Result: pass.

## FR-46: nothing secret on stderr; stdout only for a release

stderr writers (every one is `ssh-pass: <text>`, BR-09):

| Site | Text built from |
|---|---|
| `error.rs:51-55` (`Failure::report`) | fixed text, entry names, OS error strings, backend error text (`error.rs:58-70`, `backend/mod.rs:92-102`) |
| `abort.rs:157-161` (`run_abort`), `:217-220` (`report_gone`), `:224` (`report_failure`) | reason, entry name, PID, OS error |
| `process_guard.rs:365-374` (`write_notice`) | four fixed strings (SIGHUP, SIGINT, SIGQUIT, SIGTERM); written from the signal handler |

No message formats a `Secret` or a `ProtectedLine`: `Secret` has no `Debug`, `Clone` or
`Display` (`secret.rs:5-9`) and `ProtectedLine` implements none either (`process_guard.rs:82-86`).
Backend error text comes from the OS or the client library (`backend/macos.rs:53`,
`backend/linux.rs:38-39`), which are not given the secret in an error path. The unit test
`closed_stdout_fails_with_status_1_and_no_secret_in_the_message` (`askpass/tests.rs:279`) covers
the one error that occurs while the secret is staged.

stdout writers: the release (`askpass.rs:71`, the only write of the stored secret), the
operator's own answer to a delegated prompt (`delegate.rs:114`, `answer_on_terminal`), help and version text
(`main.rs:42-43`, `run`), the entry listing (`mgmt.rs:61-64`, `list`), the `explain` report
(`report.rs:47`, `report::explain`) and the `--dry-run` report (`report.rs:111`, `dry_run`); both
reports go through `print_stdout` (`main.rs:34-38`) and are built by `render` (`report.rs:32-39`)
from the pre-flight trace, the backend label and the entry status; `explain` checks that the entry
exists and never reads its secret (`explain.rs:1-2`); the dry-run adds a `command:` line
(`report.rs:108`); No `--dry-run` or `explain` path calls `backend.read`: `report.rs`, `explain.rs`, `main.rs` and `src/preflight/**` contain no `.read(` call, and the pre-flight uses only the existence check (`check_entry_exists`); the tests assert a backend read count of 0 (`tests/dry_run.rs` `assert_nothing_started`, `tests/explain_report.rs` `assert_no_secret_read`). Prompts and the `\n` after an echo-less answer
go to `/dev/tty` only (`delegate.rs:83-116`, `answer_on_terminal`; `mgmt/input.rs:71`, `ask`).

One accepted behaviour: the standard panic hook prints a panic message to stderr. No `panic!`,
`unwrap` or `expect` in non-test code formats secret bytes, and `panic = "unwind"` is kept so the
Linux backend's `catch_unwind` (`backend/linux.rs:74-80`, `guard_panics`) turns a client panic into exit 5.

Result: pass. SC-66 is the observational check.

## FR-47: where the secret is held

Every secret byte lives in `Secret` or `ProtectedLine`, both zeroed on drop
(`secret.rs:30-34`, `process_guard.rs:150-156`). Known windows, none new in this task:

- `askpass.rs:65-70`: between `backend.read` and `drop(secret)` the secret is in a `Secret` that
  the signal handler does not know. A signal in that window ends the process with `_exit`
  (`process_guard.rs:318`, `on_signal`), core dumps are off, and the OS frees the page; the `ProtectedLine`
  copy is zeroed by the handler.
- `mgmt/input.rs:99-116` (`secret_from`): the answer stays in a `ProtectedLine` (inside `Answer`)
  until `backend.write` returns (`mgmt.rs:48-58`); in `from_terminal` the second `ProtectedLine`
  is live beside it. Both are registered, so they are zeroed on drop or by the handler. No
  `Secret` exists on this path.
- Copies made inside Security.framework (`CFData`) and the D-Bus client (`zbus` message buffers)
  are outside ssh-pass's control and are not zeroed (see `docs/decisions/macos-backend.md`).

## FR-48: core dumps off, macOS inspection

`limit_core_dump` (`process_guard.rs:45-60`) reads the limit and sets the soft `RLIMIT_CORE` to 0
(`setrlimit` at `:56`); lowering a soft limit never fails for lack of privilege. On Linux it
then calls `prctl(PR_SET_DUMPABLE, 0)` (`make_non_dumpable`, `process_guard.rs:62-69`), so the process
is non-dumpable; on other targets that step does nothing (`:71-78`); the Linux test is
`core_limit_helper_makes_the_process_non_dumpable_on_linux` (`process_guard/tests.rs:279`). It runs first
in askpass mode (`askpass.rs:321`, `run`) and before any input in `add`/`set` (`mgmt.rs:45`, `store`). On macOS
the call cannot be observed from a test; the inspection result is that the call is made on every
path that can hold a secret, before the secret exists. Linux: SC-68 reads `/proc/<pid>/limits`
(`tests/release_basic.rs`, `core_dumps_are_off_while_askpass_waits_for_the_backend`); unit test
`core_limit_helper_sets_the_soft_limit_to_zero` (`process_guard/tests.rs:206`) runs on both.

Result: pass; macOS by inspection only.

## FR-70 to FR-72: signals in askpass mode (spec note A7)

Askpass mode has no stable pause point for an automated test of every path, so this is
verified by unit tests of the signal path plus this reading:

1. The guard is installed before the backend is read: `SignalGuard::install` (`askpass.rs:161`,
   in `release_to_bound`) precedes `backend.read` (`askpass.rs:65-68`, in `Release::run`). The backend
   is opened earlier, in `main.rs:65` (`backend::open().as_ref()` is an argument of `askpass::run`),
   so `backend::open()` runs before `askpass::run` and therefore before the guard. `open` only returns
   the backend value (`backend/mod.rs:132-146`); the Linux backend connects inside each operation
   (`with_collection`, `backend/linux.rs:66-72`) and the macOS `Keychain` is stateless and resolves
   the keychain per operation (`backend/macos.rs:43`). The guard also guards the terminal answer to a
   delegated prompt (`delegate.rs:39-40`, `delegate`).
2. SIGHUP, SIGINT, SIGTERM and SIGQUIT are handled (`process_guard.rs:23`, `:264-274`,
   `SignalGuard::install`). `on_signal` (`process_guard.rs:312-319`) runs, in this order:
   `terminate_requester` (`:222-247`), which reads `REQUESTER_PID`, calls `getppid`, and, when the
   parent is the requester, sends SIGTERM with `syscall(SYS_pidfd_send_signal)` (Linux, when a pidfd
   is held) or `kill`; then atomics and volatile stores to zero every registered buffer
   (`:330-344`), `tcgetattr`/`tcsetattr` to restore ECHO (`:347-362`, FR-71), one `write` of a
   fixed notice (`:365-374`), then `_exit(128+n)` (`:318`, `:321-327`, FR-72). It writes nothing
   to stdout. Security review (v0.2): async-signal-safe and approved; `getppid`, `kill` and
   `pidfd_send_signal` are plain system calls and every other step is an atomic or volatile store
   or a direct `write`. Residuals: the window between `getppid` and `kill` in which the requester
   can exit and its PID be reused (A-16; a held pidfd on Linux narrows it, `kill` on macOS does not);
   SIGTERM only, with no SIGKILL escalation; and `getppid` returns 0 across a PID namespace
   boundary, where the requester is not signalled at all (fail safe).
3. The staged answer is a `ProtectedLine` registered at creation (`process_guard.rs:94-120`,
   `askpass.rs:117-118`), so a signal during the write zeroes it. Windows: see FR-47.

Tests: `signals_zero_the_registered_buffer_and_exit_with_128_plus_signal`,
`sigint_uses_the_configured_status_and_other_signals_do_not`,
`signal_restores_a_changed_echo_state`, `handler_zeroing_reaches_a_protected_line_and_drop_unregisters_it`
(`process_guard/tests.rs:119-203`); end to end,
`sigterm_while_the_secret_is_being_fetched_exits_143_without_an_answer` (`tests/release_basic.rs`)
and SC-89 for `add`/`set` (`tests/mgmt_signals.rs`).

Result: pass.

## NFR-06: one backend interface

All secret-store operations go through `trait Backend` (`backend/mod.rs:108`). The only callers
of `backend::open()` (`backend/mod.rs:132`) are in `main.rs` (`run`): `main.rs:49` (wrapper mode),
`:56` (mapping mode), `:63` (`explain`), `:65` (askpass mode) and `:66` (management). Each passes the
result as `&dyn Backend` to `wrapper::exec`/`report::dry_run_wrapper`, `wrapper::exec_mapping`/
`report::dry_run_mapping`, `explain::run`, `askpass::run` or `mgmt::run`; no other module opens one. Implementations: `macos.rs` (`Keychain`), `linux.rs`
(`SecretService`), both selected by `cfg(target_os)`, and `fake.rs` compiled only with
`test-backend` (`backend/mod.rs:4-5`). Nothing outside `src/backend/` imports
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

1. Order in `askpass::run` (`src/askpass.rs`): `purge_stale` (`:327`), `binding::bind` and the host
   check inside `decide` (`:273-299`, called at `:339`), then `route` (`:340`). Only the `Route::Release`
   arm reaches `release_to_bound` (`:151`), and inside it `Release::run` (`:62`) creates the record
   (`create_record`, `:64`) before `backend.read` (`:65-68`). So the host check precedes the record
   creation and the backend read (FR-148). The check itself is
   `HostCheck::run` (`src/askpass/hostcheck.rs:85`): record lookup (`records.lookup`, `:91`), then the arguments of R, then `ssh -G`
   (`target.resolve` in `destination_and_rules`, `:162`), then the binding data.
2. No secret is in memory during the check: the secret exists only inside `Release::run`
   (`src/askpass.rs:65-75`), after the check. The `ssh -G` child therefore cannot inherit one.
3. E-62: the signal handlers are installed by `SignalGuard::install` in `release_to_bound`
   (`src/askpass.rs:161`), after the check. A signal during the check keeps its inherited
   disposition and ends the process; the requester then reads an empty answer (C-07). Accepted
   residual risk A-41 (Q29).
4. The record lookup (`RecordStore::lookup`, `src/records.rs`) opens nothing for writing and calls
   no `create`, `remove` or `set_permissions`; only `symlink_metadata`. Any failure other than
   "not found" is an error, which `decide` turns into a failed step 4 of BR-24 (`Release::
   create_record`, `src/askpass.rs:82`): fail closed (FR-185, FR-184, E-67).
5. Debug lines (FR-163, FR-174 to FR-176): every call site of the `log` closure is listed by
   `grep -n "log(\|\.log)(" src/askpass.rs src/askpass/hostcheck.rs`. Each writes a fixed text, the
   prompt in display form, a PID, a destination, a pattern, an entry name, a failure cause or an
   abort reason. None receives a `Secret`, a terminal answer or the original askpass's output
   (`delegate_prompt` logs only the label chosen from `SSH_PASS_ORIG_ASKPASS` and the hint).

6. macOS argv[0] ambiguity (`parse_procargs2`, `src/procinfo/args.rs:100`). `KERN_PROCARGS2` does
   not record the padding after the executable path, so an empty argv[0] (`exec -a "" ssh evil.host
   trusted.lan x`) looked like more padding and shifted the list by one; `arguments[1..]`
   (`hostcheck.rs:151`) then resolved `trusted.lan`. The kernel pads path plus NULs to a multiple
   of 8 bytes with at least one NUL (measured on macOS); the parser requires exactly that padding
   and returns `ArgsError::Read("ambiguous argument data ...")` for any other run, so the host
   check is "undeterminable" and delegates (fail closed). Linux `/proc/<pid>/cmdline` has no such
   ambiguity: every argument is NUL-terminated at a known offset (`parse_cmdline`,
   `src/procinfo/args.rs:82`). If a future macOS changes the padding, ssh is rejected, not
   misparsed.
7. The binding variables (`SSH_PASS_BINDING`, `SSH_PASS_WRAPPER_PID`, `SSH_PASS_WRAPPER_START`) can
   be forged by code that runs under the target (ssh, its `ProxyCommand` or `LocalCommand`). Accepted
   by A-38 d and stated in the README: the check protects against a wrong destination, not against
   hostile code already running as the same user inside the session.

Tests: `src/askpass/hostcheck/tests.rs`, `tests/hostcheck_generic.rs`,
`tests/hostcheck_mapping.rs`, `tests/hostcheck_debug.rs`, the `-v` rows of
`tests/canary_sweep.rs`.

Result: pass by inspection and tests. The Linux `/proc/<pid>/cmdline` read is checked on CI only.

## FR-190, FR-191, FR-202, FR-203, FR-204: pass-through touches neither the backend nor the environment

When no entry applies (BR-40), ssh-pass replaces itself with the `ssh` that passed the version
check and nothing else. Inspect:

1. `Plan` carries `Route::PassThrough` (`src/preflight/plan.rs`, `Run::pass_through`) and no entry,
   so `Plan::confirmed` (the only caller of `check_entry_exists`, which asks the backend, also for
   an unlock) is not reached. `main::run` only constructs the backend value (`backend::open`, a
   unit struct for the native stores); the pass-through path calls no method on it.
2. `wrapper::exec_plan` builds an `AskpassEnv` only for `Route::Entry`; for `Route::PassThrough`
   `replace_process` gets `None` and sets, changes and removes no variable (`Command` inherits the
   environment unchanged). `wrapper::program_and_args` adds no `-o NumberOfPasswordPrompts=1` for
   it. Tests: `src/wrapper/tests.rs` (`a_pass_through_exec_applies_no_askpass_environment`),
   `tests/pass_through.rs` (SC-158 compares the whole environment, SC-159 a locked backend).
3. No fallback after an error: `Plan::mapping_in` returns every failure of steps 2 to 5 with `?`
   before `pass_through` can be chosen (FR-195, FR-205); `tests/pass_through.rs` SC-163.
4. macOS only: CoreFoundation, loaded by the Keychain binding, adds `__CF_USER_TEXT_ENCODING` to a
   process that lacks it before `main` runs. Every login session has it, so `ssh` sees the
   operator's environment; the integration test sets it to compare whole environments.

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
