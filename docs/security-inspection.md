# Security inspection notes (v0.1, v0.2, v0.3 and revisions 3.1, 3.4, 3.5 and 3.6)

Result of reading every path through which nyckel writes output, starts a process, writes a
file, holds a secret or opens a connection. It backs the requirements that tests can only
sample: no secret in arguments (FR-43), environment (FR-44), files (FR-45) or stderr/stdout
(FR-46); core dumps (FR-48 on macOS); signal handling in askpass mode (FR-70 to FR-72); one
backend interface (NFR-06); no IP sockets (NFR-10). For the 1Password backend (v0.3): the buffer
path of the secret (FR-225), its zeroing on every abort path (FR-233, FR-234), the order of the
signal handler (DN-10, DN-17), the environment of `op` (BR-47) and no secret in arguments,
environment or logs. For `nyckel fill` (revision 3.5) see "FR-270 to FR-289" below. The v0.3 rows start at "FR-225, A-18" below; the v0.1 and v0.2 rows are
amended where v0.3 changed them. For `nyckel migrate` (revision 3.4) see "FR-259 to FR-269" below.
For the pick run (revision 3.6) see "FR-292 to FR-318" below.

Line numbers in "FR-292 to FR-318" refer to commit 09798d3. Line numbers elsewhere were written for
the trees of the earlier revisions and were not rechecked for 3.6; the function names beside them
locate the code. Re-run the commands in "Reproduce" when the code moves. References into `tests/` name the test function; line numbers
there move with the test work (V3-T8). The tests named here are the executable half of each item;
the canary sweep (`tests/canary_sweep.rs`, SC-66) checks the same properties by observation.

## Where a secret exists

Five kinds of process touch a stored secret (a pick run is the first or second kind, with an entry that
the operator chose):

| Process | Secret read | Where it lives |
|---|---|---|
| askpass for the bound ssh process, native entry | `askpass.rs:84-87` (`read_line`, `backend.read`) | `Secret` (`secret.rs:7`), copied to a `ProtectedLine` (`stage`, `askpass.rs:145-157`), written once to stdout (`askpass.rs:69`, `Release::run`) |
| askpass for the bound ssh process, entry `op://...` (v0.3) | `onepassword::read_into` (`backend/onepassword.rs:183-193`, `run_read` `:195-224`) | One `ProtectedLine` (`read_reference`, `askpass.rs:110-129`): `op read` stdout is read by `Sink::read_stdout` (`backend/onepassword/child.rs:181-185`) straight into `line.spare()` (`askpass.rs:125`). No `Secret` is created and no second buffer exists (A-18 does not apply, FR-225). The LF is added in place (`finish_with_lf`, `askpass.rs:127`) and the same buffer is written once (`Release::run`, `askpass.rs:69`) |
| `add`, `set` | `mgmt/input.rs:37-87` (`read_secret`; terminal or pipe) | two `ProtectedLine`s (`from_terminal`, `mgmt/input.rs:50-64`) or one (`from_pipe`, `:75-87`); `secret_from` (`:99-116`) moves the first into an `Answer`, which wraps that `ProtectedLine`; no `Secret` is created. `Answer::as_bytes` is passed to `backend.write` (`mgmt.rs:56-64`, `store`) |
| `migrate` (revision 3.4) | `migrate/entries.rs:97` (`copy`: the old entry), with `--delete-old` also `:123` (the old entry, unless this run copied it) and `:125` (the new entry, `delete_compared`) | The old secret: a `Secret`, copied to a `ProtectedLine` (`protected`, `:152-163`), whose bytes go to `backend.write` (`:98-103`). The new secret: a `Secret` that lives only for the comparison (`:125`) |
| `fill` (revision 3.5) | `fill.rs:132` (`read_typed_bytes`) | A native `Secret`, or `op read` straight into a `ProtectedLine`; then one `ProtectedLine` written to a FIFO. See "FR-270 to FR-289" below |

Wrapper mode never reads the secret: pre-flight calls `exists` only (`preflight.rs:79-88` (`check_entry_exists`),
`preflight/plan.rs:377` (`confirmed`); SC-22 asserts read count 0); for a missing entry it also asks the old service
whether the entry exists (`plan.rs:127-129`, FR-258). For a 1Password entry `confirmed` calls
`check_op` instead (`Run::check_entry`, `plan.rs:117-136`, `op_available` `:138-142`; `preflight/op.rs:22-31`): it looks `op` up and, in a wrapper run,
starts `op --version`; it never starts `op read` (test `the_wrapper_runs_op_version_once_and_reads_nothing`,
`tests/op_preflight.rs:24`). Delegation passes the operator's own answer
through (`delegate.rs:111`, `answer_on_terminal`) or lets the original askpass write to our stdout directly
(`delegate.rs:62-70`, `run_original`); that is not the stored secret.

## FR-43: no secret in the arguments of a process nyckel starts

Every process-spawn site in non-test code:

| Site | Program and arguments | Secret? |
|---|---|---|
| `wrapper.rs:152-159` (`replace_process`) | `exec` of the target: the operator's own arguments, plus `-o NumberOfPasswordPrompts=1` when the wrapper chose an entry, not in pass-through or a pick run (`program_and_args`) | No: no secret has been read in this mode |
| `preflight.rs:90-93` (`verify_ssh_version`) | `<ssh> -V` | No |
| `delegate.rs:63` (`run_original`) | original askpass with the prompt text as the only argument | No: the prompt is the server's text |
| `destination.rs:68-72` (`query`), spawned at `:113` (`run`) | `<ssh> -G <ssh_args>`: stdin on `/dev/null`, own process group, 5 s deadline | No: the arguments are those of the ssh process being inspected (`hostcheck.rs:151`); in the mapping-mode pre-flight (`preflight/plan.rs:357`, `mapping_in`) they are the operator's own ssh arguments from the command line, and no secret has been read at that point; in askpass mode the call is in the host check, before `Release::run` reads the secret (`askpass.rs:373`, `:65` (`Release::run`)) |
| `preflight/probe.rs:41-49` (`probe`) | the command passed in; its only non-test caller is `verify_ssh_version` (`preflight.rs:93`), so `<ssh> -V`; stdin on `/dev/null`, own process group | No |

The v0.3 `op` sites are in "FR-43, FR-46 (v0.3)" below and extend this table. The native backends start no process: macOS calls Security.framework in process
(`backend/macos.rs:16`, no `security` command), Linux speaks D-Bus in process (`backend/linux.rs`).
1Password is not a `Backend` (`backend/onepassword.rs:1-2`); its two `op` starts are the two rows below.
`procinfo/mod.rs:195-198` spawns only in a test. The `Command::new("ssh")` lines in `wrapper/tests.rs`
(`:137` to `:231`) only build a `Command` for `AskpassEnv::apply`; the file has no `spawn`, `status`,
`output` or `exec` call, so nothing is started there. `set` and `add`
reject a secret given as an argument and do not echo it (`cli.rs:261-262`, `management_mode`; SC-60, test
`management_commands_reject_wrong_argument_counts_without_echoing_them`, `cli/tests.rs:184`; also
`tests/skeleton.rs:181`, `usage_errors_exit_2_with_prefixed_diagnostic_and_start_nothing`).

Result: pass.

The `tmux` and `fzf` sites of `fill` are in "FR-270 to FR-289" below; `tmux` in turn starts `/bin/cat`.
The `fzf` of a pick run is in "FR-292 to FR-318".

## FR-44: no secret in the environment

Variables nyckel sets: `SSH_ASKPASS` (own path), `SSH_ASKPASS_REQUIRE`, `NYCKEL_ENTRY`
(entry name, or `?` in a pick run), `NYCKEL_WRAPPER_PID`, `NYCKEL_WRAPPER_START` and, conditionally,
`NYCKEL_ORIG_ASKPASS`, `NYCKEL_BINDING` (set only when the plan has binding data, else removed;
the encoded rules, i.e. patterns and entry names of the config, `config/binding_data.rs:1-6`) and
`NYCKEL_VERBOSE` (`1` with `-v`, else removed) (`wrapper.rs:84-105`, `AskpassEnv::apply`). Neither of
the last two holds a secret (REQS A-11). All are set before exec, in wrapper mode, where no
secret exists. There is no `set_var` or `remove_var` anywhere in `src/`; askpass mode sets no
variable, and the original askpass it starts inherits the environment unchanged
(`delegate.rs:63`, `run_original`). SC-17 and SC-13 pin the variable set. The `op` children of a
1Password entry get the filtered environment of BR-47, built from the process environment
and adding nothing (see "BR-47, FR-224" below); askpass mode still sets no variable.

Result: pass.

## FR-45: no secret in a file outside the backend

The only files nyckel creates:

| File | Content | Site |
|---|---|---|
| release record | boot ID, LF, entry name, LF; mode 0600, 256 bytes at most | `records.rs:127-156` (`RecordStore::create`) |
| record directory | mode 0700 | `records.rs:179-197` (`ensure_dir`, `create_dir`) |
| lock file of a pick run, `tty-<session ID>.lock` in the record directory | empty; mode 0600, opened with `O_NOFOLLOW`; nyckel does not delete it, so one is left for each session (see "FR-292 to FR-318" below) | `RecordStore::open_lock_file` (`records.rs:177`), called from `askpass/turn.rs:75` (`lock_file`) |
| fake backend state file | the test secret store; exists only with the `test-backend` feature | `backend/fake.rs:48-99` (`StateLock`, `load`, `save`), selected at `backend/mod.rs:214-220` (`open_service`) |

No temporary file, log file, history or cache is written. Core dumps, the one remaining way a
secret could reach disk, are disabled before any secret is read (FR-48 below). SC-30 asserts the
record has no canary; the canary sweep scans `HOME`, `TMPDIR` and `XDG_RUNTIME_DIR`.

Result: pass.

## FR-46: nothing secret on stderr; stdout only for a release

stderr writers (every one is `nyckel: <text>`, BR-09):

| Site | Text built from |
|---|---|
| `error.rs:62-67` (`Failure::report`) | fixed text, entry names, OS error strings, backend error text (`error.rs:72-82`, `backend/mod.rs:148-158`) |
| `migrate/entries.rs:140-143` (`report_failed`, through `Failure::report`) | the entry name in display form and a fixed reason or the backend error text (`:15-34`) |
| `abort.rs:157-161` (`run_abort`), `:217-220` (`report_gone`), `:224` (`report_failure`) | reason, entry name, PID, OS error |
| `process_guard.rs:427-436` (`write_notice`) | four fixed strings (SIGHUP, SIGINT, SIGQUIT, SIGTERM); written from the signal handler |

No message formats a `Secret` or a `ProtectedLine`: `Secret` has no `Debug`, `Clone` or
`Display` (`secret.rs:5-9`) and `ProtectedLine` implements none either (`process_guard.rs:89-93`).
Backend error text comes from the OS or the client library (`backend/macos.rs:53`,
`backend/linux.rs:38-40`), which are not given the secret in an error path. The unit test
`closed_stdout_fails_with_status_1_and_no_secret_in_the_message` (`askpass/tests.rs:283`) covers
the one error that occurs while the secret is staged.

stdout writers: the release (`askpass.rs:69`, the only write of the stored secret, native or 1Password), the
operator's own answer to a delegated prompt (`delegate.rs:111`, `answer_on_terminal`), help and version text
(`main.rs:53-54`, `run`), the entry listing (`mgmt.rs:67-70`, `list`), the result lines of `migrate` (`migrate/entries.rs:53`, `:78`: the entry name and a fixed text), the `explain` report
(`report.rs:29-32`, `report::explain`) and the `--dry-run` report (`report.rs:80-91`, `dry_run`); both
reports go through `print_stdout` (`main.rs:45-49`) and are built by `render` (`report.rs:19-26`)
from the pre-flight trace, whose `checked` field (`Checked`, `preflight/checked.rs:9-14`, set once by
`Run::check_entry`) holds the backend label and the entry status, so `render` does not branch on the kind of entry; `explain` checks that the entry
exists and never reads its secret (`explain.rs:1-2`); the dry-run adds a `command:` line
(`report.rs:86`); No `--dry-run` or `explain` path calls `backend.read`: `report.rs`, `explain.rs`, `main.rs` and `src/preflight/**` contain no `.read(` call, and the pre-flight uses only the existence check (`check_entry_exists`); the tests assert a backend read count of 0 (`tests/dry_run.rs` `assert_nothing_started`, `tests/explain_report.rs` `assert_no_secret_read`). For a reference entry `explain` and `--dry-run` start no `op` at all (`OpCheck::Lookup`, `preflight/op.rs:13-14`, FR-218); `tests/op_report.rs` asserts the canary absent from stderr (`:240`, `:283`). Prompts and the `\n` after an echo-less answer
go to `/dev/tty` only (`delegate.rs:80-113`, `answer_on_terminal`; `mgmt/input.rs:66-73`, `ask`).
A pick run adds the line of BR-75 on stderr (`write_notice`, `askpass/delegation.rs`), and on `/dev/tty` the
picker and the rule of BR-76; neither holds a secret.

One accepted behaviour: the standard panic hook prints a panic message to stderr. No `panic!`,
`unwrap` or `expect` in non-test code formats secret bytes, and `panic = "unwind"` is kept so the
Linux backend's `catch_unwind` (`backend/linux.rs:75-81`, `guard_panics`) turns a client panic into exit 5.

Result: pass. SC-66 is the observational check.

## FR-47: where the secret is held

Every secret byte lives in `Secret` or `ProtectedLine`, both zeroed on drop
(`secret.rs:30-34`, `process_guard.rs:157-164`). Known windows, none new in this task:

- `askpass.rs:84-89` (`read_line`): between `backend.read` and the end of `read_line` (where `secret` is
  dropped) the secret is in a `Secret` that
  the signal handler does not know. A signal in that window ends the process with `_exit`
  (`process_guard.rs:341`, `on_signal`), core dumps are off, and the OS frees the page; the `ProtectedLine`
  copy is zeroed by the handler.
- `mgmt/input.rs:99-116` (`secret_from`): the answer stays in a `ProtectedLine` (inside `Answer`)
  until `backend.write` returns (`mgmt.rs:56-64`); in `from_terminal` the second `ProtectedLine`
  is live beside it. Both are registered, so they are zeroed on drop or by the handler. No
  `Secret` exists on this path.
- 1Password path (v0.3): no `Secret` exists. The one live copy is the registered `ProtectedLine`
  (see "FR-225, A-18" below).
- `migrate`: the same window as in askpass for each read of the old entry, and one for the read-back;
  see "FR-259 to FR-269" below.
- Copies made inside Security.framework (`CFData`) and the D-Bus client (`zbus` message buffers)
  are outside nyckel's control and are not zeroed (see `docs/decisions/macos-backend.md`).

## FR-48: core dumps off, macOS inspection

`limit_core_dump` (`process_guard.rs:52-67`) reads the limit and sets the soft `RLIMIT_CORE` to 0
(`setrlimit` at `:63`); lowering a soft limit never fails for lack of privilege. On Linux it
then calls `prctl(PR_SET_DUMPABLE, 0)` (`make_non_dumpable`, `process_guard.rs:69-76`), so the process
is non-dumpable; on other targets that step does nothing (`:78-85`); the Linux test is
`core_limit_helper_makes_the_process_non_dumpable_on_linux` (`process_guard/tests.rs:308`). It runs first
in askpass mode (`askpass.rs:355`, `run`) before any input in `add`/`set` (`mgmt.rs:51`, `store`)
and before the first store access in `migrate` (`migrate.rs:36`, `run`). On macOS
the call cannot be observed from a test; the inspection result is that the call is made on every
path that can hold a secret, before the secret exists. Linux: SC-68 reads `/proc/<pid>/limits`
(`tests/release_basic.rs`, `core_dumps_are_off_while_askpass_waits_for_the_backend`); unit test
`core_limit_helper_sets_the_soft_limit_to_zero` (`process_guard/tests.rs:235`) runs on both.

Result: pass; macOS by inspection only.

## FR-70 to FR-72: signals in askpass mode (spec note A7)

Askpass mode has no stable pause point for an automated test of every path, so this is
verified by unit tests of the signal path plus this reading:

1. The guard is installed before the backend is read: `SignalGuard::install` (`askpass.rs:195`,
   in `release_to_bound`) precedes `backend.read` (`askpass.rs:84-87`, in `read_line`, called from
   `Release::run`, `:68`) and the 1Password read (`read_reference`, `:110-129`). The backend
   is opened earlier, in `main.rs:79` (`backend::open().as_ref()` is an argument of `askpass::run`),
   so `backend::open()` runs before `askpass::run` and therefore before the guard. `open` only returns
   the backend value (`backend/mod.rs:205-230`); the Linux backend connects inside each operation
   (`with_collection`, `backend/linux.rs:67-73`) and the macOS `Keychain` holds only the service name and resolves
   the keychain per operation (`unlocked_default`, `backend/macos.rs:76-92`). The guard also guards the terminal answer to a
   delegated prompt (`delegate.rs:36-37`, `delegate`).
2. SIGHUP, SIGINT, SIGTERM and SIGQUIT are handled (`process_guard.rs:30`, `:273-283`,
   `SignalGuard::install`). `on_signal` (`process_guard.rs:325-342`) runs, in this order (revision
   3.1, FR-246): atomics and volatile stores to zero every registered buffer (`:392-406`);
   `op_child::kill_and_wait` (`process_guard/op_child.rs:91-110`, v0.3: ends a running `op read` child,
   see "DN-10, DN-17, FR-233, FR-234" below; it does nothing when no child is published);
   `restore_echo`, `tcgetattr`/`tcsetattr` to restore ECHO and ICANON (FR-71, FR-304), only while
   `tcgetpgrp` names the group of nyckel, so that the settings of a shell that has the terminal back
   stay; `terminate_requester`, which reads `REQUESTER_PID`, calls `getppid`, and, when the
   parent is the requester, sends SIGTERM with `syscall(SYS_pidfd_send_signal)` (Linux, when a pidfd
   is held) or `kill`; one `write` of a
   fixed notice (`:427-436`), then `_exit(128+n)` (`:341`, `:383-389`, FR-72). It writes nothing
   to stdout. Security review (v0.2): async-signal-safe and approved; `getppid`, `kill` and
   `pidfd_send_signal` are plain system calls and every other step is an atomic or volatile store
   or a direct `write`. The v0.2 approval covers the steps other than `kill_and_wait`, which is
   reviewed in the v0.3 section; revision 3.1 only moved the zeroing to the front. Revision 3.6
   moved `restore_echo` before `terminate_requester` and added the check of the foreground group
   (`tcgetpgrp` and `getpgrp`, both on the POSIX async-signal-safe list). Residuals: the window between `getppid` and `kill` in which the requester
   can exit and its PID be reused (A-16; a held pidfd on Linux narrows it, `kill` on macOS does not);
   SIGTERM only, with no SIGKILL escalation; and `getppid` returns 0 across a PID namespace
   boundary, where the requester is not signalled at all (fail safe).
3. The staged answer is a `ProtectedLine` registered at creation (`process_guard.rs:101-127`,
   `askpass.rs:151-152` for a native entry, `:118-119` for a reference), so a signal during the write zeroes it. Windows: see FR-47.

Tests: `signals_zero_the_registered_buffer_and_exit_with_128_plus_signal`,
`sigint_uses_the_configured_status_and_other_signals_do_not`,
`signal_restores_a_changed_echo_state`, `handler_zeroing_reaches_a_protected_line_and_drop_unregisters_it`
(`process_guard/tests.rs:142-232`); end to end,
`sigterm_while_the_secret_is_being_fetched_exits_143_without_an_answer` (`tests/release_basic.rs`)
and SC-89 for `add`/`set` (`tests/mgmt_signals.rs`).

Result: pass.

## NFR-06: one backend interface

All secret-store operations go through `trait Backend` (`backend/mod.rs:172`). The only callers
of `backend::open()` (`backend/mod.rs:205`) are in `main.rs` (`run`): `main.rs:61` (wrapper mode),
`:69` (mapping mode), `:77` (`explain`), `:79` (askpass mode), `:80` (management) and `:82` (`migrate`). Each passes the
result as `&dyn Backend` to `wrapper::exec`/`report::dry_run_wrapper`, `wrapper::exec_mapping`/
`report::dry_run_mapping`, `explain::run`, `askpass::run`, `mgmt::run` or `Migration::new`; no other module opens one. The old service is opened by `backend::open_old()` (`backend/mod.rs:210`) in three places: `migrate` (`main.rs:82`), and the hint for a missing entry (`mgmt.rs:32`, `preflight/plan/inputs.rs:62`), which asks only whether the entry exists (`error.rs:55-60`). Implementations: `macos.rs` (`Keychain`), `linux.rs`
(`SecretService`), both selected by `cfg(target_os)`, and `fake.rs` compiled only with
`test-backend` (`backend/mod.rs:4-5`). Nothing outside `src/backend/` imports
`security_framework`, `secret_service` or `zbus` (`grep` below). 1Password (v0.3) is the one
module under `src/backend/` that is not an implementation of the trait: `pub mod onepassword`
(`backend/mod.rs:10`) is selected by the form of the entry name (`EntryName::source`, `backend/mod.rs:84-90`; the match in `read_line`, `askpass.rs:81-90`, BR-44), never
through `backend::open()`, and starts `op` only through `command` (`backend/onepassword.rs:119-138`).

Result: pass.

## NFR-10: no IP network sockets

- `src/` contains no `std::net`, `TcpStream`, `TcpListener`, `UdpSocket` or `AF_INET` (`grep`
  below). The E2E tests use `TcpStream` to probe the test servers; that is test code.
- macOS normal dependency tree: `bitflags`, `core-foundation`, `core-foundation-sys`, `libc`,
  `security-framework`, `security-framework-sys`, `zeroize` (7 crates plus nyckel), no
  networking crate.
- Linux (`--target x86_64-unknown-linux-gnu`, 121 unique packages): no `socket2`, `mio`, `tokio`,
  `hyper`, `h2`, `reqwest`, `openssl`, `rustls`, `native-tls`. The D-Bus client `zbus` (through
  `secret-service`) is the only socket user. It connects to the session bus address, so the
  backend refuses any `DBUS_SESSION_BUS_ADDRESS` that is not Unix-domain
  (`backend/linux.rs:47-61`, covered by unit tests); the decision record is
  `docs/decisions/linux-backend.md`.
- CI enforces the dependency half on every pull request (`.github/workflows/ci.yml`, step
  "NFR-10, no networking crates in the dependency tree").

Result: pass by inspection and CI check; no run-time socket trace was made (`strace -e
socket` on Linux is the next step if a stronger statement is wanted).

## FR-148, E-62: the host check comes first, and no handler exists before the release state

This section is about runs whose entry the wrapper chose. A pick run has no host check and installs its
handlers earlier, see "FR-292 to FR-318".

Inspection items for the host check of BR-32 (generic mode, mapping mode with a matched rule).
Line numbers are those of the commit that added them.

1. Order in `askpass::run` (`src/askpass.rs`): `purge_stale` (`:361`), `binding::bind` and the host
   check inside `decide` (`:307-333`, called at `:373`), then `route` (`:374`). Only the `Route::Release`
   arm reaches `release_to_bound` (`:185`), and inside it `Release::run` (`:65`) creates the record
   (`create_record`, `:67`) before `read_line` (`:68`), which does `backend.read` (`:84-87`) or the
   1Password read (`:82`). So the host check precedes the record
   creation and the backend read (FR-148). The check itself is
   `HostCheck::run` (`src/askpass/hostcheck.rs:85`): record lookup (`records.lookup`, `:91`), then the arguments of R, then `ssh -G`
   (`target.resolve` in `destination_and_rules`, `:151`), then the binding data.
2. No secret is in memory during the check: the secret exists only inside `Release::run`
   (`src/askpass.rs:65-74`, `read_line` `:80-91`), after the check. The `ssh -G` child therefore cannot inherit one.
3. E-62: the signal handlers are installed by `SignalGuard::install` in `release_to_bound`
   (`src/askpass.rs:195`), after the check. A signal during the check keeps its inherited
   disposition and ends the process; the requester then reads an empty answer (C-07). Accepted
   residual risk A-41 (Q29).
4. The record lookup (`RecordStore::lookup`, `src/records.rs`) opens nothing for writing and calls
   no `create`, `remove` or `set_permissions`; only `symlink_metadata`. Any failure other than
   "not found" is an error, which `decide` turns into a failed step 4 of BR-24 (`Release::
   create_record`, `src/askpass.rs:95`): fail closed (FR-185, FR-184, E-67).
5. Debug lines (FR-163, FR-174 to FR-176): every call site of the `log` closure is listed by
   `grep -n "log(\|\.log)(" src/askpass.rs src/askpass/hostcheck.rs`. Each writes a fixed text, the
   prompt in display form, a PID, a destination, a pattern, an entry name, a failure cause or an
   abort reason. None receives a `Secret`, a terminal answer or the original askpass's output
   (`delegate_prompt` logs only the label chosen from `NYCKEL_ORIG_ASKPASS` and the hint).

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
7. The binding variables (`NYCKEL_BINDING`, `NYCKEL_WRAPPER_PID`, `NYCKEL_WRAPPER_START`) can
   be forged by code that runs under the target (ssh, its `ProxyCommand` or `LocalCommand`). Accepted
   by A-38 d and stated in the README: the check protects against a wrong destination, not against
   hostile code already running as the same user inside the session.

Tests: `src/askpass/hostcheck/tests.rs`, `tests/hostcheck_generic.rs`,
`tests/hostcheck_mapping.rs`, `tests/hostcheck_debug.rs`, the `-v` rows of
`tests/canary_sweep.rs`.

Result: pass by inspection and tests. The Linux `/proc/<pid>/cmdline` read is checked on CI only.

## FR-190, FR-191, FR-202, FR-203, FR-204: pass-through touches neither the backend nor the environment

When no entry applies (BR-40), nyckel replaces itself with the `ssh` that passed the version
check and nothing else. Inspect:

1. `Plan` carries `Route::PassThrough` (`src/preflight/plan.rs`, `Run::pass_through`) and no entry,
   so `Plan::confirmed` (through `Run::check_entry`, the only caller of `check_entry_exists`, which asks the backend, also for
   an unlock, and of `check_op`, which looks up `op` and starts `op --version`; `plan.rs:117-136`) is not reached. `main::run` only constructs the backend value (`backend::open`, a
   unit struct for the native stores); the pass-through path calls no method on it.
2. `wrapper::exec_plan` builds an `AskpassEnv` for `Route::Entry` and `Route::Pick`; for `Route::PassThrough`
   `replace_process` gets `None` and sets, changes and removes no variable (`Command` inherits the
   environment unchanged). `wrapper::program_and_args` adds no `-o NumberOfPasswordPrompts=1` for
   it. Tests: `src/wrapper/tests.rs` (`a_pass_through_exec_applies_no_askpass_environment`),
   `tests/pass_through.rs` (SC-158 compares the whole environment, SC-159 a locked backend).
3. No fallback after an error: `Plan::mapping_in` returns every failure of steps 2 to 5 with `?`
   before `pass_through` can be chosen (FR-195, FR-205); `tests/pass_through.rs` SC-163.
4. macOS only: CoreFoundation, loaded by the Keychain binding, adds `__CF_USER_TEXT_ENCODING` to a
   process that lacks it before `main` runs. Every login session has it, so `ssh` sees the
   operator's environment; the integration test sets it to compare whole environments.

## FR-225, A-18: stdout of `op read` goes straight into the signal-registered buffer

The 1Password backend (v0.3) reads the secret by running `op read --no-newline <reference>`. The
claim: the secret lands in one buffer that the signal handler can zero, and nowhere else.

1. The buffer is a `ProtectedLine`, allocated and registered with the signal handler before the child
   starts: `ProtectedLine::new` (`askpass.rs:118-119`) precedes `spawn_watched`
   (`backend/onepassword.rs:202`). The guard that installs the handler precedes both
   (`SignalGuard::install`, `askpass.rs:195`, in `release_to_bound`); `Release::run`, and so
   `read_reference`, runs only inside `release_guarded` (`askpass.rs:172-182`, call at `:181`).
   Before the buffer exists only the `op` path is known (`find_op`, `askpass.rs:114`).
2. `drive` (`backend/onepassword/child.rs:59-92`) reads the pipe with `ChildStdout::read`
   (`read_some`, `child.rs:161-168`) into `&mut self.stdout[self.filled..]` (`child.rs:183`), the slice
   `line.spare()` that `read_reference` passed in (`askpass.rs:125`). `ChildStdout` is unbuffered, so
   the standard library keeps no copy. The only other place a stdout byte can land is the one-byte
   probe after the buffer is full (`child.rs:190-192`), zeroed at once (`probe.zeroize()`, `:192`).
   The kernel pipe buffer is outside nyckel, as for every pipe.
3. Stderr goes to a separate `Vec` (`child.rs:204-210`, 4096 bytes kept, `STDERR_KEEP` `:16`); stdout
   bytes never enter it. Its read chunk is a stack array that only stderr bytes pass through.
4. `accept` (`onepassword.rs:227-241`) works in place on `&mut buffer[..driven.stdout_len]`
   (`:222`): it overwrites the one trailing LF with 0 (`:229-232`) and checks BR-07 on the buffer. It
   copies nothing.
5. The Rust-side result is a `usize`, an error enum with fixed text, or `Failed(String)` built from
   stderr or an OS error (`ReadError`, `:142-149`; `failure_cause`, `:245-252`; the I/O error
   text, `:211`); no stdout byte reaches any of them (E-78).
6. `read_reference` then calls `line.advance(len)` and `line.finish_with_lf()` (`askpass.rs:126-127`);
   `Release::run` writes `line.as_bytes()` once (`askpass.rs:69`). `Secret` is not used on this path
   (A-18 is about the copy from `Secret` into the buffer and does not apply).

Tests: `tests/op_read_limits.rs` (SC-182), `src/backend/onepassword/zeroing_tests.rs`
(`a_successful_read_leaves_the_secret_at_the_start_of_the_buffer`, `:17`).

Result: pass.

## FR-225, FR-233, FR-234: the buffer is zeroed on every path

| Path | Where it is zeroed | Evidence |
|---|---|---|
| any `Err` of `read_into` (start failure, I/O error of the pipes, timeout, over 1024 bytes, BR-07 violation, non-zero exit, signal exit) | `buffer.zeroize()` on the whole 1024-byte slice (`onepassword.rs:189-191`), before the error is returned | `zeroing_tests.rs`: `every_failed_read_leaves_the_whole_buffer_zeroed` (`:25`), `a_timed_out_read_leaves_the_whole_buffer_zeroed` (`:49`), `a_start_failure_leaves_the_buffer_zeroed_too` (`:70`) |
| error after `read_into`, in askpass | `read_reference` returns `Err` (`askpass.rs:125`) and `line` is dropped; `ProtectedLine::drop` unregisters, then zeroes (`process_guard.rs:157-164`) | |
| abort (BR-13) | `Release::run` has returned, so `line` is dropped, before `abort_connection` runs (`askpass.rs:201-205`); the abort blocks the four signals (`abort.rs:150`) | `tests/op_read_failures.rs` (SC-183) |
| handled signal during the read | `zero_registered_regions` (`process_guard.rs:392-406`), volatile stores | `tests/op_read_signals.rs`: `sigterm_with_the_secret_in_the_buffer_releases_nothing` (SC-185) |
| answer cannot be written (stdout closed) | `line` is dropped at the end of `Release::run` (`askpass.rs:68-73`); the result is `Failed`, not an abort | `askpass/tests.rs`: `closed_stdout_fails_with_status_1_and_no_secret_in_the_message` (native path) |
| success | written once, then `ProtectedLine::drop` zeroes (`process_guard.rs:157-164`) | |
| panic (unwinding) | `ProtectedLine::drop` runs while unwinding; `Cargo.toml` does not set `panic = "abort"` | |
| `ProtectedLine::new` fails | no secret exists yet and no child has started (`askpass.rs:118-119`); the reason is `Failed`, exit 1 | |

On a timeout or an over-long output the child is killed and reaped first (`kill_and_reap`,
`onepassword.rs:209-214`) and the buffer is zeroed after that, in `read_into`; the child cannot write
into it any more by then.

Result: pass.

## DN-10, DN-17, FR-233, FR-234: signal handler order and async-signal-safety

`on_signal` (`process_guard.rs:325-342`) runs, with all signals blocked (`sa_mask` full,
`:317`), in this order (changed in revision 3.1, FR-246, finding F1):

1. `zero_registered_regions` (`:392-406`). Safe before the kill (A-79): the handler runs on the
   only thread that reads the `op` pipe into the buffer, and it ends in `_exit`, so nothing refills it.
2. `op_child::kill_and_wait` (`process_guard/op_child.rs:91-110`): reads `CHILD_PID` (`:92`);
   `waitpid(pid, WNOHANG)` first (`is_running`, `:114-117`) so that a reaped child (or a PID gone to
   someone else: it would not be our child, `waitpid` fails) is never signalled; `kill(pid, SIGKILL)` to the
   `op` process only (`:99`, A-78); then `waitpid` + `nanosleep(10 ms)` for at most 2000 ms (`REAP_WAIT`,
   `process_guard/reap.rs:7`; `:101-108`).
3. `restore_echo`: ECHO and ICANON as they were before nyckel changed them, only while
   `tcgetpgrp(fd) == getpgrp()`. Before step 4 since revision 3.6 (FR-312), because R goes on at once.
4. `terminate_requester`: SIGTERM to R, only while `getppid() == R`.
5. `write_notice` (`:427-436`), one `write` of a fixed text.
6. `_exit(128 + n)` (SIGINT: the configured status, `exit_status`, `:383-389`).

Test builds only: `record` (`:365-381`; a no-op in other builds, `:355`) logs steps 1 to 4 into a page
that a test shares (`STEP_LOG`); production code never sets it.

Async-signal-safety: the calls are `waitpid`, `kill`, `clock_gettime` (`op_child.rs:125`),
`nanosleep`, `getppid`, `pidfd_send_signal` via `syscall`, `tcgetpgrp`, `getpgrp`, `tcgetattr`, `tcsetattr`,
`write` and `_exit`;
all are on the POSIX async-signal-safe list or plain system calls. The rest is atomic loads and
volatile stores. No allocation, no lock, no `std` I/O. The arithmetic is on small values
(`monotonic_ms`, `op_child.rs:119-132`; `128 + signal`, `process_guard.rs:387`). The state is
`static AtomicI32 CHILD_PID` (`op_child.rs:17`), published by `spawn_watched` (`:64`), withdrawn by
`ChildWatch::drop` with a compare-exchange (`:26-30`).
Invariant to keep: the release path is single-threaded (the only non-test `thread::Builder` site is
the wrapper's `ssh -V` probe, `preflight/probe.rs:53`; the `thread::spawn` in `delegate.rs:201` is in
its `tests` module), because `pthread_sigmask` blocks per thread (see the next section).
One CHILD_PID slot is enough: a second `op read` never starts (FR-235; SC-186).

Finding F1 closed in revision 3.1: an `op` that does not die (uninterruptible wait) still delays the
SIGTERM to R and the exit by up to 2000 ms, but no longer the zeroing.

Tests: `process_guard/tests.rs` (`the_handler_zeroes_the_buffer_before_it_ends_the_op_child`, SC-206;
`the_handler_zeroes_the_buffer_before_it_signals_the_requester`, SC-212: step log zero, SIGKILL to `op`,
SIGTERM to R, and `op` already reaped when R gets SIGTERM;
`the_handler_restores_the_terminal_before_it_signals_the_requester`), `tests/op_read_signals.rs` (SIGHUP, SIGINT,
SIGQUIT, SIGTERM; `op_is_gone_before_the_sigterm_reaches_ssh`, `:182`), `process_guard/op_child/tests.rs`
(`a_running_child_is_killed_and_reaped`, `:13`; `a_child_that_was_already_reaped_is_not_signalled`, `:27`).

Result: pass.

## DN-17, FR-234: the spawn signal mask window (`spawn_watched`)

`spawn_then` (`process_guard/op_child.rs:49-71`): blocks the four handled signals in the calling thread
(`block_handled_signals`, `:74-86`, mask saved in `previous`), starts the child, stores `CHILD_PID`
(`:64`) and only then restores the saved mask (`:69`), so a signal that arrives between `fork` and
the store is held and delivered after the PID is published (the handler then finds and kills the child).
If the start fails the mask is restored too and no PID is published (the handler then only zeroes).
The child gets the caller's mask back in `pre_exec` (`:56-59`: `pthread_sigmask`, async-signal-safe),
because the standard library would otherwise hand it the blocked mask. Handlers are reset by `exec`.
Tests: `a_signal_between_the_start_and_the_publication_waits_for_the_pid` (`:79`),
`the_child_does_not_inherit_the_blocked_signals` (`:44`), both in `process_guard/op_child/tests.rs`.
Observation (Info, finding F7, not verified on this toolchain): between `fork` and `pre_exec` the
standard library resets the child's mask to empty before running `pre_exec`; a group-directed SIGINT in
that instant would run `on_signal` in the not yet exec'ed child, which finds `CHILD_PID == 0`, zeroes its
own copy and `_exit`s: the child ends, at most a doubled notice line.

Result: pass.

## BR-47, FR-224: environment of the `op` children

`command_with_env` (`onepassword.rs:124-138`, reached through `command`, `:119-121`) is the only constructor
of an `op` child (`run_read` via `:202`, `check_version_within` via `version.rs:54`): `env_clear()` then `child_environment(std::env::vars_os())`
(`onepassword.rs:106-114`), which drops `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE` and every name starting with
`NYCKEL_` by byte comparison (case as written), keeps everything else (`OP_*`, `PATH`, `HOME`, `TERM`,
`SSH_AUTH_SOCK`, `SSH_ASKPASS_PROMPT`) and adds nothing. The variables nyckel sets for askpass
(`NYCKEL_ENTRY`, `_WRAPPER_PID`, `_WRAPPER_START`, `_BINDING`, `_ORIG_ASKPASS`, `_VERBOSE`) and the
two test knobs (`NYCKEL_TEST_OP_TIMEOUT_MS`, `NYCKEL_TEST_OP_VERSION_TIMEOUT_MS`) therefore never
reach `op`. Secrets: none in the environment of nyckel (FR-44), so none to pass. By design `OP_*`
(for example `OP_SERVICE_ACCOUNT_TOKEN`) reaches `op` unchanged (BR-47, C-27); see the `PATH` section.
Tests: `the_child_environment_drops_ssh_askpass_and_nyckel_variables_only`
(`src/backend/onepassword/tests.rs:241`), `tests/onepassword_skeleton.rs:154`
(`the_op_child_gets_the_environment_without_the_ssh_and_nyckel_variables`),
`the_timeout_knob_does_not_reach_the_op_child` (`tests/op_read_failures.rs:100`), the version-check
knob (`tests/op_preflight_failures.rs`, comment at `:100`).

Result: pass.

## FR-43, FR-46 (v0.3): no secret in argv, logs, `-v` or abort reasons

Spawn sites added in v0.3 (extend the FR-43 table above):

| Site | Program and arguments | Secret? |
|---|---|---|
| `onepassword.rs:201-202` (`run_read`, started by `spawn_watched`, `op_child.rs:43`) | `op read --no-newline <reference>`; the reference is validated first (`EntryName::parse`, `askpass.rs:66`; `backend/mod.rs:56-63`; `src/backend/onepassword/reference.rs:35-57`: `op://` prefix, `A-Za-z0-9-_. ` only, 512 bytes), so it cannot start with `-` and cannot be an option | No: a reference names a field, it is not its value (vault and item names are visible in `ps`) |
| `onepassword/version.rs:54-56` (`check_version_within`) | `op --version`, stdin `/dev/null`, own process group (A-77) | No |

Texts that can reach the terminal, `-v` or the abort line (`askpass.rs:201-205`, `:211-219`):

- fixed reasons only for no `op`, start failure (OS error text), timeout, invalid secret
  (`ReadError` `Display`, `onepassword.rs:151-165`); "invalid secret" is the same text for over-long,
  empty, or a control byte, so no length or property of the value is revealed (FR-163, FR-174);
- `1Password unavailable: op is not executable: <path>` (wrapper pre-flight, exit 5): the path is shown in
  display form by `LookupError::fmt` (`onepassword.rs:80-91`), not by the caller;
- `1Password read failed: <cause>`: the first stderr line of `op` cut at 200 raw bytes, then converted
  by `display_one_line` (`failure_cause` `onepassword.rs:245-252`, `quoted` `:289-291`;
  `display_safe` `display.rs:49-65`, `display_one_line` `:69-71`): control characters, ESC and C1 bytes become visible, LF becomes `^J`. Stdout is
  never quoted. Stderr is kept in an ordinary `Vec` (4096 bytes), which is not zeroed: it is not a secret
  by contract;
- debug lines of the read (V3-T6, BR-35 b item 5a): `1Password: op not found` (`askpass.rs:115`),
  `1Password: cannot run <op path>: <error>` (`onepassword.rs:202-206`), and after the child ended
  `1Password: <op path>: <exit status | signal | timeout> after <ms> ms` plus the first stderr line
  (`log_end`, `:269-286`). The `op` path goes through `display_one_line`; no length or byte of stdout is
  logged;
- `op --version` text only after parse, in display form (`judge_version`, `onepassword/version.rs:81-95`; the wrapper debug
  line `op: <path>: version <text>`, `preflight/op.rs:28`, logged at `preflight/plan.rs:140`).
Test: `tests/op_read_signals.rs:105`, `tests/op_read_failures.rs:267`, `tests/op_read_limits.rs:90`
and `tests/op_report.rs:240`, `:283` assert `op-canary` absent from stderr. `tests/canary_sweep.rs` has
no 1Password row (no `op://` or fake `op` in it; SC-66 does not cover `op` runs).

Result: pass. Finding F2 closed in revision 3.1 (BR-21 i, j): `display_safe` (`display.rs:49-65`) shows
every Unicode 17.0 Cf character (bidi controls, zero-width characters, soft hyphen, tags; table
`FORMAT_CHARACTERS`, `:10-32`) and U+2028/U+2029 as `?` (`is_hidden_layout`, `:36-41`), wherever the
display form applies, `op`'s stderr line included. Tests: `unicode_format_characters_are_made_visible`
(all 170 code points and the 40 range neighbours, SC-207), `line_and_paragraph_separators_are_made_visible`
(SC-208), `a_bidi_override_in_the_stderr_of_op_is_made_visible` (`tests/op_read_failures.rs`, SC-209), the
SC-93 pty rows (`tests/prompt_terminal.rs`). Out of scope (Won't, 3.1): other invisible or confusable
characters (for example combining marks, homoglyphs).

## A-77, A-78, A-64: how the two children are ended and kept

| Item | Where | Result |
|---|---|---|
| `op --version` in its own process group | `.process_group(0)` (`onepassword/version.rs:55`); group kill `kill(-pid)` (`child.rs:111-119`, `Target::Group` `:53-54`, `:116`) | pass |
| the wrapper keeps no handler, so a signal during `op --version` ends the wrapper and leaves the child (A-77) | not published to the handler (`op_child.rs:1-4`); `sigterm_during_op_version_ends_nyckel_and_leaves_the_child`, `tests/op_preflight.rs:186`, and the same for SIGQUIT (`:191`) and SIGINT (`:196`) | accepted residual risk |
| `op read` is signalled by PID only, never its group | `Target::Process` (`child.rs:115`); handler `kill(pid, ...)` (`op_child.rs:99`) | pass: a group kill would hit nyckel and ssh (A-78) |
| unkillable `op`: wait bounded at 2000 ms, then left | `child.rs:120-126`; shared limits `REAP_WAIT` and `POLL_STEP` (`process_guard/reap.rs:7-8`), `op_child.rs:100-108` | accepted (BR-46 e) |
| `op` stays in the session and group and keeps the terminal (A-64) | no `setsid` or `process_group` on `op read` (`command_with_env`, `onepassword.rs:124-138`) | accepted; NFR-22 (V3-T11) |
| grandchild holding the pipe open | read ends at the 60 s timeout; the grandchild is not signalled (SC-184) | accepted |
| descriptors of nyckel in `op` | std opens with close-on-exec; `pidfd_open` (`binding.rs:264`) returns a close-on-exec descriptor (kernel behaviour, not set in the code); the stdout clone uses `try_clone_to_owned` (`askpass.rs:48`); fds 0-2 are replaced (`onepassword.rs:134-136`) | pass |

## A-64, A-69: trust in `PATH` and in the authorised session

`find_op` (`onepassword.rs:65-70`) takes the first regular file called `op` in an absolute element of
the `PATH` of the askpass process, executable or not, with no fallback `PATH` when the variable is unset
(`path_var?`, `:66`); empty and relative elements are skipped (`:67`, revision 3.1, BR-45 a, BR-46 a,
A-81), so the working directory never decides which `op` runs. `locate_op` (`:94-102`) adds the execute bit for the wrapper pre-flight
(`preflight/op.rs:23`). The wrapper and askpass resolve separately, each from its own `PATH`
(`askpass.rs:113-114`). Whoever controls `PATH` of the wrapped command or an earlier `PATH` entry gets
the reference and the filtered environment, including `OP_*` tokens; this is the same trust as for `ssh`
itself (A-02, A-69). Finding F3 is closed in 3.1; F4 (separate resolution) is accepted by the owner.
Tests: `find_op_skips_empty_and_relative_path_entries`, `locate_op_skips_empty_and_relative_path_entries`
(`onepassword/lookup_tests.rs`, SC-210, SC-211), the abort at the prompt (`tests/op_read_failures.rs`,
SC-213) and exit 5 at pre-flight (`tests/op_preflight_failures.rs`, SC-214). The NFR-21 test guard also
checks empty and relative `PATH` elements against the working directory of the started command
(`op_guard::resolved_against`; self-test
`a_relative_path_element_is_checked_against_the_commands_working_directory`).

Result: pass by design (accepted trust); F3 closed, F4 accepted.

## NFR-05 (v0.3): the test-only knobs are absent from the release build

`NYCKEL_TEST_OP_TIMEOUT_MS` and `NYCKEL_TEST_OP_VERSION_TIMEOUT_MS` exist only under
`#[cfg(feature = "test-backend")]` (`onepassword.rs:41-42` and `onepassword/version.rs:16-17`, reads at `onepassword.rs:51-57` and `version.rs:43-49`);
the fake `op` is a `[[bin]]` with `required-features = ["test-backend"]` (`Cargo.toml:54-57`, `fake-op`).
The record below is written with the current names; at commit 727cb5e the program and the
variable prefix still had their old names, and the searches used those.
Checked on commit 727cb5e (`git archive HEAD` into a scratch directory, release profile, separate
`CARGO_TARGET_DIR`, offline): the target holds only `nyckel`; `strings -a` finds no `NYCKEL_TEST`
(0 matches), no `TEST_OP`, `FakeBackend` or `fake_backend`; `nm -C` shows no symbol with `fake`;
the `NYCKEL_` names present are `ENTRY`, `ORIG_ASKPASS`, `VERBOSE`, `BINDING`, `WRAPPER_PID`,
`WRAPPER_START` and the `NYCKEL_` prefix filter. Repeated on the current tree (after V3-T6 and
V3-T8): the release build has 0 matches for `NYCKEL_TEST_`, `NYCKEL_TEST_OP_TIMEOUT_MS`,
`NYCKEL_TEST_OP_VERSION_TIMEOUT_MS`, the canary, `FakeBackend` and `fake_backend`; the
`test-backend` debug binary has 2 matches for `NYCKEL_TEST_` (the check is not vacuous).
`NYCKEL_TEST_SSH_TIMEOUT_MS` (`ssh_time_limit` in `preflight/probe.rs`, for `ssh -V` and `ssh -G`)
was added later behind the same feature gate and is covered by the prefix. CI
(`.github/workflows/ci.yml:214`) checks the `NYCKEL_TEST_` prefix, `canary-7f3a9c`, `FakeBackend`
and `fake_backend`; finding F5 is closed.

Result: pass.

## NFR-20, NFR-21: the test harness cannot reach the real `op`

Names, not line numbers, for `tests/common/**`: V3-T8 edits them.

- `tests/common/op_guard.rs`: `check_path` refuses any `PATH` directory that holds an entry `op`
  which does not resolve (symlinks followed, dangling refused) into a live sandbox root; an empty
  element counts as `.`. It reads the file system only and starts nothing.
- `assert_startable` is called by `common::run`, `run_with_stdin`, `run_for`, `guarded`
  (`tests/common/mod.rs`) and `Pty::spawn` (`tests/common/pty.rs:63`), and covers the explicit
  `PATH`, the inherited one unless `env_clear` or no `PATH`, and `--set PATH=` pairs.
  `Sandbox::apply_env` checks its own default `PATH` (`bin:/usr/bin:/bin`) with `assert_path`.
- A structural test, `every_raw_process_start_in_the_tests_is_guarded_or_allowlisted` with the list
  `RAW_START_ALLOWED` (`tests/op_guard_selftest.rs`), fails any new `.status()/.output()/.spawn()`
  outside the files named; those files start only system tools (`pgrep`, `ps`, `cargo`), use their
  own cleared `PATH` (`tests/procinfo_args.rs:64-65`) or are the native harness files (NFR-24). The E2E `World` has its own `bin/` with symlinked `ssh`/`scp` and a guarded `PATH` `bin:/usr/bin:/bin` (V3-T8, F6b).
- `check_test_backend_build` refuses a `nyckel` that lacks `NYCKEL_TEST_BACKEND`.
- Self-test: `homebrews_directory_is_refused_when_it_holds_an_op` (`tests/op_guard_selftest.rs`).
Residuals: none open (F6 closed). No test was run for this inspection (`op` must not start).

Result: pass. The native harness files stay allowlisted by design (NFR-24).

## FR-259 to FR-269: `migrate` (revision 3.4)

`nyckel migrate` is the only mode that reads stored secrets without a prompt from `ssh`. It starts no
process, writes no file and sets no variable; a secret goes from the store to the store.

1. Order: `run_protected` (`migrate.rs:43-55`) calls `mgmt::protect` (`mgmt.rs:39-45`: core dumps off,
   non-dumpable on Linux, then the signal handlers) before `migrate_all` makes the first store access
   (`old.list`, `migrate/entries.rs:50`). A failed step ends the run (E-89). The guard lives until the
   last store operation has returned (BR-56).
2. Copy (`copy`, `entries.rs:93-105`): an entry that exists in the current service is not read (`:94-96`).
   Else the old secret is read once (`:97`), moved into a `ProtectedLine`, and written with
   `WriteMode::CreateOnly` (`:98-103`), so the store refuses to replace an entry that appeared meanwhile.
3. Protected buffer (`protected`, `:152-163`): refuses a length of 0 or above 1023 bytes, then copies the
   `Secret` into a registered `ProtectedLine`; the `Secret` is zeroed on drop when the function returns,
   also on an error. The buffer lives until the write has returned, with `--delete-old` until the
   comparison is done, and the signal handler zeroes it.
4. Compare and delete (`delete_compared`, `:109-136`), only with `--delete-old`: the new entry is read back
   from the store (`:125`), never taken from the write. Both buffers are zeroed at the end of the block
   (`:120-126`), before the deletion. Different bytes, several old items of one name, or any error return
   before `delete_single` (`:132`), so the old entry stays.
5. A-18 window: a handled signal does not zero the `Secret` that a store read returned. For the old entry
   (`:97`, `:123`) the window lasts from the return of the read until `protected` returns. The read-back
   (`:125`) is never copied to a `ProtectedLine`, so its window lasts until the end of the comparison. As
   in askpass, the handler ends the process with `_exit`, core dumps are off, and on Linux the memory is
   closed to other processes of the user. Accepted (FR-268).
6. Race: an old entry that another program changes between its read and its deletion is deleted with the
   new password in it. The store has no compare-and-delete; `docs/upgrading.md` warns about it.
7. Output: entry names, fixed texts and backend error texts only (see FR-46). "The two stored passwords
   differ" is the one statement about a value (E-84).

Tests: `src/migrate/tests.rs` (`failed_hardening_or_handler_setup_ends_migrate_before_any_store_access`,
`a_signal_during_the_copy_zeroes_the_secret`), `tests/migrate.rs` (`migrate_is_hardened_while_it_reads`,
Linux), `tests/migrate_delete_old.rs`, and the `migrate` row of `tests/canary_sweep.rs`.

Result: pass by inspection and tests; the zeroing of the `Secret` in item 5 is not covered on a signal.

## FR-270 to FR-289: `fill` (revision 3.5)

Order (`fill::run`, `fill.rs:38`): `TMUX`, `tmux` and `fzf`; server version; configuration; pane check;
`protect_then` (`:77`: core dumps off, on Linux also non-dumpable, then the signal handlers, then
`Backend::list`); picker; echo state and confirmation; read; byte check; pane check and echo state again;
typing.

**From the read to the FIFO.**

1. `read_typed_bytes` (`fill.rs:132`) reads only the chosen entry. Native: `Backend::read` returns a
   `Secret`, which `typed_bytes` copies into a `ProtectedLine` and which is zeroed when dropped. As in A-18,
   the `Secret` is not signal-registered, so a signal before the drop does not zero it. 1Password:
   `onepassword::read_into` writes into a `ProtectedLine` (`read_reference`, `:161`), which `typed_bytes`
   copies into a second one.
2. `typed_bytes` (`:180`) refuses an empty secret, more than 1023 bytes and any ASCII control byte, and
   appends the CR inside the registered buffer.
3. `delivery::type_into` (`fill/delivery.rs:41`) holds the handled signals back, makes a directory of mode
   0700 (`mkdtemp`) with a FIFO of mode 0600 (`Fifo::create`), and has tmux open
   `pipe-pane -I`, through `if-shell -F` so that only a pane without a pipe gets one, with
   `exec /bin/cat '<fifo>'` (`reader_command`; quotes, `#` and `%` escaped for the shell, `quoted` for tmux).
4. `write_all` writes the buffer through one opening of the FIFO and closes it; nyckel then waits
   until `pane_pipe` is 0. On a failure it closes the pipe of the pane if the pane option
   `@nyckel_fill` still names this run. Dropping `Fifo` opens both ends,
   so that no reader stays blocked, and removes the FIFO and the directory.

**Processes** (arguments and environment hold no secret):

| Program | Arguments | Standard input |
|---|---|---|
| `tmux` (`fill/tmux.rs`, `call`) | `-u` and `display-message`, `capture-pane` or `if-shell` with the pane ID, a format or the `cat` command | `/dev/null` |
| `fzf` (`picker/mod.rs:129`, `command`) | delimiter, shown fields and header lines; no `FZF_*` variable | names, descriptions, pane ID, program, last line of the screen, echo state, list error; never a secret |
| `/bin/cat` | started by the tmux server on the FIFO | the secret, read from the FIFO |

nyckel writes the secret to the FIFO only: not to stdout or stderr, a tmux buffer or a regular file. It
passes through the memory of `cat` and the tmux server, which nyckel cannot clear.

**Signals** (`process_guard.rs`, `process_guard/op_child.rs`, `process_guard/defer.rs`). `on_signal` passes
a signal that arrives on another thread to the thread that installed the handlers. It zeroes the registered
buffers, then ends the watched child (`tmux` or `fzf`; `fzf` gets SIGTERM first, to restore the terminal).
While `type_into` runs, the signals are blocked: its waits look for a pending one, it cleans up, and the
handler then runs. A tmux call in progress is not interrupted, so this can take a few seconds.

**Tests:** `the_secret_appears_only_in_the_pane` (`tests/canary_sweep.rs`),
`a_signal_during_fill_leaves_nothing_behind` (`tests/fill_failures.rs`),
`failed_hardening_or_handler_setup_ends_fill_before_any_store_access` (`fill.rs`).

## FR-292 to FR-318: the pick run (revision 3.6)

With `unmatched = "pick"`, a destination that no rule matches gives a password prompt a picker. This is a
release **without a host check**: the operator decides by the host that is shown, which is what `ssh -G`
prints and not proof of the machine.

**Wrapper.** `Run::pick` (`preflight/plan.rs:119`) makes the run a pick run only if `picker_off`
(`preflight/plan/inputs.rs:66`) finds that `/dev/tty` opens and that no `SSH_ASKPASS_REQUIRE` of `force` or
`prefer`, in any case as for `ssh`, names another program. `exec_plan` (`wrapper.rs:168`) then sets `NYCKEL_ENTRY=?`, removes
`NYCKEL_BINDING` and adds no argument. The wrapper does not access the backend and does not look for `fzf`.

**Askpass order** (`askpass/pick.rs`). `askpass::run` takes this way for `NYCKEL_ENTRY=?` only.

1. `decide` (`:124`): an other prompt goes to the terminal. A password prompt needs a requester that passes
   BR-04 a to d and f (`bind_in_pick_run`, `binding.rs:157`). Condition e is dropped here and only here, so
   an `ssh` that another `ssh` started is bound. The marker comes from the environment, so code that already
   runs under the wrapper can set it; a release still needs the operator's choice.
2. `judge` (`:138`): release record first. One that exists, or a lookup that fails, is an abort: no `ssh -G`,
   no `fzf`.
3. `judge_destination` (`:157`): the destination from the requester's own executable and arguments, then the
   config file, read again. A rule that matches now leads to the normal prompt with a reason; the rule is not
   used.
4. `route` (`:194`): hardening and signal handlers, with the requester watched first, so that a signal ends
   `ssh` too. Residual: a signal to nyckel alone during steps 1 to 3, mostly the time of `ssh -G`, ends nyckel
   before that; `ssh` is not signalled and sends an empty password (C-07). No secret is in memory and the
   terminal is unchanged then. Runs with a rule have the same gap (A-41).
5. `choose` (`:267`): `fzf` and the entry list, the turn at the terminal, the picker.
6. `release` (`:329`): the requester is still the parent with the same start time, then `release_to_bound`:
   release record, backend read, one write, as for a rule.

**Text on the screen.** The prompt text is not passed to `fzf`. The host and user pass through `ascii_form`
(`display.rs:80`), which shows everything outside U+0020 to U+007E as `\u{...}`, and are split so that no
continuation line starts with a label (`labelled`, `picker/header.rs:49`). `Header::fitting` (`:25`) refuses
a terminal on which they do not fit; the size is checked again after a choice. The port is not shown.

**Process.**

| Program | Arguments | Standard input | Secret? |
|---|---|---|---|
| `fzf`, first in an absolute element of `PATH` (`find_program`, `picker/mod.rs:28`) | delimiter, shown fields, header lines and `--bind=ctrl-z:ignore`; no `FZF_*` variable; no host, user or entry | host, user, entry names, descriptions, list error | No |

The chosen line is identified by its position, not its text (`choose_while`, `picker/mod.rs:76`), and the
first position is no entry. Whoever controls `PATH` of the askpass process supplies the `fzf` that chooses
among the entries; this is the trust that `ssh` itself gets (A-02).

**Typed input.** `discard_typing` (`tty.rs:170`) drops pending input and, if there was any, goes on until
500 ms pass without a key. Residual: keys typed after that check, also while `fzf` is still loading, or
after a pause of more than 500 ms, reach the search field. The first line protects against Enter only while
the field is empty.

**One picker per terminal.** `askpass/turn.rs`: `flock` on the lock file of the session, polled for at most
60 s, and only while the requester is still the parent. After the limit a prompt appears without the lock.
The lock covers pick runs only. Residual: the empty `tty-<session ID>.lock` files accumulate, one for each
session with a pick run, until the system clears the directory. nyckel does not delete them, because another
process may wait for the lock.

**Signals and terminal.** `fzf` is started with `spawn_watched_on_terminal`: the handler and the end of `ssh`
send it SIGTERM, then SIGKILL, and repair the terminal if it did not exit by itself
(`process_guard/op_child.rs`, `process_guard/terminal.rs`). A signal while typed input is discarded restores
ECHO and ICANON (`restore_echo`), but not on a terminal that the shell has taken back after Ctrl-Z.

**Rule hint.** `rule_hint.rs`: written to `/dev/tty` after a release to the wrapper's own `ssh`, only when user
and hostname have a fixed safe character set and the rule would match exactly this destination, and only if
the lock is free at once. nyckel does not write the config file.

**Record directory of another user.** On Linux without `XDG_RUNTIME_DIR` and `TMPDIR` the directory is
`/tmp/nyckel-<uid>`, which another local user can create first. `check_dir` (`records.rs:215`) refuses it,
and `judge` aborts: fails closed, a denial of service. The same holds for runs with a rule.

**Tests:** `tests/pick_wrapper.rs`, `tests/pick_prompt.rs`, `tests/pick_lock.rs`, `tests/pick_typing.rs`,
`tests/pick_routes.rs`, `tests/canary_sweep.rs` (SC-356).

Result: pass by design for the points above; the typed-input window and the missing host check are accepted
limits. The manual check with the real stores (SC-363) is open.

## Findings of the v0.3 inspection

None above Low. Status "routed" means the owner of the files is another task; "open" needs a decision
from the project owner.

| ID | Severity | Finding | Status |
|---|---|---|---|
| F1 | Low | The handler ends the `op` child before it zeroes the buffer and signals R (DN-17 order); an unkillable `op` delays both by up to 2000 ms (`op_child.rs:100-108`). Zeroing first would shorten the window for the secret; killing first keeps the child from outliving nyckel | closed in revision 3.1: zero, then kill and reap `op`, then SIGTERM to R (FR-246; SC-206, SC-212) |
| F2 | Low | `display_safe` makes C0, DEL and C1 controls visible but not Unicode format characters (`is_control` only); bidi marks in `op`'s stderr reach the abort line and `-v` | closed in revision 3.1: Cf (Unicode 17.0) and U+2028/U+2029 shown as `?` (BR-21 i, j; SC-207 to SC-209, SC-93) |
| F3 | Low | `find_op` accepts relative and empty `PATH` elements (`onepassword.rs:65-70`, `split_paths` then `join("op")`); the result then depends on the working directory. Checked with a stand-in program (not `op`): `Command::new` with the relative candidate runs the file in askpass's working directory for `PATH` `:/usr/bin`, `/usr/bin:`, `.` and `/usr/bin::/bin`; same trust as the shell. `find_op` also accepts a non-executable file; the start then fails (`cannot run op`) | closed in revision 3.1: only absolute elements are searched (BR-45 a, BR-46 a; SC-210, SC-211, SC-213, SC-214); the non-executable case is unchanged (BR-46 a) |
| F4 | Low | The `op` that the wrapper pre-flight checks (`preflight/op.rs:23`) and the `op` that askpass runs (`askpass.rs:113-114`) are resolved separately and may differ | accepted by the owner (Gate C of v0.3; A-81) |
| F5 | Low | The NFR-05 CI step listed `NYCKEL_TEST_BACKEND` and none of the v0.3 knobs | done in V3-T8: `ci.yml:214` matches the `NYCKEL_TEST_` prefix |
| F6 | Low | Test-guard items | done in V3-T8: F6a, the env-cleared marker (`op_guard::clear_env`, removed before the start) replaces parsing of the `Debug` text; F6b, the E2E `World` has its own `bin/` with symlinked `ssh`/`scp` and a guarded `PATH` `bin:/usr/bin:/bin`, and the E2E entries are removed from `RAW_START_ALLOWED` (native files stay allowlisted by design, NFR-24) |
| F7 | Info | Between `fork` and `pre_exec` the child runs with the standard library's mask, so a group-directed signal can run `on_signal` in a child that is not yet `exec`ed (`op_child.rs:56-59`); effect: the child ends, at most a doubled notice line. Not verified on this toolchain | open, owner decision |

## Reproduce

```sh
grep -rn -E "Command::new|\.exec\(|\.spawn\(" src --include=*.rs        # FR-43 spawn sites
grep -rn -E "set_var|remove_var|\.env\(" src --include=*.rs             # FR-44
grep -rn -E "OpenOptions|File::create|fs::write|create_new" src --include=*.rs   # FR-45
grep -rn -E "eprintln|writeln!|write_all|println|libc::write" src --include=*.rs # FR-46
grep -rn -E "backend::open|security_framework|secret_service|zbus" src --include=*.rs  # NFR-06
grep -rn -E "std::net|TcpStream|TcpListener|UdpSocket|AF_INET" src      # NFR-10
grep -rn -E "process_group|env_clear|Command::new" src --include=*.rs   # the `op` sites (FR-43, BR-47, A-77)
strings -a target/release/nyckel | grep -c NYCKEL_TEST              # NFR-05, expect 0 (release build)
cargo tree -e normal --prefix none | sort -u
cargo tree -e normal --prefix none --target x86_64-unknown-linux-gnu | sort -u
```
