## Feature: Type a stored password into a tmux pane (`nyckel fill`)
status:            approved
priority:          must
version:           3.5

Revision 3.5 of `REQS.md`. BR, FR, E and SC terms not defined here are those of `REQS.md`. "Target pane" is the tmux pane named by `--pane`. "Foreground command" is `#{pane_current_command}` of that pane. "Relay" is a foreground command that passes keys on to another machine or line (BR-61).

### Problem
nyckel answers only password prompts of `ssh`. Logins on a serial console and `sudo` prompts, on the local machine, over SSH or over a serial line, do not go through askpass, so the operator copies the password by hand, often through the clipboard. `fill` lets the operator pick an entry and types its secret into one tmux pane. It acts only when the operator starts it, and it cannot know which machine reads the input.

Actors: the operator, tmux (server and client, 3.2 or later), `fzf`, the native backend, `op`, the program in the target pane.

### Decisions
Approved by the owner at Gate A on 2026-12-29, with three fixes from the audit: M1 (relays with visible input, D-3), M2 (`screen` is not a relay, BR-61) and M3 (time limit of the second check, NFR-28).
- D-1: Delivery is `pipe-pane -I` with `/bin/cat` reading a FIFO. A FIFO has a name in a directory but stores no data on disk, so it is taken to satisfy "never in files". `send-keys` is excluded: it puts the secret in the arguments, or in the message log of the tmux server.
- D-2: "No-echo" means `ICANON` on and `ECHO` off. A shell prompt has both off and still shows what is typed, so it needs the confirmation.
- D-3: For a relay nyckel asks for the confirmation only when the terminal of the pane certainly shows input (`ICANON` and `ECHO` on, for example before `ssh` has connected) or cannot be read. In every other state it gives a notice and does not ask, because the terminal says nothing about the far end. An unknown foreground command counts as local, so it can ask once too often but not once too few.
- D-4: Secrets with any control character are refused, not only CR and LF: Ctrl-C, Ctrl-D or the escape key of `picocom` would act on the program in the pane.
- D-5: Leaving the picker, or answering no, is exit 0. With `display-popup -EE` the popup then closes at once, and stays open to show an error.
- D-6: Exit status 12 is new: the target pane refused or changed.
- D-7: `description` is optional, so that a reference without a rule can be offered by `name` alone.
- D-8: When the native store cannot be listed, the references of the configuration are still offered.
- D-9: Minimum tmux 3.2. No `-v` and no `--dry-run`.

### Requirements
Command
- FR-270 [Must]: When `nyckel fill --pane <pane_id>` runs, nyckel shall show the entries of BR-59 in `fzf`.
- FR-271 [Must]: When the operator has chosen an entry, nyckel shall type its secret into the target pane and into no other pane, in the order of BR-62.
- FR-272 [Must]: nyckel shall type one CR after the secret, unless `--no-enter` is given.
- FR-273 [Must]: If the operator leaves the picker or declines the confirmation, then nyckel shall exit 0 without reading a secret and without typing.

Configuration
- FR-274 [Must]: nyckel shall accept the table `[[entry]]` of BR-58.
- FR-275 [Must]: `[[entry]]` shall not bind an entry to a host or change which entry any other mode uses.

Picker
- FR-276 [Must]: The picker shall show the name and the description of each entry, and search both.
- FR-277 [Must]: The picker shall show the pane ID, the foreground command, the last non-empty line of the visible screen of the target pane, and the echo state of BR-61.
- FR-278 [Must]: nyckel shall show names, descriptions, the foreground command and the last line in the one-line display form of BR-21 g, with each TAB as a space.
- FR-279 [Must]: nyckel shall pass the texts of FR-276 and FR-277 to `fzf` on standard input only.
- FR-280 [Must]: nyckel shall start `fzf` without any variable whose name starts with `FZF_`, because such a variable can run commands or change the output.
- FR-281 [Must]: nyckel shall identify the choice by its position in the list, never by the text shown.
- FR-291 [Should]: If the native store cannot be listed and BR-59 gives at least one reference, then nyckel shall offer the references and show the reason in the picker.

Safety
- FR-282 [Must]: If a condition of BR-60 holds, then nyckel shall type nothing (E-97, E-98).
- FR-283 [Must]: While the target pane is in a state for which BR-61 asks for a confirmation, nyckel shall type only after the operator has answered `y` or `Y` to a question on the terminal.
- FR-284 [Must]: While the foreground command is a relay, nyckel shall show the state that BR-61 gives for a relay, and shall never call the pane safe or hidden.
- FR-285 [Must]: nyckel shall read only the secret of the chosen entry, through the existing `Backend` trait or the `op` read of BR-46.
- FR-286 [Must]: nyckel shall put no secret into arguments, environment, tmux buffers, the tmux message log, regular files, its own output or the input of `fzf`.
- FR-287 [Must]: `fill` shall apply the hardening of FR-180 and FR-181 and install the signal handlers of BR-20 before its first store access.
- FR-288 [Must]: `fill` shall zero every buffer that held a secret, with the exception of the A-18 transient copy of a native entry, as FR-47 and FR-70 say.
- FR-289 [Must]: When `fill` ends by itself or by a handled signal, nyckel shall leave no FIFO, directory, pipe on the target pane or child process behind.

Documentation
- FR-290 [Must]: The usage text and the pages of "Documentation" shall describe `fill`.

### Business rules
BR-57: arguments. `fill` takes `--pane <pane_id>` once and `--no-enter` at most once, in any order. `<pane_id>` is `%` and 1 to 10 digits. `fill` is a command word (FR-121, BR-26 a) like `migrate`, not a reserved word of BR-12: with `NYCKEL_ENTRY` set, `nyckel fill` alone is a prompt. A host named `fill` is reached with `nyckel --ssh fill` or `nyckel <user>@fill`; `ssh fill` through the shell setup works unchanged, because it uses `--ssh`.

BR-58: `[[entry]]`, at most 1000 tables. `name` is required: an entry name (BR-42). `description` is optional: a string of 1 to 255 bytes; control characters are allowed and shown per FR-278. An unknown key, a wrong type, a missing or invalid `name`, an empty or longer `description`, or a second table with the same `name` is exit 10 with file, line and reason (BR-28 g). No message quotes a value.

BR-59: offered entries. First the names from `Backend::list` that are valid native names, then every `op://` reference in `entry` of `[[host]]` and `name` of `[[entry]]` (changed in 3.6: the key `default` was removed). Each group is in ascending byte order, each name once. A native `[[entry]]` that the store does not have is not offered.

BR-60: conditions of the target pane, all taken from one tmux call, before the picker opens and again directly before typing. Any value other than the one named refuses, also an empty one.

| Format | Required | Reason in the message |
|---|---|---|
| `pane_id` | equal to `--pane` (tmux exits 0 for a missing pane) | `pane is gone` |
| `pane_dead` | `0` | `the program in the pane has ended` |
| `pane_in_mode` | `0` | `pane is in copy mode or another tmux mode` |
| `pane_synchronized` | `0` | `synchronize-panes is on` |
| `pane_input_off` | `0` | `input to the pane is disabled` |
| `pane_pipe` | `0` | `pane already has a pipe (pipe-pane)` |
| `pane_pid`, `pane_current_command` (second time only) | as the first time | `the program in the pane has changed` |

BR-61: echo state. Relays: `ssh`, `mosh-client`, `telnet`, `picocom`, `minicom`, `tio`, `cu`. `screen` is not one, because it can also run local programs.

| Foreground command | `#{pane_tty}` | State shown | Confirmation |
|---|---|---|---|
| relay | `ICANON` on, `ECHO` on | `NOT hidden` | yes |
| relay | any other combination | `cannot be checked over <command>` | no |
| any other | `ICANON` on, `ECHO` off | `hidden` | no |
| any other | any other combination | `NOT hidden` | yes |
| relay or any other | cannot be opened or read | `unknown` | yes |

BR-62: order. Arguments; tmux and `fzf` present and tmux version; configuration; BR-60; hardening and handlers; list; picker; echo state, and confirmation where BR-61 asks for one; read the secret; check its bytes; BR-60 again and echo state again; type. If the second echo state, of a relay too, needs a confirmation that was not given, nyckel types nothing (E-98).

BR-63: typing. The FIFO has mode 0600 in a new directory of mode 0700 under `$XDG_RUNTIME_DIR`, else `$TMPDIR`, else `/tmp`. Any valid path works, including one with spaces, quotes, `$`, `#` or `%`. All bytes go through one opening of the FIFO. Typing has succeeded when all bytes are written and `pane_pipe` is `0` again. The pipe is opened only if the pane has none, tested and opened in one tmux command, so that of two `fill` runs on one pane at most one types at a time; the other ends with E-97 and leaves the pipe alone. The same command notes the run in the pane option `@nyckel_fill`, and `fill` closes a pipe only while that option still names its own run; the option stays on the pane.

BR-64: a typeable secret has 1 to 1023 bytes, none of them 0x00 to 0x1F or 0x7F. Bytes from 0x80 are typed unchanged.

BR-65: exit status (added to BR-09): 0 typed, or ended by the operator (FR-273); 1 other failure; 2 usage; 3 nothing to offer, or the entry has vanished; 4 store locked or access denied; 5 store or `op` unavailable, or `op read` failed; 8 secret not typeable; 10 configuration; 12 BR-60 or E-98; 129, 130, 131 or 143 for a handled signal.

BR-66: the signal-protected state of `fill` (added to BR-22) lasts from the handler setup until nyckel has cleaned up (FR-289).

### Inputs and outputs

| Name | Type | Constraints |
|---|---|---|
| `--pane`, `--no-enter` | arguments | BR-57 |
| `TMUX` | environment | Required, not empty; names the server for every tmux call |
| `PATH` | environment | `tmux`, `fzf` and `op` are searched in its absolute elements only, as in BR-45 a |
| `[[entry]]` | configuration | BR-58 |
| Typed bytes | input of the target pane | The secret, then CR unless `--no-enter` |
| stdout, stderr | text | stdout is empty; an error is one `nyckel: ` line on stderr (usage errors as in BR-38) |

### Error cases

| ID | Condition | Behaviour (nothing is typed unless stated) |
|---|---|---|
| E-93 | Arguments violate BR-57, for example a literal `#{pane_id}`; or `-v` or `--dry-run` before `fill` | Exit 2; no tmux call, no backend access. For a bad pane ID: `--pane needs a tmux pane ID such as %3` |
| E-94 | `TMUX` is missing or empty; `tmux` or `fzf` is not found; `fzf` ends with a status other than 0, 1 or 130 | Exit 1; the message names what is missing or failed |
| E-95 | `#{version}` of the server is older than 3.2, or not `<major>.<minor>` with an optional letter and an optional `next-` before it | Exit 1, `fill needs tmux 3.2 or later` |
| E-96 | A tmux call fails or takes longer than 5 s. From the start of the second check of BR-60 until typing starts, the 2 s of NFR-28 apply instead (E-104) | Exit 1; the call is ended |
| E-97 | A condition of BR-60 holds | Exit 12 with the pane ID and the reason; the first time, no picker and no backend access |
| E-98 | At the second check the echo state, of a relay too, is one that needs a confirmation, and none was given | Exit 12, `the pane now shows what is typed` |
| E-99 | Nothing to offer | Exit 3, `no entries to choose from` |
| E-100 | The store is locked, denied or unavailable: when listing without any reference (FR-291), or when reading | Exit 4 or 5 with the backend text |
| E-101 | The chosen entry vanished before the read | Exit 3, `entry '<entry>' not found` |
| E-102 | `op` is missing, or `op read` fails, times out or is too long (E-75 to E-78) | Exit 5 with the reason of that case |
| E-103 | The secret violates BR-64 | Exit 8, `the secret is empty, too long or has a control character`; no property beyond that |
| E-104 | Typing has not started 2 s after the second check of BR-60 began (NFR-28), for example because a tmux call is slow or no reader opens the FIFO; or directory, FIFO or pipe cannot be made | Exit 1, `nothing was typed`; a running tmux call is ended |
| E-105 | A write fails, or the pane is gone before typing has ended (reason `the pane has closed`, reported at once), or `pane_pipe` is not `0` 2 s after the last byte | Exit 1, `the password may be incomplete in the pane` |
| E-106 | Hardening or handler setup fails | Exit 1 before any store access, with the texts of E-43 |
| E-107 | Handled signal, for example SIGHUP when the popup is closed | Cleanup (FR-288, FR-289), terminal echo restored, exit 128 + signal number |

### Acceptance criteria
One criterion is one test. Unless stated: a real tmux on a private server (own socket in the sandbox, `-f /dev/null`), the fake backend, a fake `fzf` that records arguments, environment and stdin and returns a set line, and a program in the target pane that records its input. A tmux shim in `PATH` injects faults. "Nothing is typed" means that the record is empty. No test may use the tmux server of the user.

Typing (`tests/fill.rs`)
- SC-278 `fill_types_the_chosen_secret_and_enter` (FR-270 to FR-272): Given `read -s` in the target pane, When `b` of `a`, `b`, `c` is chosen, Then the pane gets exactly the secret of `b` and one CR, a second pane gets nothing, the read count is 1 for `b` and 0 for the others, stdout is empty, exit 0.
- SC-279 `no_enter_types_only_the_secret`: Then no CR follows.
- SC-280 `leaving_the_picker_types_nothing` (FR-273): Rows: `fzf` exits 130, and 1. Then read count 0, nothing is typed, exit 0.
- SC-281 `fill_types_long_and_non_ascii_secrets_unchanged` (BR-64): Rows: 1 byte, 1023 bytes, UTF-8, the characters `'"$#{pane_id}%H\;~` and space. For 1023 bytes the program in the pane uses raw mode, because the line limit of a terminal can be 1024 bytes, and the confirmation is given.
- SC-282 `a_secret_that_cannot_be_typed_is_refused` (E-103): Rows: 0 bytes, 1024 bytes, and one with each of 0x00, 0x03, 0x09, 0x0A, 0x0D, 0x1B, 0x7F. Exit 8, nothing is typed.
- SC-283 `a_temporary_path_with_special_characters_works` (BR-63): Given `TMPDIR` with a space, `'`, `"`, `$HOME`, `#{pane_id}` and `%H` in its name, Then SC-278 holds.
- SC-284 `fill_types_a_1password_secret` (FR-285): Given fake-op and a chosen reference, Then the pane gets its secret after one `op read`.

Refusals (`tests/fill_refusals.rs`)
- SC-285 `a_pane_that_cannot_take_the_secret_is_refused_before_the_picker` (BR-60, E-97): Rows: missing pane, dead pane, copy mode, clock mode, synchronize-panes, `select-pane -d`, an existing pipe. Then exit 12 with the reason, `fzf` is not started, operation count 0, and an existing pipe still runs.
- SC-286 `the_pane_is_checked_again_before_typing`: Given each row of SC-285 comes into effect while the picker is open, Then exit 12 and nothing is typed in any pane.
- SC-287 `a_changed_program_is_refused`: Rows: another foreground command, and a respawned pane, while the picker is open. Exit 12, nothing is typed.
- SC-288 `an_echo_state_that_changes_after_the_choice_is_refused` (E-98): Rows: a local program that is "hidden" at the choice, and the relay `ssh` in raw mode at the choice; both have `ICANON` and `ECHO` on after a read that blocks. Then exit 12, nothing is typed.
- SC-289 `a_pane_that_shows_input_needs_a_confirmation` (FR-283): Given `cat`, and in turn an interactive bash prompt, When the answer is `y`, Then the secret is typed; When it is `n`, empty or end of input, Then read count 0, nothing is typed, exit 0.
- SC-290 `an_unreadable_terminal_needs_a_confirmation` (BR-61): unit test: for a local program and for a relay, state `unknown`, confirmation yes.
- SC-291 `a_password_prompt_needs_no_confirmation`: Given `read -s`, Then no question appears and the picker shows `hidden`.
- SC-292 `a_relay_is_reported_as_not_checkable` (FR-283, FR-284, BR-61): For each relay name, Given a program of that name: with `ICANON` off and `ECHO` off, `ICANON` off and `ECHO` on, or `ICANON` on and `ECHO` off, Then the picker shows `cannot be checked over <command>` and not `hidden`, no question appears, and the secret is typed. With both on, Then the picker shows `NOT hidden`, a question appears, and the secret is typed only after `y`. Given a program named `screen` in raw mode, Then the picker shows `NOT hidden` and a question appears.

Picker (`tests/fill_picker.rs`)
- SC-293 `the_picker_lists_native_entries_and_every_reference` (BR-59): Given store entries, an invalid stored name, and references in `[[host]]` and `[[entry]]`, one of them twice, Then the list is exactly the one of BR-59 with the descriptions.
- SC-294 `the_picker_shows_the_pane_context` (FR-277): Given `boot ok`, `router login:` and empty lines on the screen, Then the picker input names the pane ID, the foreground command and `router login:`.
- SC-295 `shown_text_has_no_control_characters` (FR-278): Given ESC, TAB, LF, C1 and bidi characters in a description, and ESC in the last line, Then the picker input has one line for each entry and none of these characters.
- SC-296 `fzf_gets_texts_on_stdin_only` (FR-279, FR-280): Given `FZF_DEFAULT_OPTS`, `FZF_DEFAULT_OPTS_FILE`, `FZF_DEFAULT_COMMAND` and `FZF_API_KEY`, Then `fzf` sees no `FZF_*` variable, and its arguments hold no name, description or pane text.
- SC-297 `equal_looking_lines_select_the_right_entry` (FR-281): Given two references that differ only in characters shown as `?`, When the second is chosen, Then the secret of the second is typed.
- SC-298 `the_real_fzf_searches_name_and_description`: Given the real `fzf` on a pseudo-terminal, When a word that is only in one description, and in turn only in one name, is typed with Enter, Then that entry is chosen.
- SC-299 `references_are_offered_when_the_store_cannot_be_listed` (FR-291, E-100): Rows: locked, denied, unavailable. With a reference, Then it is offered and the reason is shown. Without one, exit 4, 4 and 5.
- SC-300 `nothing_to_offer_is_an_error` (E-99): exit 3, `fzf` is not started.

Command line and configuration
- SC-301 `fill_usage_errors_touch_nothing` (E-93, `tests/fill_args.rs`): Rows: `fill`, `fill --pane`, `--pane 3`, `--pane %`, `--pane #{pane_id}`, `--pane %1;x`, `--pane` twice, `--no-enter` twice, a further argument, `-v fill --pane %1`, `--dry-run fill --pane %1`. Exit 2, no tmux call, operation count 0.
- SC-302 `a_host_named_fill_is_reached_with_ssh_or_a_user` (BR-57, `tests/fill_args.rs`): When `nyckel --ssh fill` and `nyckel admin@fill` run, Then `ssh` gets that destination.
- SC-303 `fill_under_an_entry_variable_is_a_prompt` (BR-12, `tests/fill_args.rs`): Given `NYCKEL_ENTRY=router`, When `nyckel fill` runs, Then it is delegated as an other prompt; When `nyckel fill --pane %1` runs, Then `fill` runs.
- SC-304 `help_names_the_fill_form`: stdout of `--help` holds `nyckel fill --pane <pane_id> [--no-enter]`.
- SC-305 `missing_programs_and_tmux_are_reported` (E-94, `tests/fill_args.rs`): Rows: no `TMUX`, empty `TMUX`, no `tmux`, no `fzf`, `fzf` only in a relative `PATH` element, `fzf` exits 2. Exit 1, nothing is typed.
- SC-306 `tmux_versions_before_3_2_are_refused` (E-95): unit test: `3.1c`, `2.9`, `master` and empty are refused; `3.2`, `3.2a`, `3.10`, `next-3.4` are accepted.
- SC-307 `entry_tables_are_checked` (BR-58, `src/config/tests.rs`): each violation gives the line and a reason without the value; 255 bytes, no `description`, and a control character are accepted.
- SC-308 `entry_tables_do_not_affect_other_modes` (FR-275, `tests/config_file.rs`): Given only `[[entry]]` tables, When `nyckel myhost` runs, Then it passes through; When `nyckel --pass <that name> -- scp` runs, Then exit 9.

Failures and secrecy (`tests/fill_failures.rs` unless named)
- SC-309 `a_failed_read_types_nothing` (E-100 to E-102): Rows: entry vanished 3, denied 4, locked 4, unavailable 5, no `op` 5, `op read` fails 5.
- SC-310 `a_pipe_without_a_reader_ends_in_time` (E-104): Given a shim that drops `pipe-pane`, Then exit 1 within 4 s after the choice, and FR-289 holds.
- SC-311 `an_interrupted_write_is_reported_as_incomplete` (E-105): Given a reader that closes after 1 byte, Then exit 1 with the text of E-105, and FR-289 holds.
- SC-322 `a_pipe_opened_by_another_is_left_alone` (E-97, BR-63): Given a shim that opens a pipe on the pane just before nyckel opens its own, Then exit 12 with `pane already has a pipe (pipe-pane)`, nothing is typed, and that pipe is still open.
- SC-323 `a_pane_that_closes_while_typing_is_reported_at_once` (E-105): Given a shim that closes the pane before nyckel asks whether the typing has ended, Then exit 1 with `the pane has closed; the password may be incomplete in the pane` within 2 s.
- SC-324 `a_late_answer_does_not_close_the_pipe_of_another` (E-104, BR-63): Given a shim that opens a pipe on the pane and then never answers the opening, Then exit 1 with the text of E-104 and that pipe is still open.
- SC-321 `a_slow_second_check_types_nothing` (NFR-28, E-104): Given a shim that delays the second call of BR-60 by 3 s, Then exit 1 with the text of E-104, nothing is typed, and FR-289 holds.
- SC-312 `a_tmux_call_that_hangs_is_ended` (E-96): Given a shim whose first call of BR-60 hangs, Then exit 1 within 7 s, no child left.
- SC-313 `a_signal_during_fill_leaves_nothing_behind` (E-107): For SIGINT, SIGTERM and SIGHUP, in the picker, at the confirmation, in a read that blocks, and while waiting for the reader: the exit status is that of BR-65, nothing is typed, echo is on again, and FR-289 holds.
- SC-314 `a_signal_while_typing_zeroes_the_secret` (FR-288): unit test in a child process, as SC-275.
- SC-315 `failed_hardening_or_handler_setup_ends_fill_before_any_store_access` (E-106): unit test with injected steps, as SC-265.
- SC-316 `the_secret_appears_only_in_the_pane` (FR-286, `tests/canary_sweep.rs`): Given a completed fill, one that ended with E-105 and one that waits for its reader, Then the secret is not in `list-buffers`, `show-messages`, the arguments or environment of any process of the run, the record of `fzf`, stdout, stderr or any regular file. Positive control: the target pane received it in the first run.
- SC-317 `the_documented_binding_fills_the_pane_it_was_pressed_in` (`tests/fill_binding.rs`): Given a client attached on a pseudo-terminal, two panes, and the binding text taken from `docs/usage.md`, When the key is pressed in the second pane, Then nyckel gets the ID of that pane, the secret arrives there, and the popup closes. When nyckel ends with exit 12, Then the popup stays and shows the message.

CI, manual and inspection
- SC-318 CI (inspection): the tests that need tmux are skipped when tmux is missing or older than 3.2, except when `NYCKEL_REQUIRE_TMUX` is set. It is set in the Linux and macOS test jobs and in a job whose tmux reports 3.2 or 3.2a; that job prints and checks the version.
- SC-319 Manual (recorded in the pull request): on macOS and Linux with the real store, a local `sudo`, a `sudo` over SSH and a login on a serial console succeed with the documented binding. Record the tmux and `fzf` versions, the state shown for each, and the keychain and 1Password dialogs.
- SC-320 Documentation (inspection, FR-290): every point below is present. `tests/docs.rs` parses the `[[entry]]` example.

Verification: test for FR-270 to FR-289 and FR-291 (SC-278 to SC-317, SC-322 to SC-324), test for NFR-28 (SC-310, SC-321), inspection for FR-290 (SC-304 is a test) and NFR-29, demonstration for the real programs (SC-319).

### Documentation
1. `README.md`: one sentence and a link.
2. `docs/usage.md`: the binding, tmux 3.2 or later, `fzf`, `--no-enter`, and the confirmation. `screen` as a serial console asks for the confirmation once in each `fill`, because nyckel cannot tell it from a local GNU screen; `picocom`, `tio`, `minicom` and `cu` do not ask while connected. Proposed text: `bind-key F run-shell -C "display-popup -EE 'nyckel fill --pane #{pane_id}'"`. A direct `bind-key F display-popup ...` does not expand `#{pane_id}`. If the tmux server does not find `nyckel`, write its full path.
3. `docs/command-line.md`: the form, exit status 12, the wider meaning of 1, 3, 5 and 8, `TMUX`, and `fill` in the list of names that need `--ssh`.
4. `docs/configuration.md`: `[[entry]]`, with the note that it binds nothing and that descriptions are not secret. nyckel 0.4.0 and older refuse a file with this table.
5. `docs/security-model.md`:
   - `fill` is the second exception to "nyckel reads it only when `ssh` asks". It has no host binding: the operator alone decides that the pane shows the right prompt of the right machine. A remote machine can imitate a prompt.
   - A secret sent at the wrong moment can be echoed, stay in the scrollback, or run as a command and enter the shell history.
   - The echo check covers local programs only. For SSH, serial lines and the other relays nyckel sees only the terminal on this side: it asks when that one shows input, but it cannot check the far end. Between the last check and the typing a program can still change.
   - The secret passes through `/bin/cat` and the tmux server, whose memory nyckel cannot clear. Other programs of the same user stay out of scope.
6. `docs/security-inspection.md`: the code path of `fill`, from the read to the FIFO.

### Constraints / NFRs
- NFR-28 [Must]: Typing starts at most 2 s after the second check of BR-60 began; otherwise nyckel types nothing (E-104). In this time the limit of 2 s takes precedence over the 5 s of E-96.
- NFR-29 [Must]: No new crate. `fzf` is needed by `fill` and by pick runs (changed in 3.6, `pick-unmatched.md`); `tmux` by `fill` only.
- The `Backend` trait and `Secret` are reused. Askpass and its one-attempt rules (FR-23, BR-05, BR-13, BR-24) do not change.
- Verified on tmux 3.8 (macOS): `pipe-pane -I` types into exactly the target pane, also with synchronize-panes, in copy mode and with input disabled, and logs only its command; it replaces an existing pipe. tmux expands `#` formats and `%` time sequences in that command, so a path with an unescaped `#` or `%` fails (BR-63). `display-popup -EE`, started by `run-shell -C`, keeps the popup open when the command fails.
- The commits use `feat:` without `!` or a `BREAKING CHANGE:` footer (`docs/contributing.md`).

### Contract changes
- `nyckel fill ...` no longer connects to a host named `fill` (FR-121, BR-26 a, BR-38).
- `[[entry]]` is a valid table (BR-28 f). BR-09, BR-22, FR-42, FR-47, FR-70, FR-180 and FR-181 get the additions of BR-65, BR-66 and FR-287, FR-288.
- `REQS.md` gets a line for revision 3.5.

### Out of scope
- [Won't, 3.5] Watching for prompts, filling without a choice, or suggesting an entry from the pane text - the request is strictly manual.
- [Won't, 3.5] A host binding for `fill` - nyckel cannot know the machine behind a pane.
- [Won't, 3.5] User names, one-time codes, or several fields in one run - only the password is stored.
- [Won't, 3.5] Other multiplexers (GNU screen, zellij), terminals without tmux, and pickers other than `fzf`.
- [Won't, 3.5] Installing the binding, or listing 1Password items that the configuration does not name.
- Protection against malicious programs of the same user - as in the existing threat model.

### Risks and assumptions
- A-1: tmux 3.2 behaves as 3.8 does for `pipe-pane -I`, `if-shell -F`, pane options, `run-shell -C`, `display-popup -EE` and the formats of BR-60. Not verified; SC-318 decides. If it does not, the minimum rises to the oldest version that passes.
- A-2 (verified on tmux 3.8): `display-popup -EE` through `run-shell -C` keeps the popup open on failure. SC-317 keeps checking it.
- A-3: `sudo` that shows asterisks (`pwfeedback`) may leave canonical mode, so it can ask for a confirmation. This is accepted and documented.
- A-4: 1Password can ask for an authorisation in each new popup, because it ties one to a terminal session. SC-319 records it.
- A-5: A second program with the same name in the same pane, for example a new `ssh`, is not noticed between the two checks. Accepted; documented as the remaining race.
- A-6: A password that starts with `~` after Enter can be taken as an escape by `ssh` or `cu`, as when typed by hand. Accepted.

### Open questions
None. The owner kept D-1 to D-9 at Gate A on 2026-12-29.
