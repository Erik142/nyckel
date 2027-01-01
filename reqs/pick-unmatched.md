## Feature: Pick an entry for a host without a rule, and remove `default`
status:            approved
priority:          must
version:           3.7

Revision 3.6 of `REQS.md`. BR, FR, E, SC, A and C terms not defined here are those of `REQS.md` and `reqs/fill.md`. "Pick run" is a mapping-mode run that meets BR-69. R is the `ssh` process that asks. "Picker" is the `fzf` list of `nyckel fill`. "Destination" is the user and the hostname that `ssh -G` prints. "Normal prompt" is the terminal branch of delegation, whatever `SSH_ASKPASS` says: nyckel shows the prompt of `ssh` on `/dev/tty` in display form, reads one line and gives it to `ssh` (FR-27, FR-28, FR-53, FR-68, FR-73; E-22, E-23, E-46).

### Problem
For a host without a rule the operator has two options today: type the password, or set `default`, which sends one fixed password to every unmatched server that asks, without a host check. With the shell setup this includes hosts from git submodule URLs. The operator usually has the right entry in the store and can see which host asks, so nyckel can let the operator choose at the prompt. `default` then has no use that a last rule with `match = "*"` does not cover with a host check.

### Actors

| Actor | Human/System | Description |
|---|---|---|
| Operator | Human | Runs `ssh`, `scp`, `sftp`, `rsync` or `git` through nyckel; chooses the entry |
| `ssh` (R) | System | Asks for a password through askpass; can be the process for the target or for a jump host |
| SSH server | System, not trusted | Chooses the prompt text |
| `fzf` | System | Shows the picker |
| Native backend, `op` | System | List and read entries |

### Decisions
Given by the owner: opt-in with today's behaviour as the default value; `default` is removed; Esc leads to the normal prompt; one answer per `ssh` process; pickers on one terminal are serialised; nyckel never writes the config file; in a pick run the `ssh` for a jump host gets its own picker (Q1, 2026-12-31). Proposed here, for Gate A:
- D-1: The key is `unmatched`, with the values `"ssh"` and `"pick"`.
- D-2: "No usable terminal" is decided before `ssh` starts, and the run then passes through. So cron and IDE runs get exactly today's `ssh`, with an unchanged environment. A set `SSH_ASKPASS_REQUIRE=force` or `prefer` counts as "no usable terminal", because then a program such as an IDE wants the questions in its own dialog, also when a terminal exists.
- D-3: A pick run adds no `-o NumberOfPasswordPrompts=1`. After Esc the operator keeps the three tries that `ssh` gives today. A second prompt after a choice is stopped by the release record, as in generic mode.
- D-4: In a pick run, every prompt without a hint that gets no stored secret gets the normal prompt, also when `SSH_ASKPASS` is set. This includes password prompts. Plain `ssh` does the same when it has a terminal; the delegation of FR-25 would move the host key questions of all unmatched hosts into a graphical dialog.
- D-5: Before a choice, a failure leads to the normal prompt with one line that says why (for example `fzf` is missing). Two failures abort instead, as in the other modes: the release record cannot be looked up (E-118), and hardening or handler setup fails (E-115). After a choice, every failure aborts the connection, as for a rule.
- D-6: In a pick run, askpass reads the config file. The descriptions of up to 1000 `[[entry]]` tables do not belong in the environment.
- D-7: Ctrl-C in the picker acts like Esc, because `fzf` reports both with status 130. A second Ctrl-C, at the normal prompt, ends the connection.
- D-8: The first line of the picker is `(type the password yourself)`, and it is preselected. A stray Enter then never sends a password; choosing an entry takes at least one more key. A second stray Enter answers the normal prompt with an empty line, as it would with plain `ssh`.
- D-9: The wait for the terminal ends after 60 s, half of the 120 s that OpenSSH servers give a login by default. A stopped background run can otherwise block all other pick runs for good.

### Functional requirements
Removal of `default`
- FR-292 [Must]: If the config file has the top-level key `default`, then nyckel shall exit 10 with the message of BR-67.
- FR-293 [Must]: In mapping mode, nyckel shall select an entry only through a matching rule.

Option and wrapper
- FR-294 [Must]: nyckel shall accept the top-level key `unmatched` of BR-68.
- FR-295 [Must]: While `unmatched` is `"ssh"` or absent, nyckel shall pass through for a destination that no rule matches (BR-40).
- FR-296 [Must]: When a run is a pick run, nyckel shall replace itself with `ssh`, with the ssh arguments unchanged and the environment of BR-70.
- FR-297 [Must]: In the wrapper part of a pick run, nyckel shall not access the backend and shall not look for `fzf` or `op`.
- FR-298 [Must]: `explain`, `--dry-run` and `-v` shall report a pick run as BR-74 says.

Password prompt in a pick run
- FR-299 [Must]: When a password prompt meets BR-71, nyckel shall show the picker on `/dev/tty` in the order of BR-72.
- FR-300 [Must]: The picker shall show the hostname and the user of the destination of R on separate lines, `host: <hostname>` and `user: <user>`, each in full on as many lines as the width of the terminal needs.
- FR-301 [Must]: The picker shall not show any part of the prompt text.
- FR-302 [Must]: The picker shall offer the entries of BR-59, shown and chosen as FR-276, FR-278 to FR-281 and FR-291 say.
- FR-303 [Must]: nyckel shall draw the picker on `/dev/tty` also when its stderr is not a terminal.
- FR-304 [Must]: nyckel shall discard terminal input that was typed before the picker opened. If such input is pending, it shall go on discarding until no key has arrived for 500 ms, and only then open the picker. With nothing pending it adds no delay. Every way out, a signal included, restores the terminal.
- FR-305 [Must]: When the operator has chosen an entry, nyckel shall release its secret once, by steps 4 and 5 of BR-24 and FR-21.
- FR-306 [Must]: If the operator leaves the picker or chooses its first line (FR-315), then nyckel shall show the normal prompt without a release record and without a backend read.
- FR-307 [Must]: If the picker cannot be shown (E-111), then nyckel shall write the line of BR-75 and show the normal prompt.
- FR-308 [Must]: If R has a release record, then nyckel shall perform the abort action (BR-13) without a picker.
- FR-309 [Must]: In a pick run, nyckel shall show the normal prompt for every prompt without a hint that FR-305 or an abort does not end, and delegate a prompt with `SSH_ASKPASS_PROMPT` set as FR-25 to FR-29 say.
- FR-310 [Must]: While a pick run uses a terminal for a picker or a prompt, every other pick run on that terminal shall wait before it uses it, for at most 60 s (BR-73).
- FR-311 [Must]: If R ends while nyckel waits for the lock or shows the picker, then nyckel shall end the picker and exit 1 within 1 s, without a backend read.
- FR-312 [Must]: If a handled signal (BR-20) arrives while nyckel waits for the lock for a picker or shows the picker, then nyckel shall end `fzf`, restore the terminal, send SIGTERM to R and exit with 128 + signal number (BR-80).
- FR-313 [Could]: After a release in a pick run to the `ssh` that is the wrapper's own process, nyckel shall write the rule of BR-76 to `/dev/tty`. An `ssh` below it, as for a jump host, gets no rule. The rule is not written while another pick run uses the terminal (FR-310), and nyckel does not wait for that.
- FR-315 [Must]: The picker shall have `(type the password yourself)` as its first line, preselected when the picker opens.
- FR-316 [Must]: The picker shall show the hostname and the user in the form of BR-78.
- FR-317 [Must]: If the terminal is too small for the lines of FR-300 (BR-79), then nyckel shall not offer the picker (E-111).
- FR-318 [Must]: If the wait of FR-310 has lasted 60 s, then nyckel shall show the normal prompt without the lock (E-119).

Documentation
- FR-314 [Must]: The user documentation shall describe both changes ("Documentation").

### Business rules
BR-67: the message is `<path>:<line>: 'default' was removed: use a last [[host]] rule with match = "*", or unmatched = "pick"`, for any value and type of the key. It quotes no value (BR-28 g). It applies in every mode that reads the config file, `fill` included, and to the old file of BR-52.

BR-68: `unmatched` is a string, `"ssh"` or `"pick"`; absent means `"ssh"`. Another type gives `'unmatched' has the wrong type`, another string `'unmatched' is not "ssh" or "pick"`, both exit 10 with file and line. Inside a `[[host]]` or `[[entry]]` table it is an `unknown key`; so is `default` there, unchanged.

BR-69: a mapping-mode run is a pick run if all of these hold. If only a. to c. hold, the run passes through (BR-40).
  a. `unmatched` is `"pick"`, and the run is not a command of a wrapper (BR-50).
  b. There is at least one ssh argument, and `ssh -G` reports a destination.
  c. No rule matches the destination.
  d. `/dev/tty` can be opened for reading and writing.
  e. `SSH_ASKPASS_REQUIRE` is neither `force` nor `prefer`, or `SSH_ASKPASS` is nyckel itself (BR-17).

With `unmatched = "pick"`, `ssh -G` runs also when the file has no rules (exception to FR-194), and its failure is exit 11.

BR-70: environment of a pick run: as FR-11, FR-12, FR-14 to FR-17, FR-67, FR-159 and FR-160 say; `NYCKEL_ENTRY` is `?`, which is not a valid entry name; `NYCKEL_BINDING` is removed.

BR-71: the picker is for a password prompt (BR-03) with `NYCKEL_ENTRY` = `?` from an R that meets BR-04 a to d and f. BR-04 e does not apply, so an `ssh` that another `ssh` started for a jump host gets its own picker. This relaxes A-05 for pick runs only: the operator sees the host and decides. The other cases:
  - A password prompt of a pick run from an R that does not meet these conditions: the normal prompt, without a line.
  - The jump host of a pick run has a rule: the normal prompt, with the line of BR-75. The rule is not used.
  - The target has a rule, the jump host has none: this is not a pick run. The jump prompt is delegated by FR-25 or FR-27, without a line, unchanged from revision 3.5.

BR-72: order for such a prompt. The first step that fails decides.
  1. Release record of R: exists -> FR-308. The lookup fails -> abort as FR-184 and FR-185 say (E-118), because a second release is worse than a lost connection.
  2. Destination of R from its own executable and arguments (BR-27 a, BR-33).
  3. Config file (BR-28); a rule matches the destination -> E-111. The value of `unmatched` is not looked at again.
  4. Hardening and signal handlers (BR-24 steps 1 and 2; E-42, E-45). As today, hardening is done first and judged when the way of the prompt is known: if steps 1 to 3 lead to the normal prompt, its failure is exit 1 without the line of BR-75 (FR-87, E-44), else an abort (FR-86), also in place of the aborts of step 1.
  5. `fzf`, searched in the absolute elements of `PATH`; list of entries.
  6. Lock (BR-73); size of the terminal (BR-79); discard typed input; picker.
  7. After the choice of an entry: size of the terminal again (BR-79); end of the lock; R is still the parent process with the same start time, else exit 1; steps 4 and 5 of BR-24; the release.

A failure in step 7 after the check of R is an abort (BR-13).

BR-73: one lock for each controlling terminal and user, kept in the record directory (BR-10). It ends when its process ends, also by SIGKILL. nyckel holds it from before the picker opens until a choice, or, when the picker was left, until the normal prompt is answered; for another prompt on the terminal, while that prompt is there. A process waits for it for at most 60 s. After that, a prompt that waited for a picker gets the line of BR-75 and the normal prompt, and every other prompt appears without a further line, both without the lock. If the lock cannot be made, no picker opens (E-111) and prompts are shown without it. A `test-backend` build can scale the 60 s, as for `op read`; the message keeps saying 60 s.

BR-74: reports.
  - `explain` and `--dry-run`: `rule: none (picker)`, `entry: chosen at the prompt`, `host check: none (chosen at the prompt)`; no `backend:` and no `entry status:` line; the `command:` line as in pass-through. If BR-69 d or e fails: the lines of pass-through.
  - `-v`, wrapper: the same three lines; if BR-69 d or e fails, before them `picker: off: no terminal` or `picker: off: SSH_ASKPASS_REQUIRE is set`. The `config:` line is `config: <path>: <n> rules, unmatched: ssh` or `... pick` in all modes (was `no default` or `default '<entry>'`).
  - `-v`, askpass, for a password prompt that meets BR-71: `prompt:`, `release record:` and `destination of <pid>:` as in BR-35 b items 1, 3 and 4; `requester <pid>: bound`; then `picker: chose '<entry>'`, `picker: left` (also for the first line) or `picker: none: <reason of BR-75>`; then item 5a and the `action:` line. After an abort in step 1 of BR-72 only `prompt:`, `release record:`, `requester <pid>: bound` and `action:` are written.

BR-75: `nyckel: no picker: <reason>; prompt delegated`, one line on stderr in display form (BR-21).

| Condition | `<reason>` |
|---|---|
| Lock cannot be made | `cannot lock the terminal: <cause>` |
| The wait for the lock has lasted 60 s | `another question on this terminal took longer than 60 s` |
| Terminal too small, or its size unknown (BR-79) | `the terminal is too small to show the destination` |
| Destination not determinable | `cannot determine the destination of ssh process <R>: <cause>` |
| Config file invalid | the text of BR-28 g |
| A rule matches the destination (for example a jump host with a rule) | `a rule matches <user>@<hostname>` |
| `fzf` missing, or it ends with a status other than 0, 1 and 130 | `fzf not found in PATH`, `fzf failed: <status>` |
| Nothing to offer; store not listable and no reference | `no entries to choose from`; the backend text |

BR-76: after the release, nyckel makes one attempt, without waiting, to take the lock of BR-73, and holds it while it writes; if the lock is taken, nothing is written. The text is `nyckel: if this password was right, this rule in <path> skips the picker:`, then `[[host]]`, `match = "<user>@<hostname>"` and `entry = "<entry>"` on a line each. It is written only if user and hostname consist of `A-Z a-z 0-9 . _ - + : @`, so that the rule matches exactly this destination.

BR-77: abort lines of a pick run (BR-13 a) name the chosen entry. Before a choice, and for FR-308 and E-118, the part `(entry '<entry>')` is left out.

BR-78: in the `host:` and `user:` lines every character other than U+0020 to U+007E is shown as `\u{<code point in lower-case hexadecimal>}`. So C1, bidi, zero-width and other invisible characters are visible, and so are letters that only look like ASCII. All other texts keep the display form of BR-21.

BR-79: the lines of FR-300 are split so that `fzf` cuts none of them at the width of the terminal. The terminal is big enough if all these lines, the search line, the count line and at least three lines of the list fit on it. nyckel checks this right before the picker opens. If the size after the choice no longer fits the lines that were shown, the choice is dropped (E-111).

BR-80: signals in a pick run.

| nyckel | State of BR-22 | SIGINT | SIGHUP, SIGQUIT, SIGTERM | SIGTERM to R |
|---|---|---|---|---|
| waits for the lock for a picker, shows the picker, releases | a | 130 | 128 + n (FR-72) | yes (FR-94) |
| waits for the lock for a prompt of another kind, shows any prompt on the terminal | c | 1 (FR-90) | 128 + n (FR-119) | no |

Both write the line of BR-20 c. In state a a signal reaches R from the moment the handlers are installed until nyckel ends, without a gap. When the picker was left, state a ends and state c begins. State c begins before the wait for the lock.

### Inputs and outputs

| Name | Type | Constraints |
|---|---|---|
| `unmatched` | config key, string | BR-68 |
| `SSH_ASKPASS_REQUIRE`, `SSH_ASKPASS` | environment, optional | Read by the wrapper for BR-69 e |
| `NYCKEL_ENTRY` = `?` | environment, set by nyckel | Marks a pick run for askpass |
| Choice | position in the list from `fzf` | FR-281; the first line is no entry (FR-315) |
| Size of the terminal | columns, lines | BR-79 |
| Answer | askpass stdout | The secret (BR-07) and one LF, in one write; nothing if the prompt was not answered |
| Picker, normal prompt, rule of BR-76 | `/dev/tty` | Never a secret |
| Lines of BR-13, BR-35, BR-75 | stderr | Never a secret |

### Error cases

| ID | Condition | Behaviour |
|---|---|---|
| E-108 | The config file has `default` | Exit 10, BR-67; no `ssh` for the connection, no backend access |
| E-109 | `unmatched` violates BR-68 | Exit 10 with file and line |
| E-110 | No usable terminal (BR-69 d, e) | Pass-through with unchanged arguments and environment, no message |
| E-111 | The picker cannot be shown, or its choice is dropped (BR-75) | One line, then the normal prompt; no release record, no read |
| E-112 | The operator leaves the picker, chooses its first line, or confirms with no match | The normal prompt; no line. The next password prompt of R opens the picker again |
| E-113 | R asks again after a release (wrong choice) | Abort, `password requested again by the same ssh process`; no picker |
| E-114 | After the choice: record not creatable, entry gone, store locked, `op` missing or failed, invalid secret | Abort with the reason of E-15 to E-19 or E-75 to E-78 |
| E-115 | Hardening or handler setup fails | On the way to a picker or an abort: abort with the reason of E-42 or E-45. For every other prompt: exit 1 (E-44, E-46). No picker |
| E-116 | Handled signal while waiting or picking | BR-80. For a password prompt R gets SIGTERM, else `ssh` would send an empty password (C-07) |
| E-117 | R ends while nyckel waits or the picker is open | FR-311 |
| E-118 | The release record cannot be looked up, for example because others can read the record directory | Abort, `cannot record attempt: <cause>` (E-67); no `ssh -G`, no picker |
| E-119 | The lock is not free within 60 s | BR-73: the normal prompt; if a picker was due, after the line of BR-75 |

### Acceptance criteria
One criterion is one test. Unless stated: `unmatched = "pick"`, one rule for `admin@other`, a pseudo-terminal as controlling terminal, fake-ssh, the fake backend with `router` and `other`, and the fake `fzf` of `reqs/fill.md`. `SSH_ASKPASS` names another program, which must not be started unless a criterion says so. "The prompt" is `admin@h's password: `. "No read" means read count 0 and no release record.

Removal and option (`tests/config_file.rs`)
- SC-325 `a_default_key_is_refused_with_a_way_out` (FR-292, E-108): Given line 1 is `default = "router"`, and in turn `default = 5` and `default = "op://bad"`, When `nyckel admin@h`, `nyckel explain admin@h`, `nyckel --pass router -- ssh-runner` and `nyckel fill --pane %1` run, Then each exits 10 with the text of BR-67 and line 1, stderr does not hold the value, and no target starts. When `nyckel --pass router admin@h` runs, Then it connects (FR-132).
- SC-326 `a_default_in_the_old_config_file_is_refused` (BR-52): Given only the `ssh-pass` file, with `default`, When `nyckel admin@h` runs, Then exit 10 names that file.
- SC-327 `a_last_catch_all_rule_replaces_the_default` (FR-293): Given the rules `admin@other` -> `other` and `*` -> `router`, When `nyckel admin@h` runs, Then `router` is released after a host check; When `nyckel admin@other` runs, Then `other` is.
- SC-328 `unmatched_accepts_two_values` (FR-294, E-109): Rows: `"ssh"` and `"pick"` are accepted; `"Pick"`, `""`, `true`, and the key below a `[[host]]` give exit 10 with the line and the reason of BR-68.

Wrapper (`tests/pick_wrapper.rs`)
- SC-329 `without_the_option_an_unmatched_host_passes_through` (FR-295): Rows: no key, `"ssh"`. Given a password prompt, Then `ssh` has the arguments and the environment of the caller, and `fzf` is not started.
- SC-330 `a_pick_run_changes_only_the_environment` (FR-296, FR-297): Given inherited `NYCKEL_BINDING` and no `fzf` in `PATH`, When `nyckel -p 22 admin@h uptime` runs, Then fake-ssh gets exactly these arguments and the variables of BR-70, and the backend operation count is 0 until a prompt.
- SC-331 `pick_without_rules_resolves_the_destination` (BR-69): Given only `unmatched = "pick"`, Then `ssh -G` runs once before `ssh`; When `ssh -G` fails, Then exit 11.
- SC-332 `without_a_usable_terminal_the_run_passes_through` (E-110): Rows: no controlling terminal; `SSH_ASKPASS_REQUIRE=force` and `prefer`, each with another askpass program; no ssh arguments; `-V`. Then arguments and environment are unchanged and stderr has no nyckel line.
- SC-333 `a_matched_host_is_not_changed_by_the_option`: When `nyckel admin@other` runs, Then arguments, environment and answer are the same as with `unmatched = "ssh"`.
- SC-334 `generic_and_pass_mode_ignore_the_option`: When `nyckel --pass other -- ssh-runner admin@h`, the same with `nyckel --ssh admin@h` as the command, and `nyckel --pass other admin@h` run, Then `fzf` is never started and the results are those with `unmatched = "ssh"`.
- SC-335 `reports_name_the_picker` (FR-298): Rows: `explain`, `--dry-run`, `-v`, with and without a terminal. Then the lines are those of BR-74 and no backend access happens.

Password prompt (`tests/pick_prompt.rs`)
- SC-336 `the_chosen_entry_answers_the_prompt` (FR-299, FR-302, FR-305): When `router` is chosen, Then `ssh` reads its secret and one LF, the read count is 1 for `router` and 0 for `other`, and R has a release record. Rows: native entry; reference with fake-op.
- SC-337 `the_picker_shows_the_destination_and_not_the_prompt` (FR-300, FR-301): Given the server prompt `(root@core) Password: ` and `ssh -G` giving user `git@core` and hostname `evil.example`, Then the picker input holds `host: evil.example` and `user: git@core`, and nothing from the prompt.
- SC-338 `a_long_hostname_is_shown_in_full` (FR-300): Given the real `fzf`, 40 columns and a hostname of 200 characters, Then every character of it is on the screen, together with the first line of the list.
- SC-339 `the_picker_is_drawn_on_the_terminal_when_stderr_is_a_file` (FR-303): Given the real `fzf` and stderr in a file, Then the list is on the terminal, the file has no escape sequence, and a choice works.
- SC-340 `input_typed_before_the_picker_is_discarded` (FR-304): Given `other` and Enter typed before the prompt, with the real `fzf`, Then the picker opens with an empty query and nothing is chosen.
- SC-341 `leaving_the_picker_leads_to_the_normal_prompt` (FR-306, E-112): Rows: `fzf` exits 130, and 1. When `one-off` is typed, Then `ssh` reads `one-off`, and there is no read. When the same R asks again, Then the picker opens again.
- SC-342 `a_wrong_choice_aborts_at_the_second_prompt` (FR-308, E-113): Given a release, When R asks again, Then R gets SIGTERM and no answer, `fzf` was started once, and stderr has the line of BR-77.
- SC-343 `a_failure_after_the_choice_aborts` (E-114): Rows: entry gone, locked, unavailable, no `op`, `op read` fails, record directory read-only since the choice. Then R gets SIGTERM and stdout is empty.
- SC-344 `without_a_picker_the_prompt_is_delegated_with_a_reason` (FR-307, E-111): one row for each reason of BR-75 except the size and the 60 s (SC-367, SC-370). Then stderr has exactly that line, the normal prompt works, and there is no read.
- SC-345 `other_prompts_never_open_the_picker` (FR-309): Rows: host key question, key passphrase, `Verification code: `, new password -> the normal prompt; hints `confirm` and `none` -> the program of `SSH_ASKPASS`. `fzf` is not started.
- SC-346 `a_jump_host_gets_its_own_picker` (BR-71): Given fake-ssh for `h` starts a fake-ssh for `jump`, When `router` is chosen for `jump` and `other` for `h`, Then the pickers show `host: jump` and `host: h`, and each process gets its own secret once.
- SC-347 `a_jump_host_with_a_rule_or_behind_a_matched_target_is_delegated` (BR-71, BR-75): Rows: the jump host is `admin@other` and the target `admin@h`, with the line of BR-75 on stderr; the jump host is `admin@h` and the target `admin@other`, without a line. Then no picker opens for the jump host and there is no read for it; its prompt is the normal prompt in the first row and goes to the program of `SSH_ASKPASS` in the second.
- SC-348 `a_process_that_is_not_ssh_gets_no_picker` (BR-71): Rows: requester not named `ssh`; wrong `NYCKEL_WRAPPER_START`. Then the normal prompt appears without a line, and there is no read.
- SC-349 `failed_hardening_or_handlers_abort_before_the_picker` (E-115): unit test with injected steps, as SC-315: for an R without a release record and for one with, Then abort with the reason of E-42 or E-45, and no picker.
- SC-350 `a_signal_in_the_picker_ends_ssh_too` (FR-312, E-116): For SIGINT, SIGTERM and SIGHUP, while waiting for the lock and in the picker: Then R gets SIGTERM and no answer, `fzf` has ended, echo is on, the status is 128 + signal number, and there is no read.
- SC-351 `the_picker_ends_when_ssh_ends` (FR-311, E-117): Given R is killed while the picker is open, and in turn while nyckel waits, Then nyckel and `fzf` have ended within 1 s, and there is no read.
- SC-375 `keys_typed_while_the_picker_opens_choose_nothing` (FR-304): Given the real `fzf` in tmux, When a word and Enter are typed with pauses under 500 ms that begin before the picker opens, Then the query is empty, there is no read and no release record.
- SC-376 `no_rule_is_written_over_another_picker` (FR-310, FR-313): Given two pick runs on one terminal and a read of the first that blocks until the second picker is open, When the read ends, Then no rule is written.
- SC-377 `a_jump_host_gets_no_rule` (FR-313): Given `-J jump target` with a choice for both, Then the rule is written once, for the target.
- SC-352 `the_rule_after_a_choice_matches_the_host` (FR-313, BR-76): When the rule from the terminal is added to the config file, Then `explain` for the same arguments names it. Given the hostname `fe80::1%en0`, Then no rule is written. The config file is unchanged in both.
- SC-365 `a_stray_enter_never_releases` (FR-315, FR-306): Given the real `fzf` and one store entry, Rows: Enter once in the picker; Enter twice in quick succession; Enter twice in the first of two queued pickers, then Enter in the second. Then there is no read and no release record for any `ssh`. When Up and Enter are pressed, Then the entry is released.
- SC-366 `hidden_characters_in_the_destination_are_visible` (FR-316, BR-78): Given U+0085, U+202E, U+200B, U+3164 and the Cyrillic U+0430 in the hostname and in the user, Then the picker input shows each as `\u{...}` and holds none of them.
- SC-367 `a_destination_that_does_not_fit_opens_no_picker` (FR-317, BR-79): Rows: hostname of 200 characters on 20 columns and 10 lines; size 0 x 0; a terminal that shrinks to 5 lines while the picker is open, and then a choice. Then stderr has the line of BR-75, the normal prompt appears, and there is no read.
- SC-368 `a_failed_record_lookup_aborts` (E-118): Given a record directory with mode 0755, Then R gets SIGTERM and no answer, stderr has `cannot record attempt`, and neither `ssh -G` (by askpass) nor `fzf` runs.
- SC-369 `failed_hardening_on_the_way_to_the_normal_prompt_is_exit_1` (E-115, FR-87): unit test with injected steps: Rows: host key question; destination with a rule. Then exit 1, `/dev/tty` is not opened, and the line of BR-75 is not written.
- SC-372 `verbose_lines_of_askpass_tell_the_result` (BR-74): Given `-v`, Rows: entry chosen, picker left, first line chosen, `fzf` missing, failed lookup. Then stderr has the lines of BR-74 in this order.
- SC-373 `an_abort_names_the_entry_only_after_the_choice` (BR-77): Rows: `router` chosen and then gone from the store -> `(entry 'router')`; second prompt after a release, and failed lookup -> no `(entry`. No line has `?` as the entry.
- SC-374 `a_second_ctrl_c_ends_the_connection` (D-7): Given the real `fzf`, When Ctrl-C is typed in the picker, Then the normal prompt appears; When it is typed again, Then `ssh` has ended without an answer, echo is on, and there is no read.

Lock (`tests/pick_lock.rs`)
- SC-353 `pickers_on_one_terminal_open_one_after_the_other` (FR-310): Given four runs on one terminal ask at once, Then at most one `fzf` runs at any time, and each `ssh` gets the secret chosen for its own host.
- SC-354 `another_question_waits_for_the_open_picker` (FR-310, BR-73): Given a picker is open, When a second pick run asks a host key question, Then the question appears only after the choice, and the same after Esc and the normal prompt.
- SC-355 `the_lock_does_not_outlive_its_process` (BR-73): Given the holder gets SIGKILL, Then the next picker opens within 1 s. Given two terminals, Then two pickers are open at the same time.
- SC-370 `the_wait_for_the_terminal_ends` (FR-318, E-119): Given a stopped process holds the lock and the limit is scaled to 1 s, Rows: password prompt -> the line of BR-75 and the normal prompt; host key question -> the question without a line. Then the answer reaches `ssh`.
- SC-371 `a_signal_while_another_question_waits` (BR-80): Given a host key question waits for the lock, Then SIGINT gives exit 1, SIGHUP 129 and SIGTERM 143, stderr has the line of BR-20 c, R gets no signal, and nothing is written to the terminal.

Secrecy (`tests/canary_sweep.rs`)
- SC-356 `the_picked_secret_reaches_only_ssh`: Given a release, a choice with a failed read, and Esc with a typed password, Then neither secret is in arguments, environment, input or output of `fzf`, stderr, the terminal, or any regular file. Positive control: `ssh` received it.

End to end, real OpenSSH 8.4 and current (`tests/e2e.rs`)
- SC-357 `pick_logs_in_once_with_the_chosen_entry`: for `ssh` and for `scp -S nyckel`, Then the server log has one accepted and no failed password.
- SC-358 `pick_stops_after_one_wrong_choice` (E-113): Rows: password server, keyboard-interactive server. Then the log has exactly one failed password.
- SC-359 `pick_leaves_the_other_questions_to_the_operator` (FR-309): Given an unknown host key, a key with a passphrase, and a server that asks `Verification code: `, When the operator answers on the terminal, Then the login works and no picker opened for these questions. The test container gets a server with such a second question.
- SC-360 `pick_gives_three_tries_after_leaving_the_picker` (D-3): Given Esc and a wrong typed password twice, then Esc and the right one, Then the login works.
- SC-361 `pick_asks_for_the_jump_host_and_the_target` (BR-71): Given `-J jumpuser@localhost:2203`, Then each server log has one accepted password.
- SC-362 `pick_never_opens_when_no_password_is_asked`: Rows: login with a key; `BatchMode=yes`. Then `fzf` is not started and the exit status is that of plain `ssh`.

Manual and inspection
- SC-363 Manual (recorded in the pull request): on macOS and Linux with the real store, `ssh`, `scp`, and `git fetch --jobs=4` with two submodules on unmatched hosts, in a plain terminal and in tmux.
- SC-364 Documentation (inspection, FR-314): every point of "Documentation" is present, and no page offers `default`. `tests/docs.rs` parses the examples; `tests/readme_binding.rs` compares the new text of BR-37.

### Non-functional requirements
- NFR-30 [Should]: From the start of askpass to the start of `fzf`, p95 <= 300 ms over 50 runs, under the conditions of NFR-16, with 100 entries and a free lock.
- NFR-31 [Must]: No new crate. `fzf` is needed only by `fill` and at a password prompt of a pick run; a login that asks for no password never needs it.
- NFR-19 (200 ms before `ssh` starts) applies to pick runs too.

### Verification

| Requirement | Method |
|---|---|
| FR-292 to FR-298 | test: SC-325 to SC-335 |
| FR-299 to FR-309, FR-311 to FR-313, FR-315 to FR-317 | test: SC-336 to SC-352, SC-356 to SC-362, SC-365 to SC-369, SC-372 to SC-377; demonstration: SC-363 |
| FR-310, FR-318 | test: SC-353 to SC-355, SC-370, SC-371; demonstration: SC-363 |
| FR-314 | inspection: SC-364 |
| NFR-30 | analysis (`scripts/bench.sh`) |
| NFR-31 | inspection; test: SC-330, SC-362 |

### Contract changes
For implementers and tests; nothing here is changed in the other files yet.
- Config: `default` is an error, `unmatched` is new (BR-28 f and g, FR-136, FR-210, FR-215, E-57). Retired: FR-139, A-31 except the precedence of `--pass` over rules, BR-29 step 2.
- Texts without `default`: FR-143, FR-194, FR-205, BR-14, BR-32 a, BR-34, BR-35 a 2, BR-36 items 2 and 6 (`rule: default` and `none (default entry)` no longer exist), BR-40 a and e, BR-48 b, A-05, A-42, E-09, E-52, NFR-02, NFR-19, the pass-through walk-through.
- BR-59 (`fill`): the offered references come from `[[host]]` and `[[entry]]` only. SC-293 loses its `default` reference.
- Exceptions for pick runs: FR-135 and BR-04 e (BR-71, BR-72); FR-25 and FR-27 (the normal prompt also with a usable original askpass, FR-309); FR-08 and BR-14 step 5 (no existence or availability check, FR-297); FR-13, FR-211, BR-42, BR-24 step 3 and E-18 (`NYCKEL_ENTRY` is the marker `?` and is not checked as a name); FR-21 and BR-11 (the entry is the chosen one, not the one in `NYCKEL_ENTRY`; one for each `ssh` process); FR-140 (the entry is chosen after `ssh` has started, once for each `ssh` process, and never changed after that); BR-13 a (BR-77); BR-22 a and c (both begin before the wait for the lock, BR-80).
- `reqs/fill.md`, NFR-29: `fzf` is needed by `fill` and by pick runs; `tmux` by `fill` only.
- `reqs/shell-setup.md`: SC-226 (and SC-228, which uses its config) has `unmatched = "pick"` in place of `default = "other"`, and no picker opens. Documentation point 4 and the reason for BR-50 lose `default`. `reqs/rename-nyckel.md`: documentation point 8 and A-5 apply only to an ssh-pass file that still has `default`.
- Criteria that use `default`: SC-113, SC-114, SC-116, SC-119, SC-123 (retired), SC-124, SC-125, SC-128, SC-133, SC-152, SC-163 to SC-166, SC-188, SC-190, SC-195, SC-293, and the `default` test in `tests/docs.rs`. Where a test needs only an unmatched entry, a last rule `*` replaces it.
- BR-37, new text. First paragraph, from "the first rule": `the first rule that matches the user@hostname that ssh -G resolves from the arguments. When no rule matches, nyckel runs ssh with your arguments and your environment unchanged and reads no password: ssh then uses your keys, your agent or its own password prompt, as it does without nyckel. With unmatched = "pick" in config.toml you choose an entry at the password prompt instead.` Status 11: `has a rule or unmatched = "pick"`. Generic mode: the sentence about `default` becomes `Add a rule with match = "*" to bind an entry to every host that no earlier rule matches.`, and `when a rule, not default, selected the entry` becomes `when a rule selected the entry`.
- The removal is one commit with `feat!:`. By `docs/contributing.md` the next release is then a major version (1.0.0 after 0.4.0).
- `REQS.md` gets a line for revision 3.6.

### Documentation
1. `docs/configuration.md`: `unmatched` in the key table, with the note that it stands above the first `[[host]]`. The section "The default entry" is replaced by "Hosts without a rule": the picker, and the catch-all rule.
2. `docs/config.example.toml`: `# unmatched = "pick"` in place of `# default = ...`.
3. `docs/usage.md`: BR-37, and a section on the picker: what it shows, Esc, the first line, a wrong choice ends the connection, `fzf`, the wait of 60 s, what happens without a terminal, jump hosts.
4. `docs/shell-setup.md`: with `"pick"`, `git` and `rsync` can open the picker too. Programs that wait for the password prompt of `ssh` in a terminal (expect scripts) see the picker instead; use `command ssh` there.
5. `docs/security-model.md`: the picker is a third case without a host check, in place of `default`: the operator decides by the host shown. That host is the name or address that `ssh -G` prints for the arguments of `ssh`, not what the server claims; it can come from a submodule URL. It is not proof of the machine: with `ProxyCommand`, `ProxyJump` or `Match exec`, or with a forged name resolution, `ssh` can reach another one (A-38 e, f). Only the host key check of OpenSSH tells machines apart. A server that gets a wrong choice has the password. An `ssh` for a jump host can get an answer only in this case.
6. `docs/upgrading.md`: a section for nyckel 0.4.0 and older. A file with `default` stops `nyckel`, and through the shell setup also `ssh`, `scp`, `sftp`, `rsync` and `git`, with exit status 10 until it is changed; `command ssh` works meanwhile. Before: `default = "lab/shared"`. After, as the last rule: `match = "*"`, `entry = "lab/shared"`. Two differences: nyckel checks the host at the prompt, and the rule counts in generic mode too, so `nyckel --pass lab/shared -- <command>` is then allowed for every host that no earlier rule matches. ssh-pass reads the changed file too, but refuses `unmatched`.
7. `docs/command-line.md` (report lines, status 11, environment), `docs/troubleshooting.md` (BR-67, BR-68, BR-75; E-118: a record directory with wrong permissions ends password logins to unmatched hosts too), `docs/1password.md`, `docs/README.md` and `README.md`: no `default`; one sentence on the picker.
8. `docs/security-inspection.md`: the code path of a pick run.

### Out of scope
- [Won't, 3.6] Writing the config file, or remembering a choice - the operator adds a rule.
- [Won't, 3.6] A picker in generic mode, with `--pass`, or for the jump host of a target that a rule matches - these runs keep their behaviour.
- [Won't, 3.6] Using a rule for a jump host that `ssh` starts - as today; use a `ProxyCommand` with `nyckel --ssh`.
- [Won't, 3.6] A per-host opt-out, a suggested or preselected entry, or the port in the picker - `ssh -G` matching does not use the port either.
- [Won't, 3.6] Pickers other than `fzf`, or a graphical picker for runs without a terminal.
- [Won't, 3.6] Automatic conversion of `default`.

### Risks and assumptions
- A-1: A server closes a login that takes too long (OpenSSH: 120 s by default). With several hosts at once, a run can wait up to 60 s and then has the rest of that time. Accepted; the operator can write rules.
- A-2: The lock covers pick runs only. A host key question of a run with a rule, or of plain `ssh`, on the same terminal can disturb an open picker. Accepted.
- A-3: A run in the background of a shell (`ssh host cmd &`) is stopped by the terminal when the picker opens, as plain `ssh` is at its prompt. It then holds the lock until it continues or ends; the other pick runs on the terminal wait 60 s for each question and get the normal prompt.
- A-4: `fzf` reads the keyboard from `/dev/tty` while its stdin is the list, as in `fill`. Not verified for every version; SC-339 decides.
- A-5: The list of the native store can be read in askpass without a dialog, as `ls` does. SC-363 records it.
- A-6: The value 300 ms of NFR-30 is an estimate from NFR-02 and one `ssh -G`.
- A-7: If the operator leaves a picker open for more than 60 s while another run waits, the normal prompt of the other run appears over it, and both read the keyboard. Accepted, because an endless wait is worse; the line of BR-75 says why.
- A-8: An operator who types a password into the picker by habit sees it in the search field. If it happens to match an entry, Enter sends that entry. Accepted; the first line protects only while the search field is empty.

### Open questions
None. The owner answered Q1 on 2026-12-31 (default accepted). D-1 to D-9 are to be confirmed at Gate A.

### Metrics
size: feature | difficulty: D3
dispatches: requirements-engineer:opus/high (3 turns), requirements-auditor:sonnet/high x1 | gate reds: 0 | escalations: none
spec rounds: 2 (Q1, audit fixes)
