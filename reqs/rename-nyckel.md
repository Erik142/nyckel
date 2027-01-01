## Feature: Rename the project to nyckel and migrate existing users
status:            ready
priority:          must
version:           3.4

Revision 3.4 of `REQS.md`. BR, FR, E and SC terms not defined here are those of `REQS.md`. "Old name" means `ssh-pass` in any spelling. "Old entry" means an item under service `ssh-pass`; "new entry" means an item under service `nyckel`.

### Problem
The name `ssh-pass` is one character away from `sshpass`, a different tool. The project becomes `nyckel` (Swedish for "key"). Existing users have passwords stored under service `ssh-pass`, a file in `~/.config/ssh-pass/` and a setup line in their shell start file. None of these may be lost or fail without a message that says what to do. Apart from the name and the items below, behaviour does not change.

Actors: the operator (runs nyckel), the OS secret store, the maintainer (runs the manual steps).

### Requirements
Rename
- FR-254 [Must]: The crate, binary, modules, identifiers, tests, scripts, workflows, messages and documentation shall use `nyckel` in place of the old name, except for the matches of "Allow-list".
- FR-255 [Must]: nyckel shall use the names of BR-51.

Config file
- FR-256 [Must]: When nothing exists at the path of the new config file, nyckel shall read the old config file (BR-52).

Missing entry
- FR-257 [Must]: If a native entry is missing at pre-flight (E-09) or for `rm`, and an old entry of that name exists, then nyckel shall append the hint of BR-53 to the error line.
- FR-258 [Must]: nyckel shall look for the old entry only after the store reported the new entry as missing, with one existence check that reads no secret.

Migration
- FR-259 [Must]: When `nyckel migrate` runs, nyckel shall copy each old entry that has no new entry of the same name to service `nyckel`, with the label `nyckel: <entry>`.
- FR-260 [Must]: `migrate` shall not change an existing new entry.
- FR-261 [Must]: `migrate` without `--delete-old` shall not change or delete an old entry.
- FR-262 [Must]: When `nyckel migrate --delete-old` runs, nyckel shall delete an old entry only after it has read the new entry in the same run and found the same bytes.
- FR-269 [Must]: If more than one old item has the same entry name, then `migrate --delete-old` shall delete none of them (E-92).
- FR-263 [Must]: If one entry fails (E-83 to E-86, E-92), then `migrate` shall continue with the next entry.
- FR-264 [Must]: `migrate` shall apply the process hardening of `add` and `set` before its first store access: core-dump limit 0 (FR-180) and, on Linux, no read access to its memory for other processes of the user (FR-181).
- FR-267 [Must]: `migrate` shall install the signal handlers of BR-20 after the hardening and before its first store access (BR-56).
- FR-268 [Must]: `migrate` shall zero every buffer that held a secret, on success, on error (FR-47) and on a handled signal (FR-70, with the exception of A-18 for the buffer that a store read returns).
- FR-265 [Should]: The usage text shall name the form `nyckel migrate [--delete-old]`.
- FR-266 [Must]: The documentation shall contain a page `docs/upgrading.md` with the points of "Documentation".

### Business rules
BR-51: names.

| What | Old | New |
|---|---|---|
| Service attribute; item label | `ssh-pass`; `ssh-pass: <entry>` | `nyckel`; `nyckel: <entry>` |
| Environment variables | `SSH_PASS_*` | `NYCKEL_*`, same suffixes. The old variables are not read |
| Variables kept from `op` (BR-47) | prefix `SSH_PASS_` | prefix `NYCKEL_` |
| Release records (BR-10 a) | `$XDG_RUNTIME_DIR/ssh-pass`, `<tmp>/ssh-pass-<uid>` | `$XDG_RUNTIME_DIR/nyckel`, `<tmp>/nyckel-<uid>`; old records are not read |
| Diagnostics; `--version` | `ssh-pass: ...`; `ssh-pass <v>` | `nyckel: ...`; `nyckel <v>` |
| Code of `--eval` (BR-49) | `ssh-pass --ssh`, `-S ssh-pass` | `nyckel --ssh`, `-S nyckel` |
| Release archives, repository, site | `ssh-pass-<v>-<target>.tar.gz`, `Erik142/ssh-pass`, `/ssh-pass/` | `nyckel-<v>-<target>.tar.gz`, `Erik142/nyckel`, `/nyckel/` |

BR-52: config file. The base directory is chosen as in BR-25. In that base:
- The path `nyckel/config.toml` is examined without following a link at its end (`lstat`). The answer "not found" allows the fallback, unless `nyckel` itself is a symbolic link whose target does not exist. Such a link, and a symbolic link to a missing file at `nyckel/config.toml`, count as no config file (BR-28 a, SC-115) when there is no old config file; when there is one, they are exit 10. Every other answer is exit 10.
- "Not found" -> `ssh-pass/config.toml` is read, with every check of BR-28. If that file does not exist (BR-28 a), there is no config file, and messages name the `nyckel` path. A `nyckel` directory, or a working symbolic link to one, without `config.toml` is "not found" too.
- Any other answer -> only `nyckel/config.toml` is read. If it cannot be opened or fails a check of BR-28, exit 10 with the new path; the old file is not read. This includes a symbolic link whose target does not exist, at `nyckel/config.toml` or at `nyckel`, a directory without search permission, and a `nyckel` that is not a directory.
- The two files are never merged. Every message, report and debug line names the file that was read.

BR-53: hint. The text appended to the error is `; it is still stored under the old name ssh-pass: run 'nyckel migrate'`. The exit status stays 3 and stdout is unchanged (`entry status: not found`). If the check of FR-258 itself fails, the error is written without the hint, also with exit 3.

BR-54: output of `migrate`. Entries are processed in ascending byte order. These are all stdout lines:

| Result | stdout line |
|---|---|
| copied | `<entry>: copied` |
| copied, then the old entry deleted | `<entry>: copied, old entry deleted` |
| a new entry existed | `<entry>: already in nyckel` |
| a new entry existed, and the old entry was deleted | `<entry>: already in nyckel, old entry deleted` |
| no old entries at all | `nothing to migrate` |

A failed entry gives one stderr line `nyckel: entry '<entry>': <reason>` with the reason of its error case. It gives a stdout line as well only when this run copied it before the failure: `<entry>: copied`. No line holds a secret or a property of one.

Without `--delete-old`, an entry that is already in nyckel is not read, so a different password is not reported.

BR-55: exit status of `migrate` (added to BR-09): 0 when no entry failed; 1 when at least one did, or for E-89; 2 for a usage error; 4 when the store is locked or refuses the list; 5 when it is unavailable; 129, 130, 131 or 143 for a handled signal.

BR-56: signal-protected state of `migrate` (added to BR-22 as d): from the signal-handler setup that follows the hardening and precedes the first store access, until the last store operation has returned.

### Error cases

| ID | Condition | Behaviour |
|---|---|---|
| E-83 | Access to one entry is denied (for example a refused dialog): reading the old one, checking, writing or reading back the new one, or deleting the old one | Reason `access denied`; old entry kept; continue; exit 1 |
| E-84 | `--delete-old`, and the new entry holds other bytes | Reason `the two stored passwords differ; old entry kept`; both kept; continue; exit 1 |
| E-85 | An old item has a name that BR-02 does not allow, or a secret of 0 or more than 1023 bytes (the length rule that a release applies; other bytes are copied unchanged) | Reason `invalid entry name` (name in display form) or `stored secret has an invalid length`; kept; continue; exit 1 |
| E-86 | A new entry appears between the check and the write, or an entry vanishes during the run | Reason `entry already exists` or `entry not found`; nothing overwritten; an old entry that still exists is kept; continue; exit 1 |
| E-87 | The store is locked and not unlocked, or unavailable, in any operation; or access to the list of old entries is denied | Stop with one stderr line `nyckel: <backend text>`; entries already copied stay; exit 4 (locked, list denied) or 5 (unavailable) |
| E-88 | Handled signal during `migrate` | Exit 128 + signal number; entries already copied stay; the next run continues |
| E-89 | Hardening (FR-264) or handler setup (FR-267) fails | Exit 1 before any store access, with the texts of E-43 |
| E-90 | Any argument after `migrate` other than one `--delete-old` | Exit 2, `migrate takes at most --delete-old`; no backend access |
| E-91 | `-v` or `--dry-run` before `migrate` | Exit 2, `<option> cannot be used with migrate`; no backend access |
| E-92 | `--delete-old`, and more than one old item has the entry name (possible on Linux) | Reason `more than one old item has this name; old entries kept`; none deleted; continue; exit 1 |

### Acceptance criteria
One criterion is one test. "Store" is the fake backend. It must hold entries and count operations per service (old, new), and it needs these fault injections:

| Injection | Used by |
|---|---|
| The existence check of the old service fails: denied, locked, unavailable | SC-250 |
| Listing the old service is denied | SC-261 |
| Reading one named entry of one service is denied | SC-258, SC-259 |
| Writing, or deleting, one named entry is denied | SC-258, SC-271 |
| A new entry vanishes between write and read-back | SC-258 |
| A new entry appears between check and write | SC-272 |
| The store becomes locked, or unavailable, after n operations | SC-261 |
| The read of one named entry blocks until released | SC-262, SC-276 |
| Two old items with one name | SC-270 |
| An entry is deleted after the pre-flight | SC-251 |

Rename (`tests/old_name.rs` unless named)
- SC-236 `the_old_name_appears_only_on_the_allow_list` (FR-254): Given the tracked files, When every path and line is searched for `ssh[-_]?pass` without regard to case, Then each match is on the allow-list, and each allow-list item still matches something.
- SC-237 `version_and_diagnostics_use_the_new_name` (BR-51, `tests/skeleton.rs`): When `nyckel --version` and `nyckel` without arguments run, Then stdout is `nyckel <version>` and stderr starts with `nyckel: `.
- SC-238 `the_wrapper_sets_only_new_variables` (BR-51): Given no old variable, When a wrapper runs, Then the target sees `NYCKEL_ENTRY`, `NYCKEL_WRAPPER_PID` and `NYCKEL_WRAPPER_START`, and no `SSH_PASS_*`.
- SC-239 `old_variables_do_not_select_askpass_mode` (BR-51): Given `SSH_PASS_ENTRY=router`, When `nyckel myhost` runs, Then mapping mode runs and no secret is read.
- SC-240 Nothing is lost from the test suite (recorded in the pull request): `cargo test --locked --features test-backend -- --list`, and the same with `--ignored`, run before and after the change on macOS and on Linux. Every old test is present under its new name, and the ignored list grows only by the new native tests (SC-267, SC-277). All pass, with the values of BR-51. No expectation changes.
- SC-241 Release check in `ci.yml` (inspection): the step searches the release binary for `NYCKEL_TEST_`, and the same search finds a match in a `test-backend` build. Searching for the old prefix would always pass.

Config file (`tests/config_file.rs`)
- SC-242 `the_old_config_file_is_read_when_the_new_one_is_missing` (BR-52): Given only the old file with a rule, When `explain` runs, Then exit 0 and `rule:` names the old path. Rows: `XDG_CONFIG_HOME`, `HOME`, a `nyckel` directory without `config.toml`, and a symbolic link to such a directory.
- SC-243 `the_new_config_file_wins_and_the_old_one_is_not_read`: Given a valid new file and an invalid old file, Then exit 0 with the rule of the new file.
- SC-244 `an_invalid_new_config_file_does_not_fall_back`: Given a new file that is group-writable, or holds an unknown key, and a valid old file, Then exit 10 and stderr names the new path.
- SC-245 `an_invalid_old_config_file_is_an_error`: Given only an old file that is group-writable, Then exit 10 and stderr names the old path.
- SC-246 `without_any_config_file_messages_name_the_new_path`: Given neither file, When `nyckel -v myhost` runs, Then the `config:` line names the `nyckel` path and the run passes through.
- SC-274 `a_new_config_path_that_is_not_plainly_missing_does_not_fall_back` (BR-52): Given a valid old file and, in turn, a new path that is a symbolic link to a missing file, a `nyckel` that is a symbolic link to a missing directory, a `nyckel` directory without search permission, and a `nyckel` that is a regular file, When `nyckel admin@h` runs, Then exit 10, stderr names the new path and no target starts. Without an old file both link rows count as no config file, as in SC-115.

Missing entry (`tests/migrate_hint.rs`)
- SC-247 `a_missing_entry_that_exists_under_the_old_name_points_to_migrate` (FR-257): Given old entry `router`, When `--pass router h`, mapping mode, `--dry-run`, `explain` and `rm router` run in turn, Then exit 3, stderr is one line that ends with the hint, no target starts, and the read count is 0 for both services.
- SC-248 `a_missing_entry_without_an_old_one_gets_no_hint`: Given no entry `router` in either service, When the forms of SC-247 run in turn, Then exit 3, no target starts, stderr is exactly `nyckel: entry 'router' not found` (for `rm`: `nyckel: entry not found`), and the old service has one existence check per run and no read.
- SC-249 `a_present_entry_causes_no_look_at_the_old_store` (FR-258): Given old and new entry `router`, When a wrapper runs, Then the operation count of the old service is 0.
- SC-250 `a_failed_look_at_the_old_store_keeps_the_original_error` (BR-53): Given old entry `router` and an existence check of the old service that is in turn denied, locked and unavailable, When `--pass router h` and `rm router` run, Then exit 3, stderr is exactly the text of SC-248 and no target starts.
- SC-251 `askpass_never_looks_at_the_old_store`: Given an entry deleted after the pre-flight and an old entry of that name, When ssh asks for the password, Then the connection is aborted with `entry not found` (E-15), and the operation count of the old service is 0.

Migration (`tests/migrate.rs`)
- SC-252 `migrate_copies_every_old_entry_and_keeps_the_old_ones` (FR-259, FR-261): Given old entries `b` and `a`, Then stdout is `a: copied`, `b: copied`; the new entries hold the same bytes and the label `nyckel: <entry>`; the old ones are unchanged; exit 0.
- SC-253 `a_second_migrate_changes_nothing_and_reads_no_secret`: Given SC-252 has run, When `migrate` runs again, Then each line ends with `already in nyckel`, read, write and delete counts are 0, exit 0.
- SC-254 `migrate_never_overwrites` (FR-260): Given `a` in both with different bytes, Then the new bytes and label are unchanged and exit 0.
- SC-255 `migrate_without_old_entries_says_so`: Then stdout is `nothing to migrate`, exit 0.
- SC-256 `delete_old_deletes_after_comparing` (FR-262, BR-54): Given old `a`, and `b` in both with equal bytes, When `--delete-old` runs, Then stdout is exactly `a: copied, old entry deleted` and `b: already in nyckel, old entry deleted`, both are new entries, no old entry is left, each old entry was read once, exit 0.
- SC-257 `delete_old_keeps_an_entry_whose_password_differs` (E-84): Given `a` in both with different bytes and old `b`, When `--delete-old` runs, Then both versions of `a` are kept, stdout is `b: copied, old entry deleted`, stderr is the line of E-84 for `a`, exit 1.
- SC-258 `delete_old_keeps_the_old_entry_when_the_copy_cannot_be_verified` (E-83, E-86): Given old `a` and in turn: the write is denied, the read-back is denied, the new entry vanishes before the read-back, When `--delete-old` runs, Then the old entry is kept, stderr names `a` with the reason, stdout is empty for the denied write and `a: copied` for the other rows, exit 1.
- SC-271 `a_failed_delete_is_reported_and_keeps_the_old_entry` (E-83): Given old `a` and `b`, and deleting `a` is denied, When `--delete-old` runs, Then `a` is in both services, stdout is `a: copied` and `b: copied, old entry deleted`, stderr names `a` with `access denied`, exit 1.
- SC-270 `delete_old_deletes_nothing_when_an_old_name_has_several_items` (FR-269, E-92): Given two old items `a`, in turn with equal and with different bytes, and old `b`, When `--delete-old` runs, Then both items `a` are kept, stderr is the line of E-92, `b` is copied and deleted, exit 1.
- SC-272 `an_entry_that_appears_during_migrate_is_not_overwritten` (FR-260, E-86): Given a new entry `a` appears between check and write, When `migrate` runs, Then its bytes and label are unchanged, the old `a` is kept, stderr names `a` with `entry already exists`, exit 1.
- SC-259 `a_denied_entry_does_not_stop_the_others` (E-83): Given old `a` and `b`, and reading old `a` is denied, When `migrate` runs, Then `b` is copied, stderr names `a` with `access denied`, exit 1.
- SC-260 `invalid_old_items_are_reported_and_kept` (E-85): Rows: name with a space, name `op://v/i/f`, secret of 0 bytes, secret of 1024 bytes. A secret of 1023 bytes is copied.
- SC-261 `a_locked_or_unavailable_store_ends_migrate` (E-87): Rows: locked at the start (exit 4), unavailable at the start (5), list of old entries denied (4), locked after the first entry (4), unavailable after the first entry (5). Then no later entry is touched, and a first entry that was copied stays.
- SC-262 `a_signal_during_migrate_keeps_finished_entries` (E-88): Given old `a` and `b`, and a read of `b` that blocks, When SIGINT arrives during `nyckel migrate` (without `--delete-old`), Then exit 130, `a` is copied, `b` is not, no old entry is deleted, and the next `nyckel migrate` copies `b` and exits 0.
- SC-263 `migrate_usage_errors_touch_no_backend` (E-90, E-91): Rows: `migrate x`, `migrate --delete-old x`, `migrate --delete-old --delete-old`, `-v migrate`, `--dry-run migrate`. Then exit 2 and operation count 0.
- SC-264 `migrate_under_an_entry_variable_is_a_prompt` (BR-12): Given `NYCKEL_ENTRY=router` and an original askpass, When `nyckel migrate` runs, Then it is delegated as an other prompt, and the operation count is 0 for both services.
- SC-265 `failed_hardening_or_handler_setup_ends_migrate_before_any_store_access` (E-89): unit test with injected steps, as for `add`. The order is hardening, handlers, list. A failed step gives exit 1 with the text of E-43, and no later step runs.
- SC-276 `migrate_is_hardened_while_it_reads` (FR-264, Linux): Given a read that blocks, Then the soft core limit in `/proc/<pid>/limits` is 0, and a process of the same user cannot open `/proc/<pid>/mem`.
- SC-275 `a_signal_during_the_copy_zeroes_the_secret` (FR-268, BR-56): unit test in a child process, as in `src/process_guard/tests.rs`: Given a store write that is running, When SIGTERM arrives, Then the buffer that held the secret is zero and the exit status is 143.
- SC-273 `help_names_the_migrate_form` (FR-265): When `nyckel --help` runs, Then stdout holds `nyckel migrate [--delete-old]`.
- SC-266 The canary sweep (SC-66) covers `migrate`: no secret in arguments, environment, files, stdout or stderr.
- SC-267 `migrate_copies_and_deletes_in_the_real_store` (native tests, CI only: `tests/native_keychain.rs`, `tests/native_secret_service.rs`): Given items under service `ssh-pass`, one of them with the bytes `61 00 0D 0A FF 62` (NUL, CR, LF, not UTF-8), and a foreign item, When `migrate` and then `--delete-old` run, Then every new item holds exactly the old bytes, service, account and label are those of BR-51, no old item is left and the foreign item is unchanged.
- SC-277 `delete_old_keeps_several_items_of_one_name_in_the_real_store` (E-92, `tests/native_secret_service.rs`, CI only): Given two items with service `ssh-pass` and the same account, When `--delete-old` runs, Then both are still there and exit 1.

Manual and inspection
- SC-268 macOS (the owner's Mac, recorded in the pull request): entries stored by the released 0.3.0 binary are migrated by the new binary. Record the number of dialogs for FR-258, for copying and for `--delete-old`. Expected: 0, one per entry, 0 for the deletion itself.
- SC-269 Documentation (inspection, FR-266): every point below is present.

### Documentation
`docs/upgrading.md`, linked from `SUMMARY.md`, `installation.md` and `README.md`:
1. Steps in order: install nyckel, `nyckel migrate`, replace the setup line, start new shells, check with `nyckel ls` and one login, finish every command that the old program started, remove the old program (`cargo uninstall ssh-pass` or delete the file; Cargo does not replace it, because the package name differs), move `~/.config/ssh-pass` to `~/.config/nyckel` (nyckel reads the old file until then, and the old program needs it), then `nyckel migrate --delete-old`.
2. macOS shows a dialog for each entry, because another program stored it. Choose **Allow**. `migrate` therefore needs a desktop session. A later `--delete-old` reads the old entries again and shows the dialogs again. `nyckel migrate --delete-old` as the first command avoids that, but the old program then finds no entries: every shell and script that still uses `ssh-pass` stops with exit status 3. Use it only when nothing uses the old program any more.
3. The old and new setup line for fish, bash and zsh.
4. A start file that still has the old line: while the old program is installed, the shell uses the old program and the old entries. After its removal, each new shell prints "command not found", defines nothing, and `ssh` asks for the password as usual.
5. A shell that ran the old line before the old program was removed: `ssh`, `scp`, `sftp`, `rsync` and `git` over SSH fail in it. Start a new shell; `command ssh` works at once.
6. `RSYNC_RSH` and `GIT_SSH_COMMAND` are inherited, and the new line keeps values that are set. Shells started from an old session (tmux, an IDE, a desktop session) keep `ssh-pass --ssh`. Unset `RSYNC_RSH`, `GIT_SSH_COMMAND` and `GIT_SSH_VARIANT` there, or restart the parent program.
7. Other places that name the old program: scripts, aliases, `core.sshCommand`, `ProxyCommand`, `rsync -e`. Scripts that read the `ssh-pass: ` prefix or `SSH_PASS_*` need the new names.
8. Do not mix the two programs: under a wrapper of one, the other does not see that wrapper and picks an entry itself. With an `ssh-pass` file that still has `default`, that password can then go to a host without a rule (changed in 3.6: nyckel refuses such a file).
9. If `--delete-old` reports that two passwords differ, it has kept both, and nyckel uses its own. The old one can be the newer one, for example after `ssh-pass set` during the change. Delete nothing before you know which password works: log in once with `nyckel <host>`.
   - The nyckel password works: delete the old item in Keychain Access or the keyring program.
   - It does not work: `nyckel rm <entry>`, then `nyckel migrate` copies the old one.
10. `nyckel rm` does not delete the old entry. Until `nyckel migrate --delete-old` has run, `migrate` can bring a removed entry back. To remove an entry for good, run `--delete-old` first.
11. Linux: if `--delete-old` reports more than one old item for a name, nyckel has kept all of them. `migrate` copied the one that ssh-pass used. Check it with a login, then delete the old items in the keyring program.

### Allow-list
The search expression is `ssh[-_]?pass`, without regard to case, over the paths and lines of all tracked files. Each row is a file and the exact text that may match there, with the number of matches. The test fails for any other match and for a row that no longer matches. When the plan puts a text into another file, this table changes with it.

| File | Exact text | Count | Reason |
|---|---|---|---|
| `REQS.md` | `` or use `sshpass`, which exposes the password `` | 1 | Third-party tool |
| `REQS.md` | `Until revision 3.3 the project was called ssh-pass` | 1 | Revision note |
| `FEATURES.md` | `` - Name: `nyckel` (decided 2026-12-29), because `ssh-pass` is close to `sshpass`. `` | 2 | Answered question, third-party tool |
| `PLAN.md` | `feat/ssh-pass-v0.1` | 3 | Git branch that existed |
| `PLAN.md` | `feat/ssh-pass-v0.3` | 2 | Git branch that existed |
| `PLAN.md` | `fix/ssh-pass-v0.3-low-findings` | 2 | Git branch that existed |
| `PLAN.md` | the section of this feature, from its heading to the next `## Plan:` or the end | any | Plan of the rename |
| `reqs/rename-nyckel.md` | whole file | any | This card |
| `reqs/index.md` | `Rename the project from ssh-pass to nyckel` | 1 | Index line of this card |
| `src/backend/onepassword/tests.rs` | `"SSH_PASSWORD"` | 2 | Variable that must not be filtered |
| `src/backend/mod.rs` | `"ssh-pass"` | 1 | Constant: old service |
| `src/config.rs` | `"ssh-pass"` | 1 | Constant: old config directory |
| `src/error.rs` | `; it is still stored under the old name ssh-pass: run 'nyckel migrate'` | 1 | Hint of BR-53 |
| `src/cli.rs` | `copy the entries stored by ssh-pass` | 1 | Usage line of `migrate` |
| `tests/common/mod.rs` | `"ssh-pass"` | 1 | Constant for the tests of migration and fallback, which use it instead of the text |
| `tests/native_keychain.rs`, `tests/native_secret_service.rs` | `"ssh-pass"` | 1 each | Old service in the native tests |
| `tests/old_name.rs` | whole file | any | Expression, list, and the old variables of SC-238 and SC-239 |
| `docs/upgrading.md` | whole file | any | Upgrade note |
| `docs/SUMMARY.md`, `docs/installation.md`, `README.md` | `[Upgrading from ssh-pass]` | 1 each | Link to the note |
| `docs/command-line.md` | `copy the entries stored by ssh-pass` | 1 | Description of `migrate` |
| `docs/configuration.md` | `~/.config/ssh-pass/config.toml` | 1 | Fallback |
| `docs/troubleshooting.md` | `it is still stored under the old name ssh-pass` | 1 | Hint of BR-53 |

Not matched by the expression, and kept: `OpenSSH password` (`REQS.md`, `tests/release_basic.rs`) and `SSH passwords`. Code comments say "old service" or "old name". `LICENSE-MIT` becomes `Copyright (c) 2026 The nyckel contributors`. All other text in `REQS.md`, `PLAN.md`, `FEATURES.md`, `reqs/shell-setup.md` and `docs/` is renamed, also where it describes v0.1 to v0.3.

### Constraints / NFRs
- NFR-27 [Must]: One `migrate` run reads the secret of each old entry at most once, and of an entry that is already in nyckel not at all unless `--delete-old` is given.
- The one-attempt and abort rules (FR-23, BR-05, BR-13, BR-24) do not change. The askpass path gets no additional backend operation.
- Only the default keychain or default collection is searched, as today.
- The first nyckel release is 0.4.0. `Cargo.toml` and `Cargo.lock` say `0.4.0`, the install commands in the documentation use the tag `v0.4.0`, and the archive names use `0.4.0`. The commits use `feat:` or lower, with no `!` and no `BREAKING CHANGE:` footer, because either would make the release 1.0.0 (`docs/contributing.md`).
- No new dependency. Every check of `docs/building.md` ("Before a commit") and the workflows `ci`, `e2e` and `native` pass.

### Contract changes
- The names of BR-51, and exit 3 messages can end with the hint.
- `migrate` becomes a command word (FR-121, BR-26 a), but not a reserved word of BR-12: with `NYCKEL_ENTRY` set, `nyckel migrate` is a prompt, like `add`. `nyckel migrate` does not connect to a host of that name; `nyckel --ssh migrate` does.
- BR-25 gets the fallback of BR-52. The label and service of BR-01 and FR-38 change.
- BR-28 a: a symbolic link to a missing target, at the new config path or at its directory, is exit 10 when an old config file exists (BR-52). Otherwise it counts as no config file, as before (SC-115).
- BR-09 and BR-22 get the rows of BR-55 and BR-56, and `migrate` joins the commands of FR-42, FR-47 and FR-70.

### Out of scope
- [Won't, 3.4] Copying or moving the config file - the fallback reads it, and the note says how to move it.
- [Won't, 3.4] A hint in `ls`, which lists new entries only - an empty list is not an error; the note says to migrate first.
- [Won't, 3.4] Overwriting on conflict, migrating single entries, and a preview - not asked for.
- [Won't, 3.4] Replacing an inherited `RSYNC_RSH` or `GIT_SSH_COMMAND` that holds `ssh-pass --ssh` in the code of `--eval` - documented (point 6).
- [Won't, 3.4] Detecting an old `ssh-pass` wrapper around nyckel (BR-50) - documented (point 8).
- [Won't, 3.4] Reading `SSH_PASS_*`, or installing a program or link named `ssh-pass`.
- [Won't, 3.4] 1Password entries - nyckel stores nothing for them; `migrate` never starts `op`.

Manual steps for the owner, not part of this change:
1. Rename the GitHub repository to `nyckel`, just before the merge: `docs.yml` publishes on the push to `main` with the path `/nyckel/`, and badges and links use the new URL. GitHub redirects the old repository URL, but not the old Pages address.
2. `git remote set-url origin` in each clone, and rename the local directory.
3. After the merge, run `build.yml` on `main` to tag and publish. The assets of v0.3.0 and older keep their names.

### Risks and assumptions
- A-1: An attribute-only lookup of an old item shows no keychain dialog, and deleting one shows none either. Basis: `exists` already works this way; the deletion is not verified (SC-268).
- A-2: On Linux more than one old item can have the same entry name, because other software can write the same attributes. ssh-pass itself reads the first and `rm` deletes all. `migrate` copies the one that ssh-pass would read and never deletes any of them (E-92). A macOS keychain holds one item per service and account.
- A-3: A process started by an old wrapper keeps the path of the old program in `SSH_ASKPASS`. If the old program is removed while such a command runs, its later password prompts fail. The note tells users to finish such commands first.
- A-4: The flag name `--delete-old` and the texts of BR-53 and BR-54 are proposals.
- A-5 (accepted risk, Q3): Under an old wrapper, nyckel picks its own entry. With an `ssh-pass` file that still has `default`, that entry can go to a host without a rule (changed in 3.6: nyckel refuses such a file). The risk ends when the old program is removed.
- A-6: The documentation names release v0.4.0 before it exists. The install commands work only after manual step 3.
- A-7: The store reports an unknown error of a single item as "unavailable", which ends the run (E-87). A damaged old item therefore also stops the entries after it. The operator deletes or repairs that item and runs `migrate` again.

### Open questions
None. Answered on 2026-12-29: Q1 the first nyckel release is 0.4.0; Q2 and Q3 are documented only (points 6 and 8 of "Documentation").
