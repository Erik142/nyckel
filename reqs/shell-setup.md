## Feature: Print shell setup code for transparent use (`nyckel --eval`)
status:            approved
priority:          must
version:           3.3

Part of revision 3.3 of `REQS.md` (2026-12-28). The owner approved the design on 2026-12-28. BR, FR, E and SC terms not defined here are those of `REQS.md`.

### Problem
Mapping mode covers `ssh` only through a shell function that the operator writes by hand. `scp`, `sftp`, `rsync` and `git` still start the plain `ssh`, so the operator types the password or a long `--pass` command. The operator wants one line in the shell start file that makes all five use nyckel: `nyckel --eval fish | source`, or `eval "$(nyckel --eval zsh)"`.

### Requirements
- FR-247 [Must]: When the arguments are `--eval <shell>` or `--eval <shell> --no-git`, where `<shell>` is `fish`, `bash` or `zsh`, nyckel shall write the code of BR-49 to stdout and exit 0.
- FR-248 [Must]: While FR-247 applies, nyckel shall not read the config file, access a backend or start a program.
- FR-249 [Must]: If the arguments use `--eval` in a form of E-82, then nyckel shall exit 2, write the message of BR-38 to stderr and write nothing to stdout.
- FR-250 [Must]: `--eval` shall be a reserved word (BR-12), so `nyckel --eval` is never read as a prompt.
- FR-251 [Should]: The usage text (FR-04) shall name the form `nyckel --eval <fish|bash|zsh> [--no-git]`.
- FR-252 [Must]: When a mapping-mode invocation (bare or proxy form) is a command of a wrapper (BR-50), nyckel shall pass through (BR-40).
- FR-253 [Should]: The user documentation (`docs/shell-setup.md`; the README until 2026-12-29) shall contain a page "Shell setup" with the points of "Documentation" below.

BR-49: the shell code. Each output is exactly the block below, with a final LF. `--no-git` leaves out every line from `if ... GIT_SSH_COMMAND` to the end. No symlink and no wrapper script is made.

fish:
```fish
function ssh; nyckel --ssh $argv; end
function scp; command scp -S nyckel $argv; end
function sftp; command sftp -S nyckel $argv; end
if not set -q RSYNC_RSH
    set -gx RSYNC_RSH "nyckel --ssh"
end
if not set -q GIT_SSH_COMMAND; and not set -q GIT_SSH
    set -gx GIT_SSH_COMMAND "nyckel --ssh"
    set -gx GIT_SSH_VARIANT ssh
end
```
bash and zsh (the same bytes):
```sh
function ssh { nyckel --ssh "$@"; }
function scp { command scp -S nyckel "$@"; }
function sftp { command sftp -S nyckel "$@"; }
[ -n "${RSYNC_RSH+x}" ] || export RSYNC_RSH='nyckel --ssh'
if [ -z "${GIT_SSH_COMMAND+x}" ] && [ -z "${GIT_SSH+x}" ]; then
    export GIT_SSH_COMMAND='nyckel --ssh'
    export GIT_SSH_VARIANT=ssh
fi
```
A variable that is set, also to the empty string, is kept. `GIT_SSH` counts like `GIT_SSH_COMMAND`. The code leaves exit status 0, also under `set -u` and `set -e`.

BR-50: command of a wrapper. A mapping-mode invocation is one when (a) `NYCKEL_WRAPPER_PID` and `NYCKEL_WRAPPER_START` are valid (BR-04 b); (b) the process W that they name is not known to be gone and is not known to have another start time; and (c) the parent walk of BR-04 c from nyckel does not reach W with a process named `ssh` on the way, W included. An unreadable process counts for (b) and (c). When nyckel itself is W, (c) holds. Then nyckel passes through: after the version check, it reads no config file, runs no `ssh -G`, accesses no backend and changes no variable. The report of `--dry-run` and `explain` shows `rule: none (pass-through)` and `entry: none`. With `-v`, one debug line is `pass-through: command of wrapper <pid>`.

Why BR-50: without it, `git` or `rsync` under `nyckel --pass X -- ...` starts `nyckel --ssh`, which selects an entry again. It then opens the picker for a host without a rule, where any entry can be sent with no host check (with `unmatched = "pick"`; changed in 3.6), or releases entry Y to a host that a rule gives to Y. Plain `ssh` there does neither. With BR-50 the `ssh` stays under the outer binding, as before (E-70). A `nyckel --ssh` that another `ssh` starts (`ProxyCommand`) keeps its own entry.

Documentation (content, not exact text):
1. The setup line for fish, bash and zsh, and `--no-git`.
2. `GIT_SSH_COMMAND` overrides `core.sshCommand` of git config. To keep that setting, use `--no-git`.
3. Variables that are already set are kept. An existing bash or zsh alias still wins when the name is typed. In fish the new function replaces it.
4. With `unmatched = "pick"`, `git` and `rsync` to a host without a rule can open the picker too, also for hosts that a submodule URL names. A program that waits for the password prompt of `ssh` in a terminal sees the picker instead; it uses `command ssh` there (changed in 3.6).
5. Under `nyckel --pass <entry> -- ...`, nyckel started by the command passes through (BR-50).

### Acceptance criteria
Tests are in `tests/shell_setup.rs` unless named. "Stub" means a recording program in the sandbox `PATH` named `nyckel`, `scp` or `sftp`. Real shells start without user files (`fish --no-config`, `zsh -f`, `bash --noprofile --norc`), and `<shell>` means each of fish, bash and zsh that is installed (NFR-26).

- SC-215 `eval_prints_the_setup_code_of_each_shell` (FR-247): Given each shell, When `nyckel --eval <shell>` runs, Then stdout equals the block of BR-49, stderr is empty, exit 0.
- SC-216 `eval_no_git_leaves_out_every_git_line` (FR-247): Given each shell, When `--no-git` follows, Then stdout is the block without its git lines and holds no `GIT_`.
- SC-217 `eval_reads_no_config_and_no_backend_and_starts_no_program` (FR-248): Given an invalid config file, fake-ssh in `PATH` and no other ssh, When `--eval bash` runs, Then exit 0, no fake-ssh start and backend operation count 0.
- SC-218 `eval_usage_errors_write_nothing_to_stdout` (FR-249, E-82): Given every row of E-82, When it runs, Then exit 2, stdout has 0 bytes, stderr starts with the reason of the row and holds no argument that the reason does not name, and no program starts.
- SC-219 `eval_alone_is_not_a_prompt_under_nyckel_entry` (FR-250): Given `NYCKEL_ENTRY=router` and an original askpass, When `nyckel --eval` runs, Then exit 2, stdout empty, no askpass start and no backend access.
- SC-220 `help_names_the_eval_form` (FR-251): When `--help` runs, Then stdout names `--eval <fish|bash|zsh> [--no-git]`.
- SC-221 `eval_code_routes_ssh_scp_and_sftp_in_real_shells` (BR-49): Given stubs and the real output sourced by `<shell>`, When `ssh "a b" -v`, `scp f h:` and `sftp h` run, Then the stubs record `--ssh`, `a b`, `-v`; `-S`, `nyckel`, `f`, `h:`; and `-S`, `nyckel`, `h`.
- SC-222 `eval_code_exports_the_variables_to_child_processes` (BR-49): Given none of the four variables, When the output is sourced, Then a child process sees `RSYNC_RSH` and `GIT_SSH_COMMAND` as `nyckel --ssh` and `GIT_SSH_VARIANT` as `ssh`.
- SC-223 `eval_code_keeps_variables_that_are_already_set` (BR-49): Given in turn `RSYNC_RSH`, `GIT_SSH_COMMAND` and `GIT_SSH` set to a value and to empty, When the output is sourced, Then the value is unchanged, and with either git variable set nyckel sets no git variable.
- SC-224 `eval_code_leaves_status_zero_in_real_shells` (BR-49): Given each variable unset and set, with and without `--no-git`, When the output is sourced (bash and zsh after `set -eu`), Then the status is 0 and the next command runs.
- SC-225 `eval_code_parses_when_an_alias_exists` (BR-49): Given bash (with `expand_aliases`) and zsh with aliases `ssh`, `scp`, `sftp` and `set -eu`, When the output is evaluated, Then status 0, and after `unalias` the calls reach the functions of BR-49.
- SC-226 `ssh_under_a_generic_wrapper_passes_through_for_a_host_without_a_rule` (FR-252): Given rule `admin@good` for `router` and `unmatched = "pick"` (changed in 3.6), When `nyckel --pass router -- ssh-runner --exe <nyckel> --ssh admin@evil` runs and fake-ssh asks for the password, Then the answer is the original askpass's, no picker opens, `other` is not read and the "not bound" line appears.
- SC-227 `ssh_under_a_generic_wrapper_does_not_take_another_rules_entry` (FR-252): Given rules for `router` and `y`, When the same runs to the host of `y`, in the proxy form and in the bare form, Then `y` is not read and the prompt is delegated.
- SC-228 `ssh_under_a_generic_wrapper_gets_the_wrapper_entry_for_its_bound_host` (FR-252): Given SC-226's config, When the same runs to `admin@good`, Then the answer is the secret of `router`, once, and no picker opens.
- SC-229 `nyckel_as_the_generic_command_itself_passes_through` (BR-50): When `nyckel --pass router -- <nyckel> --ssh admin@evil` runs, Then pass-through and no release.
- SC-230 `nyckel_started_by_ssh_still_selects_its_own_entry` (BR-50 c): Given plain, mapping and generic outer wrappers in turn, When fake-ssh starts `nyckel --ssh jump@j` as its proxy, Then the inner `ssh` gets the entry of the rule for `jump@j`.
- SC-231 `stale_wrapper_variables_do_not_change_mapping_mode` (BR-50 b): Given wrapper variables that name a gone process, or another start time, When `nyckel --ssh h` runs, Then entry selection is as without them.
- SC-232 `dry_run_and_explain_under_a_generic_wrapper_report_pass_through` (BR-50): Given `nyckel --pass router -- ssh-runner --exe <nyckel> --dry-run h`, and the same with `explain`, Then the report shows `rule: none (pass-through)` and no `ssh -G` runs.
- SC-233 Documentation (`docs/shell-setup.md`; inspection, FR-253): points 1 to 5 are present.
- SC-234 Completions (manual, recorded in the pull request): in interactive fish, bash and zsh with their usual completions, after the setup line, `ssh <Tab>`, `scp <host>:<Tab>` and `sftp <host><Tab>` offer what they offered before, and no password dialog appears.
- SC-235 Real tools (manual, recorded in the pull request): after the setup line, `scp`, `sftp`, `rsync`, `git ls-remote` and `git` with a port in the URL reach a password host with no password typed.

### Error cases
E-82, all exit 2 with empty stdout:

| Arguments | `<reason>` of BR-38 |
|---|---|
| `--eval` alone, another shell name (also `FISH`, empty), `--eval=<x>` | `--eval needs a shell: fish, bash or zsh` |
| anything after the shell other than one `--no-git` (also `-v`, `--dry-run`, `--pass`) | `--eval takes a shell and at most --no-git` |
| `-v` or `--dry-run` before `--eval` | `<first option> cannot be used with --eval` |
| `--eval` as the first ssh argument after `--pass <entry>` or `--pass=<entry>` | `--pass cannot be used with --eval` |

`--eval` after `--ssh`, after `explain` or after `--` belongs to that program and is not E-82. A failed write to stdout exits 1.

### Constraints / NFRs
- NFR-26 [Must]: The real-shell tests (SC-221 to SC-225) print one `skipped: <shell> not found` line for a missing shell. When `NYCKEL_REQUIRE_SHELLS` names that shell, the test fails instead. In `ci.yml`, both Linux `test` jobs install fish and zsh and require `bash zsh fish`; the variable is added to the `env` list of the network-off command, because `sudo` drops it. The macOS job requires `bash zsh`, and so does the `glibc-231` job: fish 3.1 of Ubuntu 20.04 does not know `--no-config`. A missing bash always fails the test.
- The code names `nyckel` without a path, so nyckel must be in `PATH`.
- `--eval` is an option, not a subcommand: `init` already is a host name (FR-121).

### Out of scope
- [Won't, 3.3] Other shells (`sh`, `dash`, nushell, PowerShell) - not asked for.
- [Won't, 3.3] Removing the setup from a running shell - start a new shell.
- [Won't, 3.3] A symlink or wrapper script named `ssh`, and editing start files or git config.
- [Won't, 3.3] Covering tools that start `ssh` by path or read none of these settings (cron, IDEs without the shell environment, Ansible).

### Risks and assumptions
- Owner-verified on macOS, OpenSSH 10.6: `scp` and `sftp` with `-S nyckel` select mapping mode, also with `-v`; a later `-S` from the user wins; rsync splits `RSYNC_RSH` into words; without `GIT_SSH_VARIANT=ssh` git probes with `-G` and can hide the real error. CI does not check these with real tools (SC-235 is manual).
- Verified 2026-12-28: in fish, `set -q X; or set -gx X v` leaves status 1 when X was unset. BR-49 therefore uses `if not set -q`.
- A `GIT_SSH_VARIANT` that was set without `GIT_SSH_COMMAND` or `GIT_SSH` is overwritten, as the approved design does.
- `--no-git` does not remove variables that a parent shell exported.
- Remote path completion can start `ssh` through nyckel. A locked keychain could then ask to be unlocked at Tab (SC-234).
- A process that outlives its wrapper W (for example a tmux server) is not a command of a wrapper (BR-50 b) and selects entries as in any new shell.

### Open questions
None. The owner approved the card on 2026-12-28 with every proposed default: BR-50 is accepted, the git part is printed by default, the text of BR-37 stays and "Shell setup" is a section of its own, and fish is not required on macOS CI.
