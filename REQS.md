## Feature: Supply SSH passwords from the OS secret store (ssh-pass v0.1 MVP)
status:            ready
priority:          must
version:           1.8
quality-pillars:   5,4,3,4,4,4,4,5
quality-reviewed:  2026-12-11

### Problem Statement

Operators who administer SSH hosts that accept only password authentication (network devices, appliances, hosts where keys cannot be installed) re-type the password for every `ssh`, `scp`, `sftp`, `rsync` or `git` connection, or use `sshpass`, which exposes the password in process arguments, an environment variable or a file. ssh-pass v0.1 lets an operator run OpenSSH and OpenSSH-based tools with the password taken from the operating system's secret store (macOS Keychain, Linux Secret Service), without the password appearing in process arguments, environment variables, files or logs. Each connection gets at most one password attempt with the stored secret: ssh-pass releases the secret at most once per ssh process and stops that ssh process if it asks for a password again (FR-23, BR-13). There are two exceptions, in each of which ssh sends one empty response: the operating system refuses to stop that ssh process (E-37), or a handled signal ends ssh-pass during a release and that ssh process does not end on the SIGTERM that ssh-pass sends it (FR-94, A-21). A wrong stored password therefore cannot cause repeated login attempts or behave like password guessing.

Source: `FEATURES.md`, section "MVP (v0.1)" items 1-8. Later phases (v0.2, v0.3, nice-to-have) and the Non-goals are listed under Out of Scope.

#### Constraints (fixed decisions, not open for change in v0.1)
- C-01: Implementation language Rust (stable toolchain, edition 2024); deliverable is one executable named `ssh-pass`.
- C-02: Platforms are macOS (Keychain) and Linux (Secret Service API). Windows is excluded.
- C-03: Mechanism: wrapper mode sets `SSH_ASKPASS` to the ssh-pass executable, sets `SSH_ASKPASS_REQUIRE=force`, passes only the entry name through the environment, and replaces itself (exec) with `ssh` or with the command after `--`. Askpass mode is started by `ssh` with the prompt in argv[1], obtains the secret from the backend and writes it to stdout. No pseudo-terminal scraping, no expect.
- C-04: Exactly one password attempt per connection; ssh-pass never iterates over several passwords or entries.
- C-05: `SSH_ASKPASS_REQUIRE` exists only in OpenSSH 8.4 and later (verified: present in the 8.4p1 source), so 8.4 is the minimum client version.
- C-06: With `SSH_ASKPASS_REQUIRE=force`, `ssh` sends every prompt to the askpass program, including host-key confirmation, key passphrases, FIDO PIN/presence notices and keyboard-interactive prompts such as OTP codes (`man ssh`: "used for all passphrase input").
- C-09: Local development environment: macOS, OpenSSH 10.6p1 (Homebrew), rustc/cargo 1.91.1.
- C-10: `ssh` exits with the remote command's status, or with 255 if an error occurred (`man ssh`, EXIT STATUS). Because the wrapper replaces itself with the target program, the target's exit status is the final exit status.

#### Verified OpenSSH behaviour
Source: the OpenSSH 10.6p1 and 8.4p1 portable sources, read on 2026-12-11. The E2E suite (NFR-11, NFR-14) re-checks C-07, C-08, C-14 and C-15 at run time.
- C-07: `readpass.c` `ssh_askpass`: ssh reads the askpass output until end of file or 1023 bytes, closes the pipe, then waits for the askpass process to exit; the answer is cut at the first CR or LF. If the askpass process exits non-zero or is killed by a signal, `read_passphrase` returns an empty answer to its caller. Effects: a password or keyboard-interactive prompt sends an empty response to the server; a host-key confirmation counts as "no" (`sshconnect.c` `confirm`); an empty key passphrase skips that key (`sshconnect2.c` `load_identity_file`). Exception: the new-password prompt of a server-requested password change (`Enter <user>@<host>'s new password: `, read with `RP_ALLOW_EOF` in `sshconnect2.c`) receives no answer (NULL), and ssh abandons the password change. Same in 8.4p1 and 10.6p1.
- C-08: OpenSSH 10.6p1 shows keyboard-interactive prompts as `(<user>@<host>) <server prompt>` (`sshconnect2.c` `input_userauth_info_req`). OpenSSH 8.4p1 shows the server prompt unchanged. BR-03 accepts both forms.
- C-11: ssh ignores SIGPIPE from startup (`ssh.c`), and the askpass child inherits the ignored disposition. A write to a closed askpass pipe therefore fails with EPIPE; it does not kill ssh-pass.
- C-12: From starting the askpass process until that process exits, ssh is blocked in `read`/`waitpid` and sends nothing to the server.
- C-13: The 10.6p1 client does not mark itself non-dumpable: `platform_disable_tracing` is called only by `ssh-agent` and `sftp-server`. The executable path of an ssh client process is therefore readable by the same user on Linux. Other versions and distribution patches are not verified; BR-04 f is the fallback.
- C-14: During authentication, ssh keeps the default SIGTERM disposition, unless it inherited SIGTERM as ignored from its parent. `clientloop.c` installs its handler only after authentication, and only when SIGTERM is not ignored. BR-13 therefore escalates to SIGKILL.
- C-15: `NumberOfPasswordPrompts` is counted separately for the `password` and `keyboard-interactive` methods (`sshconnect2.c` `attempt_passwd`, `attempt_kbdint`). It also limits key-passphrase retries. The one-attempt guarantee therefore rests on the release record and the abort (FR-23, BR-13). The injected `NumberOfPasswordPrompts=1` (plain wrapper mode only) just stops ssh from re-asking within one method.
- C-16: ssh starts `ProxyCommand` and `ProxyJump` helpers as `$SHELL -c "exec <command>"` (`sshconnect.c`). A jump-host ssh process therefore has the outer ssh process as its direct parent, except when the ProxyCommand contains several shell commands: then the shell stays in between.

#### Decisions (answered by the project owner on 2026-12-11; former Q1-Q9) and assumptions
- A-01: The problem statement above is derived from FEATURES.md (mechanism and item 7); it is not stated there verbatim.
- A-02 (decided, Q1): A malicious process running as the same OS user is outside the v0.1 threat model. v0.1 guards against accidental release only (BR-03, BR-04). Residual risk: any same-user process can start `ssh` with ssh-pass as askpass against a server it controls and receive the secret.
- A-03 (decided, Q2): ssh-pass-specific exit codes (BR-09) apply only to failures detected before exec and to management commands. An authentication failure is reported by `ssh` itself (exit status 255). When ssh-pass aborts the connection, ssh terminates by SIGTERM (shell status 143) or by SIGKILL (shell status 137).
- A-04 (decided, Q3): A second password prompt from the same ssh process, or a backend failure at prompt time, triggers the abort action (BR-13). The abort terminates the requesting ssh process so that no empty or repeated password reaches the server. Exceptions with one empty response: E-37 and A-21.
- A-05 (decided, Q4): Only the outermost ssh process started under the wrapper receives the secret (BR-04). ssh processes started by another ssh (ProxyJump, ProxyCommand) are delegated to the operator. In generic mode, every outermost ssh process the command starts receives the secret, one attempt each. The secret is not tied to a host: if the command connects to a server other than the intended one, that server receives the password. Decision (1.5): the README documents generic (`--`) mode as for trusted commands only (section "Generic mode (`--`): trusted commands only"); binding an entry to a host is deferred to v0.2 (Out of Scope).
- A-06 (decided, Q5): Password prompt forms are the three listed in BR-03.
- A-07 (decided, Q6): Entry management semantics are as in FR-31 to FR-37 and FR-63, FR-64 (`add` refuses to overwrite, `set` creates or replaces, `rm` without confirmation, `ls` without arguments, no command prints a secret).
- A-08 (decided, Q7): Entry name rule is BR-02.
- A-09 (decided, Q8): Performance budgets NFR-01/NFR-02, platform matrix NFR-08 and MSRV 1.85 (NFR-09).
- A-10 (decided, Q9): The wrapper requests unlocking (FR-41, FR-65) during pre-flight when the store is locked. Where interaction is not possible (E-10), the wrapper exits 4.
- A-11: `SSH_PASS_ENTRY` (entry name only) is not a secret. OpenSSH forwards environment variables to the server only when they match the operator's `SendEnv` configuration.
- A-12: ssh-pass imposes no timeout of its own while an OS unlock or access-confirmation prompt waits for the operator; the server's login grace time is the effective limit.
- A-14: In plain wrapper mode, the injected `NumberOfPasswordPrompts=1` also limits key-passphrase retries to one per key (C-15). This is accepted as a consequence of FEATURES item 4.
- A-15: The abort timing (2000 ms before SIGKILL, 50 ms polling; BR-13) is an engineering default within decision A-04.
- A-16 (accepted residual risk): BR-13 leaves a window between the identity check and the signal. In that window R could be killed by another process and its PID reused, so the signal would reach an unrelated process of the same user. macOS offers no PID-stable process handle, so the window stays open there. Linux kernels before 5.3 have no pidfd either: there ssh-pass signals R with `kill(pid)` after the identity check, and the same window stays open. On Linux 5.3 or later the design closes it (DN-05).
- A-17 (accepted): If a Secret Service provider on a headless Linux session waits for an unavailable prompter instead of dismissing the unlock prompt, ssh-pass waits (A-12) until the operator interrupts it. The CI test SC-87 keeps its fallback (it dismisses the prompt itself and expects exit 4).
- A-18 (accepted residual risk, FR-70): in askpass mode, one transient copy of a secret is held in a buffer that the signal handler of FR-70 does not zero: the buffer returned by the backend read, from the moment the read returns until its content has been copied into the signal-registered release buffer and the buffer has been zeroed. A handled signal (BR-20) in this window still ends the process per FR-72, FR-80 and FR-81, but leaves that copy unzeroed. Mitigation: core dumps are disabled (FR-48), on Linux the process memory is closed to non-root processes of the same user (FR-75), and the handler ends the process with `_exit`, so the copy does not reach a core dump. FR-76 does not cover this buffer, so its memory page can be written to swap and can remain in the swap area after the process has ended. On the success path and every error path the copy is zeroed (FR-47). Documented limitation of v0.1. (Former part (b), closed in 1.5, is under Retired IDs.)
- A-19 (transition, NFR-07): the recorded OpenSSH prompt fixtures (SC-85) are committed after the first nightly run. Until then, SC-27 classifies only the hand-authored fixture built from the BR-03 examples (`tests/fixtures/prompts/spec-examples.txt`).
- A-20 (accepted, FR-79): on macOS, the Keychain's duplicate check is assumed to hold between concurrent `SecItemAdd` calls for the same service and account. v0.1 does not test concurrent `add` on macOS.
- A-21 (accepted residual risk, FR-94): a handled signal in the release state (BR-22 a) ends the bound ssh process R with SIGTERM only, without the SIGKILL escalation of BR-13 f, because the signal handler ends ssh-pass at once instead of waiting for R. An R that does not end on SIGTERM (SIGTERM ignored, C-14) or that ssh-pass fails to signal continues with an empty answer (C-07) and sends one empty response. Without a pidfd (macOS, Linux before 5.3) the window of A-16 between the parent check and `kill` also applies.

#### Terms
| Term | Meaning |
|---|---|
| Entry | A named secret that ssh-pass stores in the backend inside the `ssh-pass` namespace (BR-01). |
| Secret | The password value of an entry. |
| Backend | The OS secret store: macOS Keychain or Linux Secret Service; in tests, the fake backend. |
| Wrapper mode | Invocation with `--pass <entry>`. Plain wrapper mode: no `--` after the entry, target is `ssh`. Generic mode: `--` after the entry, target is the command after `--`. |
| Askpass mode | Invocation by an OpenSSH client through `SSH_ASKPASS` (FR-01). |
| Wrapper process | The ssh-pass process in wrapper mode; after exec its PID and start time belong to the target program. |
| Requesting process (R) | The parent process of an ssh-pass process running in askpass mode. |
| Bound ssh process | A requesting process that satisfies BR-04. |
| Password prompt | A prompt classified as password prompt by BR-03. All other prompts are "other prompts". |
| Release | Writing a secret to stdout in askpass mode (FR-21). |
| Delegation | Answering a prompt through the original askpass program or the terminal instead of the backend (FR-25 to FR-29, FR-51, FR-53, FR-68). |
| Usable original askpass | `SSH_PASS_ORIG_ASKPASS` is non-empty and does not resolve to the ssh-pass executable (BR-17). |
| Resolves to the ssh-pass executable | Defined by BR-17. |
| Start time | Defined by BR-15. |
| Unreadable process information | Defined by BR-16. |
| Boot ID | Defined by BR-18. |
| Handled signal | SIGINT, SIGTERM, SIGHUP or SIGQUIT, unless it was ignored when ssh-pass started (BR-20 a). |
| Display form | The prompt as written to `/dev/tty`, defined by BR-21. |
| Abort | The action defined in BR-13. |
| Pre-flight | The checks the wrapper performs before exec (BR-14). |
| Secret in memory | From the moment ssh-pass's own code holds any byte of a secret (backend read in askpass mode; first input byte in `add`/`set`) until the buffers are zeroed (FR-47). |
| Signal-protected state | Defined by BR-22. |
| Process hardening | Setting the core-dump size limit to 0 (FR-48) and, on Linux, closing the process memory to non-root processes of the same user (FR-75). |
| Concurrent | Two invocations are concurrent if their lifetimes overlap: one starts before the other has exited. |
| Terminal answer | The line read from `/dev/tty` for a delegated prompt (FR-27). It can be a key passphrase or a password, so ssh-pass holds it in the same protected buffer type as a secret: FR-47, FR-76 and FR-91 apply to it. It is not a secret of an entry: it is never stored, and "Secret in memory" does not cover it. |

### Actors
| Actor | Human/System | Description |
|---|---|---|
| Operator | Human | Person who runs ssh-pass in a terminal or script to connect to hosts and to manage entries. |
| OpenSSH client (`ssh`) | System | OpenSSH client version 8.4 or later; starts ssh-pass in askpass mode once per prompt. |
| Wrapped command | System | Program named after `--` (for example `scp`, `sftp`, `rsync`, `git`) that starts OpenSSH `ssh` processes. |
| Backend | System | macOS Keychain (user's default keychain) or a Linux Secret Service provider (for example gnome-keyring, KeePassXC, KWallet). |
| Original askpass program | System | The program the operator had in `SSH_ASKPASS` before ssh-pass replaced the variable; optional. |
| Remote SSH server | System | The host that performs password or keyboard-interactive authentication. |
| Other local program using `SSH_ASKPASS` | System | A non-ssh program that inherits the wrapper environment and calls `SSH_ASKPASS` (for example `git` for HTTPS credentials, `ssh-add`); must never receive a secret. |
| Test harness | System | Automated tests: fake backend, compiled fake `ssh`, pseudo-terminal harness, native-backend CI jobs and the E2E environment (real OpenSSH client and server). |

### Functional Requirements

Primary flow (informative, plain wrapper mode, password authentication):
1. Operator runs `ssh-pass --pass router admin@10.0.0.1`.
2. ssh-pass validates the arguments and the entry name, runs `ssh -V` and confirms OpenSSH >= 8.4, confirms that entry `router` exists (requesting unlock if the store is locked) without reading the secret.
3. ssh-pass sets `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE`, `SSH_PASS_ENTRY`, `SSH_PASS_WRAPPER_PID`, `SSH_PASS_WRAPPER_START`, `SSH_PASS_ORIG_ASKPASS` and replaces itself with `ssh -o NumberOfPasswordPrompts=1 admin@10.0.0.1`.
4. `ssh` asks for host-key confirmation through askpass; ssh-pass classifies the prompt as other prompt and delegates it to the operator's terminal.
5. `ssh` asks `admin@10.0.0.1's password: ` through askpass. ssh-pass classifies it as a password prompt and confirms that the requesting process is the bound ssh process with no prior release. It then creates the release record, reads the secret, delivers it plus LF to stdout, clears the secret from memory and exits 0.
6. `ssh` authenticates; the final exit status is that of `ssh`.

Mode selection
- FR-01 [Must]: When ssh-pass starts with `SSH_PASS_ENTRY` set to a non-empty value and exactly one argument that is not a reserved word (BR-12), ssh-pass shall run in askpass mode with that argument as the prompt text.
- FR-02 [Must]: When FR-01 does not apply and the first argument is `--pass` followed by an entry name, or `--pass=<entry>`, ssh-pass shall run in wrapper mode.
- FR-03 [Must]: When FR-01 does not apply and the first argument is `add`, `set`, `rm` or `ls`, ssh-pass shall run the named entry-management command.
- FR-04 [Should]: When the only argument is `--help` or `-h`, ssh-pass shall write usage text to stdout.
- FR-05 [Should]: When the only argument is `--version` or `-V`, ssh-pass shall write `ssh-pass <major>.<minor>.<patch>` and LF to stdout.

Wrapper mode
- FR-06 [Must]: In wrapper mode and in `add`, `set` and `rm`, ssh-pass shall check the entry name against BR-02 before starting any program or accessing the backend.
- FR-07 [Must]: In wrapper mode, ssh-pass shall determine the OpenSSH version (BR-08) by running `ssh -V`, with `ssh` resolved through `PATH`, before starting the target program.
- FR-08 [Must]: In wrapper mode, ssh-pass shall confirm that the entry exists in the backend without reading the secret, before starting the target program.
- FR-09 [Must]: In plain wrapper mode, ssh-pass shall replace its own process image with the `ssh` executable whose version passed FR-07.
- FR-56 [Must]: In plain wrapper mode, ssh-pass shall pass to `ssh` the arguments `-o`, `NumberOfPasswordPrompts=1`, followed by every argument after the entry name, unchanged and in the original order.
- FR-10 [Must]: In generic mode, ssh-pass shall replace its own process image with the program named by the first argument after `--`, resolved through `PATH`.
- FR-57 [Must]: In generic mode, ssh-pass shall pass to the program every argument after the program name, unchanged and in the original order, with no argument added.
- FR-11 [Must]: The wrapper shall set `SSH_ASKPASS` in the target environment to the absolute path of the running ssh-pass executable with all symbolic links resolved.
- FR-12 [Must]: The wrapper shall set `SSH_ASKPASS_REQUIRE=force` in the target environment.
- FR-13 [Must]: The wrapper shall set `SSH_PASS_ENTRY` in the target environment to the entry name.
- FR-14 [Must]: The wrapper shall set `SSH_PASS_WRAPPER_PID` in the target environment to the decimal PID of the wrapper process.
- FR-67 [Must]: The wrapper shall set `SSH_PASS_WRAPPER_START` in the target environment to the start time (BR-15) of the wrapper process.
- FR-15 [Must]: When the inherited `SSH_ASKPASS` is non-empty and does not resolve to the ssh-pass executable (BR-17), the wrapper shall set `SSH_PASS_ORIG_ASKPASS` in the target environment to the inherited `SSH_ASKPASS` value.
- FR-16 [Must]: When the inherited `SSH_ASKPASS` is unset or empty, the wrapper shall remove `SSH_PASS_ORIG_ASKPASS` from the target environment.
- FR-17 [Must]: When the inherited `SSH_ASKPASS` resolves to the ssh-pass executable (BR-17; ssh-pass started under another ssh-pass), the wrapper shall pass the inherited `SSH_PASS_ORIG_ASKPASS` value to the target unchanged.
- FR-18 [Must]: The wrapper shall pass every environment variable not named in FR-11 to FR-17 or FR-67 to the target program unchanged.

Askpass mode
- FR-19 [Must]: In askpass mode, ssh-pass shall classify the prompt as password prompt or other prompt according to BR-03.
- FR-20 [Must]: In askpass mode, ssh-pass shall determine whether the requesting process is the bound ssh process according to BR-04, and record R's PID and start time for BR-05 and BR-13.
- FR-21 [Must]: When the prompt is a password prompt, the requesting process is the bound ssh process and no release record exists for that process (BR-05), ssh-pass shall write the secret of the entry named by `SSH_PASS_ENTRY`, followed by one LF, to stdout. Exceptions: FR-86, FR-88.
- FR-66 [Must]: ssh-pass shall deliver every release so that an OpenSSH client that reads at most 1023 bytes and then closes the pipe (C-07) receives the complete secret, and ssh-pass still exits 0, for every valid secret length (BR-07).
- FR-22 [Must]: Before reading the secret from the backend for FR-21, ssh-pass shall create the release record for the requesting process (BR-05, BR-10).
- FR-23 [Must]: If a password prompt arrives from a bound ssh process that already has a release record, then ssh-pass shall perform the abort action (BR-13) without reading the backend.
- FR-24 [Must]: If reading the secret for FR-21 fails (E-15 to E-18), then ssh-pass shall perform the abort action (BR-13) with a reason that names the failure.
- FR-58 [Must]: If creating the release record (FR-22) fails (E-19), then ssh-pass shall perform the abort action (BR-13) without reading the backend.
- FR-86 [Must]: If the process hardening (FR-48, FR-75) fails in askpass mode and the prompt is a password prompt from the bound ssh process, then ssh-pass shall perform the abort action (BR-13) with the reason of E-42. Precedence: BR-24.
- FR-87 [Must]: If the process hardening (FR-48, FR-75) fails in askpass mode and FR-86 does not apply, then ssh-pass shall exit 1 without writing to stdout (E-44).
- FR-97 [Must] (split from FR-87 in 1.8): If FR-87 applies, then ssh-pass shall exit before starting the original askpass and before opening `/dev/tty`.
- FR-88 [Must]: If the signal handlers of BR-20 cannot be installed for a release (BR-22 a), then ssh-pass shall perform the abort action (BR-13) with the reason of E-45. Precedence: BR-24.
- FR-95 [Must] (split from FR-86 and FR-88 in 1.8): If FR-86 or FR-88 applies, then ssh-pass shall not create a release record.
- FR-96 [Must] (split from FR-86 and FR-88 in 1.8): If FR-86 or FR-88 applies, then ssh-pass shall not read the backend.
- FR-89 [Must]: If the signal handlers of BR-20 cannot be installed for terminal delegation (BR-22 c), then ssh-pass shall exit 1 without writing to stdout (E-46).
- FR-98 [Must] (split from FR-89 in 1.8): If FR-89 applies, then ssh-pass shall write nothing to `/dev/tty`.
- FR-93 [Must]: If a handled signal (BR-20) arrives while ssh-pass performs the abort action (BR-13), then ssh-pass shall hold the signal until the abort action has completed (BR-13 g) (E-48).
- FR-94 [Must]: If ssh-pass receives a handled signal (BR-20) in the release state (BR-22 a) while the bound ssh process R is still its parent process, then ssh-pass shall send SIGTERM to R before exiting (E-38).
- FR-25 [Must]: When the prompt is an other prompt or the requesting process is not the bound ssh process, and a usable original askpass exists, ssh-pass shall run the program in `SSH_PASS_ORIG_ASKPASS` with the prompt as its only argument. Exception: FR-87.
- FR-101 [Must] (split from FR-25 in 1.8): When ssh-pass runs the original askpass program (FR-25), ssh-pass shall pass it the environment ssh-pass received, including `SSH_ASKPASS_PROMPT`.
- FR-26 [Must]: When delegating to the original askpass program, ssh-pass shall copy that program's stdout to its own stdout unchanged.
- FR-51 [Must]: When delegating to the original askpass program, ssh-pass shall exit with that program's exit status.
- FR-27 [Must]: When the prompt is an other prompt or the requesting process is not the bound ssh process, and no usable original askpass exists, ssh-pass shall write the line read from `/dev/tty` (FR-53), followed by LF, to stdout, unless FR-73, FR-87 or FR-89 applies.
- FR-53 [Must]: Under the conditions of FR-27, ssh-pass shall write the display form (BR-21) of the prompt to `/dev/tty` before reading one line from `/dev/tty`.
- FR-73 [Must]: If the line read from `/dev/tty` for FR-27 is longer than 1023 bytes (LF not counted), then ssh-pass shall refuse it by writing nothing to stdout.
- FR-82 [Must] (split from FR-73 in 1.7): If ssh-pass refuses a terminal answer under FR-73, then ssh-pass shall exit 1 (stderr line per BR-09).
- FR-78 [Must]: If ssh-pass refuses a terminal answer under FR-73, then ssh-pass shall read and discard the rest of that typed line, up to and including its LF or up to end of input, before exiting.
- FR-83 [Must] (split from FR-78 in 1.7): If ssh-pass refuses a terminal answer under FR-73, then ssh-pass shall not read input typed after the LF of that line.
- FR-28 [Must]: When reading from `/dev/tty` for FR-27, ssh-pass shall disable terminal echo, except where FR-68 applies.
- FR-68 [Should]: When the prompt is a host-key confirmation prompt (BR-06), ssh-pass shall read the terminal answer of FR-27 with echo enabled.
- FR-29 [Should]: When `SSH_ASKPASS_PROMPT` equals `none` and no usable original askpass exists, ssh-pass shall write the display form (BR-21) of the prompt and LF to `/dev/tty`. Exceptions: FR-87, FR-89.
- FR-102 [Should] (split from FR-29 in 1.8): Under the conditions of FR-29, ssh-pass shall neither read input nor write to stdout.
- FR-30 [Must]: ssh-pass shall not create, modify or delete a release record for a delegated prompt (except removal of stale records under BR-10 d).

Entry management
- FR-31 [Must]: When `ssh-pass add <entry>` runs and the entry does not exist, ssh-pass shall store the secret read per FR-35/FR-36 as a new entry in the `ssh-pass` namespace.
- FR-79 [Must]: If two or more `ssh-pass add <entry>` calls for the same entry run concurrently, then at most one of them shall store its secret. None storing is permitted (fail closed).
- FR-84 [Must] (split from FR-79 in 1.7, qualified in 1.8): Under the condition of FR-79, every call that has read a valid secret (BR-07), meets no other error case and does not store its secret shall exit 7.
- FR-85 [Must] (split from FR-79 in 1.7): Under the condition of FR-79, a call that exits 7 shall leave no item of its own in the backend.
- FR-32 [Must]: When `ssh-pass set <entry>` runs, ssh-pass shall store the secret read per FR-35/FR-36 under the entry, replacing an existing secret if present.
- FR-33 [Must]: When `ssh-pass rm <entry>` runs and the entry exists, ssh-pass shall delete the entry.
- FR-34 [Must]: When `ssh-pass ls` runs, ssh-pass shall write the names of all entries in the `ssh-pass` namespace to stdout, one name per line terminated by LF, sorted in ascending byte order.
- FR-35 [Must]: When `add` or `set` runs with stdin connected to a terminal, ssh-pass shall write `Secret for <entry>: ` and then `Repeat secret: ` to the terminal, reading one answer after each prompt.
- FR-63 [Must]: ssh-pass shall disable terminal echo while reading both answers of FR-35.
- FR-36 [Must]: When `add` or `set` runs with stdin not connected to a terminal, ssh-pass shall read stdin up to the first LF or end of input.
- FR-64 [Must]: ssh-pass shall remove the terminating LF, and one CR directly before it, from the input read by FR-36.
- FR-37 [Must]: If a management command receives more arguments than its syntax allows (`add`, `set`, `rm`: exactly one entry name; `ls`: none), then ssh-pass shall exit 2 without writing the surplus arguments to any output.
- FR-38 [Should]: ssh-pass shall label each stored item `ssh-pass: <entry>` so that the operator can identify it in Keychain Access or a Secret Service browser.

Backend
- FR-39 [Must]: On macOS, ssh-pass shall store entries as generic password items in the operator's default keychain.
- FR-40 [Must]: On Linux, ssh-pass shall store entries through the Secret Service API in the default collection.
- FR-41 [Must]: On macOS, when the keychain reports that it is locked, ssh-pass shall request unlocking through the system keychain-unlock dialog.
- FR-65 [Must]: On Linux, when the Secret Service reports the default collection as locked, ssh-pass shall call the Secret Service `Unlock` method and wait for the resulting prompt to complete.
- FR-74 [Must]: If `DBUS_SESSION_BUS_ADDRESS` fails the session-bus address rule (BR-23), then the Linux backend shall report the Secret Service as unavailable (E-11, E-17) without connecting to any address it names (NFR-10).
- FR-42 [Must]: ssh-pass shall create, read, modify, delete and list only items in the `ssh-pass` namespace (BR-01).

Secret hygiene
- FR-43 [Must]: ssh-pass shall not place a secret in the arguments of any process it starts.
- FR-44 [Must]: ssh-pass shall not place a secret in its own environment or in the environment of any process it starts.
- FR-45 [Must]: ssh-pass shall not write a secret to any file outside the backend's own storage, including release records and temporary files.
- FR-46 [Must]: ssh-pass shall not write a secret to stderr, and shall write a secret to stdout only as a release (FR-21).
- FR-47 [Must]: ssh-pass shall overwrite with zero bytes every buffer allocated by its own code that held a secret (including both answers of FR-35) or a terminal answer (FR-27) before the buffer is released, on the success path and on every error path. Memory inside OS libraries (Security.framework, libsecret, D-Bus) is outside this requirement.
- FR-48 [Must]: In askpass mode and in `add` and `set`, ssh-pass shall set its core-dump size limit to 0 before reading a secret. Failure: FR-86, FR-87 (askpass mode), FR-92 (`add`/`set`).
- FR-75 [Must]: On Linux, in askpass mode and in `add` and `set`, ssh-pass shall deny non-root processes of the same user read access to its memory, from before it reads a secret until it exits. Failure: FR-86, FR-87 (askpass mode), FR-92 (`add`/`set`).
- FR-92 [Must]: If, in `add` or `set`, the process hardening (FR-48, FR-75) fails or the signal handlers of BR-20 cannot be installed, then ssh-pass shall exit 1 before writing a prompt of FR-35 or reading input (E-43).
- FR-100 [Must] (split from FR-92 in 1.8): If FR-92 applies, then ssh-pass shall store nothing.
- FR-76 [Should]: In askpass mode and in `add` and `set`, ssh-pass shall ask the operating system to exclude from swap every buffer that holds a secret or a terminal answer (FR-27), except the A-18 transient copy.
- FR-77 [Should]: If the operating system refuses a request of FR-76, then ssh-pass shall continue as if the request had succeeded, without a stderr line and without a change of exit status.
- FR-70 [Must]: If ssh-pass receives a handled signal (BR-20) while a secret is in memory (askpass mode, `add`, `set`), then ssh-pass shall zero the buffers of FR-47 before exiting. Exception: in askpass mode, the buffer returned by the backend read, from the moment the read returns until its content has been copied into the signal-registered release buffer (accepted residual risk A-18). Error case: E-38; handler setup failure: FR-88, FR-89, FR-92.
- FR-71 [Must]: If ssh-pass receives a handled signal (BR-20) while it has terminal echo disabled (FR-28, FR-63), then ssh-pass shall restore the terminal echo state before exiting.
- FR-72 [Must]: If ssh-pass receives a handled signal (BR-20) in the signal-protected state of a release or of `add`/`set` (BR-22 a, b), then ssh-pass shall exit with status 128 plus the signal number (SIGHUP 129, SIGINT 130, SIGQUIT 131, SIGTERM 143).
- FR-80 [Must] (split from FR-72 in 1.7, extended to BR-22 c): If ssh-pass receives a handled signal (BR-20) in a signal-protected state (BR-22), then ssh-pass shall write the stderr line of BR-20 c before exiting.
- FR-81 [Must] (split from FR-72 in 1.7): If ssh-pass receives a handled signal (BR-20) in the signal-protected state of a release or of `add`/`set` (BR-22 a, b), then ssh-pass shall exit without storing or releasing the secret.
- FR-90 [Must]: If ssh-pass receives a handled signal (BR-20) during terminal delegation (BR-22 c), then ssh-pass shall exit with status 1 for SIGINT and 128 plus the signal number for SIGHUP (129), SIGQUIT (131) and SIGTERM (143).
- FR-99 [Must] (split from FR-90 in 1.8): If ssh-pass receives a handled signal (BR-20) during terminal delegation (BR-22 c), then ssh-pass shall write nothing to stdout.
- FR-91 [Must]: If ssh-pass receives a handled signal (BR-20) during terminal delegation (BR-22 c), then ssh-pass shall zero the buffer that holds the terminal answer before exiting.

Rationale (informative; moved out of the requirements in 1.7)
- FR-48, FR-75: defence in depth against tools that read process memory or crash dumps, such as crash reporters, core-dump collectors and debuggers attached from the operator's session. They do not bring malicious same-user code into the threat model (A-02).
- FR-73: OpenSSH reads at most 1023 bytes of an askpass answer (C-07), so a longer answer would reach the server cut short; the same limit applies to secrets (BR-07).
- FR-78, FR-83: an unread tail of a refused line stays in the terminal's input queue and reaches the next process that reads the terminal, such as the operator's shell, which would run it as a command.
- FR-86, FR-88: an exit 1 would make ssh send an empty password (C-07); the abort keeps the one-attempt guarantee of the Problem Statement (A-04).
- FR-80: the line tells the operator that ssh-pass, not the server, ended the attempt.
- FR-81: a handled signal is a request to stop; storing or releasing after it would complete an action the operator or the system has cancelled.
- FR-89, FR-98: without the handlers, a signal after the prompt was written would leave echo disabled (FR-71 cannot run) and the typed answer unzeroed (FR-91); refusing before the first write leaves the terminal unchanged.
- FR-90: SIGINT during a terminal read is the operator pressing Ctrl-C at the prompt. It declines the prompt like end of input (E-23) and is reported as an askpass failure (exit 1); 130 stays reserved for an interruption while a secret of an entry is in memory (FR-72). SIGHUP, SIGQUIT and SIGTERM come from outside the prompt (hang-up, kill), so their 128 + n status tells the caller which signal ended ssh-pass.
- FR-91, FR-99: the terminal answer can be a key passphrase or a password (Terms), so it is zeroed like a secret and never written after the signal.
- FR-92, FR-100: without the hardening a crash during input could write the secret to a core dump; without the handlers a signal during input would leave echo disabled and the input unzeroed. Exiting before the first prompt means the operator has typed nothing.
- FR-93, FR-94: ssh waits for askpass (C-12); if askpass dies of a signal before ssh has been stopped, ssh receives no answer and sends an empty password (C-07).
- BR-20 a: an ignored signal cannot end the process, so it exposes no secret and leaves the echo state unchanged; replacing an ignore set by the caller (for example `nohup` or a background job) would turn a deliberately ignored signal into a termination.

Retired IDs (kept for traceability; numbers are not reused)
- FR-49, FR-50, FR-52, FR-54, FR-55, FR-59, FR-60, FR-61, FR-62: retired in 1.3, see BR-19 (success exits 0).
- FR-69: retired in 1.3, see BR-13 c (behaviour) and DN-05 (Linux pidfd mechanism).
- SC-70: retired in 1.3, see SC-69 and SC-83 (observable outcome) and DN-06 (single-write mechanism and its design-level test).
- SC-77: retired in 1.3, see SC-72 (identity check outcome) and DN-05 (design-level test).
- A-13: retired in 1.2, see BR-10 and DN-04.
- A-18 (b): closed in 1.5, moved here in 1.7. In `add`/`set` the secret stays in the signal-registered input buffer until the backend write returns, including any unlock wait of FR-41/FR-65 inside the write; the only other copy is the backend's own (memory inside OS libraries, FR-47, Out of Scope).

### Business Rules
- BR-01: Every entry is stored with service attribute `ssh-pass` and account attribute equal to the entry name. Items with any other service attribute are invisible to ssh-pass.
- BR-02: An entry name is valid if and only if it is 1 to 128 bytes long, consists only of the characters `A-Z a-z 0-9 . _ @ / + -`, and does not start with `-`. `:` is rejected so that v0.3 URI-style names (`op://...`, `pass:...`) stay unambiguous. Invalid name -> exit 2.
- BR-03: A prompt is a password prompt if and only if all of the following hold, otherwise it is an other prompt:
  a. `SSH_ASKPASS_PROMPT` is unset or empty.
  b. Let P be the prompt with trailing space, tab, CR and LF removed and, if present, one leading prefix of the form `(<X>) ` removed, where X contains `@` and no `)`.
  c. P, compared ASCII-case-insensitively, has one of these forms: (1) exactly `password:`; (2) `<X>'s password:` where X is non-empty, contains `@` and contains no whitespace; (3) `password for <X>:` where X is non-empty, contains `@` and contains no whitespace, `'` or `"`.
  Password prompt examples: `admin@10.0.0.1's password: `, `(admin@10.0.0.1) Password: `, `Password:`, `Password for admin@fw.lan:`.
  Other prompt examples: `Enter passphrase for key '/home/a/.ssh/id_ed25519': `, `(admin@h) Verification code: `, `Are you sure you want to continue connecting (yes/no/[fingerprint])? `, `New password: `, `Retype new password: `, `Current password: `, `(current) UNIX password: `, `Enter admin@h's new password: `, `Password for 'https://alice@github.com': `, `Enter PIN for ED25519-SK key /k: `, any prompt with `SSH_ASKPASS_PROMPT=confirm` or `none`.
- BR-04: The requesting process R is the bound ssh process if and only if all of the following hold:
  a. The executable file name of R (BR-16) is `ssh`. argv[0] and the kernel's process name are never used.
  b. `SSH_PASS_WRAPPER_PID` contains a decimal PID W, and `SSH_PASS_WRAPPER_START` contains a start time S_W (BR-15).
  c. R equals W, or W is reached by following parent PIDs (BR-16) upward from R in at most 64 steps (R's parent is step 1).
  d. The start time (BR-15) of the process with PID W equals S_W.
  e. If R differs from W, no process on the parent chain from R's parent up to and including W has executable file name `ssh` (BR-16).
  f. If any process information needed for a. to e. is unreadable (BR-16), R is not bound.
- BR-05: A release record identifies a requesting process by the triple (boot ID (BR-18), PID, start time (BR-15)). At most one release occurs per triple, also when two askpass invocations for the same triple are concurrent.
- BR-06: A prompt is a host-key confirmation prompt if, with trailing whitespace removed, it ends with `(yes/no)?` or `(yes/no/[fingerprint])?`, or starts with `Please type 'yes', 'no' or the fingerprint`.
- BR-07: A secret is valid if and only if it is 1 to 1023 bytes long and contains no NUL (0x00), CR (0x0D) or LF (0x0A) byte (reason: C-07). Invalid secret -> exit 8, nothing stored.
- BR-08: The OpenSSH version is the first match of `OpenSSH_<major>.<minor>` (decimal integers) in the combined stdout and stderr of `ssh -V`. The version is accepted if and only if (major, minor) >= (8, 4), compared numerically with major first. Examples: `OpenSSH_10.6p1` accepted; `OpenSSH_10.0p2` accepted; `OpenSSH_8.4p1` accepted; `OpenSSH_8.3p1` rejected; `OpenSSH_9.9p2, LibreSSL 3.3.6` accepted; `dropbear v2022.83` unrecognised.
- BR-09: Exit codes:

  | Code | Meaning | Emitted by |
  |---|---|---|
  | 0 | Success (BR-19) | management commands, `--help`, `--version`, askpass release and terminal delegation |
  | 1 | Askpass failure or abort, including SIGINT during terminal delegation (FR-90); any failure not covered by another row | askpass mode; any mode |
  | 2 | Usage error, invalid entry name, surplus arguments | all modes |
  | 3 | Entry not found | wrapper pre-flight, `rm` |
  | 4 | Backend locked and not unlocked, or access denied (E-10) | wrapper pre-flight, management commands |
  | 5 | Backend unavailable (E-11) | wrapper pre-flight, management commands |
  | 6 | `ssh` not found, version unrecognised, version below 8.4, or `ssh -V` timed out | wrapper pre-flight |
  | 7 | Entry already exists | `add` |
  | 8 | Invalid secret input (BR-07, confirmation mismatch, end of input before a secret) | `add`, `set` |
  | 126 | Target program found but not executable | wrapper |
  | 127 | Target program not found | wrapper |
  | 129 | SIGHUP in a signal-protected state (FR-72, FR-90) | askpass mode, `add`, `set` |
  | 130 | SIGINT in the signal-protected state of a release or of `add`/`set`, including secret input (FR-72, E-29) | askpass mode, `add`, `set` |
  | 131 | SIGQUIT in a signal-protected state (FR-72, FR-90) | askpass mode, `add`, `set` |
  | 143 | SIGTERM in a signal-protected state (FR-72, FR-90) | askpass mode, `add`, `set` |
  | relayed | Exit status of the original askpass program (FR-51) | askpass delegation |
  | other | After exec: the target program's own exit status (OpenSSH: 255 on connection or authentication error; 143 or 137 seen by the shell after an abort) | target program |

  Every exit status from 1 to 8, 126, 127, 129, 130, 131 or 143 that ssh-pass determines itself comes with at least one stderr line starting with `ssh-pass: `. When ssh-pass relays the original askpass program's exit status (FR-51), it writes nothing to stderr.
- BR-10: Release-record storage:
  a. Records are kept in a per-user record directory. The directory lies under `XDG_RUNTIME_DIR` when that variable holds an absolute path; otherwise under `TMPDIR` when that holds an absolute path; otherwise under the system temporary directory. Exact names are in DN-04.
  b. ssh-pass creates the record directory with mode 0700 if it does not exist. Record creation fails if the record directory itself (its final path component, examined without following a symbolic link) is a symbolic link, is not owned by the operator, or grants any group or other permission. Symbolic links in parent components, such as `/var` -> `/private/var` on macOS, are permitted.
  c. A record holds the identity of BR-05 and the entry name, never a secret. It is at most 256 bytes, and only the operator can read or write it.
  d. During every askpass invocation, ssh-pass deletes a record only when its process is affirmatively gone, that is, if and only if one of the following holds: (1) the operating system reports that no process with the record's PID exists; (2) the process with that PID has a start time (BR-15) different from the record's; (3) the record's boot ID differs from the current boot ID (BR-18), both being readable and non-empty. If the process lookup is inconclusive (any other failure, such as permission denied, resource exhaustion or unparsable data) and (3) does not hold, the record is kept (fail closed: deleting the record of a live process would allow a second release, BR-05). A record whose file name does not parse is kept. If the record directory fails the checks of b., no record is deleted. "No such process" is defined per platform in DN-04.
- BR-11: One wrapper invocation uses exactly one entry (the `--pass` value). In askpass mode ssh-pass reads only the entry named by `SSH_PASS_ENTRY`.
- BR-12: Reserved words that never select askpass mode: `ls`, `-h`, `--help`, `-V`, `--version`. These are exactly the single-argument invocations that are valid outside askpass mode. Every other single argument, including `add`, `set`, `rm`, `--pass` and `--pass=<entry>`, selects askpass mode when `SSH_PASS_ENTRY` is non-empty (FR-01); it is then classified as a prompt (BR-03), for these examples as an other prompt, and delegated (FR-25, FR-27, FR-29).
- BR-13: The abort action, performed in this order, with SIGINT, SIGTERM, SIGHUP and SIGQUIT blocked from before a. until the exit of g. (FR-93):
  a. Write one stderr line `ssh-pass: <reason> (entry '<entry>'); aborting connection`, where `<entry>` is the value of `SSH_PASS_ENTRY` in display form (BR-21, including g).
  b. Close stdout without writing to it.
  c. Identity check: R still matches only if the askpass process's parent PID equals R and R's start time (BR-15) equals the value recorded by FR-20. If R does not match, write `ssh-pass: ssh process <R> already gone; no signal sent` to stderr and continue with g.
  d. Send SIGTERM to R.
  e. Poll every 50 ms for at most 2000 ms. R counts as terminated as soon as the identity check of c. fails.
  f. If R has not terminated after 2000 ms and the identity check of c. still passes, send SIGKILL to R.
  g. Exit 1.
  If sending a signal in d. or f. fails, ssh-pass writes `ssh-pass: could not stop ssh process <R>: <error>` to stderr and continues with g.
  End state: R has terminated, by SIGTERM or at the latest by SIGKILL 2000 ms after SIGTERM. Because R cannot continue before the askpass process exits (C-12), R sends nothing to the server after the abort began. Exception: if signalling fails, R continues after g. with an empty answer (C-07). Accepted residual risk: the window between the identity check and the signal on macOS and on Linux kernels before 5.3, where the signal is sent with `kill(pid)` (A-16).
- BR-14: Wrapper pre-flight order: (1) argument and entry-name validation, (2) OpenSSH version check, (3) backend existence check including unlock request, (4) exec. A failure at one step prevents all later steps.
- BR-15: Start time of a process: the creation time of the process as reported by the operating system, at the operating system's native resolution, in a textual form fixed per platform (DN-01). A process keeps its start time across exec, so the wrapper's start time equals the target program's. Two start times are equal if and only if their textual forms are byte-identical. Both are always produced the same way on the same platform, so no unit conversion occurs.
- BR-16: Process information:
  - The executable path of a process is the path of its executable file as reported by the operating system (sources: DN-02). If the operating system marks the file as deleted, the marker is removed. The executable file name is the last path component of that path.
  - The parent PID is the value the operating system reports.
  - Process information is unreadable when the operating-system query fails (process gone, permission denied, including Linux processes marked non-dumpable) or returns a value that cannot be parsed.
- BR-17: A path value resolves to the ssh-pass executable if and only if its canonical path equals the canonical path of the running ssh-pass executable. The canonical path is taken after `PATH` lookup when the value contains no `/`, with all symbolic links resolved. A value that cannot be resolved does not resolve to the ssh-pass executable.
- BR-18: Boot ID: a value that identifies the current boot of the machine, differs between boots, and stays the same for the whole boot, also when the wall clock is changed (sources: DN-03).
- BR-19: Success exit: when ssh-pass completes any of the following without error, it exits 0: usage text (FR-04), version (FR-05), release (FR-21), terminal delegation (FR-27), notification (FR-29), `add` (FR-31), `set` (FR-32), `rm` (FR-33), `ls` (FR-34).
- BR-20: Signals in a signal-protected state (BR-22; FR-70 to FR-72, FR-80, FR-81, FR-90, FR-91):
  a. SIGINT, SIGTERM, SIGHUP and SIGQUIT are handled signals, except a signal whose disposition was "ignore" (SIG_IGN) when ssh-pass started. Such a signal stays ignored for the whole run: it does not end ssh-pass and does not trigger FR-70 to FR-72, FR-80, FR-81, FR-90 or FR-91.
  b. When a signal-protected state (BR-22) ends, ssh-pass restores the disposition each handled signal had before that state began.
  c. The stderr line of FR-80 is `ssh-pass: terminated by SIGHUP`, `ssh-pass: interrupted by SIGINT`, `ssh-pass: terminated by SIGTERM` or `ssh-pass: terminated by SIGQUIT`, matching the signal.
- BR-21: Display form of a prompt (FR-29, FR-53) and of the entry name in the abort line (BR-13 a). The prompt text can come from the remote server (keyboard-interactive), and `SSH_PASS_ENTRY` is not validated before the abort line (E-18), so control characters that could move the cursor, clear or overwrite text already on the screen, or start a terminal control sequence are made visible. TAB and LF are kept in prompts so that a prompt keeps its layout; a server can therefore still start a new line that looks like a local prompt, but cannot change or hide text already shown:
  a. A byte sequence that is not valid UTF-8 is replaced by U+FFFD, one per maximal invalid subsequence.
  b. TAB (U+0009) and LF (U+000A) are kept.
  c. Every other C0 control (U+0000 to U+001F) is shown in caret form: `^` followed by the character whose code is the control's code plus 0x40 (NUL `^@`, BEL `^G`, CR `^M`, ESC `^[`).
  d. DEL (U+007F) is shown as `^?`.
  e. A C1 control (U+0080 to U+009F) is shown as `?`.
  f. Every other character is kept.
  g. In the abort line (BR-13 a), LF is also shown in caret form (`^J`), so that the diagnostic stays one line.
  Prompt classification (BR-03, BR-06) and the argument passed to the original askpass (FR-25) use the raw prompt bytes, never the display form.
- BR-22: Signal-protected states, in which ssh-pass catches handled signals (BR-20):
  a. Release: from the successful signal-handler setup that follows the binding decision (FR-20) for a password prompt from the bound ssh process and precedes the release-record creation (FR-22), until the release (FR-21) has completed or an abort (BR-13) begins. In this state a handled signal also ends R (FR-94).
  b. `add`/`set`: from the signal-handler setup that follows the process hardening (FR-48, FR-75) and precedes the first prompt of FR-35 or the first read of stdin (FR-36), until the backend write has returned.
  c. Terminal delegation: from the signal-handler setup directly after `/dev/tty` has been opened for FR-27 or FR-29, until the answer has been written to stdout (FR-27), the notice has been written to `/dev/tty` (FR-29), or the delegation has failed.
  Outside these states and outside an abort, SIGINT, SIGTERM, SIGHUP and SIGQUIT keep the disposition ssh-pass inherited. Every abort (BR-13), including those of FR-86 and FR-88, runs outside the signal-protected states, with the handled signals blocked (FR-93).
- BR-23: Session-bus address rule (FR-74): `DBUS_SESSION_BUS_ADDRESS` passes if and only if it is unset, empty, or a `;`-separated list of one or more addresses that all start with `unix:`.
- BR-24: Order of the askpass checks for a password prompt from the bound ssh process. The first check that fails decides; no later step runs:
  1. Process hardening (FR-48, FR-75): failure -> FR-86 (E-42).
  2. Signal-handler setup (BR-22 a): failure -> FR-88 (E-45).
  3. `SSH_PASS_ENTRY` against BR-02: violation -> FR-24 (E-18).
  4. Release-record creation (FR-22): an existing record -> FR-23 (E-14); any other failure -> FR-58 (E-19).
  5. Backend read: failure -> FR-24 (E-15 to E-17).
  Then the release (FR-21).

### Inputs
| Name | Type | Required | Constraints |
|---|---|---|---|
| `--pass <entry>` / `--pass=<entry>` | CLI argument, string | Yes (wrapper mode) | First argument; entry name per BR-02 |
| ssh arguments | CLI arguments, strings | Yes, >= 1 (plain wrapper mode) | Passed to `ssh` unchanged (FR-56) |
| `--` and command | CLI arguments, strings | Yes, >= 1 after `--` (generic mode) | First argument after `--` resolved through `PATH` |
| Management command | CLI arguments | Yes (management) | `add <entry>`, `set <entry>`, `rm <entry>`, `ls` |
| Prompt | argv[1], byte string | Yes (askpass mode) | Supplied by `ssh`; classified per BR-03 |
| `SSH_PASS_ENTRY` | Environment, string | Yes (askpass mode) | Entry name per BR-02 |
| `SSH_PASS_WRAPPER_PID` | Environment, decimal integer | No | Missing or non-numeric -> not bound (BR-04 b) |
| `SSH_PASS_WRAPPER_START` | Environment, string (BR-15 textual form) | No | Missing or mismatching -> not bound (BR-04 b, d) |
| `SSH_PASS_ORIG_ASKPASS` | Environment, path string | No | Used only when it is a usable original askpass |
| `SSH_ASKPASS_PROMPT` | Environment, string | No | Set by `ssh`: unset, `confirm` or `none` |
| `SSH_ASKPASS` (inherited) | Environment, path string | No | Read by the wrapper for FR-15 to FR-17 |
| `PATH` | Environment, string | Yes (wrapper mode) | Used to resolve `ssh`, the generic-mode command and BR-17 |
| `XDG_RUNTIME_DIR`, `TMPDIR` | Environment, path strings | No | Select the record directory (BR-10 a) |
| Secret input | Terminal or stdin, bytes | Yes (`add`, `set`) | Valid per BR-07 |
| Terminal answer | `/dev/tty` line, bytes | Yes (terminal delegation, FR-27) | A line ends at its LF or, after at least one byte, at end of input; at most 1023 bytes, LF not counted (FR-73); a longer line is discarded up to its LF (FR-78) |
| `DBUS_SESSION_BUS_ADDRESS` | Environment, string | No (Linux backend) | Unset or empty: the D-Bus client's default session bus; otherwise every `;`-separated address starts with `unix:` (BR-23, FR-74) |
| `ssh -V` output | stdout + stderr of child, text | Yes (wrapper mode) | Parsed per BR-08; child must exit within 5 s |
| Backend items | OS secret store | n/a | Only `ssh-pass` namespace (BR-01) |
| Process information | OS process table | Yes (askpass mode) | BR-15, BR-16; boot ID per BR-18 |
| Signals SIGINT, SIGTERM, SIGHUP, SIGQUIT | OS signals | No | Caught only in a signal-protected state (BR-22): FR-70 to FR-72, FR-80, FR-81, FR-90, FR-91; a signal ignored when ssh-pass started stays ignored (BR-20 a) |

### Outputs
| Name | Type | Constraints |
|---|---|---|
| Target program start | exec of `ssh` or the generic-mode command | Same PID and start time as the wrapper; arguments per FR-56/FR-57 |
| Target environment | Environment variables | FR-11 to FR-18, FR-67; never contains a secret |
| Released secret | stdout bytes in askpass mode | Secret + one LF, delivered completely (FR-21, FR-66) |
| Delegated answer | stdout bytes in askpass mode | Original askpass stdout unchanged (FR-26) or terminal line of at most 1023 bytes + LF (FR-27, FR-73) |
| Terminal prompt text | `/dev/tty` | FR-29, FR-35, FR-53; delegated prompts (FR-29, FR-53) in display form (BR-21) |
| Diagnostics | stderr text | Lines prefixed `ssh-pass: ` (BR-09); never contain a secret or a rejected surplus argument; an unvalidated entry name appears only in display form (BR-13 a) |
| Exit status | integer | BR-09, BR-19 |
| Entry list | stdout text | FR-34 |
| Backend items | OS secret store | Created, replaced, deleted per FR-31 to FR-33 |
| Release records | Records in a private directory | BR-05, BR-10; no secret |
| SIGTERM / SIGKILL to the requesting ssh process | signals | Only by the abort action (BR-13) |

### Error Cases
| ID | Condition | Expected behaviour |
|---|---|---|
| E-01 | FR-01 does not apply (`SSH_PASS_ENTRY` unset or empty, a reserved word, or other than exactly one argument), and the arguments match no other mode or `--pass` has no value | Usage message on stderr, exit 2; no backend access, no program started |
| E-02 | Entry name violates BR-02 (wrapper, `add`, `set`, `rm`) | Exit 2 before version check and backend access |
| E-03 | Plain wrapper mode with no argument after the entry name | Exit 2; `ssh` not started |
| E-04 | Generic mode with no argument after `--` | Exit 2 |
| E-05 | `ssh` not found through `PATH` | Exit 6, stderr names the missing `ssh` |
| E-06 | `ssh -V` output contains no `OpenSSH_<major>.<minor>` | Exit 6, stderr quotes the first line of the output |
| E-07 | OpenSSH version below 8.4 | Exit 6, stderr states the found version and the minimum 8.4 |
| E-08 | `ssh -V` has not exited after 5 s | ssh-pass kills the child, exits 6 |
| E-09 | Entry does not exist at pre-flight | Exit 3, stderr names the entry; target not started |
| E-10 | Backend locked and unlock not completed, or access denied (pre-flight, management). Covers: the operator cancels or denies; interaction is not possible (macOS returns `errSecInteractionNotAllowed`; on Linux the unlock prompt completes as dismissed or cannot be created; see A-17 for a provider that waits instead); the operator denies access to the item (macOS `errSecAuthFailed` or `errSecUserCanceled`) | Exit 4, stderr line; nothing changed in the backend; target not started |
| E-11 | Backend unavailable (pre-flight, management). Linux: no D-Bus session bus, a `DBUS_SESSION_BUS_ADDRESS` that fails BR-23 (FR-74), no `org.freedesktop.secrets` service, or D-Bus error `org.freedesktop.DBus.Error.NoReply` / `org.freedesktop.DBus.Error.Timeout`. macOS: any keychain error other than item-not-found and the errors of E-10 | Exit 5, stderr names the backend |
| E-12 | Target program not found | Exit 127, stderr line `ssh-pass: <program>: not found` |
| E-13 | Target program found but not executable | Exit 126, stderr line naming the program and the OS error |
| E-14 | Second password prompt from a bound ssh process that already has a release record | Abort (BR-13); backend not read |
| E-15 | Askpass: entry not found at prompt time (deleted after pre-flight, or generic-mode race) | Abort with reason `entry not found` |
| E-16 | Askpass: backend locked and unlock not completed, or access denied (E-10 definitions) | Abort with reason `backend locked or access denied` |
| E-17 | Askpass: backend unavailable (E-11 definitions) | Abort with reason `backend unavailable` |
| E-18 | Askpass: `SSH_PASS_ENTRY` violates BR-02 | Abort with reason `invalid entry name`, the entry shown in display form (BR-13 a, BR-21); backend not read |
| E-19 | Askpass: release record cannot be created (directory not writable, disk full, BR-10 b ownership/permission/symbolic-link violation, current boot ID unreadable (BR-18)) | Abort with reason `cannot record attempt`; backend not read (fail closed) |
| E-20 | Askpass: writing to stdout fails (pipe closed; EPIPE per C-11) | Secret buffer zeroed, stderr line, exit 1 |
| E-21 | Askpass: original askpass program cannot be started | Stderr line, no stdout, exit 1; no terminal fallback |
| E-22 | Askpass: `/dev/tty` cannot be opened for a delegated prompt | Stderr line, no stdout, exit 1. OpenSSH then uses an empty answer (C-07): host-key confirmation counts as "no", a key passphrase prompt skips the key, a password or keyboard-interactive prompt sends an empty response |
| E-23 | Askpass: end of input before the first byte of the line, or SIGINT, while reading `/dev/tty` for terminal delegation | Terminal echo state restored, stderr line (for SIGINT the BR-20 c line), no stdout, exit 1 (for SIGINT: FR-90) |
| E-24 | Askpass: password prompt from a requesting process that is not bound. Covers: a non-ssh parent such as `git`; a renamed ssh executable; argv[0] spoofed as `ssh`; a nested ssh (ProxyJump), also with a shell in between; a parent chain longer than 64 steps; missing or invalid `SSH_PASS_WRAPPER_PID`/`SSH_PASS_WRAPPER_START`; W's start time differs (PID reuse); unreadable process information | Delegated per FR-25/FR-27; backend not read |
| E-25 | `add` for an existing entry | Exit 7; stored secret unchanged |
| E-26 | `rm` for a missing entry | Exit 3 |
| E-27 | `add`/`set` on a terminal: the two answers differ | Exit 8; nothing stored |
| E-28 | `add`/`set`: secret violates BR-07, or end of input before any byte | Exit 8; nothing stored |
| E-29 | `add`/`set`: SIGINT during terminal input, including at the first prompt before any byte is typed (BR-22 b) | Echo restored, stderr line of BR-20 c, nothing stored, exit 130 (FR-71, FR-72, FR-80, FR-81) |
| E-30 | Management command with surplus arguments | Exit 2; surplus arguments not echoed |
| E-31 | Two concurrent askpass invocations for the same bound ssh process | At most one release (BR-05); the other aborts per E-14 |
| E-32 | `SSH_PASS_ORIG_ASKPASS` resolves to the ssh-pass executable | Not a usable original askpass; terminal fallback (FR-27) |
| E-33 | Server rejects the released password and offers no other password method (password-only server; plain wrapper mode with NumberOfPasswordPrompts=1) | Target `ssh` exits 255; status unchanged. If the server offers another password method, the next password prompt is aborted (E-14) |
| E-34 | Stale release records exist: the OS reports no such process, the PID is reused with another start time, or the record is from another boot (including a macOS record written with the boot ID format of spec 1.4 and earlier, DN-03) | Deleted during the next askpass invocation (BR-10 d); a reused PID is treated as a new process |
| E-35 | Abort: R ignores or blocks SIGTERM | SIGKILL after 2000 ms (BR-13 f); askpass exits 1 |
| E-36 | Abort: R is gone or its identity changed before a signal is sent | No signal sent, stderr line, exit 1 (BR-13 c) |
| E-37 | Abort: sending SIGTERM or SIGKILL fails | Stderr line `could not stop ssh process`, exit 1; R continues with an empty answer (C-07) |
| E-38 | A handled signal (SIGINT, SIGTERM, SIGHUP or SIGQUIT; BR-20) in the signal-protected state of a release or of `add`/`set` (BR-22 a, b) | Buffers that hold a secret zeroed (except the A-18 transient copy), echo restored if disabled, stderr line of BR-20 c, nothing stored or released, exit 128 + signal number (FR-70 to FR-72, FR-80, FR-81). In the release state (BR-22 a), SIGTERM is first sent to R if R is still the parent process (FR-94; no SIGKILL, A-21). A signal that was ignored when ssh-pass started stays ignored (BR-20 a) |
| E-39 | Askpass: the terminal answer for a delegated prompt is longer than 1023 bytes (FR-73) | The rest of the typed line up to its LF is read and discarded (FR-78), terminal echo state restored, stderr line, no stdout, exit 1. OpenSSH then uses an empty answer (C-07) |
| E-40 | Askpass: the process lookup for a release record's PID fails for a reason other than "no such process" (permission denied, resource exhaustion, unparsable data) | Record kept unless its boot ID differs from the current one (BR-10 d); no stderr line; the invocation continues |
| E-41 | `add` runs concurrently with another `add` for the same entry, each call with a valid secret (BR-07) and no other error case | At most one call stores and exits 0; every other call exits 7 and leaves no item of its own (FR-79, FR-84, FR-85). All calls exiting 7 with nothing stored is permitted (Linux, DN-09); a later `add` stores. A call that meets another error case exits with that case's status (for example 2, 4, 5, 8 or 130) |
| E-42 | Askpass: process hardening fails, that is, the core-dump limit cannot be set to 0 (FR-48) or, on Linux, the process cannot be made non-dumpable (FR-75), and the prompt is a password prompt from the bound ssh process | Abort (BR-13) with reason `cannot disable core dumps: <cause>` (`<cause>`: the operating system's error description); backend not read; no release record created (FR-86, FR-95, FR-96) |
| E-43 | `add`/`set`: the core-dump limit cannot be set to 0 (FR-48), on Linux the process cannot be made non-dumpable (FR-75), or the signal handlers of BR-20 cannot be installed | Stderr line `ssh-pass: cannot disable core dumps: <cause>` (first two conditions) or `ssh-pass: cannot install the signal handlers: <cause>` (`<cause>`: the operating system's error description), exit 1, before the prompts of FR-35 are written and before any input is read; nothing stored (FR-92, FR-100) |
| E-44 | Askpass: process hardening fails (conditions of E-42) and the prompt is an other prompt or comes from a process that is not bound | Stderr line `ssh-pass: cannot disable core dumps: <cause>`, no stdout, exit 1; the original askpass is not started and `/dev/tty` is not opened. OpenSSH then uses an empty answer (C-07) (FR-87, FR-97) |
| E-45 | Askpass: the signal handlers of BR-20 cannot be installed before a release (password prompt from the bound ssh process, BR-22 a) | Abort (BR-13) with reason `cannot install the signal handlers: <cause>`; backend not read; no release record created (FR-88, FR-95, FR-96) |
| E-46 | Askpass: the signal handlers of BR-20 cannot be installed for terminal delegation (BR-22 c) | Stderr line `ssh-pass: cannot install the signal handlers: <cause>`, no stdout, nothing written to `/dev/tty`, exit 1. OpenSSH then uses an empty answer (C-07) (FR-89, FR-98) |
| E-47 | Askpass: SIGHUP, SIGTERM or SIGQUIT during terminal delegation (BR-22 c) | Answer buffer zeroed, terminal echo state restored if echo was disabled, stderr line of BR-20 c, no stdout, exit 129, 143 or 131 (FR-71, FR-80, FR-90, FR-91, FR-99). OpenSSH then uses an empty answer (C-07) |
| E-48 | Askpass: a handled signal (BR-20) arrives during the abort action (BR-13) | The signal is held and does not end ssh-pass; the abort completes (SIGTERM to R, SIGKILL after 2000 ms if needed) and exits 1; no BR-20 c line (FR-93) |

### Acceptance Criteria

Test fixtures used below:
- Timing: every scenario runs under a test timeout of 30 s. Scenarios state a tighter time bound only where a requirement defines one (E-08, BR-13 e/f).
- Fake backend: test backend available only in builds with the cargo feature `test-backend` (NFR-05), and selected when `SSH_PASS_TEST_BACKEND` holds the absolute path of a state file. All ssh-pass processes of one test share that state file, using an exclusive advisory lock per operation. The backend is preloaded with entry `router`, whose secret is the canary `canary-7f3a9c`. It counts `exists`, `read`, `write`, `delete`, `list` and `unlock` operations, per entry name. It can be configured to report locked (unlock succeeds or is cancelled) or unavailable, and to block in `read` until a file `<state file>.go` exists. The state file is the test's secret store; it is excluded from the file scan of SC-66 and never exists in release builds.
- Release records: tests set `XDG_RUNTIME_DIR` (Linux) or `TMPDIR` (macOS) to a fresh temporary directory and locate records through DN-04.
- fake-ssh: a compiled test executable (not a script, because BR-04 reads the executable path, which for a script is the interpreter) whose file name is `ssh`, first in `PATH`.
  - With `-V` it writes a configurable version string (default `OpenSSH_10.6p1, OpenSSL 4.1.0 23 Oct 2026`) to stderr and exits 0.
  - Otherwise it records its PID, start time, executable path, argv and environment.
  - It runs `$SSH_ASKPASS` once per configured prompt (with configurable `SSH_ASKPASS_PROMPT`), reading the output exactly as C-07 describes: at most 1023 bytes until end of file, close the pipe, wait for exit, cut at the first CR or LF, and record an empty answer on non-zero exit or signal. It records the answer and the exit status.
  - Options: ignore SIGTERM, or catch it and record its arrival time (otherwise the default disposition applies, and the harness observes the terminating signal); start a child fake-ssh directly or through `/bin/sh -c "<child>; true"`; exit right after starting askpass without waiting ("orphan"); on Linux mark itself non-dumpable or delete its own executable file before running askpass; "self-bind", which sets `SSH_PASS_WRAPPER_PID`/`SSH_PASS_WRAPPER_START` to its own values.
  - Copies of the same binary named `ssh2` or `notssh` (optionally started with argv[0] = `ssh`) are used for BR-04 a.
- chain: a compiled helper; `chain N <program> [args]` starts itself N times nested, and the innermost level replaces itself with `<program>`. In generic mode W execs `chain` and is its outermost level, so `<program>` reaches W in N parent steps, with N-1 chain processes in between. Used for BR-04 c.
- fake-scp / fake-git: compiled test executables named `scp` / `git` that record argv and environment and start fake-ssh (or, for fake-git, run `$SSH_ASKPASS` directly).
- orig-askpass: test executable that records argv[1] and `SSH_ASKPASS_PROMPT`, writes `orig-answer` + LF and exits with a configurable status (default 0).
- pty harness: runs a process under a pseudo-terminal, types input, sends signals and records terminal output and the ECHO flag (test-only).
- Label `[unit (design)]`: the scenario runs as a unit test through an internal seam. Its Given and When name design elements (types, routing decisions, replaced operating-system calls); its Then states the outcome that the seam reports.
- E2E environment (NFR-11, NFR-14): a Linux container with three OpenSSH servers, all logging at `LogLevel VERBOSE` to files:
  - `sshd-pw` (port 2201: `UsePAM no`, password authentication only);
  - `sshd-ki` (port 2202: `UsePAM yes`, keyboard-interactive and password authentication);
  - `sshd-jump` (port 2203: password authentication, TCP forwarding allowed).

  Test users with fixed passwords: `admin` (secret `canary-7f3a9c`), `jumpuser` (`jump-pw-1`), `longuser` (1023-byte password of `a`). Clients: the distribution's OpenSSH (every pull request, NFR-11) and OpenSSH 8.4p1 built from source (nightly and before each release, NFR-14). The client's `known_hosts` is pre-populated with the host keys of all three servers. ssh-pass in E2E runs with the fake backend.

Mode selection
```
Scenario SC-01: Askpass mode delegates an other prompt to the original askpass (FR-01, FR-25, FR-26, FR-51)
  Given SSH_PASS_ENTRY=router and SSH_PASS_ORIG_ASKPASS points to orig-askpass
  When fake-ssh runs ssh-pass as askpass with prompt "Enter passphrase for key '/k': "
  Then orig-askpass records argv[1] = "Enter passphrase for key '/k': "
  And ssh-pass stdout = "orig-answer\n" and exit status = 0
  And the fake backend read count = 0

Scenario SC-02: Reserved word is not treated as a prompt (FR-01, BR-12, BR-19)
  Given SSH_PASS_ENTRY=router and the fake backend contains only entry "router"
  When the operator runs "ssh-pass ls"
  Then stdout = "router\n" and exit status = 0

Scenario SC-03: Wrapper mode with --pass=<entry> form (FR-02)
  When the operator runs "ssh-pass --pass=router admin@10.0.0.1"
  Then fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1", "admin@10.0.0.1"]

Scenario Outline SC-04: Usage errors (E-01)
  Given SSH_PASS_ENTRY is unset
  When the operator runs "ssh-pass <args>"
  Then exit status = 2 and stderr starts with "ssh-pass: "
  And fake-ssh records no invocation (not even -V) and the fake backend operation count = 0
  Examples: <args> = "foo" | "--pass" | "" (no arguments) | "get router"

Scenario SC-05: Help (FR-04, BR-19)
  When the operator runs "ssh-pass --help"
  Then stdout contains "--pass" and "add" and exit status = 0

Scenario SC-06: Version (FR-05, BR-19)
  When the operator runs "ssh-pass --version"
  Then stdout matches "^ssh-pass [0-9]+\.[0-9]+\.[0-9]+\n$" and exit status = 0

Scenario SC-103: A non-reserved single argument is a prompt when SSH_PASS_ENTRY is set (FR-01, BR-12)
  Given SSH_PASS_ENTRY=router and SSH_PASS_ORIG_ASKPASS points to orig-askpass
  When the operator runs "ssh-pass add" (no entry name)
  Then orig-askpass records argv[1] = "add", ssh-pass stdout = "orig-answer\n" and exit status = 0
  And the fake backend operation count = 0
```

Wrapper mode
```
Scenario Outline SC-07: Invalid entry name is rejected before anything else (FR-06, E-02, BR-02, BR-14)
  When the operator runs "<command>"
  Then exit status = 2
  And fake-ssh records no -V invocation and the fake backend operation count = 0
  Examples: "ssh-pass --pass 'bad name' h" | "ssh-pass --pass -x h" | "ssh-pass --pass op://vault/x h"
          | "ssh-pass set ''" | "ssh-pass add <129 x 'a'>" | "ssh-pass rm 'tab\there'"

Scenario SC-08: Entry name boundary accepted (BR-02)
  When the operator runs "ssh-pass set <128 x 'a'>" with stdin "pw\n"
  Then exit status = 0 and the fake backend contains an entry with that 128-byte name

Scenario SC-09: Plain wrapper argv and process replacement (FR-09, FR-56)
  When the operator runs "ssh-pass --pass router -p 2222 admin@10.0.0.1 uptime"
  Then fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1", "-p", "2222", "admin@10.0.0.1", "uptime"]
  And fake-ssh's recorded PID = the value of its SSH_PASS_WRAPPER_PID
  And fake-ssh's executable path = the path that answered "ssh -V"

Scenario SC-10: Injected option precedes a user-supplied NumberOfPasswordPrompts (FR-56)
  When the operator runs "ssh-pass --pass router -o NumberOfPasswordPrompts=3 h"
  Then fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1", "-o", "NumberOfPasswordPrompts=3", "h"]

Scenario SC-11: Generic mode argv (FR-10, FR-57)
  When the operator runs "ssh-pass --pass router -- scp -P 2222 f admin@h:/tmp/"
  Then fake-scp records argv[1..] = ["-P", "2222", "f", "admin@h:/tmp/"]
  And fake-scp's recorded PID = the value of its SSH_PASS_WRAPPER_PID

Scenario SC-12: SSH_ASKPASS is the resolved absolute executable path (FR-11)
  Given ssh-pass is invoked through a relative symbolic link "./bin/sp" pointing to the built executable
  When the operator runs "./bin/sp --pass router h"
  Then fake-ssh records SSH_ASKPASS = the canonical absolute path of the built executable

Scenario SC-13: Askpass control variables (FR-12, FR-13, FR-14, FR-67, BR-15)
  Given SSH_ASKPASS_REQUIRE=never in the operator environment
  When the operator runs "ssh-pass --pass router h"
  Then fake-ssh records SSH_ASKPASS_REQUIRE = "force", SSH_PASS_ENTRY = "router"
  And SSH_PASS_WRAPPER_PID = fake-ssh's own PID in decimal
  And SSH_PASS_WRAPPER_START = fake-ssh's own start time in the BR-15 textual form

Scenario SC-14: Original askpass is preserved (FR-15)
  Given SSH_ASKPASS=/usr/local/bin/my-askpass
  When the operator runs "ssh-pass --pass router h"
  Then fake-ssh records SSH_PASS_ORIG_ASKPASS = "/usr/local/bin/my-askpass"

Scenario Outline SC-15: Stale original-askpass value is removed (FR-16)
  Given SSH_ASKPASS is <state> and SSH_PASS_ORIG_ASKPASS=/stale/path
  When the operator runs "ssh-pass --pass router h"
  Then fake-ssh's environment has no SSH_PASS_ORIG_ASKPASS
  Examples: <state> = unset | ""

Scenario SC-16: Nested wrapper keeps the operator's original askpass (FR-17, BR-17)
  Given SSH_ASKPASS = a symbolic link to the ssh-pass executable and SSH_PASS_ORIG_ASKPASS=/usr/local/bin/my-askpass
  When the operator runs "ssh-pass --pass router h"
  Then fake-ssh records SSH_PASS_ORIG_ASKPASS = "/usr/local/bin/my-askpass"

Scenario SC-17: Other environment variables pass unchanged (FR-18)
  Given FOO=bar, LANG=sv_SE.UTF-8 and DISPLAY=:0 in the operator environment
  When the operator runs "ssh-pass --pass router h"
  Then fake-ssh records FOO=bar, LANG=sv_SE.UTF-8 and DISPLAY=:0
  And the set of variable names differs from the operator's only by FR-11 to FR-16 and FR-67

Scenario SC-18: Missing destination (E-03)
  When the operator runs "ssh-pass --pass router"
  Then exit status = 2 and fake-ssh records no non -V invocation

Scenario SC-19: Missing command after -- (E-04)
  When the operator runs "ssh-pass --pass router --"
  Then exit status = 2

Scenario Outline SC-20: OpenSSH version check (FR-07, BR-08, E-05..E-08)
  Given fake-ssh is configured as <ssh>
  When the operator runs "ssh-pass --pass router h"
  Then exit status = <code>
  And when <code> = 6, stderr contains <text>, the fake backend operation count = 0 and no target was started
  Examples:
    | <ssh>                                        | <code>      | <text>            |
    | not on PATH                                  | 6           | "ssh"             |
    | -V prints "OpenSSH_8.3p1, OpenSSL 1.1.1w"    | 6           | "8.3" and "8.4"   |
    | -V prints "OpenSSH_8.4p1, OpenSSL 1.1.1w"    | exec, 0     | -                 |
    | -V prints "OpenSSH_10.0p2, OpenSSL 3.0.0"    | exec, 0     | -                 |
    | -V prints "OpenSSH_9.9p2, LibreSSL 3.3.6"    | exec, 0     | -                 |
    | -V prints "dropbear v2022.83"                | 6           | "dropbear"        |
    | -V sleeps 30 s                               | 6 within 6 s, child no longer running | "timed out" |

Scenario SC-21: Missing entry at pre-flight (FR-08, E-09)
  When the operator runs "ssh-pass --pass nosuch h"
  Then exit status = 3 and stderr contains "nosuch" and no target was started

Scenario SC-22: Pre-flight never reads the secret (FR-08)
  Given fake-ssh is configured with no prompts
  When the operator runs "ssh-pass --pass router h"
  Then the fake backend exists count = 1 and read count = 0

Scenario Outline SC-23: Backend state at pre-flight (E-10, E-11)
  Given the fake backend is <state>
  When the operator runs "ssh-pass --pass router h"
  Then the outcome is <outcome>
  Examples:
    | <state>                               | <outcome>                                         |
    | locked, unlock succeeds               | unlock count = 1, fake-ssh started                |
    | locked, unlock cancelled              | unlock count = 1, exit 4, stderr line, no target started |
    | unavailable                           | exit 5, stderr names the backend, no target started |

Scenario SC-24: Target not found (E-12)
  When the operator runs "ssh-pass --pass router -- no-such-cmd"
  Then exit status = 127 and stderr contains "ssh-pass: no-such-cmd: not found"

Scenario SC-25: Target not executable (E-13)
  Given a file "tool" with mode 0644 is the only "tool" on PATH
  When the operator runs "ssh-pass --pass router -- tool"
  Then exit status = 126 and stderr starts with "ssh-pass: " and contains "tool"

Scenario SC-26: Authentication failure status passes through (E-33, C-10)
  Given fake-ssh asks one password prompt and then exits 255
  When the operator runs "ssh-pass --pass router h"
  Then the observed exit status = 255 and fake-ssh ran askpass exactly once

Scenario SC-88: Only the named entry is read (BR-11)
  Given the fake backend contains entries "router" and "other"
  When the operator runs "ssh-pass --pass router h" and fake-ssh asks "admin@h's password: "
  Then the fake backend recorded read operations only for "router" (read count for "other" = 0)
  And fake-ssh's environment contains exactly one entry name, SSH_PASS_ENTRY = "router"
```

Askpass mode
```
Scenario Outline SC-27: Prompt classification (FR-19, BR-03)
  Given SSH_ASKPASS_PROMPT = <hint>
  When the prompt <prompt> is classified
  Then the class is <class>
  Examples: every "Password prompt example" in BR-03 with hint unset -> password;
            every "Other prompt example" in BR-03 -> other;
            "Password:" with hint "confirm" -> other;
            "PASSWORD:  \r\n" with hint unset -> password;
            committed fixtures of NFR-07 -> class stated in the fixture

Scenario SC-28: Release for OpenSSH password authentication (FR-21, BR-19)
  Given plain wrapper mode and fake-ssh configured with prompt "admin@10.0.0.1's password: "
  When fake-ssh runs askpass
  Then askpass stdout = "canary-7f3a9c\n" and exit status = 0

Scenario SC-29: Release for keyboard-interactive prompt with prefix (FR-21, C-08)
  Given plain wrapper mode and fake-ssh configured with prompt "(admin@10.0.0.1) Password: "
  When fake-ssh runs askpass
  Then askpass stdout = "canary-7f3a9c\n"

Scenario SC-30: Release record is created before the backend read (FR-22, BR-10 c)
  Given the fake backend blocks in read until released by the test
  When fake-ssh runs askpass with "admin@h's password: "
  Then while the read is blocked, exactly one release record for fake-ssh's identity (BR-05) exists in the record directory
  And that record does not contain the canary

Scenario SC-31: Second password prompt aborts the connection (FR-23, E-14, BR-13 a-d)
  Given fake-ssh configured with prompts "(admin@h) Password: " then "admin@h's password: "
  When fake-ssh runs askpass for both prompts
  Then the first run outputs "canary-7f3a9c\n" with exit 0
  And the second run writes a stderr line starting "ssh-pass: " containing "router" and "aborting connection"
  And the harness observes fake-ssh terminated by SIGTERM
  And fake-ssh recorded no answer for the second prompt and the fake backend read count = 1

Scenario Outline SC-32: Backend or record failure at prompt time aborts (FR-24, FR-58, E-15..E-19)
  Given plain wrapper mode passed pre-flight and then <condition>
  When fake-ssh runs askpass with "admin@h's password: "
  Then askpass writes a stderr line containing <reason> and the harness observes fake-ssh terminated by SIGTERM
  And fake-ssh recorded no answer
  Examples:
    | <condition>                                          | <reason>                            |
    | entry "router" is deleted from the fake backend      | "entry not found"                   |
    | fake backend is locked and unlock is cancelled       | "backend locked or access denied"   |
    | fake backend is unavailable                          | "backend unavailable"               |
    | SSH_PASS_ENTRY is "bad name"                         | "invalid entry name"                |
    | record directory has mode 0500                       | "cannot record attempt"             |
    | record directory has mode 0777                       | "cannot record attempt"             |
    | record directory is a symbolic link to a 0700 directory | "cannot record attempt"          |
  And for the last four rows the fake backend read count = 0

Scenario SC-90: Symbolic link in a parent component is accepted (BR-10 b)
  Given TMPDIR (macOS) or XDG_RUNTIME_DIR (Linux) is a path whose parent component is a symbolic link to a 0700 directory owned by the operator
  When fake-ssh in plain wrapper mode runs askpass with "admin@h's password: "
  Then askpass outputs "canary-7f3a9c\n"

Scenario SC-33: Closed stdout pipe (E-20, C-11)
  Given fake-ssh closes the read end of the askpass pipe before reading
  When fake-ssh runs askpass with "admin@h's password: "
  Then askpass exits with status 1 (not terminated by a signal) and writes a stderr line starting "ssh-pass: "

Scenario SC-34: Separate ssh processes each get one release (BR-05, A-05)
  Given generic mode "ssh-pass --pass router -- scp ..." and fake-scp starts two fake-ssh processes one after another, each with one password prompt
  When both fake-ssh processes run askpass
  Then both askpass runs output "canary-7f3a9c\n"

Scenario SC-35: Concurrent askpass for one ssh process (E-31, BR-05)
  Given fake-ssh (SIGTERM ignored, to keep it alive for observation) starts two concurrent askpass runs for "admin@h's password: "
  When both complete
  Then exactly one recorded answer equals "canary-7f3a9c" and the other run aborts per BR-13

Scenario SC-36: Stale records of exited processes are removed (BR-10 d, E-34)
  Given two fake-ssh processes received releases and have exited
  When one further askpass invocation runs
  Then the record directory contains no record for the exited processes

Scenario SC-37: Original askpass exit status is relayed (FR-26, FR-51, BR-09)
  Given orig-askpass exits 1 with no output
  When fake-ssh runs askpass with "(admin@h) Verification code: "
  Then askpass stdout is empty, exit status = 1 and askpass stderr is empty

Scenario SC-38: Confirmation hint reaches the original askpass (FR-25)
  Given SSH_ASKPASS_PROMPT=confirm
  When fake-ssh runs askpass with "Password:"
  Then orig-askpass records SSH_ASKPASS_PROMPT = "confirm" and the fake backend read count = 0

Scenario SC-39: Terminal fallback with echo off (FR-27, FR-28, FR-53, BR-19)
  Given no SSH_PASS_ORIG_ASKPASS and the pty harness as controlling terminal
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and the harness types "pp\n"
  Then the terminal shows the prompt, the terminal output does not contain "pp"
  And askpass stdout = "pp\n" and exit status = 0

Scenario SC-40: Host-key confirmation read with echo on (FR-68, BR-06)
  Given no SSH_PASS_ORIG_ASKPASS and the pty harness
  When fake-ssh runs askpass with "Are you sure you want to continue connecting (yes/no/[fingerprint])? " and the harness types "yes\n"
  Then the terminal output contains "yes" and askpass stdout = "yes\n"

Scenario SC-41: Notification prompt (FR-29, BR-19)
  Given no SSH_PASS_ORIG_ASKPASS, SSH_ASKPASS_PROMPT=none and the pty harness
  When fake-ssh runs askpass with "Confirm user presence for key ED25519-SK SHA256:abc"
  Then the terminal shows the prompt followed by a line break, stdout is empty
  And askpass exits 0 without input being typed

Scenario SC-42: No controlling terminal (E-22)
  Given no SSH_PASS_ORIG_ASKPASS and fake-ssh started in a new session without a controlling terminal
  When fake-ssh runs askpass with "Enter passphrase for key '/k': "
  Then askpass stdout is empty, exit status = 1, stderr starts with "ssh-pass: "
  And fake-ssh records an empty answer

Scenario Outline SC-43: Terminal input aborted (E-23, FR-90)
  Given no SSH_PASS_ORIG_ASKPASS and the pty harness
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and the harness sends <input>
  Then askpass stdout is empty, exit status = 1, stderr starts with "ssh-pass: ", and the pty ECHO flag equals its value before the run
  Examples: <input> = Ctrl-D | Ctrl-C

Scenario SC-44: Original askpass cannot be started (E-21)
  Given SSH_PASS_ORIG_ASKPASS=/nonexistent/askpass and the pty harness
  When fake-ssh runs askpass with "(admin@h) Verification code: "
  Then askpass stdout is empty, exit status = 1, stderr starts with "ssh-pass: ", and the terminal shows no prompt

Scenario SC-45: Original askpass pointing to ssh-pass itself (E-32, BR-17)
  Given SSH_PASS_ORIG_ASKPASS = the bare name "ssh-pass" (found through PATH) and the pty harness
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and the harness types "pp\n"
  Then the terminal shows the prompt and askpass stdout = "pp\n"

Scenario Outline SC-91: Terminal answer length limit (FR-27, FR-73, FR-78, FR-82, FR-83, E-39, C-07)
  Given Linux, no SSH_PASS_ORIG_ASKPASS and the pty harness
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and the harness types <input>
  Then <outcome>
  Examples:
    | <input>             | <outcome>                                                                                                   |
    | 1023 x "a" + "\n"   | askpass stdout = 1023 x "a" + "\n" and exit status = 0                                                       |
    | 1024 x "a" + "\n"   | askpass stdout is empty, exit status = 1, stderr starts with "ssh-pass: ", the pty ECHO flag equals its value before the run, fake-ssh records an empty answer |
    | 1100 x "a" + "\n" + "echo next\n" | askpass stdout is empty, exit status = 1, and the input still queued on the pty after askpass exits is exactly "echo next\n" |
  Linux only: the macOS terminal driver caps a canonical input line at MAX_CANON (1024 bytes), so these lines cannot be typed there. The 1023/1024-byte boundary of the line reader is also covered by a unit test on both platforms.

Scenario Outline SC-102: Handled signal during terminal delegation (FR-71, FR-80, FR-90, FR-99, BR-22 c, E-23, E-47)
  Given no SSH_PASS_ORIG_ASKPASS and the pty harness
  When the harness runs ssh-pass directly as askpass (as ssh would: SSH_PASS_ENTRY=router, argument "Enter passphrase for key '/k': ", stdout redirected to a file) and, once the prompt is shown with echo off, sends <signal> to the askpass process
  Then exit status = <code>, the terminal output contains <notice>, the stdout file is empty and the pty ECHO flag is on again
  And the fake backend operation count = 0
  Examples:
    | <signal> | <code> | <notice>                          |
    | SIGINT   | 1      | "ssh-pass: interrupted by SIGINT" |
    | SIGHUP   | 129    | "ssh-pass: terminated by SIGHUP"  |
    | SIGQUIT  | 131    | "ssh-pass: terminated by SIGQUIT" |
    | SIGTERM  | 143    | "ssh-pass: terminated by SIGTERM" |

Scenario Outline SC-46: Password prompt from a process that is not bound is delegated (FR-20, E-24, BR-04, BR-16)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass and <setup>
  When askpass runs with <prompt>
  Then askpass stdout = "orig-answer\n" and the fake backend read count = 0
  Examples:
    | <setup>                                                                          | <prompt>                                    |
    | fake-git (generic mode) runs SSH_ASKPASS directly                                 | "Password for 'https://alice@github.com': " |
    | fake-git (generic mode) runs SSH_ASKPASS directly                                 | "admin@h's password: "                      |
    | plain wrapper mode; fake-ssh starts a child fake-ssh directly (ProxyJump)          | "jump@j's password: "                       |
    | plain wrapper mode; fake-ssh starts a child via "/bin/sh -c '<child>; true'"        | "jump@j's password: "                       |
    | self-bind copy named "ssh2" (renamed ssh)                                          | "admin@h's password: "                      |
    | self-bind copy named "notssh", started with argv[0] = "ssh"                         | "admin@h's password: "                      |
    | generic mode "-- chain 65 ssh h": 64 chain processes between W and fake-ssh (65 steps) | "admin@h's password: "                  |
    | SSH_PASS_WRAPPER_PID unset                                                         | "admin@h's password: "                      |
    | SSH_PASS_WRAPPER_PID = "abc"                                                       | "admin@h's password: "                      |
    | SSH_PASS_WRAPPER_START replaced by a different value (simulated PID reuse of W)    | "admin@h's password: "                      |
    | Linux: fake-ssh marks itself non-dumpable before running askpass (unreadable exe)  | "admin@h's password: "                      |

Scenario SC-47: Outer ssh still receives the secret after a nested delegation (BR-04, FR-30)
  Given plain wrapper mode; fake-ssh's child (ProxyJump) asks "jump@j's password: " and then fake-ssh asks "admin@h's password: "
  When both askpass runs complete
  Then the child's run is delegated and the outer run outputs "canary-7f3a9c\n"

Scenario SC-48: Nested wrapper supplies a per-hop entry (FR-17, BR-04)
  Given the fake backend also contains entry "jumppw" with secret "canary-jump-21"
  And fake-ssh for "ssh-pass --pass router h" starts "ssh-pass --pass jumppw -- ssh -W h:22 j" as its proxy
  When the inner fake-ssh asks "jump@j's password: " and the outer fake-ssh asks "admin@h's password: "
  Then the inner askpass outputs "canary-jump-21\n" and the outer askpass outputs "canary-7f3a9c\n"

Scenario SC-49: Delegated prompts create no release record (FR-30)
  Given fake-ssh asks "Are you sure you want to continue connecting (yes/no/[fingerprint])? " (answered via orig-askpass)
  When the askpass run completes
  Then the record directory contains no record for fake-ssh
  And a following "admin@h's password: " from the same fake-ssh outputs "canary-7f3a9c\n"

Scenario SC-69: 1023-byte release survives OpenSSH's read limit (FR-21, FR-66, BR-19, C-07)
  Given entry "long" with a secret of 1023 bytes "a", plain wrapper mode with "--pass long"
  When fake-ssh (reading as in C-07, closing the pipe immediately after the 1023rd byte) runs askpass with "admin@h's password: "
  Then fake-ssh records an answer of exactly 1023 bytes "a" and askpass exit status 0
  And the result is the same in 100 consecutive runs

Scenario SC-71: SIGTERM not acted on escalates to SIGKILL (BR-13 e-f, E-35)
  Given fake-ssh catches SIGTERM, records its arrival time and otherwise ignores it, and asks "admin@h's password: " twice
  When the second askpass run aborts
  Then fake-ssh records the SIGTERM arrival, and the harness afterwards observes fake-ssh terminated by SIGKILL no earlier than 1.9 s after that arrival
  And fake-ssh recorded no answer for the second prompt

Scenario SC-107: A signal during the abort is held (FR-93, BR-13, E-48)
  Given plain wrapper mode, fake-ssh catches SIGTERM and records its arrival, and asks "admin@h's password: " twice
  When the second askpass run aborts and, after SIGTERM has reached fake-ssh, the harness sends SIGHUP to the askpass process
  Then the SIGHUP is delivered (kill returns 0) and the harness observes fake-ssh terminated by SIGKILL

Scenario SC-108: A signal during a pending release ends the bound ssh process (FR-94, FR-72, FR-80, FR-81, BR-22 a, E-38)
  Given plain wrapper mode, fake-ssh catches SIGTERM and records its arrival, and the fake backend blocks in read
  When fake-ssh runs askpass with "admin@h's password: " and, once the backend read has started, the harness sends SIGTERM to the askpass process
  Then fake-ssh records exactly one SIGTERM arrival, askpass stdout is empty and the askpass exit status = 143
  And fake-ssh records an empty answer and stderr contains "ssh-pass: terminated by SIGTERM"

Scenario SC-104 [unit (design)]: Failed handler setup before a release aborts (FR-88, FR-95, FR-96, BR-24, E-45)
  Given a unit test with a bound ssh process R, a backend stub holding "canary-7f3a9c", and the signal-handler setup replaced by the error "sigaction refused"
  When the guarded release runs for entry "router"
  Then the outcome is the abort (BR-13) of R with reason "cannot install the signal handlers: sigaction refused"
  And the backend read count = 0 and no release record exists

Scenario SC-105 [unit (design)]: Failed handler setup for terminal delegation (FR-89, FR-98, E-46)
  Given a unit test with a pseudo-terminal as the terminal and the signal-handler setup replaced by the error "sigaction refused"
  When the guarded terminal opening for delegation runs
  Then the outcome is exit status 1 with the message "cannot install the signal handlers: sigaction refused"
  And the pseudo-terminal has received no output

Scenario SC-72: Requesting process gone before signalling (BR-13 c, E-36)
  Given fake-ssh in "orphan" mode starts askpass for a second password prompt and exits at once
  When askpass aborts
  Then askpass writes "ssh process <PID> already gone; no signal sent" to stderr and exits 1

Scenario SC-73 [unit (design)]: Signal delivery failure (BR-13, E-37)
  Given a unit test with the signal sender replaced by one that returns EPERM
  When the abort action runs for a matching R
  Then stderr contains "could not stop ssh process" and the exit status is 1

Scenario SC-74: Parent chain boundary of 64 steps (BR-04 c)
  Given generic mode "ssh-pass --pass router -- chain 64 ssh h" (63 chain processes, 64 steps from fake-ssh to W)
  When fake-ssh runs askpass with "admin@h's password: "
  Then askpass outputs "canary-7f3a9c\n"

Scenario SC-75: Deleted ssh executable still binds (BR-16, Linux)
  Given Linux, plain wrapper mode, and fake-ssh deletes its own executable file before running askpass
  When fake-ssh runs askpass with "admin@h's password: "
  Then askpass outputs "canary-7f3a9c\n"

Scenario Outline SC-76: Stale or foreign records do not block a release (BR-05, BR-10 d, BR-15, BR-18, E-34)
  Given fake-ssh (self-bind) and a record written by the test in the DN-04 format for fake-ssh's PID with <start> and <boot ID> exists before its first prompt
  When fake-ssh runs askpass with "admin@h's password: "
  Then askpass outputs "canary-7f3a9c\n" and the pre-existing record was replaced or removed
  Examples:
    | <start>                                 | <boot ID>          |
    | a start time different from fake-ssh's  | the current boot ID |
    | fake-ssh's start time                   | a different boot ID |
    | fake-ssh's start time                   | macOS only: "1765400000.123456" (boot ID format of spec 1.4 and earlier, DN-03) |

Scenario Outline SC-93: Control characters in a delegated prompt are shown in display form (FR-29, FR-53, BR-21)
  Given no SSH_PASS_ORIG_ASKPASS, SSH_ASKPASS_PROMPT = <hint> and the pty harness
  When fake-ssh runs askpass with the prompt bytes <prompt>, and the harness types "x\n" when <hint> is unset
  Then the terminal output contains <shown>
  And the terminal output contains none of the bytes 0x00, 0x07, 0x1B, 0x7F, 0x9B, 0xFF
  Examples:
    | <prompt> (bytes)                        | <hint> | <shown>                                        |
    | "a\x1b[2Jb\rc\x07d\x00e: "              | unset  | "a^[[2Jb^Mc^Gd^@e: "                           |
    | "x\x7fy\xc2\x9bz: " (U+009B as UTF-8)   | unset  | "x^?y?z: "                                     |
    | "a\x9bb\xffc: " (invalid UTF-8)         | unset  | "a" U+FFFD "b" U+FFFD "c: "                    |
    | "Code\tfor \xc3\xa9: "                  | unset  | "Code\tfor \xc3\xa9: " (TAB and UTF-8 kept)    |
    | "Touch\x1b[2J\x07 key"                  | none   | "Touch^[[2J^G key" followed by a line break    |

Scenario SC-94: The original askpass receives the raw prompt (FR-25, BR-21)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass
  When fake-ssh runs askpass with the prompt bytes "(admin@h) Code\x1b[2J: "
  Then orig-askpass records argv[1] byte-identical to that prompt, including the ESC byte

Scenario Outline SC-96: Stale-record purge deletes only affirmatively stale records (BR-10 d, E-34, E-40)
  Given a unit test with a record for PID 41 with start time "100" and boot ID <record boot>, the current boot ID "B1", and a process lookup for PID 41 that returns <lookup>
  When the purge of BR-10 d runs
  Then the record is <result>
  Examples:
    | <lookup>                          | <record boot> | <result> |
    | no such process                   | "B1"          | deleted  |
    | start time "200"                  | "B1"          | deleted  |
    | start time "100"                  | "B1"          | kept     |
    | failure: permission denied        | "B1"          | kept     |
    | failure: too many open files      | "B1"          | kept     |
    | start time "100"                  | "B0"          | deleted  |
    | failure: permission denied        | "B0"          | deleted  |
  And with the current boot ID unreadable, the rows with lookup "start time 100" or a failure keep the record
```

Entry management
```
Scenario SC-50: Add from a pipe (FR-31, FR-36, FR-64, BR-19)
  Given the fake backend has no entry "sw1"
  When the operator runs "printf 'pw1\r\n' | ssh-pass add sw1"
  Then exit status = 0 and the fake backend secret of "sw1" = "pw1" (3 bytes)

Scenario SC-51: Add refuses an existing entry (E-25)
  When the operator runs "printf 'other\n' | ssh-pass add router"
  Then exit status = 7, stderr starts with "ssh-pass: " and the secret of "router" = "canary-7f3a9c"

Scenario Outline SC-52: Set creates or replaces (FR-32, BR-19)
  Given the fake backend <state> entry "sw1"
  When the operator runs "printf 'pw2\n' | ssh-pass set sw1"
  Then exit status = 0 and the secret of "sw1" = "pw2"
  Examples: <state> = has (secret "pw1") | has no

Scenario SC-53: Remove (FR-33, BR-19)
  When the operator runs "ssh-pass rm router"
  Then exit status = 0 and the fake backend has no entry "router"

Scenario SC-54: Remove a missing entry (E-26)
  When the operator runs "ssh-pass rm nosuch"
  Then exit status = 3

Scenario SC-55: List sorted (FR-34, BR-19)
  Given entries "b", "A", "a.1" in the ssh-pass namespace
  When the operator runs "ssh-pass ls"
  Then stdout = "A\na.1\nb\n" and exit status = 0

Scenario SC-56: List empty namespace (FR-34, BR-19)
  Given no entries in the ssh-pass namespace
  When the operator runs "ssh-pass ls"
  Then stdout is empty and exit status = 0

Scenario SC-57: Terminal input twice without echo (FR-35, FR-63)
  Given the pty harness
  When the operator runs "ssh-pass set sw1" and types "pw\n" twice
  Then the terminal shows "Secret for sw1: " and "Repeat secret: ", the terminal output does not contain "pw" after the prompts
  And exit status = 0 and the secret of "sw1" = "pw"

Scenario Outline SC-58: Invalid secret input (E-27, E-28, E-29, BR-07)
  When the operator runs "ssh-pass set sw1" with <input>
  Then exit status = <code>, stderr starts with "ssh-pass: " and the fake backend write count = 0
  Examples:
    | <input>                                         | <code> |
    | pty: "pw\n" then "px\n"                         | 8      |
    | pipe: "\n"                                      | 8      |
    | pipe: empty (end of input at once)              | 8      |
    | pipe: 1024 x "a" + "\n"                         | 8      |
    | pipe: "a\x00b\n"                                | 8      |
    | pipe: "a\rb\n"                                  | 8      |
    | pty: Ctrl-C at the first prompt (ECHO restored) | 130    |

Scenario SC-59: Secret length boundary (BR-07)
  When the operator runs "ssh-pass set sw1" with stdin of 1023 x "a" + "\n"
  Then exit status = 0 and the stored secret is 1023 bytes

Scenario SC-60: Surplus arguments are not echoed (FR-37, E-30)
  When the operator runs "ssh-pass set sw1 hunter2"
  Then exit status = 2, stderr does not contain "hunter2", and the fake backend write count = 0

Scenario SC-61: Item label (FR-38)
  When the operator runs "printf 'pw\n' | ssh-pass add sw1"
  Then the fake backend item for "sw1" has label "ssh-pass: sw1"

Scenario SC-62: Foreign items are untouched (FR-42, BR-01)
  Given the fake backend holds an item with service "other" and account "router2", and no ssh-pass entry "router2"
  When the operator runs "ssh-pass rm router2" and "ssh-pass ls"
  Then rm exits 3, ls output does not contain "router2", and the foreign item still exists

Scenario Outline SC-63: Backend state during management (E-10, E-11)
  Given the fake backend is <state>
  When the operator runs "ssh-pass ls"
  Then exit status = <code>
  Examples: locked, unlock cancelled -> 4 | unavailable -> 5 | locked, unlock succeeds -> 0

Scenario Outline SC-89: Signal while a secret is in memory (FR-71, FR-72, FR-80, FR-81, E-38, BR-20 c, BR-22 b)
  Given the pty harness and the operator runs "ssh-pass set sw1"
  When the operator has typed "pw\n" at "Secret for sw1: " and the harness sends <signal> at "Repeat secret: "
  Then exit status = <code>, stderr (the pty output) contains <notice>, the pty ECHO flag equals its value before the run
  And the fake backend write count = 0
  Examples:
    | <signal> | <code> | <notice>                          |
    | SIGTERM  | 143    | "ssh-pass: terminated by SIGTERM" |
    | SIGHUP   | 129    | "ssh-pass: terminated by SIGHUP"  |
    | SIGINT   | 130    | "ssh-pass: interrupted by SIGINT" |
    | SIGQUIT  | 131    | "ssh-pass: terminated by SIGQUIT" |

Scenario Outline SC-106 [unit (design)]: Failed protection before add/set input (FR-92, E-43)
  Given a unit test with <step> replaced by the error <error>
  When the protection that precedes the input of add/set runs
  Then the outcome is exit status 1 with the message <message>
  And <also>
  Examples:
    | <step>                  | <error>             | <message>                                                 | <also>                                  |
    | the process hardening   | "prctl refused"     | "cannot disable core dumps: prctl refused"                | no signal-handler setup is attempted    |
    | the signal-handler setup | "sigaction refused" | "cannot install the signal handlers: sigaction refused"   | no further check                        |

Scenario SC-95: A signal ignored at start stays ignored (BR-20 a)
  Given the pty harness starts "ssh-pass set sw1" with SIGHUP ignored (as under nohup) and SIGINT, SIGTERM, SIGQUIT at their default disposition
  When the operator has typed "pw\n" at "Secret for sw1: ", the harness sends SIGHUP at "Repeat secret: " and then types "pw\n"
  Then exit status = 0 and the secret of "sw1" = "pw"
  And the pty output does not contain "terminated by SIGHUP"
```

Native backends (CI jobs of NFR-13)
```
Scenario SC-64: macOS Keychain round trip (FR-39, FR-38, FR-42)
  Given a macOS CI runner with a temporary keychain created by "security create-keychain", set as default and unlocked
  And a foreign generic password item with service "other" and account "it-test-1"
  When the operator runs "printf 'pw\n' | ssh-pass set it-test-1", "ssh-pass ls", then "ssh-pass rm it-test-1"
  Then "security find-generic-password -s ssh-pass -a it-test-1" (attributes only) finds the item with label "ssh-pass: it-test-1" after set
  And ls lists "it-test-1" exactly once, rm exits 0, the ssh-pass item is gone and the foreign item still exists

Scenario SC-65: Linux Secret Service round trip, headless (FR-40, FR-38, FR-42)
  Given a Linux CI job running under "dbus-run-session" with "gnome-keyring-daemon --unlock --components=secrets" (password from stdin)
  And a foreign item with attributes service="other", account="it-test-1"
  When the operator runs "printf 'pw\n' | ssh-pass set it-test-1", "ssh-pass ls", then "ssh-pass rm it-test-1"
  Then after set the default collection holds an item with service "ssh-pass" and label "ssh-pass: it-test-1"
  And ls lists "it-test-1" exactly once, the ssh-pass item is gone after rm and the foreign item still exists

Scenario SC-86: macOS locked keychain without interaction (FR-41, E-10)
  Given the CI keychain of SC-64 holding entry "it-test-2", locked with "security lock-keychain", and no GUI session
  When the operator runs "ssh-pass ls"
  Then exit status = 4 and stderr starts with "ssh-pass: "

Scenario SC-87: Linux locked collection without a prompter (FR-65, E-10, A-17)
  Given the CI session of SC-65 with the default collection locked through the Secret Service "Lock" method
  When the operator runs "ssh-pass ls"
  Then exit status = 4
  Accepted fallback (A-17): if gnome-keyring waits for a prompter instead of completing the prompt as dismissed, the test dismisses the prompt through its "Dismiss" method and still expects exit 4.

Scenario SC-99: Concurrent add for one entry stores at most one secret (FR-79, FR-84, FR-85, E-41)
  Given the CI session of SC-65 with no ssh-pass entry "race-1"
  When 8 processes "printf 'pw<N>\n' | ssh-pass add race-1" (N = 1 to 8) are started concurrently
  Then at most one process exits 0 and every other process exits 7
  And the default collection holds at most one item with service "ssh-pass" and account "race-1"; if a process exited 0, that item's secret is that process's "pw<N>", otherwise no such item exists
  And when no process exited 0, a following "printf 'pw9\n' | ssh-pass add race-1" exits 0

Scenario Outline SC-92: Session bus address must be Unix-domain (FR-74, BR-23, E-11, NFR-10)
  Given a unit test in the Linux build with DBUS_SESSION_BUS_ADDRESS = <address>
  When the Linux backend checks the address before connecting
  Then the result is <result>
  Examples:
    | <address>                          | <result>    |
    | unset                              | accepted    |
    | ""                                 | accepted    |
    | "unix:path=/run/user/1000/bus"     | accepted    |
    | "unix:path=/a;unix:abstract=b"     | accepted    |
    | "tcp:host=127.0.0.1,port=1"        | Unavailable |
    | "nonce-tcp:host=h,port=1"          | Unavailable |
    | "unixexec:path=/bin/sh"            | Unavailable |
    | "unix:path=/a;tcp:host=h,port=1"   | Unavailable |
    | ";"                                | Unavailable |
  And an Unavailable result is reported as backend unavailable (exit 5 in pre-flight and management, abort reason "backend unavailable" in askpass mode)
```

End-to-end with real OpenSSH (E2E environment; SC-78 to SC-83 per NFR-11, SC-78 to SC-85 with OpenSSH 8.4p1 per NFR-14)
```
Scenario SC-78: Correct password, password-only server (FR-21, FR-56)
  When the operator runs "ssh-pass --pass router -p 2201 admin@localhost echo ok"
  Then stdout = "ok\n", exit status = 0 and the sshd-pw log has exactly one "Accepted password for admin"

Scenario SC-79: Wrong password, password-only server: one attempt (E-33, C-15)
  Given entry "router" holds "wrong-pw"
  When the operator runs "ssh-pass --pass router -p 2201 admin@localhost true"
  Then exit status = 255, the sshd-pw log has exactly one "Failed password for admin" and the fake backend read count = 1

Scenario SC-80: Wrong password, server offers keyboard-interactive and password (FR-23, BR-13, C-15)
  Given entry "router" holds "wrong-pw"
  When the operator runs "ssh-pass --pass router -p 2202 admin@localhost true"
  Then the sshd-ki log has exactly one "Failed keyboard-interactive/pam for admin" line and zero "Failed password for admin" lines
  And ssh terminated by SIGTERM (status 143) and stderr contains "aborting connection"

Scenario SC-81: Generic mode with real scp, default NumberOfPasswordPrompts (FR-23, BR-13)
  Given entry "router" holds "wrong-pw"
  When the operator runs "ssh-pass --pass router -- scp -P 2201 /etc/hostname admin@localhost:/tmp/x"
  Then the sshd-pw log has exactly one "Failed password for admin" and scp exits non-zero

Scenario SC-82: ProxyJump: jump host prompt delegated, target receives the secret (BR-04 e, C-16)
  Given SSH_ASKPASS points to an askpass that prints "jump-pw-1"
  When the operator runs "ssh-pass --pass router -J jumpuser@localhost:2203 -p 2201 admin@localhost true"
  Then exit status = 0, the sshd-jump log has one "Accepted password for jumpuser" and no failed attempt
  And the sshd-pw log has one "Accepted password for admin" and the fake backend read count = 1

Scenario SC-83: 1023-byte password with a real client and server (FR-66, BR-07, C-07)
  Given entry "long" holds the 1023-byte password of longuser
  When the operator runs "ssh-pass --pass long -p 2201 longuser@localhost true"
  Then exit status = 0

Scenario SC-84: Minimum client version 8.4p1, unprefixed keyboard-interactive prompt (BR-08, BR-03, C-08)
  Given PATH starts with the OpenSSH 8.4p1 client
  When the operator runs "ssh-pass --pass router -p 2202 admin@localhost true"
  Then exit status = 0 and the fake backend read count = 1
  And the SC-85 fixture recorded with the 8.4p1 client against sshd-ki lists the keyboard-interactive password prompt without a "(user@host) " prefix

Scenario SC-85: Prompt fixture recording (NFR-07)
  Given SSH_ASKPASS_REQUIRE=force and SSH_ASKPASS = a recorder that stores argv[1] and SSH_ASKPASS_PROMPT and prints the correct password
  When each client (OpenSSH 8.4p1 and the distribution's client) connects to sshd-pw and sshd-ki
  Then one fixture file per client version and server is written, containing each prompt, its hint and the expected BR-03 class
  Transition (A-19): the recorded fixture files are committed after the first nightly run; until then SC-27 classifies only the spec-examples fixture.
```

Secret hygiene
```
Scenario SC-66: Canary never leaks (FR-43, FR-44, FR-45, FR-46, NFR-03)
  Given the full integration test suite runs with the canary secret "canary-7f3a9c"
  When every scenario of this document that runs ssh-pass with the fake backend has completed
  Then the canary does not occur in any recorded argv, any recorded environment, any ssh-pass stderr
  And the canary does not occur in any file created or modified under the test's HOME, TMPDIR and XDG_RUNTIME_DIR, except the fake backend state file
  And the canary occurs on stdout only in askpass runs that FR-21 classifies as releases

Scenario SC-67 [unit (design)]: Secret buffer type zeroes its contents (FR-47, FR-70, FR-91)
  Given a value of the secret buffer type holding "canary-7f3a9c"
  When the zeroize operation that its drop handler and the signal path of FR-70 call runs on the value
  Then reading the value's storage before deallocation yields only 0x00 bytes
  And inspection confirms that every secret held by ssh-pass's own code is stored only in that type, that in `add`/`set` the secret stays in the signal-registered input buffer until the backend write returns, and that the FR-70 signal path calls the zeroize operation, with the A-18 transient copy (askpass mode) as the only accepted exception

Scenario SC-68: Core dumps disabled (FR-48)
  Given Linux and a fake backend whose read blocks until released by the test
  When askpass mode is waiting in the backend read
  Then /proc/<pid>/limits of the askpass process shows "Max core file size" soft limit 0

Scenario SC-97: Askpass memory is closed to same-user processes (FR-75)
  Given Linux, the tests run as a non-root user, and a fake backend whose read blocks until released by the test
  When askpass mode is waiting in the backend read
  Then opening /proc/<pid>/mem of the askpass process for reading from the test process fails with EACCES

Scenario SC-98: A refused swap exclusion is silent (FR-77)
  Given Linux, a non-root user, and ssh-pass started with RLIMIT_MEMLOCK soft and hard limit 0
  When the operator runs "printf 'pw\n' | ssh-pass set sw1"
  Then exit status = 0, stderr is empty and the fake backend secret of "sw1" = "pw"

Scenario Outline SC-100 [unit (design)]: Failed process hardening in askpass mode (FR-86, FR-87, E-42, E-44)
  Given a unit test with the result of the process hardening (FR-48, FR-75) replaced by the error "prctl refused", and <requester>
  When the askpass routing decision runs
  Then the decision is <outcome>
  And the decision is neither a release nor a delegation
  Examples:
    | <requester>                                                             | <outcome>                                                                                       |
    | a password prompt from the bound ssh process R                          | abort (BR-13) of R with reason "cannot disable core dumps: prctl refused"                       |
    | an other prompt, or a password prompt from a process that is not bound  | exit status 1 with the message "cannot disable core dumps: prctl refused" (stderr line "ssh-pass: " + message, BR-09) |

Scenario SC-101: Secret input buffers are locked in memory (FR-76)
  Given Linux, the pty harness, and ssh-pass started with an RLIMIT_MEMLOCK soft limit of at least 64 KiB
  When the operator runs "ssh-pass set sw1" and has typed "pw\n" at "Secret for sw1: "
  Then while ssh-pass waits at "Repeat secret: ", the "VmLck" value in /proc/<pid>/status of ssh-pass is at least 4 kB
```

### Non-Functional Requirements
- NFR-01 [Should]: Wrapper pre-exec overhead (process start to exec of the target, backend unlocked, no operator prompt) p95 <= 150 ms over 50 consecutive runs on the macOS development machine with the native Keychain backend.
- NFR-02 [Should]: Askpass release latency (process start to exit 0 after the release, backend unlocked, no access prompt) p95 <= 150 ms over 50 consecutive runs on the macOS development machine with the native Keychain backend.
- NFR-03 [Must]: The canary check of SC-66 finds 0 occurrences outside releases.
- NFR-04 [Must]: The fake-backend test suite passes on macOS and on Linux CI runners with network access disabled, with no native keychain or Secret Service configured and no SSH server running. The suite is every test not marked native (NFR-13), E2E (NFR-11, NFR-14) or Linux-only.
- NFR-05 [Must]: A release build (`cargo build --release` with default features) contains no fake backend. The fake backend exists only with the cargo feature `test-backend`. A release binary started with `SSH_PASS_TEST_BACKEND` set uses the native backend.
- NFR-06 [Must]: All secret-store operations go through one backend interface with exactly one native implementation per platform and one fake implementation for tests.
- NFR-07 [Must]: Prompt classification (BR-03) is tested on every pull request against committed prompt fixtures (SC-27). The fixtures are recorded by SC-85 in the nightly and pre-release job (NFR-14), from OpenSSH 8.4p1 and from the distribution's client, for password and keyboard-interactive authentication. They are committed as text files whose names include the client version. Until the first nightly run's fixtures are committed, only the spec-examples fixture is tested (A-19).
- NFR-08 [Must]: Target platforms: macOS 14 or later on arm64 and x86_64; Linux on x86_64 and aarch64 with glibc 2.31 or later and a Secret Service provider.
- NFR-09 [Must]: The crate builds with stable Rust, edition 2024, minimum supported Rust version 1.85, and produces one executable named `ssh-pass`.
- NFR-10 [Must]: ssh-pass opens no IP network sockets (D-Bus Unix-domain sockets on Linux are permitted; other bus transports are refused by FR-74).
- NFR-11 [Must]: On every pull request, Linux CI runs SC-78 to SC-83 in the E2E environment with the distribution's OpenSSH client.
- NFR-12 [Should]: Before each release, the E2E scenarios SC-78 to SC-83 run on the macOS development machine, with the local OpenSSH 10.6p1 client against the E2E server container.
- NFR-13 [Must]: Native-backend tests run in CI on every pull request: SC-64 and SC-86 on a macOS runner with a temporary default keychain; SC-65, SC-87 and SC-99 on a Linux runner under `dbus-run-session` with `gnome-keyring-daemon --unlock --components=secrets`.
- NFR-14 [Must]: Nightly and before each release, Linux CI builds OpenSSH 8.4p1 from source and runs SC-78 to SC-85 with it, and runs SC-85 with the distribution's client.
- NFR-15 [Must]: On every pull request, Linux CI on x86_64 and aarch64 runs the NFR-04 suite together with every Linux-only test (including SC-68, SC-75, SC-91, SC-92, SC-97, SC-98, SC-101 and the Linux row of SC-46), as a non-root user with network access disabled.

### Verification
| Requirement | Method |
|---|---|
| FR-01 to FR-05, BR-12 | test (fake): SC-01 to SC-06, SC-103 |
| FR-06 to FR-18, FR-56, FR-57, FR-67, BR-11 | test (fake): SC-07 to SC-26, SC-88 |
| FR-19 | test (unit, table-driven): SC-27 with NFR-07 fixtures |
| FR-20 | test (fake): SC-46 to SC-48, SC-74, SC-75; test (E2E): SC-82 |
| FR-21 to FR-24, FR-30, FR-58, FR-66 | test (fake): SC-28 to SC-36, SC-49, SC-69, SC-76, SC-90; test (E2E): SC-78 to SC-81, SC-83 |
| FR-25 to FR-29, FR-51, FR-53, FR-68, FR-101, FR-102, BR-21 | test (fake + pty harness): SC-01, SC-37 to SC-45, SC-93, SC-94; test (unit): display form of BR-21 a to f, including a kept LF |
| FR-73, FR-78, FR-82, FR-83 | test (pty harness, Linux): SC-91; test (unit, both platforms): line reader accepts 1023 bytes, refuses 1024 bytes, and discards the rest of a refused line but not the following line |
| FR-31 to FR-38, FR-42, FR-63, FR-64 | test (fake + pty harness): SC-50 to SC-63; test (native CI): SC-64, SC-65 |
| FR-79, FR-84, FR-85 | test (native CI, Linux; mechanism DN-09): SC-99. macOS: inspection that `add` creates the item with `SecItemAdd`, which reports `errSecDuplicateItem` (-25299, Security/SecBase.h: "The specified item already exists in the keychain") for an existing item, and test (unit): -25299 maps to "entry exists" (exit 7). Concurrent `add` on macOS is not tested (A-20) |
| FR-39, FR-40 | test (native CI): SC-64, SC-65 |
| FR-41 | test (native CI): SC-86; demonstration: unlock dialog completes on the macOS development machine |
| FR-65 | test (native CI): SC-87; demonstration: unlock prompt completes on a Linux desktop session |
| FR-74, BR-23 | test (unit, Linux): SC-92 + inspection (the address check precedes every bus connection) |
| FR-43 to FR-46 | test (fake): SC-66 + inspection of every output and process-spawn path |
| FR-47, FR-70 | test (unit (design)): SC-67 + inspection; the security inspection records the A-18 window (askpass mode) as accepted residual risk. SC-89 does not observe the zeroing; SC-67 covers it |
| FR-48 | test (Linux): SC-68 + inspection (macOS; mechanism DN-07) |
| FR-75 | test (Linux, non-root): SC-97; test (unit, Linux): the process reports itself non-dumpable after the setup (mechanism DN-07) |
| FR-86, FR-87, FR-97 (E-42, E-44) | test (unit (design)): SC-100; inspection: in askpass mode the hardening runs before the backend read, the release-record creation, the start of the original askpass and the opening of `/dev/tty` (FR-97) |
| FR-92, FR-100 (E-43) | test (unit (design)): SC-106; inspection: on either failure `add`/`set` returns before the first prompt, the first input read and the backend write (FR-100) |
| FR-88, FR-95, FR-96 (E-45) | test (unit (design)): SC-104 (FR-88 path); inspection (FR-86 path: the abort is chosen before the release starts) |
| FR-89, FR-98 (E-46) | test (unit (design)): SC-105 |
| FR-93 (E-48) | test (fake): SC-107 |
| FR-94 | test (fake): SC-108; inspection: R is signalled only while it is the parent process, through the pidfd of DN-05 where one exists |
| FR-76 | test (Linux): SC-101; inspection: every signal-registered secret buffer is submitted for locking (DN-08) |
| FR-77 | test (Linux): SC-98 |
| FR-71, FR-72, FR-80, FR-81 | test (pty harness): SC-89 (`add`/`set`, all four handled signals), SC-102 (terminal delegation: FR-71, FR-80); test (fake): SC-108 (release state, SIGTERM: FR-72, FR-80, FR-81); test (unit): exit status 128 + signal number and BR-20 c line per handled signal. The other three signals in the release state: inspection |
| FR-90, FR-91, FR-99 | test (pty harness): SC-102, SC-43 (SIGINT row); FR-91: test (unit (design)): SC-67 + inspection that the terminal answer is held in the signal-registered buffer type |
| BR-22 | test: SC-108 (a), SC-58 (Ctrl-C at the first prompt) and SC-89 (b), SC-102 (c) |
| BR-24 | test (unit (design)): SC-100 (1), SC-104 (2); test (fake): SC-32 (3, 4: E-19), SC-31 (4: E-14); inspection: the order of the checks in askpass mode |
| BR-20 | test (pty harness): SC-95 (a), SC-89 (c); test (unit): an inherited ignore is kept, and the previous disposition (handler or ignore) is in effect again after the protected state (b) |
| BR-10 d | test (unit): SC-96; test (fake): SC-36, SC-76 |
| BR-13 | test (fake): SC-31, SC-32, SC-71, SC-72, SC-107 (signals blocked); test (unit): SC-73; test (unit): the abort line shows an entry containing ESC and LF as `^[` and `^J` (a, BR-21 g); test (E2E): SC-80, SC-81 |
| BR-15, BR-16, BR-18 | test (fake): SC-13, SC-30, SC-46, SC-75, SC-76; inspection (BR-18: the macOS source does not follow the wall clock, DN-03) |
| BR-19 | test (fake): SC-02, SC-05, SC-06, SC-28, SC-39, SC-41, SC-50, SC-52, SC-53, SC-55, SC-56, SC-69 |
| Other BRs | test: the scenarios that reference them |
| C-07, C-08, C-14, C-15 | test (E2E): SC-79 to SC-85 (run-time re-check of the source reading) |
| NFR-01, NFR-02 | analysis (benchmark script, 50 runs, p95 reported) |
| NFR-03 | test: SC-66 |
| NFR-04 | demonstration (CI fake-backend job on macOS and Linux with network disabled) |
| NFR-05 | test (release binary with `SSH_PASS_TEST_BACKEND` set) + inspection (feature gating) |
| NFR-06 | inspection |
| NFR-07 | test: SC-85 (recording), SC-27 (classification; spec-examples fixture only until A-19 completes) |
| NFR-08, NFR-09 | demonstration (CI build matrix) |
| NFR-10 | inspection (dependency tree, no IP socket use); test (unit, Linux): SC-92 |
| NFR-11, NFR-13, NFR-14, NFR-15 | demonstration (CI job results) |
| DN-05, DN-06 (design checks, not requirements) | test (design-level, Linux, run manually with `--ignored`; needs strace and ptrace permission; not run in CI): the strace checks described in DN-05 and DN-06 |
| NFR-12 | demonstration (release checklist run) |

### Design notes (informative)
These notes record mechanisms chosen while specifying the behaviour above. They are not requirements; the design may replace them as long as the referenced BR/FR behaviour holds and the tests that locate records (DN-04) are updated with it.
- DN-01 (BR-15, start time): macOS: `pbi_start_tvsec` and `pbi_start_tvusec` from `proc_pidinfo(PROC_PIDTBSDINFO)`, textual form `<sec>.<usec as 6 digits>`. Linux: field 22 (`starttime`, clock ticks since boot) of `/proc/<pid>/stat`, textual form decimal; fields are counted after the last `)` of the file, because field 2 can contain spaces and parentheses.
- DN-02 (BR-16, process information): executable path: macOS `proc_pidpath(pid)`; Linux `readlink(/proc/<pid>/exe)` with one trailing ` (deleted)` removed (EACCES for non-dumpable processes). Parent PID: macOS `pbi_ppid` from `proc_pidinfo(PROC_PIDTBSDINFO)`; Linux field 4 of `/proc/<pid>/stat`.
- DN-03 (BR-18, boot ID): Linux `/proc/sys/kernel/random/boot_id` without the trailing LF. macOS `kern.bootsessionuuid` from `sysctl`, textual form the UUID string without its terminating NUL; empty or non-UTF-8 text counts as unreadable. Spec 1.4 and earlier used `kern.boottime` (`<sec>.<usec as 6 digits>`) on macOS; it was replaced because the kernel moves `kern.boottime` when the wall clock is stepped (NTP, manual change), which made every record of the current boot look like another boot's record, so BR-10 d deleted it. Records written by a build that used `kern.boottime` never equal a UUID, so they count as another boot's records and are deleted (BR-10 d (3)). Transition effect: an ssh process that received its release from such a build and is still running after the upgrade loses its record.
- DN-04 (BR-05, BR-10, record store): directory `$XDG_RUNTIME_DIR/ssh-pass`, else `$TMPDIR/ssh-pass-<uid>`, else `/tmp/ssh-pass-<uid>` (`<uid>` = decimal real user ID). The directory check uses `lstat` on the final component. One file per record named `<pid>-<start time>`, mode 0600, created with exclusive create (`O_CREAT|O_EXCL`); line 1 boot ID, line 2 entry name. For BR-10 d (1), "no such process" is `ENOENT` or `ESRCH` from the start-time query of DN-01; every other error (for example `EACCES`, `EMFILE`, `ENOMEM`) and unparsable data are inconclusive.
- DN-05 (BR-13 c, A-16): on Linux 5.3 or later, open a pidfd for R during FR-20 and use it for the identity check and for `pidfd_send_signal`, which closes the PID-reuse window. If `pidfd_open` fails (for example on a kernel before 5.3), the abort uses the start-time identity check of BR-13 c and `kill(pid)`, with the residual window of A-16. Design-level test: run the abort under `strace` and expect `pidfd_open`/`pidfd_send_signal` and no `kill` (former SC-77).
- DN-06 (FR-66): pass the secret and its LF to the operating system in one `write` call of at most 1024 bytes, rewriting only an unwritten remainder after a partial write. A separate LF write could hit a closed pipe after ssh read 1023 bytes. Design-level test: under `strace` on Linux, exactly one write to fd 1 of 1024 bytes for a 1023-byte secret (former SC-70).
- DN-07 (FR-48, FR-75): the core-dump limit is the soft `RLIMIT_CORE` set to 0 with `setrlimit`. On Linux, `prctl(PR_SET_DUMPABLE, 0)` additionally makes the process non-dumpable, which blocks ptrace attach and reads of `/proc/<pid>/mem` by non-root processes of the same user. macOS: no counterpart is set in v0.1; FR-75 applies to Linux only. Both are set at the start of every askpass invocation and in `add`/`set` before the first input byte. In askpass mode a failure of either call is kept until the prompt is classified (BR-03) and the binding is decided (BR-04), and is then handled per FR-86 (abort for a password prompt from the bound ssh process, E-42) or FR-87 (exit 1 for every other prompt, E-44).
- DN-08 (FR-76, FR-77): the signal-registered secret buffers are fixed 1024-byte heap buffers, each locked with `mlock` when allocated. Any `mlock` error (for example a low `RLIMIT_MEMLOCK`) is ignored. There is no `munlock`: a locked page can be shared with another live buffer, and the process is short-lived.
- DN-09 (FR-79, Linux): the Secret Service has no atomic create-only operation (the `replace` flag only replaces an item with identical attributes; without it a second item is created). `add` therefore searches first, creates the item, searches again, and if any other item of the entry exists, deletes the item it just created and reports "entry exists" (exit 7). Of two racing calls both can withdraw, so both exit 7; one never overwrites the other. macOS: `add` relies on the Keychain to refuse a duplicate item (`errSecDuplicateItem`); that this also holds between concurrent calls is assumption A-20.
- DN-10 (BR-20): handlers are installed with `sigaction` and each previous action is saved; if the previous action was `SIG_IGN`, it is put back at once and no handler stays installed for that signal. The handler blocks all signals while it runs; in BR-22 a it first sends SIGTERM to R, through the pidfd of DN-05 where one exists and otherwise with `kill`, and only while `getppid()` equals R (FR-94). It then zeroes the registered buffers, restores the ECHO flag, writes the BR-20 c line with one `write` and ends the process with `_exit` (SIGINT: 130 in BR-22 a and b, FR-72; 1 in BR-22 c, FR-90). Leaving the protected state reinstalls the saved actions. The abort blocks the four signals with `pthread_sigmask` before BR-13 a; its final `exit` discards any held signal (FR-93).

### Out of Scope
- [Won't, v0.1] Config file `~/.config/ssh-pass/config.toml` mapping host patterns to entries; running `ssh-pass root@host` without `--pass` (FEATURES item 9) - deferred to v0.2.
- [Won't, v0.1] Global opt-in `default` entry (item 10) - deferred to v0.2.
- [Won't, v0.1] `ssh-pass explain user@host` (item 11) - deferred to v0.2.
- [Won't, v0.1] `--dry-run` and `-v` debug log of prompt classification (item 12) - deferred to v0.2.
- [Won't, v0.1] Exec-adapter backends `pass`/gopass, Bitwarden (`rbw`), 1Password (`op read`), KeePassXC (`keepassxc-cli`) selected by entry URI scheme (item 13) - deferred to v0.3. BR-02 rejects `:` in names to keep this syntax free.
- [Won't, v0.1] Answering OTP prompts (`Verification code:`) from `op` or `pass otp` (item 14) - deferred to v0.3; v0.1 delegates them to the operator.
- [Won't, v0.1] Unlock gating with Touch ID / user presence (item 15) - nice-to-have, unscheduled.
- [Won't, v0.1] Shell completions for fish, zsh, bash (item 16) - nice-to-have, unscheduled.
- [Won't, v0.1] Audit log of host, entry, timestamp and result (item 17) - nice-to-have, unscheduled.
- [Won't, v0.1] Homebrew tap and static Linux builds (item 18) - nice-to-have, unscheduled.
- Non-goals (verbatim from FEATURES.md):
  - Iterating over password lists or "try defaults until one works".
  - SSH key or agent management (1Password and KeePassXC already do that).
  - Storing secrets in the config file.
  - Remote `sudo` password injection.
- Windows - excluded by constraint C-02.
- Non-OpenSSH clients (PuTTY/plink, Dropbear `dbclient`, libssh- or paramiko-based tools) - not covered, because they do not honour `SSH_ASKPASS_REQUIRE`.
- Pseudo-terminal or expect-based prompt scraping - excluded by constraint C-03.
- Binding an entry to specific hosts or checking the host named in the prompt - deferred to the v0.2 host mapping. Until then generic mode hands the secret to every outermost ssh process regardless of host, and the README documents generic (`--`) mode as for trusted commands only (decision A-05).
- A command that prints a stored secret (`get`, `show`) - not provided, so that ssh-pass is not a general secret-dump tool; the OS keychain tools already offer this.
- Answering key passphrases, FIDO PINs, host-key confirmations and password-change prompts (`New password:`) - always delegated to the operator.
- Checking the version of an `ssh` that a wrapped command selects itself (`rsync -e`, `GIT_SSH_COMMAND`) - only the `ssh` found through `PATH` is checked.
- Protection against malicious code running as the same OS user - outside the v0.1 threat model (decision A-02; residual risk documented there).
- Zeroing memory inside OS libraries (Security.framework, libsecret, D-Bus) - out of reach of ssh-pass's own code (FR-47).
- Automated tests of interactive unlock dialogs - verified by demonstration only (FR-41, FR-65).
- Renaming entries, import and export of entries - not needed for v0.1.

### Open Questions
None. Q1-Q9 were answered on 2026-12-11 (all defaults accepted) and are recorded as decisions A-02 to A-10. C-07 and C-08 were checked against the OpenSSH 10.6p1 and 8.4p1 sources; the E2E suites (NFR-11, NFR-14) re-check them at run time. The gnome-keyring behaviour without a prompter (SC-87) is accepted with its fallback (A-17).
