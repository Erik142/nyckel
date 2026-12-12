## Feature: Supply SSH passwords from the OS secret store, selected and bound by host (ssh-pass v0.1 MVP + v0.2 host mapping)
status:            ready
priority:          must
version:           2.1
quality-pillars:   5,4,4,4,4,5,5,5
quality-reviewed:  2026-12-12

### Problem Statement

Operators who administer SSH hosts that accept only password authentication (network devices, appliances, hosts where keys cannot be installed) re-type the password for every `ssh`, `scp`, `sftp`, `rsync` or `git` connection, or use `sshpass`, which exposes the password in process arguments, an environment variable or a file. ssh-pass v0.1 lets an operator run OpenSSH and OpenSSH-based tools with the password taken from the operating system's secret store (macOS Keychain, Linux Secret Service), without the password appearing in process arguments, environment variables, files or logs. Each connection gets at most one password attempt with the stored secret: ssh-pass releases the secret at most once per ssh process and stops that ssh process if it asks for a password again (FR-23, BR-13). There are four exceptions, in each of which ssh sends one empty response instead of a second attempt: (1) the operating system refuses to stop that ssh process (E-37); (2) a handled signal ends ssh-pass during a release and that ssh process does not end on the SIGTERM that ssh-pass sends it (FR-94, A-21); (3) a handled signal ends ssh-pass during the host check, before the release (E-62, A-41); (4) a prompt that is delegated (for example after a failed host check, A-26) finds neither a usable original askpass nor a terminal (E-22). A wrong stored password therefore cannot cause repeated login attempts or behave like password guessing.

v0.2 addresses two remaining problems. First, the operator has to name the entry on every call. v0.2 lets the operator map host patterns to entries once, in a configuration file that holds no secrets, so that `ssh-pass root@host` selects the entry for that host, optionally through one opt-in default entry, and still with exactly one entry per connection (C-04). The operator can see which entry and which rule would be used without the secret being read (`ssh-pass explain`, `--dry-run`), and can trace prompt classification and mapping decisions (`-v`) without a secret appearing in any output. Second, in generic (`--`) mode v0.1 hands the secret to every outermost ssh process regardless of its destination (A-05), so a wrapped command that connects to an unintended server sends that server the password. v0.2 ties each release in generic mode, and in mapping mode when a rule selected the entry, to the destination the entry is bound to, checked again at each password prompt, so that generic mode is no longer limited to trusted commands.

Revision 2.1 adds two v0.2 features. First, pass-through: an operator who defines the shell function `function ssh; ssh-pass --ssh $argv; end` wants every `ssh` command to behave as the plain OpenSSH client, with its own keys, agent and password prompt, and wants ssh-pass to supply a stored password only where a rule or the `default` entry maps the destination. In 2.0 a destination without a rule and without a default ended in exit 9 (E-52), and ssh-pass read some first arguments (`-v`, `ls`, `rm`) as its own, so ssh-pass could not stand in for `ssh`. Pass-through releases no secret (A-38 j). Second, address ranges: embedded Linux devices on DHCP get addresses that are not known in advance, share one user and password, and cannot hold SSH keys. The rule `root@10.0.5.*` that reaches them also matches names such as `10.0.5.1.attacker.example` (A-38 h). A CIDR rule such as `root@10.0.5.0/24` matches only numeric addresses inside the range and never a name (BR-39).

Source: `FEATURES.md`, section "MVP (v0.1)" items 1-8 and section "v0.2: defaults and mapping" items 9-12; decision A-05 (host binding deferred to v0.2); README section "Generic mode (`--`): trusted commands only". Later phases (v0.3, nice-to-have) and the Non-goals are listed under Out of Scope.

Revision 2.1: approved by owner at Gate A on 2026-12-12 (pass-through, `--ssh` proxy form, CIDR rules; audit 35/40 READY, findings M1-M6 and L1-L7 applied). Revision 2.0: approved by owner at Gate A on 2026-12-11. It evolves spec 1.8 (v0.1 only; audit 2026-12-11: pillars 5,4,3,4,4,4,4,5, READY) into one spec for v0.1 + v0.2. IDs of 1.8 are kept; new IDs continue the numbering; retired IDs are listed under Retired IDs. The v0.2 requirements follow the owner's answers to Q10 to Q30 (decisions A-22 to A-42, 2026-12-11).

Revision 2.1 (approved at Gate A 2026-12-12): owner decision of 2026-12-12 to add pass-through and CIDR rules to v0.2, with the answers to Q31 to Q38 (decisions A-44 to A-55). No ID is renumbered; new IDs continue the numbering (FR-186 to FR-207, BR-39 to BR-41, E-68 to E-71, SC-158 to SC-176, NFR-19, C-21, DN-16); FR-127 is retired.

Contract changes in 2.0 (v0.1 behaviour that changes; implementers and tests must follow):
1. A first argument (after the ssh-pass options of BR-26) that is not `--pass`, `--`, a command word or a help or version flag selects mapping mode (FR-121). In v0.1 such an invocation was a usage error (E-01, exit 2). Example: `ssh-pass foo` now runs `ssh -V`, reads the config file and runs `ssh -G foo`; without a matching rule it exits 9 (E-52; since 2.1 it passes through, contract change 11). SC-04 lost its rows `foo` and `get router`; SC-113 and SC-114 cover these invocations.
2. Generic mode releases a secret only to an ssh process whose destination passes the host check (BR-04 g, BR-32), and the wrapper refuses to start when no config rule names the entry (exit 9, E-58). The v0.1 generic-mode scenarios run with the fixture config file of the Acceptance Criteria (one catch-all rule for their entry).
3. In generic mode and in mapping mode with a matched rule, an invalid `SSH_PASS_ENTRY` fails the host check, so the prompt is delegated (E-59) instead of aborted (E-18).
4. The wrapper sets or removes two more environment variables, `SSH_PASS_BINDING` (FR-142, FR-143) and `SSH_PASS_VERBOSE` (FR-159, FR-160); FR-18 and SC-17 name them.
5. In generic mode and in mapping mode with a matched rule, askpass mode starts a child process (`ssh -G`, BR-27) for a password prompt from a process that satisfies BR-04 a to f.
6. With `-v`, ssh-pass writes debug lines to stderr also where v0.1 writes nothing to stderr (BR-09: relayed original-askpass status; release).
7. `add`, `set` and `rm` without an entry name (FR-113 to FR-115) and the usage messages (BR-38) are specified as the v0.1 code behaves; no behaviour change.
8. Mapping mode with a matched rule also releases only after the host check at the prompt (A-42, FR-168).
9. Closed standard file descriptors are connected to `/dev/null` at start (FR-169); the Rust standard library runtime is expected to do this already (DN-14).
10. A second password prompt of an ssh process that already has a release record is aborted before the host check (BR-32 g), also when that host check would fail.

Contract changes in 2.1 (2.0 behaviour that changes; implementers and tests must follow):
11. Mapping mode with no matching rule and no default entry, including a missing config file or no location, passes through (BR-40): it replaces itself with `ssh`, passing the ssh arguments and the environment unchanged, instead of exiting 9 (E-52). `explain` and `--dry-run` report `rule: none (pass-through)` and exit 0 instead of 9. FR-127 is retired; exit 9 remains only for E-58. Changed scenarios: SC-114, SC-115, SC-116 (row "an empty file"), SC-120 (last row), SC-125 (row 2).
12. In pass-through the wrapper adds, changes and removes no environment variable (FR-191, FR-203, FR-204), injects no `-o NumberOfPasswordPrompts=1` (FR-189) and does not access the backend (FR-190, FR-202). FR-08, FR-11 to FR-17, FR-56, FR-67, FR-129, FR-159 and FR-160 name pass-through as an exception; BR-11 allows no entry for it.
13. With no rules and no default entry, mapping mode and `--dry-run` do not run `ssh -G` (FR-194), so an `ssh -G` failure no longer exits 11 there. `explain` still runs `ssh -G`.
14. In the pre-flight of mapping mode, `explain` and `--dry-run`, an `ssh -G` child that exits 0 with neither a `user` nor a `hostname` line (`-V`, `-Q`; C-21) no longer fails with `no user or hostname` (exit 11): the invocation passes through (BR-27 e). In the host check (BR-32) the same output still fails.
15. New argument form `--ssh` (proxy form, BR-26 f, FR-186, FR-187). `--ssh` is a reserved word (BR-12) and joins the list of FR-121, so `ssh-pass --ssh h` is no longer a mapping-mode invocation whose first ssh argument is `--ssh`.
16. A `match` value whose host part contains `/` is a CIDR rule (BR-39). A value that is not a valid range fails the config check (exit 10, E-57); in 2.0 it was a glob that could match only a hostname containing `/`.
17. Report and debug line values (BR-35 a, BR-36): `rule: none` becomes `rule: none (pass-through)`; `entry: none` is also written in pass-through; `destination:` is not written when `ssh -G` was not run or reported no destination; `command:` in pass-through lists the ssh arguments without the injected option.
18. The README text of BR-37 gains a mapping-mode section (pass-through, `--ssh`, address ranges) and, in the generic-mode section, adds one sentence on address ranges and changes the sentence "It binds names, not addresses"; SC-153 checks the new text.
19. Binding data that holds at least one CIDR rule starts with format version `2` instead of `1` (BR-34, DN-12, A-54); binding data without a CIDR rule is unchanged. An askpass of 2.1 rejects version `1` data that holds a pattern whose host part contains `/`.

#### Constraints (fixed decisions, not open for change in v0.1 or v0.2)
- C-01: Implementation language Rust (stable toolchain, edition 2024); deliverable is one executable named `ssh-pass`.
- C-02: Platforms are macOS (Keychain) and Linux (Secret Service API). Windows is excluded.
- C-03: Mechanism: wrapper mode sets `SSH_ASKPASS` to the ssh-pass executable, sets `SSH_ASKPASS_REQUIRE=force`, passes only the entry name through the environment, and replaces itself (exec) with `ssh` or with the command after `--`. Askpass mode is started by `ssh` with the prompt in argv[1], obtains the secret from the backend and writes it to stdout. No pseudo-terminal scraping, no expect.
- C-04: Exactly one password attempt per connection; ssh-pass never iterates over several passwords or entries.
- C-05: `SSH_ASKPASS_REQUIRE` exists only in OpenSSH 8.4 and later (verified: present in the 8.4p1 source), so 8.4 is the minimum client version.
- C-06: With `SSH_ASKPASS_REQUIRE=force`, `ssh` sends every prompt to the askpass program, including host-key confirmation, key passphrases, FIDO PIN/presence notices and keyboard-interactive prompts such as OTP codes (`man ssh`: "used for all passphrase input").
- C-09: Local development environment: macOS, OpenSSH 10.6p1 (Homebrew), rustc/cargo 1.91.1.
- C-10: `ssh` exits with the remote command's status, or with 255 if an error occurred (`man ssh`, EXIT STATUS). Because the wrapper replaces itself with the target program, the target's exit status is the final exit status.

#### Verified OpenSSH behaviour
Source: the OpenSSH 10.6p1 and 8.4p1 portable sources, read on 2026-12-11: C-07, C-08 and C-11 to C-16 for v0.1; C-17 to C-20 for revision 2.0, from `ssh.c`, `readconf.c`, `sshconnect.c`, `sshconnect2.c`, `readpass.c` and `openbsd-compat/setproctitle.c` at the git tags `V_8_4_P1` and `V_10_6_P1` of openssh-portable. The E2E suite (NFR-11, NFR-14) re-checks C-07, C-08, C-14 and C-15 (SC-79 to SC-85), C-17 (SC-143) and C-19, C-20 (SC-142, SC-154, SC-155) at run time. C-21 was observed on 2026-12-12 with the local 10.6p1 client for revision 2.1; SC-175 re-checks it with both client versions.
- C-07: `readpass.c` `ssh_askpass`: ssh reads the askpass output until end of file or 1023 bytes, closes the pipe, then waits for the askpass process to exit; the answer is cut at the first CR or LF. If the askpass process exits non-zero or is killed by a signal, `read_passphrase` returns an empty answer to its caller. Effects: a password or keyboard-interactive prompt sends an empty response to the server; a host-key confirmation counts as "no" (`sshconnect.c` `confirm`); an empty key passphrase skips that key (`sshconnect2.c` `load_identity_file`). Exception: the new-password prompt of a server-requested password change (`Enter <user>@<host>'s new password: `, read with `RP_ALLOW_EOF` in `sshconnect2.c`) receives no answer (NULL), and ssh abandons the password change. Same in 8.4p1 and 10.6p1.
- C-08: OpenSSH 10.6p1 shows keyboard-interactive prompts as `(<user>@<host>) <server prompt>` (`sshconnect2.c` `input_userauth_info_req`). OpenSSH 8.4p1 shows the server prompt unchanged. BR-03 accepts both forms.
- C-11: ssh ignores SIGPIPE from startup (`ssh.c`), and the askpass child inherits the ignored disposition. A write to a closed askpass pipe therefore fails with EPIPE; it does not kill ssh-pass.
- C-12: From starting the askpass process until that process exits, ssh is blocked in `read`/`waitpid` and sends nothing to the server.
- C-13: The 10.6p1 client does not mark itself non-dumpable: `platform_disable_tracing` is called only by `ssh-agent` and `sftp-server`. The executable path of an ssh client process is therefore readable by the same user on Linux. Other versions and distribution patches are not verified; BR-04 f is the fallback.
- C-14: During authentication, ssh keeps the default SIGTERM disposition, unless it inherited SIGTERM as ignored from its parent. `clientloop.c` installs its handler only after authentication, and only when SIGTERM is not ignored. BR-13 therefore escalates to SIGKILL.
- C-15: `NumberOfPasswordPrompts` is counted separately for the `password` and `keyboard-interactive` methods (`sshconnect2.c` `attempt_passwd`, `attempt_kbdint`). It also limits key-passphrase retries. The one-attempt guarantee therefore rests on the release record and the abort (FR-23, BR-13). The injected `NumberOfPasswordPrompts=1` (plain wrapper mode only) just stops ssh from re-asking within one method.
- C-16: ssh starts `ProxyCommand` and `ProxyJump` helpers as `$SHELL -c "exec <command>"` (`sshconnect.c`). A jump-host ssh process therefore has the outer ssh process as its direct parent, except when the ProxyCommand contains several shell commands: then the shell stays in between.
- C-17: `ssh -G` (`ssh.c`, `readconf.c` `dump_client_config`) prints the effective client configuration as lines `<keyword> <value>` with lowercase keywords, then exits 0. The `user` and `hostname` lines are printed once each, among the first lines; 10.6p1 prints `host <destination argument as given>` before them, 8.4p1 has no `host` line. The output is produced after: reading the configuration files with their `Host` and `Match` blocks (`Match exec` commands run); expanding `Hostname` with `%h`; lowercasing a hostname that is not an address; and hostname canonicalisation (`resolve_canonicalize` runs before the output in both versions). Consequences: a numeric address is printed in its normalised numeric form; with `CanonicalizeHostname` enabled, `ssh -G` performs DNS lookups, prints the canonical name, and exits 255 when canonicalisation fails and `CanonicalizeFallbackLocal` is `no`. The user is the `-l`, `user@` or `User` value, otherwise the local login name; 10.6p1 percent-expands it before the output, 8.4p1 does not. Observed with the 10.6p1 client on 2026-12-11: an unknown option or a missing destination exits 255; `-l alice@corp` prints `user alice@corp`; `ssh -G MyAlias` without a matching `Host` block prints `hostname myalias`. Line breaks in values: 10.6p1 refuses a user or hostname from the command line that contains a control character (`readconf.c` `ssh_valid_ruser`, `ssh_valid_hostname`; `ssh.c` exits with "remote username contains invalid characters"); 8.4p1 has no such check, so `-l` with a line break in the value prints additional lines, which BR-27 c rejects as ambiguous output.
- C-18: The password prompt `<user>@<host>'s password: ` (`sshconnect2.c` `userauth_passwd`) and the 10.6p1 keyboard-interactive prefix `(<user>@<host>) ` (`input_userauth_info_req`; absent in 8.4p1) show the `HostKeyAlias` instead of the host when one is set. Otherwise `<host>` is the value that `ssh -G` prints as `hostname` (`ssh.c` passes the same variable to `ssh_login`). A server can also send any text as a keyboard-interactive prompt. The prompt text therefore does not identify the destination (A-29).
- C-19: ssh starts the askpass program with `fork` and `execlp` after redirecting only its stdout to a pipe (`readpass.c` `ssh_askpass`). The askpass process inherits ssh's working directory, environment (plus `SSH_ASKPASS_PROMPT` for hints), stdin and stderr.
- C-20: The ssh client leaves the memory of its argument strings unchanged until authentication has completed: `compat_init_setproctitle` only records the area, and the client's only `setproctitle` call (`ssh.c` `control_persist_detach`, ControlPersist master) runs after authentication. While ssh waits for askpass (C-12), its arguments as read from the operating system (DN-11) are those it was started with.
- C-21 (observed 2026-12-12, OpenSSH 10.6p1 on the macOS development machine, `ssh -F /dev/null -G <arguments>`). SC-175 re-checks it at run time: with the distribution's client on every pull request (NFR-11), with OpenSSH 8.4p1 built from source nightly and before each release (NFR-14), and with the macOS 10.6p1 client before each release (NFR-12). The Linux values in SC-175 (glibc) are expected, not observed; the first run confirms or corrects them here and in SC-175: `-V` and `-Q <query>` are carried out while ssh parses its options. With `-G`, ssh writes the version (stderr) or the query result (stdout) and exits 0 without a `user` or `hostname` line (`-G -V`, `-G -V host`, `-G -Q cipher`). Without a destination (`-G` alone, `-G -G`, `-G -T`) it exits 255 and writes its usage text to stderr. A numeric address is printed normalised (C-17): `10.5` as `10.0.0.5`; `010.0.5.7`, `0x0a.0.5.7` and `10.0.5.007` as `10.0.5.7`; `2001:DB8:0:0:0:0:0:7` as `2001:db8::7`. `fe80::1%lo0` is printed with its zone and `::ffff:10.0.5.7` unchanged. `10.0.5.7.`, `[::1]` and `1.2.3.4/24` are printed unchanged as names.

#### Decisions (answered by the project owner on 2026-12-11; Q1-Q9 for v0.1, Q10-Q30 for v0.2) and assumptions
- A-01: The problem statement above is derived from FEATURES.md (mechanism and item 7); it is not stated there verbatim.
- A-02 (decided, Q1): A malicious process running as the same OS user is outside the v0.1 threat model. v0.1 guards against accidental release only (BR-03, BR-04). Residual risk: any same-user process can start `ssh` with ssh-pass as askpass against a server it controls and receive the secret.
- A-03 (decided, Q2): ssh-pass-specific exit codes (BR-09) apply only to failures detected before exec and to management commands. An authentication failure is reported by `ssh` itself (exit status 255). When ssh-pass aborts the connection, ssh terminates by SIGTERM (shell status 143) or by SIGKILL (shell status 137).
- A-04 (decided, Q3): A second password prompt from the same ssh process, or a backend failure at prompt time, triggers the abort action (BR-13). The abort terminates the requesting ssh process so that no empty or repeated password reaches the server. Exceptions with one empty response, as listed in the Problem Statement: E-37, A-21, A-41 (E-62) and A-26 (E-22).
- A-05 (decided, Q4; revised by A-29, A-30 and A-42): Only the outermost ssh process started under the wrapper can receive the secret (BR-04). ssh processes started by another ssh (ProxyJump, ProxyCommand) are delegated to the operator. In plain wrapper mode with `--pass` the bound ssh process is the wrapper process itself after exec (BR-04 c, e), so the secret reaches only the destination that ssh resolves from the arguments given on the command line; there is no host check. In mapping mode with a matched rule and in generic mode, an ssh process receives the secret, one attempt per process, only if its destination passes the host check at the prompt (BR-04 g, BR-32); every other ssh process is delegated (E-59 to E-61). In mapping mode with the default entry there is no host check (A-31). History: decision 1.5 documented generic mode as for trusted commands only and deferred host binding to v0.2; revision 2.0 replaces that README section with the text of BR-37 (FR-165).
- A-06 (decided, Q5): Password prompt forms are the three listed in BR-03.
- A-07 (decided, Q6): Entry management semantics are as in FR-31 to FR-37 and FR-63, FR-64, with the 2.0 splits FR-110 to FR-112 (`add` refuses to overwrite, `set` creates or replaces, `rm` without confirmation, `ls` without arguments, no command prints a secret).
- A-08 (decided, Q7): Entry name rule is BR-02.
- A-09 (decided, Q8): Performance budgets NFR-01/NFR-02, platform matrix NFR-08 and MSRV 1.85 (NFR-09).
- A-10 (decided, Q9): The wrapper requests unlocking (FR-41, FR-65) during pre-flight when the store is locked. Where interaction is not possible (E-10), the wrapper exits 4.
- A-11: `SSH_PASS_ENTRY` (entry name only) is not a secret. OpenSSH forwards environment variables to the server only when they match the operator's `SendEnv` configuration. The same holds for `SSH_PASS_BINDING` (patterns and entry names of the config rules, BR-34) and `SSH_PASS_VERBOSE` (FR-159).
- A-12: ssh-pass imposes no timeout of its own while an OS unlock or access-confirmation prompt waits for the operator; the server's login grace time is the effective limit.
- A-14: In plain wrapper mode, the injected `NumberOfPasswordPrompts=1` also limits key-passphrase retries to one per key (C-15). This is accepted as a consequence of FEATURES item 4.
- A-15: The abort timing (2000 ms before SIGKILL, 50 ms polling; BR-13) is an engineering default within decision A-04.
- A-16 (accepted residual risk): BR-13 leaves a window between the identity check and the signal. In that window R could be killed by another process and its PID reused, so the signal would reach an unrelated process of the same user. macOS offers no PID-stable process handle, so the window stays open there. Linux kernels before 5.3 have no pidfd either: there ssh-pass signals R with `kill(pid)` after the identity check, and the same window stays open. On Linux 5.3 or later the design closes it (DN-05).
- A-17 (accepted): If a Secret Service provider on a headless Linux session waits for an unavailable prompter instead of dismissing the unlock prompt, ssh-pass waits (A-12) until the operator interrupts it. The CI test SC-87 keeps its fallback (it dismisses the prompt itself and expects exit 4).
- A-18 (accepted residual risk, FR-70): in askpass mode, one transient copy of a secret is held in a buffer that the signal handler of FR-70 does not zero: the buffer returned by the backend read, from the moment the read returns until its content has been copied into the signal-registered release buffer and the buffer has been zeroed. A handled signal (BR-20) in this window still ends the process per FR-72, FR-80 and FR-81, but leaves that copy unzeroed. Mitigation: core dumps are disabled (FR-48), on Linux the process memory is closed to non-root processes of the same user (FR-75), and the handler ends the process with `_exit`, so the copy does not reach a core dump. FR-76 does not cover this buffer, so its memory page can be written to swap and can remain in the swap area after the process has ended. On the success path and every error path the copy is zeroed (FR-47). Documented limitation of v0.1. (Former part (b), closed in 1.5, is under Retired IDs.)
- A-19 (transition, NFR-07): the recorded OpenSSH prompt fixtures (SC-85) are committed after the first nightly run. Until then, SC-27 classifies only the hand-authored fixture built from the BR-03 examples (`tests/fixtures/prompts/spec-examples.txt`).
- A-20 (accepted, FR-79): on macOS, the Keychain's duplicate check is assumed to hold between concurrent `SecItemAdd` calls for the same service and account. v0.1 does not test concurrent `add` on macOS.
- A-21 (accepted residual risk, FR-94): a handled signal in the release state (BR-22 a) ends the bound ssh process R with SIGTERM only, without the SIGKILL escalation of BR-13 f, because the signal handler ends ssh-pass without waiting for R to end. An R that does not end on SIGTERM (SIGTERM ignored, C-14) or that ssh-pass fails to signal continues with an empty answer (C-07) and sends one empty response. Without a pidfd (macOS, Linux before 5.3) the window of A-16 between the parent check and `kill` also applies.
- A-22 (decided, Q10): Command-line forms per BR-26. ssh-pass options (`-v`, `--dry-run`) are recognised only before `--pass`, `explain` or the first other argument, so ssh's own `-v` goes after the destination (`ssh-pass root@h -v`), and `ssh-pass -vv h` passes `-vv` to ssh. `add`, `set`, `rm`, `ls` and `explain` are command words, never destinations. FR-01 keeps precedence: a single-argument invocation `ssh-pass <host>` while `SSH_PASS_ENTRY` is non-empty (for example inside a generic-mode command) runs askpass mode and does not connect (documented limitation, BR-12, SC-112).
- A-23 (decided, Q11): `explain` runs the mapping-mode pre-flight including the existence check, which can request unlocking (A-10), never reads a secret, writes the report of BR-36 and exits with the pre-flight status (FR-150 to FR-153).
- A-24 (decided, Q12): `--dry-run` runs the pre-flight of its wrapper mode, writes the report of BR-36 including the `command:` line, and never starts the target (FR-154 to FR-157). Prompt classification is only visible with `-v` during a real connection.
- A-25 (decided, Q13): `-v` writes debug lines (BR-35) to stderr only; the wrapper passes `SSH_PASS_VERBOSE=1` so that askpass mode logs too; one level; not accepted with management commands (FR-158 to FR-164).
- A-26 (decided, Q14): A password prompt from an ssh process that fails the host check (destination not bound, or not determinable) is delegated like a prompt from a process that is not bound (FR-25, FR-27), with one stderr line (FR-145, FR-146). Consequence (accepted): without a usable original askpass and without a terminal, ssh sends one empty response to that server (E-22).
- A-27 (decided, Q15): Config file checks per BR-28: OpenSSH's ownership and permission rule for `~/.ssh/config`, at most 64 KiB, strict schema, no value from the file in a diagnostic. A missing file is not an error. Plain wrapper mode with `--pass` never reads the file (FR-132).
- A-28 (decided, Q16): The destination comes from `ssh -G` (BR-27), run after the version check with a 5 s timeout. New exit codes: 9 (no entry for the destination, or a generic-mode entry that no rule names), 10 (config file error), 11 (`ssh -G` failed). Revision 2.1: mapping mode passes through when no entry is selected (A-44), so exit 9 remains only for generic mode (E-58).
- A-29 (decided, Q17; extended to mapping mode by A-42): Host-binding signal: in generic mode and in mapping mode with a matched rule, askpass mode reads the arguments of the requesting ssh process from the operating system (BR-33) and runs `ssh -G` with that process's executable and arguments (BR-27 a). The prompt text (C-18), hints from the wrapper and `HostKeyAlias` are not used. Plain wrapper mode with `--pass` needs no host check (A-05).
- A-30 (decided, Q18): In generic mode an entry is bound to the destinations whose first matching rule names it (BR-31), using the rules as read by the wrapper at start (BR-34); later edits of the file do not affect a running command. There is no `--host` option.
- A-31 (decided, Q19): Precedence: `--pass` (config file not read) over the first matching rule over `default`. `default` is opt-in, must exist at pre-flight (E-09), is used only by mapping mode (and shown by `explain` and `--dry-run`), is never tried after another entry, and does not count for generic-mode binding; a catch-all binding needs an explicit `match = "*"` rule. The default entry is unbound by design: no host check runs for it (FR-143, A-38 g).
- A-32 (decided, Q20): Config file location BR-25 and schema BR-28 f.
- A-33 (decided, Q21): Glob syntax and case rules BR-30.
- A-34 (decided, Q22): Patterns match the `ssh -G` user and hostname (C-17), that is after `Host` and `Match` evaluation, `Hostname` expansion, lowercasing and canonicalisation; the alias typed on the command line and the `HostKeyAlias` are not matched. ProxyJump and ProxyCommand hops are never bound (BR-04 e); the outer process's destination is the final target. Verified in 2.0 that `ssh -G` applies `CanonicalizeHostname` (C-17); SC-143 re-checks it at run time.
- A-35 (decided, Q23): Performance budgets NFR-16 to NFR-18.
- A-36 (decided, Q24): Generic mode without `--pass` is not supported in v0.2 (E-51).
- A-37 (decided, Q25): The v0.2 exclusions are listed under Out of Scope.
- A-38 (decided, Q26, owner 2026-12-11; clarifies A-02 for host binding): The host binding protects against (a) a wrapped command or a mapped connection that reaches a server other than the intended one (another remote, a script that reaches several hosts, a typing error, an OpenSSH configuration that changed after the wrapper started, A-40); (b) a server that tries to obtain the password with a prompt that names another host, because the destination comes from the ssh process's own arguments, not from the prompt (C-18); (c) another local user who tries to redirect an entry through the config file (BR-28 b). Directories on the path to the config file are not checked (as in OpenSSH): another user who can write one of them can replace the file, for example with a symbolic link to another file owned by the operator or root. It does not protect against (d) processes running as the same OS user, which can edit the config file, set or remove `SSH_PASS_BINDING`, `SSH_PASS_ENTRY` and the other variables, or start ssh with ssh-pass as askpass themselves (A-02); (e) name-resolution or network attacks that make a bound hostname reach another machine: ssh-pass binds the names and numeric addresses that `ssh -G` prints, not the machines, and OpenSSH's host-key verification is the protection there. Precondition: `known_hosts` holds the keys of the bound hosts and `StrictHostKeyChecking` is neither `no` nor `accept-new`; with these settings a redirected connection is not stopped before the password is sent; (f) OpenSSH configurations whose `ProxyCommand`, `ProxyJump` or `Match exec` route a bound hostname to another machine; (g) the `default` entry in mapping mode, which is unbound by design (A-31); (h) a host pattern with a `*` that is not directly followed by `.`, such as `10.0.0.*`, `db*` or `*corp.example`, also matches names in other domains, such as `10.0.0.1.attacker.example` or `evilcorp.example`, so a command that connects to such a name (for example through a remote URL chosen by someone else) receives the password; owner decision 2026-12-11 (F-01): `*` keeps its OpenSSH-like meaning, the README recommends exact hostnames or suffix patterns that start with `*.` (BR-37), and `explain`, `--dry-run` and `-v` print a warning for such a pattern (FR-171, FR-172); (i) a matched rule that matches every destination, such as `match = "*"`, binds its entry to every destination that no earlier rule matches (BR-31). Revision 2.1 (owner 2026-12-12) adds: (j) pass-through grants no secret. ssh-pass sets no askpass variable and does not access the backend (BR-40), so the started `ssh` authenticates as the plain client would. A pass-through `ssh` started under another ssh-pass wrapper inherits that wrapper's variables unchanged and is subject to its binding (BR-04, BR-32) like any other `ssh` process (A-45); (k) a CIDR rule binds its entry to the numeric addresses in its range as `ssh -G` prints them, never to a name (BR-39). An address that DHCP gives to another device sends the password to that device unless OpenSSH's host-key check stops the connection, with the precondition of (e). A name that resolves into the range is not bound by the CIDR rule. `0.0.0.0/0` and `::/0` bind every address of their family that no earlier rule matches, as in (i).
- A-39 (decided, Q27, owner 2026-12-11; basis A-29): The host check runs `ssh -G` once per password prompt of an ssh process in generic mode or in mapping mode with a matched rule, so `Match exec` commands of the operator's OpenSSH configuration run once more per prompt, and `CanonicalizeHostname` can cause DNS lookups (C-17). Their side effects and their duration, bounded by the 5 s timeout of BR-27, are accepted.
- A-40 (decided, Q28, owner 2026-12-11): `ssh -G` sees the arguments, environment and working directory of the ssh process (C-19), but not the state of the OpenSSH configuration files at the time that process started. An edit of these files between the start of the ssh process and its prompt can make the host check use a destination other than the one ssh connects to. In mapping mode the wrapper's `ssh -G` (step 4 of BR-14) and the host check can likewise see different files; a destination that no longer matches the selected rule then fails the host check and the prompt is delegated (E-59). Accepted, because only the operator edits these files (A-02).
- A-41 (decided, Q29, owner 2026-12-11; accepted residual risk, E-62): The host check (up to 5 s for `ssh -G`) runs before the release state (BR-22 a). A handled signal in this window ends ssh-pass with its inherited disposition; the ssh process then receives an empty answer (C-07) and sends one empty response. A SIGINT typed at the terminal is also delivered to the ssh process, which is in the same foreground process group. An `ssh -G` child that is running at that moment is not stopped by ssh-pass; it ends by itself.

- A-42 (decided, Q30, owner 2026-12-11, audit finding F-04): Mapping mode checks the host at the prompt too. When a rule selected the entry, the wrapper passes the rules from the first one up to and including that rule as binding data (FR-168, BR-34), and askpass mode runs the same host check as in generic mode (BR-32) before the release. Plain wrapper mode with `--pass` stays unchecked (A-05), and so does the default entry (A-31). `explain` and `--dry-run` therefore show a prediction (BR-36): the release is decided again at each password prompt.
- A-43 (accepted residual risk, BR-32 g): a record directory that has vanished (for example removed by the operator or by a cleaner of temporary files) reads as "none" in the lookup of FR-166. The host check then runs and, if it passes, BR-24 creates a new record and a second release can follow. This is the same exposure as in v0.1 when release records are deleted (BR-05); deleting them needs the operator's rights (A-02).
- A-44 (decided, owner 2026-12-12): Pass-through is the default, with no opt-in. When mapping mode selects no entry, ssh-pass replaces itself with the `ssh` that passed the version check (FR-07, FR-09), passes the ssh arguments unchanged without `-o NumberOfPasswordPrompts=1`, and does not access the backend (BR-40, FR-188 to FR-190). This replaces exit 9 of E-52 (FR-127 retired).
- A-45 (decided, Q32, answer (a)): In pass-through the environment is passed unchanged, exactly as plain `ssh` would receive it (FR-191, FR-203, FR-204). Started under another ssh-pass wrapper, the pass-through `ssh` is subject to that wrapper's binding (E-70). Rejected alternative: removing the `SSH_PASS_*` variables while keeping an inherited `SSH_ASKPASS` that names ssh-pass would make ssh's askpass call `ssh-pass "<prompt>"` lose `SSH_PASS_ENTRY`. FR-01 would then not select askpass mode, the prompt would be read as a mapping-mode argument, and ssh would send an empty answer.
- A-46 (decided, Q31, answer (a)): Invocations without a destination: with no ssh arguments, ssh-pass passes through without running `ssh -G` (FR-193). When `ssh -G` exits 0 with neither a `user` nor a `hostname` line (`-V`, `-Q`; C-21), ssh-pass passes through (BR-27 e). Every other `ssh -G` failure stays exit 11 (E-53, E-54), for example `ssh-pass --ssh -G` or `ssh-pass --ssh -p 22` without a host, whose cause is the first line of ssh's usage text. ssh-pass does not interpret OpenSSH's option grammar. Accepted consequences: when the config file has a rule or a `default`, the wrapper's `ssh -G` evaluates the OpenSSH configuration before `ssh` does, so `Match exec` commands run twice per pass-through invocation (and once more per password prompt in mapping mode with a matched rule, A-39), and an `ssh -G` slower than 5 s ends the invocation with exit 11 (E-54) instead of running `ssh`. When neither `XDG_CONFIG_HOME` nor `HOME` holds an absolute path there is no config file location (BR-25), so the invocation now passes through without `ssh -G` (A-49, FR-194); in 2.0 it exited 9. BR-37 names these exits for the `--ssh` function.
- A-47 (decided, Q33, default): The OpenSSH version check (FR-07, BR-14 step 2) also gates pass-through. A missing `ssh`, a non-OpenSSH `ssh` or OpenSSH older than 8.4 exits 6 (E-05 to E-08) also for a destination that no rule maps (E-71).
- A-48 (decided, Q34, answer (a)): Proxy form `ssh-pass [-v] [--dry-run] --ssh [<ssh arguments>...]` (BR-26 f). ssh-pass interprets no argument after `--ssh`. `--ssh` is a reserved word (BR-12), so the proxy form never selects askpass mode, also under `SSH_PASS_ENTRY` (the limitation of A-22 does not apply to it). The README recommends `function ssh; ssh-pass --ssh $argv; end` (BR-37). The bare mapping form and every other form are unchanged; in the bare form, first arguments such as `-v`, `-V`, `ls`, `add`, `set`, `rm` and `explain` keep their ssh-pass meaning.
- A-49 (decided, Q35, default): When the config file yields no rules and no default entry (no location, a missing file, or a file without `host` tables and without `default`), mapping mode and `--dry-run` pass through without running `ssh -G` (FR-194). `explain` still runs `ssh -G` and reports the destination.
- A-50 (decided, owner items 4, 5 and 7, 2026-12-12): Pass-through is never a fallback after an error. A usage error (exit 2), a failed version check (exit 6), a config file error (exit 10), an `ssh -G` failure of BR-27 d (exit 11) and a selected entry that does not exist (exit 3, E-09) end ssh-pass with their status (FR-195, FR-205). Without `-v`, pass-through writes nothing to stdout or stderr (FR-192). With `-v` it writes the debug lines `rule: none (pass-through)`, `entry: none` and `exec:` (BR-35 a). `explain` and `--dry-run` report pass-through and exit 0 (BR-36).
- A-51 (decided, Q36 answer (a) and Q38 default): A `match` value whose host part contains `/` is a CIDR rule. A CIDR rule that is not a valid range, or whose address has a bit set after the prefix length (`10.0.5.7/24`), fails the config check with exit 10 (BR-39 a, b; E-57).
- A-52 (decided, Q37, default): Numeric addresses (BR-39 c): IPv4 as four decimal numbers from 0 to 255 without leading zeros; IPv6 in a text form of RFC 4291 section 2.2, without a zone index and without brackets. An address `::ffff:a.b.c.d` is IPv6 only. A hostname with a zone index matches no CIDR rule. Every other hostname is a name and matches no CIDR rule.
- A-53 (decided, owner 2026-12-12): CIDR rules follow the rule semantics of v0.2: first match (BR-29), binding (BR-31), generic mode, host check (BR-32). The user part matches per BR-30 (glob, case-sensitive). The host part is compared as a number, so the letter case of IPv6 digits does not matter. `/0` is allowed. A CIDR rule gets no wildcard warning (FR-171).
- A-54 (decided, owner 2026-12-12; format version changed after the 2.1 audit, finding L4): The binding data (BR-34, DN-12) keeps its record layout, and a CIDR rule travels as its unchanged `match` value; askpass mode applies BR-39 to it. Binding data that holds at least one CIDR rule carries format version `2`; binding data without a CIDR rule keeps version `1`. Reason: an askpass of 2.0 (for example after the ssh-pass executable was replaced while a command runs) reads version `1` only. Given a CIDR rule in version `1` it would read `10.0.5.0/24` as a glob that matches no address, so a later rule such as `*` could bind an address that first match assigns to another entry. With version `2` it rejects the value as invalid binding data and delegates the prompt (E-61). An askpass of 2.1 rejects version `1` data that contains a rule whose host part contains `/` (a 2.0 glob), also by delegating (E-61).
- A-55 (decided, owner 2026-12-12): The rule-writing guidance for devices with changing addresses is README content of BR-41, checked by inspection, not exact text. The exact README text of BR-37 gains the pass-through, `--ssh` and address-range statements and the note on the address forms that `ssh -G` prints (C-17, C-21).

#### Terms
| Term | Meaning |
|---|---|
| Entry | A named secret that ssh-pass stores in the backend inside the `ssh-pass` namespace (BR-01). |
| Secret | The password value of an entry. |
| Backend | The OS secret store: macOS Keychain or Linux Secret Service; in tests, the fake backend. |
| Wrapper mode | Every invocation that ends in replacing ssh-pass with a target program (BR-26). Plain wrapper mode: target is `ssh`, either with an explicit entry (`--pass <entry>`, no `--` after it) or in mapping mode. Generic mode: `--pass <entry> -- <command>`, target is the command after `--`. With `--dry-run` the pre-flight runs without the replacement (FR-155). |
| Mapping mode | Plain wrapper mode without `--pass`: the entry is selected by the config file for the destination (BR-29); when none is selected, pass-through applies (BR-40). It has a bare form (BR-26 e) and a proxy form (BR-26 f). |
| Proxy form | Mapping mode invoked as `ssh-pass [-v] [--dry-run] --ssh [<ssh arguments>...]` (BR-26 f): ssh-pass interprets no argument after `--ssh`. |
| Pass-through | The mapping-mode outcome of BR-40: ssh-pass replaces itself with `ssh`, passing the ssh arguments and its environment unchanged, without an entry and without backend access. |
| Entry of the invocation | The `--pass` entry, or in mapping mode the entry selected by BR-29. In pass-through there is none. FR-08, FR-13 and BR-11 refer to it. |
| ssh-pass option | `-v` or `--dry-run` in the leading position defined by BR-26. |
| ssh arguments | The arguments passed to `ssh` and to `ssh -G`: in the bare mapping form every argument from the first one after the ssh-pass options; in the proxy form every argument after `--ssh`, possibly none; in plain wrapper mode with `--pass`, every argument after the entry name; for `explain`, every argument after `explain`. |
| Host part | The part of a `match` value after its last `@`, or the whole value when it contains no `@` (BR-30 b, c). |
| Glob rule | A rule whose host part contains no `/`; its host part is a host pattern (BR-30). |
| CIDR rule | A rule whose host part contains `/`; its host part is an address range (BR-39). |
| Numeric address | A hostname that has the IPv4 or the IPv6 form of BR-39 c. Every other hostname is a name. |
| Destination | The pair (user, hostname) that `ssh -G` prints for a list of ssh arguments (BR-27), written `<user>@<hostname>`. Port, alias and `HostKeyAlias` are not part of it. |
| Config file | The file of BR-25, checked per BR-28. |
| Rule | One `[[host]]` table of the config file: a pattern (`match`) and an entry name (`entry`). |
| Binding data | The rules as read by the wrapper at start (generic mode: every rule; mapping mode: the rules up to and including the matched rule), passed to askpass mode in `SSH_PASS_BINDING` (BR-34). |
| Host check | The askpass-mode check of BR-32 that an ssh process in generic mode, or in mapping mode with a matched rule, connects to a destination its entry is bound to. |
| Report | The `<key>: <value>` lines that `explain` and `--dry-run` write to stdout (BR-36). |
| Debug line | A stderr line starting `ssh-pass: debug: ` (BR-35). |
| Askpass mode | Invocation by an OpenSSH client through `SSH_ASKPASS` (FR-01). |
| Wrapper process | The ssh-pass process in wrapper mode; after exec its PID and start time belong to the target program. |
| Requesting process (R) | The parent process of an ssh-pass process running in askpass mode. |
| Bound ssh process | A requesting process that satisfies BR-04 (when BR-32 a applies, including the host check, BR-04 g). |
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
| Process hardening | Setting the core-dump size limit to 0 and, on Linux, closing the process memory to non-root processes of the same user: FR-48 and FR-75 in askpass mode, FR-180 and FR-181 in `add` and `set`. |
| Concurrent | Two invocations are concurrent if their lifetimes overlap: one starts before the other has exited. |
| Terminal answer | The line read from `/dev/tty` for a delegated prompt (FR-27). It can be a key passphrase or a password, so ssh-pass holds it in the same protected buffer type as a secret: FR-179, FR-76 and FR-91 apply to it. It is not a secret of an entry: it is never stored, and "Secret in memory" does not cover it. |

### Actors
| Actor | Human/System | Description |
|---|---|---|
| Operator | Human | Person who runs ssh-pass in a terminal or script to connect to hosts and to manage entries. |
| OpenSSH client (`ssh`) | System | OpenSSH client version 8.4 or later; starts ssh-pass in askpass mode once per prompt. ssh-pass runs it as `ssh -V` (version check, FR-07) and `ssh -G` (destination, BR-27). |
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

Primary flow (informative, mapping mode, v0.2):
1. Operator runs `ssh-pass admin@10.0.0.1`; the config file holds the rule `match = "admin@10.0.0.1"`, `entry = "router"` (an exact host; A-38 h).
2. ssh-pass validates the arguments, runs `ssh -V`, reads and checks the config file, runs `ssh -G admin@10.0.0.1` and obtains the destination `admin@10.0.0.1`.
3. The first matching rule selects entry `router`; ssh-pass confirms that it exists without reading the secret.
4. ssh-pass sets `SSH_PASS_BINDING` to that rule and replaces itself with `ssh` as in step 3 of the v0.1 flow, with `SSH_PASS_ENTRY=router`.
5. At the password prompt, askpass mode runs the host check (BR-32): it reads the arguments of the ssh process, runs `ssh -G` with them, obtains `admin@10.0.0.1`, finds that the rule names `router`, and releases the secret as in step 5 of the v0.1 flow.

Primary flow (informative, generic mode with host binding, v0.2):
1. Operator runs `ssh-pass --pass router -- scp f admin@10.0.0.1:/tmp/` with the rule above.
2. ssh-pass validates the arguments, runs `ssh -V`, reads the config file, confirms that a rule names `router` and that the entry exists, sets `SSH_PASS_BINDING` and the variables of FR-11 to FR-17 and FR-67, and replaces itself with `scp`.
3. `scp` starts an `ssh` process for `admin@10.0.0.1`, which asks `admin@10.0.0.1's password: ` through askpass.
4. ssh-pass classifies a password prompt, confirms BR-04 a to f, reads the arguments of that ssh process, runs `ssh -G` with them, obtains `admin@10.0.0.1`, finds that the first matching rule names `router`, and releases the secret as in step 5 of the v0.1 flow.

Primary flow (informative, pass-through through the proxy form, revision 2.1):
1. The operator's shell function `ssh` (`function ssh; ssh-pass --ssh $argv; end`) runs `ssh-pass --ssh -p 2222 dev@build.example uptime`; the config file holds only the rule `match = "root@10.0.5.0/24"`, `entry = "devices"`, and no `default`.
2. ssh-pass validates the arguments, runs `ssh -V`, reads and checks the config file, runs `ssh -G -p 2222 dev@build.example uptime` and obtains the destination `dev@build.example`.
3. No rule matches (the CIDR rule matches no name) and there is no default entry: ssh-pass replaces itself with `ssh -p 2222 dev@build.example uptime`, with its environment unchanged, and does not access the backend.
4. `ssh` authenticates with the operator's keys or agent, or asks for a password itself, exactly as without ssh-pass.

Mode selection
- FR-01 [Must]: When ssh-pass starts with `SSH_PASS_ENTRY` set to a non-empty value and exactly one argument that is not a reserved word (BR-12), ssh-pass shall run in askpass mode with that argument as the prompt text.
- FR-02 [Must]: When FR-01 does not apply and the first argument after the ssh-pass options (FR-120) is `--pass` followed by an entry name, or `--pass=<entry>`, ssh-pass shall run in wrapper mode with that entry.
- FR-03 [Must]: When FR-01 does not apply and the first argument is `add`, `set`, `rm` or `ls`, ssh-pass shall run the named entry-management command.
- FR-04 [Should]: When the only argument is `--help` or `-h`, ssh-pass shall write usage text to stdout.
- FR-05 [Should]: When the only argument is `--version` or `-V`, ssh-pass shall write `ssh-pass <major>.<minor>.<patch>` and LF to stdout.
- FR-120 [Must]: When FR-01 does not apply, ssh-pass shall treat the leading arguments `-v` and `--dry-run` as ssh-pass options (BR-26).
- FR-121 [Must]: When FR-01 does not apply and the first argument after the ssh-pass options is none of `--pass`, `--pass=<entry>`, `--ssh`, `--`, `add`, `set`, `rm`, `ls`, `explain`, `-h`, `--help`, `-V` and `--version`, ssh-pass shall run in mapping mode with that argument and every following argument as the ssh arguments.
- FR-186 [Must] (A-48): When FR-01 does not apply and the first argument after the ssh-pass options is `--ssh`, ssh-pass shall run in mapping mode with every following argument, possibly none, as the ssh arguments (proxy form, BR-26 f).
- FR-187 [Must] (A-48): In the proxy form, ssh-pass shall treat every argument after `--ssh` as an ssh argument, including arguments that equal an ssh-pass option, a command word, `--pass`, `--`, or a help or version flag.
- FR-122 [Must]: When FR-01 does not apply and the first argument after the ssh-pass options is `explain`, ssh-pass shall run the explain command with every following argument as the ssh arguments.
- FR-123 [Must]: If the arguments match none of the forms of BR-26, then ssh-pass shall exit 2 (E-50, E-51).
- FR-124 [Must]: If the first argument after the ssh-pass options is `--`, then ssh-pass shall write the usage message of BR-38 with the reason `generic mode needs --pass <entry>` (E-51).
- FR-169 [Must]: Before it opens any file, ssh-pass shall connect each of the file descriptors 0, 1 and 2 that is not open to `/dev/null` (E-66).

Wrapper mode
- FR-06 [Must]: In wrapper mode and in `add`, `set` and `rm`, ssh-pass shall check the entry name given on the command line against BR-02 before starting any program or accessing the backend. Entry names from the config file are checked by BR-28 f.
- FR-07 [Must]: In wrapper mode, ssh-pass shall determine the OpenSSH version (BR-08) by running `ssh -V`, with `ssh` resolved through `PATH`, before starting the target program.
- FR-08 [Must]: In wrapper mode, ssh-pass shall confirm that the entry exists in the backend before starting the target program. Exception: pass-through (FR-190).
- FR-103 [Must] (split from FR-08 in 2.0): In wrapper mode, ssh-pass shall not read the secret of any entry.
- FR-09 [Must]: In plain wrapper mode, ssh-pass shall replace its own process image with the `ssh` executable whose version passed FR-07. Exception: `--dry-run` (FR-155).
- FR-56 [Must]: In plain wrapper mode, ssh-pass shall pass `-o` and `NumberOfPasswordPrompts=1` to `ssh` as its first two arguments. Exception: pass-through (FR-189).
- FR-104 [Must] (split from FR-56 in 2.0): In plain wrapper mode with `--pass`, ssh-pass shall pass to `ssh`, after the two arguments of FR-56, every argument after the entry name, unchanged and in the original order.
- FR-10 [Must]: In generic mode, ssh-pass shall replace its own process image with the program named by the first argument after `--`, resolved through `PATH`. Exception: `--dry-run` (FR-155).
- FR-57 [Must]: In generic mode, ssh-pass shall pass to the program every argument after the program name, unchanged and in the original order, with no argument added.
- FR-11 [Must]: The wrapper shall set `SSH_ASKPASS` in the target environment to the absolute path of the running ssh-pass executable with all symbolic links resolved. Exception: pass-through (BR-40 c), here and in FR-12 to FR-17 and FR-67.
- FR-12 [Must]: The wrapper shall set `SSH_ASKPASS_REQUIRE=force` in the target environment. Exception: pass-through (BR-40 c).
- FR-13 [Must]: The wrapper shall set `SSH_PASS_ENTRY` in the target environment to the name of the entry of the invocation (in mapping mode the entry selected by BR-29). Exception: pass-through (BR-40 c).
- FR-14 [Must]: The wrapper shall set `SSH_PASS_WRAPPER_PID` in the target environment to the decimal PID of the wrapper process. Exception: pass-through (BR-40 c).
- FR-67 [Must]: The wrapper shall set `SSH_PASS_WRAPPER_START` in the target environment to the start time (BR-15) of the wrapper process. Exception: pass-through (BR-40 c).
- FR-15 [Must]: When the inherited `SSH_ASKPASS` is non-empty and does not resolve to the ssh-pass executable (BR-17), the wrapper shall set `SSH_PASS_ORIG_ASKPASS` in the target environment to the inherited `SSH_ASKPASS` value. Exception: pass-through (BR-40 c).
- FR-16 [Must]: When the inherited `SSH_ASKPASS` is unset or empty, the wrapper shall remove `SSH_PASS_ORIG_ASKPASS` from the target environment. Exception: pass-through (BR-40 c).
- FR-17 [Must]: When the inherited `SSH_ASKPASS` resolves to the ssh-pass executable (BR-17; ssh-pass started under another ssh-pass), the wrapper shall pass the inherited `SSH_PASS_ORIG_ASKPASS` value to the target unchanged. In pass-through it is unchanged as well (BR-40 c).
- FR-18 [Must]: The wrapper shall pass every environment variable not named in FR-11 to FR-17, FR-67, FR-142, FR-143, FR-159, FR-160 or FR-168 to the target program unchanged.

Mapping mode and destination (v0.2)
- FR-125 [Must]: In mapping mode, ssh-pass shall determine the destination by running `ssh -G` per BR-27, in step 4 of the pre-flight (BR-14). Exceptions: FR-193, FR-194.
- FR-126 [Must]: In mapping mode, ssh-pass shall use the entry that BR-29 selects for the destination as the entry of the invocation.
- FR-128 [Must]: If `ssh -G` fails (BR-27 d) in the wrapper pre-flight, in the explain command or with `--dry-run`, then ssh-pass shall exit 11 (E-53, E-54). The no-destination outcome of BR-27 e is not a failure there (FR-188), and in the cases of FR-193 and FR-194 no `ssh -G` runs (BR-40 a).
- FR-129 [Must]: In mapping mode, ssh-pass shall pass to `ssh`, after the two arguments of FR-56, every ssh argument, unchanged and in the original order. Exception: pass-through (FR-189).
- FR-130 [Must]: ssh-pass shall start every `ssh -G` child (BR-27) with its stdin connected to `/dev/null`.
- FR-131 [Must]: ssh-pass shall not copy the output of an `ssh -G` child to its own stdout.
- FR-132 [Must]: In plain wrapper mode with `--pass`, also with `--dry-run`, ssh-pass shall not read the config file.
- FR-133 [Must]: In plain wrapper mode with `--pass`, also with `--dry-run`, ssh-pass shall not run `ssh -G`.

Pass-through (v0.2, revision 2.1)
- FR-188 [Must] (A-44, replaces FR-127): When pass-through applies (BR-40 a), ssh-pass shall replace its own process image with `ssh` per FR-09 instead of exiting. Exception: `--dry-run` (FR-155).
- FR-189 [Must]: In pass-through, ssh-pass shall pass every ssh argument to `ssh` unchanged and in the original order, with no argument added.
- FR-190 [Must]: In pass-through, ssh-pass shall not perform the existence check of FR-08.
- FR-202 [Must] (split from FR-190): In pass-through, ssh-pass shall not request unlocking of the backend (FR-41, FR-65). FR-103 already forbids reading a secret in wrapper mode.
- FR-191 [Must] (A-45): In pass-through, ssh-pass shall add no variable to the environment that `ssh` receives (BR-40 c).
- FR-203 [Must] (A-45, split from FR-191): In pass-through, ssh-pass shall change the value of no variable in the environment that `ssh` receives, including `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE` and every `SSH_PASS_*` variable (BR-40 c).
- FR-204 [Must] (A-45, split from FR-191): In pass-through, ssh-pass shall remove no variable from the environment that `ssh` receives, including every inherited `SSH_PASS_*` variable (BR-40 c).
- FR-192 [Must] (A-50): In pass-through without `-v`, ssh-pass shall write nothing to stdout or stderr.
- FR-193 [Must] (A-46): When, in mapping mode, the ssh argument list is empty, ssh-pass shall skip step 4 of BR-14 (no `ssh -G`) and pass through.
- FR-194 [Must] (A-49): When, in mapping mode, also with `--dry-run`, the config file yields no rules and no default entry, ssh-pass shall skip step 4 of BR-14 (no `ssh -G`) and pass through. The explain command still runs `ssh -G` (FR-150).
- FR-195 [Must] (A-50): If one of the steps 1 to 4 of the mapping-mode pre-flight fails (BR-14), then ssh-pass shall exit with that step's status (2, 6, 10 or 11) instead of passing through.
- FR-205 [Must] (A-50, split from FR-195): If, in mapping mode, the entry that a rule or the default selected does not exist (BR-14 step 5, E-09), then ssh-pass shall exit 3 instead of passing through.

Config file (v0.2)
- FR-134 [Must]: ssh-pass shall read the config file (BR-25) only in mapping mode, in generic mode and in the explain command, each also with `--dry-run`.
- FR-135 [Must]: In askpass mode, ssh-pass shall not read the config file.
- FR-136 [Must]: If the config file does not exist (BR-28 a), then ssh-pass shall continue with no rules and no default entry.
- FR-137 [Must]: If the config file fails a check of BR-28 b to f, then ssh-pass shall exit 10 (E-55 to E-57).
- FR-138 [Must]: If FR-137 applies, then ssh-pass shall write the stderr line of BR-28 g, which contains no value from the config file.

CIDR rules (v0.2, revision 2.1)
- FR-196 [Must] (A-51): ssh-pass shall treat a rule whose host part contains `/` as a CIDR rule (BR-39), and every other rule as a glob rule (BR-30).
- FR-197 [Must] (A-51): If the host part of a CIDR rule is not an address followed by `/` and a valid prefix length (BR-39 a), then ssh-pass shall fail check f of BR-28 (exit 10, E-57).
- FR-198 [Must] (A-51): If the address of a CIDR rule has a bit set after its prefix length (BR-39 b), then ssh-pass shall fail check f of BR-28 (exit 10, E-57).
- FR-199 [Must] (A-52, A-53): ssh-pass shall count the host part of a CIDR rule as matching a hostname that is a numeric address (BR-39 c) of the rule's address family inside the rule's range (BR-39 d).
- FR-206 [Must] (A-53, split from FR-199): ssh-pass shall count the host part of a CIDR rule as not matching a numeric address of the rule's address family outside the rule's range (BR-39 d).
- FR-207 [Must] (A-52, split from FR-199): ssh-pass shall count the host part of a CIDR rule as not matching a numeric address of the other address family; `::ffff:a.b.c.d` is an IPv6 address (BR-39 c, d).
- FR-200 [Must] (A-52): ssh-pass shall count the host part of a CIDR rule as not matching a hostname that is a name (BR-39 c).

Default entry and one entry per connection (v0.2)
- FR-139 [Must]: Where the config file defines `default`, ssh-pass shall select that entry in mapping mode for a destination that no rule matches (BR-29).
- FR-140 [Must]: ssh-pass shall select the entry of a wrapper invocation once, before the target program starts, and shall not change it afterwards (C-04, BR-11).

Binding data, wrapper side (v0.2)
- FR-141 [Must]: If, in generic mode, no rule of the config file names the entry, then ssh-pass shall exit 9 (E-58).
- FR-142 [Must]: In generic mode, the wrapper shall set `SSH_PASS_BINDING` in the target environment to the binding data of BR-34.
- FR-168 [Must] (A-42): In mapping mode, when a rule selected the entry (BR-29 step 1), the wrapper shall set `SSH_PASS_BINDING` in the target environment to the binding data of the rules from the first rule up to and including the matched rule, in file order (BR-34).
- FR-143 [Must]: In plain wrapper mode with `--pass`, and in mapping mode when the default entry was selected, the wrapper shall remove `SSH_PASS_BINDING` from the target environment.

Explain command (v0.2)
- FR-150 [Must]: When the explain command runs, ssh-pass shall perform steps 1 to 5 of the explain column of BR-14; step 5 is not performed when pass-through applies (BR-40 a).
- FR-151 [Must]: When the explain command has determined the destination, or `ssh -G` has reported no destination (BR-27 e), ssh-pass shall write the report of BR-36 to stdout.
- FR-152 [Must]: The explain command shall exit with the status of its pre-flight (BR-14), which is 0 when every step passes, including when pass-through applies (BR-40 a).
- FR-153 [Must]: When the explain command runs, ssh-pass shall not read the secret of any entry.

Dry run (v0.2)
- FR-154 [Must]: When `--dry-run` is given, ssh-pass shall perform the pre-flight steps 1 to 5 of its wrapper mode (BR-14), without the steps that BR-40 a skips when pass-through applies.
- FR-155 [Must]: When `--dry-run` is given, ssh-pass shall not start the target program.
- FR-156 [Must]: When `--dry-run` is given and the entry of the invocation is known or pass-through applies (BR-40 a), ssh-pass shall write the report of BR-36 to stdout.
- FR-157 [Must]: When `--dry-run` is given, ssh-pass shall exit with the status of its pre-flight (BR-14) including, in generic mode, the command lookup of FR-170; the status is 0 when every step passes, including when pass-through applies (BR-40 a).
- FR-170 [Must]: When `--dry-run` is given in generic mode, ssh-pass shall look up the command through `PATH` as FR-10 would, without executing it (outcomes E-12, E-13).
- FR-171 [Must] (A-38 h): When `explain` or `--dry-run` reports a rule whose host pattern (the host part of a glob rule) contains at least one character other than `*` and has a `*` that is not directly followed by `.` (a `*` at the end of the host pattern counts), ssh-pass shall write the `warning:` line of BR-36 directly after that rule's `rule:` or `binding:` line.

Debug log (v0.2)
- FR-158 [Must]: When `-v` is given, ssh-pass shall write the debug lines of BR-35 a for the steps of the wrapper pre-flight, the explain command and `--dry-run`.
- FR-159 [Must]: When `-v` is given in wrapper mode, the wrapper shall set `SSH_PASS_VERBOSE=1` in the target environment. Exception: pass-through (BR-40 c).
- FR-160 [Must]: When `-v` is not given in wrapper mode, the wrapper shall remove `SSH_PASS_VERBOSE` from the target environment. Exception: pass-through (BR-40 c).
- FR-161 [Must]: In askpass mode, when `SSH_PASS_VERBOSE` equals `1`, ssh-pass shall write the debug lines of BR-35 b for its decisions.
- FR-162 [Must]: ssh-pass shall write debug lines only to stderr.
- FR-163 [Must]: ssh-pass shall write no secret in a debug line.
- FR-174 [Must] (split from FR-163 in 2.0): ssh-pass shall write no secret length in a debug line.
- FR-175 [Must] (split from FR-163 in 2.0): ssh-pass shall write no terminal answer (FR-27) in a debug line.
- FR-176 [Must] (split from FR-163 in 2.0): ssh-pass shall write no output of the original askpass program in a debug line.
- FR-164 [Must]: If writing a debug line fails, then ssh-pass shall continue as if the write had succeeded, without a change of exit status (E-63).
- FR-172 [Must] (A-38 h): When `-v` is given and the wrapper pre-flight, `explain` or `--dry-run` reports a glob rule whose host pattern (the host part of a glob rule) requires a `warning:` line of BR-36, ssh-pass shall write that line as a debug line (BR-35 a) directly after the rule's `rule:` or `binding:` debug line.
- FR-173 [Must]: ssh-pass shall write the `warning:` line of BR-36 only in the report (FR-171) and as the debug line of FR-172.

Documentation (v0.2)
- FR-165 [Must]: The README shall contain the sections of BR-37 in place of the section "Generic mode (`--`): trusted commands only".
- FR-201 [Should] (A-55): The README shall contain a section for devices with changing addresses that states points a. to d. of BR-41.

Askpass mode
- FR-19 [Must]: In askpass mode, ssh-pass shall classify the prompt as password prompt or other prompt according to BR-03.
- FR-20 [Must]: In askpass mode, ssh-pass shall determine whether the requesting process is the bound ssh process according to BR-04.
- FR-105 [Must] (split from FR-20 in 2.0): In askpass mode, ssh-pass shall use the PID and start time (BR-15) of the requesting process R as read for the decision of FR-20, not a later reading, for the release record (BR-05) and for the identity check of the abort (BR-13 c).
- FR-144 [Must]: In askpass mode, when BR-32 a applies, ssh-pass shall decide condition g of BR-04 by the host check of BR-32.
- FR-166 [Must]: In askpass mode, when BR-32 a applies, ssh-pass shall look up whether a release record for R exists before it runs `ssh -G`, without creating, changing or deleting a record (BR-32 g).
- FR-167 [Must]: If the lookup of FR-166 finds a release record, then ssh-pass shall count condition g of BR-04 as passed without running `ssh -G`.
- FR-185 [Must] (split from FR-167 in 2.0): If the lookup of FR-166 fails for a reason other than the absence of the record (BR-32 g), then ssh-pass shall count condition g of BR-04 as passed without running `ssh -G`.
- FR-184 [Must]: If the lookup of FR-166 failed for a reason other than the absence of the record, then ssh-pass shall handle step 4 of BR-24 as a failed release-record creation (FR-58, E-19).
- FR-145 [Must]: If the host check finds that the entry is not bound to the destination (BR-32 c) and FR-87 does not apply, then ssh-pass shall write the stderr line `ssh-pass: entry '<entry>' is not bound to <user>@<hostname>; prompt delegated` before it delegates the prompt (E-59).
- FR-146 [Must]: If the host check cannot determine the destination (BR-32 d) and FR-87 does not apply, then ssh-pass shall write the stderr line `ssh-pass: cannot determine the destination of ssh process <R>: <cause>; prompt delegated` before it delegates the prompt (E-60, E-61).
- FR-147 [Must]: If the host check fails (BR-32 c, d), then ssh-pass shall not read the backend.
- FR-148 [Must]: ssh-pass shall complete the host check before it creates a release record (FR-22) and before it reads the backend.
- FR-149 [Must]: In askpass mode, ssh-pass shall not run `ssh -G` for an other prompt.
- FR-21 [Must]: When the prompt is a password prompt, the requesting process is the bound ssh process and no release record exists for that process (BR-05), ssh-pass shall write the secret of the entry named by `SSH_PASS_ENTRY`, followed by one LF, to stdout. Exceptions: FR-86, FR-88.
- FR-66 [Must]: ssh-pass shall deliver every release so that an OpenSSH client that reads at most 1023 bytes and then closes the pipe (C-07) receives the complete secret, for every valid secret length (BR-07).
- FR-106 [Must] (split from FR-66 in 2.0): ssh-pass shall exit 0 after every complete release of FR-66, also when the OpenSSH client closes the pipe directly after reading the 1023rd byte (C-07).
- FR-22 [Must]: Before reading the secret from the backend for FR-21, ssh-pass shall create the release record for the requesting process (BR-05, BR-10).
- FR-23 [Must]: If a password prompt arrives from a bound ssh process that already has a release record, then ssh-pass shall perform the abort action (BR-13).
- FR-24 [Must]: If reading the secret for FR-21 fails (E-15 to E-18), then ssh-pass shall perform the abort action (BR-13) with a reason that names the failure.
- FR-58 [Must]: If creating the release record (FR-22) fails (E-19), then ssh-pass shall perform the abort action (BR-13).
- FR-107 [Must] (split from FR-23 and FR-58 in 2.0): If FR-23 or FR-58 applies, then ssh-pass shall not read the backend.
- FR-86 [Must]: If the process hardening (FR-48, FR-75) fails in askpass mode and the prompt is a password prompt from the bound ssh process, then ssh-pass shall perform the abort action (BR-13) with the reason of E-42. Precedence: BR-24.
- FR-87 [Must]: If the process hardening (FR-48, FR-75) fails in askpass mode and FR-86 does not apply, then ssh-pass shall exit 1 (E-44).
- FR-97 [Must] (split from FR-87 in 1.8): If FR-87 applies, then ssh-pass shall exit before starting the original askpass and before opening `/dev/tty`.
- FR-88 [Must]: If the signal handlers of BR-20 cannot be installed for a release (BR-22 a), then ssh-pass shall perform the abort action (BR-13) with the reason of E-45. Precedence: BR-24.
- FR-95 [Must] (split from FR-86 and FR-88 in 1.8): If FR-86 or FR-88 applies, then ssh-pass shall not create a release record.
- FR-96 [Must] (split from FR-86 and FR-88 in 1.8): If FR-86 or FR-88 applies, then ssh-pass shall not read the backend.
- FR-89 [Must]: If the signal handlers of BR-20 cannot be installed for terminal delegation (BR-22 c), then ssh-pass shall exit 1 (E-46).
- FR-98 [Must] (split from FR-89 in 1.8): If FR-89 applies, then ssh-pass shall write nothing to `/dev/tty`.
- FR-108 [Must] (split from FR-87 and FR-89 in 2.0): If FR-87 or FR-89 applies, then ssh-pass shall write nothing to stdout.
- FR-93 [Must]: If a handled signal (BR-20) arrives while ssh-pass performs the abort action (BR-13), then ssh-pass shall hold the signal until the abort action has completed (BR-13 g) (E-48).
- FR-94 [Must]: If ssh-pass receives a handled signal (BR-20) in the release state (BR-22 a) while the bound ssh process R is still its parent process, then ssh-pass shall send SIGTERM to R before exiting (E-38).
- FR-25 [Must]: When the prompt is an other prompt or the requesting process is not the bound ssh process, and a usable original askpass exists, ssh-pass shall run the program in `SSH_PASS_ORIG_ASKPASS` with the prompt as its only argument. Exception: FR-87.
- FR-101 [Must] (split from FR-25 in 1.8): When ssh-pass runs the original askpass program (FR-25), ssh-pass shall pass it the environment ssh-pass received, including `SSH_ASKPASS_PROMPT`.
- FR-26 [Must]: When delegating to the original askpass program, ssh-pass shall copy that program's stdout to its own stdout unchanged.
- FR-51 [Must]: When delegating to the original askpass program, ssh-pass shall exit with that program's exit status.
- FR-27 [Must]: When the prompt is an other prompt or the requesting process is not the bound ssh process, and no usable original askpass exists, ssh-pass shall write the line read from `/dev/tty` (FR-53) to stdout, unless FR-73, FR-87 or FR-89 applies.
- FR-183 [Must] (split from FR-27 in 2.0): ssh-pass shall follow the line written by FR-27 with one LF.
- FR-53 [Must]: Under the conditions of FR-27, ssh-pass shall write the display form (BR-21) of the prompt to `/dev/tty` before reading one line from `/dev/tty`.
- FR-73 [Must]: If the line read from `/dev/tty` for FR-27 is longer than 1023 bytes (LF not counted), then ssh-pass shall refuse it by writing nothing to stdout.
- FR-82 [Must] (split from FR-73 in 1.7): If ssh-pass refuses a terminal answer under FR-73, then ssh-pass shall exit 1 (stderr line per BR-09).
- FR-78 [Must]: If ssh-pass refuses a terminal answer under FR-73, then ssh-pass shall read and discard the rest of that typed line, up to and including its LF or up to end of input, before exiting.
- FR-83 [Must] (split from FR-78 in 1.7): If ssh-pass refuses a terminal answer under FR-73, then ssh-pass shall not read input typed after the LF of that line.
- FR-28 [Must]: When reading from `/dev/tty` for FR-27, ssh-pass shall disable terminal echo, except where FR-68 applies.
- FR-68 [Should]: When the prompt is a host-key confirmation prompt (BR-06), ssh-pass shall read the terminal answer of FR-27 with echo enabled.
- FR-29 [Should]: When `SSH_ASKPASS_PROMPT` equals `none` and no usable original askpass exists, ssh-pass shall write the display form (BR-21) of the prompt and LF to `/dev/tty`. Exceptions: FR-87, FR-89.
- FR-102 [Should] (split from FR-29 in 1.8): Under the conditions of FR-29, ssh-pass shall not read input.
- FR-109 [Should] (split from FR-102 in 2.0): Under the conditions of FR-29, ssh-pass shall write nothing to stdout.
- FR-30 [Must]: ssh-pass shall not create, modify or delete a release record for a delegated prompt (except removal of stale records under BR-10 d).

Entry management
- FR-31 [Must]: When `ssh-pass add <entry>` runs and the entry does not exist, ssh-pass shall store the secret read per FR-35/FR-36 as a new entry in the `ssh-pass` namespace.
- FR-79 [Must]: If two or more `ssh-pass add <entry>` calls for the same entry run concurrently, then at most one of them shall store its secret.
- FR-84 [Must] (split from FR-79 in 1.7, qualified in 1.8): Under the condition of FR-79, every call that has read a valid secret (BR-07), meets no other error case and does not store its secret shall exit 7.
- FR-85 [Must] (split from FR-79 in 1.7): Under the condition of FR-79, a call that exits 7 shall leave no item of its own in the backend.
- FR-32 [Must]: When `ssh-pass set <entry>` runs and the entry does not exist, ssh-pass shall store the secret read per FR-35/FR-36 as a new entry in the `ssh-pass` namespace.
- FR-110 [Must] (split from FR-32 in 2.0): When `ssh-pass set <entry>` runs and the entry exists, ssh-pass shall replace its secret with the secret read per FR-35/FR-36.
- FR-33 [Must]: When `ssh-pass rm <entry>` runs and the entry exists, ssh-pass shall delete the entry.
- FR-34 [Must]: When `ssh-pass ls` runs, ssh-pass shall write the names of all entries in the `ssh-pass` namespace to stdout, one name per line terminated by LF, sorted in ascending byte order.
- FR-35 [Must]: When `add` or `set` runs with stdin connected to a terminal, ssh-pass shall write `Secret for <entry>: ` to the terminal.
- FR-177 [Must] (split from FR-35 in 2.0): After writing the prompt of FR-35, ssh-pass shall read one answer from the terminal.
- FR-111 [Must] (split from FR-35 in 2.0): After reading the answer of FR-177, ssh-pass shall write `Repeat secret: ` to the terminal.
- FR-178 [Must] (split from FR-111 in 2.0): After writing the prompt of FR-111, ssh-pass shall read a second answer from the terminal.
- FR-63 [Must]: ssh-pass shall disable terminal echo while reading the answers of FR-177 and FR-178.
- FR-36 [Must]: When `add` or `set` runs with stdin not connected to a terminal, ssh-pass shall read stdin up to the first LF or end of input.
- FR-64 [Must]: ssh-pass shall remove the terminating LF, and one CR directly before it, from the input read by FR-36.
- FR-37 [Must]: If a management command receives more arguments than its syntax allows (`add`, `set`, `rm`: exactly one entry name; `ls`: none), then ssh-pass shall exit 2.
- FR-112 [Must] (split from FR-37 in 2.0): If FR-37 applies, then ssh-pass shall not write the surplus arguments to any output.
- FR-113 [Must] (behaviour of the v0.1 code, unspecified until 1.8): If the only argument is `add`, `set` or `rm` and FR-01 does not apply, then ssh-pass shall exit 2 (E-49).
- FR-114 [Must]: If FR-113 applies, then ssh-pass shall write the usage message of BR-38 with the reason `<command> takes exactly one entry name`, where `<command>` is the given argument.
- FR-115 [Must]: If FR-113 applies, then ssh-pass shall exit before accessing the backend, before writing a prompt and before reading input.
- FR-38 [Should]: ssh-pass shall label each stored item `ssh-pass: <entry>` so that the operator can identify it in Keychain Access or a Secret Service browser.

Backend
- FR-39 [Must]: On macOS, ssh-pass shall store entries as generic password items in the operator's default keychain.
- FR-40 [Must]: On Linux, ssh-pass shall store entries through the Secret Service API in the default collection.
- FR-41 [Must]: On macOS, when the keychain reports that it is locked, ssh-pass shall request unlocking through the system keychain-unlock dialog.
- FR-65 [Must]: On Linux, when the Secret Service reports the default collection as locked, ssh-pass shall call the Secret Service `Unlock` method and wait for the resulting prompt to complete.
- FR-74 [Must]: If `DBUS_SESSION_BUS_ADDRESS` fails the session-bus address rule (BR-23), then the Linux backend shall report the Secret Service as unavailable (E-11, E-17).
- FR-116 [Must] (split from FR-74 in 2.0): If FR-74 applies, then the Linux backend shall not connect to any address named in `DBUS_SESSION_BUS_ADDRESS` (NFR-10).
- FR-42 [Must]: ssh-pass shall create, read, modify, delete and list only items in the `ssh-pass` namespace (BR-01).

Secret hygiene
- FR-43 [Must]: ssh-pass shall not place a secret in the arguments of any process it starts.
- FR-44 [Must]: ssh-pass shall not place a secret in its own environment or in the environment of any process it starts.
- FR-45 [Must]: ssh-pass shall not write a secret to any file outside the backend's own storage, including release records and temporary files.
- FR-46 [Must]: ssh-pass shall not write a secret to stderr.
- FR-117 [Must] (split from FR-46 in 2.0): ssh-pass shall write a secret to stdout only as a release (FR-21).
- FR-47 [Must]: ssh-pass shall overwrite with zero bytes every buffer allocated by its own code that held a secret (including the answers of FR-177 and FR-178) before the buffer is released, on the success path and on every error path. Memory inside OS libraries (Security.framework, libsecret, D-Bus) is outside this requirement.
- FR-179 [Must] (split from FR-47 in 2.0): ssh-pass shall overwrite with zero bytes every buffer allocated by its own code that held a terminal answer (FR-27) before the buffer is released, on the success path and on every error path.
- FR-48 [Must]: In askpass mode, ssh-pass shall set its core-dump size limit to 0 before reading a secret. Failure: FR-86, FR-87.
- FR-180 [Must] (split from FR-48 in 2.0): In `add` and `set`, ssh-pass shall set its core-dump size limit to 0 before reading a secret. Failure: FR-92.
- FR-75 [Must]: On Linux, in askpass mode, ssh-pass shall deny non-root processes of the same user read access to its memory, from before it reads a secret until it exits. Failure: FR-86, FR-87.
- FR-181 [Must] (split from FR-75 in 2.0): On Linux, in `add` and `set`, ssh-pass shall deny non-root processes of the same user read access to its memory, from before it reads a secret until it exits. Failure: FR-92.
- FR-92 [Must]: If, in `add` or `set`, the process hardening (FR-180, FR-181) fails, then ssh-pass shall exit 1 (E-43).
- FR-182 [Must] (split from FR-92 in 2.0): If, in `add` or `set`, the signal handlers of BR-20 cannot be installed, then ssh-pass shall exit 1 (E-43).
- FR-118 [Must] (split from FR-92 in 2.0): If FR-92 or FR-182 applies, then ssh-pass shall exit before writing the prompt of FR-35 and before reading input.
- FR-100 [Must] (split from FR-92 in 1.8): If FR-92 or FR-182 applies, then ssh-pass shall store nothing.
- FR-76 [Should]: In askpass mode and in `add` and `set`, ssh-pass shall ask the operating system to exclude from swap every buffer that holds a secret or a terminal answer (FR-27), except the A-18 transient copy.
- FR-77 [Should]: If the operating system refuses a request of FR-76, then ssh-pass shall continue as if the request had succeeded, without a stderr line and without a change of exit status.
- FR-70 [Must]: If ssh-pass receives a handled signal (BR-20) while a secret is in memory, then ssh-pass shall zero the buffers of FR-47 before exiting, except the transient copy of A-18 (askpass mode: the buffer returned by the backend read, until its content has been copied into the signal-registered release buffer). Related: E-38; handler setup failures FR-88, FR-89, FR-182.
- FR-71 [Must]: If ssh-pass receives a handled signal (BR-20) while it has terminal echo disabled (FR-28, FR-63), then ssh-pass shall restore the terminal echo state before exiting.
- FR-72 [Must]: If ssh-pass receives a handled signal (BR-20) in the signal-protected state of a release or of `add`/`set` (BR-22 a, b), then ssh-pass shall exit with status 128 plus the signal number (SIGHUP 129, SIGINT 130, SIGQUIT 131, SIGTERM 143).
- FR-80 [Must] (split from FR-72 in 1.7, extended to BR-22 c): If ssh-pass receives a handled signal (BR-20) in a signal-protected state (BR-22), then ssh-pass shall write the stderr line of BR-20 c before exiting.
- FR-81 [Must] (split from FR-72 in 1.7): If ssh-pass receives a handled signal (BR-20) in the signal-protected state of a release or of `add`/`set` (BR-22 a, b), then ssh-pass shall exit without storing or releasing the secret.
- FR-90 [Must]: If ssh-pass receives SIGINT as a handled signal (BR-20) during terminal delegation (BR-22 c), then ssh-pass shall exit with status 1.
- FR-119 [Must] (split from FR-90 in 2.0): If ssh-pass receives SIGHUP, SIGQUIT or SIGTERM as a handled signal (BR-20) during terminal delegation (BR-22 c), then ssh-pass shall exit with status 128 plus the signal number (SIGHUP 129, SIGQUIT 131, SIGTERM 143).
- FR-99 [Must] (split from FR-90 in 1.8): If ssh-pass receives a handled signal (BR-20) during terminal delegation (BR-22 c), then ssh-pass shall write nothing to stdout.
- FR-91 [Must]: If ssh-pass receives a handled signal (BR-20) during terminal delegation (BR-22 c), then ssh-pass shall zero the buffer that holds the terminal answer before exiting.

Rationale (informative; moved out of the requirements in 1.7)
- FR-48, FR-75, FR-180, FR-181: defence in depth against tools that read process memory or crash dumps, such as crash reporters, core-dump collectors and debuggers attached from the operator's session. They do not bring malicious same-user code into the threat model (A-02).
- FR-73: OpenSSH reads at most 1023 bytes of an askpass answer (C-07), so a longer answer would reach the server cut short; the same limit applies to secrets (BR-07).
- FR-78, FR-83: an unread tail of a refused line stays in the terminal's input queue and reaches the next process that reads the terminal, such as the operator's shell, which would run it as a command.
- FR-86, FR-88: an exit 1 would make ssh send an empty password (C-07); the abort keeps the one-attempt guarantee of the Problem Statement (A-04).
- FR-80: the line tells the operator that ssh-pass, not the server, ended the attempt.
- FR-81: a handled signal is a request to stop; storing or releasing after it would complete an action the operator or the system has cancelled.
- FR-89, FR-98: without the handlers, a signal after the prompt was written would leave echo disabled (FR-71 cannot run) and the typed answer unzeroed (FR-91); refusing before the first write leaves the terminal unchanged.
- FR-90, FR-119: SIGINT during a terminal read is the operator pressing Ctrl-C at the prompt. It declines the prompt like end of input (E-23) and is reported as an askpass failure (exit 1); 130 stays reserved for an interruption while a secret of an entry is in memory (FR-72). SIGHUP, SIGQUIT and SIGTERM come from outside the prompt (hang-up, kill), so their 128 + n status tells the caller which signal ended ssh-pass.
- FR-91, FR-99: the terminal answer can be a key passphrase or a password (Terms), so it is zeroed like a secret and never written after the signal.
- FR-92, FR-100, FR-118, FR-182: without the hardening a crash during input could write the secret to a core dump; without the handlers a signal during input would leave echo disabled and the input unzeroed. Exiting before the first prompt means the operator has typed nothing.
- FR-93, FR-94: ssh waits for askpass (C-12); if askpass dies of a signal before ssh has been stopped, ssh receives no answer and sends an empty password (C-07).
- BR-20 a: an ignored signal cannot end the process, so it exposes no secret and leaves the echo state unchanged; replacing an ignore set by the caller (for example `nohup` or a background job) would turn a deliberately ignored signal into a termination.
- FR-79: none of the racing calls storing is permitted (fail closed, DN-09; E-41).
- FR-130, FR-131: in askpass mode the stdin of ssh-pass is the stdin of the ssh process, which can carry the data stream of `scp`, `rsync` or `git` (C-19), and its stdout is the channel of the secret; the `ssh -G` child must use neither.
- FR-132, FR-133: a broken or unrelated config file never blocks a session with an explicit `--pass` (A-27); in plain wrapper mode the destination needs no check (A-05).
- FR-140: a second entry after a failed attempt would be "try defaults until one works", a non-goal (C-04).
- FR-145, FR-146: the operator sees why a prompt of an ssh process in generic mode or in mapping mode with a matched rule was not answered from the store (A-26).
- FR-148: the `ssh -G` child is started while no secret is in memory, so it cannot inherit one.
- FR-166: a second password prompt of an ssh process that already received the secret must end in the abort of FR-23, whatever its destination; checking the record first keeps the one-attempt guarantee independent of the host check.
- FR-167: a found record means that this ssh process already had its one release, so the prompt is aborted (BR-24 step 4) without spending up to 5 s on `ssh -G`.
- FR-185: when ssh-pass cannot tell whether a record exists, it assumes one exists (fail closed): a second release is worse than an aborted connection.
- FR-168: the rules up to the matched rule let the host check apply first-match semantics at the prompt, so a destination that an earlier rule assigns to another entry is not answered with this entry (A-42).
- FR-184: with the lookup failed, the record cannot be trusted to be created either; handling step 4 as failed gives the abort of E-19 instead of a release without a record.
- FR-163: a secret's length narrows a guess; a terminal answer can be a passphrase; the original askpass output can be a password.
- FR-187: the shell function `ssh` passes every argument the operator types; any argument that ssh-pass read as its own (`-v`, `ls`, `rm x`) would change what `ssh` does, and `rm x` would delete an entry (A-48).
- FR-190, FR-202: an unmapped host must not trigger a Keychain or Secret Service unlock dialog, and pass-through reads no secret (A-38 j).
- FR-191, FR-203, FR-204: plain `ssh` started from the same shell would receive exactly this environment; removing only the `SSH_PASS_*` variables under another wrapper would break that wrapper's askpass calls (A-45).
- FR-192: plain `ssh` writes no ssh-pass line; the operator asked for transparent behaviour.
- FR-193, FR-194: no destination can select an entry, so `ssh -G` is not needed; without a config file, `ssh` reports its own errors (A-46, A-49).
- FR-195, FR-205: with a broken config file, an `ssh -G` failure or a missing selected entry, ssh-pass cannot tell whether the destination is mapped; a silent fallback would make a mapped host lose its password without a message, so ssh-pass reports the error instead (A-50).
- FR-198 (informative): a value such as `10.0.5.7/24` names one host and a range at once; refusing it makes the operator write `10.0.5.7/32` or `10.0.5.0/24`, so a whole range is not bound by mistake (A-51).
- FR-200: a name can resolve to any address and can be registered by anyone who controls its DNS zone; only a printed numeric address is known to lie in the range (A-38 k).

Retired IDs (kept for traceability; numbers are not reused)
- FR-49, FR-50, FR-52, FR-54, FR-55, FR-59, FR-60, FR-61, FR-62: retired in 1.3, see BR-19 (success exits 0).
- FR-69: retired in 1.3, see BR-13 c (behaviour) and DN-05 (Linux pidfd mechanism).
- SC-70: retired in 1.3, see SC-69 and SC-83 (observable outcome) and DN-06 (single-write mechanism and its design-level test).
- SC-77: retired in 1.3, see SC-72 (identity check outcome) and DN-05 (design-level test).
- A-13: retired in 1.2, see BR-10 and DN-04.
- Revision 2.0 retires no ID. It narrows E-01 (contract change 1) and replaces the SC-04 rows `foo` and `get router` (now SC-113, SC-114).
- FR-127 ("If, in mapping mode, BR-29 selects no entry, then ssh-pass shall exit 9 (E-52)"): retired in 2.1, replaced by FR-188 and BR-40 (contract change 11). Revision 2.1 changes E-52, SC-114, SC-115, SC-116 (row "an empty file"), SC-120 (last row) and SC-125 (row 2) in place.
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
  g. When BR-32 a applies (generic mode; mapping mode with a matched rule), the host check of BR-32 passes, or a release record for R already exists (BR-32 g). It is evaluated only for a password prompt and only when a. to f. hold; other prompts are delegated whether or not R is bound (FR-25, FR-27).
- BR-05: A release record identifies a requesting process by the triple (boot ID (BR-18), PID, start time (BR-15)). At most one release occurs per triple, also when two askpass invocations for the same triple are concurrent.
- BR-06: A prompt is a host-key confirmation prompt if, with trailing whitespace removed, it ends with `(yes/no)?` or `(yes/no/[fingerprint])?`, or starts with `Please type 'yes', 'no' or the fingerprint`.
- BR-07: A secret is valid if and only if it is 1 to 1023 bytes long and contains no NUL (0x00), CR (0x0D) or LF (0x0A) byte (reason: C-07). Invalid secret -> exit 8, nothing stored.
- BR-08: The OpenSSH version is the first match of `OpenSSH_<major>.<minor>` (decimal integers) in the combined stdout and stderr of `ssh -V`. The version is accepted if and only if (major, minor) >= (8, 4), compared numerically with major first. Examples: `OpenSSH_10.6p1` accepted; `OpenSSH_10.0p2` accepted; `OpenSSH_8.4p1` accepted; `OpenSSH_8.3p1` rejected; `OpenSSH_9.9p2, LibreSSL 3.3.6` accepted; `dropbear v2022.83` unrecognised.
- BR-09: Exit codes:

  | Code | Meaning | Emitted by |
  |---|---|---|
  | 0 | Success (BR-19) | management commands, `--help`, `--version`, askpass release and terminal delegation, `explain`, `--dry-run` (also when pass-through applies) |
  | 1 | Askpass failure or abort, including SIGINT during terminal delegation (FR-90); any failure not covered by another row | askpass mode; any mode |
  | 2 | Usage error (including the argument forms of BR-26), invalid entry name, surplus arguments | all modes |
  | 3 | Entry not found | wrapper pre-flight (also `--dry-run`), `explain`, `rm` |
  | 4 | Backend locked and not unlocked, or access denied (E-10) | wrapper pre-flight, `explain`, management commands |
  | 5 | Backend unavailable (E-11) | wrapper pre-flight, `explain`, management commands |
  | 6 | `ssh` not found, version unrecognised, version below 8.4, or `ssh -V` timed out | wrapper pre-flight, `explain` |
  | 7 | Entry already exists | `add` |
  | 8 | Invalid secret input (BR-07, confirmation mismatch, end of input before a secret) | `add`, `set` |
  | 9 | No rule names the generic-mode entry (E-58). Before 2.1 also no entry for a mapping-mode destination; that case passes through now (E-52) | generic-mode pre-flight (also `--dry-run`) |
  | 10 | Config file error (BR-28, E-55 to E-57) | wrapper pre-flight, `explain` |
  | 11 | `ssh -G` failed or timed out (BR-27 d, E-53, E-54) | wrapper pre-flight, `explain` |
  | 126 | Target program found but not executable | wrapper |
  | 127 | Target program not found | wrapper |
  | 129 | SIGHUP in a signal-protected state (FR-72, FR-119) | askpass mode, `add`, `set` |
  | 130 | SIGINT in the signal-protected state of a release or of `add`/`set`, including secret input (FR-72, E-29) | askpass mode, `add`, `set` |
  | 131 | SIGQUIT in a signal-protected state (FR-72, FR-119) | askpass mode, `add`, `set` |
  | 143 | SIGTERM in a signal-protected state (FR-72, FR-119) | askpass mode, `add`, `set` |
  | relayed | Exit status of the original askpass program (FR-51) | askpass delegation |
  | other | After exec: the target program's own exit status (OpenSSH: 255 on connection or authentication error; 143 or 137 seen by the shell after an abort), also after pass-through | target program |

  Every exit status from 1 to 11, 126, 127, 129, 130, 131 or 143 that ssh-pass determines itself comes with at least one stderr line starting with `ssh-pass: `. When ssh-pass relays the original askpass program's exit status (FR-51), it writes nothing to stderr except debug lines (BR-35) when `SSH_PASS_VERBOSE` is `1` and, when BR-32 a applies (generic mode, mapping mode with a matched rule), the host-check line of FR-145 or FR-146. "Wrapper pre-flight" includes `--dry-run`.
- BR-10: Release-record storage:
  a. Records are kept in a per-user record directory. The directory lies under `XDG_RUNTIME_DIR` when that variable holds an absolute path; otherwise under `TMPDIR` when that holds an absolute path; otherwise under the system temporary directory. Exact names are in DN-04.
  b. ssh-pass creates the record directory with mode 0700 if it does not exist. Record creation fails if the record directory itself (its final path component, examined without following a symbolic link) is a symbolic link, is not owned by the operator, or grants any group or other permission. Symbolic links in parent components, such as `/var` -> `/private/var` on macOS, are permitted.
  c. A record holds the identity of BR-05 and the entry name, never a secret. It is at most 256 bytes, and only the operator can read or write it.
  d. During every askpass invocation, ssh-pass deletes a record only when its process is affirmatively gone, that is, if and only if one of the following holds: (1) the operating system reports that no process with the record's PID exists; (2) the process with that PID has a start time (BR-15) different from the record's; (3) the record's boot ID differs from the current boot ID (BR-18), both being readable and non-empty. If the process lookup is inconclusive (any other failure, such as permission denied, resource exhaustion or unparsable data) and (3) does not hold, the record is kept (fail closed: deleting the record of a live process would allow a second release, BR-05). A record whose file name does not parse is kept. If the record directory fails the checks of b., no record is deleted. "No such process" is defined per platform in DN-04.
- BR-11: One wrapper invocation uses exactly one entry (the `--pass` value, or in mapping mode the entry selected by BR-29), except pass-through, which uses none (BR-40). In askpass mode ssh-pass reads only the entry named by `SSH_PASS_ENTRY`.
- BR-12: Reserved words that never select askpass mode: `ls`, `-h`, `--help`, `-V`, `--version`, `--ssh`. These are the single-argument invocations that are valid outside askpass mode and cannot be a mapping-mode destination (`--ssh` alone is the proxy form without ssh arguments, FR-186). Every other single argument, including `add`, `set`, `rm`, `--pass`, `--pass=<entry>`, `explain`, `-v`, `--dry-run` and a destination such as `myhost`, selects askpass mode when `SSH_PASS_ENTRY` is non-empty (FR-01); it is then classified as a prompt (BR-03), for these examples as an other prompt, and delegated (FR-25, FR-27, FR-29). A single-argument mapping-mode invocation in the bare form in an environment where `SSH_PASS_ENTRY` is set therefore does not connect (A-22). An invocation in the proxy form has either at least two arguments or only the reserved word `--ssh`, so it never selects askpass mode (A-48).
- BR-13: The abort action, performed in this order, with SIGINT, SIGTERM, SIGHUP and SIGQUIT blocked from before a. until the exit of g. (FR-93):
  a. Write one stderr line `ssh-pass: <reason> (entry '<entry>'); aborting connection`, where `<entry>` is the value of `SSH_PASS_ENTRY` in display form (BR-21, including g).
  b. Close stdout without writing to it.
  c. Identity check: R still matches only if the askpass process's parent PID equals R and R's start time (BR-15) equals the value read for FR-20 (FR-105). If R does not match, write `ssh-pass: ssh process <R> already gone; no signal sent` to stderr and continue with g.
  d. Send SIGTERM to R.
  e. Poll every 50 ms for at most 2000 ms. R counts as terminated as soon as the identity check of c. fails.
  f. If R has not terminated after 2000 ms and the identity check of c. still passes, send SIGKILL to R.
  g. Exit 1.
  If sending a signal in d. or f. fails, ssh-pass writes `ssh-pass: could not stop ssh process <R>: <error>` to stderr and continues with g.
  End state: R has terminated, by SIGTERM or at the latest by SIGKILL 2000 ms after SIGTERM. Because R cannot continue before the askpass process exits (C-12), R sends nothing to the server after the abort began. Exception: if signalling fails, R continues after g. with an empty answer (C-07). Accepted residual risk: the window between the identity check and the signal on macOS and on Linux kernels before 5.3, where the signal is sent with `kill(pid)` (A-16).
- BR-14: Pre-flight order. A failure at one step prevents all later steps. Plain wrapper mode with `--pass` keeps the v0.1 order (steps 1, 2, 5, 6).

  | Step | Plain wrapper mode with `--pass` | Mapping mode | Generic mode | `explain` |
  |---|---|---|---|---|
  | 1 | Argument and entry-name validation (BR-26, FR-06) | Argument validation (BR-26) | Argument and entry-name validation | Argument validation |
  | 2 | OpenSSH version check (FR-07) | same | same | same |
  | 3 | - | Config file (FR-134, BR-28) | Config file | Config file |
  | 4 | - | `ssh -G` and entry selection (FR-125, BR-27, BR-29); skipped per FR-193 and FR-194 | A rule names the entry (FR-141) | `ssh -G` and entry selection |
  | 5 | Existence check including unlock request (FR-08) | same; skipped in pass-through (FR-190, FR-202) | same | same; skipped when pass-through applies |
  | 6 | exec | exec (pass-through: FR-188, FR-189, FR-191, FR-203, FR-204) | exec | Report (FR-151) |
  | 6 with `--dry-run` | Report (FR-156) | Report | Command lookup (FR-170, E-12, E-13), then report | not allowed (E-50) |

  With `--dry-run`, step 6 is the row "6 with `--dry-run`". In mapping mode the exec carries the binding data of the matched rule (FR-168); in mapping mode with a matched rule and in generic mode, each release additionally needs the host check at the prompt (BR-32), so steps 1 to 5 predict the release but do not decide it. In mapping mode, pass-through applies (BR-40 a) when step 4 is skipped (FR-193, FR-194), when `ssh -G` reports no destination (BR-27 e) or when BR-29 selects no entry; step 5 is then not performed, and step 6 is the pass-through exec or, with `--dry-run`, the report. A failure at steps 1 to 4 ends the run with its status before pass-through is decided (FR-195); a selected entry that does not exist ends it at step 5 with exit 3 (FR-205).
- BR-15: Start time of a process: the creation time of the process as reported by the operating system, at the operating system's native resolution, in a textual form fixed per platform (DN-01). A process keeps its start time across exec, so the wrapper's start time equals the target program's. Two start times are equal if and only if their textual forms are byte-identical. Both are always produced the same way on the same platform, so no unit conversion occurs.
- BR-16: Process information:
  - The executable path of a process is the path of its executable file as reported by the operating system (sources: DN-02). If the operating system marks the file as deleted, the marker is removed. The executable file name is the last path component of that path.
  - The parent PID is the value the operating system reports.
  - Process information is unreadable when the operating-system query fails (process gone, permission denied, including Linux processes marked non-dumpable) or returns a value that cannot be parsed.
- BR-17: A path value resolves to the ssh-pass executable if and only if its canonical path equals the canonical path of the running ssh-pass executable. The canonical path is taken after `PATH` lookup when the value contains no `/`, with all symbolic links resolved. A value that cannot be resolved does not resolve to the ssh-pass executable.
- BR-18: Boot ID: a value that identifies the current boot of the machine, differs between boots, and stays the same for the whole boot, also when the wall clock is changed (sources: DN-03).
- BR-19: Success exit: when ssh-pass completes any of the following without error, it exits 0: usage text (FR-04), version (FR-05), `explain` when every pre-flight step passes, also when pass-through applies (FR-152), `--dry-run` when steps 1 to 5 and, in generic mode, the command lookup pass, also when pass-through applies (FR-157), release (FR-21), terminal delegation (FR-27), notification (FR-29), `add` (FR-31), `set` (FR-32, FR-110), `rm` (FR-33), `ls` (FR-34).
- BR-20: Signals in a signal-protected state (BR-22; FR-70 to FR-72, FR-80, FR-81, FR-90, FR-91, FR-119):
  a. SIGINT, SIGTERM, SIGHUP and SIGQUIT are handled signals, except a signal whose disposition was "ignore" (SIG_IGN) when ssh-pass started. Such a signal stays ignored for the whole run: it does not end ssh-pass and does not trigger FR-70 to FR-72, FR-80, FR-81, FR-90, FR-91 or FR-119.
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
  h. The diagnostics, debug lines and reports of v0.2 (FR-145, FR-146, BR-27 d, BR-28 g, BR-35, BR-36) show entry names, paths, patterns, users, hostnames, prompts and causes in display form, including g.
  Prompt classification (BR-03, BR-06) and the argument passed to the original askpass (FR-25) use the raw prompt bytes, never the display form.
- BR-22: Signal-protected states, in which ssh-pass catches handled signals (BR-20):
  a. Release: from the successful signal-handler setup that follows the binding decision (FR-20) for a password prompt from the bound ssh process and precedes the release-record creation (FR-22), until the release (FR-21) has completed or an abort (BR-13) begins. In this state a handled signal also ends R (FR-94).
  b. `add`/`set`: from the signal-handler setup that follows the process hardening (FR-180, FR-181) and precedes the first prompt of FR-35 or the first read of stdin (FR-36), until the backend write has returned.
  c. Terminal delegation: from the signal-handler setup directly after `/dev/tty` has been opened for FR-27 or FR-29, until the answer has been written to stdout (FR-27), the notice has been written to `/dev/tty` (FR-29), or the delegation has failed.
  Outside these states and outside an abort, SIGINT, SIGTERM, SIGHUP and SIGQUIT keep the disposition ssh-pass inherited. Every abort (BR-13), including those of FR-86 and FR-88, runs outside the signal-protected states, with the handled signals blocked (FR-93).
- BR-23: Session-bus address rule (FR-74): `DBUS_SESSION_BUS_ADDRESS` passes if and only if it is unset, empty, or a `;`-separated list of one or more addresses that all start with `unix:`.
- BR-24: Order of the askpass checks for a password prompt from the bound ssh process. The binding decision, including the host check of BR-04 g when BR-32 a applies (generic mode, mapping mode with a matched rule), precedes these checks (FR-148). The first check that fails decides; no later step runs:
  1. Process hardening (FR-48, FR-75): failure -> FR-86 (E-42).
  2. Signal-handler setup (BR-22 a): failure -> FR-88 (E-45).
  3. `SSH_PASS_ENTRY` against BR-02: violation -> FR-24 (E-18). When BR-32 a applies, an invalid name fails the host check first (E-59), unless a release record already exists (BR-32 g); only in that case does this step decide.
  4. Release-record creation (FR-22): an existing record -> FR-23 (E-14); a failed lookup of BR-32 g (FR-184) or any other failure -> FR-58 (E-19).
  5. Backend read: failure -> FR-24 (E-15 to E-17).
  Then the release (FR-21).
- BR-25: Config file location: `$XDG_CONFIG_HOME/ssh-pass/config.toml` when `XDG_CONFIG_HOME` is set and starts with `/`; otherwise `$HOME/.config/ssh-pass/config.toml` when `HOME` is set and starts with `/`; otherwise there is no location and BR-28 a applies. The rule is the same on macOS and Linux; no option or other variable changes the location.
- BR-26: Argument forms when FR-01 does not apply. The ssh-pass options are the leading arguments that are `-v` or `--dry-run`, each at most once; A is the first argument after them.
  a. Help, version, management (v0.1 forms, no ssh-pass options): `-h` or `--help` alone (FR-04); `-V` or `--version` alone (FR-05); `add`, `set` or `rm` with one entry name, `ls` alone (FR-03; errors FR-37, FR-113).
  b. Plain wrapper mode with `--pass`: A is `--pass` followed by an entry name, or `--pass=<entry>`, followed by at least one argument, the first of which is not `--` (FR-02).
  c. Generic mode: as b., but the argument after the entry is `--`, followed by at least one argument (FR-02, FR-10).
  d. `explain`: the ssh-pass options are none or `-v`, A is `explain`, and at least one argument follows (FR-122).
  e. Mapping mode, bare form: A is none of the words listed in FR-121 (FR-121).
  f. Mapping mode, proxy form (A-48): the ssh-pass options are none, `-v`, `--dry-run` or both; A is `--ssh`, followed by zero or more arguments, every one of which is an ssh argument (FR-186, FR-187). ssh-pass interprets no argument after `--ssh`, so none of them is a usage error; `--ssh` alone is valid (E-68).
  Every other argument list is a usage error (FR-123): no argument, or only ssh-pass options (E-50); an ssh-pass option given twice (E-50); ssh-pass options before a form of a. (E-50); `--dry-run` with `explain` (E-50); `explain` without a following argument (E-50); A is `--` (E-51); `--pass` without a value (E-01); `-h`, `--help`, `-V` or `--version` followed by another argument (E-01); the v0.1 errors of b. and c. (E-02 to E-04).
- BR-27: Destination through `ssh -G`:
  a. Command: in the wrapper pre-flight, `explain` and `--dry-run`, the `ssh` executable that passed the version check (FR-07) with the arguments `-G` followed by the ssh arguments. In the host check (BR-32), R's executable path (BR-16) with the arguments `-G` followed by R's arguments without argv[0] (BR-33).
  b. Environment and working directory are those of the ssh-pass process (in askpass mode those of R, C-19); stdin is `/dev/null` (FR-130); stdout and stderr are read by ssh-pass (FR-131).
  c. Success: the child exits 0 within 5 s; its stdout is at most 1 MiB and contains exactly one line that starts with `user ` and exactly one line that starts with `hostname `; the text after `user ` and after `hostname `, up to the LF, is the user and the hostname; neither is empty and neither contains a control character (U+0000 to U+001F, U+007F). The destination is the pair (user, hostname) (C-17).
  d. Failure: the child cannot be started; it has not exited after 5 s (ssh-pass then sends SIGKILL and reaps it); it exits non-zero or by a signal; its stdout exceeds 1 MiB; it prints more than one `user` or `hostname` line, or a value with a control character; or a user or hostname is missing or empty, except the outcome of e. The cause, used in E-53 and FR-146, is the first applicable of: `timed out`; `output too large`; for a non-zero exit or a signal, the first line of the child's stderr if it is not empty, otherwise `exit status <n>` or `killed by signal <n>`; `ambiguous output` (more than one `user` or `hostname` line, or a control character in a value); `no user or hostname`; the operating system's error description (start failure).
  e. No destination (wrapper pre-flight, `explain` and `--dry-run` only; A-46, C-21): the child exits 0 within 5 s, its stdout is at most 1 MiB, and its stdout contains no line that starts with `user ` and no line that starts with `hostname `. The ssh arguments then name no destination, and pass-through applies (BR-40 a). In the host check (BR-32) this outcome is the failure `no user or hostname` of d.
- BR-28: Config file checks, in this order; the first failing check decides:
  a. If no location exists (BR-25), or opening the path for reading (following symbolic links) fails because the path does not exist (also for a symbolic link whose target does not exist), there is no config file: no rules and no default entry (FR-136).
  b. The path is opened for reading, following symbolic links and without waiting on a FIFO (DN-15); any other open failure fails this check. The file status of the opened file, not of a second lookup of the path, shows a regular file, owned by the operator (the real user ID of ssh-pass) or by root, and not writable by group or others (mode bits 0o020 and 0o002 clear). This is OpenSSH's rule for `~/.ssh/config`. Read permission for group and others is allowed; the file holds no secrets.
  c. The opened file can be read and is at most 65536 bytes long.
  d. The content is valid UTF-8.
  e. The content is a valid TOML 1.0 document.
  f. Schema: the top level holds at most the key `default` (a string) and the key `host` (an array of tables); each `host` table holds exactly the keys `match` and `entry`, both strings; `match` is 1 to 255 bytes long and contains no control character (U+0000 to U+001F, U+007F); `default` and every `entry` are valid entry names (BR-02); there are at most 1000 `host` tables; a `match` value whose host part contains `/` satisfies BR-39 a and b. Any other key, table or value type fails the check. An empty file and a file without `host` tables pass.
  g. Diagnostic for b. to f.: one stderr line `ssh-pass: <path>:<line>: <reason>` when the reason has a line, otherwise `ssh-pass: <path>: <reason>`. `<path>` is the location of BR-25. `<reason>` is one of the texts below; it contains no value, no key name other than the four schema keys, and no other text taken from the file.

  | Check | `<reason>` | Line |
  |---|---|---|
  | b. open failure | `cannot read: <OS error description>` | no |
  | b. not a regular file | `not a regular file` | no |
  | b. owner | `not owned by you or root` | no |
  | b. mode | `writable by group or others` | no |
  | c. read failure | `cannot read: <OS error description>` | no |
  | c. size | `larger than 65536 bytes` | no |
  | d. | `not valid UTF-8` | line of the first invalid byte |
  | e. | `not valid TOML` | line reported by the TOML parser, if any |
  | f. key or table outside the schema | `unknown key` | line of the key |
  | f. wrong value type | `'<key>' has the wrong type` (`<key>`: `default`, `host`, `match` or `entry`) | line of the key |
  | f. `[[host]]` without `match` or `entry` | `[[host]] without '<key>'` | line of the `[[host]]` header |
  | f. `match` empty, longer than 255 bytes, or with a control character | `'match' is empty`, `'match' is longer than 255 bytes`, `'match' contains a control character` | line of the key |
  | f. `entry` or `default` violates BR-02 | `'<key>' is not a valid entry name` | line of the key |
  | f. more than 1000 rules | `more than 1000 [[host]] rules` | line of the 1001st `[[host]]` header |
  | f. CIDR rule: the text before the first `/` of the host part is not an address of BR-39 a | `'match' is not a valid address range` | line of the key |
  | f. CIDR rule: the text after the first `/` of the host part is not a valid prefix length (BR-39 a) | `'match' has an invalid prefix length` | line of the key |
  | f. CIDR rule: a bit is set after the prefix length (BR-39 b) | `'match' has host bits set beyond the prefix length` | line of the key |
- BR-29: Entry selection for a destination (mapping mode, `explain`):
  1. The rules are tried in file order; the first rule whose pattern matches the destination (BR-30) selects its entry (the matched rule).
  2. If no rule matches and the config file defines `default`, the default entry is selected.
  3. Otherwise no entry is selected, and pass-through applies (BR-40 a, FR-188).
  Plain wrapper mode with `--pass` and generic mode do not use this selection; their entry is the `--pass` entry (FR-132, BR-31).
- BR-30: Pattern matching:
  a. `*` matches any sequence of characters, including the empty sequence; `?` matches exactly one character; every other character matches itself. There are no escapes, character classes, negations or lists. A pattern matches only a whole string. Characters are Unicode scalar values; a user or hostname that is not valid UTF-8 matches no pattern.
  b. A pattern that contains `@` is split at its last `@` into a user pattern and a host pattern. It matches a destination if the user pattern matches the user, compared case-sensitively, and the host pattern matches the hostname, compared ASCII-case-insensitively (only `A` to `Z` and `a` to `z` are folded).
  c. A pattern without `@` is a host pattern; it matches a destination with any user when it matches the hostname as in b.
  d. a. to c. apply to glob rules. A CIDR rule (BR-39) is split as in b. and c.; its user part, if any, matches as in b., and its host part matches only per BR-39 d, never as a glob.
  Examples: `admin@10.0.0.*` matches `admin@10.0.0.7` and also `admin@10.0.0.7.attacker.example` (A-38 h), not `root@10.0.0.7`; `*.LAN` matches `bob@sw1.lan`; `alice@corp@h` matches user `alice@corp` with hostname `h`; `*` matches every destination; `?@h` matches `a@h`, not `ab@h`; `h` matches `x@h`, not `x@hh`.
- BR-31: Binding: entry E is bound to destination D if and only if, among the rules of the binding data (BR-34) in order, the first rule whose pattern matches D (BR-30) names E. In generic mode the binding data holds every rule of the config file, and the `default` entry is not used (A-31); if no rule names E, E is bound to no destination (FR-141). In mapping mode the binding data holds the rules from the first one up to and including the rule that selected the entry (FR-168), so an earlier rule that matches the destination at the prompt and names another entry makes it not bound. A matched rule that matches every destination (a host pattern `*` with a user pattern `*` or without `@`) binds the entry to every destination that no earlier rule matches; the host check then guards only against destinations that an earlier rule assigns to another entry (A-38 i). A CIDR rule binds its entry only to destinations whose hostname is a numeric address in its range (BR-39 d), never to a name; `0.0.0.0/0` or `::/0` binds it to every address of that family that no earlier rule matches (A-38 k).
- BR-32: Host check in askpass mode:
  a. Applicability: the prompt is a password prompt (BR-03), BR-04 a. to f. hold for R, and a host check is due, that is `SSH_PASS_BINDING` is present in the environment (also when empty) or R differs from W (BR-04 c). This is the case in generic mode and in mapping mode with a matched rule (FR-142, FR-168). In plain wrapper mode with `--pass` and in mapping mode with the default entry, R is W (BR-04 e) and the wrapper removes `SSH_PASS_BINDING` (FR-143), so no host check runs. In pass-through ssh-pass sets no askpass variable (BR-40 c); a prompt of that `ssh` reaches askpass mode only through the variables of another wrapper, and that wrapper's binding data decides (E-70).
  b. Procedure: look up whether a release record for R exists (g); if none exists, read R's arguments (BR-33), run `ssh -G` with R's executable and these arguments (BR-27 a), and look up the destination in the binding data (BR-31).
  c. Pass: the entry named by `SSH_PASS_ENTRY`, compared byte for byte, is bound to the destination. Not bound: the destination was determined, and no rule matches it or the first matching rule names another entry (FR-145).
  d. Undeterminable (FR-146), with cause: R's arguments are unreadable (BR-33; cause `cannot read the arguments: <OS error>` or `ssh process is gone`); `ssh -G` fails (cause of BR-27 d); `SSH_PASS_BINDING` is absent while R differs from W (cause `no binding data`) or cannot be parsed (cause `invalid binding data`).
  e. A destination that is not bound or undeterminable makes R not bound (BR-04 g); the prompt is then delegated (FR-25, FR-27; A-26), unless FR-87 applies.
  f. The host check runs for each password prompt of R and keeps no state between prompts.
  g. Release-record lookup: before running `ssh -G`, ssh-pass checks, without creating, changing or deleting a record, whether a release record for R's identity (BR-05) exists (FR-166). The result is "none" only when the record directory or the record does not exist; then the host check runs. If a record exists, or the lookup fails for any other reason (the record directory fails BR-10 b, permission denied, I/O error), condition g of BR-04 counts as passed without the host check (FR-167 for a record, FR-185 for a failed lookup), and BR-24 aborts the prompt: an existing record at step 4 (FR-23, E-14), a failed lookup at step 4 as a failed record creation (FR-184, FR-58, E-19), unless an earlier step of BR-24 aborts it.
- BR-33: Arguments of R: ssh-pass reads R's argument list from the operating system (mechanism DN-11; basis C-20). The list is unreadable when the query fails, returns no argument or cannot be parsed, or when, after the read, the parent PID of ssh-pass is no longer R. argv[0] is not used; the executable is R's executable path (BR-16).
- BR-34: Binding data: in generic mode the wrapper writes to `SSH_PASS_BINDING` every rule of the config file as read at wrapper start, as (pattern, entry) pairs in file order (FR-142); in mapping mode with a matched rule it writes the rules from the first one up to and including the matched rule, in file order (FR-168). It writes nothing else (encoding DN-12). Askpass mode reads the binding data only from this variable (FR-135). A value that does not follow the encoding cannot be parsed (BR-32 d). The value never holds a secret: the config file has no other keys (BR-28 f). A CIDR rule is written with its `match` value unchanged; askpass mode applies BR-39 to it, so a CIDR rule that violates BR-39 a or b makes the value unparsable (A-54). Binding data that holds at least one CIDR rule is marked with format version `2`, so that an askpass that knows only version `1` rejects it (BR-32 d) instead of reading the CIDR rule as a glob; binding data without a CIDR rule keeps version `1` (DN-12, A-54).
- BR-35: Debug lines. Each starts with `ssh-pass: debug: `, is one line, shows values in display form (BR-21 h), and is written in addition to, never instead of, the other stderr lines. A failed write is ignored (FR-164).
  a. Wrapper pre-flight, `explain`, `--dry-run` (FR-158): one line per step reached, in this order:
     1. `ssh: <ssh executable path>: OpenSSH <major>.<minor>`
     2. `config: <path>: <n> rules, default '<entry>'`, `config: <path>: <n> rules, no default`, `config: <path>: not found`, `config: no location`, or `config: not read (--pass)`
     3. `destination: <user>@<hostname>` (mapping mode, `explain`; not written when step 4 is skipped (FR-193, FR-194) or `ssh -G` reports no destination (BR-27 e))
     4. `rule: <value of the rule: line of BR-36>`, followed by the warning debug line of item 5 when BR-36 requires a `warning:` line for the rule; in generic mode instead one `binding: <path>:<line> <pattern>` line per rule that names the entry, each followed by its warning debug line when BR-36 requires one, or `binding: none`
     5. the `warning:` line of BR-36, unchanged after the `ssh-pass: debug: ` prefix (FR-172)
     6. `entry: <entry>`, or `entry: none` in pass-through (A-50)
     7. `host check: <value of the host check: line of BR-36>`, written when an entry is selected
     8. `exec: <words as in the command: line of BR-36>` (wrapper mode without `--dry-run`, before the exec, including the pass-through exec)
  b. Askpass mode (FR-161), in this order; items 2 to 5 only for a password prompt:
     1. `prompt: password prompt: <prompt>` or `prompt: other prompt: <prompt>`
     2. when a condition of BR-04 a. to f. fails: `requester <pid>: not bound: BR-04 <letter>` (the first failing condition); items 3 to 5 are then not written
     3. when BR-32 a applies: `release record: exists`, `release record: none` or `release record: lookup failed: <cause>` (BR-32 g)
     4. when the host check runs `ssh -G`: `destination of <pid>: <user>@<hostname>: rule <n> '<pattern>' names '<entry>'`, `destination of <pid>: <user>@<hostname>: no rule matches`, or `destination of <pid>: undeterminable: <cause>` (`<n>` counts the rules of the binding data from 1)
     5. when a. to f. hold: `requester <pid>: bound` or `requester <pid>: not bound: BR-04 g`
     6. `action: release`, `action: abort: <reason>`, `action: delegate: original askpass`, `action: delegate: terminal`, `action: notify: terminal`, or `action: exit 1: <reason>`
- BR-36: Report of `explain` and `--dry-run` on stdout: one `<key>: <value>` line each, values in display form (BR-21 h), in this order. A line is written only when its value was determined before the run ended; nothing is written when the run ends at step 1, 2 or 3 of BR-14, or at step 4 with an `ssh -G` failure. The report is a prediction made when the command runs: in mapping mode with a matched rule and in generic mode, the release is decided again by the host check at each password prompt (BR-32), which can differ, for example after a change of the OpenSSH configuration (A-40).
  1. `destination:` line: `destination: <user>@<hostname>` (mapping mode, `explain`), written when `ssh -G` determined the destination.
  2. `rule:` line: `rule: <path>:<line> <pattern>` (the matched rule; `<line>` is the line of its `[[host]]` header), `rule: default`, `rule: none (pass-through)` (mapping mode and `explain` when pass-through applies, BR-40 a), or `rule: --pass` (plain wrapper mode with `--pass`, generic mode).
  3. `warning:` line (FR-171): directly after the `rule:` line, or after each `binding:` line, of a rule whose host pattern (BR-30 b, c) contains at least one character other than `*` and has a `*` that is not directly followed by `.` (a `*` at the end of the host pattern counts), the line `warning: host pattern '<host pattern>' has a '*' that is not followed by '.', so it also matches hostnames in other domains; prefer an exact hostname or a suffix pattern that starts with '*.', such as '*.corp.example'`. A CIDR rule (BR-39) has no host pattern and gets no `warning:` line (A-53).
  4. `binding:` line: `binding: <path>:<line> <pattern>`, generic mode only, one line per rule that names the entry, in file order.
  5. `entry:` line: `entry: <entry>`, or `entry: none` when pass-through applies.
  6. `host check:` line: `host check: each password prompt` (mapping mode with a matched rule, generic mode), `host check: none (--pass)` (plain wrapper mode with `--pass`) or `host check: none (default entry)`; written when an entry is selected.
  7. `backend:` line: `backend: macOS Keychain`, `backend: Secret Service` or `backend: test` (fake backend), written after the existence check.
  8. `entry status:` line: `entry status: exists`, `entry status: not found`, `entry status: locked` (E-10) or `entry status: unavailable` (E-11), written after the existence check.
  9. `command:` line: `command: <word> <word> ...`, `--dry-run` only, written when steps 1 to 5 passed, or pass-through applies, and, in generic mode, the command lookup of FR-170 succeeded. The words are those the wrapper would execute: in plain wrapper mode the `ssh` executable path, `-o`, `NumberOfPasswordPrompts=1` and the ssh arguments; in pass-through the `ssh` executable path and the ssh arguments (FR-189); in generic mode the command and its arguments as given. A word that is empty or contains a space, TAB, `"`, `'` or `\` is enclosed in `"`, with `"` and `\` preceded by `\`.
- BR-37: README text for mapping mode and generic mode (FR-165; revision 2.1 adds the first section, and adds one sentence to and changes one sentence of the second, A-55). The two README sections read exactly, one directly after the other (line breaks as shown):
```markdown
## Mapping mode (`ssh-pass user@host`)

`ssh-pass [ssh arguments]` picks the password entry from the `[[host]]` rules in `config.toml`:
the first rule that matches the `user@hostname` that `ssh -G` resolves from the arguments, or else
the `default` entry. When there is neither, ssh-pass runs `ssh` with your arguments and your
environment unchanged and reads no password: `ssh` then uses your keys, your agent or its own
password prompt, as it does without ssh-pass. `ssh-pass explain <ssh arguments>` shows which rule
applies. To use ssh-pass for every `ssh` command, define a shell function that passes `--ssh`,
for example in fish:

    function ssh; ssh-pass --ssh $argv; end

ssh-pass reads none of the arguments after `--ssh`, so `ssh -v host`, `ssh -V` and a host named
`ls` reach `ssh` unchanged. Without `--ssh`, a first argument such as `-v`, `-V`, `ls`, `rm` or
`explain` is an ssh-pass option or command.

Through the function, ssh-pass stops with its own exit status instead of running `ssh` in these
cases: 6 when `ssh` is not OpenSSH 8.4 or later, 10 when `config.toml` is invalid, and 11 when
`config.toml` has a rule or a `default` and `ssh -G` fails, for example for `ssh -h` or
`ssh -p 22` without a host, or when `Match exec` or hostname canonicalisation takes longer than 5 s.

A `match` value is a pattern such as `root@*.lab.example`, or an address range such as
`root@10.0.5.0/24` or `2001:db8:5::/48`. An address range matches only a numeric address that
`ssh -G` prints, never a name. `ssh -G` prints addresses in a normalised form: `10.0.5.7`, and
IPv6 in lowercase with `::` (`2001:db8:5::7`). An IPv6 address with a zone, such as
`fe80::1%en0`, matches no range, and `::ffff:10.0.5.7` matches IPv6 ranges only.

## Generic mode (`--`): bound to hosts

`ssh-pass --pass <entry> -- <command> ...` runs any command that starts OpenSSH `ssh`, for example
`git` over SSH, `scp`, or a script that calls `ssh` several times. An `ssh` process that the
command starts gets the password of `<entry>` only if the first `[[host]]` rule in `config.toml`
that matches its destination names `<entry>`. The destination is the `user@hostname` that
`ssh -G` resolves from that process's own arguments, not the host named in the password prompt.
Any other `ssh` process does not get the password; its prompt goes to your original
`SSH_ASKPASS` or to the terminal. When ssh-pass checks a destination and it is not bound, or
cannot be determined, ssh-pass prints a line that says so. The `ssh` processes that `ProxyJump`
or `ProxyCommand` starts for a hop never get the password, and ssh-pass prints no line for them.
ssh-pass refuses to start (exit 9) when no rule names `<entry>`. The `default` entry is not used
in generic mode; add a rule with `match = "*"` to bind an entry to every host that no earlier rule
matches. `ssh-pass user@host` without `--pass` checks the destination of its `ssh` process in the
same way when a rule, not `default`, selected the entry; if that rule is `match = "*"`, every host
that no earlier rule matches passes the check.

Write exact hostnames, or suffix patterns that start with `*.`, such as `*.corp.example`. A `*`
that is not followed by `.` also matches other domains: `10.0.0.*` matches
`10.0.0.1.attacker.example`, and `*corp.example` matches `evilcorp.example`. For numeric
addresses write an address range, such as `10.0.0.0/24`.

The binding protects against commands that connect to an unintended server. It binds the names
and addresses that `ssh -G` prints, not the machines behind them, and relies on OpenSSH's host-key
check: keep `known_hosts` filled and do not set `StrictHostKeyChecking` to `no` or `accept-new`.
It does not notice an OpenSSH configuration whose `ProxyCommand`, `ProxyJump` or `Match exec`
sends a bound name to another machine. It does not protect against other programs that run under
your user account: they can change the configuration or start `ssh` with ssh-pass themselves.
```
- BR-38 (the texts of the v0.1 code): Usage message: one stderr line `ssh-pass: <reason>` followed by the usage text that FR-04 writes, exit 2. Reasons:

  | Case | `<reason>` |
  |---|---|
  | No argument (E-50) | `no arguments` |
  | Only ssh-pass options (E-50) | `no destination after the options` |
  | An ssh-pass option given twice (E-50) | `option <option> given twice` |
  | ssh-pass options before `-h`, `--help`, `-V`, `--version`, `add`, `set`, `rm` or `ls` (E-50) | `<first option> cannot be used with <word>` |
  | `--dry-run` with `explain` (E-50) | `--dry-run cannot be used with explain` |
  | `explain` without a following argument (E-50) | `explain needs ssh arguments` |
  | `--` without `--pass` (E-51, FR-124) | `generic mode needs --pass <entry>` |
  | `--pass` without a value (E-01) | `--pass needs an entry name` |
  | `-h`, `--help`, `-V` or `--version` followed by another argument (E-01) | `unrecognised arguments` |
  | Invalid entry name (E-02) | `invalid entry name: use 1 to 128 characters from A-Z a-z 0-9 . _ @ / + -, not starting with '-'` |
  | No argument after the entry name (E-03) | `no ssh arguments after the entry name` |
  | No argument after `--` (E-04) | `no command after --` |
  | `add`, `set` or `rm` without or with more than one entry name (E-49, E-30) | `<command> takes exactly one entry name` |
  | `ls` with an argument (E-30) | `ls takes no arguments` |

  `<option>`, `<first option>` and `<word>` are `-v`, `--dry-run` or the command word as given; `<entry>` and `<command>` are literal text and the given command word. No reason repeats any other argument (E-30).
- BR-39 (A-51 to A-53): CIDR rules. A rule whose host part (Terms) contains `/` is a CIDR rule; its host part is an address range.
  a. Syntax, checked in this order at the first `/` of the host part: the text before it is an address, either IPv4 (four decimal numbers from 0 to 255 separated by `.`, each without a leading zero unless it is `0`) or IPv6 (a text form of RFC 4291 section 2.2: groups of 1 to 4 hexadecimal digits in either case, separated by `:`; eight groups, or fewer groups with exactly one `::` that stands for one or more all-zero groups so that the total is eight; `::` occurs at most once; the last 32 bits, and only they, can be written in the IPv4 form above, counting as two groups), with no zone index (`%`) and no brackets; otherwise `'match' is not a valid address range`. The text after it is the prefix length: one or more of the digits `0` to `9` only (no sign), without a leading zero unless it is `0`, from 0 to 32 for an IPv4 address and from 0 to 128 for an IPv6 address; otherwise, also for an empty text or a second `/`, `'match' has an invalid prefix length`.
  b. Host bits: every bit of the address after the first <prefix length> bits is 0; otherwise `'match' has host bits set beyond the prefix length` (`10.0.5.7/24`, `2001:db8::1/64`).
  c. Numeric address: a hostname printed by `ssh -G` is a numeric IPv4 address if it has the IPv4 form of a., and a numeric IPv6 address if it has the IPv6 form of a. (so without a zone index and without brackets). `::ffff:10.0.5.7` is a numeric IPv6 address only. Every other hostname is a name, for example `10.0.5.7.attacker.example`, `fe80::1%en0`, `[::1]`, `10.0.5.7.` and `010.0.5.7`.
  d. Match: the host part of a CIDR rule matches a hostname if and only if the hostname is a numeric address of the same family as the rule's address and its first <prefix length> bits equal those of the rule's address. Addresses are compared as numbers, so the letter case and the compression of IPv6 digits do not matter. A name never matches. The user part, if the `match` value has an `@`, matches the user as in BR-30 b (glob, case-sensitive); without `@` any user matches.
  Examples: `root@10.0.5.0/24` matches `root@10.0.5.7`, and does not match `admin@10.0.5.7`, `root@10.0.6.1` or `root@10.0.5.7.attacker.example`; `2001:DB8::/32` matches `u@2001:db8::7`; `10.0.5.0/24` does not match `u@::ffff:10.0.5.7`; `fe80::/10` does not match `u@fe80::1%en0`; `0.0.0.0/0` matches every numeric IPv4 address and no name. Invalid: `10.0.5.0/33`, `10.0.5.0/`, `10.0.5.0/024`, `10.0.5.*/24`, `010.0.5.0/24`, `[2001:db8::]/32`, `fe80::%en0/64`, `db/1`.
- BR-40 (A-44 to A-50): Pass-through.
  a. Applicability: in mapping mode (bare or proxy form), also with `--dry-run`, and for the report of `explain`, after steps 1 to 3 of BR-14 have passed, pass-through applies when (1) the ssh argument list is empty (FR-193); (2) the config file yields no rules and no default entry (FR-194; not for `explain`); (3) `ssh -G` reports no destination (BR-27 e); or (4) BR-29 selects no entry.
  b. Target: the `ssh` executable that passed the version check (FR-07, FR-09), with the ssh arguments unchanged and nothing added (FR-189).
  c. Environment: the environment of ssh-pass, unchanged; no variable is set, changed or removed, including `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE` and every `SSH_PASS_*` variable (FR-191, FR-203, FR-204). Started under another ssh-pass wrapper, the `ssh` keeps that wrapper's variables and is subject to its binding like any other `ssh` process (BR-04, BR-32; E-70).
  d. No backend access (FR-190, FR-202, FR-103); no `SSH_PASS_BINDING` is written; nothing is written to stdout or stderr without `-v` (FR-192).
  e. Never a fallback: a failure at steps 1 to 4 of BR-14 ends ssh-pass with its status (2, 6, 10 or 11), and an entry that a rule or the default selected but that does not exist ends it with 3 (E-09); pass-through is not chosen after a failure (FR-195, FR-205, E-71).
- BR-41 (A-55; content, not exact text; checked by inspection): The README guidance for devices with changing addresses (FR-201) covers these points:
  a. Situation: devices, such as embedded Linux on DHCP, whose addresses are not known in advance, that share one user and password and cannot hold SSH keys.
  b. Prefer names: when the devices announce a name through mDNS (`<name>.local`) or register it in DNS through DHCP, write a suffix rule with the user, such as `root@*.local` or `root@*.lab.example`. Any machine on the local network can claim an mDNS name, so the host-key check of d. is still needed.
  c. Otherwise write an address range with the user that is not wider than the DHCP pool, such as `root@10.0.5.0/24`, not `root@10.0.5.*`.
  d. Host keys for reused addresses: give the range an OpenSSH `Host` block (for example `Host 10.0.5.* *.local`) with `UserKnownHostsFile` set to a separate file for these devices and `CheckHostIP no`; when a device is replaced, remove its old key from that file with `ssh-keygen -R <address> -f <file>`; never set `StrictHostKeyChecking no` or `accept-new` for the range, because then any machine that obtains an address in the range receives the password (A-38 e, k).

### Inputs
| Name | Type | Required | Constraints |
|---|---|---|---|
| `--pass <entry>` / `--pass=<entry>` | CLI argument, string | Yes (plain wrapper mode with `--pass`, generic mode) | First argument after the ssh-pass options (BR-26); entry name per BR-02 |
| ssh-pass options `-v`, `--dry-run` | CLI arguments | No | Leading position only, each at most once (BR-26) |
| `--ssh` | CLI argument | No | First argument after the ssh-pass options; every following argument is an ssh argument (proxy form, BR-26 f, FR-186, FR-187); reserved word (BR-12) |
| ssh arguments (mapping mode, `explain`) | CLI arguments, strings | Yes, >= 1 (bare mapping form, `explain`); >= 0 (proxy form) | Passed unchanged to `ssh -G` (BR-27) and, in mapping mode, to `ssh` (FR-129; in pass-through FR-189) |
| ssh arguments | CLI arguments, strings | Yes, >= 1 (plain wrapper mode) | Passed to `ssh` unchanged after the injected option (FR-56, FR-104) |
| `--` and command | CLI arguments, strings | Yes, >= 1 after `--` (generic mode) | First argument after `--` resolved through `PATH` |
| Management command | CLI arguments | Yes (management) | `add <entry>`, `set <entry>`, `rm <entry>`, `ls`; a missing entry name -> E-49, surplus arguments -> E-30 |
| Prompt | argv[1], byte string | Yes (askpass mode) | Supplied by `ssh`; classified per BR-03 |
| `SSH_PASS_ENTRY` | Environment, string | Yes (askpass mode) | Entry name per BR-02 |
| `SSH_PASS_WRAPPER_PID` | Environment, decimal integer | No | Missing or non-numeric -> not bound (BR-04 b) |
| `SSH_PASS_WRAPPER_START` | Environment, string (BR-15 textual form) | No | Missing or mismatching -> not bound (BR-04 b, d) |
| `SSH_PASS_ORIG_ASKPASS` | Environment, path string | No | Used only when it is a usable original askpass |
| `SSH_ASKPASS_PROMPT` | Environment, string | No | Set by `ssh`: unset, `confirm` or `none` |
| `SSH_ASKPASS` (inherited) | Environment, path string | No | Read by the wrapper for FR-15 to FR-17 |
| `PATH` | Environment, string | Yes (wrapper mode) | Used to resolve `ssh`, the generic-mode command and BR-17 |
| `XDG_RUNTIME_DIR`, `TMPDIR` | Environment, path strings | No | Select the record directory (BR-10 a) |
| `XDG_CONFIG_HOME`, `HOME` | Environment, path strings | No | Select the config file location (BR-25); a value not starting with `/` is ignored |
| Config file | File, UTF-8 TOML | No | Location BR-25; checks and schema BR-28; each `match` is a glob rule (BR-30) or a CIDR rule (BR-39); holds no secret |
| `ssh -G` output | stdout + stderr of child, text | Yes (mapping mode unless FR-193 or FR-194 applies, `explain`, host check) | BR-27 c; no-destination outcome BR-27 e (not in the host check); child must exit within 5 s; stdout at most 1 MiB |
| `SSH_PASS_BINDING` | Environment, string | No (askpass mode: generic mode, mapping mode with a matched rule) | BR-34, encoding DN-12; removed in plain wrapper mode with `--pass` and for the default entry (FR-143) |
| `SSH_PASS_VERBOSE` | Environment, string | No | `1` enables askpass debug lines (FR-161); any other value or unset: none |
| Secret input | Terminal or stdin, bytes | Yes (`add`, `set`) | Valid per BR-07 |
| Terminal answer | `/dev/tty` line, bytes | Yes (terminal delegation, FR-27) | A line ends at its LF or, after at least one byte, at end of input; at most 1023 bytes, LF not counted (FR-73); a longer line is discarded up to its LF (FR-78) |
| `DBUS_SESSION_BUS_ADDRESS` | Environment, string | No (Linux backend) | Unset or empty: the D-Bus client's default session bus; otherwise every `;`-separated address starts with `unix:` (BR-23, FR-74) |
| `ssh -V` output | stdout + stderr of child, text | Yes (wrapper mode) | Parsed per BR-08; child must exit within 5 s |
| Backend items | OS secret store | n/a | Only `ssh-pass` namespace (BR-01) |
| Process information | OS process table | Yes (askpass mode) | BR-15, BR-16; boot ID per BR-18; argument list of R per BR-33 (host check) |
| Signals SIGINT, SIGTERM, SIGHUP, SIGQUIT | OS signals | No | Caught only in a signal-protected state (BR-22): FR-70 to FR-72, FR-80, FR-81, FR-90, FR-91, FR-119; a signal ignored when ssh-pass started stays ignored (BR-20 a) |

### Outputs
| Name | Type | Constraints |
|---|---|---|
| Target program start | exec of `ssh` or the generic-mode command | Same PID and start time as the wrapper; arguments per FR-56, FR-104 (plain), FR-129 (mapping), FR-189 (pass-through) or FR-57 (generic) |
| Target environment | Environment variables | FR-11 to FR-18, FR-67, FR-142, FR-143, FR-159, FR-160, FR-168; in pass-through the environment of ssh-pass unchanged (BR-40 c); never contains a secret set by ssh-pass |
| Released secret | stdout bytes in askpass mode | Secret + one LF, delivered completely, then exit 0 (FR-21, FR-66, FR-106) |
| Delegated answer | stdout bytes in askpass mode | Original askpass stdout unchanged (FR-26) or terminal line of at most 1023 bytes + LF (FR-27, FR-183, FR-73) |
| Terminal prompt text | `/dev/tty` | FR-29, FR-35, FR-53, FR-111; delegated prompts (FR-29, FR-53) in display form (BR-21) |
| Diagnostics | stderr text | Lines prefixed `ssh-pass: ` (BR-09); never contain a secret or a rejected surplus argument; an unvalidated entry name appears only in display form (BR-13 a); config diagnostics contain no value from the file (BR-28 g); host-check lines FR-145, FR-146 |
| Debug lines | stderr text | BR-35; only with `-v` or `SSH_PASS_VERBOSE=1`; never a secret, its length, a terminal answer or original-askpass output (FR-163) |
| Report | stdout text (`explain`, `--dry-run`) | BR-36 |
| `ssh -G` child | process | BR-27; stdin `/dev/null` (FR-130); output read by ssh-pass, never copied to its stdout (FR-131) |
| Exit status | integer | BR-09, BR-19 |
| Entry list | stdout text | FR-34 |
| Backend items | OS secret store | Created, replaced, deleted per FR-31 to FR-33 |
| Release records | Records in a private directory | BR-05, BR-10; no secret |
| SIGTERM / SIGKILL to the requesting ssh process | signals | Only by the abort action (BR-13) |

### Error Cases
| ID | Condition | Expected behaviour |
|---|---|---|
| E-01 | FR-01 does not apply and `--pass` has no value, or `-h`, `--help`, `-V` or `--version` is followed by another argument. `add`, `set` or `rm` without an entry name is E-49; the other argument lists that violate BR-26 are E-50 and E-51 | Usage message of BR-38, exit 2; no backend access, no program started |
| E-02 | Entry name violates BR-02 (wrapper, `add`, `set`, `rm`) | Exit 2 before version check and backend access |
| E-03 | Plain wrapper mode with no argument after the entry name | Exit 2; `ssh` not started |
| E-04 | Generic mode with no argument after `--` | Exit 2 |
| E-05 | `ssh` not found through `PATH` | Exit 6, stderr names the missing `ssh` |
| E-06 | `ssh -V` output contains no `OpenSSH_<major>.<minor>` | Exit 6, stderr quotes the first line of the output |
| E-07 | OpenSSH version below 8.4 | Exit 6, stderr states the found version and the minimum 8.4 |
| E-08 | `ssh -V` has not exited after 5 s | ssh-pass kills the child, exits 6 |
| E-09 | Entry does not exist at pre-flight: the `--pass` entry, the entry of the matched rule, or the default entry | Exit 3, stderr names the entry; target not started; `explain` and `--dry-run` report `entry status: not found` (BR-36) |
| E-10 | Backend locked and unlock not completed, or access denied (pre-flight, `explain`, management). Covers: the operator cancels or denies; interaction is not possible (macOS returns `errSecInteractionNotAllowed`; on Linux the unlock prompt completes as dismissed or cannot be created; see A-17 for a provider that waits instead); the operator denies access to the item (macOS `errSecAuthFailed` or `errSecUserCanceled`) | Exit 4, stderr line; nothing changed in the backend; target not started |
| E-11 | Backend unavailable (pre-flight, `explain`, management). Linux: no D-Bus session bus, a `DBUS_SESSION_BUS_ADDRESS` that fails BR-23 (FR-74), no `org.freedesktop.secrets` service, or D-Bus error `org.freedesktop.DBus.Error.NoReply` / `org.freedesktop.DBus.Error.Timeout`. macOS: any keychain error other than item-not-found and the errors of E-10 | Exit 5, stderr names the backend |
| E-12 | Target program not found (exec, or the lookup of FR-170 with `--dry-run`) | Exit 127, stderr line `ssh-pass: <program>: not found` |
| E-13 | Target program found but not executable (exec, or the lookup of FR-170 with `--dry-run`) | Exit 126, stderr line naming the program and the OS error |
| E-14 | Second password prompt from a bound ssh process that already has a release record | Abort (BR-13); backend not read (FR-23, FR-107) |
| E-15 | Askpass: entry not found at prompt time (deleted after the wrapper pre-flight, in any wrapper mode, for example while a long generic-mode command runs) | Abort with reason `entry not found` |
| E-16 | Askpass: backend locked and unlock not completed, or access denied (E-10 definitions) | Abort with reason `backend locked or access denied` |
| E-17 | Askpass: backend unavailable (E-11 definitions) | Abort with reason `backend unavailable` |
| E-18 | Askpass: `SSH_PASS_ENTRY` violates BR-02 | Abort with reason `invalid entry name`, the entry shown in display form (BR-13 a, BR-21); backend not read. When BR-32 a applies (generic mode, mapping mode with a matched rule), the host check runs first: an invalid name is bound to no destination, so the prompt is delegated (E-59), unless a release record exists or its lookup fails (BR-32 g) |
| E-19 | Askpass: release record cannot be created (directory not writable, disk full, BR-10 b ownership/permission/symbolic-link violation, current boot ID unreadable (BR-18)) | Abort with reason `cannot record attempt`; backend not read (fail closed) (FR-58, FR-107) |
| E-20 | Askpass: writing to stdout fails (pipe closed; EPIPE per C-11) | Secret buffer zeroed, stderr line, exit 1 |
| E-21 | Askpass: original askpass program cannot be started | Stderr line, no stdout, exit 1; no terminal fallback |
| E-22 | Askpass: `/dev/tty` cannot be opened for a delegated prompt | Stderr line, no stdout, exit 1. OpenSSH then uses an empty answer (C-07): host-key confirmation counts as "no", a key passphrase prompt skips the key, a password or keyboard-interactive prompt sends an empty response |
| E-23 | Askpass: end of input before the first byte of the line, or SIGINT, while reading `/dev/tty` for terminal delegation | Terminal echo state restored, stderr line (for SIGINT the BR-20 c line), no stdout, exit 1 (for SIGINT: FR-90) |
| E-24 | Askpass: password prompt from a requesting process that is not bound. Covers: a non-ssh parent such as `git`; a renamed ssh executable; argv[0] spoofed as `ssh`; a nested ssh (ProxyJump), also with a shell in between; a parent chain longer than 64 steps; missing or invalid `SSH_PASS_WRAPPER_PID`/`SSH_PASS_WRAPPER_START`; W's start time differs (PID reuse); unreadable process information; in generic mode or mapping mode with a matched rule, a destination that fails the host check (BR-04 g; E-59 to E-61, which add a stderr line) | Delegated per FR-25/FR-27; backend not read |
| E-25 | `add` for an existing entry | Exit 7; stored secret unchanged |
| E-26 | `rm` for a missing entry | Exit 3 |
| E-27 | `add`/`set` on a terminal: the two answers differ | Exit 8; nothing stored |
| E-28 | `add`/`set`: secret violates BR-07, or end of input before any byte | Exit 8; nothing stored |
| E-29 | `add`/`set`: SIGINT during terminal input, including at the first prompt before any byte is typed (BR-22 b) | Echo restored, stderr line of BR-20 c, nothing stored, exit 130 (FR-71, FR-72, FR-80, FR-81) |
| E-30 | Management command with surplus arguments | Exit 2; surplus arguments not echoed (FR-37, FR-112) |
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
| E-43 | `add`/`set`: the core-dump limit cannot be set to 0 (FR-180), on Linux the process cannot be made non-dumpable (FR-181), or the signal handlers of BR-20 cannot be installed | Stderr line `ssh-pass: cannot disable core dumps: <cause>` (first two conditions) or `ssh-pass: cannot install the signal handlers: <cause>` (`<cause>`: the operating system's error description), exit 1, before the prompts of FR-35 and FR-111 are written and before any input is read; nothing stored (FR-92, FR-182, FR-100, FR-118) |
| E-44 | Askpass: process hardening fails (conditions of E-42) and the prompt is an other prompt or comes from a process that is not bound | Stderr line `ssh-pass: cannot disable core dumps: <cause>`, no stdout, exit 1; the original askpass is not started and `/dev/tty` is not opened. OpenSSH then uses an empty answer (C-07) (FR-87, FR-97, FR-108) |
| E-45 | Askpass: the signal handlers of BR-20 cannot be installed before a release (password prompt from the bound ssh process, BR-22 a) | Abort (BR-13) with reason `cannot install the signal handlers: <cause>`; backend not read; no release record created (FR-88, FR-95, FR-96) |
| E-46 | Askpass: the signal handlers of BR-20 cannot be installed for terminal delegation (BR-22 c) | Stderr line `ssh-pass: cannot install the signal handlers: <cause>`, no stdout, nothing written to `/dev/tty`, exit 1. OpenSSH then uses an empty answer (C-07) (FR-89, FR-98, FR-108) |
| E-47 | Askpass: SIGHUP, SIGTERM or SIGQUIT during terminal delegation (BR-22 c) | Answer buffer zeroed, terminal echo state restored if echo was disabled, stderr line of BR-20 c, no stdout, exit 129, 143 or 131 (FR-71, FR-80, FR-91, FR-99, FR-119). OpenSSH then uses an empty answer (C-07) |
| E-48 | Askpass: a handled signal (BR-20) arrives during the abort action (BR-13) | The signal is held and does not end ssh-pass; the abort completes (SIGTERM to R, SIGKILL after 2000 ms if needed) and exits 1; no BR-20 c line (FR-93) |
| E-49 | The only argument is `add`, `set` or `rm` (no entry name) and FR-01 does not apply (`SSH_PASS_ENTRY` unset or empty) | Usage message of BR-38 with the reason `<command> takes exactly one entry name`, exit 2; no backend access, no prompt written, no input read (FR-113 to FR-115). With `SSH_PASS_ENTRY` non-empty the argument is a prompt instead (BR-12, SC-103) |
| E-50 | Arguments violate BR-26: no argument or only ssh-pass options, an ssh-pass option given twice, ssh-pass options before `-h`, `--help`, `-V`, `--version`, `add`, `set`, `rm` or `ls`, `--dry-run` with `explain`, or `explain` without a following argument | Usage message of BR-38, exit 2; no program started, config file not read, no backend access (FR-123) |
| E-51 | `--` as the first argument after the ssh-pass options (generic mode without `--pass`, A-36) | Usage message of BR-38 with the reason `generic mode needs --pass <entry>`, exit 2; no program started (FR-123, FR-124) |
| E-52 | Mapping mode (bare or proxy form), `explain` or `--dry-run` in mapping mode: no rule matches the destination and there is no default entry, including a missing config file and no location (BR-25). Changed in 2.1 (contract change 11) | Pass-through (BR-40, FR-188 to FR-192): `ssh` started with the ssh arguments and the environment unchanged; no backend access; nothing written to stdout or stderr without `-v`. `explain` and `--dry-run` report `rule: none (pass-through)` and `entry: none` and exit 0 (FR-152, FR-157). Before 2.1: exit 9 with a `no entry for` line |
| E-53 | `ssh -G` fails (BR-27 d): cannot be started, exits non-zero or by a signal, writes more than 1 MiB to stdout, or prints no `user` or `hostname` line or an empty value | Exit 11; stderr line `ssh-pass: cannot resolve the destination with ssh -G: <cause>` (cause per BR-27 d); no backend access, target not started (FR-128). Not for an `ssh -G` that exits 0 without `user` and `hostname` lines in the pre-flight: that passes through (BR-27 e, E-69) |
| E-54 | `ssh -G` has not exited after 5 s | Child killed with SIGKILL and reaped; exit 11 with cause `timed out` (FR-128) |
| E-55 | Config file cannot be opened (permission denied, I/O error), or the opened file is not a regular file, is owned by a user other than the operator and root, or is writable by group or others (BR-28 b) | Exit 10, BR-28 g line; file not used (FR-137, FR-138) |
| E-56 | The opened config file cannot be read (I/O error) or is longer than 65536 bytes (BR-28 c) | Exit 10, BR-28 g line (FR-137, FR-138) |
| E-57 | Config file content is not UTF-8, not TOML, or violates the schema: unknown key or table, wrong value type, `match` empty, longer than 255 bytes or containing a control character, `entry` or `default` violating BR-02, more than 1000 rules, a CIDR rule that is not a valid address range, has an invalid prefix length or has host bits set beyond the prefix length (BR-28 d to f, BR-39 a, b; FR-197, FR-198) | Exit 10, BR-28 g line with the line number where known and without any value from the file (FR-137, FR-138) |
| E-58 | Generic mode, also with `--dry-run`: no rule names the `--pass` entry, including a missing config file | Exit 9; stderr line `ssh-pass: entry '<entry>' is bound to no host in <path>`, or `ssh-pass: entry '<entry>' is bound to no host: no config file location` when BR-25 yields no location; no backend access, target not started (FR-141) |
| E-59 | Askpass, generic mode or mapping mode with a matched rule: the destination of R was determined and the entry is not bound to it (BR-32 c), including an invalid `SSH_PASS_ENTRY` and, in mapping mode, a destination that differs from the wrapper's (A-40); not when a release record for R exists (BR-32 g) | Stderr line of FR-145; prompt delegated (FR-25, FR-27); backend not read, no release record (FR-147, FR-30); exit status of the delegation. If FR-87 applies, exit 1 without the line (E-44) |
| E-60 | Askpass, generic mode or mapping mode with a matched rule: R's arguments cannot be read, or R is no longer the parent process after the read (BR-33) | Stderr line of FR-146 with the cause of BR-32 d; prompt delegated; backend not read (FR-146, FR-147) |
| E-61 | Askpass, generic mode or mapping mode with a matched rule: `ssh -G` for R fails or times out (BR-27 d), or `SSH_PASS_BINDING` is absent while R differs from W, or cannot be parsed (BR-34) | As E-60 |
| E-62 | Askpass: a handled signal arrives during the host check, before the release state (BR-22 a) | ssh-pass ends with its inherited signal disposition; R receives an empty answer (C-07). A running `ssh -G` child is not stopped and ends by itself. Accepted residual risk A-41 (Q29) |
| E-63 | With `-v` or `SSH_PASS_VERBOSE=1`: stderr cannot be written (closed or failing) | Debug lines are dropped; behaviour and exit status unchanged (FR-164) |
| E-64 | The config file changes while a generic-mode or mapping-mode command runs | The host check keeps using the binding data read at wrapper start (BR-34); the change applies to the next invocation (A-30) |
| E-65 | Exec of the target fails for a reason other than "not found" and "permission denied", for example an argument list or environment that is too large (E2BIG) or missing memory (ENOMEM) | Exit 1, stderr line `ssh-pass: <program>: <OS error description>` (BR-09 row 1) |
| E-66 | ssh-pass starts with file descriptor 0, 1 or 2 closed | Each closed descriptor is connected to `/dev/null` before any file is opened (FR-169); diagnostics and debug lines then go to `/dev/null` and never into the config file, a release record or a child's pipe |
| E-67 | Askpass, host check due (BR-32 a): the release-record lookup fails for a reason other than the absence of the record (record directory fails BR-10 b, permission denied, I/O error) | No `ssh -G`; abort (BR-13) with reason `cannot record attempt`, no release record created, backend not read (FR-185, FR-184, FR-58). The abort applies also when the destination would not be bound (fail closed): no `ssh -G` runs, so the destination is never determined |
| E-68 | Mapping mode with an empty ssh argument list (proxy form `ssh-pass --ssh`, also with `-v` or `--dry-run`) | Config file checked (a failure exits 10, E-71); no `ssh -G`; pass-through to `ssh` without arguments (FR-193); with `--dry-run` the report `rule: none (pass-through)`, `entry: none`, `command: <ssh path>`, exit 0 |
| E-69 | Mapping mode, `explain` or `--dry-run`: `ssh -G` exits 0 within 5 s with neither a `user` nor a `hostname` line, for example for `-V` or `-Q cipher` (BR-27 e, C-21) | Pass-through (FR-188); `explain` and `--dry-run` report no `destination:` line, `rule: none (pass-through)`, `entry: none`, exit 0. In the host check the same output is undeterminable (E-61) |
| E-70 | Pass-through started with an inherited `SSH_ASKPASS` that resolves to ssh-pass (under another ssh-pass wrapper, for example a generic-mode command that runs the `ssh` shell function) | Environment unchanged (BR-40 c); the prompts of that `ssh` reach ssh-pass in askpass mode with the outer wrapper's variables and are decided by BR-04 and BR-32 of that wrapper: released when bound, otherwise delegated (A-45) |
| E-71 | A pre-flight step fails in a mapping-mode invocation that would otherwise pass through: usage error (E-50), version check (E-05 to E-08), config file (E-55 to E-57), `ssh -G` failure (E-53, E-54) | Exit with that step's status (2, 6, 10 or 11) and its stderr line; `ssh` not started; no pass-through (FR-195, A-47, A-50) |

### Acceptance Criteria

Test fixtures used below:
- Timing: every scenario runs under a test timeout of 30 s. Scenarios state a tighter time bound only where a requirement defines one (E-08, BR-13 e/f).
- Fake backend: test backend available only in builds with the cargo feature `test-backend` (NFR-05), and selected when `SSH_PASS_TEST_BACKEND` holds the absolute path of a state file. All ssh-pass processes of one test share that state file, using an exclusive advisory lock per operation. The backend is preloaded with entry `router`, whose secret is the canary `canary-7f3a9c`. It counts `exists`, `read`, `write`, `delete`, `list` and `unlock` operations, per entry name. It can be configured to report locked (unlock succeeds or is cancelled) or unavailable, and to block in `read` until a file `<state file>.go` exists. The state file is the test's secret store; it is excluded from the file scan of SC-66 and never exists in release builds.
- Release records: tests set `XDG_RUNTIME_DIR` (Linux) or `TMPDIR` (macOS) to a fresh temporary directory and locate records through DN-04.
- fake-ssh: a compiled test executable (not a script, because BR-04 reads the executable path, which for a script is the interpreter) whose file name is `ssh`, first in `PATH`.
  - With `-V` it writes a configurable version string (default `OpenSSH_10.6p1, OpenSSL 4.1.0 23 Oct 2026`) to stderr and exits 0.
  - With `-Q` it writes the line `aes128-ctr` to stdout and exits 0. With `-G`, `-V` and `-Q` take precedence, so `-G -V` and `-G -Q cipher` print no `user` or `hostname` line (C-21). It records the PID, argv and environment of every `-V` and `-Q` invocation.
  - Otherwise it records its PID, start time, executable path, argv and environment, and writes nothing to its stdout and stderr.
  - When `SSH_ASKPASS` is unset or empty, it records the answer `no askpass` for each configured prompt instead of running a program. Otherwise it runs `$SSH_ASKPASS` once per configured prompt (with configurable `SSH_ASKPASS_PROMPT`), reading the output exactly as C-07 describes: at most 1023 bytes until end of file, close the pipe, wait for exit, cut at the first CR or LF, and record an empty answer on non-zero exit or signal. It records the answer and the exit status.
  - Options: ignore SIGTERM, or catch it and record its arrival time (otherwise the default disposition applies, and the harness observes the terminating signal); start a child fake-ssh directly or through `/bin/sh -c "<child>; true"`; exit right after starting askpass without waiting ("orphan"); on Linux mark itself non-dumpable or delete its own executable file before running askpass; "self-bind", which sets `SSH_PASS_WRAPPER_PID`/`SSH_PASS_WRAPPER_START` to its own values.
  - Copies of the same binary named `ssh2` or `notssh` (optionally started with argv[0] = `ssh`) are used for BR-04 a.
- chain: a compiled helper; `chain N <program> [args]` starts itself N times nested, and the innermost level replaces itself with `<program>`. In generic mode W execs `chain` and is its outermost level, so `<program>` reaches W in N parent steps, with N-1 chain processes in between. Used for BR-04 c.
- fake-scp / fake-git: compiled test executables named `scp` / `git` that record argv and environment and start fake-ssh (or, for fake-git, run `$SSH_ASKPASS` directly).
- orig-askpass: test executable that records argv[1] and `SSH_ASKPASS_PROMPT`, writes `orig-answer` + LF and exits with a configurable status (default 0).
- pty harness: runs a process under a pseudo-terminal, types input, sends signals and records terminal output and the ECHO flag (test-only).
- fake-ssh with `-G`: with `-G` (and without `-V`) fake-ssh records the invocation (argv, executable path, working directory, and whether its stdin is the null device), writes the lines `host <destination argument>`, `user <user>`, `hostname <hostname>` and `port 22` to stdout and exits 0. Default resolution: the destination argument is the first argument that does not start with `-` and is not the value of an option that takes a value (`-B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -P -p -Q -R -S -W -w`); the user is the `-l` value if given, otherwise the part before the last `@` of the destination argument, otherwise `$USER`; the hostname is the part after the last `@`, ASCII-lowercased. Options: a table that maps a destination argument to a fixed user and hostname; exit status and stderr text; a sleep before the output; leaving out the `user` line, the `hostname` line or both, or printing one of them with an empty value; writing 2 MiB to stdout; ending itself with SIGKILL; writing an extra line `MARKER-G`; printing a second `user` line, or a hostname value that contains a CR; using a second table, or failing with exit 255, from its second -G invocation on.
- ssh-runner: a compiled helper for generic mode. `ssh-runner [--wait <file>] [--chdir <dir>] [--unset <VAR>] [--set <VAR>=<value>] [--exe <path>] <args> [--next <args>]...` starts `ssh` through `PATH` (or the executable given by `--exe`) once per argument group, one after another, and waits for each to exit. `--wait` waits until `<file>` exists before the first start; `--chdir`, `--unset` and `--set` change the working directory and the environment of the started processes.
- Config file: tests set `XDG_CONFIG_HOME` to a fresh temporary directory; config files that scenarios write have mode 0600 unless stated otherwise. Unless a scenario gives its own config file, every scenario that runs generic mode (including the v0.1 scenarios SC-11, SC-24, SC-25, SC-34, SC-46, SC-48, SC-66, SC-74 and SC-81) has a config file with the single rule `match = "*"`, `entry = "<the --pass entry of its generic-mode wrapper>"`, and fake-ssh resolves destinations by the default resolution. `<P>` stands for the config file's path.
- Label `[unit (design)]`: the scenario runs as a unit test through an internal seam. Its Given and When name design elements (types, routing decisions, replaced operating-system calls); its Then states the outcome that the seam reports.
- E2E environment (NFR-11, NFR-14): a Linux container with three OpenSSH servers, all logging at `LogLevel VERBOSE` to files:
  - `sshd-pw` (port 2201: `UsePAM no`, password authentication only);
  - `sshd-ki` (port 2202: `UsePAM yes`, keyboard-interactive and password authentication);
  - `sshd-jump` (port 2203: password authentication, TCP forwarding allowed).

  Test users with fixed passwords: `admin` (secret `canary-7f3a9c`), `jumpuser` (`jump-pw-1`), `longuser` (1023-byte password of `a`). The client side has an ssh-pass config file with the rule `match = "*"`, `entry = "router"` unless a scenario gives its own, and a resolver entry (hosts file or DNS stub) that maps `target.e2e.test` to 127.0.0.1. Clients: the distribution's OpenSSH (every pull request, NFR-11) and OpenSSH 8.4p1 built from source (nightly and before each release, NFR-14). The client's `known_hosts` is pre-populated with the host keys of all three servers. ssh-pass in E2E runs with the fake backend.

Mode selection
```
Scenario SC-01: Askpass mode delegates an other prompt to the original askpass (FR-01, FR-25, FR-26, FR-51)
  Given SSH_PASS_ENTRY=router and SSH_PASS_ORIG_ASKPASS points to orig-askpass
  When fake-ssh runs ssh-pass as askpass with prompt "Enter passphrase for key '/k': "
  Then orig-askpass records argv[1] = "Enter passphrase for key '/k': "
  And ssh-pass stdout = "orig-answer\n" and exit status = 0
  And the fake backend read count = 0

Scenario SC-02: Reserved word is not treated as a prompt (FR-01, FR-03, BR-12, BR-19)
  Given SSH_PASS_ENTRY=router and the fake backend contains only entry "router"
  When the operator runs "ssh-pass ls"
  Then stdout = "router\n" and exit status = 0

Scenario SC-03: Wrapper mode with --pass=<entry> form (FR-02)
  When the operator runs "ssh-pass --pass=router admin@10.0.0.1"
  Then fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1", "admin@10.0.0.1"]

Scenario Outline SC-04: Usage errors (E-01, E-50, BR-38)
  Given SSH_PASS_ENTRY is unset
  When the operator runs "ssh-pass <args>"
  Then exit status = 2 and stderr starts with "ssh-pass: <reason>\nUsage:"
  And fake-ssh records no invocation (not even -V) and the fake backend operation count = 0
  Examples:
    | <args>          | <reason>                     |
    | "--pass"        | "--pass needs an entry name" |
    | "" (no arguments) | "no arguments"             |
    | "--help extra"  | "unrecognised arguments"     |
  (Contract change 1: the former rows "foo" and "get router" select mapping mode; SC-114 covers them.)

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

Scenario SC-09: Plain wrapper argv and process replacement (FR-09, FR-56, FR-104)
  When the operator runs "ssh-pass --pass router -p 2222 admin@10.0.0.1 uptime"
  Then fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1", "-p", "2222", "admin@10.0.0.1", "uptime"]
  And fake-ssh's recorded PID = the value of its SSH_PASS_WRAPPER_PID
  And fake-ssh's executable path = the path that answered "ssh -V"

Scenario SC-10: Injected option precedes a user-supplied NumberOfPasswordPrompts (FR-56, FR-104)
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
  And the set of variable names differs from the operator's only by FR-11 to FR-16, FR-67, FR-143 and FR-160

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

Scenario SC-22: Pre-flight never reads the secret (FR-08, FR-103)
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

Scenario SC-30: Release record is created before the backend read (FR-22, FR-105, BR-10 c)
  Given the fake backend blocks in read until released by the test
  When fake-ssh runs askpass with "admin@h's password: "
  Then while the read is blocked, exactly one release record for fake-ssh's identity (BR-05) exists in the record directory
  And that record does not contain the canary

Scenario SC-31: Second password prompt aborts the connection (FR-23, FR-107, E-14, BR-13 a-d)
  Given fake-ssh configured with prompts "(admin@h) Password: " then "admin@h's password: "
  When fake-ssh runs askpass for both prompts
  Then the first run outputs "canary-7f3a9c\n" with exit 0
  And the second run writes a stderr line starting "ssh-pass: " containing "router" and "aborting connection"
  And the harness observes fake-ssh terminated by SIGTERM
  And fake-ssh recorded no answer for the second prompt and the fake backend read count = 1

Scenario Outline SC-32: Backend or record failure at prompt time aborts (FR-24, FR-58, FR-107, E-15..E-19)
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

Scenario SC-38: Confirmation hint reaches the original askpass (FR-25, FR-101)
  Given SSH_ASKPASS_PROMPT=confirm
  When fake-ssh runs askpass with "Password:"
  Then orig-askpass records SSH_ASKPASS_PROMPT = "confirm" and the fake backend read count = 0

Scenario SC-39: Terminal fallback with echo off (FR-27, FR-183, FR-28, FR-53, BR-19)
  Given no SSH_PASS_ORIG_ASKPASS and the pty harness as controlling terminal
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and the harness types "pp\n"
  Then the terminal shows the prompt, the terminal output does not contain "pp"
  And askpass stdout = "pp\n" and exit status = 0

Scenario SC-40: Host-key confirmation read with echo on (FR-68, BR-06)
  Given no SSH_PASS_ORIG_ASKPASS and the pty harness
  When fake-ssh runs askpass with "Are you sure you want to continue connecting (yes/no/[fingerprint])? " and the harness types "yes\n"
  Then the terminal output contains "yes" and askpass stdout = "yes\n"

Scenario SC-41: Notification prompt (FR-29, FR-102, FR-109, BR-19)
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

Scenario Outline SC-102: Handled signal during terminal delegation (FR-71, FR-80, FR-90, FR-99, FR-119, BR-22 c, E-23, E-47)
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

Scenario SC-69: 1023-byte release survives OpenSSH's read limit (FR-21, FR-66, FR-106, BR-19, C-07)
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

Scenario SC-105 [unit (design)]: Failed handler setup for terminal delegation (FR-89, FR-98, FR-108, E-46)
  Given a unit test with a pseudo-terminal as the terminal and the signal-handler setup replaced by the error "sigaction refused"
  When the guarded terminal opening for delegation runs
  Then the outcome is exit status 1 with the message "cannot install the signal handlers: sigaction refused"
  And the pseudo-terminal has received no output

Scenario SC-72: Requesting process gone before signalling (BR-13 c, FR-105, E-36)
  Given fake-ssh in "orphan" mode starts askpass for a second password prompt and exits without waiting for it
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

Scenario Outline SC-52: Set creates or replaces (FR-32, FR-110, BR-19)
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

Scenario SC-57: Terminal input twice without echo (FR-35, FR-177, FR-111, FR-178, FR-63)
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
    | pipe: empty (end of input before any byte)      | 8      |
    | pipe: 1024 x "a" + "\n"                         | 8      |
    | pipe: "a\x00b\n"                                | 8      |
    | pipe: "a\rb\n"                                  | 8      |
    | pty: Ctrl-C at the first prompt (ECHO restored) | 130    |

Scenario SC-59: Secret length boundary (BR-07)
  When the operator runs "ssh-pass set sw1" with stdin of 1023 x "a" + "\n"
  Then exit status = 0 and the stored secret is 1023 bytes

Scenario SC-60: Surplus arguments are not echoed (FR-37, FR-112, E-30)
  When the operator runs "ssh-pass set sw1 hunter2"
  Then exit status = 2, stderr does not contain "hunter2", and the fake backend write count = 0

Scenario Outline SC-109: Management command without an entry name (FR-113, FR-114, FR-115, BR-38, E-49)
  Given SSH_PASS_ENTRY is unset and stdin is a pipe that holds "pw\n", of which the test keeps its own read end
  When the operator runs "ssh-pass <command>"
  Then exit status = 2, stdout is empty and stderr starts with "ssh-pass: <command> takes exactly one entry name\nUsage:"
  And the fake backend operation count = 0
  And a read from the test's read end of the stdin pipe returns "pw\n" (no input consumed)
  Examples: <command> = add | set | rm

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

Scenario Outline SC-106 [unit (design)]: Failed protection before add/set input (FR-92 (hardening row), FR-182 (handler row), FR-100, FR-118, E-43)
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

Scenario Outline SC-92: Session bus address must be Unix-domain (FR-74, FR-116, BR-23, E-11, NFR-10)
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
Scenario SC-66: Canary never leaks (FR-43, FR-44, FR-45, FR-46, FR-117, FR-163, NFR-03)
  Given the full integration test suite runs with the canary secret "canary-7f3a9c"
  When every scenario of this document that runs ssh-pass with the fake backend has completed, including the `-v`, `explain` and `--dry-run` scenarios
  Then the canary does not occur in any recorded argv (including the `ssh -G` invocations), any recorded environment, any ssh-pass stderr (including debug lines), any report
  And the canary does not occur in any file created or modified under the test's HOME, TMPDIR and XDG_RUNTIME_DIR, except the fake backend state file
  And the canary occurs on stdout only in askpass runs that FR-21 classifies as releases

Scenario SC-67 [unit (design)]: Secret buffer type zeroes its contents (FR-47, FR-179, FR-70, FR-91)
  Given a value of the secret buffer type holding "canary-7f3a9c"
  When the zeroize operation that its drop handler and the signal path of FR-70 call runs on the value
  Then reading the value's storage before deallocation yields only 0x00 bytes
  And inspection confirms that every secret held by ssh-pass's own code is stored only in that type, that in `add`/`set` the secret stays in the signal-registered input buffer until the backend write returns, and that the FR-70 signal path calls the zeroize operation, with the A-18 transient copy (askpass mode) as the only accepted exception

Scenario Outline SC-68: Core dumps disabled (FR-48, FR-180)
  Given Linux, the pty harness, and a fake backend whose read blocks until released by the test
  When <process> is waiting at <point>
  Then /proc/<pid>/limits of that process shows "Max core file size" soft limit 0
  Examples:
    | <process>                                   | <point>                   |
    | askpass mode for "admin@h's password: "     | the backend read          |
    | "ssh-pass set sw1"                          | the prompt "Repeat secret: " |

Scenario Outline SC-97: Process memory is closed to same-user processes (FR-75, FR-181)
  Given Linux, the tests run as a non-root user, the pty harness, and a fake backend whose read blocks until released by the test
  When <process> is waiting at <point>
  Then opening /proc/<pid>/mem of that process for reading from the test process fails with EACCES
  Examples:
    | <process>                                   | <point>                   |
    | askpass mode for "admin@h's password: "     | the backend read          |
    | "ssh-pass set sw1"                          | the prompt "Repeat secret: " |

Scenario SC-98: A refused swap exclusion is silent (FR-77)
  Given Linux, a non-root user, and ssh-pass started with RLIMIT_MEMLOCK soft and hard limit 0
  When the operator runs "printf 'pw\n' | ssh-pass set sw1"
  Then exit status = 0, stderr is empty and the fake backend secret of "sw1" = "pw"

Scenario Outline SC-100 [unit (design)]: Failed process hardening in askpass mode (FR-86, FR-87, FR-97, FR-108, E-42, E-44)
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

Mapping mode, config file and destination (v0.2)
```
Scenario Outline SC-110: Mapping-mode arguments (FR-120, FR-121, FR-125, FR-126, FR-129, FR-168, BR-26, BR-27 a)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "ssh-pass <args>"
  Then fake-ssh records a -G invocation with argv[1..] = ["-G"] followed by <ssh args>
  And the connecting fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1"] followed by <ssh args>, SSH_PASS_ENTRY = "router", and a non-empty SSH_PASS_BINDING (FR-168)
  And the wrapper's stderr <debug> a line starting with "ssh-pass: debug: "
  Examples:
    | <args>                   | <ssh args>                           | <debug>          |
    | "admin@h"                | ["admin@h"]                          | contains no      |
    | "-p 2222 admin@h uptime" | ["-p", "2222", "admin@h", "uptime"]  | contains no      |
    | "-vv admin@h"            | ["-vv", "admin@h"]                   | contains no      |
    | "-v admin@h -v"          | ["admin@h", "-v"]                    | contains         |

Scenario Outline SC-111: Argument lists that are usage errors (FR-123, FR-124, BR-26, BR-38, E-50, E-51)
  Given SSH_PASS_ENTRY is unset
  When the operator runs "ssh-pass <args>"
  Then exit status = 2, stdout is empty and stderr starts with "ssh-pass: <reason>\nUsage:"
  And fake-ssh records no invocation (not even -V) and the fake backend operation count = 0
  Examples:
    | <args>                  | <reason>                                    |
    | "-v"                    | "no destination after the options"          |
    | "--dry-run"             | "no destination after the options"          |
    | "-v --dry-run"          | "no destination after the options"          |
    | "-v -v h"               | "option -v given twice"                     |
    | "-v ls"                 | "-v cannot be used with ls"                 |
    | "--dry-run add sw1"     | "--dry-run cannot be used with add"         |
    | "-v --help"             | "-v cannot be used with --help"             |
    | "--dry-run explain h"   | "--dry-run cannot be used with explain"     |
    | "explain"               | "explain needs ssh arguments"               |
    | "-- scp f h:/tmp/"      | "generic mode needs --pass <entry>"         |
    | "-v -- scp f h:/tmp/"   | "generic mode needs --pass <entry>"         |

Scenario SC-112: A single-argument mapping invocation under SSH_PASS_ENTRY runs askpass mode (FR-01, BR-12, A-22)
  Given SSH_PASS_ENTRY=router and SSH_PASS_ORIG_ASKPASS points to orig-askpass
  When the operator runs "ssh-pass myhost"
  Then orig-askpass records argv[1] = "myhost", ssh-pass stdout = "orig-answer\n" and exit status = 0
  And fake-ssh records no invocation and the fake backend operation count = 0

Scenario Outline SC-113: The first matching rule, then the default, selects the entry (FR-126, FR-139, BR-29, BR-30)
  Given the fake backend holds the entries "router", "lan", "rootpw", "other", "ad" and "fallback", fake-ssh is configured with no prompts, and the config file is
    default = "fallback"
    [[host]]
    match = "admin@10.0.0.*"
    entry = "router"
    [[host]]
    match = "*.LAN"
    entry = "lan"
    [[host]]
    match = "root@*"
    entry = "rootpw"
    [[host]]
    match = "*@10.0.0.7"
    entry = "other"
    [[host]]
    match = "alice@corp@h"
    entry = "ad"
  And fake-ssh's -G table maps the destination argument "t" to user <user> and hostname <hostname>
  When the operator runs "ssh-pass t"
  Then the connecting fake-ssh records SSH_PASS_ENTRY = <entry>
  And the fake backend exists count for <entry> = 1 and the read count for every entry = 0
  Examples:
    | <user>       | <hostname>  | <entry>    | (reason)                                 |
    | "admin"      | "10.0.0.7"  | "router"   | rule 1 matches before rule 4             |
    | "bob"        | "sw1.lan"   | "lan"      | host pattern, any user, case folded      |
    | "root"       | "10.0.1.9"  | "rootpw"   |                                          |
    | "Root"       | "10.0.0.7"  | "other"    | user compared case-sensitively           |
    | "alice@corp" | "h"         | "ad"       | user containing "@"                      |
    | "nobody"     | "x.example" | "fallback" | no rule matches: default                 |
    | "admin"      | "10.0.0.7.attacker.example" | "router" | counter-example: "*" also matches dots (A-38 h) |

Scenario Outline SC-114: No rule and no default: pass-through (FR-121, FR-188, FR-189, FR-190, BR-14, BR-29, BR-40, E-52; changed in 2.1)
  Given the config file holds only the rule match = "admin@other", entry = "router", fake-ssh is configured with no prompts, and SSH_ASKPASS is unset in the operator environment
  When the operator runs "ssh-pass <args>"
  Then fake-ssh records one -G invocation with argv[1..] = ["-G"] followed by <ssh args>
  And the connecting fake-ssh records argv[1..] = <ssh args>, no SSH_ASKPASS, no SSH_ASKPASS_REQUIRE and no SSH_PASS_ENTRY
  And the observed exit status = 0 (fake-ssh's), and the fake backend operation count = 0
  Examples:
    | <args>        | <ssh args>          |
    | "admin@h"     | ["admin@h"]         |
    | "foo"         | ["foo"]             |
    | "get router"  | ["get", "router"]   |
  (The last two rows were usage errors in v0.1, contract change 1; all rows exited 9 in 2.0, contract change 11.)

Scenario Outline SC-115: Missing config file (FR-136, FR-194, BR-28 a, BR-40, E-52; changed in 2.1)
  Given the config file path <state>, and fake-ssh is configured with no prompts
  When the operator runs "ssh-pass admin@h", and then "ssh-pass --pass router admin@h"
  Then the first run starts a connecting fake-ssh with argv[1..] = ["admin@h"] and no SSH_PASS_ENTRY, fake-ssh records no -G invocation, and the first run writes nothing to stderr
  And the second run starts fake-ssh with SSH_PASS_ENTRY = "router"
  Examples: <state> = does not exist | is a symbolic link to a file that does not exist

Scenario Outline SC-116: Config file checks (FR-134, FR-137, FR-138, FR-194, BR-28 b to g, E-55, E-56, E-57)
  Given the config file is <file>
  When the operator runs "ssh-pass admin@h"
  Then the outcome is <outcome>
  And when the outcome is exit 10: stderr starts with "ssh-pass: <P>", stderr does not contain "canary-7f3a9c", fake-ssh records no -G invocation, no connecting fake-ssh was started and the fake backend operation count = 0
  Examples:
    | <file>                                                                         | <outcome>                              |
    | the rule admin@h -> router, mode 0620                                          | exit 10                                |
    | the rule admin@h -> router, mode 0602                                          | exit 10                                |
    | a directory                                                                    | exit 10                                |
    | a FIFO without a writer                                                        | exit 10, stderr contains "not a regular file", within the test timeout |
    | the rule admin@h -> router, mode 0000 (tests run as a non-root user)           | exit 10                                |
    | the rule admin@h -> router followed by comment lines up to 65537 bytes         | exit 10                                |
    | the rule admin@h -> router with a byte 0xFF in a comment                       | exit 10                                |
    | "[[host]]\nmatch = \"admin@h\"\nentry = \n" (TOML error on line 3)             | exit 10, stderr contains "<P>:3: not valid TOML" |
    | the rule admin@h -> router and the top-level line password = "canary-7f3a9c"   | exit 10, stderr contains ": unknown key" and not "password" |
    | the rule admin@h -> router with comment = "canary-7f3a9c" inside [[host]]      | exit 10, stderr contains ": unknown key" and not "comment"  |
    | a rule with match = ""                                                         | exit 10                                |
    | a rule with match = "admin@\th"                                                | exit 10                                |
    | a rule with entry = "bad name"                                                 | exit 10                                |
    | default = 5                                                                    | exit 10                                |
    | 1001 rules match = "x<N>", entry = "router" (shorter than 64 KiB)              | exit 10                                |
    | the rule admin@h -> router, mode 0400                                          | connecting fake-ssh started            |
    | a symbolic link to a mode-0600 file with the rule admin@h -> router            | connecting fake-ssh started            |
    | an empty file                                                                  | pass-through: connecting fake-ssh started without SSH_PASS_ENTRY, no -G invocation (FR-194; exit 9 before 2.1) |

Scenario Outline SC-117 [unit (design)]: Ownership and permission rule of the config file (BR-28 b)
  Given a unit test with the file status of the config file replaced by a regular file with owner <owner> and mode <mode>, and the operator's real user ID 501
  When the config-file check runs
  Then the result is <result>
  Examples:
    | <owner> | <mode> | <result>                            |
    | 501     | 0600   | accepted                            |
    | 0       | 0444   | accepted                            |
    | 502     | 0644   | rejected: "not owned by you or root" |
    | 0       | 0664   | rejected: "writable by group or others" |

Scenario SC-118: --pass ignores the config file and runs no ssh -G (FR-132, FR-133, FR-134)
  Given the config file holds a TOML syntax error and has mode 0666
  When the operator runs "ssh-pass --pass router admin@h" and "ssh-pass --dry-run --pass router admin@h"
  Then the first run starts fake-ssh with SSH_PASS_ENTRY = "router" and the second run exits 0
  And fake-ssh records no -G invocation in either run

Scenario SC-119: An explicit entry wins over a matching rule and the default (FR-132, BR-29, A-31)
  Given the config file defines default = "fallback" and the rule match = "admin@h", entry = "lan"
  When the operator runs "ssh-pass --pass router admin@h"
  Then fake-ssh records SSH_PASS_ENTRY = "router" and the fake backend exists count for "lan" and for "fallback" = 0

Scenario Outline SC-120: Config file location (BR-25, FR-194)
  Given XDG_CONFIG_HOME = <xdg>, HOME = <home>, and a config file with the rule match = "admin@h", entry = "router" only at <location> (T is the test's temporary directory)
  When the operator runs "ssh-pass admin@h"
  Then <outcome>
  Examples:
    | <xdg>          | <home>   | <location>                         | <outcome>                                                   |
    | "T/xdg"        | "T/h"    | T/xdg/ssh-pass/config.toml         | fake-ssh records SSH_PASS_ENTRY = "router"                  |
    | unset          | "T/h"    | T/h/.config/ssh-pass/config.toml   | fake-ssh records SSH_PASS_ENTRY = "router"                  |
    | "relative/xdg" | "T/h"    | T/h/.config/ssh-pass/config.toml   | fake-ssh records SSH_PASS_ENTRY = "router"                  |
    | unset          | unset    | none                               | pass-through: fake-ssh records no SSH_PASS_ENTRY and no -G invocation, and stderr is empty (FR-194; exit 9 before 2.1) |

Scenario Outline SC-121: ssh -G failure (FR-128, BR-27 d, E-53, E-54)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh with -G is configured to <behaviour>
  When the operator runs "ssh-pass admin@h"
  Then exit status = 11 and stderr contains "ssh-pass: cannot resolve the destination with ssh -G: " and <cause>
  And the fake backend operation count = 0 and no connecting fake-ssh was started
  Examples:
    | <behaviour>                                              | <cause>                                                    |
    | exit 255 with stderr "ssh: illegal option -- Q"          | "illegal option"                                           |
    | leave out the hostname line                              | "no user or hostname"                                      |
    | print "user " with an empty value                        | "no user or hostname"                                      |
    | write 2 MiB to stdout                                    | "output too large"                                         |
    | end itself with SIGKILL                                  | "killed by signal 9"                                       |
    | print a second user line                                 | "ambiguous output"                                         |
    | print a hostname value that contains a CR                | "ambiguous output"                                         |
    | sleep 30 s                                               | "timed out"; ssh-pass exits within 7 s and the -G child no longer runs |

Scenario SC-122: The ssh -G child reads the null device and its output stays private (FR-130, FR-131)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh with -G also writes the line "MARKER-G"
  When the operator runs "ssh-pass explain admin@h" with stdin a pipe that holds "data\n"
  Then fake-ssh records that the stdin of its -G invocation is the null device
  And ssh-pass stdout does not contain "MARKER-G"

Scenario SC-123: The default entry is the only entry tried, without a host check (FR-139, FR-140, FR-143, C-04, BR-11, A-31)
  Given the config file defines default = "fallback" and no rule matches "admin@h", and the fake backend holds "fallback" (secret "wrong-pw"), "router" and "other"
  And fake-ssh asks "admin@h's password: " once and then exits 255
  When the operator runs "ssh-pass admin@h"
  Then the observed exit status = 255 and fake-ssh ran askpass exactly once
  And the fake backend read count for "fallback" = 1 and for "router" and "other" = 0
  And fake-ssh's environment has no SSH_PASS_BINDING and fake-ssh records exactly one -G invocation, the wrapper's (no host check for the default entry, A-31)
```

explain, --dry-run and -v (v0.2)
```
Scenario SC-124: explain reports the selected entry without reading it (FR-122, FR-150, FR-151, FR-152, FR-153, BR-36)
  Given the config file <P> holds these lines, starting at line 1:
    default = "fallback"
    (empty line)
    # rules
    [[host]]
    match = "admin@h"
    entry = "router"
  When the operator runs "ssh-pass explain -p 2222 admin@h"
  Then stdout = "destination: admin@h\nrule: <P>:4 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: exists\n" and exit status = 0
  And the fake backend exists count = 1 and read count = 0
  And fake-ssh records one -V and one -G invocation (argv[1..] = ["-G", "-p", "2222", "admin@h"]) and no other invocation

Scenario Outline SC-125: explain outcomes (FR-152, BR-14, BR-36, BR-40, E-09, E-10, E-11, E-52, E-53, E-57)
  Given <setup>
  When the operator runs "ssh-pass explain admin@h"
  Then exit status = <code> and stdout = <stdout>
  Examples:
    | <setup>                                                                          | <code> | <stdout>                                                                                           |
    | config: default = "fallback" only; the fake backend also holds "fallback"        | 0      | "destination: admin@h\nrule: default\nentry: fallback\nhost check: none (default entry)\nbackend: test\nentry status: exists\n"       |
    | config: one rule match = "admin@x", entry = "router"; no default                 | 0      | "destination: admin@h\nrule: none (pass-through)\nentry: none\n" (exit 9 and "rule: none" before 2.1) |
    | config: one rule (line 1) match = "admin@h", entry = "nosuch"                    | 3      | "destination: admin@h\nrule: <P>:1 admin@h\nentry: nosuch\nhost check: each password prompt\nbackend: test\nentry status: not found\n" |
    | config: one rule (line 1) admin@h -> router; fake backend locked, unlock cancelled | 4      | "destination: admin@h\nrule: <P>:1 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: locked\n"  |
    | config: one rule (line 1) admin@h -> router; fake backend unavailable             | 5      | "destination: admin@h\nrule: <P>:1 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: unavailable\n" |
    | config: one rule admin@h -> router; fake-ssh -G exits 255                         | 11     | empty                                                                                              |
    | config: a TOML syntax error                                                       | 10     | empty                                                                                              |

Scenario Outline SC-126: --dry-run reports and starts nothing (FR-103, FR-154, FR-155, FR-156, FR-157, BR-36)
  Given the config file <P> holds at line 1 the rule match = "admin@h", entry = "router", and <S> is the path of the fake-ssh executable on PATH
  When the operator runs "ssh-pass <args>"
  Then exit status = 0 and stdout = <report>
  And no connecting fake-ssh and no fake-scp was started, and the fake backend read count = 0
  Examples:
    | <args>                                               | <report>                                                                                                                                       |
    | "--dry-run --pass router admin@h"                    | "rule: --pass\nentry: router\nhost check: none (--pass)\nbackend: test\nentry status: exists\ncommand: <S> -o NumberOfPasswordPrompts=1 admin@h\n"                          |
    | "--dry-run admin@h 'echo hi'"                        | "destination: admin@h\nrule: <P>:1 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: exists\ncommand: <S> -o NumberOfPasswordPrompts=1 admin@h \"echo hi\"\n" |
    | "--dry-run --pass router -- scp f admin@h:/tmp/"     | "rule: --pass\nbinding: <P>:1 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: exists\ncommand: scp f admin@h:/tmp/\n"                    |

Scenario SC-127: --dry-run stops at a failing step (FR-157, BR-14, BR-36, E-09)
  When the operator runs "ssh-pass --dry-run --pass nosuch admin@h"
  Then exit status = 3 and stdout = "rule: --pass\nentry: nosuch\nhost check: none (--pass)\nbackend: test\nentry status: not found\n"

Scenario SC-128: -v logs the pre-flight steps on stderr (FR-158, FR-159, FR-162, BR-35 a)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "ssh-pass -v admin@h"
  Then the wrapper's stderr has lines starting with "ssh-pass: debug: ssh: ", "ssh-pass: debug: config: <P>: 1 rules, no default", "ssh-pass: debug: destination: admin@h", "ssh-pass: debug: rule: <P>:1 admin@h", "ssh-pass: debug: entry: router", "ssh-pass: debug: host check: each password prompt" and "ssh-pass: debug: exec: ", in this order
  And the connecting fake-ssh records SSH_PASS_VERBOSE = "1"

Scenario SC-129: -v in askpass mode logs decisions, never values (FR-161, FR-162, FR-163, FR-175, FR-176, BR-35 b, BR-09)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass, and fake-ssh asks "Are you sure you want to continue connecting (yes/no/[fingerprint])? " and then "admin@h's password: "
  When the operator runs "ssh-pass -v --pass router admin@h" and both askpass runs complete
  Then the first askpass run's stdout = "orig-answer\n", and its stderr contains "ssh-pass: debug: prompt: other prompt: " and "ssh-pass: debug: action: delegate: original askpass"
  And the second askpass run's stdout = "canary-7f3a9c\n", and its stderr contains "ssh-pass: debug: prompt: password prompt: admin@h's password: ", "ssh-pass: debug: requester ", ": bound" and "ssh-pass: debug: action: release"
  And neither askpass run's stderr contains "canary-7f3a9c" or "orig-answer"

Scenario SC-130: Without -v nothing is logged, and an inherited marker is removed (FR-160, FR-161)
  Given SSH_PASS_VERBOSE=1 in the operator environment
  When the operator runs "ssh-pass --pass router admin@h" and fake-ssh asks "admin@h's password: "
  Then fake-ssh's environment has no SSH_PASS_VERBOSE
  And neither the wrapper nor the askpass run writes a line containing "ssh-pass: debug: "

Scenario Outline SC-131: A failed debug write changes nothing (FR-164, FR-169, E-63)
  Given the config file holds the rule match = "admin@h", entry = "router"
  When the operator runs "ssh-pass -v explain admin@h" with stderr <stderr>
  Then stdout and exit status equal those of "ssh-pass explain admin@h" with stderr open
  And the config file content is unchanged
  Examples: <stderr> = closed | a pipe whose read end is closed
```

Host binding in generic mode and mapping mode (v0.2)
```
Scenario Outline SC-132: Generic mode refuses an entry that no rule names (FR-141, E-58)
  Given <config>
  When the operator runs "ssh-pass --pass router -- scp f admin@h:/tmp/"
  Then exit status = 9 and stderr contains "ssh-pass: entry 'router' is bound to no host in <P>"
  And fake-scp was not started and the fake backend operation count = 0
  Examples: <config> = the config file holds only the rule match = "admin@h", entry = "other" | there is no config file

Scenario Outline SC-133: Binding data reaches generic mode and mapping mode with a matched rule only (FR-142, FR-143, FR-168, BR-34)
  Given the config file holds default = "fallback" and the rule match = "*@h", entry = "router", the fake backend also holds "fallback", and SSH_PASS_BINDING = "stale" in the operator environment
  When the operator runs "<command>"
  Then <outcome>
  Examples:
    | <command>                                  | <outcome>                                                                 |
    | "ssh-pass --pass router -- scp f h:/tmp/"  | fake-scp records a non-empty SSH_PASS_BINDING that differs from "stale"   |
    | "ssh-pass admin@h"                         | fake-ssh records a non-empty SSH_PASS_BINDING that differs from "stale"   |
    | "ssh-pass admin@other"                     | fake-ssh's environment has no SSH_PASS_BINDING (default entry)            |
    | "ssh-pass --pass router h"                 | fake-ssh's environment has no SSH_PASS_BINDING                            |

Scenario Outline SC-134: Host check in generic mode (FR-144, FR-145, FR-147, FR-30, BR-04 g, BR-31, BR-32, E-59)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass, the fake backend holds "router" and "other", and the config file is
    [[host]]
    match = "admin@good"
    entry = "router"
    [[host]]
    match = "*@good"
    entry = "other"
    [[host]]
    match = "*@*.lan"
    entry = "router"
  When the operator runs "ssh-pass --pass router -- ssh-runner <dest>" and the fake-ssh started by ssh-runner asks "admin@good's password: "
  Then that fake-ssh records the answer <answer>, and the askpass stderr <stderr>
  And the fake backend read count = <reads>, and for the delegated rows the record directory holds no record for that fake-ssh
  Examples:
    | <dest>       | <answer>        | <stderr>                                                                          | <reads> |
    | admin@good   | "canary-7f3a9c" | is empty                                                                          | 1       |
    | bob@good     | "orig-answer"   | contains "ssh-pass: entry 'router' is not bound to bob@good; prompt delegated"    | 0       |
    | admin@SW.lan | "canary-7f3a9c" | is empty                                                                          | 1       |
    | admin@evil   | "orig-answer"   | contains "ssh-pass: entry 'router' is not bound to admin@evil; prompt delegated"  | 0       |
  (Every fake-ssh sends the same prompt naming admin@good: the prompt text does not decide, A-29.)

Scenario SC-135: Generic mode releases only to bound destinations, as the README states (BR-37, BR-31, BR-32, A-05, E-59)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass, and the config file holds only the rule match = "admin@good.example", entry = "router"
  When the operator runs "ssh-pass --pass router -- ssh-runner admin@good.example --next admin@evil.example", and each fake-ssh asks "admin@good.example's password: "
  Then the fake-ssh for admin@good.example records the answer "canary-7f3a9c"
  And the fake-ssh for admin@evil.example records the answer "orig-answer", and nothing recorded for it contains "canary-7f3a9c"
  And the askpass stderr contains "ssh-pass: entry 'router' is not bound to admin@evil.example; prompt delegated", and the fake backend read count = 1

Scenario Outline SC-136: Undeterminable destination (FR-146, FR-147, BR-27 e, BR-32 d, BR-34, E-61, E-69)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass, the config file holds the rule match = "*", entry = "router", and <condition>
  When the operator runs "ssh-pass --pass router -- ssh-runner <runner options> admin@h" and fake-ssh asks "admin@h's password: "
  Then fake-ssh records the answer "orig-answer", the askpass stderr contains "ssh-pass: cannot determine the destination of ssh process " and <cause>, and the fake backend read count = 0
  Examples:
    | <condition>                                           | <runner options>                    | <cause>                                         |
    | fake-ssh with -G exits 255 with stderr "bad config"   | (none)                              | "bad config"                                    |
    | fake-ssh with -G sleeps 30 s                          | (none)                              | "timed out"; the askpass run ends within 7 s    |
    | (none)                                                | --unset SSH_PASS_BINDING            | "no binding data"                               |
    | (none)                                                | --set SSH_PASS_BINDING=garbage      | "invalid binding data"                          |
    | fake-ssh with -G exits 0 and leaves out both the user and the hostname line | (none)        | "no user or hostname" (BR-27 e is a failure in the host check) |
  (Unreadable arguments of R, E-60: SC-140.)

Scenario SC-137: The host check resolves R's own arguments with R's executable (FR-130, BR-27 a, BR-27 b, BR-33, C-19)
  Given the config file holds the rule match = "admin@h", entry = "router", and a copy of fake-ssh named "ssh" in a directory D that is not on PATH
  When the operator runs "ssh-pass --pass router -- ssh-runner --exe D/ssh --chdir T/wd -F cfg -p 2222 admin@h" and D/ssh asks "admin@h's password: "
  Then D/ssh records a -G invocation with argv[1..] = ["-G", "-F", "cfg", "-p", "2222", "admin@h"], working directory T/wd and the null device as stdin
  And the connecting D/ssh records the answer "canary-7f3a9c"

Scenario SC-138: The binding is fixed at wrapper start (FR-135, BR-34, A-30, E-64)
  Given the config file holds the rule match = "admin@h", entry = "router"
  When the operator runs "ssh-pass --pass router -- ssh-runner --wait <go> admin@h", the test then rewrites the config file to the rule match = "admin@h", entry = "other" and creates <go>, and fake-ssh asks "admin@h's password: "
  Then fake-ssh records the answer "canary-7f3a9c"

Scenario Outline SC-139: Which prompts get a host check (BR-32 a, FR-133, FR-149, FR-168)
  Given the config file holds the rule match = "admin@good", entry = "router", and SSH_PASS_ORIG_ASKPASS points to orig-askpass
  When the operator runs "<command>" and fake-ssh asks <prompt>
  Then fake-ssh records the answer <answer> and <g> -G invocations
  Examples:
    | <command>                                  | <prompt>                           | <answer>        | <g> |
    | "ssh-pass --pass router -- ssh admin@good" | "admin@good's password: "          | "canary-7f3a9c" | 1   |
    | "ssh-pass --pass router -- ssh admin@evil" | "admin@evil's password: "          | "orig-answer"   | 1   |
    | "ssh-pass --pass router admin@evil"        | "admin@evil's password: "          | "canary-7f3a9c" | 0   |
    | "ssh-pass --pass router -- ssh admin@good" | "Enter passphrase for key '/k': "  | "orig-answer"   | 0   |
    | "ssh-pass admin@good"                      | "admin@good's password: "          | "canary-7f3a9c" | 2   |

Scenario Outline SC-140 [unit (design)]: Reading the arguments of a process (BR-33, DN-11, E-60)
  Given a unit test with the operating-system query for PID 41 replaced by <data>, and the parent PID after the read = <ppid>
  When the argument reader runs for R = 41
  Then the result is <result>
  Examples:
    | <data>                                                                        | <ppid> | <result>                        |
    | Linux cmdline bytes "ssh\0-p\0" "2222\0h\0"                                   | 41     | ["ssh", "-p", "2222", "h"]      |
    | Linux cmdline bytes "ssh\0\0h\0"                                              | 41     | ["ssh", "", "h"]                |
    | Linux cmdline empty                                                           | 41     | unreadable                      |
    | macOS KERN_PROCARGS2: argc 3, "/usr/bin/ssh\0\0\0ssh\0\0h\0HOME=/x\0"         | 41     | ["ssh", "", "h"]                |
    | macOS KERN_PROCARGS2: argc 3, "/usr/bin/ssh\0\0\0ssh\0-p\0" (2 strings only)  | 41     | unreadable                      |
    | query error EINVAL                                                            | 41     | unreadable                      |
    | Linux cmdline bytes "ssh\0h\0"                                                | 1      | unreadable ("ssh process is gone") |

Scenario Outline SC-141 [unit]: Pattern matching (BR-30)
  When the pattern <pattern> is matched against user <user> and hostname <hostname>
  Then the result is <result>
  Examples:
    | <pattern>         | <user>       | <hostname>   | <result> |
    | "admin@10.0.0.*"  | "admin"      | "10.0.0.7"   | match    |
    | "admin@10.0.0.*"  | "root"       | "10.0.0.7"   | no match |
    | "*.LAN"           | "bob"        | "sw1.lan"    | match    |
    | "Admin@h"         | "admin"      | "h"          | no match |
    | "admin@H"         | "admin"      | "h"          | match    |
    | "alice@corp@h"    | "alice@corp" | "h"          | match    |
    | "*"               | "u"          | "any.host"   | match    |
    | "?@h"             | "a"          | "h"          | match    |
    | "?@h"             | "ab"         | "h"          | no match |
    | "h"               | "x"          | "hh"         | no match |
    | "caf?"            | "u"          | "café"       | match    |
    | "*"               | bytes 0xFF   | "h"          | no match |
    | "admin@10.0.0.*"  | "admin"      | "10.0.0.1.attacker.example" | match (counter-example, A-38 h) |

Scenario Outline SC-144: Mapping mode checks the host at the prompt (FR-168, FR-144, FR-145, BR-31, BR-32, BR-34, A-40, A-42, E-59)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass, the config file holds the rule match = "admin@evil", entry = "other" followed by the rule match = "*", entry = "router", and fake-ssh's -G resolves "t" to user "admin" and hostname "good" on its first invocation and to <second> from its second invocation on
  When the operator runs "ssh-pass t" and fake-ssh asks "admin@good's password: "
  Then fake-ssh records SSH_PASS_ENTRY = "router", 2 -G invocations, the answer <answer>, and an askpass stderr that <stderr>
  Examples:
    | <second>         | <answer>        | <stderr>                                                                         | (reason)                                         |
    | "admin", "good"  | "canary-7f3a9c" | is empty                                                                         | same destination                                 |
    | "admin", "other" | "canary-7f3a9c" | is empty                                                                         | the matched catch-all rule binds every destination that no earlier rule matches (BR-31) |
    | "admin", "evil"  | "orig-answer"   | contains "ssh-pass: entry 'router' is not bound to admin@evil; prompt delegated" | the earlier rule in the binding data names "other" (BR-31) |

Scenario Outline SC-145: A second password prompt after a release is aborted without a second host check (FR-166, FR-167, BR-32 g, BR-24, E-14)
  Given the config file holds the rule match = "*", entry = "router", fake-ssh's -G uses its default resolution for its first <n> invocations and exits 255 from invocation <n> + 1 on, and fake-ssh catches SIGTERM, records its arrival, and asks "admin@h's password: " twice
  When the operator runs "<command>"
  Then the first askpass run outputs "canary-7f3a9c"
  And the second askpass run writes a stderr line containing "aborting connection" and no line containing "cannot determine the destination", and fake-ssh records the SIGTERM arrival
  And fake-ssh records exactly <n> -G invocations and the fake backend read count = 1
  Examples:
    | <command>                                     | <n> | (mode)                                               |
    | "ssh-pass --pass router -- ssh-runner admin@h" | 1   | generic mode: the first prompt's host check          |
    | "ssh-pass admin@h"                            | 2   | mapping mode: the wrapper's and the first prompt's   |

Scenario SC-146: A nested ssh in generic mode is delegated without a host check (BR-04 e, BR-32 a, E-24)
  Given the fixture config file (rule "*" for "router"), SSH_PASS_ORIG_ASKPASS points to orig-askpass, and the fake-ssh started by ssh-runner starts a child fake-ssh directly (ProxyJump) that asks "jump@j's password: ", and then asks "admin@h's password: " itself
  When the operator runs "ssh-pass --pass router -- ssh-runner admin@h" and both askpass runs complete
  Then the child's askpass run outputs "orig-answer" and its stderr contains neither "not bound" nor "cannot determine the destination"
  And the outer fake-ssh records the answer "canary-7f3a9c", and fake-ssh records exactly one -G invocation (for the outer process)

Scenario SC-147: An invalid SSH_PASS_ENTRY in generic mode is delegated (E-59, BR-24 step 3)
  Given the fixture config file (rule "*" for "router") and SSH_PASS_ORIG_ASKPASS points to orig-askpass
  When the operator runs "ssh-pass --pass router -- ssh-runner --set 'SSH_PASS_ENTRY=bad name' admin@h" and fake-ssh asks "admin@h's password: "
  Then fake-ssh records the answer "orig-answer" and is not terminated by a signal
  And the askpass stderr contains "ssh-pass: entry 'bad name' is not bound to admin@h; prompt delegated" and the fake backend read count = 0

Scenario Outline SC-148: Warning for a host pattern with a "*" not followed by "." (FR-171, FR-172, FR-173, BR-35 a, BR-36, A-38 h)
  Given the config file holds at line 1 the rule match = <pattern>, entry = "router", fake-ssh's -G table maps "t" to user "admin" and hostname <hostname>, and W is the line "warning: host pattern '<host pattern>' has a '*' that is not followed by '.', so it also matches hostnames in other domains; prefer an exact hostname or a suffix pattern that starts with '*.', such as '*.corp.example'"
  When the operator runs "<command>"
  Then <outcome>
  Examples:
    | <command>                                                  | <pattern>            | <hostname>          | <host pattern> | <outcome>                                                                                      |
    | "ssh-pass explain t"                                       | "admin@10.0.0.*"     | "10.0.0.7"          | 10.0.0.*       | the stdout line after the "rule: " line is W                                                   |
    | "ssh-pass explain t"                                       | "10.0.0.*"           | "10.0.0.7"          | 10.0.0.*       | the stdout line after the "rule: " line is W                                                   |
    | "ssh-pass explain t"                                       | "*corp.example"      | "evilcorp.example"  | *corp.example  | the stdout line after the "rule: " line is W                                                   |
    | "ssh-pass explain t"                                       | "admin@10.0.0.7"     | "10.0.0.7"          | -              | stdout has no line starting with "warning:"                                                    |
    | "ssh-pass explain t"                                       | "*.corp.example"     | "db.corp.example"   | -              | stdout has no line starting with "warning:"                                                    |
    | "ssh-pass explain t"                                       | "db*.corp.example"   | "db1.corp.example"  | -              | stdout has no line starting with "warning:"                                                    |
    | "ssh-pass explain t"                                       | "admin@*"            | "10.0.0.7"          | -              | stdout has no line starting with "warning:"                                                    |
    | "ssh-pass --dry-run --pass router -- scp f t:/tmp/"        | "10.0.0.*"           | "10.0.0.7"          | 10.0.0.*       | the stdout line after the "binding: " line is W                                                |
    | "ssh-pass -v t" (no prompt)                                | "admin@10.0.0.*"     | "10.0.0.7"          | 10.0.0.*       | the stderr line after the "ssh-pass: debug: rule: " line is "ssh-pass: debug: " followed by W |
    | "ssh-pass t" (fake-ssh asks "admin@10.0.0.7's password: ") | "admin@10.0.0.*"     | "10.0.0.7"          | 10.0.0.*       | no stdout or stderr line of the wrapper or the askpass run contains "warning"                  |

Scenario Outline SC-149: --dry-run in generic mode looks up the command (FR-170, FR-157, BR-14, E-12, E-13)
  Given the fixture config file (rule "*" for "router") and <setup>
  When the operator runs "ssh-pass --dry-run --pass router -- <cmd> x"
  Then exit status = <code>, stderr contains <text>, and stdout has no line starting with "command:"
  Examples:
    | <cmd>        | <setup>                                           | <code> | <text>                            |
    | no-such-cmd  | no "no-such-cmd" on PATH                          | 127    | "ssh-pass: no-such-cmd: not found" |
    | tool         | a file "tool" with mode 0644 is the only "tool" on PATH | 126 | "tool"                        |

Scenario SC-150: Closed standard descriptors are connected to the null device (FR-169, E-66)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh is configured with no prompts
  When ssh-pass is started as "ssh-pass admin@h" with the file descriptors 0, 1 and 2 closed
  Then fake-ssh records that its file descriptors 0, 1 and 2 are the null device
  And the config file content is unchanged

Scenario SC-151 [unit (design)]: Other exec failures exit 1 (E-65, BR-09)
  Given a unit test with the exec of the target replaced by one that fails with E2BIG
  When the wrapper maps the exec failure for the program "scp"
  Then the outcome is exit status 1 with the message "scp: " followed by the operating system's description of E2BIG

Scenario Outline SC-152: Generic-mode refusals and the catch-all rule, as the README states (FR-141, BR-31, BR-37, A-31, E-58)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass and the config file <config>
  When the operator runs "<command>" and a started fake-ssh asks "admin@evil.example's password: "
  Then <outcome>
  Examples:
    | <config>                                                  | <command>                                                     | <outcome>                                                       |
    | holds only the rule match = "admin@good.example", entry = "router" | "ssh-pass --pass other -- ssh-runner admin@good.example" | exit 9 and ssh-runner was not started                        |
    | holds only default = "router"                             | "ssh-pass --pass router -- ssh-runner admin@good.example"     | exit 9 and ssh-runner was not started                           |
    | holds only the rule match = "*", entry = "router"         | "ssh-pass --pass router -- ssh-runner admin@evil.example"     | fake-ssh records the answer "canary-7f3a9c"                     |

Scenario Outline SC-156 [unit (design)]: Release-record lookup before the host check (FR-166, FR-167, FR-185, FR-184, BR-32 g, BR-24, E-67)
  Given a unit test with a bound R for which BR-32 a applies, the release-record lookup replaced by <lookup>, and `ssh -G` replaced by a stub that counts its calls
  When the askpass routing decision runs for a password prompt
  Then the decision is <decision> and the `ssh -G` stub count is <g>
  Examples:
    | <lookup>                                   | <decision>                                                  | <g> |
    | record directory does not exist            | host check (release when the destination is bound)          | 1   |
    | no record for R                            | host check                                                  | 1   |
    | record for R exists                        | abort (BR-13) with the reason of E-14                       | 0   |
    | record directory fails BR-10 b             | abort (BR-13) with reason "cannot record attempt"           | 0   |
    | failure: permission denied                 | abort (BR-13) with reason "cannot record attempt"           | 0   |
    | failure: I/O error                         | abort (BR-13) with reason "cannot record attempt"           | 0   |

Scenario SC-157: A terminal answer never appears in a debug line (FR-175, FR-161, BR-35 b)
  Given no SSH_PASS_ORIG_ASKPASS, the pty harness, and the operator runs "ssh-pass -v --pass router admin@h"
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and its stderr redirected to a file, and the harness types "pp-5d2e\n"
  Then askpass stdout = "pp-5d2e\n"
  And the stderr file contains "ssh-pass: debug: action: delegate: terminal" and does not contain "pp-5d2e"

Scenario SC-153: The README states mapping mode and the generic-mode binding (FR-165, BR-37; text changed in 2.1)
  Given README.md of the repository
  When its text is compared with BR-37 (line endings normalised to LF)
  Then README.md contains the text of BR-37 exactly
  And that text names the exit statuses 6, 10 and 11 with which the `--ssh` function stops before `ssh` runs (A-46, A-47, A-50)
  And README.md contains no heading "Generic mode (`--`): trusted commands only"
```

Pass-through and the proxy form (v0.2, revision 2.1)
```
Scenario Outline SC-158: Pass-through starts ssh as plain ssh would be started (FR-188, FR-189, FR-191, FR-192, FR-203, FR-204, BR-40 b, c, d, A-45)
  Given the config file holds only the rule match = "admin@other", entry = "router", the operator environment holds SSH_ASKPASS = the path of orig-askpass, SSH_ASKPASS_REQUIRE = "prefer", SSH_PASS_VERBOSE = "1" and SSH_PASS_BINDING = "stale", and fake-ssh asks "admin@h's password: " once
  When the operator runs "ssh-pass <args>"
  Then the connecting fake-ssh records argv[1..] = <ssh args>, an environment equal to the environment that ssh-pass was started with, the executable path that answered "ssh -V", and the PID of the started ssh-pass process
  And fake-ssh records the answer "orig-answer", and the fake backend operation count = 0
  And the run's stdout and stderr are empty: ssh-pass writes nothing before the exec (FR-192), and fake-ssh writes nothing to them
  Examples:
    | <args>                                         | <ssh args>                                       |
    | "admin@h"                                      | ["admin@h"]                                      |
    | "-p 2222 admin@h uptime"                       | ["-p", "2222", "admin@h", "uptime"]              |
    | "--ssh -o NumberOfPasswordPrompts=3 admin@h"   | ["-o", "NumberOfPasswordPrompts=3", "admin@h"]   |

Scenario SC-159: Pass-through does not touch a locked backend (FR-190, FR-202, BR-40 d)
  Given the fake backend is configured to report locked with the unlock cancelled, the config file holds only the rule match = "admin@other", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "ssh-pass admin@h"
  Then a connecting fake-ssh is started with argv[1..] = ["admin@h"]
  And the fake backend operation count = 0, unlock included

Scenario Outline SC-160: The proxy form passes every argument to ssh (FR-186, FR-187, BR-26 f, A-48)
  Given the config file holds only the rule match = "admin@other", entry = "router", the fake backend holds "router", fake-ssh is configured with no prompts, and SSH_PASS_ENTRY is unset
  When the operator runs "ssh-pass --ssh <ssh args>"
  Then fake-ssh records a -G invocation with argv[1..] = ["-G"] followed by the words of <ssh args>
  And the connecting fake-ssh records argv[1..] = <argv> and SSH_PASS_ENTRY <entry>
  And the fake backend delete and write counts = 0, the fake backend still holds "router", and the wrapper's stderr contains no line starting with "ssh-pass: "
  Examples:
    | <ssh args>         | <argv>                                                  | <entry>         |
    | "-v admin@h"       | ["-v", "admin@h"]                                       | unset           |
    | "-v -v admin@h"    | ["-v", "-v", "admin@h"]                                 | unset           |
    | "--dry-run admin@h"| ["--dry-run", "admin@h"]                                | unset           |
    | "ls"               | ["ls"]                                                  | unset           |
    | "rm router"        | ["rm", "router"]                                        | unset           |
    | "explain admin@h"  | ["explain", "admin@h"]                                  | unset           |
    | "-v admin@other"   | ["-o", "NumberOfPasswordPrompts=1", "-v", "admin@other"] | = "router"     |
  (Without --ssh, the first six rows are ssh-pass options or commands, A-48.)

Scenario Outline SC-161: The proxy form never selects askpass mode (FR-01, FR-186, BR-12, A-48)
  Given SSH_PASS_ENTRY = "router", SSH_PASS_ORIG_ASKPASS points to orig-askpass, the config file holds only the rule match = "admin@other", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "ssh-pass <args>"
  Then orig-askpass is not started, the connecting fake-ssh records argv[1..] = <ssh args>, and fake-ssh records <g> -G invocations
  Examples:
    | <args>          | <ssh args>   | <g> |
    | "--ssh"         | []           | 0   |
    | "--ssh myhost"  | ["myhost"]   | 1   |
  (Compare SC-112: "ssh-pass myhost" under SSH_PASS_ENTRY runs askpass mode.)

Scenario Outline SC-162: Invocations without a destination pass through (FR-188, FR-193, BR-27 e, BR-40 a, E-68, E-69, C-21)
  Given the config file holds the rule match = "*", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "ssh-pass --ssh <ssh args>"
  Then the fake-ssh that replaced ssh-pass (same PID) records argv[1..] = <argv> and no SSH_PASS_ENTRY
  And fake-ssh records <g> -G invocations, and the fake backend operation count = 0
  Examples:
    | <ssh args>   | <argv>               | <g> | (reason)                                          |
    | (none)       | []                   | 0   | no ssh arguments (FR-193)                         |
    | "-V"         | ["-V"]               | 1   | -G -V exits 0 without user and hostname lines     |
    | "-Q cipher"  | ["-Q", "cipher"]     | 1   | -G -Q exits 0 without user and hostname lines     |

Scenario Outline SC-163: Pre-flight failures never pass through (FR-195, FR-205, BR-40 e, E-09, E-71)
  Given <setup>
  When the operator runs "ssh-pass <options> --ssh <ssh args>"
  Then exit status = <code>, stderr contains <text>, no connecting fake-ssh was started, and stdout has no line starting with "command:"
  Examples:
    | <options>   | <setup>                                                                                       | <ssh args> | <code> | <text>                                                      |
    | (none)      | the config file holds a TOML syntax error                                                     | (none)     | 10     | "ssh-pass: <P>"                                             |
    | (none)      | the config file holds a TOML syntax error                                                     | "admin@h"  | 10     | "ssh-pass: <P>"                                             |
    | --dry-run   | the config file holds a TOML syntax error                                                     | "admin@h"  | 10     | "ssh-pass: <P>"                                             |
    | (none)      | the rule match = "*", entry = "router"; fake-ssh with -G exits 255 with stderr "usage: ssh"   | "-G"       | 11     | "cannot resolve the destination with ssh -G: usage: ssh"    |
    | --dry-run   | the rule match = "*", entry = "router"; fake-ssh with -G exits 255 with stderr "usage: ssh"   | "-G"       | 11     | "cannot resolve the destination with ssh -G: usage: ssh"    |
    | (none)      | the rule match = "*", entry = "router"; fake-ssh with -G sleeps 30 s                          | "admin@h"  | 11     | "timed out"                                                 |
    | (none)      | no config file; fake-ssh -V reports "OpenSSH_8.3p1"                                           | "admin@h"  | 6      | "8.4"                                                       |
    | (none)      | no config file; no "ssh" on PATH                                                              | "admin@h"  | 6      | "ssh"                                                       |
    | (none)      | the rule match = "admin@h", entry = "nosuch"                                                  | "admin@h"  | 3      | "nosuch"                                                    |
    | --dry-run   | the rule match = "admin@h", entry = "nosuch"                                                  | "admin@h"  | 3      | "nosuch"                                                    |
    | (none)      | the config file holds only default = "nosuch" (no rule)                                       | "admin@h"  | 3      | "nosuch"                                                    |
    | --dry-run   | the config file holds only default = "nosuch" (no rule)                                       | "admin@h"  | 3      | "nosuch"                                                    |

Scenario Outline SC-164: -v in pass-through (FR-158, FR-191, FR-192, BR-35 a, A-50)
  Given <config>, fake-ssh is configured with no prompts, SSH_PASS_VERBOSE is unset in the operator environment, and <S> is the path of the fake-ssh executable on PATH
  When the operator runs "ssh-pass -v admin@h"
  Then the lines of the wrapper's stderr that start with "ssh-pass: debug: " start, in this order and with no other such line, with <lines>
  And the connecting fake-ssh's environment has no SSH_PASS_VERBOSE and no SSH_ASKPASS
  Examples:
    | <config>                                                                    | <lines>                                                                                                                                                                                                 |
    | the config file holds only the rule match = "admin@other", entry = "router" | "ssh-pass: debug: ssh: ", "ssh-pass: debug: config: <P>: 1 rules, no default", "ssh-pass: debug: destination: admin@h", "ssh-pass: debug: rule: none (pass-through)", "ssh-pass: debug: entry: none", "ssh-pass: debug: exec: <S> admin@h" |
    | there is no config file                                                     | "ssh-pass: debug: ssh: ", "ssh-pass: debug: config: <P>: not found", "ssh-pass: debug: rule: none (pass-through)", "ssh-pass: debug: entry: none", "ssh-pass: debug: exec: <S> admin@h" |

Scenario Outline SC-165: explain and --dry-run report pass-through (FR-151, FR-152, FR-156, FR-157, BR-36, BR-40, E-52, E-68, E-69)
  Given the config file <P> holds at line 1 the rule match = "admin@x", entry = "router", and no default, and <S> is the path of the fake-ssh executable on PATH
  When the operator runs "ssh-pass <args>"
  Then exit status = 0 and stdout = <report>
  And no connecting fake-ssh was started, and the fake backend operation count = 0
  Examples:
    | <args>                              | <report>                                                                                        |
    | "explain admin@h"                   | "destination: admin@h\nrule: none (pass-through)\nentry: none\n"                                |
    | "--dry-run admin@h"                 | "destination: admin@h\nrule: none (pass-through)\nentry: none\ncommand: <S> admin@h\n"          |
    | "--dry-run --ssh -p 2222 admin@h"   | "destination: admin@h\nrule: none (pass-through)\nentry: none\ncommand: <S> -p 2222 admin@h\n"  |
    | "--dry-run --ssh"                   | "rule: none (pass-through)\nentry: none\ncommand: <S>\n"                                         |
    | "explain -V"                        | "rule: none (pass-through)\nentry: none\n"                                                      |

Scenario SC-166: Without rules and default, mapping mode skips ssh -G and explain does not (FR-194, FR-150, BR-14, BR-40 a)
  Given the config file holds only the line "# no rules", and fake-ssh is configured with no prompts
  When the operator runs "ssh-pass admin@h", and then "ssh-pass explain admin@h"
  Then the first run starts a connecting fake-ssh with argv[1..] = ["admin@h"], and fake-ssh records no -G invocation during the first run
  And the second run exits 0 with stdout = "destination: admin@h\nrule: none (pass-through)\nentry: none\n", and fake-ssh records exactly one -G invocation during the second run

Scenario Outline SC-167: Pass-through under a generic-mode wrapper is decided by that wrapper's binding (FR-191, FR-203, FR-204, BR-40 c, A-45, E-70)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass, the config file holds only the rule match = "admin@good", entry = "router", T/empty is an empty directory, and <X> is the path of the ssh-pass executable under test
  When the operator runs "ssh-pass --pass router -- ssh-runner --exe <X> --set XDG_CONFIG_HOME=T/empty --ssh <dest>" (ssh-runner starts <X> with the arguments "--ssh <dest>"), and the fake-ssh that the inner ssh-pass replaced itself with asks "admin@good's password: "
  Then that fake-ssh records SSH_PASS_ENTRY = "router" and SSH_ASKPASS_REQUIRE = "force" (the outer wrapper's values, unchanged) and the answer <answer>
  And the askpass stderr <stderr>, and fake-ssh records exactly one -G invocation (the host check; the inner ssh-pass finds no config file and runs none)
  Examples:
    | <dest>      | <answer>        | <stderr>                                                                           |
    | admin@good  | "canary-7f3a9c" | is empty                                                                           |
    | admin@evil  | "orig-answer"   | contains "ssh-pass: entry 'router' is not bound to admin@evil; prompt delegated"   |
```

CIDR rules (v0.2, revision 2.1)
```
Scenario Outline SC-168 [unit]: CIDR matching (FR-199, FR-200, FR-206, FR-207, BR-30 d, BR-39 c, d)
  When the CIDR rule <pattern> is matched against user <user> and hostname <hostname>
  Then the result is <result>
  Examples:
    | <pattern>             | <user>  | <hostname>                   | <result> |
    | "root@10.0.5.0/24"    | "root"  | "10.0.5.7"                   | match    |
    | "root@10.0.5.0/24"    | "admin" | "10.0.5.7"                   | no match |
    | "root@10.0.5.0/24"    | "Root"  | "10.0.5.7"                   | no match |
    | "root@10.0.5.0/24"    | "root"  | "10.0.6.1"                   | no match |
    | "root@10.0.5.0/24"    | "root"  | "10.0.5.7.attacker.example"  | no match |
    | "*@10.0.5.0/24"       | "x"     | "10.0.5.255"                 | match    |
    | "10.0.5.0/24"         | "x"     | "10.0.5.0"                   | match    |
    | "10.0.5.7/32"         | "x"     | "10.0.5.7"                   | match    |
    | "10.0.5.7/32"         | "x"     | "10.0.5.8"                   | no match |
    | "0.0.0.0/0"           | "x"     | "192.0.2.1"                  | match    |
    | "0.0.0.0/0"           | "x"     | "db.example"                 | no match |
    | "2001:DB8::/32"       | "x"     | "2001:db8::7"                | match    |
    | "2001:db8::/32"       | "x"     | "2001:DB8:0:0:0:0:0:7"       | match    |
    | "10.0.5.0/24"         | "x"     | "::ffff:10.0.5.7"            | no match |
    | "::ffff:10.0.5.0/120" | "x"     | "::ffff:10.0.5.7"            | match    |
    | "::/0"                | "x"     | "2001:db8::1"                | match    |
    | "::/0"                | "x"     | "10.0.5.7"                   | no match |
    | "2001:db8::/33"       | "x"     | "2001:db8:7fff::1"           | match    |
    | "2001:db8::/33"       | "x"     | "2001:db8:8000::1"           | no match |
    | "fe80::/10"           | "x"     | "fe80::1"                    | match    |
    | "fe80::/10"           | "x"     | "fe80::1%en0"                | no match |
    | "10.0.5.0/24"         | "x"     | "010.0.5.7"                  | no match |
    | "10.0.5.0/24"         | "x"     | "[10.0.5.7]"                 | no match |

Scenario Outline SC-169: Invalid CIDR rules are config errors (FR-197, FR-198, FR-137, FR-138, BR-28 f, g, BR-39 a, b, E-57)
  Given the config file holds "[[host]]" at line 1, match = <value> at line 2 and entry = "router" at line 3
  When the operator runs "ssh-pass admin@h"
  Then exit status = 10, stderr contains the line "ssh-pass: <P>:2: <reason>", and stderr does not contain <value>
  And fake-ssh records no -G invocation, no connecting fake-ssh was started, and the fake backend operation count = 0
  Examples:
    | <value>              | <reason>                                             |
    | "10.0.5.7/24"        | 'match' has host bits set beyond the prefix length   |
    | "2001:db8::1/64"     | 'match' has host bits set beyond the prefix length   |
    | "root@10.0.5.0/33"   | 'match' has an invalid prefix length                 |
    | "10.0.5.0/"          | 'match' has an invalid prefix length                 |
    | "10.0.5.0/024"       | 'match' has an invalid prefix length                 |
    | "10.0.5.0/24/8"      | 'match' has an invalid prefix length                 |
    | "2001:db8::/129"     | 'match' has an invalid prefix length                 |
    | "10.0.5.*/24"        | 'match' is not a valid address range                 |
    | "010.0.5.0/24"       | 'match' is not a valid address range                 |
    | "[2001:db8::]/32"    | 'match' is not a valid address range                 |
    | "fe80::%en0/64"      | 'match' is not a valid address range                 |
    | "db/1"               | 'match' is not a valid address range                 |
    | "12345::/16"         | 'match' is not a valid address range                 |
    | "::1::/64"           | 'match' is not a valid address range                 |
    | "1:2:3:4:5:6:7:8:9/64" | 'match' is not a valid address range               |
    | "10.0.5.0/+24"       | 'match' has an invalid prefix length                 |
    | "10.0.5.0/-1"        | 'match' has an invalid prefix length                 |

Scenario Outline SC-170: A CIDR rule selects its entry for numeric addresses only (FR-196, FR-199, FR-200, FR-206, FR-207, BR-29, BR-39, A-53)
  Given the fake backend holds "router" and "lan", fake-ssh is configured with no prompts, and the config file is
    [[host]]
    match = "root@10.0.5.0/24"
    entry = "router"
    [[host]]
    match = "2001:db8:5::/48"
    entry = "lan"
  And fake-ssh's -G table maps the destination argument "t" to user <user> and hostname <hostname>
  When the operator runs "ssh-pass t"
  Then the connecting fake-ssh records <outcome>
  Examples:
    | <user> | <hostname>                   | <outcome>                                   | (reason)                           |
    | "root" | "10.0.5.7"                   | SSH_PASS_ENTRY = "router"                   |                                    |
    | "root" | "10.0.5.255"                 | SSH_PASS_ENTRY = "router"                   | last address of the range          |
    | "Root" | "10.0.5.7"                   | no SSH_PASS_ENTRY (pass-through)            | user compared case-sensitively     |
    | "root" | "10.0.6.1"                   | no SSH_PASS_ENTRY (pass-through)            | outside the range                  |
    | "root" | "10.0.5.7.attacker.example"  | no SSH_PASS_ENTRY (pass-through)            | a name never matches               |
    | "root" | "::ffff:10.0.5.7"            | no SSH_PASS_ENTRY (pass-through)            | IPv6, not IPv4                     |
    | "bob"  | "2001:db8:5::7"              | SSH_PASS_ENTRY = "lan"                      | any user                           |
    | "bob"  | "2001:db8:6::7"              | no SSH_PASS_ENTRY (pass-through)            | outside the range                  |
    | "bob"  | "fe80::1%en0"                | no SSH_PASS_ENTRY (pass-through)            | zone index                         |

Scenario Outline SC-171: The host check applies the same CIDR rule at the prompt (FR-168, FR-199, FR-200, BR-31, BR-32, BR-34, BR-39, A-54, E-59)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass, the config file holds only the rule match = "root@10.0.5.0/24", entry = "router", and fake-ssh's -G resolves "t" to user "root" and hostname "10.0.5.7" on its first invocation and to <second> from its second invocation on
  When the operator runs "ssh-pass t" and fake-ssh asks "root@10.0.5.7's password: "
  Then fake-ssh records SSH_PASS_BINDING = "2\nrouter\troot@10.0.5.0/24" (format version 2, DN-12), 2 -G invocations, the answer <answer>, and an askpass stderr that <stderr>
  Examples:
    | <second>                             | <answer>        | <stderr>                                                                                         |
    | "root", "10.0.5.9"                   | "canary-7f3a9c" | is empty                                                                                         |
    | "root", "10.0.6.1"                   | "orig-answer"   | contains "ssh-pass: entry 'router' is not bound to root@10.0.6.1; prompt delegated"              |
    | "root", "10.0.5.9.attacker.example"  | "orig-answer"   | contains "ssh-pass: entry 'router' is not bound to root@10.0.5.9.attacker.example; prompt delegated" |

Scenario SC-172: Generic mode binds through a CIDR rule (FR-142, FR-199, BR-31, BR-39, E-59)
  Given SSH_PASS_ORIG_ASKPASS points to orig-askpass, and the config file holds only the rule match = "admin@10.0.5.0/24", entry = "router"
  When the operator runs "ssh-pass --pass router -- ssh-runner admin@10.0.5.7 --next admin@10.0.6.1", and each fake-ssh asks "admin@10.0.5.7's password: "
  Then the fake-ssh for admin@10.0.5.7 records the answer "canary-7f3a9c"
  And the fake-ssh for admin@10.0.6.1 records the answer "orig-answer", the askpass stderr contains "ssh-pass: entry 'router' is not bound to admin@10.0.6.1; prompt delegated", and the fake backend read count = 1

Scenario Outline SC-173: A CIDR rule gets no wildcard warning (FR-171, FR-172, BR-36, A-53)
  Given the config file <P> holds at line 1 the rule match = "*@10.0.5.0/24", entry = "router", and fake-ssh's -G table maps "t" to user "admin" and hostname "10.0.5.7"
  When the operator runs "<command>"
  Then <stream> has the line <line> and no line containing "warning"
  Examples:
    | <command>                                             | <stream> | <line>                                                    |
    | "ssh-pass explain t"                                  | stdout   | "rule: <P>:1 *@10.0.5.0/24"                               |
    | "ssh-pass --dry-run --pass router -- scp f t:/tmp/"   | stdout   | "binding: <P>:1 *@10.0.5.0/24"                            |
    | "ssh-pass -v t" (no prompt)                           | stderr   | "ssh-pass: debug: rule: <P>:1 *@10.0.5.0/24"              |

Scenario Outline SC-174 [unit]: Binding data carries a CIDR rule unchanged, marked as format version 2 (BR-34, BR-39, DN-12, A-54)
  When <action>
  Then the result is <result>
  Examples:
    | <action>                                                                                                   | <result>                                   |
    | the wrapper encodes the rule (match "root@10.0.5.0/24", entry "router")                                    | "2\nrouter\troot@10.0.5.0/24"              |
    | the wrapper encodes the rules ("root@10.0.5.0/24", "router") and ("*", "other")                            | "2\nrouter\troot@10.0.5.0/24\nother\t*"    |
    | the wrapper encodes the rule (match "root@*.lab", entry "router")                                          | "1\nrouter\troot@*.lab"                    |
    | askpass mode parses "2\nrouter\troot@10.0.5.0/24" and looks up root@10.0.5.7                               | rule 1 names "router"                      |
    | askpass mode parses "2\nrouter\troot@10.0.5.0/24" and looks up root@10.0.5.7.attacker.example              | no rule matches                            |
    | askpass mode parses "2\nrouter\troot@10.0.5.7/24" and looks up root@10.0.5.7                               | invalid binding data                       |
    | askpass mode parses "2\nrouter\t10.0.5.0/33" and looks up root@10.0.5.7                                    | invalid binding data                       |
    | askpass mode parses "1\nrouter\troot@10.0.5.0/24" and looks up root@10.0.5.7                               | invalid binding data (CIDR rule in version 1) |
    | askpass mode parses "3\nrouter\troot@10.0.5.0/24" and looks up root@10.0.5.7                               | invalid binding data                       |
```

End-to-end with real OpenSSH (v0.2; NFR-11, NFR-14)
```
Scenario SC-142: Generic mode with real OpenSSH: a bound destination (BR-32, BR-33, C-17, C-19, C-20)
  Given the client config file holds only the rule match = "admin@localhost", entry = "router"
  When the operator runs "ssh-pass --pass router -- scp -P 2201 /etc/hostname admin@localhost:/tmp/x"
  Then exit status = 0, the sshd-pw log has exactly one "Accepted password for admin" and the fake backend read count = 1

Scenario Outline SC-143: Destination as resolved by the real ssh -G (C-17, BR-27, A-34)
  Given the E2E client with the OpenSSH client configuration <ssh config> and an ssh-pass config file with the rule match = "*", entry = "router"
  When the operator runs "ssh-pass explain <args>"
  Then stdout starts with "destination: <destination>\n"
  Examples:
    | <args>                                                                    | <ssh config>                                                                 | <destination>           |
    | "-p 2201 ADMIN@LocalHost"                                                 | none                                                                         | ADMIN@localhost         |
    | "myalias"                                                                 | "Host myalias" with "Hostname 127.0.0.1", "User admin", "HostKeyAlias other" | admin@127.0.0.1         |
    | "-o CanonicalizeHostname=yes -o CanonicalDomains=e2e.test admin@target"   | none                                                                         | admin@target.e2e.test   |
    | "-l alice@corp localhost"                                                 | none                                                                         | alice@corp@localhost    |

Scenario SC-154: Generic mode with real OpenSSH: an unbound destination is delegated (BR-32, C-19, C-20, E-59)
  Given the client config file holds only the rule match = "admin@localhost", entry = "router", and SSH_ASKPASS points to an askpass that prints "jump-pw-1"
  When the operator runs "ssh-pass --pass router -- ssh -p 2203 jumpuser@localhost true"
  Then exit status = 0, stderr contains "not bound to jumpuser@localhost", the sshd-jump log has exactly one "Accepted password for jumpuser", and the fake backend read count = 0

Scenario SC-155: Mapping mode with real OpenSSH checks the host at the prompt (FR-168, BR-32, A-42, C-19, C-20)
  Given the client config file of the E2E environment (rule "*" for "router")
  When the operator runs "ssh-pass -p 2201 admin@localhost echo ok"
  Then stdout = "ok\n", exit status = 0, the sshd-pw log has exactly one "Accepted password for admin", and the fake backend read count = 1

Scenario Outline SC-175: Address ranges and the no-destination outcome with the real ssh -G (C-17, C-21, BR-27 e, BR-39, A-52)
  Given the E2E client with an ssh-pass config file <P> that holds the rules match = "admin@127.0.0.0/8" (line 1), match = "admin@::1/128" (line 4), match = "admin@10.0.0.0/8" (line 7) and match = "admin@fe80::/10" (line 10), each with entry = "router", and <lo> is the name of the client's loopback interface (`lo` on Linux, `lo0` on macOS)
  When the operator runs "ssh-pass explain <args>"
  Then exit status = 0 and stdout starts with <start>
  Examples:
    | <args>                    | <start> (printed hostname per C-21)                                       | (note)                                     |
    | "admin@127.0.0.1"         | "destination: admin@127.0.0.1\nrule: <P>:1 admin@127.0.0.0/8\n"           |                                            |
    | "admin@0:0:0:0:0:0:0:1"   | "destination: admin@::1\nrule: <P>:4 admin@::1/128\n"                     | normalised IPv6                            |
    | "admin@localhost"         | "destination: admin@localhost\nrule: none (pass-through)\n"               | a name never matches                       |
    | "admin@10.5"              | "destination: admin@10.0.0.5\nrule: <P>:7 admin@10.0.0.0/8\n"             | normalised IPv4                            |
    | "admin@0x0a.0.5.7"        | "destination: admin@10.0.5.7\nrule: <P>:7 admin@10.0.0.0/8\n"             | hexadecimal part                           |
    | "admin@010.0.5.7"         | macOS: "destination: admin@10.0.5.7\nrule: <P>:7 admin@10.0.0.0/8\n"; Linux: "destination: admin@8.0.5.7\nrule: none (pass-through)\n" | glibc reads a leading 0 as octal (expected, C-21) |
    | "admin@fe80::1%<lo>"      | "destination: admin@fe80::1%<lo>\nrule: none (pass-through)\n"            | zone index: a name (BR-39 c)               |
    | "admin@::ffff:10.0.5.7"   | "destination: admin@::ffff:10.0.5.7\nrule: none (pass-through)\n"         | IPv6 only, no IPv6 rule covers it          |
    | "admin@10.0.5.7."         | "destination: admin@10.0.5.7.\nrule: none (pass-through)\n"               | trailing dot: a name                       |
    | "admin@[::1]"             | "destination: admin@[::1]\nrule: none (pass-through)\n"                   | brackets: a name                           |
    | "-V"                      | "rule: none (pass-through)\n"                                             | no destination (BR-27 e)                   |
    | "-Q cipher"               | "rule: none (pass-through)\n"                                             | no destination (BR-27 e)                   |
  (The matched rule decides on the hostname that ssh -G prints, which is the address ssh connects to; a platform difference changes C-21 and this table, not BR-39.)

Scenario SC-176: Pass-through with real OpenSSH (FR-188, FR-189, FR-191, FR-192, BR-40)
  Given the client config file holds only the rule match = "admin@localhost", entry = "router", and the operator environment sets SSH_ASKPASS to an askpass that prints "jump-pw-1" and SSH_ASKPASS_REQUIRE = "force"
  When the operator runs "ssh-pass --ssh -p 2203 jumpuser@localhost true"
  Then exit status = 0, stderr contains no line starting with "ssh-pass: ", the sshd-jump log has exactly one "Accepted password for jumpuser", and the fake backend operation count = 0
```

### Non-Functional Requirements
- NFR-01 [Should]: Wrapper pre-exec overhead (process start to exec of the target, backend unlocked, no operator prompt) p95 <= 150 ms over 50 consecutive runs on the macOS development machine with the native Keychain backend.
- NFR-02 [Should]: Askpass release latency without a host check (plain wrapper mode with `--pass`, or the default entry in mapping mode; process start to exit 0 after the release, backend unlocked, no access prompt) p95 <= 150 ms over 50 consecutive runs on the macOS development machine with the native Keychain backend.
- NFR-03 [Must]: The canary check of SC-66 finds 0 occurrences outside releases.
- NFR-04 [Must]: The fake-backend test suite passes on macOS and on Linux CI runners with network access disabled, with no native keychain or Secret Service configured and no SSH server running. The suite is every test not marked native (NFR-13), E2E (NFR-11, NFR-14) or Linux-only.
- NFR-05 [Must]: A release build (`cargo build --release` with default features) contains no fake backend. The fake backend exists only with the cargo feature `test-backend`. A release binary started with `SSH_PASS_TEST_BACKEND` set uses the native backend.
- NFR-06 [Must]: All secret-store operations go through one backend interface with exactly one native implementation per platform and one fake implementation for tests.
- NFR-07 [Must]: Prompt classification (BR-03) is tested on every pull request against committed prompt fixtures (SC-27). The fixtures are recorded by SC-85 in the nightly and pre-release job (NFR-14), from OpenSSH 8.4p1 and from the distribution's client, for password and keyboard-interactive authentication. They are committed as text files whose names include the client version. Until the first nightly run's fixtures are committed, only the spec-examples fixture is tested (A-19).
- NFR-08 [Must]: Target platforms: macOS 14 or later on arm64 and x86_64; Linux on x86_64 and aarch64 with glibc 2.31 or later and a Secret Service provider.
- NFR-09 [Must]: The crate builds with stable Rust, edition 2024, minimum supported Rust version 1.85, and produces one executable named `ssh-pass`.
- NFR-10 [Must]: ssh-pass opens no IP network sockets (D-Bus Unix-domain sockets on Linux are permitted; other bus transports are refused by FR-74 and FR-116).
- NFR-11 [Must]: On every pull request, Linux CI runs SC-78 to SC-83, SC-142, SC-143, SC-154, SC-155, SC-175 and SC-176 in the E2E environment with the distribution's OpenSSH client.
- NFR-12 [Should]: Before each release, the E2E scenarios SC-78 to SC-83, SC-142, SC-143, SC-154, SC-155, SC-175 and SC-176 run on the macOS development machine, with the local OpenSSH 10.6p1 client against the E2E server container.
- NFR-13 [Must]: Native-backend tests run in CI on every pull request: SC-64 and SC-86 on a macOS runner with a temporary default keychain; SC-65, SC-87 and SC-99 on a Linux runner under `dbus-run-session` with `gnome-keyring-daemon --unlock --components=secrets`.
- NFR-14 [Must]: Nightly and before each release, Linux CI builds OpenSSH 8.4p1 from source and runs SC-78 to SC-85, SC-142, SC-143, SC-154, SC-155, SC-175 and SC-176 with it, and runs SC-85 with the distribution's client.
- NFR-15 [Must]: On every pull request, Linux CI on x86_64 and aarch64 runs the NFR-04 suite together with every Linux-only test (including SC-68, SC-75, SC-91, SC-92, SC-97, SC-98, SC-101 and the Linux row of SC-46), as a non-root user with network access disabled.
- NFR-16 [Should] (the host check at the prompt is measured by NFR-17): Mapping-mode pre-exec overhead (process start to exec of `ssh`, including `ssh -V`, the config file and `ssh -G`; backend unlocked, no operator prompt) p95 <= 200 ms over 50 consecutive runs on the macOS development machine with the native Keychain backend, a config file of 100 rules of which only the last matches, and an OpenSSH client configuration without `Match exec` and without hostname canonicalisation.
- NFR-17 [Should]: Askpass release latency with the host check (generic mode, and mapping mode with a matched rule; process start to exit 0 after the release, including the release-record lookup, the argument read and `ssh -G`) p95 <= 200 ms over 50 consecutive runs under the conditions of NFR-16.
- NFR-18 [Should] (including the warning check of FR-171): `explain` run time (process start to exit 0) p95 <= 200 ms over 50 consecutive runs under the conditions of NFR-16, with no unlock dialog.
- NFR-19 [Should] (A-44; budget of NFR-16): Pass-through pre-exec overhead (process start to exec of `ssh`, including `ssh -V`, the config file and `ssh -G`; no backend access) p95 <= 200 ms over 50 consecutive runs on the macOS development machine, with a config file of 100 rules of which none matches the destination and no `default`, and an OpenSSH client configuration without `Match exec` and without hostname canonicalisation.

### Verification
| Requirement | Method |
|---|---|
| FR-01 to FR-05, BR-12 | test (fake): SC-01 to SC-06, SC-103, SC-112, SC-161 (`--ssh` reserved) |
| FR-06 to FR-18, FR-56, FR-57, FR-67, FR-103, FR-104, BR-11 | test (fake): SC-07 to SC-26, SC-88; pass-through exceptions of FR-08, FR-11 to FR-17, FR-56, FR-67 and BR-11: SC-114, SC-158, SC-159 |
| FR-19 | test (unit, table-driven): SC-27 with NFR-07 fixtures |
| FR-20 | test (fake): SC-46 to SC-48, SC-74, SC-75; test (E2E): SC-82 |
| FR-21 to FR-24, FR-30, FR-58, FR-66, FR-105 to FR-107 | test (fake): SC-28 to SC-36, SC-49, SC-69, SC-72 (FR-105), SC-76, SC-90; test (E2E): SC-78 to SC-81, SC-83 |
| FR-25 to FR-29, FR-183, FR-51, FR-53, FR-68, FR-101, FR-102, FR-109, BR-21 | test (fake + pty harness): SC-01, SC-37 to SC-45, SC-93, SC-94; test (unit): display form of BR-21 a to f, including a kept LF |
| FR-73, FR-78, FR-82, FR-83 | test (pty harness, Linux): SC-91; test (unit, both platforms): line reader accepts 1023 bytes, refuses 1024 bytes, and discards the rest of a refused line but not the following line |
| FR-31 to FR-38, FR-42, FR-63, FR-64, FR-110 to FR-112, FR-177, FR-178 | test (fake + pty harness): SC-50 to SC-63; test (native CI): SC-64, SC-65 |
| FR-113 to FR-115 (E-49) | test (fake): SC-109; test (unit): argument parsing of `add`, `set`, `rm` without an entry name |
| FR-79, FR-84, FR-85 | test (native CI, Linux; mechanism DN-09): SC-99. macOS: inspection that `add` creates the item with `SecItemAdd`, which reports `errSecDuplicateItem` (-25299, Security/SecBase.h: "The specified item already exists in the keychain") for an existing item, and test (unit): -25299 maps to "entry exists" (exit 7). Concurrent `add` on macOS is not tested (A-20) |
| FR-39, FR-40 | test (native CI): SC-64, SC-65 |
| FR-41 | test (native CI): SC-86; demonstration: unlock dialog completes on the macOS development machine |
| FR-65 | test (native CI): SC-87; demonstration: unlock prompt completes on a Linux desktop session |
| FR-74, FR-116, BR-23 | test (unit, Linux): SC-92 + inspection (FR-116: the address check precedes every bus connection) |
| FR-43 to FR-46, FR-117 | test (fake): SC-66 + inspection of every output and process-spawn path |
| FR-47, FR-179, FR-70 | test (unit (design)): SC-67 + inspection; the security inspection records the A-18 window (askpass mode) as accepted residual risk. SC-89 does not observe the zeroing; SC-67 covers it |
| FR-48, FR-180 | test (Linux): SC-68 (askpass and `set` rows) + inspection (macOS; mechanism DN-07) |
| FR-75, FR-181 | test (Linux, non-root): SC-97 (askpass and `set` rows); test (unit, Linux): the process reports itself non-dumpable after the setup (mechanism DN-07) |
| FR-86, FR-87, FR-97, FR-108 (E-42, E-44) | test (unit (design)): SC-100; inspection: in askpass mode the hardening runs before the backend read, the release-record creation, the start of the original askpass and the opening of `/dev/tty` (FR-97) |
| FR-92, FR-182, FR-100, FR-118 (E-43) | test (unit (design)): SC-106 (FR-92: hardening row; FR-182: handler row); inspection: on either failure `add`/`set` returns before the first prompt and the first input read (FR-118) and before the backend write (FR-100) |
| FR-88, FR-95, FR-96 (E-45) | test (unit (design)): SC-104 (FR-88 path); inspection (FR-86 path: the abort is chosen before the release starts) |
| FR-89, FR-98, FR-108 (E-46) | test (unit (design)): SC-105 |
| FR-93 (E-48) | test (fake): SC-107 |
| FR-94 | test (fake): SC-108; inspection: R is signalled only while it is the parent process, through the pidfd of DN-05 where one exists |
| FR-76 | test (Linux): SC-101; inspection: every signal-registered secret buffer is submitted for locking (DN-08) |
| FR-77 | test (Linux): SC-98 |
| FR-71, FR-72, FR-80, FR-81 | test (pty harness): SC-89 (`add`/`set`, all four handled signals), SC-102 (terminal delegation: FR-71, FR-80); test (fake): SC-108 (release state, SIGTERM: FR-72, FR-80, FR-81); test (unit): exit status 128 + signal number and BR-20 c line per handled signal. The other three signals in the release state: inspection |
| FR-90, FR-91, FR-99, FR-119 | test (pty harness): SC-102 (FR-119: SIGHUP, SIGQUIT, SIGTERM rows), SC-43 (SIGINT row); FR-91: test (unit (design)): SC-67 + inspection that the terminal answer is held in the signal-registered buffer type |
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
| FR-120 to FR-124, FR-186, FR-187, BR-26, BR-38 | test (fake): SC-04, SC-109, SC-110, SC-111, SC-112, SC-114, SC-160 to SC-162; test (unit): table of the argument forms of BR-26, including the proxy form f |
| FR-125, FR-126, FR-128, FR-129, BR-14 (mapping, generic and explain columns), BR-27, BR-29 | test (fake): SC-110, SC-113, SC-114, SC-116 (config before `ssh -G`), SC-121, SC-125, SC-162 (BR-27 e), SC-163 (FR-128), SC-166 (step 4 skipped); test (E2E): SC-143, SC-175 (BR-27 e) |
| FR-130, FR-131 | test (fake): SC-122, SC-137 |
| FR-132, FR-133 | test (fake): SC-118, SC-119, SC-139 |
| FR-134 to FR-138, BR-25, BR-28 | test (fake): SC-114 to SC-116, SC-118, SC-120, SC-138, SC-169 (CIDR rows of BR-28 g); test (unit (design)): SC-117 |
| FR-139, FR-140 | test (fake): SC-113, SC-123 |
| FR-141 to FR-143, FR-168, BR-31, BR-34 | test (fake): SC-110, SC-123, SC-132, SC-133, SC-135, SC-138, SC-139, SC-144, SC-152, SC-171 (CIDR rule in the binding data), SC-172; test (E2E): SC-155; test (unit): encoding round trip and rejection of malformed binding data (DN-12), SC-174 (CIDR rules) |
| FR-144 to FR-149, FR-166, FR-167, FR-184, FR-185, E-67, BR-04 g, BR-32, BR-33 | test (fake): SC-134 to SC-139, SC-144 to SC-147; test (unit (design)): SC-140, SC-156 (E-60: the arguments of a live ssh process of the same user are always readable, C-20 and DN-11, so E-60 has no deterministic integration test); test (E2E): SC-142, SC-154, SC-155; inspection: the host check completes before the release-record creation and the backend read (FR-148) |
| BR-30 | test (unit): SC-141, SC-168 (d) |
| FR-188 to FR-195, FR-202 to FR-205, BR-40, E-52, E-68 to E-71 (pass-through, revision 2.1) | test (fake): SC-114, SC-115, SC-116 (row "an empty file"), SC-120 (last row), SC-158 (FR-188, FR-189, FR-191, FR-192, FR-203, FR-204), SC-159 (FR-190, FR-202), SC-161, SC-162 (FR-193, E-68, E-69), SC-163 (FR-195, FR-205, E-71), SC-136 (E-69 in the host check), SC-164, SC-165, SC-166 (FR-194), SC-167 (E-70); test (E2E): SC-176 |
| FR-196 to FR-200, FR-206, FR-207, BR-39 (CIDR rules, revision 2.1) | test (unit): SC-168 (FR-199, FR-200, FR-206, FR-207); test (fake): SC-169 (FR-197, FR-198), SC-170 (FR-196, FR-199, FR-200, FR-206, FR-207), SC-171 (host check), SC-172 (generic mode); test (E2E): SC-175 |
| FR-150 to FR-153, BR-36 | test (fake): SC-124, SC-125, SC-122, SC-165, SC-166 (pass-through report) |
| FR-154 to FR-157 | test (fake): SC-126, SC-127, SC-118, SC-149 (FR-157 with the command lookup), SC-165 (pass-through report) |
| FR-158 to FR-164, FR-174 to FR-176, BR-35 | test (fake): SC-110 (last row), SC-128 to SC-131, SC-157 (FR-175), SC-164 (pass-through lines; FR-159, FR-160 exception), SC-66 (runs with `-v`); test (unit): the debug lines of a release of the 13-byte canary contain neither the canary (FR-163) nor its length (FR-174); inspection: every debug call site writes names and decisions only |
| FR-165, BR-37 | test (documentation check): SC-153; test (fake): SC-135, SC-152, SC-158, SC-160, SC-170 (the behaviour the text states); inspection: the `known_hosts` advice of BR-37 (A-38 e) |
| FR-201, BR-41 | inspection: the README covers points a. to d. of BR-41 |
| E-62 (A-41) | inspection: no signal handler is installed before the release state; accepted residual risk (Q29) |
| FR-169 (E-66) | test (fake): SC-131, SC-150 |
| FR-170 | test (fake): SC-149 |
| FR-171 to FR-173 | test (fake): SC-148, SC-173 (no warning for a CIDR rule) |
| E-65 (exec failure) | test (unit (design)): SC-151 |
| C-17 to C-20 | inspection (source reading for revision 2.0); test (E2E): SC-142, SC-143, SC-154, SC-155 (run-time re-check with both client versions, NFR-11, NFR-14) |
| C-21 | inspection (observation with the macOS 10.6p1 client, 2026-12-12); test (E2E): SC-175 with the distribution client (NFR-11), OpenSSH 8.4p1 (NFR-14) and the macOS 10.6p1 client (NFR-12) |
| NFR-16 to NFR-19 | analysis (benchmark script, 50 runs, p95 reported) |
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
- DN-10 (BR-20): handlers are installed with `sigaction` and each previous action is saved; if the previous action was `SIG_IGN`, it is put back before the setup returns, and no handler stays installed for that signal. The handler blocks all signals while it runs; in BR-22 a it first sends SIGTERM to R, through the pidfd of DN-05 where one exists and otherwise with `kill`, and only while `getppid()` equals R (FR-94). It then zeroes the registered buffers, restores the ECHO flag, writes the BR-20 c line with one `write` and ends the process with `_exit` (SIGINT: 130 in BR-22 a and b, FR-72; 1 in BR-22 c, FR-90). Leaving the protected state reinstalls the saved actions. The abort blocks the four signals with `pthread_sigmask` before BR-13 a; its final `exit` discards any held signal (FR-93).

- DN-11 (BR-33; verified 2026-12-11): Linux: read `/proc/<pid>/cmdline` until end of file and split it at NUL bytes; the last argument ends with a NUL. The file has mode 0444 and no ptrace-access check (`fs/proc/base.c` `get_mm_cmdline`), so the arguments of a non-dumpable process of the same user are readable; the content is empty for a process without memory (zombie). The `hidepid` mount option hides only processes of other users. macOS: `sysctl` `{CTL_KERN, KERN_PROCARGS2, pid}` with a buffer of `KERN_ARGMAX` bytes. Layout: an `int` argc; the executable path with its NUL; NUL padding; argc NUL-terminated argument strings; then environment strings (xnu `bsd/kern/kern_sysctl.c` `sysctl_procargsx`; observed on the development machine: an empty argument is a single NUL, and a process of another user or a missing PID gives `EINVAL`). The parser skips the executable path and the padding up to the first non-NUL byte, which is argv[0] (the argv[0] of ssh is never empty), then takes argc strings; fewer strings than argc is unreadable. On both platforms `getppid()` is compared with R after the read.
- DN-12 (BR-34; format version `2` added in 2.1, A-54): encoding of `SSH_PASS_BINDING`: the format version, `2` when at least one rule of the binding data is a CIDR rule (BR-39) and `1` otherwise, then one record per rule (in mapping mode the rules up to and including the matched rule): LF, the entry name, TAB, the pattern. Entry names contain no TAB or LF (BR-02) and patterns no control character (BR-28 f), so the encoding is unambiguous. A value that does not start with `1` or `2`, a version `1` value with a pattern whose host part contains `/`, a record without TAB, an entry name that violates BR-02 or a pattern that violates BR-28 f cannot be parsed. Every pattern and entry name also occurs in the config file, which is at most 65536 bytes (TOML escapes never decode to more bytes than their source), so the value is at most 65536 + 2 x 1000 + 1 bytes, below the Linux limit of 131072 bytes for one environment string. A CIDR rule is written as its unchanged `match` value; the parser applies BR-39 a and b to it, as BR-28 f does. A version `2` value without a CIDR rule is accepted (the wrapper never writes one).
- DN-13 (BR-27): start the child with stdin opened on `/dev/null` and stdout and stderr on pipes that are read concurrently (poll) until end of file or the 5 s deadline, so that a full pipe cannot block the child; at the deadline send SIGKILL and reap the child. Keep at most 1 MiB + 1 byte of stdout and the first 4 KiB of stderr. In askpass mode the child is started after the classification and BR-04 a to f, before the release state (BR-22 a), while no secret is in memory (FR-148).
- DN-14 (FR-169, FR-164): the Rust standard library runtime connects closed descriptors 0 to 2 to `/dev/null` before `main` on Linux and macOS and ignores SIGPIPE in ssh-pass, so a debug line written to a closed pipe returns EPIPE instead of ending the process; `std::process::Command` restores the default SIGPIPE disposition in the exec'd target. Both are behaviours of the standard library that SC-150 checks at run time; if a toolchain changes them, ssh-pass does both itself.
- DN-15 (BR-28 a to c): open the config path with `O_RDONLY | O_NONBLOCK | O_CLOEXEC` (no `O_NOFOLLOW`, symbolic links are followed), take `fstat` of the returned descriptor for the checks of BR-28 b, and read at most 65537 bytes from the same descriptor. `ENOENT` from the open is BR-28 a. The non-blocking open keeps a FIFO at the path from blocking ssh-pass; `fstat` then reports it as not a regular file.
- DN-16 (BR-39): parse the address before `/` with `std::net::Ipv4Addr` or `std::net::Ipv6Addr` (`FromStr`), which accept neither a zone index nor brackets, and the prefix length only after checking that it consists of 1 to 3 digits without a leading zero (Rust's integer parser alone also accepts a leading `+`); then compare as `u32` or `u128` with the mask of the prefix length. The same parser classifies the `ssh -G` hostname (BR-39 c) and, in askpass mode, decides whether a rule of the binding data is a CIDR rule, which sets the format version of DN-12 on the wrapper side and is rejected in version `1` data on the askpass side. SC-168 and SC-169 pin the leading-zero, zone, bracket and `::ffff:` rows, so a parser that differs from BR-39 fails these tests.

### Out of Scope
- [Won't, v0.2] An option or environment variable that changes the config file location - the fixed location of BR-25 suffices (A-37).
- [Won't, v0.2] OpenSSH-style conditions in rules (`Match`, negation `!`, pattern lists) - an earlier rule gives the exception, first match wins (A-33).
- [Won't, v0.2] Rules on the port, on the alias typed on the command line or on `HostKeyAlias` - the destination is user and hostname only (A-34).
- [Won't, v0.2] A backend per rule - deferred to the v0.3 entry URIs (item 13).
- [Won't, v0.2] Shell completion of hosts from the config file - nice-to-have with item 16.
- [Won't, v0.2] `explain` for a generic-mode command (which hosts a command would reach) - `--dry-run` lists the binding rules instead (A-37).
- [Won't, v0.2] A host check in plain wrapper mode with `--pass`, and for the default entry in mapping mode - the destination is the one the operator gave, and the default entry is unbound by design (A-05, A-31, A-42).
- [Won't, v0.2] Generic mode without `--pass` (entry selection per ssh process) - A-36.
- [Won't, v0.2] A `--host` option for ad-hoc binding - config rules only (A-30).
- [Won't, v0.2] More than one debug level (`-vv`) - A-25.
- [Won't, v0.2] An option, variable or config key that turns pass-through off (exit 9 for an unmapped destination as in 2.0) - pass-through is the default without opt-in, and `explain` shows `rule: none (pass-through)` (A-44).
- [Won't, v0.2] Interpreting OpenSSH's option grammar to find a missing destination without `ssh -G` - `ssh -G` decides (A-46).
- [Won't, v0.2] Dispatch on argv[0] (ssh-pass installed or linked under the name `ssh`) - the shell function with `--ssh` covers this use (A-48).
- [Won't, v0.2] Matching a CIDR rule against the addresses a name resolves to - a CIDR rule matches only the numeric address that `ssh -G` prints (A-52); ssh-pass performs no name lookups (NFR-10).
- [Won't, v0.2] IPv6 zone indexes in CIDR rules, and IPv4-mapped IPv6 addresses matching IPv4 ranges - A-52.
- [Won't, v0.2] Exec-adapter backends `pass`/gopass, Bitwarden (`rbw`), 1Password (`op read`), KeePassXC (`keepassxc-cli`) selected by entry URI scheme (item 13) - deferred to v0.3. BR-02 rejects `:` in names to keep this syntax free.
- [Won't, v0.2] Answering OTP prompts (`Verification code:`) from `op` or `pass otp` (item 14) - deferred to v0.3; v0.1 delegates them to the operator.
- [Won't, v0.2] Unlock gating with Touch ID / user presence (item 15) - nice-to-have, unscheduled.
- [Won't, v0.2] Shell completions for fish, zsh, bash (item 16) - nice-to-have, unscheduled.
- [Won't, v0.2] Audit log of host, entry, timestamp and result (item 17) - nice-to-have, unscheduled.
- [Won't, v0.2] Homebrew tap and static Linux builds (item 18) - nice-to-have, unscheduled.
- Non-goals (verbatim from FEATURES.md):
  - Iterating over password lists or "try defaults until one works".
  - SSH key or agent management (1Password and KeePassXC already do that).
  - Storing secrets in the config file.
  - Remote `sudo` password injection.
- Windows - excluded by constraint C-02.
- Non-OpenSSH clients (PuTTY/plink, Dropbear `dbclient`, libssh- or paramiko-based tools) - not covered, because they do not honour `SSH_ASKPASS_REQUIRE`.
- Pseudo-terminal or expect-based prompt scraping - excluded by constraint C-03.
- Protection of the host binding against processes running as the same OS user, against name-resolution or network attacks, and against `ProxyCommand`, `ProxyJump` or `Match exec` routing of a bound hostname - outside the v0.2 threat model (A-38, A-02). Host binding itself is in scope (BR-31, BR-32).
- A command that prints a stored secret (`get`, `show`) - not provided, so that ssh-pass is not a general secret-dump tool; the OS keychain tools already offer this.
- Answering key passphrases, FIDO PINs, host-key confirmations and password-change prompts (`New password:`) - always delegated to the operator.
- Checking the version of an `ssh` that a wrapped command selects itself (`rsync -e`, `GIT_SSH_COMMAND`) - only the `ssh` found through `PATH` is checked.
- Protection against malicious code running as the same OS user - outside the v0.1 and v0.2 threat model (decisions A-02, A-38; residual risk documented there).
- Zeroing memory inside OS libraries (Security.framework, libsecret, D-Bus) - out of reach of ssh-pass's own code (FR-47).
- Automated tests of interactive unlock dialogs - verified by demonstration only (FR-41, FR-65).
- Renaming entries, import and export of entries - not needed for v0.1 or v0.2.

### Open Questions
None.

History: Q1-Q9 (v0.1) were answered on 2026-12-11 (all defaults accepted) and are recorded as decisions A-02 to A-10. Q10-Q25 (v0.2) were answered on 2026-12-11 (all proposed defaults accepted) and are recorded as decisions A-22 to A-37. Q31-Q38 (revision 2.1: no-destination invocations, pass-through environment, version check, proxy form, skipping `ssh -G` without rules, host bits, numeric address forms, `/` in `match`) were answered by the owner on 2026-12-12 and are recorded, with the owner's feature decisions of the same day, as A-44 to A-55; C-21 was observed with the 10.6p1 client the same day. Revision 2.1 stays `draft` until Gate A. After the audit of revision 2.0 the owner accepted A-38 to A-41 as Q26 to Q29, decided F-04 as Q30 (host check in mapping mode, A-42) and decided F-01 (wildcard caveat: warn and document, A-38 h). C-07 and C-08 were checked against the OpenSSH 10.6p1 and 8.4p1 sources, and C-17 to C-20 for revision 2.0; the E2E suites (NFR-11, NFR-14) re-check them at run time. The gnome-keyring behaviour without a prompter (SC-87) is accepted with its fallback (A-17). Revision 2.0 passed the requirements audit and was approved by the owner at Gate A on 2026-12-11.
