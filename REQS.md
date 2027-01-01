## Feature: Supply SSH passwords from the OS secret store or 1Password, selected and bound by host (nyckel v0.1 MVP + v0.2 host mapping + v0.3 1Password backend)
status:            ready
priority:          must
version:           3.6
quality-pillars:   5,5,4,4,4,5,5,5
quality-reviewed:  2026-12-13

### Problem Statement

Operators who administer SSH hosts that accept only password authentication (network devices, appliances, hosts where keys cannot be installed) re-type the password for every `ssh`, `scp`, `sftp`, `rsync` or `git` connection, or use `sshpass`, which exposes the password in process arguments, an environment variable or a file. nyckel v0.1 lets an operator run OpenSSH and OpenSSH-based tools with the password taken from the operating system's secret store (macOS Keychain, Linux Secret Service), without the password appearing in process arguments, environment variables, files or logs. Each connection gets at most one password attempt with the stored secret: nyckel releases the secret at most once per ssh process and stops that ssh process if it asks for a password again (FR-23, BR-13). There are four exceptions, in each of which ssh sends one empty response instead of a second attempt: (1) the operating system refuses to stop that ssh process (E-37); (2) a handled signal ends nyckel during a release and that ssh process does not end on the SIGTERM that nyckel sends it (FR-94, A-21); (3) a handled signal ends nyckel during the host check, before the release (E-62, A-41); (4) a prompt that is delegated (for example after a failed host check, A-26) finds neither a usable original askpass nor a terminal (E-22). A wrong stored password therefore cannot cause repeated login attempts or behave like password guessing.

v0.2 addresses two remaining problems. First, the operator has to name the entry on every call. v0.2 lets the operator map host patterns to entries once, in a configuration file that holds no secrets, so that `nyckel root@host` selects the entry for that host, optionally through one opt-in default entry (removed in 3.6), and still with exactly one entry per connection (C-04). The operator can see which entry and which rule would be used without the secret being read (`nyckel explain`, `--dry-run`), and can trace prompt classification and mapping decisions (`-v`) without a secret appearing in any output. Second, in generic (`--`) mode v0.1 hands the secret to every outermost ssh process regardless of its destination (A-05), so a wrapped command that connects to an unintended server sends that server the password. v0.2 ties each release in generic mode, and in mapping mode when a rule selected the entry, to the destination the entry is bound to, checked again at each password prompt, so that generic mode is no longer limited to trusted commands.

Revision 2.1 adds two v0.2 features. First, pass-through: an operator who defines the shell function `function ssh; nyckel --ssh $argv; end` wants every `ssh` command to behave as the plain OpenSSH client, with its own keys, agent and password prompt, and wants nyckel to supply a stored password only where a rule or the `default` entry maps the destination. In 2.0 a destination without a rule and without a default ended in exit 9 (E-52), and nyckel read some first arguments (`-v`, `ls`, `rm`) as its own, so nyckel could not stand in for `ssh`. Pass-through releases no secret (A-38 j). Second, address ranges: embedded Linux devices on DHCP get addresses that are not known in advance, share one user and password, and cannot hold SSH keys. The rule `root@10.0.5.*` that reaches them also matches names such as `10.0.5.1.attacker.example` (A-38 h). A CIDR rule such as `root@10.0.5.0/24` matches only numeric addresses inside the range and never a name (BR-39).

Revision 3.0 (v0.3) addresses a third problem. The owner keeps the passwords of the hosts in 1Password and uses nyckel daily on a MacBook. With v0.2 each such password has to be copied into the Keychain or the Secret Service, so a changed password has to be changed in two stores and the copies drift apart. v0.3 lets the operator name a field of a 1Password item by its reference (`op://<vault>/<item>/<field>` or `op://<vault>/<item>/<section>/<field>`, BR-43) wherever v0.2 accepts an entry name: after `--pass`, as the `entry` of a rule and as `default`. At the password prompt nyckel reads that field through the 1Password command-line tool `op` (`op read`), which asks the operator to authorise the access through the 1Password desktop app, for example with Touch ID. nyckel only reads 1Password: it never creates, changes, deletes or lists 1Password items. Every guarantee of v0.2 holds for a 1Password entry: at most one release per ssh process, the abort on a second password prompt, the host check of generic mode and of mapping mode with a matched rule, and no secret in process arguments, environment variables, files or logs. A failed, timed-out or invalid 1Password read aborts the connection (BR-13), so ssh never sends an empty or partial password instead (BR-46 g).

Source: `FEATURES.md`, section "MVP (v0.1)" items 1-8, section "v0.2: defaults and mapping" items 9-12, and section "v0.3: more backends" item 13 (the 1Password part only); decision A-05 (host binding deferred to v0.2); README section "Generic mode (`--`): trusted commands only"; for revision 3.0 the orchestrator brief `.scratch/v0.3-brief.md` and the `op` research `.scratch/op-research.md` (2026-12-13). The other parts of item 13, item 14, the nice-to-have items and the Non-goals are listed under Out of Scope.

Revision 2.1: approved by owner at Gate A on 2026-12-12 (pass-through, `--ssh` proxy form, CIDR rules; audit 35/40 READY, findings M1-M6 and L1-L7 applied). Revision 2.0: approved by owner at Gate A on 2026-12-11. It evolves spec 1.8 (v0.1 only; audit 2026-12-11: pillars 5,4,3,4,4,4,4,5, READY) into one spec for v0.1 + v0.2. IDs of 1.8 are kept; new IDs continue the numbering; retired IDs are listed under Retired IDs. The v0.2 requirements follow the owner's answers to Q10 to Q30 (decisions A-22 to A-42, 2026-12-11).

Revision 2.1 (approved at Gate A 2026-12-12): owner decision of 2026-12-12 to add pass-through and CIDR rules to v0.2, with the answers to Q31 to Q38 (decisions A-44 to A-55). No ID is renumbered; new IDs continue the numbering (FR-186 to FR-207, BR-39 to BR-41, E-68 to E-71, SC-158 to SC-176, NFR-19, C-21, DN-16); FR-127 is retired.

Revision 3.0 (2026-12-13; approved at Gate A 2026-12-13): v0.3 1Password backend (FEATURES.md item 13, 1Password part only), from the orchestrator brief with its proposed defaults. No ID is renumbered or retired; new IDs continue the numbering: FR-208 to FR-245, BR-42 to BR-48, E-72 to E-81, SC-177 to SC-205, NFR-20 to NFR-25, C-22 to C-27, A-56 to A-78, DN-17 (the audit pass of 2026-12-13 added FR-243 to FR-245, E-81, SC-204, SC-205, NFR-24, NFR-25, A-77 and A-78). Requirements changed in place are marked "(changed in 3.0)". The owner answered Q39 to Q47 on 2026-12-13, accepting every proposed default; the answers are recorded as decisions A-59, A-60, A-62 to A-67 and A-74.

Revision 3.2 (2026-12-28; decided by owner) changes only the minimum supported Rust version, from 1.85 to 1.87 (NFR-09, A-09).

Revision 3.3 (2026-12-28; approved by the owner at Gate A on 2026-12-28) adds `nyckel --eval <fish|bash|zsh> [--no-git]`, which prints shell code that makes `ssh`, `scp`, `sftp`, `rsync` and `git` use nyckel. It also makes mapping mode pass through when a generic-mode command starts it (BR-50). Its requirements (FR-247 to FR-253, BR-49, BR-50, E-82, SC-215 to SC-235, NFR-26) are in `reqs/shell-setup.md`; its open questions Q1 to Q4 are listed there.

Revision 3.4 (2026-12-29) renames the project to nyckel; the contract changes are in `reqs/rename-nyckel.md`. Until revision 3.3 the project was called ssh-pass.

Revision 3.5 (2026-12-29; approved by the owner at Gate A) adds `nyckel fill --pane <pane_id> [--no-enter]`, which types a chosen secret into a tmux pane, and the optional config table `[[entry]]`. Its requirements, business rules (BR-57 to BR-66), error cases (E-93 to E-107) and criteria are in `reqs/fill.md`. It changes FR-42, FR-47, FR-70, FR-121, FR-180, FR-181, BR-09, BR-22, BR-26, BR-28, BR-38 and E-50.

Revision 3.6 (2026-12-31) removes the config key `default`, and adds the opt-in picker for a host without a rule. Its requirements, business rules (BR-67 to BR-80), error cases (E-108 to E-119) and criteria are in `reqs/pick-unmatched.md`. This file states the removal and the exceptions for pick runs (BR-69). The spec file is at version 3.7, which refines FR-304, FR-313, BR-76 and BR-80 and adds SC-375 to SC-377. Requirements changed in place are marked "(changed in 3.6)".

Revision 3.1 (2026-12-13; approved by owner at Gate A 2026-12-13; source: the owner's Gate C input of 2026-12-13 on the Low findings F1 to F3 of the v0.3 security inspection, `docs/security-inspection.md`, section "Findings of the v0.3 inspection"): F1: in the release state the signal handler zeroes the registered secret buffers before it ends the `op read` child, so an `op` that does not die no longer delays the zeroing by up to 2000 ms; `op` is still ended and reaped before R receives SIGTERM (FR-246, FR-234, DN-10, DN-17, E-79, A-79). F2: the display form also makes the Unicode format characters (general category Cf, Unicode 17.0) and the line and paragraph separators U+2028 and U+2029 visible, so bidi controls and zero-width characters in a server prompt, an entry name or `op`'s stderr cannot reorder or hide text (BR-21 f, i, j; DN-18; A-80). F3: the lookup of `op` searches only absolute `PATH` elements, so the working directory never decides which `op` runs (BR-45 a, BR-46 a; A-81). F4 (the wrapper pre-flight and askpass mode resolve `op` separately, so the checked `op` and the started `op` can differ) is accepted by the owner and unchanged (A-81). No ID is renumbered or retired; new IDs continue the numbering: FR-246, SC-206 to SC-214, A-79 to A-81, DN-18. Requirements changed in place are marked "(changed in 3.1)". The owner answered Q48 and Q49 at Gate A on 2026-12-13, accepting both proposed defaults (A-80).

Editorial change of 2026-12-29 (no behaviour changes): the user documentation moved from the README to the pages in `docs/`. FR-165, FR-201, FR-242, FR-253, BR-37, BR-41, BR-48, SC-153 and SC-233 name the pages; the text of BR-37 and the content of the others are unchanged.

Contract changes in 2.0 (v0.1 behaviour that changes; implementers and tests must follow):
1. A first argument (after the nyckel options of BR-26) that is not `--pass`, `--`, a command word or a help or version flag selects mapping mode (FR-121). In v0.1 such an invocation was a usage error (E-01, exit 2). Example: `nyckel foo` now runs `ssh -V`, reads the config file and runs `ssh -G foo`; without a matching rule it exits 9 (E-52; since 2.1 it passes through, contract change 11). SC-04 lost its rows `foo` and `get router`; SC-113 and SC-114 cover these invocations.
2. Generic mode releases a secret only to an ssh process whose destination passes the host check (BR-04 g, BR-32), and the wrapper refuses to start when no config rule names the entry (exit 9, E-58). The v0.1 generic-mode scenarios run with the fixture config file of the Acceptance Criteria (one catch-all rule for their entry).
3. In generic mode and in mapping mode with a matched rule, an invalid `NYCKEL_ENTRY` fails the host check, so the prompt is delegated (E-59) instead of aborted (E-18).
4. The wrapper sets or removes two more environment variables, `NYCKEL_BINDING` (FR-142, FR-143) and `NYCKEL_VERBOSE` (FR-159, FR-160); FR-18 and SC-17 name them.
5. In generic mode and in mapping mode with a matched rule, askpass mode starts a child process (`ssh -G`, BR-27) for a password prompt from a process that satisfies BR-04 a to f.
6. With `-v`, nyckel writes debug lines to stderr also where v0.1 writes nothing to stderr (BR-09: relayed original-askpass status; release).
7. `add`, `set` and `rm` without an entry name (FR-113 to FR-115) and the usage messages (BR-38) are specified as the v0.1 code behaves; no behaviour change.
8. Mapping mode with a matched rule also releases only after the host check at the prompt (A-42, FR-168).
9. Closed standard file descriptors are connected to `/dev/null` at start (FR-169); the Rust standard library runtime is expected to do this already (DN-14).
10. A second password prompt of an ssh process that already has a release record is aborted before the host check (BR-32 g), also when that host check would fail.

Contract changes in 2.1 (2.0 behaviour that changes; implementers and tests must follow):
11. Mapping mode with no matching rule and no default entry, including a missing config file or no location, passes through (BR-40): it replaces itself with `ssh`, passing the ssh arguments and the environment unchanged, instead of exiting 9 (E-52). `explain` and `--dry-run` report `rule: none (pass-through)` and exit 0 instead of 9. FR-127 is retired; exit 9 remains only for E-58. Changed scenarios: SC-114, SC-115, SC-116 (row "an empty file"), SC-120 (last row), SC-125 (row 2).
12. In pass-through the wrapper adds, changes and removes no environment variable (FR-191, FR-203, FR-204), injects no `-o NumberOfPasswordPrompts=1` (FR-189) and does not access the backend (FR-190, FR-202). FR-08, FR-11 to FR-17, FR-56, FR-67, FR-129, FR-159 and FR-160 name pass-through as an exception; BR-11 allows no entry for it.
13. With no rules and no default entry, mapping mode and `--dry-run` do not run `ssh -G` (FR-194), so an `ssh -G` failure no longer exits 11 there. `explain` still runs `ssh -G`.
14. In the pre-flight of mapping mode, `explain` and `--dry-run`, an `ssh -G` child that exits 0 with neither a `user` nor a `hostname` line (`-V`, `-Q`; C-21) no longer fails with `no user or hostname` (exit 11): the invocation passes through (BR-27 e). In the host check (BR-32) the same output still fails.
15. New argument form `--ssh` (proxy form, BR-26 f, FR-186, FR-187). `--ssh` is a reserved word (BR-12) and joins the list of FR-121, so `nyckel --ssh h` is no longer a mapping-mode invocation whose first ssh argument is `--ssh`.
16. A `match` value whose host part contains `/` is a CIDR rule (BR-39). A value that is not a valid range fails the config check (exit 10, E-57); in 2.0 it was a glob that could match only a hostname containing `/`.
17. Report and debug line values (BR-35 a, BR-36): `rule: none` becomes `rule: none (pass-through)`; `entry: none` is also written in pass-through; `destination:` is not written when `ssh -G` was not run or reported no destination; `command:` in pass-through lists the ssh arguments without the injected option.
18. The README text of BR-37 gains a mapping-mode section (pass-through, `--ssh`, address ranges) and, in the generic-mode section, adds one sentence on address ranges and changes the sentence "It binds names, not addresses"; SC-153 checks the new text.
19. Binding data that holds at least one CIDR rule starts with format version `2` instead of `1` (BR-34, DN-12, A-54); binding data without a CIDR rule is unchanged. An askpass of 2.1 rejects version `1` data that holds a pattern whose host part contains `/`.

Contract changes in 3.0 (2.1 behaviour that changes; implementers and tests must follow):
20. An entry name that starts with `op://` is a 1Password reference (BR-42, BR-43) after `--pass`, in `entry` and `default` of the config file and in `NYCKEL_ENTRY`. In 2.1 every such value violated BR-02 (exit 2, E-02; exit 10, E-57; askpass abort, E-18). A valid reference is now accepted; an invalid one is still refused with the same status, but `--pass` gets the new BR-38 reason `invalid 1Password reference: ...` (E-72) and the config file the new BR-28 g reason `'<key>' is not a valid 1Password reference`. SC-07's example `op://vault/x` stays a usage error (two segments).
21. "Valid entry name" now means BR-42 (a native entry name per BR-02 or a 1Password reference per BR-43) in FR-06 (wrapper mode), BR-24 step 3, BR-28 f, E-02, E-18, DN-12 and the Inputs table; BR-02 now defines the native entry name. Management commands still accept native entry names only (contract change 24).
22. For a 1Password entry, step 5 of the pre-flight (BR-14) is the availability check of BR-45 instead of the existence check of FR-08: the wrapper looks up `op` and runs `op --version`; `explain` and `--dry-run` only look `op` up and start no `op` (FR-218). E-09 (exit 3) and E-10 (exit 4) cannot occur for a 1Password entry; an unavailable `op` exits 5 (E-73, E-74), also where mapping mode would otherwise pass through (BR-40 e).
23. For a 1Password entry, askpass mode starts a child process, `op read --no-newline <reference>`, at step 5 of BR-24 (BR-46), in every wrapper mode including plain wrapper mode with `--pass`. Its failures abort with the reasons of BR-46 f (E-75 to E-78) instead of the reasons of E-15 to E-17; the 1Password read has a timeout of 60 s (A-62), unlike the native unlock and access prompts (A-12).
24. `add`, `set` and `rm` with an argument that starts with `op://` exit 2 with the new BR-38 reason `1Password entries are read-only; manage them in 1Password` (E-80), instead of the reason `invalid entry name: ...` of 2.1.
25. BR-09 rows 1, 2 and 5, BR-35 a (new item 7a) and b (new item 5a), BR-36 items 7 (`backend: 1Password`) and 8 (`entry status: not checked (1Password)`), BR-38 (two rows) and BR-40 e gain 1Password values.
26. FR-42 and BR-01 apply to the native backends only; NFR-06 admits a 1Password implementation of the backend interface; NFR-10 covers the nyckel process, not the `op` child; NFR-04 adds "no real `op`"; NFR-11, NFR-12 and NFR-14 add SC-202; SC-66 adds a second canary.
27. The A-18 transient copy does not exist for a 1Password entry: the bytes that `op` writes are read only into the signal-registered secret buffers (FR-225).
28. `nyckel --version` writes `nyckel 0.3.0` (FR-241; decided, Q44, A-67).

Contract changes in 3.1 (3.0 behaviour that changes; implementers and tests must follow):
29. Signal-handler order in the release state (BR-22 a): the handler zeroes the registered buffers first, then sends SIGKILL to a running `op read` child and waits for it for at most 2000 ms, then sends SIGTERM to R (FR-94), then restores echo, writes the BR-20 c line and exits (FR-246, FR-234, DN-10, DN-17, E-79). In 3.0 it ended the `op` child first and sent SIGTERM to R before it zeroed the buffers; this also changes the order for a native entry (zeroing now precedes SIGTERM to R). Exit statuses, stderr lines and the signals sent are unchanged.
30. Display form (BR-21 i, j): every character of general category Cf (Unicode 17.0) and U+2028, U+2029 is shown as `?` (Q48, Q49; A-80) instead of being kept, wherever BR-21 applies: delegated prompts (FR-29, FR-53), the abort line (BR-13 a) and every value of BR-21 h, including the first stderr line of `op`, the `op --version` text and paths. Prompt classification (BR-03, BR-06) and the original askpass (FR-25) still receive the raw bytes. SC-93 gains two rows.
31. `op` lookup (BR-45 a, BR-46 a): empty and relative `PATH` elements are skipped. An `op` that is reachable only through such an element is not found: exit 5 with `1Password unavailable: op not found` at pre-flight, `explain` and `--dry-run` (E-73), abort with the same reason in askpass mode (E-75). The lookup of the target command (FR-10, FR-170) is unchanged.

Contract changes in 3.3 (3.2 behaviour that changes; implementers and tests must follow):
32. `--eval` is a new nyckel form (FR-247). It leaves mapping mode (FR-121) and joins the reserved words (BR-12): `nyckel --eval` under `NYCKEL_ENTRY` is a usage error, not a prompt.
33. `--eval` as the first ssh argument after `--pass <entry>` is a usage error (E-82); in 3.2 it reached `ssh`, which refused it.
34. A mapping-mode invocation that is a command of a wrapper passes through (FR-252, BR-50). In 3.2 it selected an entry from the config file again, so under `--pass <entry> --` it could release the `default` entry, or the entry of another rule.

#### Constraints (fixed decisions, not open for change in v0.1, v0.2 or v0.3)
- C-01: Implementation language Rust (stable toolchain, edition 2024); deliverable is one executable named `nyckel`.
- C-02: Platforms are macOS (Keychain) and Linux (Secret Service API). Windows is excluded.
- C-03: Mechanism: wrapper mode sets `SSH_ASKPASS` to the nyckel executable, sets `SSH_ASKPASS_REQUIRE=force`, passes only the entry name through the environment, and replaces itself (exec) with `ssh` or with the command after `--`. Askpass mode is started by `ssh` with the prompt in argv[1], obtains the secret from the backend and writes it to stdout. No pseudo-terminal scraping, no expect.
- C-04: Exactly one password attempt per connection; nyckel never iterates over several passwords or entries.
- C-05: `SSH_ASKPASS_REQUIRE` exists only in OpenSSH 8.4 and later (verified: present in the 8.4p1 source), so 8.4 is the minimum client version.
- C-06: With `SSH_ASKPASS_REQUIRE=force`, `ssh` sends every prompt to the askpass program, including host-key confirmation, key passphrases, FIDO PIN/presence notices and keyboard-interactive prompts such as OTP codes (`man ssh`: "used for all passphrase input").
- C-09: Local development environment: macOS, OpenSSH 10.6p1 (Homebrew), rustc/cargo 1.91.1.
- C-10: `ssh` exits with the remote command's status, or with 255 if an error occurred (`man ssh`, EXIT STATUS). Because the wrapper replaces itself with the target program, the target's exit status is the final exit status.
- C-22 (revision 3.0): The 1Password backend reads a secret only by running the 1Password command-line tool `op` (version 2 or later) as a child process, `op read`; nyckel uses no 1Password SDK, no 1Password Connect server and no network connection of its own. `op` authenticates as the operator has set it up: through the 1Password desktop app integration (authorisation prompt, for example Touch ID), a service account or a Connect server (C-27). The development machine has `op` 2.41.1 installed as a Homebrew cask, at `/opt/homebrew/bin/op` (the same directory as Homebrew's OpenSSH `ssh`).

#### Verified OpenSSH behaviour
Source: the OpenSSH 10.6p1 and 8.4p1 portable sources, read on 2026-12-11: C-07, C-08 and C-11 to C-16 for v0.1; C-17 to C-20 for revision 2.0, from `ssh.c`, `readconf.c`, `sshconnect.c`, `sshconnect2.c`, `readpass.c` and `openbsd-compat/setproctitle.c` at the git tags `V_8_4_P1` and `V_10_6_P1` of openssh-portable. The E2E suite (NFR-11, NFR-14) re-checks C-07, C-08, C-14 and C-15 (SC-79 to SC-85), C-17 (SC-143) and C-19, C-20 (SC-142, SC-154, SC-155) at run time. C-21 was observed on 2026-12-12 with the local 10.6p1 client for revision 2.1; SC-175 re-checks it with both client versions.
- C-07: `readpass.c` `ssh_askpass`: ssh reads the askpass output until end of file or 1023 bytes, closes the pipe, then waits for the askpass process to exit; the answer is cut at the first CR or LF. If the askpass process exits non-zero or is killed by a signal, `read_passphrase` returns an empty answer to its caller. Effects: a password or keyboard-interactive prompt sends an empty response to the server; a host-key confirmation counts as "no" (`sshconnect.c` `confirm`); an empty key passphrase skips that key (`sshconnect2.c` `load_identity_file`). Exception: the new-password prompt of a server-requested password change (`Enter <user>@<host>'s new password: `, read with `RP_ALLOW_EOF` in `sshconnect2.c`) receives no answer (NULL), and ssh abandons the password change. Same in 8.4p1 and 10.6p1.
- C-08: OpenSSH 10.6p1 shows keyboard-interactive prompts as `(<user>@<host>) <server prompt>` (`sshconnect2.c` `input_userauth_info_req`). OpenSSH 8.4p1 shows the server prompt unchanged. BR-03 accepts both forms.
- C-11: ssh ignores SIGPIPE from startup (`ssh.c`), and the askpass child inherits the ignored disposition. A write to a closed askpass pipe therefore fails with EPIPE; it does not kill nyckel.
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

#### Documented 1Password CLI behaviour (revision 3.0)
Source: the 1Password developer documentation (www.1password.dev), read by the online researcher on 2026-12-13 (`.scratch/op-research.md`). `op` was not run for this revision. Items marked "unverified" are not documented and are demonstrated on the owner's Mac by NFR-22.
- C-23: Secret reference grammar: `op://<vault>/<item>/[<section>/]<field>`. Vault, item, section and field names in a reference consist of `a-z A-Z 0-9 - _ .` and whitespace; a name with any other character must be addressed by its ID. References are case-insensitive for `op`. No percent-encoding; a reference with spaces must be quoted in the shell. Optional query parameters (`?attribute=` or `?attr=` with `type`, `value`, `id`, `purpose`, `otp`; `?ssh-format=openssh`) and `$VAR` expansion inside a reference exist. The maximum length and the handling of duplicate names are not documented.
- C-24: `op read <reference>` writes the field value to stdout followed by LF; `-n` / `--no-newline` omits the LF. Other flags: `-o` / `--out-file`, `--file-mode`, `-f` / `--force` (not used by nyckel).
- C-25: The exit statuses and the stderr texts of `op` are not documented. That every failure exits 1 is unverified. Documented advice: treat any non-zero exit as a failure and do not parse stderr.
- C-26: Desktop app integration authorises `op` per account, bound to a session identified by the current terminal and its start time; the authorisation extends to sub-shells, ends after 10 minutes without use and at the latest after 12 hours, does not carry over to a new terminal tab, and ends when the app is locked. The prompt names the account and the requesting process. Observed with 2.41.1 in NFR-22 on 2026-12-28: `op` without a terminal on its standard streams prompts and reads (A-73), did not use the terminal itself (A-64), and `op --version` prints `<major>.<minor>.<patch>` (A-60). Unverified: the minimum version with app integration, and any timeout of `op`'s own for the authorisation prompt (none documented).
- C-27: Environment variables that change `op`'s behaviour include `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_HOST`, `OP_CONNECT_TOKEN`, `OP_ACCOUNT`, `OP_BIOMETRIC_UNLOCK_ENABLED`, `OP_CACHE` (default true; caches item and vault information; whether values are cached is unverified), `OP_CONFIG_DIR`, `OP_DEBUG`, `OP_FORMAT`, `OP_SESSION` and `OP_INCLUDE_ARCHIVE`. The precedence between a service account, a Connect server and the app integration is not documented.
- C-28 (clarified in implementation (V3-T5), 2026-12-13; verified by reading Rust std source and with scratch programs; accepted platform behaviour, not a defect): starting `op` (the BR-45 b `op --version` run and the BR-46 a `op read` start) uses the operating system's program-start call, which differs on a file that has the execute permission but is neither a binary nor a script with a `#!` line. On Linux (glibc `posix_spawnp`) the start fails with ENOEXEC, so the cause is `cannot run op: <ENOEXEC description>` (BR-45 b, BR-46 f). On macOS `posix_spawnp` falls back to running the file with `/bin/sh` (as the operator's shell does), so the start succeeds: in BR-45 b the run ends in the `op --version` causes (`op --version failed: ...` or `unrecognised op version ...`), still exit 5; in BR-46 a/f the `op read` run ends in `1Password read failed: ...` or `invalid secret from 1Password`, still an abort. nyckel adds no check of its own for the file format (no reading of the file's first bytes); both outcomes satisfy the exit codes of A-65 and BR-13. Tests for the ENOEXEC cause are Linux-only (SC-191).

#### Decisions (answered by the project owner on 2026-12-11; Q1-Q9 for v0.1, Q10-Q30 for v0.2) and assumptions
- A-01: The problem statement above is derived from FEATURES.md (mechanism and item 7); it is not stated there verbatim.
- A-02 (decided, Q1): A malicious process running as the same OS user is outside the v0.1 threat model. v0.1 guards against accidental release only (BR-03, BR-04). Residual risk: any same-user process can start `ssh` with nyckel as askpass against a server it controls and receive the secret.
- A-03 (decided, Q2): nyckel-specific exit codes (BR-09) apply only to failures detected before exec and to management commands. An authentication failure is reported by `ssh` itself (exit status 255). When nyckel aborts the connection, ssh terminates by SIGTERM (shell status 143) or by SIGKILL (shell status 137).
- A-04 (decided, Q3): A second password prompt from the same ssh process, or a backend failure at prompt time, triggers the abort action (BR-13). The abort terminates the requesting ssh process so that no empty or repeated password reaches the server. Exceptions with one empty response, as listed in the Problem Statement: E-37, A-21, A-41 (E-62) and A-26 (E-22).
- A-05 (decided, Q4; revised by A-29, A-30 and A-42): Only the outermost ssh process started under the wrapper can receive the secret (BR-04). ssh processes started by another ssh (ProxyJump, ProxyCommand) are delegated to the operator. In plain wrapper mode with `--pass` the bound ssh process is the wrapper process itself after exec (BR-04 c, e), so the secret reaches only the destination that ssh resolves from the arguments given on the command line; there is no host check. In mapping mode with a matched rule and in generic mode, an ssh process receives the secret, one attempt per process, only if its destination passes the host check at the prompt (BR-04 g, BR-32); every other ssh process is delegated (E-59 to E-61). (Changed in 3.6: the key `default`, which gave an entry without a host check, was removed.) History: decision 1.5 documented generic mode as for trusted commands only and deferred host binding to v0.2; revision 2.0 replaces that README section with the text of BR-37 (FR-165). Changed in 3.6 as well: in a pick run an `ssh` that another `ssh` started for a jump host gets its own picker, and can receive the chosen secret (BR-71).
- A-06 (decided, Q5): Password prompt forms are the three listed in BR-03.
- A-07 (decided, Q6): Entry management semantics are as in FR-31 to FR-37 and FR-63, FR-64, with the 2.0 splits FR-110 to FR-112 (`add` refuses to overwrite, `set` creates or replaces, `rm` without confirmation, `ls` without arguments, no command prints a secret).
- A-08 (decided, Q7): Entry name rule is BR-02.
- A-09 (decided, Q8): Performance budgets NFR-01/NFR-02, platform matrix NFR-08 and MSRV 1.87 (NFR-09; 1.85 before 3.2).
- A-10 (decided, Q9): The wrapper requests unlocking (FR-41, FR-65) during pre-flight when the store is locked. Where interaction is not possible (E-10), the wrapper exits 4.
- A-11: `NYCKEL_ENTRY` (entry name only) is not a secret. OpenSSH forwards environment variables to the server only when they match the operator's `SendEnv` configuration. The same holds for `NYCKEL_BINDING` (patterns and entry names of the config rules, BR-34) and `NYCKEL_VERBOSE` (FR-159).
- A-12: nyckel imposes no timeout of its own while an OS unlock or access-confirmation prompt waits for the operator; the server's login grace time is the effective limit. (Changed in 3.0: this applies to the native backends; the 1Password read times out after 60 s, A-62, BR-46 e.)
- A-14: In plain wrapper mode, the injected `NumberOfPasswordPrompts=1` also limits key-passphrase retries to one per key (C-15). This is accepted as a consequence of FEATURES item 4.
- A-15: The abort timing (2000 ms before SIGKILL, 50 ms polling; BR-13) is an engineering default within decision A-04.
- A-16 (accepted residual risk): BR-13 leaves a window between the identity check and the signal. In that window R could be killed by another process and its PID reused, so the signal would reach an unrelated process of the same user. macOS offers no PID-stable process handle, so the window stays open there. Linux kernels before 5.3 have no pidfd either: there nyckel signals R with `kill(pid)` after the identity check, and the same window stays open. On Linux 5.3 or later the design closes it (DN-05).
- A-17 (accepted): If a Secret Service provider on a headless Linux session waits for an unavailable prompter instead of dismissing the unlock prompt, nyckel waits (A-12) until the operator interrupts it. The CI test SC-87 keeps its fallback (its own prompter cancels the prompt; it expects exit 4).
- A-18 (accepted residual risk, FR-70): in askpass mode, and in `fill` for a native entry (release buffer: the typed-bytes buffer; changed in 3.5), one transient copy of a secret is held in a buffer that the signal handler of FR-70 does not zero: the buffer returned by the backend read, from the moment the read returns until its content has been copied into the signal-registered release buffer and the buffer has been zeroed. A handled signal (BR-20) in this window still ends the process per FR-72, FR-80 and FR-81, but leaves that copy unzeroed. Mitigation: core dumps are disabled (FR-48), on Linux the process memory is closed to non-root processes of the same user (FR-75), and the handler ends the process with `_exit`, so the copy does not reach a core dump. FR-76 does not cover this buffer, so its memory page can be written to swap and can remain in the swap area after the process has ended. On the success path and every error path the copy is zeroed (FR-47). Documented limitation of v0.1. (Former part (b), closed in 1.5, is under Retired IDs.)
- A-19 (transition, NFR-07): the recorded OpenSSH prompt fixtures (SC-85) are committed after the first nightly run. Until then, SC-27 classifies only the hand-authored fixture built from the BR-03 examples (`tests/fixtures/prompts/spec-examples.txt`).
- A-20 (accepted, FR-79): on macOS, the Keychain's duplicate check is assumed to hold between concurrent `SecItemAdd` calls for the same service and account. v0.1 does not test concurrent `add` on macOS.
- A-21 (accepted residual risk, FR-94): a handled signal in the release state (BR-22 a) ends the bound ssh process R with SIGTERM only, without the SIGKILL escalation of BR-13 f, because the signal handler ends nyckel without waiting for R to end. An R that does not end on SIGTERM (SIGTERM ignored, C-14) or that nyckel fails to signal continues with an empty answer (C-07) and sends one empty response. Without a pidfd (macOS, Linux before 5.3) the window of A-16 between the parent check and `kill` also applies.
- A-22 (decided, Q10): Command-line forms per BR-26. nyckel options (`-v`, `--dry-run`) are recognised only before `--pass`, `explain` or the first other argument, so ssh's own `-v` goes after the destination (`nyckel root@h -v`), and `nyckel -vv h` passes `-vv` to ssh. `add`, `set`, `rm`, `ls` and `explain` are command words, never destinations. FR-01 keeps precedence: a single-argument invocation `nyckel <host>` while `NYCKEL_ENTRY` is non-empty (for example inside a generic-mode command) runs askpass mode and does not connect (documented limitation, BR-12, SC-112).
- A-23 (decided, Q11): `explain` runs the mapping-mode pre-flight including the existence check, which can request unlocking (A-10), never reads a secret, writes the report of BR-36 and exits with the pre-flight status (FR-150 to FR-153).
- A-24 (decided, Q12): `--dry-run` runs the pre-flight of its wrapper mode, writes the report of BR-36 including the `command:` line, and never starts the target (FR-154 to FR-157). Prompt classification is only visible with `-v` during a real connection.
- A-25 (decided, Q13): `-v` writes debug lines (BR-35) to stderr only; the wrapper passes `NYCKEL_VERBOSE=1` so that askpass mode logs too; one level; not accepted with management commands (FR-158 to FR-164).
- A-26 (decided, Q14): A password prompt from an ssh process that fails the host check (destination not bound, or not determinable) is delegated like a prompt from a process that is not bound (FR-25, FR-27), with one stderr line (FR-145, FR-146). Consequence (accepted): without a usable original askpass and without a terminal, ssh sends one empty response to that server (E-22).
- A-27 (decided, Q15): Config file checks per BR-28: OpenSSH's ownership and permission rule for `~/.ssh/config`, at most 64 KiB, strict schema, no value from the file in a diagnostic. A missing file is not an error. Plain wrapper mode with `--pass` never reads the file (FR-132).
- A-28 (decided, Q16): The destination comes from `ssh -G` (BR-27), run after the version check with a 5 s timeout. New exit codes: 9 (no entry for the destination, or a generic-mode entry that no rule names), 10 (config file error), 11 (`ssh -G` failed). Revision 2.1: mapping mode passes through when no entry is selected (A-44), so exit 9 remains only for generic mode (E-58).
- A-29 (decided, Q17; extended to mapping mode by A-42): Host-binding signal: in generic mode and in mapping mode with a matched rule, askpass mode reads the arguments of the requesting ssh process from the operating system (BR-33) and runs `ssh -G` with that process's executable and arguments (BR-27 a). The prompt text (C-18), hints from the wrapper and `HostKeyAlias` are not used. Plain wrapper mode with `--pass` needs no host check (A-05).
- A-30 (decided, Q18): In generic mode an entry is bound to the destinations whose first matching rule names it (BR-31), using the rules as read by the wrapper at start (BR-34); later edits of the file do not affect a running command. There is no `--host` option.
- A-31 (decided, Q19): Precedence: `--pass` (config file not read) over the first matching rule. (Changed in 3.6: the rest of this decision, which concerned the key `default`, is retired; a catch-all binding needs an explicit `match = "*"` rule.)
- A-32 (decided, Q20): Config file location BR-25 and schema BR-28 f.
- A-33 (decided, Q21): Glob syntax and case rules BR-30.
- A-34 (decided, Q22): Patterns match the `ssh -G` user and hostname (C-17), that is after `Host` and `Match` evaluation, `Hostname` expansion, lowercasing and canonicalisation; the alias typed on the command line and the `HostKeyAlias` are not matched. ProxyJump and ProxyCommand hops are never bound (BR-04 e); the outer process's destination is the final target. Verified in 2.0 that `ssh -G` applies `CanonicalizeHostname` (C-17); SC-143 re-checks it at run time.
- A-35 (decided, Q23): Performance budgets NFR-16 to NFR-18.
- A-36 (decided, Q24): Generic mode without `--pass` is not supported in v0.2 (E-51).
- A-37 (decided, Q25): The v0.2 exclusions are listed under Out of Scope.
- A-38 (decided, Q26, owner 2026-12-11; clarifies A-02 for host binding): The host binding protects against (a) a wrapped command or a mapped connection that reaches a server other than the intended one (another remote, a script that reaches several hosts, a typing error, an OpenSSH configuration that changed after the wrapper started, A-40); (b) a server that tries to obtain the password with a prompt that names another host, because the destination comes from the ssh process's own arguments, not from the prompt (C-18); (c) another local user who tries to redirect an entry through the config file (BR-28 b). Directories on the path to the config file are not checked (as in OpenSSH): another user who can write one of them can replace the file, for example with a symbolic link to another file owned by the operator or root. It does not protect against (d) processes running as the same OS user, which can edit the config file, set or remove `NYCKEL_BINDING`, `NYCKEL_ENTRY` and the other variables, or start ssh with nyckel as askpass themselves (A-02); (e) name-resolution or network attacks that make a bound hostname reach another machine: nyckel binds the names and numeric addresses that `ssh -G` prints, not the machines, and OpenSSH's host-key verification is the protection there. Precondition: `known_hosts` holds the keys of the bound hosts and `StrictHostKeyChecking` is neither `no` nor `accept-new`; with these settings a redirected connection is not stopped before the password is sent; (f) OpenSSH configurations whose `ProxyCommand`, `ProxyJump` or `Match exec` route a bound hostname to another machine; (g) retired in 3.6; (h) a host pattern with a `*` that is not directly followed by `.`, such as `10.0.0.*`, `db*` or `*corp.example`, also matches names in other domains, such as `10.0.0.1.attacker.example` or `evilcorp.example`, so a command that connects to such a name (for example through a remote URL chosen by someone else) receives the password; owner decision 2026-12-11 (F-01): `*` keeps its OpenSSH-like meaning, the README recommends exact hostnames or suffix patterns that start with `*.` (BR-37), and `explain`, `--dry-run` and `-v` print a warning for such a pattern (FR-171, FR-172); (i) a matched rule that matches every destination, such as `match = "*"`, binds its entry to every destination that no earlier rule matches (BR-31). Revision 2.1 (owner 2026-12-12) adds: (j) pass-through grants no secret. nyckel sets no askpass variable and does not access the backend (BR-40), so the started `ssh` authenticates as the plain client would. A pass-through `ssh` started under another nyckel wrapper inherits that wrapper's variables unchanged and is subject to its binding (BR-04, BR-32) like any other `ssh` process (A-45); (k) a CIDR rule binds its entry to the numeric addresses in its range as `ssh -G` prints them, never to a name (BR-39). An address that DHCP gives to another device sends the password to that device unless OpenSSH's host-key check stops the connection, with the precondition of (e). A name that resolves into the range is not bound by the CIDR rule. `0.0.0.0/0` and `::/0` bind every address of their family that no earlier rule matches, as in (i).
- A-39 (decided, Q27, owner 2026-12-11; basis A-29): The host check runs `ssh -G` once per password prompt of an ssh process in generic mode or in mapping mode with a matched rule, so `Match exec` commands of the operator's OpenSSH configuration run once more per prompt, and `CanonicalizeHostname` can cause DNS lookups (C-17). Their side effects and their duration, bounded by the 5 s timeout of BR-27, are accepted.
- A-40 (decided, Q28, owner 2026-12-11): `ssh -G` sees the arguments, environment and working directory of the ssh process (C-19), but not the state of the OpenSSH configuration files at the time that process started. An edit of these files between the start of the ssh process and its prompt can make the host check use a destination other than the one ssh connects to. In mapping mode the wrapper's `ssh -G` (step 4 of BR-14) and the host check can likewise see different files; a destination that no longer matches the selected rule then fails the host check and the prompt is delegated (E-59). Accepted, because only the operator edits these files (A-02).
- A-41 (decided, Q29, owner 2026-12-11; accepted residual risk, E-62): The host check (up to 5 s for `ssh -G`) runs before the release state (BR-22 a). A handled signal in this window ends nyckel with its inherited disposition; the ssh process then receives an empty answer (C-07) and sends one empty response. A SIGINT typed at the terminal is also delivered to the ssh process, which is in the same foreground process group. An `ssh -G` child that is running at that moment is not stopped by nyckel; it ends by itself.

- A-42 (decided, Q30, owner 2026-12-11, audit finding F-04): Mapping mode checks the host at the prompt too. When a rule selected the entry, the wrapper passes the rules from the first one up to and including that rule as binding data (FR-168, BR-34), and askpass mode runs the same host check as in generic mode (BR-32) before the release. Plain wrapper mode with `--pass` stays unchecked (A-05) (changed in 3.6: the key `default` was removed). `explain` and `--dry-run` therefore show a prediction (BR-36): the release is decided again at each password prompt.
- A-43 (accepted residual risk, BR-32 g): a record directory that has vanished (for example removed by the operator or by a cleaner of temporary files) reads as "none" in the lookup of FR-166. The host check then runs and, if it passes, BR-24 creates a new record and a second release can follow. This is the same exposure as in v0.1 when release records are deleted (BR-05); deleting them needs the operator's rights (A-02).
- A-44 (decided, owner 2026-12-12): Pass-through is the default, with no opt-in. When mapping mode selects no entry, nyckel replaces itself with the `ssh` that passed the version check (FR-07, FR-09), passes the ssh arguments unchanged without `-o NumberOfPasswordPrompts=1`, and does not access the backend (BR-40, FR-188 to FR-190). This replaces exit 9 of E-52 (FR-127 retired).
- A-45 (decided, Q32, answer (a)): In pass-through the environment is passed unchanged, exactly as plain `ssh` would receive it (FR-191, FR-203, FR-204). Started under another nyckel wrapper, the pass-through `ssh` is subject to that wrapper's binding (E-70). Rejected alternative: removing the `NYCKEL_*` variables while keeping an inherited `SSH_ASKPASS` that names nyckel would make ssh's askpass call `nyckel "<prompt>"` lose `NYCKEL_ENTRY`. FR-01 would then not select askpass mode, the prompt would be read as a mapping-mode argument, and ssh would send an empty answer.
- A-46 (decided, Q31, answer (a)): Invocations without a destination: with no ssh arguments, nyckel passes through without running `ssh -G` (FR-193). When `ssh -G` exits 0 with neither a `user` nor a `hostname` line (`-V`, `-Q`; C-21), nyckel passes through (BR-27 e). Every other `ssh -G` failure stays exit 11 (E-53, E-54), for example `nyckel --ssh -G` or `nyckel --ssh -p 22` without a host, whose cause is the first line of ssh's usage text. nyckel does not interpret OpenSSH's option grammar. Accepted consequences: when the config file has a rule (changed in 3.6), the wrapper's `ssh -G` evaluates the OpenSSH configuration before `ssh` does, so `Match exec` commands run twice per pass-through invocation (and once more per password prompt in mapping mode with a matched rule, A-39), and an `ssh -G` slower than 5 s ends the invocation with exit 11 (E-54) instead of running `ssh`. When neither `XDG_CONFIG_HOME` nor `HOME` holds an absolute path there is no config file location (BR-25), so the invocation now passes through without `ssh -G` (A-49, FR-194); in 2.0 it exited 9. BR-37 names these exits for the `--ssh` function.
- A-47 (decided, Q33, default): The OpenSSH version check (FR-07, BR-14 step 2) also gates pass-through. A missing `ssh`, a non-OpenSSH `ssh` or OpenSSH older than 8.4 exits 6 (E-05 to E-08) also for a destination that no rule maps (E-71).
- A-48 (decided, Q34, answer (a)): Proxy form `nyckel [-v] [--dry-run] --ssh [<ssh arguments>...]` (BR-26 f). nyckel interprets no argument after `--ssh`. `--ssh` is a reserved word (BR-12), so the proxy form never selects askpass mode, also under `NYCKEL_ENTRY` (the limitation of A-22 does not apply to it). The README recommends `function ssh; nyckel --ssh $argv; end` (BR-37). The bare mapping form and every other form are unchanged; in the bare form, first arguments such as `-v`, `-V`, `ls`, `add`, `set`, `rm` and `explain` keep their nyckel meaning.
- A-49 (decided, Q35, default): When the config file yields no rules (no location, a missing file, or a file without `host` tables; changed in 3.6), mapping mode and `--dry-run` pass through without running `ssh -G` (FR-194). `explain` still runs `ssh -G` and reports the destination.
- A-50 (decided, owner items 4, 5 and 7, 2026-12-12): Pass-through is never a fallback after an error. A usage error (exit 2), a failed version check (exit 6), a config file error (exit 10), an `ssh -G` failure of BR-27 d (exit 11) and a selected entry that does not exist (exit 3, E-09) end nyckel with their status (FR-195, FR-205). Without `-v`, pass-through writes nothing to stdout or stderr (FR-192). With `-v` it writes the debug lines `rule: none (pass-through)`, `entry: none` and `exec:` (BR-35 a). `explain` and `--dry-run` report pass-through and exit 0 (BR-36).
- A-51 (decided, Q36 answer (a) and Q38 default): A `match` value whose host part contains `/` is a CIDR rule. A CIDR rule that is not a valid range, or whose address has a bit set after the prefix length (`10.0.5.7/24`), fails the config check with exit 10 (BR-39 a, b; E-57).
- A-52 (decided, Q37, default): Numeric addresses (BR-39 c): IPv4 as four decimal numbers from 0 to 255 without leading zeros; IPv6 in a text form of RFC 4291 section 2.2, without a zone index and without brackets. An address `::ffff:a.b.c.d` is IPv6 only. A hostname with a zone index matches no CIDR rule. Every other hostname is a name and matches no CIDR rule.
- A-53 (decided, owner 2026-12-12): CIDR rules follow the rule semantics of v0.2: first match (BR-29), binding (BR-31), generic mode, host check (BR-32). The user part matches per BR-30 (glob, case-sensitive). The host part is compared as a number, so the letter case of IPv6 digits does not matter. `/0` is allowed. A CIDR rule gets no wildcard warning (FR-171).
- A-54 (decided, owner 2026-12-12; format version changed after the 2.1 audit, finding L4): The binding data (BR-34, DN-12) keeps its record layout, and a CIDR rule travels as its unchanged `match` value; askpass mode applies BR-39 to it. Binding data that holds at least one CIDR rule carries format version `2`; binding data without a CIDR rule keeps version `1`. Reason: an askpass of 2.0 (for example after the nyckel executable was replaced while a command runs) reads version `1` only. Given a CIDR rule in version `1` it would read `10.0.5.0/24` as a glob that matches no address, so a later rule such as `*` could bind an address that first match assigns to another entry. With version `2` it rejects the value as invalid binding data and delegates the prompt (E-61). An askpass of 2.1 rejects version `1` data that contains a rule whose host part contains `/` (a 2.0 glob), also by delegating (E-61).
- A-55 (decided, owner 2026-12-12): The rule-writing guidance for devices with changing addresses is README content of BR-41, checked by inspection, not exact text. The exact README text of BR-37 gains the pass-through, `--ssh` and address-range statements and the note on the address forms that `ssh -G` prints (C-17, C-21).

Revision 3.0 decisions and assumptions (2026-12-13). Decisions marked "decided, Qnn" were answered by the project owner on 2026-12-13 (Q39 to Q47, every proposed default accepted).
- A-56 (decided, owner scope for v0.3, brief 2026-12-13): v0.3 adds exactly one backend, 1Password through `op`, read-only. An entry name that starts with `op://` selects it; every other entry name is a native entry name and selects the platform's native backend as in v0.2 (BR-42, BR-44). There is no fallback from one backend to the other. The other exec adapters of item 13 and OTP (item 14) stay out (Out of Scope).
- A-57 (brief default, adjusted after the research): the reference grammar BR-43 is a strict subset of `op`'s grammar (C-23): three or four segments; names of `A-Z a-z 0-9 - _ .` with single spaces between other characters; no query parameter and no `$` expansion, so a reference always names exactly one field value and `?attribute=otp` cannot turn a password entry into an OTP source (item 14 is out of scope); at most 512 bytes (engineering default). A name with any other character is addressed by its ID (C-23). nyckel compares references byte for byte (BR-43 f), although `op` treats them case-insensitively: `op://infra/router/password` and `op://Infra/router/password` read the same field but are different entries for the binding. "No leading, trailing or consecutive spaces" is this document's reading of the brief's "single spaces inside segments".
- A-58 (brief default): the secret comes back only through a pipe from `op read --no-newline <reference>` (BR-46), never through process arguments, the environment or a file (`--out-file` is not used). nyckel removes one trailing LF if present, so a version of `op` that ignores `--no-newline` (C-24) still yields the field value. The output is bounded at 1024 bytes and checked against BR-07; anything else aborts (E-78).
- A-59 (decided, Q39, owner 2026-12-13, default accepted): the wrapper pre-flight checks only that `op` is found through the absolute elements of `PATH` (BR-45 a; changed in 3.1), is executable and reports version 2 or later within 5 s (BR-45); it does not read the item, because a read would add an authorisation prompt and a second vault access per connection and would put the secret into the wrapper process. `explain` and `--dry-run` only look `op` up and start no `op` (FR-218), so they never cause an authorisation prompt. Consequences: a reference that names no field, a locked app or a dismissed prompt are found at the password prompt and abort the connection there (E-76), with no password sent to the server; E-09 and E-10 do not occur for a 1Password entry; the report shows `entry status: not checked (1Password)`. Rejected alternative: read the item at pre-flight into a discarded, zeroed buffer.
- A-60 (decided, Q46, owner 2026-12-13, default accepted): `op` is accepted when the first line of `op --version` starts with `<major>.<minor>.<patch>` and major >= 2 (BR-45 b). `op` 1 has no `op read`. Confirmed by NFR-22 on 2026-12-28: `op --version` of the installed 2.41.1 prints `2.41.1`. Rejected alternative: accept major 2 only.
- A-61 (brief, after the research; basis C-25): because `op`'s exit statuses and stderr texts are undocumented, nyckel does not sort `op` failures into "not found", "locked" and "unavailable" (exit 3, 4, 5; E-15 to E-17). Every failure of `op read` at the prompt is one abort whose reason names what nyckel observed itself (not found on `PATH`, could not start, timed out, invalid output) or, for a non-zero exit, the first line of `op`'s stderr (BR-46 f).
- A-62 (decided, Q42, owner 2026-12-13, default accepted): the 1Password read times out 60 s after `op read` starts (BR-46 e), which leaves time for an authorisation prompt; nyckel then ends `op` and aborts. Unlike A-12 for the native backends, a timeout is needed because `op` documents no timeout of its own for the prompt (C-26), and an `op` that waits for ever would hold ssh until the server's login grace time ends. A-12 still applies to the native backends.
- A-63 (decided, Q41, owner 2026-12-13, default accepted): every `op` child gets the environment of the nyckel process without `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE` and the `NYCKEL_*` variables, and with every other variable, including every `OP_*` variable, unchanged (BR-47). Which 1Password account, service account or Connect server `op` uses is the operator's choice (C-27). Removing the askpass variables keeps `op`, and any program it starts, from calling nyckel in askpass mode. Observed in NFR-22 on 2026-12-28 (`op` 2.41.1): `OP_FORMAT=json` and `OP_DEBUG=true` do not change the stdout bytes of `op read --no-newline`. Rejected alternative: also remove `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_HOST`, `OP_CONNECT_TOKEN` and `OP_SESSION`, and set `OP_CACHE=false`, so that only the desktop app integration can authorise a read.
- A-64 (decided, Q45, owner 2026-12-13, default accepted): the `op read` child stays in the session and process group of the askpass process and keeps ssh's controlling terminal, so that the authorisation of the operator's terminal session (C-26) can apply; its stdin is `/dev/null` and its stdout and stderr are pipes, so its standard streams carry nothing between `op` and the terminal. Observed in NFR-22 on 2026-12-28 (`op` 2.41.1, desktop app integration): `op` wrote nothing to the terminal and took no typed input during the read. Rejected alternative: start `op` in a new session without a controlling terminal (more isolation; possibly one authorisation prompt per connection, unverified).
- A-65 (decided, Q43, owner 2026-12-13, default accepted): `op` unavailable at pre-flight (not found, not executable, `op --version` failed, timed out, unrecognised or below 2) exits 5, "backend unavailable" (BR-09), because `op` is the 1Password backend; exit 6 stays the OpenSSH version check. Rejected alternatives: exit 6, or a new exit 12.
- A-66 (decided, Q40, owner 2026-12-13, default accepted): `ls` lists the native entries only, as in v0.2 (FR-34), and starts no `op` (FR-239). Rejected alternative: also list the 1Password references named in the config file, without starting `op`.
- A-67 (decided, Q44, owner 2026-12-13, default accepted): this feature sets the crate version to 0.3.0, so `nyckel --version` writes `nyckel 0.3.0` (FR-241). This also closes the open v0.2 item "crate version 0.1.0".
- A-68 (brief default): `add`, `set` and `rm` refuse an argument that starts with `op://`, valid reference or not (FR-236 to FR-238), before any backend access, any `op` start, any prompt and any input read. nyckel never writes to 1Password (A-56).
- A-69 (accepted residual risk; basis C-26, A-02): once the operator has authorised `op` in a terminal session, every process of the same user in that session can read 1Password items through `op` until the authorisation ends (10 minutes without use, 12 hours at most). nyckel does not widen this: it reads only the referenced field, and only at a password prompt of the bound ssh process. Within an authorised session a release from 1Password happens without a new prompt. Same-user processes are outside the threat model (A-02).
- A-70 (accepted residual risk; basis C-25): the first line of `op`'s stderr appears in the abort reason after a failed read (BR-46 f), and, with `-v`, in the debug line `1Password: stderr: ...` after every read, a successful one included (BR-35 b item 5a, SC-193). Its content is undocumented. nyckel shows it only after cutting it to 200 bytes and converting it to display form (BR-46 f, BR-21). Without `-v`, op's stderr is shown only after a failed read, when `op` has delivered no value.
- A-71: the 1Password backend runs on macOS and Linux (C-02) with the same behaviour. Both CI platforms test it with the fake `op` (NFR-04); the real `op` is demonstrated on the owner's Mac only (NFR-22). The Linux desktop app integration is not demonstrated.
- A-72: the pipe between `op` and nyckel and the memory of `op` itself hold the secret outside nyckel's own code, like the memory inside OS libraries (FR-47); they are out of reach of nyckel.
- A-73 (observed in NFR-22 on 2026-12-28, `op` 2.41.1, desktop app integration; basis C-26): an `op` whose standard streams are not a terminal (A-64) gets the authorisation prompt and reads the item. There was one prompt per terminal session: one for the first run in a tab, none for a second run in the same tab, one for a run in a new tab. Without a controlling terminal (`git` with `GIT_SSH_COMMAND='nyckel --ssh'` in a new session, item 6) the prompt appeared too and the read succeeded (outcome 6a), so the README needs no restriction. A real Git GUI application was not tried. If `op` fails, the 1Password read aborts (fail closed).
- A-74 (decided, Q47, owner 2026-12-13, default accepted; extended by the audit pass, to be confirmed at Gate A): the operator demonstration NFR-22 runs before Gate C of v0.3 and gates the release; its observations update A-60, A-64 and A-73. The owner's answer named items 1, 3, 5 and 7 as release-blocking; the audit pass of 2026-12-13 adds item 8 (`op --version` format, A-60) and makes NFR-22 [Must]. Both extensions need the owner's confirmation at Gate A; Gate A approval of revision 3.0 is that confirmation. Confirmed: the owner approved revision 3.0 at Gate A on 2026-12-13. Rejected alternative: a conditional item after the merge, like NFR-12 in v0.2.
- A-75 (owner instruction, 2026-12-13; NFR-20, NFR-21): `op` is installed on the development Mac at `/opt/homebrew/bin/op` (C-22). No automated test starts a real `op` or touches the real keychain or the real 1Password vault. Tests run in `test-backend` builds with the fake backend and the fake `op` only; a directory that holds a real `op` is never on a test `PATH`, and a program from such a directory (Homebrew's `ssh` for NFR-12) is reached through a symbolic link in a sandbox directory.
- A-76: the binding data keeps the format versions `1` and `2` for references (DN-12): a reference holds no TAB and no LF (BR-43), so the record layout carries it unchanged. An askpass of 2.1 that meets a reference finds an invalid entry name: unparsable binding data delegates the prompt (E-61), an invalid `NYCKEL_ENTRY` aborts it or fails the host check (E-18). Both fail closed, so no new format version is needed.
- A-77 (accepted residual risk, analogue of A-41; audit pass 2026-12-13): the wrapper installs no signal handler (BR-22). A handled signal that arrives while the `op --version` child of the availability check runs (BR-45 b) ends the wrapper with its inherited disposition; no target is started. The child runs in its own process group, as the `ssh -V` and `ssh -G` children of the code do, so nyckel does not stop it and a SIGINT typed at the terminal does not reach it; it ends by itself. `op --version` reads no item and causes no prompt, so a remaining child exposes nothing (E-81, SC-204).
- A-78 (audit pass 2026-12-13): the `op read` child shares the process group of the askpass process (A-64), so nyckel signals only the `op` process, never its group: a group signal would also hit nyckel and ssh. A process that `op` starts and that keeps the stdout pipe open stops the read from reaching end of file; the read then ends at the read timeout (60 s), nyckel kills `op`, stops reading without waiting for end of file, and leaves that process alone (BR-46 e, SC-184). After a SIGKILL, nyckel waits at most 2000 ms for the `op` process to end (BR-46 e), so an `op` in an uninterruptible wait cannot hold nyckel for ever; if it has not ended by then, nyckel exits without reaping it (accepted).
- A-79 (Gate C input, owner 2026-12-13, finding F1): zeroing the registered buffers before the `op read` child is ended (FR-246) is safe: the handler runs on the only thread that reads the `op` stdout pipe into the secret buffer (the release path is single-threaded, DN-17), all signals are blocked while it runs (DN-10), and it ends with `_exit`, so after the zeroing no code reads the pipe into the buffer and nothing writes the buffer to stdout. The copy of the secret inside the `op` process itself is outside nyckel's reach and ends with that process (at most 2000 ms after SIGKILL is waited for, BR-46 e). Rejected alternative: the 3.0 order (end `op` first), which keeps the buffer live for up to 2000 ms behind an `op` that does not die.
- A-80 (Gate C input, owner 2026-12-13, finding F2; decided, Q48 and Q49, owner 2026-12-13 at Gate A, defaults accepted: shown as `?` like a C1 control, and U+2028 and U+2029 included in the same form; rejected alternative for Q48: the code-point form `<U+202E>`, longer and not needed to see that something was hidden): the characters of BR-21 i are fixed to general category Cf of Unicode 17.0 (170 code points) and compiled into nyckel as a table of code-point ranges (DN-18); a later Unicode version changes nothing until the spec is revised. The Rust standard library has no general-category query and no crate is added for it. Characters of other categories that render invisibly or look like others stay kept (combining marks such as U+034F, variation selectors U+FE00 to U+FE0F, space separators such as U+3000, U+3164 HANGUL FILLER; Out of Scope). Accepted effect: format characters that a legitimate prompt or `op` message can contain (U+00AD soft hyphen, U+200C and U+200D in Persian text or emoji sequences, the Arabic number signs U+0600 to U+0605) are shown as `?` as well; classification uses the raw bytes (BR-03), so which prompts are answered does not change.
- A-81 (Gate C input, owner 2026-12-13, findings F3 and F4; extends A-69 and A-02): the `op` lookup still trusts the absolute `PATH` elements in their order. Whoever controls the `PATH` of the wrapped command, or an absolute `PATH` directory that comes before the real `op`, chooses the `op` that runs and receives the reference and the environment of BR-47 (including `OP_*` variables); this is the same trust as for `ssh` itself (A-02). Skipping empty and relative elements (BR-45 a) removes only the dependence on the working directory. A `PATH` without an absolute element that holds `op` finds no `op`. The wrapper pre-flight and askpass mode resolve `op` separately, each from its own `PATH` (BR-46 a), so the `op` that passed the availability check can differ from the `op` that the 1Password read starts (finding F4, accepted by the owner on 2026-12-13, unchanged).

#### Terms
| Term | Meaning |
|---|---|
| Entry | A named secret (changed in 3.0): a native entry or a 1Password entry. |
| Native entry | An entry that nyckel stores in the native backend inside the `nyckel` namespace (BR-01), named by a native entry name (BR-02). |
| 1Password entry | A field of a 1Password item, named by a 1Password reference (BR-43). nyckel reads it through `op` and never stores, changes, deletes or lists it (revision 3.0). |
| Entry name | The text that names an entry: a native entry name (BR-02) or a 1Password reference (BR-43); valid per BR-42 (changed in 3.0; until 2.1 only BR-02). |
| 1Password reference (reference) | An entry name that starts with `op://` (BR-42) and satisfies BR-43. |
| Secret | The password value of an entry. |
| Backend | Where the secret of an entry is kept (changed in 3.0): the native backend for a native entry, the 1Password backend for a 1Password entry (BR-44). "Reading the backend" includes starting `op read` for a 1Password entry. |
| Native backend | The OS secret store: macOS Keychain or Linux Secret Service; in tests, the fake backend. |
| 1Password backend | 1Password, read through the `op` program (C-22, BR-46). |
| `op` | The 1Password command-line tool, found in the absolute elements of `PATH` (BR-45 a, BR-46 a; changed in 3.1). In tests, the fake `op`. |
| `op` child | A process that nyckel starts from `op`: `op --version` (availability check, BR-45 b) or `op read` (BR-46). |
| Availability check | The step-5 check of the wrapper pre-flight, `explain` and `--dry-run` for a 1Password entry (BR-45), in place of the existence check (FR-08). |
| 1Password read | Running `op read --no-newline <reference>` in askpass mode and taking the secret from its output (BR-46). |
| Read timeout | 60 s from the start of the `op read` child (BR-46 e; A-62). |
| Wrapper mode | Every invocation that ends in replacing nyckel with a target program (BR-26). Plain wrapper mode: target is `ssh`, either with an explicit entry (`--pass <entry>`, no `--` after it) or in mapping mode. Generic mode: `--pass <entry> -- <command>`, target is the command after `--`. With `--dry-run` the pre-flight runs without the replacement (FR-155). |
| Mapping mode | Plain wrapper mode without `--pass`: the entry is selected by the config file for the destination (BR-29); when none is selected, pass-through applies (BR-40). It has a bare form (BR-26 e) and a proxy form (BR-26 f). |
| Proxy form | Mapping mode invoked as `nyckel [-v] [--dry-run] --ssh [<ssh arguments>...]` (BR-26 f): nyckel interprets no argument after `--ssh`. |
| Pass-through | The mapping-mode outcome of BR-40: nyckel replaces itself with `ssh`, passing the ssh arguments and its environment unchanged, without an entry and without backend access. |
| Entry of the invocation | The `--pass` entry, or in mapping mode the entry selected by BR-29. In pass-through there is none. FR-08, FR-13 and BR-11 refer to it. |
| nyckel option | `-v` or `--dry-run` in the leading position defined by BR-26. |
| ssh arguments | The arguments passed to `ssh` and to `ssh -G`: in the bare mapping form every argument from the first one after the nyckel options; in the proxy form every argument after `--ssh`, possibly none; in plain wrapper mode with `--pass`, every argument after the entry name; for `explain`, every argument after `explain`. |
| Host part | The part of a `match` value after its last `@`, or the whole value when it contains no `@` (BR-30 b, c). |
| Glob rule | A rule whose host part contains no `/`; its host part is a host pattern (BR-30). |
| CIDR rule | A rule whose host part contains `/`; its host part is an address range (BR-39). |
| Numeric address | A hostname that has the IPv4 or the IPv6 form of BR-39 c. Every other hostname is a name. |
| Destination | The pair (user, hostname) that `ssh -G` prints for a list of ssh arguments (BR-27), written `<user>@<hostname>`. Port, alias and `HostKeyAlias` are not part of it. |
| Config file | The file of BR-25, checked per BR-28. |
| Rule | One `[[host]]` table of the config file: a pattern (`match`) and an entry name (`entry`). |
| Binding data | The rules as read by the wrapper at start (generic mode: every rule; mapping mode: the rules up to and including the matched rule), passed to askpass mode in `NYCKEL_BINDING` (BR-34). |
| Host check | The askpass-mode check of BR-32 that an ssh process in generic mode, or in mapping mode with a matched rule, connects to a destination its entry is bound to. |
| Report | The `<key>: <value>` lines that `explain` and `--dry-run` write to stdout (BR-36). |
| Debug line | A stderr line starting `nyckel: debug: ` (BR-35). |
| Askpass mode | Invocation by an OpenSSH client through `SSH_ASKPASS` (FR-01). |
| Wrapper process | The nyckel process in wrapper mode; after exec its PID and start time belong to the target program. |
| Requesting process (R) | The parent process of a nyckel process running in askpass mode. |
| Bound ssh process | A requesting process that satisfies BR-04 (when BR-32 a applies, including the host check, BR-04 g). |
| Password prompt | A prompt classified as password prompt by BR-03. All other prompts are "other prompts". |
| Release | Writing a secret to stdout in askpass mode (FR-21). |
| Delegation | Answering a prompt through the original askpass program or the terminal instead of the backend (FR-25 to FR-29, FR-51, FR-53, FR-68). |
| Usable original askpass | `NYCKEL_ORIG_ASKPASS` is non-empty and does not resolve to the nyckel executable (BR-17). |
| Resolves to the nyckel executable | Defined by BR-17. |
| Start time | Defined by BR-15. |
| Unreadable process information | Defined by BR-16. |
| Boot ID | Defined by BR-18. |
| Handled signal | SIGINT, SIGTERM, SIGHUP or SIGQUIT, unless it was ignored when nyckel started (BR-20 a). |
| Display form | The prompt as written to `/dev/tty`, defined by BR-21. |
| Abort | The action defined in BR-13. |
| Pre-flight | The checks the wrapper performs before exec (BR-14). |
| Secret in memory | From the moment nyckel's own code holds any byte of a secret (backend read in askpass mode; first input byte in `add`/`set`) until the buffers are zeroed (FR-47). |
| Signal-protected state | Defined by BR-22. |
| Process hardening | Setting the core-dump size limit to 0 and, on Linux, closing the process memory to non-root processes of the same user: FR-48 and FR-75 in askpass mode, FR-180 and FR-181 in `add` and `set`. |
| Concurrent | Two invocations are concurrent if their lifetimes overlap: one starts before the other has exited. |
| Terminal answer | The line read from `/dev/tty` for a delegated prompt (FR-27). It can be a key passphrase or a password, so nyckel holds it in the same protected buffer type as a secret: FR-179, FR-76 and FR-91 apply to it. It is not a secret of an entry: it is never stored, and "Secret in memory" does not cover it. |

### Actors
| Actor | Human/System | Description |
|---|---|---|
| Operator | Human | Person who runs nyckel in a terminal or script to connect to hosts and to manage entries. |
| OpenSSH client (`ssh`) | System | OpenSSH client version 8.4 or later; starts nyckel in askpass mode once per prompt. nyckel runs it as `ssh -V` (version check, FR-07) and `ssh -G` (destination, BR-27). |
| Wrapped command | System | Program named after `--` (for example `scp`, `sftp`, `rsync`, `git`) that starts OpenSSH `ssh` processes. |
| Backend | System | Native backend: macOS Keychain (user's default keychain) or a Linux Secret Service provider (for example gnome-keyring, KeePassXC, KWallet). 1Password backend (revision 3.0): see the next two rows. |
| 1Password CLI (`op`) | System | The `op` program, version 2 or later, found through the absolute elements of `PATH` (BR-45 a; changed in 3.1); started by nyckel as `op --version` (BR-45) and `op read --no-newline <reference>` (BR-46); authenticates as the operator has configured it (C-22, C-27). |
| 1Password desktop app | System | Shows the authorisation prompt (for example Touch ID) for `op` when the app integration is on (C-26); nyckel never talks to it directly. |
| Original askpass program | System | The program the operator had in `SSH_ASKPASS` before nyckel replaced the variable; optional. |
| Remote SSH server | System | The host that performs password or keyboard-interactive authentication. |
| Other local program using `SSH_ASKPASS` | System | A non-ssh program that inherits the wrapper environment and calls `SSH_ASKPASS` (for example `git` for HTTPS credentials, `ssh-add`); must never receive a secret. |
| Test harness | System | Automated tests: fake backend, compiled fake `ssh`, compiled fake `op` (revision 3.0), pseudo-terminal harness, native-backend CI jobs and the E2E environment (real OpenSSH client and server). Never a real `op` (NFR-20). |

### Functional Requirements

Primary flow (informative, plain wrapper mode, password authentication):
1. Operator runs `nyckel --pass router admin@10.0.0.1`.
2. nyckel validates the arguments and the entry name, runs `ssh -V` and confirms OpenSSH >= 8.4, confirms that entry `router` exists (requesting unlock if the store is locked) without reading the secret.
3. nyckel sets `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE`, `NYCKEL_ENTRY`, `NYCKEL_WRAPPER_PID`, `NYCKEL_WRAPPER_START`, `NYCKEL_ORIG_ASKPASS` and replaces itself with `ssh -o NumberOfPasswordPrompts=1 admin@10.0.0.1`.
4. `ssh` asks for host-key confirmation through askpass; nyckel classifies the prompt as other prompt and delegates it to the operator's terminal.
5. `ssh` asks `admin@10.0.0.1's password: ` through askpass. nyckel classifies it as a password prompt and confirms that the requesting process is the bound ssh process with no prior release. It then creates the release record, reads the secret, delivers it plus LF to stdout, clears the secret from memory and exits 0.
6. `ssh` authenticates; the final exit status is that of `ssh`.

Primary flow (informative, mapping mode, v0.2):
1. Operator runs `nyckel admin@10.0.0.1`; the config file holds the rule `match = "admin@10.0.0.1"`, `entry = "router"` (an exact host; A-38 h).
2. nyckel validates the arguments, runs `ssh -V`, reads and checks the config file, runs `ssh -G admin@10.0.0.1` and obtains the destination `admin@10.0.0.1`.
3. The first matching rule selects entry `router`; nyckel confirms that it exists without reading the secret.
4. nyckel sets `NYCKEL_BINDING` to that rule and replaces itself with `ssh` as in step 3 of the v0.1 flow, with `NYCKEL_ENTRY=router`.
5. At the password prompt, askpass mode runs the host check (BR-32): it reads the arguments of the ssh process, runs `ssh -G` with them, obtains `admin@10.0.0.1`, finds that the rule names `router`, and releases the secret as in step 5 of the v0.1 flow.

Primary flow (informative, generic mode with host binding, v0.2):
1. Operator runs `nyckel --pass router -- scp f admin@10.0.0.1:/tmp/` with the rule above.
2. nyckel validates the arguments, runs `ssh -V`, reads the config file, confirms that a rule names `router` and that the entry exists, sets `NYCKEL_BINDING` and the variables of FR-11 to FR-17 and FR-67, and replaces itself with `scp`.
3. `scp` starts an `ssh` process for `admin@10.0.0.1`, which asks `admin@10.0.0.1's password: ` through askpass.
4. nyckel classifies a password prompt, confirms BR-04 a to f, reads the arguments of that ssh process, runs `ssh -G` with them, obtains `admin@10.0.0.1`, finds that the first matching rule names `router`, and releases the secret as in step 5 of the v0.1 flow.

Primary flow (informative, pass-through through the proxy form, revision 2.1):
1. The operator's shell function `ssh` (`function ssh; nyckel --ssh $argv; end`) runs `nyckel --ssh -p 2222 dev@build.example uptime`; the config file holds only the rule `match = "root@10.0.5.0/24"`, `entry = "devices"`.
2. nyckel validates the arguments, runs `ssh -V`, reads and checks the config file, runs `ssh -G -p 2222 dev@build.example uptime` and obtains the destination `dev@build.example`.
3. No rule matches (the CIDR rule matches no name): nyckel replaces itself with `ssh -p 2222 dev@build.example uptime`, with its environment unchanged, and does not access the backend. With `unmatched = "pick"` this would be a pick run instead (added in 3.6, BR-69).
4. `ssh` authenticates with the operator's keys or agent, or asks for a password itself, exactly as without nyckel.

Primary flow (informative, mapping mode with a 1Password entry, revision 3.0):
1. Operator runs `nyckel admin@10.0.0.1`; the config file holds the rule `match = "admin@10.0.0.1"`, `entry = "op://Infra/router/password"`.
2. nyckel validates the arguments, runs `ssh -V`, reads and checks the config file (the `entry` value is a valid 1Password reference, BR-28 f, BR-43), runs `ssh -G admin@10.0.0.1` and selects the rule.
3. Instead of the existence check, nyckel looks up `op` through the absolute elements of `PATH` (BR-45 a) and runs `op --version`, which reports version 2 or later (BR-45); it does not read the item.
4. nyckel sets `NYCKEL_ENTRY=op://Infra/router/password`, `NYCKEL_BINDING` and the other variables, and replaces itself with `ssh` as in the mapping-mode flow.
5. At the password prompt, askpass mode runs the host check, creates the release record and runs `op read --no-newline op://Infra/router/password` with stdin `/dev/null` and its output on a pipe (BR-46). `op` asks the 1Password desktop app, which shows an authorisation prompt (Touch ID) unless the operator's terminal session is already authorised (C-26). `op` writes the field value to the pipe and exits 0.
6. nyckel checks the value against BR-07, writes it plus LF to stdout, zeroes its buffers and exits 0. A second password prompt of the same ssh process is aborted without starting `op` again (FR-23, FR-235).

Mode selection
- FR-01 [Must]: When nyckel starts with `NYCKEL_ENTRY` set to a non-empty value and exactly one argument that is not a reserved word (BR-12), nyckel shall run in askpass mode with that argument as the prompt text.
- FR-02 [Must]: When FR-01 does not apply and the first argument after the nyckel options (FR-120) is `--pass` followed by an entry name, or `--pass=<entry>`, nyckel shall run in wrapper mode with that entry.
- FR-03 [Must]: When FR-01 does not apply and the first argument is `add`, `set`, `rm` or `ls`, nyckel shall run the named entry-management command.
- FR-04 [Should]: When the only argument is `--help` or `-h`, nyckel shall write usage text to stdout.
- FR-05 [Should]: When the only argument is `--version` or `-V`, nyckel shall write `nyckel <major>.<minor>.<patch>` and LF to stdout.
- FR-120 [Must]: When FR-01 does not apply, nyckel shall treat the leading arguments `-v` and `--dry-run` as nyckel options (BR-26).
- FR-121 [Must]: When FR-01 does not apply and the first argument after the nyckel options is none of `--pass`, `--pass=<entry>`, `--ssh`, `--`, `add`, `set`, `rm`, `ls`, `explain`, `fill` (added in 3.5), `--eval`, `-h`, `--help`, `-V` and `--version`, and does not start with `--eval=` (changed in 3.3), nyckel shall run in mapping mode with that argument and every following argument as the ssh arguments.
- FR-186 [Must] (A-48): When FR-01 does not apply and the first argument after the nyckel options is `--ssh`, nyckel shall run in mapping mode with every following argument, possibly none, as the ssh arguments (proxy form, BR-26 f).
- FR-187 [Must] (A-48): In the proxy form, nyckel shall treat every argument after `--ssh` as an ssh argument, including arguments that equal a nyckel option, a command word, `--pass`, `--`, or a help or version flag.
- FR-122 [Must]: When FR-01 does not apply and the first argument after the nyckel options is `explain`, nyckel shall run the explain command with every following argument as the ssh arguments.
- FR-123 [Must]: If the arguments match none of the forms of BR-26, then nyckel shall exit 2 (E-50, E-51).
- FR-124 [Must]: If the first argument after the nyckel options is `--`, then nyckel shall write the usage message of BR-38 with the reason `generic mode needs --pass <entry>` (E-51).
- FR-169 [Must]: Before it opens any file, nyckel shall connect each of the file descriptors 0, 1 and 2 that is not open to `/dev/null` (E-66).

Wrapper mode
- FR-06 [Must] (changed in 3.0): In wrapper mode, nyckel shall check the entry name given on the command line against BR-42, and in `add`, `set` and `rm` against FR-236 and then BR-02, before starting any program or accessing the backend. Entry names from the config file are checked by BR-28 f.
- FR-07 [Must]: In wrapper mode, nyckel shall determine the OpenSSH version (BR-08) by running `ssh -V`, with `ssh` resolved through `PATH`, before starting the target program.
- FR-08 [Must] (changed in 3.0): In wrapper mode, nyckel shall confirm that the entry exists in the backend before starting the target program. Exceptions: pass-through (FR-190); a 1Password entry, which gets the availability check instead (FR-216). Exception (added in 3.6): a pick run, without an existence or availability check (FR-297).
- FR-103 [Must] (split from FR-08 in 2.0): In wrapper mode, nyckel shall not read the secret of any entry. For a 1Password entry this means that the wrapper never starts `op read` (FR-217).
- FR-09 [Must]: In plain wrapper mode, nyckel shall replace its own process image with the `ssh` executable whose version passed FR-07. Exception: `--dry-run` (FR-155).
- FR-56 [Must]: In plain wrapper mode, nyckel shall pass `-o` and `NumberOfPasswordPrompts=1` to `ssh` as its first two arguments. Exception: pass-through (FR-189).
- FR-104 [Must] (split from FR-56 in 2.0): In plain wrapper mode with `--pass`, nyckel shall pass to `ssh`, after the two arguments of FR-56, every argument after the entry name, unchanged and in the original order.
- FR-10 [Must]: In generic mode, nyckel shall replace its own process image with the program named by the first argument after `--`, resolved through `PATH`. Exception: `--dry-run` (FR-155).
- FR-57 [Must]: In generic mode, nyckel shall pass to the program every argument after the program name, unchanged and in the original order, with no argument added.
- FR-11 [Must]: The wrapper shall set `SSH_ASKPASS` in the target environment to the absolute path of the running nyckel executable with all symbolic links resolved. Exception: pass-through (BR-40 c), here and in FR-12 to FR-17 and FR-67.
- FR-12 [Must]: The wrapper shall set `SSH_ASKPASS_REQUIRE=force` in the target environment. Exception: pass-through (BR-40 c).
- FR-13 [Must]: The wrapper shall set `NYCKEL_ENTRY` in the target environment to the name of the entry of the invocation (in mapping mode the entry selected by BR-29). Exception: pass-through (BR-40 c). In a pick run the value is the marker `?` (added in 3.6, BR-70).
- FR-14 [Must]: The wrapper shall set `NYCKEL_WRAPPER_PID` in the target environment to the decimal PID of the wrapper process. Exception: pass-through (BR-40 c).
- FR-67 [Must]: The wrapper shall set `NYCKEL_WRAPPER_START` in the target environment to the start time (BR-15) of the wrapper process. Exception: pass-through (BR-40 c).
- FR-15 [Must]: When the inherited `SSH_ASKPASS` is non-empty and does not resolve to the nyckel executable (BR-17), the wrapper shall set `NYCKEL_ORIG_ASKPASS` in the target environment to the inherited `SSH_ASKPASS` value. Exception: pass-through (BR-40 c).
- FR-16 [Must]: When the inherited `SSH_ASKPASS` is unset or empty, the wrapper shall remove `NYCKEL_ORIG_ASKPASS` from the target environment. Exception: pass-through (BR-40 c).
- FR-17 [Must]: When the inherited `SSH_ASKPASS` resolves to the nyckel executable (BR-17; nyckel started under another nyckel), the wrapper shall pass the inherited `NYCKEL_ORIG_ASKPASS` value to the target unchanged. In pass-through it is unchanged as well (BR-40 c).
- FR-18 [Must]: The wrapper shall pass every environment variable not named in FR-11 to FR-17, FR-67, FR-142, FR-143, FR-159, FR-160 or FR-168 to the target program unchanged.

Mapping mode and destination (v0.2)
- FR-125 [Must]: In mapping mode, nyckel shall determine the destination by running `ssh -G` per BR-27, in step 4 of the pre-flight (BR-14). Exceptions: FR-193, FR-194.
- FR-126 [Must]: In mapping mode, nyckel shall use the entry that BR-29 selects for the destination as the entry of the invocation.
- FR-128 [Must]: If `ssh -G` fails (BR-27 d) in the wrapper pre-flight, in the explain command or with `--dry-run`, then nyckel shall exit 11 (E-53, E-54). The no-destination outcome of BR-27 e is not a failure there (FR-188), and in the cases of FR-193 and FR-194 no `ssh -G` runs (BR-40 a).
- FR-129 [Must]: In mapping mode, nyckel shall pass to `ssh`, after the two arguments of FR-56, every ssh argument, unchanged and in the original order. Exception: pass-through (FR-189).
- FR-130 [Must]: nyckel shall start every `ssh -G` child (BR-27) with its stdin connected to `/dev/null`.
- FR-131 [Must]: nyckel shall not copy the output of an `ssh -G` child to its own stdout.
- FR-132 [Must]: In plain wrapper mode with `--pass`, also with `--dry-run`, nyckel shall not read the config file.
- FR-133 [Must]: In plain wrapper mode with `--pass`, also with `--dry-run`, nyckel shall not run `ssh -G`.

Pass-through (v0.2, revision 2.1)
- FR-188 [Must] (A-44, replaces FR-127): When pass-through applies (BR-40 a), nyckel shall replace its own process image with `ssh` per FR-09 instead of exiting. Exception: `--dry-run` (FR-155).
- FR-189 [Must]: In pass-through, nyckel shall pass every ssh argument to `ssh` unchanged and in the original order, with no argument added.
- FR-190 [Must]: In pass-through, nyckel shall not perform the existence check of FR-08.
- FR-202 [Must] (split from FR-190): In pass-through, nyckel shall not request unlocking of the backend (FR-41, FR-65). FR-103 already forbids reading a secret in wrapper mode.
- FR-191 [Must] (A-45): In pass-through, nyckel shall add no variable to the environment that `ssh` receives (BR-40 c).
- FR-203 [Must] (A-45, split from FR-191): In pass-through, nyckel shall change the value of no variable in the environment that `ssh` receives, including `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE` and every `NYCKEL_*` variable (BR-40 c).
- FR-204 [Must] (A-45, split from FR-191): In pass-through, nyckel shall remove no variable from the environment that `ssh` receives, including every inherited `NYCKEL_*` variable (BR-40 c).
- FR-192 [Must] (A-50): In pass-through without `-v`, nyckel shall write nothing to stdout or stderr.
- FR-193 [Must] (A-46): When, in mapping mode, the ssh argument list is empty, nyckel shall skip step 4 of BR-14 (no `ssh -G`) and pass through.
- FR-194 [Must] (A-49): When, in mapping mode, also with `--dry-run`, the config file yields no rules (changed in 3.6), nyckel shall skip step 4 of BR-14 (no `ssh -G`) and pass through. The explain command still runs `ssh -G` (FR-150). Exception (added in 3.6): with `unmatched = "pick"`, `ssh -G` runs also without rules, and its failure is exit 11 (BR-69).
- FR-195 [Must] (A-50): If one of the steps 1 to 4 of the mapping-mode pre-flight fails (BR-14), then nyckel shall exit with that step's status (2, 6, 10 or 11) instead of passing through.
- FR-205 [Must] (A-50, split from FR-195): If, in mapping mode, the entry that a rule selected (changed in 3.6) does not exist (BR-14 step 5, E-09), then nyckel shall exit 3 instead of passing through.

Config file (v0.2)
- FR-134 [Must]: nyckel shall read the config file (BR-25) only in mapping mode, in generic mode and in the explain command, each also with `--dry-run`.
- FR-135 [Must]: In askpass mode, nyckel shall not read the config file. Exception (added in 3.6): a pick run (BR-69), where askpass mode reads the config file (BR-72 step 3).
- FR-136 [Must]: If the config file does not exist (BR-28 a), then nyckel shall continue with no rules (changed in 3.6). An absent `unmatched` counts as `"ssh"` (3.6, BR-68).
- FR-137 [Must]: If the config file fails a check of BR-28 b to f, then nyckel shall exit 10 (E-55 to E-57).
- FR-138 [Must]: If FR-137 applies, then nyckel shall write the stderr line of BR-28 g, which contains no value from the config file.

CIDR rules (v0.2, revision 2.1)
- FR-196 [Must] (A-51): nyckel shall treat a rule whose host part contains `/` as a CIDR rule (BR-39), and every other rule as a glob rule (BR-30).
- FR-197 [Must] (A-51): If the host part of a CIDR rule is not an address followed by `/` and a valid prefix length (BR-39 a), then nyckel shall fail check f of BR-28 (exit 10, E-57).
- FR-198 [Must] (A-51): If the address of a CIDR rule has a bit set after its prefix length (BR-39 b), then nyckel shall fail check f of BR-28 (exit 10, E-57).
- FR-199 [Must] (A-52, A-53): nyckel shall count the host part of a CIDR rule as matching a hostname that is a numeric address (BR-39 c) of the rule's address family inside the rule's range (BR-39 d).
- FR-206 [Must] (A-53, split from FR-199): nyckel shall count the host part of a CIDR rule as not matching a numeric address of the rule's address family outside the rule's range (BR-39 d).
- FR-207 [Must] (A-52, split from FR-199): nyckel shall count the host part of a CIDR rule as not matching a numeric address of the other address family; `::ffff:a.b.c.d` is an IPv6 address (BR-39 c, d).
- FR-200 [Must] (A-52): nyckel shall count the host part of a CIDR rule as not matching a hostname that is a name (BR-39 c).

One entry per connection (v0.2)
- FR-139: retired in 3.6, replaced by FR-292 and FR-293 (`reqs/pick-unmatched.md`).
- FR-140 [Must]: nyckel shall select the entry of a wrapper invocation once, before the target program starts, and shall not change it afterwards (C-04, BR-11). Exception (added in 3.6): in a pick run the entry is chosen after `ssh` has started, once for each ssh process, and never changed after that.

Binding data, wrapper side (v0.2)
- FR-141 [Must]: If, in generic mode, no rule of the config file names the entry, then nyckel shall exit 9 (E-58).
- FR-142 [Must]: In generic mode, the wrapper shall set `NYCKEL_BINDING` in the target environment to the binding data of BR-34.
- FR-168 [Must] (A-42): In mapping mode, when a rule selected the entry (BR-29 step 1), the wrapper shall set `NYCKEL_BINDING` in the target environment to the binding data of the rules from the first rule up to and including the matched rule, in file order (BR-34).
- FR-143 [Must]: In plain wrapper mode with `--pass`, the wrapper shall remove `NYCKEL_BINDING` from the target environment (changed in 3.6).

Explain command (v0.2)
- FR-150 [Must]: When the explain command runs, nyckel shall perform steps 1 to 5 of the explain column of BR-14; step 5 is not performed when pass-through applies (BR-40 a). Exception (added in 3.3): a command of a wrapper (BR-50) performs steps 1 and 2 only.
- FR-151 [Must]: When the explain command has determined the destination, or `ssh -G` has reported no destination (BR-27 e), nyckel shall write the report of BR-36 to stdout.
- FR-152 [Must]: The explain command shall exit with the status of its pre-flight (BR-14), which is 0 when every step passes, including when pass-through applies (BR-40 a).
- FR-153 [Must]: When the explain command runs, nyckel shall not read the secret of any entry.

Dry run (v0.2)
- FR-154 [Must]: When `--dry-run` is given, nyckel shall perform the pre-flight steps 1 to 5 of its wrapper mode (BR-14), without the steps that BR-40 a skips when pass-through applies.
- FR-155 [Must]: When `--dry-run` is given, nyckel shall not start the target program.
- FR-156 [Must]: When `--dry-run` is given and the entry of the invocation is known or pass-through applies (BR-40 a), nyckel shall write the report of BR-36 to stdout.
- FR-157 [Must]: When `--dry-run` is given, nyckel shall exit with the status of its pre-flight (BR-14) including, in generic mode, the command lookup of FR-170; the status is 0 when every step passes, including when pass-through applies (BR-40 a).
- FR-170 [Must]: When `--dry-run` is given in generic mode, nyckel shall look up the command through `PATH` as FR-10 would, without executing it (outcomes E-12, E-13).
- FR-171 [Must] (A-38 h): When `explain` or `--dry-run` reports a rule whose host pattern (the host part of a glob rule) contains at least one character other than `*` and has a `*` that is not directly followed by `.` (a `*` at the end of the host pattern counts), nyckel shall write the `warning:` line of BR-36 directly after that rule's `rule:` or `binding:` line.

Debug log (v0.2)
- FR-158 [Must]: When `-v` is given, nyckel shall write the debug lines of BR-35 a for the steps of the wrapper pre-flight, the explain command and `--dry-run`.
- FR-159 [Must]: When `-v` is given in wrapper mode, the wrapper shall set `NYCKEL_VERBOSE=1` in the target environment. Exception: pass-through (BR-40 c).
- FR-160 [Must]: When `-v` is not given in wrapper mode, the wrapper shall remove `NYCKEL_VERBOSE` from the target environment. Exception: pass-through (BR-40 c).
- FR-161 [Must]: In askpass mode, when `NYCKEL_VERBOSE` equals `1`, nyckel shall write the debug lines of BR-35 b for its decisions.
- FR-162 [Must]: nyckel shall write debug lines only to stderr.
- FR-163 [Must]: nyckel shall write no secret in a debug line.
- FR-174 [Must] (split from FR-163 in 2.0): nyckel shall write no secret length in a debug line.
- FR-175 [Must] (split from FR-163 in 2.0): nyckel shall write no terminal answer (FR-27) in a debug line.
- FR-176 [Must] (split from FR-163 in 2.0): nyckel shall write no output of the original askpass program in a debug line.
- FR-164 [Must]: If writing a debug line fails, then nyckel shall continue as if the write had succeeded, without a change of exit status (E-63).
- FR-172 [Must] (A-38 h): When `-v` is given and the wrapper pre-flight, `explain` or `--dry-run` reports a glob rule whose host pattern (the host part of a glob rule) requires a `warning:` line of BR-36, nyckel shall write that line as a debug line (BR-35 a) directly after the rule's `rule:` or `binding:` debug line.
- FR-173 [Must]: nyckel shall write the `warning:` line of BR-36 only in the report (FR-171) and as the debug line of FR-172.

Documentation (v0.2)
- FR-165 [Must]: The user documentation (`docs/usage.md`; the README until 2026-12-29) shall contain the sections of BR-37 in place of the section "Generic mode (`--`): trusted commands only".
- FR-201 [Should] (A-55): The user documentation (`docs/changing-addresses.md`; the README until 2026-12-29) shall contain a page for devices with changing addresses that states points a. to d. of BR-41.

Askpass mode
- FR-19 [Must]: In askpass mode, nyckel shall classify the prompt as password prompt or other prompt according to BR-03.
- FR-20 [Must]: In askpass mode, nyckel shall determine whether the requesting process is the bound ssh process according to BR-04.
- FR-105 [Must] (split from FR-20 in 2.0): In askpass mode, nyckel shall use the PID and start time (BR-15) of the requesting process R as read for the decision of FR-20, not a later reading, for the release record (BR-05) and for the identity check of the abort (BR-13 c).
- FR-144 [Must]: In askpass mode, when BR-32 a applies, nyckel shall decide condition g of BR-04 by the host check of BR-32.
- FR-166 [Must]: In askpass mode, when BR-32 a applies, nyckel shall look up whether a release record for R exists before it runs `ssh -G`, without creating, changing or deleting a record (BR-32 g).
- FR-167 [Must]: If the lookup of FR-166 finds a release record, then nyckel shall count condition g of BR-04 as passed without running `ssh -G`.
- FR-185 [Must] (split from FR-167 in 2.0): If the lookup of FR-166 fails for a reason other than the absence of the record (BR-32 g), then nyckel shall count condition g of BR-04 as passed without running `ssh -G`.
- FR-184 [Must]: If the lookup of FR-166 failed for a reason other than the absence of the record, then nyckel shall handle step 4 of BR-24 as a failed release-record creation (FR-58, E-19).
- FR-145 [Must]: If the host check finds that the entry is not bound to the destination (BR-32 c) and FR-87 does not apply, then nyckel shall write the stderr line `nyckel: entry '<entry>' is not bound to <user>@<hostname>; prompt delegated` before it delegates the prompt (E-59).
- FR-146 [Must]: If the host check cannot determine the destination (BR-32 d) and FR-87 does not apply, then nyckel shall write the stderr line `nyckel: cannot determine the destination of ssh process <R>: <cause>; prompt delegated` before it delegates the prompt (E-60, E-61).
- FR-147 [Must]: If the host check fails (BR-32 c, d), then nyckel shall not read the backend.
- FR-148 [Must]: nyckel shall complete the host check before it creates a release record (FR-22) and before it reads the backend.
- FR-149 [Must]: In askpass mode, nyckel shall not run `ssh -G` for an other prompt.
- FR-21 [Must]: When the prompt is a password prompt, the requesting process is the bound ssh process and no release record exists for that process (BR-05), nyckel shall write the secret of the entry named by `NYCKEL_ENTRY`, followed by one LF, to stdout. Exceptions: FR-86, FR-88. Exception (added in 3.6): in a pick run the entry is the one the operator chose, not the value of `NYCKEL_ENTRY`, once for each ssh process (FR-305).
- FR-66 [Must]: nyckel shall deliver every release so that an OpenSSH client that reads at most 1023 bytes and then closes the pipe (C-07) receives the complete secret, for every valid secret length (BR-07).
- FR-106 [Must] (split from FR-66 in 2.0): nyckel shall exit 0 after every complete release of FR-66, also when the OpenSSH client closes the pipe directly after reading the 1023rd byte (C-07).
- FR-22 [Must]: Before reading the secret from the backend for FR-21, nyckel shall create the release record for the requesting process (BR-05, BR-10).
- FR-23 [Must]: If a password prompt arrives from a bound ssh process that already has a release record, then nyckel shall perform the abort action (BR-13).
- FR-24 [Must] (changed in 3.0): If reading the secret for FR-21 fails (E-15 to E-18; for a 1Password entry E-75 to E-78), then nyckel shall perform the abort action (BR-13) with a reason that names the failure (for a 1Password entry the reasons of BR-46 f).
- FR-58 [Must]: If creating the release record (FR-22) fails (E-19), then nyckel shall perform the abort action (BR-13).
- FR-107 [Must] (split from FR-23 and FR-58 in 2.0): If FR-23 or FR-58 applies, then nyckel shall not read the backend.
- FR-86 [Must]: If the process hardening (FR-48, FR-75) fails in askpass mode and the prompt is a password prompt from the bound ssh process, then nyckel shall perform the abort action (BR-13) with the reason of E-42. Precedence: BR-24.
- FR-87 [Must]: If the process hardening (FR-48, FR-75) fails in askpass mode and FR-86 does not apply, then nyckel shall exit 1 (E-44).
- FR-97 [Must] (split from FR-87 in 1.8): If FR-87 applies, then nyckel shall exit before starting the original askpass and before opening `/dev/tty`.
- FR-88 [Must]: If the signal handlers of BR-20 cannot be installed for a release (BR-22 a), then nyckel shall perform the abort action (BR-13) with the reason of E-45. Precedence: BR-24.
- FR-95 [Must] (split from FR-86 and FR-88 in 1.8): If FR-86 or FR-88 applies, then nyckel shall not create a release record.
- FR-96 [Must] (split from FR-86 and FR-88 in 1.8): If FR-86 or FR-88 applies, then nyckel shall not read the backend.
- FR-89 [Must]: If the signal handlers of BR-20 cannot be installed for terminal delegation (BR-22 c), then nyckel shall exit 1 (E-46).
- FR-98 [Must] (split from FR-89 in 1.8): If FR-89 applies, then nyckel shall write nothing to `/dev/tty`.
- FR-108 [Must] (split from FR-87 and FR-89 in 2.0): If FR-87 or FR-89 applies, then nyckel shall write nothing to stdout.
- FR-93 [Must]: If a handled signal (BR-20) arrives while nyckel performs the abort action (BR-13), then nyckel shall hold the signal until the abort action has completed (BR-13 g) (E-48).
- FR-94 [Must]: If nyckel receives a handled signal (BR-20) in the release state (BR-22 a) while the bound ssh process R is still its parent process, then nyckel shall send SIGTERM to R before exiting (E-38).
- FR-25 [Must]: When the prompt is an other prompt or the requesting process is not the bound ssh process, and a usable original askpass exists, nyckel shall run the program in `NYCKEL_ORIG_ASKPASS` with the prompt as its only argument. Exception: FR-87. Exception (added in 3.6): a prompt without a hint in a pick run gets the normal prompt, also with a usable original askpass (FR-309).
- FR-101 [Must] (split from FR-25 in 1.8): When nyckel runs the original askpass program (FR-25), nyckel shall pass it the environment nyckel received, including `SSH_ASKPASS_PROMPT`.
- FR-26 [Must]: When delegating to the original askpass program, nyckel shall copy that program's stdout to its own stdout unchanged.
- FR-51 [Must]: When delegating to the original askpass program, nyckel shall exit with that program's exit status.
- FR-27 [Must]: When the prompt is an other prompt or the requesting process is not the bound ssh process, and no usable original askpass exists, nyckel shall write the line read from `/dev/tty` (FR-53) to stdout, unless FR-73, FR-87 or FR-89 applies. Changed in 3.6: in a pick run this applies to a prompt without a hint also when a usable original askpass exists (FR-309).
- FR-183 [Must] (split from FR-27 in 2.0): nyckel shall follow the line written by FR-27 with one LF.
- FR-53 [Must]: Under the conditions of FR-27, nyckel shall write the display form (BR-21) of the prompt to `/dev/tty` before reading one line from `/dev/tty`.
- FR-73 [Must]: If the line read from `/dev/tty` for FR-27 is longer than 1023 bytes (LF not counted), then nyckel shall refuse it by writing nothing to stdout.
- FR-82 [Must] (split from FR-73 in 1.7): If nyckel refuses a terminal answer under FR-73, then nyckel shall exit 1 (stderr line per BR-09).
- FR-78 [Must]: If nyckel refuses a terminal answer under FR-73, then nyckel shall read and discard the rest of that typed line, up to and including its LF or up to end of input, before exiting.
- FR-83 [Must] (split from FR-78 in 1.7): If nyckel refuses a terminal answer under FR-73, then nyckel shall not read input typed after the LF of that line.
- FR-28 [Must]: When reading from `/dev/tty` for FR-27, nyckel shall disable terminal echo, except where FR-68 applies.
- FR-68 [Should]: When the prompt is a host-key confirmation prompt (BR-06), nyckel shall read the terminal answer of FR-27 with echo enabled.
- FR-29 [Should]: When `SSH_ASKPASS_PROMPT` equals `none` and no usable original askpass exists, nyckel shall write the display form (BR-21) of the prompt and LF to `/dev/tty`. Exceptions: FR-87, FR-89.
- FR-102 [Should] (split from FR-29 in 1.8): Under the conditions of FR-29, nyckel shall not read input.
- FR-109 [Should] (split from FR-102 in 2.0): Under the conditions of FR-29, nyckel shall write nothing to stdout.
- FR-30 [Must]: nyckel shall not create, modify or delete a release record for a delegated prompt (except removal of stale records under BR-10 d).

Entry management
- FR-31 [Must]: When `nyckel add <entry>` runs and the entry does not exist, nyckel shall store the secret read per FR-35/FR-36 as a new entry in the `nyckel` namespace.
- FR-79 [Must]: If two or more `nyckel add <entry>` calls for the same entry run concurrently, then at most one of them shall store its secret.
- FR-84 [Must] (split from FR-79 in 1.7, qualified in 1.8): Under the condition of FR-79, every call that has read a valid secret (BR-07), meets no other error case and does not store its secret shall exit 7.
- FR-85 [Must] (split from FR-79 in 1.7): Under the condition of FR-79, a call that exits 7 shall leave no item of its own in the backend.
- FR-32 [Must]: When `nyckel set <entry>` runs and the entry does not exist, nyckel shall store the secret read per FR-35/FR-36 as a new entry in the `nyckel` namespace.
- FR-110 [Must] (split from FR-32 in 2.0): When `nyckel set <entry>` runs and the entry exists, nyckel shall replace its secret with the secret read per FR-35/FR-36.
- FR-33 [Must]: When `nyckel rm <entry>` runs and the entry exists, nyckel shall delete the entry.
- FR-34 [Must]: When `nyckel ls` runs, nyckel shall write the names of all entries in the `nyckel` namespace to stdout, one name per line terminated by LF, sorted in ascending byte order. (Revision 3.0: these are the native entries only; 1Password entries are not listed, FR-239, A-66.)
- FR-35 [Must]: When `add` or `set` runs with stdin connected to a terminal, nyckel shall write `Secret for <entry>: ` to the terminal.
- FR-177 [Must] (split from FR-35 in 2.0): After writing the prompt of FR-35, nyckel shall read one answer from the terminal.
- FR-111 [Must] (split from FR-35 in 2.0): After reading the answer of FR-177, nyckel shall write `Repeat secret: ` to the terminal.
- FR-178 [Must] (split from FR-111 in 2.0): After writing the prompt of FR-111, nyckel shall read a second answer from the terminal.
- FR-63 [Must]: nyckel shall disable terminal echo while reading the answers of FR-177 and FR-178.
- FR-36 [Must]: When `add` or `set` runs with stdin not connected to a terminal, nyckel shall read stdin up to the first LF or end of input.
- FR-64 [Must]: nyckel shall remove the terminating LF, and one CR directly before it, from the input read by FR-36.
- FR-37 [Must]: If a management command receives more arguments than its syntax allows (`add`, `set`, `rm`: exactly one entry name; `ls`: none), then nyckel shall exit 2.
- FR-112 [Must] (split from FR-37 in 2.0): If FR-37 applies, then nyckel shall not write the surplus arguments to any output.
- FR-113 [Must] (behaviour of the v0.1 code, unspecified until 1.8): If the only argument is `add`, `set` or `rm` and FR-01 does not apply, then nyckel shall exit 2 (E-49).
- FR-114 [Must]: If FR-113 applies, then nyckel shall write the usage message of BR-38 with the reason `<command> takes exactly one entry name`, where `<command>` is the given argument.
- FR-115 [Must]: If FR-113 applies, then nyckel shall exit before accessing the backend, before writing a prompt and before reading input.
- FR-38 [Should]: nyckel shall label each stored item `nyckel: <entry>` so that the operator can identify it in Keychain Access or a Secret Service browser.

Backend
- FR-39 [Must]: On macOS, nyckel shall store entries as generic password items in the operator's default keychain.
- FR-40 [Must]: On Linux, nyckel shall store entries through the Secret Service API in the default collection.
- FR-41 [Must]: On macOS, when the keychain reports that it is locked, nyckel shall request unlocking through the system keychain-unlock dialog.
- FR-65 [Must]: On Linux, when the Secret Service reports the default collection as locked, nyckel shall call the Secret Service `Unlock` method and wait for the resulting prompt to complete.
- FR-74 [Must]: If `DBUS_SESSION_BUS_ADDRESS` fails the session-bus address rule (BR-23), then the Linux backend shall report the Secret Service as unavailable (E-11, E-17).
- FR-116 [Must] (split from FR-74 in 2.0): If FR-74 applies, then the Linux backend shall not connect to any address named in `DBUS_SESSION_BUS_ADDRESS` (NFR-10).
- FR-42 [Must] (changed in 3.0: native backends only): In the native backend, nyckel shall create, read, modify, delete and list only items in the `nyckel` namespace (BR-01). The 1Password backend is bounded by FR-240. Changed in 3.5: `fill` lists these items and reads the chosen one; a chosen 1Password reference is read as in BR-46.

Secret hygiene
- FR-43 [Must]: nyckel shall not place a secret in the arguments of any process it starts.
- FR-44 [Must]: nyckel shall not place a secret in its own environment or in the environment of any process it starts.
- FR-45 [Must]: nyckel shall not write a secret to any file outside the backend's own storage, including release records and temporary files.
- FR-46 [Must]: nyckel shall not write a secret to stderr.
- FR-117 [Must] (split from FR-46 in 2.0): nyckel shall write a secret to stdout only as a release (FR-21).
- FR-47 [Must]: nyckel shall overwrite with zero bytes every buffer allocated by its own code that held a secret (including the answers of FR-177 and FR-178) before the buffer is released, on the success path and on every error path. Memory inside OS libraries (Security.framework, libsecret, D-Bus) is outside this requirement. Changed in 3.5: this covers the buffers of `fill` (FR-288).
- FR-179 [Must] (split from FR-47 in 2.0): nyckel shall overwrite with zero bytes every buffer allocated by its own code that held a terminal answer (FR-27) before the buffer is released, on the success path and on every error path.
- FR-48 [Must]: In askpass mode, nyckel shall set its core-dump size limit to 0 before reading a secret. Failure: FR-86, FR-87.
- FR-180 [Must] (split from FR-48 in 2.0): In `add` and `set`, nyckel shall set its core-dump size limit to 0 before reading a secret. Failure: FR-92. Changed in 3.5: the same holds for `fill`, before its first store access (FR-287).
- FR-75 [Must]: On Linux, in askpass mode, nyckel shall deny non-root processes of the same user read access to its memory, from before it reads a secret until it exits. Failure: FR-86, FR-87.
- FR-181 [Must] (split from FR-75 in 2.0): On Linux, in `add` and `set`, nyckel shall deny non-root processes of the same user read access to its memory, from before it reads a secret until it exits. Failure: FR-92. Changed in 3.5: the same holds for `fill` on Linux (FR-287).
- FR-92 [Must]: If, in `add` or `set`, the process hardening (FR-180, FR-181) fails, then nyckel shall exit 1 (E-43).
- FR-182 [Must] (split from FR-92 in 2.0): If, in `add` or `set`, the signal handlers of BR-20 cannot be installed, then nyckel shall exit 1 (E-43).
- FR-118 [Must] (split from FR-92 in 2.0): If FR-92 or FR-182 applies, then nyckel shall exit before writing the prompt of FR-35 and before reading input.
- FR-100 [Must] (split from FR-92 in 1.8): If FR-92 or FR-182 applies, then nyckel shall store nothing.
- FR-76 [Should]: In askpass mode and in `add` and `set`, nyckel shall ask the operating system to exclude from swap every buffer that holds a secret or a terminal answer (FR-27), except the A-18 transient copy.
- FR-77 [Should]: If the operating system refuses a request of FR-76, then nyckel shall continue as if the request had succeeded, without a stderr line and without a change of exit status.
- FR-70 [Must]: If nyckel receives a handled signal (BR-20) while a secret is in memory, then nyckel shall zero the buffers of FR-47 before exiting, except the transient copy of A-18 (askpass mode: the buffer returned by the backend read, until its content has been copied into the signal-registered release buffer). Related: E-38; handler setup failures FR-88, FR-89, FR-182. Changed in 3.5: this covers `fill` (FR-288, BR-66); the transient copy of A-18 also exists there for a native entry.
- FR-71 [Must]: If nyckel receives a handled signal (BR-20) while it has terminal echo disabled (FR-28, FR-63), then nyckel shall restore the terminal echo state before exiting.
- FR-72 [Must]: If nyckel receives a handled signal (BR-20) in the signal-protected state of a release or of `add`/`set` (BR-22 a, b), then nyckel shall exit with status 128 plus the signal number (SIGHUP 129, SIGINT 130, SIGQUIT 131, SIGTERM 143).
- FR-80 [Must] (split from FR-72 in 1.7, extended to BR-22 c): If nyckel receives a handled signal (BR-20) in a signal-protected state (BR-22), then nyckel shall write the stderr line of BR-20 c before exiting.
- FR-81 [Must] (split from FR-72 in 1.7): If nyckel receives a handled signal (BR-20) in the signal-protected state of a release or of `add`/`set` (BR-22 a, b), then nyckel shall exit without storing or releasing the secret.
- FR-90 [Must]: If nyckel receives SIGINT as a handled signal (BR-20) during terminal delegation (BR-22 c), then nyckel shall exit with status 1.
- FR-119 [Must] (split from FR-90 in 2.0): If nyckel receives SIGHUP, SIGQUIT or SIGTERM as a handled signal (BR-20) during terminal delegation (BR-22 c), then nyckel shall exit with status 128 plus the signal number (SIGHUP 129, SIGQUIT 131, SIGTERM 143).
- FR-99 [Must] (split from FR-90 in 1.8): If nyckel receives a handled signal (BR-20) during terminal delegation (BR-22 c), then nyckel shall write nothing to stdout.
- FR-91 [Must]: If nyckel receives a handled signal (BR-20) during terminal delegation (BR-22 c), then nyckel shall zero the buffer that holds the terminal answer before exiting.

1Password entries: entry names and backend selection (v0.3, revision 3.0)
- FR-208 [Must] (A-56): nyckel shall accept as the `--pass` value a native entry name (BR-02) or a 1Password reference (BR-43), per BR-42.
- FR-209 [Must] (A-56): nyckel shall accept as the `entry` value of a rule a native entry name or a 1Password reference (BR-28 f, BR-42).
- FR-210 [Must] (A-56): nyckel shall accept as the `entry` value of a rule of the config file a native entry name or a 1Password reference (BR-28 f, BR-42; changed in 3.6).
- FR-211 [Must] (A-56): In askpass mode, nyckel shall accept as `NYCKEL_ENTRY` a native entry name or a 1Password reference (BR-24 step 3, BR-42). Exception (added in 3.6): the marker `?` of a pick run, which is not checked as a name (BR-70).
- FR-212 [Must] (A-56): When the entry of an invocation, or `NYCKEL_ENTRY` in askpass mode, is a 1Password reference, nyckel shall use only the 1Password backend for it (BR-44).
- FR-213 [Must] (A-57): If the `--pass` value starts with `op://` and violates BR-43, then nyckel shall exit 2 (E-72).
- FR-214 [Must] (A-57): If FR-213 applies, then nyckel shall write the usage message of BR-38 with the reason that starts `invalid 1Password reference:`.
- FR-215 [Must] (A-57): If the `entry` value of a rule starts with `op://` and violates BR-43, then nyckel shall fail check f of BR-28 with the reason `'<key>' is not a valid 1Password reference` (exit 10, E-57; changed in 3.6).

1Password entries: pre-flight, `explain` and `--dry-run` (v0.3, revision 3.0)
- FR-216 [Must] (A-59): In wrapper mode without `--dry-run`, when the entry of the invocation is a 1Password reference, nyckel shall perform the availability check of BR-45 a and b at step 5 of BR-14 instead of the existence check of FR-08.
- FR-217 [Must] (A-59; changed in the audit pass): In wrapper mode without `--dry-run`, nyckel shall start `op` only as `op --version` (BR-45 b). With `--dry-run` it starts no `op` (FR-218).
- FR-218 [Must] (A-59): When `explain` or `--dry-run` runs with a 1Password reference as the entry, nyckel shall perform the lookup of BR-45 a as step 5 without starting `op` (BR-45 c).
- FR-219 [Must] (A-65): If the availability check fails (BR-45 d), then nyckel shall exit 5 (E-73, E-74), in mapping mode too, where pass-through is not chosen after it (BR-40 e).
- FR-220 [Must]: If FR-219 applies, then nyckel shall write the stderr line `nyckel: 1Password unavailable: <cause>`, with the cause of BR-45 d.

1Password entries: the read in askpass mode (v0.3, revision 3.0)
- FR-221 [Must] (A-58): When BR-24 reaches step 5 for a 1Password entry, nyckel shall start `op`, found through the `PATH` of the askpass process, with exactly the arguments `read`, `--no-newline` and the reference (BR-46 a).
- FR-222 [Must]: nyckel shall start the `op read` child with its stdin connected to `/dev/null` (BR-46 b).
- FR-223 [Must]: nyckel shall connect the stdout and the stderr of every `op` child to pipes that only nyckel reads (BR-45 b, BR-46 b).
- FR-224 [Must] (A-63): nyckel shall start every `op` child with the environment of BR-47.
- FR-225 [Must] (contract change 27): nyckel shall hold the bytes read from the stdout of the `op read` child only in buffers that FR-47, FR-70 and FR-76 cover, with no transient copy outside them.
- FR-226 [Must] (A-58; split in the audit pass, see FR-243): When the `op read` child exits 0 within the read timeout and its stdout reaches end of file after at most 1024 bytes, nyckel shall remove one trailing LF from those bytes, if present (BR-46 d).
- FR-243 [Must] (A-58, split from FR-226): nyckel shall use the bytes that remain after FR-226 as the secret if they satisfy BR-07 (BR-46 d).
- FR-227 [Must]: If the stdout of the `op read` child exceeds 1024 bytes, then nyckel shall end the child (BR-46 e) without reading its stdout further (E-78).
- FR-228 [Must]: If FR-227 applies, or the bytes of FR-226 violate BR-07, then nyckel shall perform the abort action (BR-13) with the reason `invalid secret from 1Password` (E-78).
- FR-229 [Must] (A-62): If the `op read` child has not exited, or its stdout has not reached end of file, when the read timeout ends, then nyckel shall end the child (BR-46 e) (E-77).
- FR-230 [Must]: If FR-229 applies, then nyckel shall perform the abort action (BR-13) with the reason `1Password read timed out after 60 s` (E-77).
- FR-231 [Must] (A-61; split in the audit pass, see FR-244): If the `op read` child exits with a non-zero status, then nyckel shall perform the abort action (BR-13) with the reason `1Password read failed: <cause>` (BR-46 f, E-76).
- FR-244 [Must] (A-61, split from FR-231): If the `op read` child is ended by a signal that nyckel did not send, then nyckel shall perform the abort action (BR-13) with the reason `1Password read failed: killed by signal <n>` or, when its stderr has a non-empty first line, `1Password read failed: <that line>` (BR-46 f, E-76).
- FR-232 [Must] (split in the audit pass, see FR-245; changed in 3.1): If no `op` is found through the absolute elements of the `PATH` of the askpass process (BR-46 a), then nyckel shall perform the abort action (BR-13) with the reason `1Password unavailable: op not found` (BR-46 f, E-75).
- FR-245 [Must] (split from FR-232): If `op` is found but cannot be started, then nyckel shall perform the abort action (BR-13) with the reason `1Password unavailable: cannot run op: <OS error description>` (BR-46 f, E-75).
- FR-233 [Must] (changed in the audit pass): nyckel shall have ended and reaped every `op read` child it started before it begins an abort action (BR-13) and before it exits. Exception: an `op` process that has not ended 2000 ms after SIGKILL (BR-46 e, A-78). The `op --version` child is ended per BR-45 b; on a handled signal in the wrapper it is left to end by itself (A-77).
- FR-234 [Must] (changed in the audit pass; changed in 3.1): If nyckel receives a handled signal (BR-20) in the release state (BR-22 a) while an `op read` child runs, then nyckel shall send SIGKILL to that child and wait for it to end, for at most 2000 ms, before it sends SIGTERM to R (FR-94) and before exiting (BR-46 e, E-79).
- FR-246 [Must] (added in 3.1, finding F1; A-79): If nyckel receives a handled signal (BR-20) in the release state (BR-22 a), then nyckel shall zero the buffers of FR-70 before it sends SIGKILL to a running `op read` child (FR-234) and before it sends SIGTERM to R (FR-94) (E-79).
- FR-235 [Must] (C-04): nyckel shall start at most one `op read` child per askpass invocation.

1Password entries: management commands (v0.3, revision 3.0)
- FR-236 [Must] (A-68): If `add`, `set` or `rm` receives exactly one argument and that argument starts with `op://`, then nyckel shall exit 2 (E-80).
- FR-237 [Must]: If FR-236 applies, then nyckel shall write the usage message of BR-38 with the reason `1Password entries are read-only; manage them in 1Password`.
- FR-238 [Must]: If FR-236 applies, then nyckel shall exit before accessing the backend, before starting `op`, before writing a prompt and before reading input.
- FR-239 [Must] (A-66): When `nyckel ls` runs, nyckel shall not start `op`.
- FR-240 [Must] (A-56): nyckel shall start `op` only with one of the argument lists `--version` (BR-45 b) and `read`, `--no-newline`, `<reference>` (FR-221).

Version and documentation (v0.3, revision 3.0)
- FR-241 [Should] (A-67): When the only argument is `--version` or `-V`, nyckel shall write `nyckel 0.3.0` and LF to stdout (FR-05).
- FR-242 [Should]: The user documentation (`docs/1password.md`; the README until 2026-12-29) shall contain a page "1Password entries" that states points a. to g. of BR-48.

Rationale (informative; moved out of the requirements in 1.7)
- FR-48, FR-75, FR-180, FR-181: defence in depth against tools that read process memory or crash dumps, such as crash reporters, core-dump collectors and debuggers attached from the operator's session. They do not bring malicious same-user code into the threat model (A-02).
- FR-73: OpenSSH reads at most 1023 bytes of an askpass answer (C-07), so a longer answer would reach the server cut short; the same limit applies to secrets (BR-07).
- FR-78, FR-83: an unread tail of a refused line stays in the terminal's input queue and reaches the next process that reads the terminal, such as the operator's shell, which would run it as a command.
- FR-86, FR-88: an exit 1 would make ssh send an empty password (C-07); the abort keeps the one-attempt guarantee of the Problem Statement (A-04).
- FR-80: the line tells the operator that nyckel, not the server, ended the attempt.
- FR-81: a handled signal is a request to stop; storing or releasing after it would complete an action the operator or the system has cancelled.
- FR-89, FR-98: without the handlers, a signal after the prompt was written would leave echo disabled (FR-71 cannot run) and the typed answer unzeroed (FR-91); refusing before the first write leaves the terminal unchanged.
- FR-90, FR-119: SIGINT during a terminal read is the operator pressing Ctrl-C at the prompt. It declines the prompt like end of input (E-23) and is reported as an askpass failure (exit 1); 130 stays reserved for an interruption while a secret of an entry is in memory (FR-72). SIGHUP, SIGQUIT and SIGTERM come from outside the prompt (hang-up, kill), so their 128 + n status tells the caller which signal ended nyckel.
- FR-91, FR-99: the terminal answer can be a key passphrase or a password (Terms), so it is zeroed like a secret and never written after the signal.
- FR-92, FR-100, FR-118, FR-182: without the hardening a crash during input could write the secret to a core dump; without the handlers a signal during input would leave echo disabled and the input unzeroed. Exiting before the first prompt means the operator has typed nothing.
- FR-93, FR-94: ssh waits for askpass (C-12); if askpass dies of a signal before ssh has been stopped, ssh receives no answer and sends an empty password (C-07).
- BR-20 a: an ignored signal cannot end the process, so it exposes no secret and leaves the echo state unchanged; replacing an ignore set by the caller (for example `nohup` or a background job) would turn a deliberately ignored signal into a termination.
- FR-79: none of the racing calls storing is permitted (fail closed, DN-09; E-41).
- FR-130, FR-131: in askpass mode the stdin of nyckel is the stdin of the ssh process, which can carry the data stream of `scp`, `rsync` or `git` (C-19), and its stdout is the channel of the secret; the `ssh -G` child must use neither.
- FR-132, FR-133: a broken or unrelated config file never blocks a session with an explicit `--pass` (A-27); in plain wrapper mode the destination needs no check (A-05).
- FR-140: a second entry after a failed attempt would be "try defaults until one works", a non-goal (C-04).
- FR-145, FR-146: the operator sees why a prompt of an ssh process in generic mode or in mapping mode with a matched rule was not answered from the store (A-26).
- FR-148: the `ssh -G` child is started while no secret is in memory, so it cannot inherit one.
- FR-166: a second password prompt of an ssh process that already received the secret must end in the abort of FR-23, whatever its destination; checking the record first keeps the one-attempt guarantee independent of the host check.
- FR-167: a found record means that this ssh process already had its one release, so the prompt is aborted (BR-24 step 4) without spending up to 5 s on `ssh -G`.
- FR-185: when nyckel cannot tell whether a record exists, it assumes one exists (fail closed): a second release is worse than an aborted connection.
- FR-168: the rules up to the matched rule let the host check apply first-match semantics at the prompt, so a destination that an earlier rule assigns to another entry is not answered with this entry (A-42).
- FR-184: with the lookup failed, the record cannot be trusted to be created either; handling step 4 as failed gives the abort of E-19 instead of a release without a record.
- FR-163: a secret's length narrows a guess; a terminal answer can be a passphrase; the original askpass output can be a password.
- FR-187: the shell function `ssh` passes every argument the operator types; any argument that nyckel read as its own (`-v`, `ls`, `rm x`) would change what `ssh` does, and `rm x` would delete an entry (A-48).
- FR-190, FR-202: an unmapped host must not trigger a Keychain or Secret Service unlock dialog, and pass-through reads no secret (A-38 j).
- FR-191, FR-203, FR-204: plain `ssh` started from the same shell would receive exactly this environment; removing only the `NYCKEL_*` variables under another wrapper would break that wrapper's askpass calls (A-45).
- FR-192: plain `ssh` writes no nyckel line; the operator asked for transparent behaviour.
- FR-193, FR-194: no destination can select an entry, so `ssh -G` is not needed; without a config file, `ssh` reports its own errors (A-46, A-49).
- FR-195, FR-205: with a broken config file, an `ssh -G` failure or a missing selected entry, nyckel cannot tell whether the destination is mapped; a silent fallback would make a mapped host lose its password without a message, so nyckel reports the error instead (A-50).
- FR-198 (informative): a value such as `10.0.5.7/24` names one host and a range at once; refusing it makes the operator write `10.0.5.7/32` or `10.0.5.0/24`, so a whole range is not bound by mistake (A-51).
- FR-200: a name can resolve to any address and can be registered by anyone who controls its DNS zone; only a printed numeric address is known to lie in the range (A-38 k).
- FR-212, FR-240: nyckel reads one field per password prompt; writing to, or listing, the operator's password manager would make it a general 1Password client (A-56).
- FR-213 to FR-215: a value that starts with `op://` was meant as a reference; reporting it as an invalid reference, not as an invalid native name, tells the operator which rule to fix.
- FR-216 to FR-218: an item read at pre-flight costs a second authorisation prompt per connection and puts the secret into the wrapper process; `explain` and `--dry-run` must never cause a prompt (A-59).
- FR-219: as in v0.2, pass-through is never a fallback after an error (A-50); a mapped host must not lose its password without a message because `op` is missing.
- FR-221, FR-222: `--no-newline` returns the value without LF (C-24); stdin `/dev/null` keeps `op` from consuming the data stream of `scp`, `rsync` or `git`, which is ssh's stdin (C-19), as for `ssh -G` (FR-130).
- FR-225: nyckel's own code reads the pipe, so the bytes can go straight into the signal-registered buffer; the A-18 window exists only because the native libraries return their own buffer.
- FR-227 to FR-230: an `op` that writes without bound or never ends would hold ssh (C-12) until the server's login grace time; ending it and aborting keeps the one-attempt guarantee (A-04).
- FR-231, FR-232: an exit 1 of askpass would make ssh send an empty password (C-07); the abort ends ssh before anything reaches the server (A-04, A-61).
- FR-233, FR-234: an `op` left running after nyckel has exited could still show an authorisation prompt for a connection that no longer exists, and would keep the secret in a process that nobody reads.
- FR-246: an `op` that does not die would keep the secret buffer of nyckel live for up to 2000 ms behind the SIGKILL wait; zeroing first ends that window at once, and ending `op` before SIGTERM to R still keeps `op` from outliving the connection (A-79).
- FR-235: a second read after a failure would be a second attempt in another form (C-04).
- FR-236 to FR-238: 1Password entries are managed in 1Password; refusing before any prompt keeps the operator from typing a password that would be thrown away (A-68).

Retired IDs (kept for traceability; numbers are not reused)
- FR-49, FR-50, FR-52, FR-54, FR-55, FR-59, FR-60, FR-61, FR-62: retired in 1.3, see BR-19 (success exits 0).
- FR-69: retired in 1.3, see BR-13 c (behaviour) and DN-05 (Linux pidfd mechanism).
- SC-70: retired in 1.3, see SC-69 and SC-83 (observable outcome) and DN-06 (single-write mechanism and its design-level test).
- SC-77: retired in 1.3, see SC-72 (identity check outcome) and DN-05 (design-level test).
- A-13: retired in 1.2, see BR-10 and DN-04.
- Revision 2.0 retires no ID. It narrows E-01 (contract change 1) and replaces the SC-04 rows `foo` and `get router` (now SC-113, SC-114).
- FR-127 ("If, in mapping mode, BR-29 selects no entry, then nyckel shall exit 9 (E-52)"): retired in 2.1, replaced by FR-188 and BR-40 (contract change 11). Revision 2.1 changes E-52, SC-114, SC-115, SC-116 (row "an empty file"), SC-120 (last row) and SC-125 (row 2) in place.
- Revision 3.0 retires no ID. The audit pass (2026-12-13) split FR-226, FR-231 and FR-232 (new FR-243 to FR-245) and changed FR-217, FR-233, FR-234, NFR-21, NFR-22, A-70, A-74, BR-35 b, BR-45 b, BR-46 e and f, BR-48 b and d, SC-183 to SC-185, SC-191, SC-192 and SC-201. It changes FR-06, FR-08, FR-24, FR-42, BR-01, BR-02, BR-09, BR-14, BR-21 h, BR-24, BR-28 f and g, BR-35, BR-36, BR-38, BR-40 e, E-02, E-09 to E-11, E-15 to E-18, E-57, SC-07 (note only), SC-66, NFR-04, NFR-06, NFR-10, NFR-11, NFR-12, NFR-14 and DN-12 in place (contract changes 20 to 28).
- Revision 3.1 retires no ID. It adds FR-246, SC-206 to SC-214, A-79 to A-81 and DN-18 and changes FR-232, FR-234, A-59, A-80 (Q48, Q49 answered), BR-21 (introduction, f; new items i and j), BR-45 a, BR-46 a and f, E-38, E-73, E-75, E-79, SC-93, DN-10, DN-17, the Actors row `op`, step 3 of the 1Password walk-through, the Terms row `op`, the Inputs row `op` program, the Out of Scope list and the Verification rows of BR-21, BR-45, BR-46 and FR-233/FR-234 in place (contract changes 29 to 31).
- Revision 3.3 retires no ID. It adds FR-247 to FR-253, BR-49, BR-50, E-82, SC-215 to SC-235 and NFR-26, and changes FR-121, FR-150, BR-12, BR-19, BR-26, BR-38, BR-40 a and the Inputs table.
- Revision 3.6 retires FR-139, BR-29 step 2, SC-123 and the part of A-31 about `default` (see `reqs/pick-unmatched.md`).
- A-18 (b): closed in 1.5, moved here in 1.7. In `add`/`set` the secret stays in the signal-registered input buffer until the backend write returns, including any unlock wait of FR-41/FR-65 inside the write; the only other copy is the backend's own (memory inside OS libraries, FR-47, Out of Scope).

### Business Rules
- BR-01 (changed in 3.0: native entries only): Every native entry is stored with service attribute `nyckel` and account attribute equal to the entry name. Items with any other service attribute are invisible to nyckel. 1Password entries are not stored by nyckel (A-56).
- BR-02 (changed in 3.0: defines the native entry name): A native entry name is valid if and only if it is 1 to 128 bytes long, consists only of the characters `A-Z a-z 0-9 . _ @ / + -`, and does not start with `-`. `:` is rejected so that URI-style names (`op://...`, `pass:...`) stay unambiguous; since 3.0 an entry name that starts with `op://` is a 1Password reference and is checked against BR-43 instead (BR-42). Invalid name -> exit 2.
- BR-03: A prompt is a password prompt if and only if all of the following hold, otherwise it is an other prompt:
  a. `SSH_ASKPASS_PROMPT` is unset or empty.
  b. Let P be the prompt with trailing space, tab, CR and LF removed and, if present, one leading prefix of the form `(<X>) ` removed, where X contains `@` and no `)`.
  c. P, compared ASCII-case-insensitively, has one of these forms: (1) exactly `password:`; (2) `<X>'s password:` where X is non-empty, contains `@` and contains no whitespace; (3) `password for <X>:` where X is non-empty, contains `@` and contains no whitespace, `'` or `"`.
  Password prompt examples: `admin@10.0.0.1's password: `, `(admin@10.0.0.1) Password: `, `Password:`, `Password for admin@fw.lan:`.
  Other prompt examples: `Enter passphrase for key '/home/a/.ssh/id_ed25519': `, `(admin@h) Verification code: `, `Are you sure you want to continue connecting (yes/no/[fingerprint])? `, `New password: `, `Retype new password: `, `Current password: `, `(current) UNIX password: `, `Enter admin@h's new password: `, `Password for 'https://alice@github.com': `, `Enter PIN for ED25519-SK key /k: `, any prompt with `SSH_ASKPASS_PROMPT=confirm` or `none`.
- BR-04: The requesting process R is the bound ssh process if and only if all of the following hold:
  a. The executable file name of R (BR-16) is `ssh`. argv[0] and the kernel's process name are never used.
  b. `NYCKEL_WRAPPER_PID` contains a decimal PID W, and `NYCKEL_WRAPPER_START` contains a start time S_W (BR-15).
  c. R equals W, or W is reached by following parent PIDs (BR-16) upward from R in at most 64 steps (R's parent is step 1).
  d. The start time (BR-15) of the process with PID W equals S_W.
  e. If R differs from W, no process on the parent chain from R's parent up to and including W has executable file name `ssh` (BR-16). Exception (added in 3.6): a password prompt of a pick run (BR-71).
  f. If any process information needed for a. to e. is unreadable (BR-16), R is not bound.
  g. When BR-32 a applies (generic mode; mapping mode with a matched rule), the host check of BR-32 passes, or a release record for R already exists (BR-32 g). It is evaluated only for a password prompt and only when a. to f. hold; other prompts are delegated whether or not R is bound (FR-25, FR-27).
- BR-05: A release record identifies a requesting process by the triple (boot ID (BR-18), PID, start time (BR-15)). At most one release occurs per triple, also when two askpass invocations for the same triple are concurrent.
- BR-06: A prompt is a host-key confirmation prompt if, with trailing whitespace removed, it ends with `(yes/no)?` or `(yes/no/[fingerprint])?`, or starts with `Please type 'yes', 'no' or the fingerprint`.
- BR-07: A secret is valid if and only if it is 1 to 1023 bytes long and contains no NUL (0x00), CR (0x0D) or LF (0x0A) byte (reason: C-07). Invalid secret -> exit 8, nothing stored.
- BR-08: The OpenSSH version is the first match of `OpenSSH_<major>.<minor>` (decimal integers) in the combined stdout and stderr of `ssh -V`. The version is accepted if and only if (major, minor) >= (8, 4), compared numerically with major first. Examples: `OpenSSH_10.6p1` accepted; `OpenSSH_10.0p2` accepted; `OpenSSH_8.4p1` accepted; `OpenSSH_8.3p1` rejected; `OpenSSH_9.9p2, LibreSSL 3.3.6` accepted; `dropbear v2022.83` unrecognised.
- BR-09: Exit codes:

  | Code | Meaning | Emitted by |
  |---|---|---|
  | 0 | Success (BR-19) | management commands, `--help`, `--version`, askpass release and terminal delegation, `explain`, `--dry-run` (also when pass-through applies); `fill`: typed, or ended by the operator (3.5, BR-65) |
  | 1 | Askpass failure or abort, including SIGINT during terminal delegation (FR-90) and every failed 1Password read (E-75 to E-78; changed in 3.0); any failure not covered by another row | askpass mode; any mode, including `fill` (3.5) |
  | 2 | Usage error (including the argument forms of BR-26), invalid entry name, surplus arguments; since 3.0 also an invalid 1Password reference after `--pass` (E-72) and `add`, `set` or `rm` with a 1Password reference (E-80) | all modes |
  | 3 | Entry not found (native entries only; never for a 1Password entry, A-59) | wrapper pre-flight (also `--dry-run`), `explain`, `rm`; `fill`: nothing to offer, or the entry has vanished (3.5) |
  | 4 | Backend locked and not unlocked, or access denied (E-10; native entries only) | wrapper pre-flight, `explain`, management commands, `fill` |
  | 5 | Backend unavailable (E-11); since 3.0 also 1Password unavailable: `op` not found or not executable (E-73), `op --version` failed, timed out, unrecognised or below 2 (E-74; A-65) | wrapper pre-flight, `explain` and `--dry-run` (for 1Password the lookup only), management commands (native backend); `fill`, also a failed `op read` (3.5) |
  | 6 | `ssh` not found, version unrecognised, version below 8.4, or `ssh -V` timed out | wrapper pre-flight, `explain` |
  | 7 | Entry already exists | `add` |
  | 8 | Invalid secret input (BR-07, confirmation mismatch, end of input before a secret); since 3.5 also a stored secret that `fill` cannot type (BR-64) | `add`, `set`, `fill` |
  | 9 | No rule names the generic-mode entry (E-58). Before 2.1 also no entry for a mapping-mode destination; that case passes through now (E-52) | generic-mode pre-flight (also `--dry-run`) |
  | 10 | Config file error (BR-28, E-55 to E-57) | wrapper pre-flight, `explain`, `fill` |
  | 11 | `ssh -G` failed or timed out (BR-27 d, E-53, E-54) | wrapper pre-flight, `explain` |
  | 12 | The target pane refused or changed (added in 3.5; BR-60, E-98) | `fill` |
  | 126 | Target program found but not executable | wrapper |
  | 127 | Target program not found | wrapper |
  | 129 | SIGHUP in a signal-protected state (FR-72, FR-119) | askpass mode, `add`, `set`, `fill` |
  | 130 | SIGINT in the signal-protected state of a release or of `add`/`set`, including secret input (FR-72, E-29) | askpass mode, `add`, `set`, `fill` |
  | 131 | SIGQUIT in a signal-protected state (FR-72, FR-119) | askpass mode, `add`, `set`, `fill` |
  | 143 | SIGTERM in a signal-protected state (FR-72, FR-119) | askpass mode, `add`, `set`, `fill` |
  | relayed | Exit status of the original askpass program (FR-51) | askpass delegation |
  | other | After exec: the target program's own exit status (OpenSSH: 255 on connection or authentication error; 143 or 137 seen by the shell after an abort), also after pass-through | target program |

  Every exit status from 1 to 11, 126, 127, 129, 130, 131 or 143 that nyckel determines itself comes with at least one stderr line starting with `nyckel: `. When nyckel relays the original askpass program's exit status (FR-51), it writes nothing to stderr except debug lines (BR-35) when `NYCKEL_VERBOSE` is `1` and, when BR-32 a applies (generic mode, mapping mode with a matched rule), the host-check line of FR-145 or FR-146. "Wrapper pre-flight" includes `--dry-run`.
- BR-10: Release-record storage:
  a. Records are kept in a per-user record directory. The directory lies under `XDG_RUNTIME_DIR` when that variable holds an absolute path; otherwise under `TMPDIR` when that holds an absolute path; otherwise under the system temporary directory. Exact names are in DN-04.
  b. nyckel creates the record directory with mode 0700 if it does not exist. Record creation fails if the record directory itself (its final path component, examined without following a symbolic link) is a symbolic link, is not owned by the operator, or grants any group or other permission. Symbolic links in parent components, such as `/var` -> `/private/var` on macOS, are permitted.
  c. A record holds the identity of BR-05 and the entry name, never a secret. It is at most 256 bytes, and only the operator can read or write it.
  d. During every askpass invocation, nyckel deletes a record only when its process is affirmatively gone, that is, if and only if one of the following holds: (1) the operating system reports that no process with the record's PID exists; (2) the process with that PID has a start time (BR-15) different from the record's; (3) the record's boot ID differs from the current boot ID (BR-18), both being readable and non-empty. If the process lookup is inconclusive (any other failure, such as permission denied, resource exhaustion or unparsable data) and (3) does not hold, the record is kept (fail closed: deleting the record of a live process would allow a second release, BR-05). A record whose file name does not parse is kept. If the record directory fails the checks of b., no record is deleted. "No such process" is defined per platform in DN-04.
- BR-11: One wrapper invocation uses exactly one entry (the `--pass` value, or in mapping mode the entry selected by BR-29), except pass-through, which uses none (BR-40). In askpass mode nyckel reads only the entry named by `NYCKEL_ENTRY`. Changed in 3.6: in a pick run the entry is the chosen one, one for each ssh process, and not the value of `NYCKEL_ENTRY`.
- BR-12: Reserved words that never select askpass mode: `ls`, `-h`, `--help`, `-V`, `--version`, `--ssh`, `--eval` (added in 3.3, FR-250). These are the single-argument invocations that are valid outside askpass mode and cannot be a mapping-mode destination (`--ssh` alone is the proxy form without ssh arguments, FR-186). Every other single argument, including `add`, `set`, `rm`, `--pass`, `--pass=<entry>`, `explain`, `-v`, `--dry-run` and a destination such as `myhost`, selects askpass mode when `NYCKEL_ENTRY` is non-empty (FR-01); it is then classified as a prompt (BR-03), for these examples as an other prompt, and delegated (FR-25, FR-27, FR-29). A single-argument mapping-mode invocation in the bare form in an environment where `NYCKEL_ENTRY` is set therefore does not connect (A-22). An invocation in the proxy form has either at least two arguments or only the reserved word `--ssh`, so it never selects askpass mode (A-48).
- BR-13: The abort action, performed in this order, with SIGINT, SIGTERM, SIGHUP and SIGQUIT blocked from before a. until the exit of g. (FR-93):
  a. Write one stderr line `nyckel: <reason> (entry '<entry>'); aborting connection`, where `<entry>` is the value of `NYCKEL_ENTRY` in display form (BR-21, including g). In a pick run `<entry>` is the chosen entry; before a choice the part in parentheses is left out (changed in 3.6, BR-77).
  b. Close stdout without writing to it.
  c. Identity check: R still matches only if the askpass process's parent PID equals R and R's start time (BR-15) equals the value read for FR-20 (FR-105). If R does not match, write `nyckel: ssh process <R> already gone; no signal sent` to stderr and continue with g.
  d. Send SIGTERM to R.
  e. Poll every 50 ms for at most 2000 ms. R counts as terminated as soon as the identity check of c. fails.
  f. If R has not terminated after 2000 ms and the identity check of c. still passes, send SIGKILL to R.
  g. Exit 1.
  If sending a signal in d. or f. fails, nyckel writes `nyckel: could not stop ssh process <R>: <error>` to stderr and continues with g.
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

  Changed in 3.0: for a 1Password entry (BR-44), step 5 is the availability check of BR-45 instead of the existence check: without `--dry-run`, in plain wrapper mode, mapping mode and generic mode, the lookup and the version check (BR-45 a, b; FR-216); with `--dry-run` and in `explain`, the lookup only (BR-45 c; FR-218). Step 5 never reads the item and never causes an unlock request or a 1Password authorisation prompt. A failed availability check ends the run with exit 5 (FR-219), also where mapping mode would otherwise pass through (BR-40 e).

  Changed in 3.6: in a pick run (BR-69) step 5 is not performed, and step 6 is the exec with the environment of BR-70 and the ssh arguments unchanged, or its report (BR-74).
- BR-15: Start time of a process: the creation time of the process as reported by the operating system, at the operating system's native resolution, in a textual form fixed per platform (DN-01). A process keeps its start time across exec, so the wrapper's start time equals the target program's. Two start times are equal if and only if their textual forms are byte-identical. Both are always produced the same way on the same platform, so no unit conversion occurs.
- BR-16: Process information:
  - The executable path of a process is the path of its executable file as reported by the operating system (sources: DN-02). If the operating system marks the file as deleted, the marker is removed. The executable file name is the last path component of that path.
  - The parent PID is the value the operating system reports.
  - Process information is unreadable when the operating-system query fails (process gone, permission denied, including Linux processes marked non-dumpable) or returns a value that cannot be parsed.
- BR-17: A path value resolves to the nyckel executable if and only if its canonical path equals the canonical path of the running nyckel executable. The canonical path is taken after `PATH` lookup when the value contains no `/`, with all symbolic links resolved. A value that cannot be resolved does not resolve to the nyckel executable.
- BR-18: Boot ID: a value that identifies the current boot of the machine, differs between boots, and stays the same for the whole boot, also when the wall clock is changed (sources: DN-03).
- BR-19: Success exit: when nyckel completes any of the following without error, it exits 0: usage text (FR-04), version (FR-05), `explain` when every pre-flight step passes, also when pass-through applies (FR-152), `--dry-run` when steps 1 to 5 and, in generic mode, the command lookup pass, also when pass-through applies (FR-157), release (FR-21), terminal delegation (FR-27), notification (FR-29), `add` (FR-31), `set` (FR-32, FR-110), `rm` (FR-33), `ls` (FR-34). Since 3.3 also the output of `--eval` (FR-247).
- BR-20: Signals in a signal-protected state (BR-22; FR-70 to FR-72, FR-80, FR-81, FR-90, FR-91, FR-119):
  a. SIGINT, SIGTERM, SIGHUP and SIGQUIT are handled signals, except a signal whose disposition was "ignore" (SIG_IGN) when nyckel started. Such a signal stays ignored for the whole run: it does not end nyckel and does not trigger FR-70 to FR-72, FR-80, FR-81, FR-90, FR-91 or FR-119.
  b. When a signal-protected state (BR-22) ends, nyckel restores the disposition each handled signal had before that state began.
  c. The stderr line of FR-80 is `nyckel: terminated by SIGHUP`, `nyckel: interrupted by SIGINT`, `nyckel: terminated by SIGTERM` or `nyckel: terminated by SIGQUIT`, matching the signal.
- BR-21: Display form of a prompt (FR-29, FR-53) and of the entry name in the abort line (BR-13 a). The prompt text can come from the remote server (keyboard-interactive), and `NYCKEL_ENTRY` is not validated before the abort line (E-18), so control characters that could move the cursor, clear or overwrite text already on the screen, or start a terminal control sequence are made visible; since 3.1 so are format characters that can reorder, hide or join text (i.) and the line and paragraph separators (j.). TAB and LF are kept in prompts so that a prompt keeps its layout; a server can therefore still start a new line that looks like a local prompt, but cannot change or hide text already shown:
  a. A byte sequence that is not valid UTF-8 is replaced by U+FFFD, one per maximal invalid subsequence.
  b. TAB (U+0009) and LF (U+000A) are kept.
  c. Every other C0 control (U+0000 to U+001F) is shown in caret form: `^` followed by the character whose code is the control's code plus 0x40 (NUL `^@`, BEL `^G`, CR `^M`, ESC `^[`).
  d. DEL (U+007F) is shown as `^?`.
  e. A C1 control (U+0080 to U+009F) is shown as `?`.
  f. (changed in 3.1) Every other character is kept, except the characters of i. and j.
  g. In the abort line (BR-13 a), LF is also shown in caret form (`^J`), so that the diagnostic stays one line.
  h. The diagnostics, debug lines and reports of v0.2 (FR-145, FR-146, BR-27 d, BR-28 g, BR-35, BR-36) show entry names, paths, patterns, users, hostnames, prompts and causes in display form, including g. Changed in 3.0: so do the diagnostics, abort reasons and debug lines of the 1Password backend (FR-220, BR-45 d, BR-46 f, BR-35), including the `op` path, the `op --version` text and the first line of `op`'s stderr.
  i. (added in 3.1; A-80) A character of Unicode general category Cf (format), as assigned in Unicode 17.0, is shown as `?`, like a C1 control (Q48). These are the 170 code points U+00AD, U+0600 to U+0605, U+061C, U+06DD, U+070F, U+0890 to U+0891, U+08E2, U+180E, U+200B to U+200F, U+202A to U+202E, U+2060 to U+2064, U+2066 to U+206F, U+FEFF, U+FFF9 to U+FFFB, U+110BD, U+110CD, U+13430 to U+1343F, U+1BCA0 to U+1BCA3, U+1D173 to U+1D17A, U+E0001 and U+E0020 to U+E007F. They include the bidi controls (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), the zero-width characters (U+200B to U+200D, U+2060, U+FEFF), the soft hyphen U+00AD and the tag characters. Examples: `a` U+202E `b` -> `a?b`; U+2065 (unassigned) and U+202F (a space separator) are kept.
  j. (added in 3.1; A-80) The line separator U+2028 and the paragraph separator U+2029 (general categories Zl and Zp) are shown as `?`, like the characters of i. (Q49), because some terminals start a new line at them. TAB and LF are C0 controls (Cc), not Cf, Zl or Zp: b., c. and g. still decide them.
  Prompt classification (BR-03, BR-06) and the argument passed to the original askpass (FR-25) use the raw prompt bytes, never the display form.
- BR-22: Signal-protected states, in which nyckel catches handled signals (BR-20):
  a. Release: from the successful signal-handler setup that follows the binding decision (FR-20) for a password prompt from the bound ssh process and precedes the release-record creation (FR-22), until the release (FR-21) has completed or an abort (BR-13) begins. In this state a handled signal also ends R (FR-94). In a pick run this state begins before the wait for the terminal lock (changed in 3.6, BR-80).
  b. `add`/`set`: from the signal-handler setup that follows the process hardening (FR-180, FR-181) and precedes the first prompt of FR-35 or the first read of stdin (FR-36), until the backend write has returned.
  c. Terminal delegation: from the signal-handler setup directly after `/dev/tty` has been opened for FR-27 or FR-29, until the answer has been written to stdout (FR-27), the notice has been written to `/dev/tty` (FR-29), or the delegation has failed. In a pick run this state begins before the wait for the terminal lock (changed in 3.6, BR-80).
  d. `fill` (added in 3.5): from the signal-handler setup that follows the pane check (BR-62) until nyckel has cleaned up (FR-289, BR-66).
  Outside these states and outside an abort, SIGINT, SIGTERM, SIGHUP and SIGQUIT keep the disposition nyckel inherited. Every abort (BR-13), including those of FR-86 and FR-88, runs outside the signal-protected states, with the handled signals blocked (FR-93).
- BR-23: Session-bus address rule (FR-74): `DBUS_SESSION_BUS_ADDRESS` passes if and only if it is unset, empty, or a `;`-separated list of one or more addresses that all start with `unix:`.
- BR-24: Order of the askpass checks for a password prompt from the bound ssh process. The binding decision, including the host check of BR-04 g when BR-32 a applies (generic mode, mapping mode with a matched rule), precedes these checks (FR-148). The first check that fails decides; no later step runs:
  1. Process hardening (FR-48, FR-75): failure -> FR-86 (E-42).
  2. Signal-handler setup (BR-22 a): failure -> FR-88 (E-45).
  3. `NYCKEL_ENTRY` against BR-42 (changed in 3.0; was BR-02): violation -> FR-24 (E-18). When BR-32 a applies, an invalid name fails the host check first (E-59), unless a release record already exists (BR-32 g); only in that case does this step decide. Changed in 3.6: the marker `?` of a pick run is not checked here; such a prompt follows BR-72.
  4. Release-record creation (FR-22): an existing record -> FR-23 (E-14); a failed lookup of BR-32 g (FR-184) or any other failure -> FR-58 (E-19).
  5. Backend read: failure -> FR-24 (E-15 to E-17). Changed in 3.0: for a 1Password entry the backend read is the 1Password read of BR-46 (at most one `op read` child, FR-235); failure -> FR-24 with the reasons of BR-46 f (E-75 to E-78).
  Then the release (FR-21).
- BR-25: Config file location: `$XDG_CONFIG_HOME/nyckel/config.toml` when `XDG_CONFIG_HOME` is set and starts with `/`; otherwise `$HOME/.config/nyckel/config.toml` when `HOME` is set and starts with `/`; otherwise there is no location and BR-28 a applies. The rule is the same on macOS and Linux; no option or other variable changes the location.
- BR-26: Argument forms when FR-01 does not apply. The nyckel options are the leading arguments that are `-v` or `--dry-run`, each at most once; A is the first argument after them.
  a. Help, version, management (v0.1 forms, no nyckel options): `-h` or `--help` alone (FR-04); `-V` or `--version` alone (FR-05); `add`, `set` or `rm` with one entry name, `ls` alone (FR-03; errors FR-37, FR-113); since 3.5 `fill` with `--pane <pane_id>` once and `--no-enter` at most once, in any order (BR-57).
  b. Plain wrapper mode with `--pass`: A is `--pass` followed by an entry name, or `--pass=<entry>`, followed by at least one argument, the first of which is not `--` (FR-02).
  c. Generic mode: as b., but the argument after the entry is `--`, followed by at least one argument (FR-02, FR-10).
  d. `explain`: the nyckel options are none or `-v`, A is `explain`, and at least one argument follows (FR-122).
  e. Mapping mode, bare form: A is none of the words listed in FR-121 (FR-121).
  f. Mapping mode, proxy form (A-48): the nyckel options are none, `-v`, `--dry-run` or both; A is `--ssh`, followed by zero or more arguments, every one of which is an ssh argument (FR-186, FR-187). nyckel interprets no argument after `--ssh`, so none of them is a usage error; `--ssh` alone is valid (E-68).
  g. Shell code (added in 3.3; `reqs/shell-setup.md`): no nyckel options; `--eval`, then `fish`, `bash` or `zsh`, then nothing or `--no-git` (FR-247). Every other use of `--eval` in this position, and `--eval` as the first argument after a `--pass` entry (which b. excludes), is a usage error (E-82).
  Every other argument list is a usage error (FR-123): no argument, or only nyckel options (E-50); a nyckel option given twice (E-50); nyckel options before a form of a. (E-50); `--dry-run` with `explain` (E-50); `explain` without a following argument (E-50); A is `--` (E-51); `--pass` without a value (E-01); `-h`, `--help`, `-V` or `--version` followed by another argument (E-01); the v0.1 errors of b. and c. (E-02 to E-04).
- BR-27: Destination through `ssh -G`:
  a. Command: in the wrapper pre-flight, `explain` and `--dry-run`, the `ssh` executable that passed the version check (FR-07) with the arguments `-G` followed by the ssh arguments. In the host check (BR-32), R's executable path (BR-16) with the arguments `-G` followed by R's arguments without argv[0] (BR-33).
  b. Environment and working directory are those of the nyckel process (in askpass mode those of R, C-19); stdin is `/dev/null` (FR-130); stdout and stderr are read by nyckel (FR-131).
  c. Success: the child exits 0 within 5 s; its stdout is at most 1 MiB and contains exactly one line that starts with `user ` and exactly one line that starts with `hostname `; the text after `user ` and after `hostname `, up to the LF, is the user and the hostname; neither is empty and neither contains a control character (U+0000 to U+001F, U+007F). The destination is the pair (user, hostname) (C-17).
  d. Failure: the child cannot be started; it has not exited after 5 s (nyckel then sends SIGKILL and reaps it); it exits non-zero or by a signal; its stdout exceeds 1 MiB; it prints more than one `user` or `hostname` line, or a value with a control character; or a user or hostname is missing or empty, except the outcome of e. The cause, used in E-53 and FR-146, is the first applicable of: `timed out`; `output too large`; for a non-zero exit or a signal, the first line of the child's stderr if it is not empty, otherwise `exit status <n>` or `killed by signal <n>`; `ambiguous output` (more than one `user` or `hostname` line, or a control character in a value); `no user or hostname`; the operating system's error description (start failure).
  e. No destination (wrapper pre-flight, `explain` and `--dry-run` only; A-46, C-21): the child exits 0 within 5 s, its stdout is at most 1 MiB, and its stdout contains no line that starts with `user ` and no line that starts with `hostname `. The ssh arguments then name no destination, and pass-through applies (BR-40 a). In the host check (BR-32) this outcome is the failure `no user or hostname` of d.
- BR-28: Config file checks, in this order; the first failing check decides:
  a. If no location exists (BR-25), or opening the path for reading (following symbolic links) fails because the path does not exist (also for a symbolic link whose target does not exist), there is no config file: no rules (FR-136; changed in 3.6).
  b. The path is opened for reading, following symbolic links and without waiting on a FIFO (DN-15); any other open failure fails this check. The file status of the opened file, not of a second lookup of the path, shows a regular file, owned by the operator (the real user ID of nyckel) or by root, and not writable by group or others (mode bits 0o020 and 0o002 clear). This is OpenSSH's rule for `~/.ssh/config`. Read permission for group and others is allowed; the file holds no secrets.
  c. The opened file can be read and is at most 65536 bytes long.
  d. The content is valid UTF-8.
  e. The content is a valid TOML 1.0 document.
  f. Schema: the top level holds at most the key `host` (an array of tables); each `host` table holds exactly the keys `match` and `entry`, both strings; `match` is 1 to 255 bytes long and contains no control character (U+0000 to U+001F, U+007F); every `entry` is a valid entry name (BR-42; changed in 3.0: a native entry name per BR-02 or a 1Password reference per BR-43, FR-209, FR-210); there are at most 1000 `host` tables; a `match` value whose host part contains `/` satisfies BR-39 a and b. Changed in 3.5: the top level may also hold the key `entry`, an array of at most 1000 `[[entry]]` tables as in BR-58. Any other key, table or value type fails the check. Changed in 3.6: the top-level key `default` was removed and fails the check with its own reason (BR-67, E-108). Changed in 3.6: the top level may also hold the key `unmatched`, a string of BR-68 (E-109). An empty file and a file without `host` tables pass.
  g. Diagnostic for b. to f.: one stderr line `nyckel: <path>:<line>: <reason>` when the reason has a line, otherwise `nyckel: <path>: <reason>`. `<path>` is the location of BR-25. `<reason>` is one of the texts below; it contains no value, no key name other than the schema keys, and no other text taken from the file.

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
  | f. wrong value type | `'<key>' has the wrong type` (`<key>`: `host`, `match`, `entry` or, since 3.6, `unmatched`) | line of the key |
  | f. `unmatched` another string than `"ssh"` or `"pick"` (3.6, BR-68) | `'unmatched' is not "ssh" or "pick"` | line of the key |
   | f. the top-level key `default`, of any type (3.6) | the reason of BR-67 (`reqs/pick-unmatched.md`) | line of the key |
  | f. `[[host]]` without `match` or `entry` | `[[host]] without '<key>'` | line of the `[[host]]` header |
  | f. `match` empty, longer than 255 bytes, or with a control character | `'match' is empty`, `'match' is longer than 255 bytes`, `'match' contains a control character` | line of the key |
  | f. `entry` does not start with `op://` and violates BR-02 | `'<key>' is not a valid entry name` | line of the key |
  | f. `[[entry]]` without `name` (3.5) | `[[entry]] without 'name'` | line of the `[[entry]]` header |
  | f. `name` not an entry name (BR-42) (3.5) | `'name' is not a valid entry name`, or `'name' is not a valid 1Password reference` | line of the key |
  | f. second table with the same `name` (3.5) | `'name' is the same as in an earlier [[entry]]` | line of the key |
  | f. `description` empty or longer than 255 bytes (3.5) | `'description' is empty`, `'description' is longer than 255 bytes` | line of the key |
  | f. more than 1000 `[[entry]]` tables (3.5) | `more than 1000 [[entry]] tables` | line of the `[[entry]]` header |
  | f. `entry` starts with `op://` and violates BR-43 (added in 3.0, FR-215) | `'<key>' is not a valid 1Password reference` | line of the key |
  | f. more than 1000 rules | `more than 1000 [[host]] rules` | line of the 1001st `[[host]]` header |
  | f. CIDR rule: the text before the first `/` of the host part is not an address of BR-39 a | `'match' is not a valid address range` | line of the key |
  | f. CIDR rule: the text after the first `/` of the host part is not a valid prefix length (BR-39 a) | `'match' has an invalid prefix length` | line of the key |
  | f. CIDR rule: a bit is set after the prefix length (BR-39 b) | `'match' has host bits set beyond the prefix length` | line of the key |
- BR-29: Entry selection for a destination (mapping mode, `explain`):
  1. The rules are tried in file order; the first rule whose pattern matches the destination (BR-30) selects its entry (the matched rule).
  2. (Retired in 3.6.)
  3. Otherwise no entry is selected, and pass-through applies (BR-40 a, FR-188).
  Plain wrapper mode with `--pass` and generic mode do not use this selection; their entry is the `--pass` entry (FR-132, BR-31).
- BR-30: Pattern matching:
  a. `*` matches any sequence of characters, including the empty sequence; `?` matches exactly one character; every other character matches itself. There are no escapes, character classes, negations or lists. A pattern matches only a whole string. Characters are Unicode scalar values; a user or hostname that is not valid UTF-8 matches no pattern.
  b. A pattern that contains `@` is split at its last `@` into a user pattern and a host pattern. It matches a destination if the user pattern matches the user, compared case-sensitively, and the host pattern matches the hostname, compared ASCII-case-insensitively (only `A` to `Z` and `a` to `z` are folded).
  c. A pattern without `@` is a host pattern; it matches a destination with any user when it matches the hostname as in b.
  d. a. to c. apply to glob rules. A CIDR rule (BR-39) is split as in b. and c.; its user part, if any, matches as in b., and its host part matches only per BR-39 d, never as a glob.
  Examples: `admin@10.0.0.*` matches `admin@10.0.0.7` and also `admin@10.0.0.7.attacker.example` (A-38 h), not `root@10.0.0.7`; `*.LAN` matches `bob@sw1.lan`; `alice@corp@h` matches user `alice@corp` with hostname `h`; `*` matches every destination; `?@h` matches `a@h`, not `ab@h`; `h` matches `x@h`, not `x@hh`.
- BR-31: Binding: entry E is bound to destination D if and only if, among the rules of the binding data (BR-34) in order, the first rule whose pattern matches D (BR-30) names E. In generic mode the binding data holds every rule of the config file; if no rule names E, E is bound to no destination (FR-141). In mapping mode the binding data holds the rules from the first one up to and including the rule that selected the entry (FR-168), so an earlier rule that matches the destination at the prompt and names another entry makes it not bound. A matched rule that matches every destination (a host pattern `*` with a user pattern `*` or without `@`) binds the entry to every destination that no earlier rule matches; the host check then guards only against destinations that an earlier rule assigns to another entry (A-38 i). A CIDR rule binds its entry only to destinations whose hostname is a numeric address in its range (BR-39 d), never to a name; `0.0.0.0/0` or `::/0` binds it to every address of that family that no earlier rule matches (A-38 k).
- BR-32: Host check in askpass mode:
  a. Applicability: the prompt is a password prompt (BR-03), BR-04 a. to f. hold for R, and a host check is due, that is `NYCKEL_BINDING` is present in the environment (also when empty) or R differs from W (BR-04 c). This is the case in generic mode and in mapping mode with a matched rule (FR-142, FR-168). In plain wrapper mode with `--pass` R is W (BR-04 e) and the wrapper removes `NYCKEL_BINDING` (FR-143), so no host check runs. In pass-through nyckel sets no askpass variable (BR-40 c); a prompt of that `ssh` reaches askpass mode only through the variables of another wrapper, and that wrapper's binding data decides (E-70). Exception (added in 3.6): no host check runs in a pick run (BR-72).
  b. Procedure: look up whether a release record for R exists (g); if none exists, read R's arguments (BR-33), run `ssh -G` with R's executable and these arguments (BR-27 a), and look up the destination in the binding data (BR-31).
  c. Pass: the entry named by `NYCKEL_ENTRY`, compared byte for byte, is bound to the destination. Not bound: the destination was determined, and no rule matches it or the first matching rule names another entry (FR-145).
  d. Undeterminable (FR-146), with cause: R's arguments are unreadable (BR-33; cause `cannot read the arguments: <OS error>` or `ssh process is gone`); `ssh -G` fails (cause of BR-27 d); `NYCKEL_BINDING` is absent while R differs from W (cause `no binding data`) or cannot be parsed (cause `invalid binding data`).
  e. A destination that is not bound or undeterminable makes R not bound (BR-04 g); the prompt is then delegated (FR-25, FR-27; A-26), unless FR-87 applies.
  f. The host check runs for each password prompt of R and keeps no state between prompts.
  g. Release-record lookup: before running `ssh -G`, nyckel checks, without creating, changing or deleting a record, whether a release record for R's identity (BR-05) exists (FR-166). The result is "none" only when the record directory or the record does not exist; then the host check runs. If a record exists, or the lookup fails for any other reason (the record directory fails BR-10 b, permission denied, I/O error), condition g of BR-04 counts as passed without the host check (FR-167 for a record, FR-185 for a failed lookup), and BR-24 aborts the prompt: an existing record at step 4 (FR-23, E-14), a failed lookup at step 4 as a failed record creation (FR-184, FR-58, E-19), unless an earlier step of BR-24 aborts it.
- BR-33: Arguments of R: nyckel reads R's argument list from the operating system (mechanism DN-11; basis C-20). The list is unreadable when the query fails, returns no argument or cannot be parsed, or when, after the read, the parent PID of nyckel is no longer R. argv[0] is not used; the executable is R's executable path (BR-16).
- BR-34: Binding data: in generic mode the wrapper writes to `NYCKEL_BINDING` every rule of the config file as read at wrapper start, as (pattern, entry) pairs in file order (FR-142); in mapping mode with a matched rule it writes the rules from the first one up to and including the matched rule, in file order (FR-168). It writes nothing else (encoding DN-12). Askpass mode reads the binding data only from this variable (FR-135). A value that does not follow the encoding cannot be parsed (BR-32 d). The value never holds a secret: the config file has no other keys (BR-28 f). A CIDR rule is written with its `match` value unchanged; askpass mode applies BR-39 to it, so a CIDR rule that violates BR-39 a or b makes the value unparsable (A-54). Binding data that holds at least one CIDR rule is marked with format version `2`, so that an askpass that knows only version `1` rejects it (BR-32 d) instead of reading the CIDR rule as a glob; binding data without a CIDR rule keeps version `1` (DN-12, A-54).
- BR-35: Debug lines. Each starts with `nyckel: debug: `, is one line, shows values in display form (BR-21 h), and is written in addition to, never instead of, the other stderr lines. A failed write is ignored (FR-164).
  a. Wrapper pre-flight, `explain`, `--dry-run` (FR-158): one line per step reached, in this order:
     1. `ssh: <ssh executable path>: OpenSSH <major>.<minor>`
     2. `config: <path>: <n> rules` (changed in 3.6), `config: <path>: not found`, `config: no location`, or `config: not read (--pass)` Changed in 3.6 as well: the first form is `config: <path>: <n> rules, unmatched: ssh` or `... pick` (BR-74).
     3. `destination: <user>@<hostname>` (mapping mode, `explain`; not written when step 4 is skipped (FR-193, FR-194) or `ssh -G` reports no destination (BR-27 e))
     4. `rule: <value of the rule: line of BR-36>`, followed by the warning debug line of item 5 when BR-36 requires a `warning:` line for the rule; in generic mode instead one `binding: <path>:<line> <pattern>` line per rule that names the entry, each followed by its warning debug line when BR-36 requires one, or `binding: none`
     5. the `warning:` line of BR-36, unchanged after the `nyckel: debug: ` prefix (FR-172)
     6. `entry: <entry>`, or `entry: none` in pass-through (A-50)
     7. `host check: <value of the host check: line of BR-36>`, written when an entry is selected
     7a. (added in 3.0) for a 1Password entry, when the availability check of BR-45 has passed: `op: <op path>: version <first line of op --version>` (wrapper mode without `--dry-run`) or `op: <op path>: found, not started` (`explain`, `--dry-run`)
     8. `exec: <words as in the command: line of BR-36>` (wrapper mode without `--dry-run`, before the exec, including the pass-through exec)
  b. Askpass mode (FR-161), in this order; items 2 to 5 only for a password prompt: Changed in 3.6: the lines of a pick run are in BR-74.
     1. `prompt: password prompt: <prompt>` or `prompt: other prompt: <prompt>`
     2. when a condition of BR-04 a. to f. fails: `requester <pid>: not bound: BR-04 <letter>` (the first failing condition); items 3 to 5 are then not written
     3. when BR-32 a applies: `release record: exists`, `release record: none` or `release record: lookup failed: <cause>` (BR-32 g)
     4. when the host check runs `ssh -G`: `destination of <pid>: <user>@<hostname>: rule <n> '<pattern>' names '<entry>'`, `destination of <pid>: <user>@<hostname>: no rule matches`, or `destination of <pid>: undeterminable: <cause>` (`<n>` counts the rules of the binding data from 1)
     5. when a. to f. hold: `requester <pid>: bound` or `requester <pid>: not bound: BR-04 g`
     5a. (added in 3.0) for a 1Password entry, when the 1Password read (BR-46) has ended: one of `1Password: <op path>: exit status <n> after <ms> ms`, `1Password: <op path>: killed by signal <n> after <ms> ms`, `1Password: <op path>: timed out after 60 s`, `1Password: op not found` or `1Password: cannot run <op path>: <OS error description>`; then, when the child's stderr is not empty, `1Password: stderr: <first line of op's stderr, cut at 200 raw bytes, then in display form>`. `<ms>` is the run time of the child in whole milliseconds. No line holds the value, its length or any other byte of the child's stdout (FR-163, FR-174).
     6. `action: release`, `action: abort: <reason>`, `action: delegate: original askpass`, `action: delegate: terminal`, `action: notify: terminal`, or `action: exit 1: <reason>`
- BR-36: Report of `explain` and `--dry-run` on stdout: one `<key>: <value>` line each, values in display form (BR-21 h), in this order. A line is written only when its value was determined before the run ended; nothing is written when the run ends at step 1, 2 or 3 of BR-14, or at step 4 with an `ssh -G` failure. The report is a prediction made when the command runs: in mapping mode with a matched rule and in generic mode, the release is decided again by the host check at each password prompt (BR-32), which can differ, for example after a change of the OpenSSH configuration (A-40). Changed in 3.6: the lines of a pick run are in BR-74; it has no `backend:` and no `entry status:` line.
  1. `destination:` line: `destination: <user>@<hostname>` (mapping mode, `explain`), written when `ssh -G` determined the destination.
  2. `rule:` line: `rule: <path>:<line> <pattern>` (the matched rule; `<line>` is the line of its `[[host]]` header), `rule: none (pass-through)` (mapping mode and `explain` when pass-through applies, BR-40 a), or `rule: --pass` (plain wrapper mode with `--pass`, generic mode).
  3. `warning:` line (FR-171): directly after the `rule:` line, or after each `binding:` line, of a rule whose host pattern (BR-30 b, c) contains at least one character other than `*` and has a `*` that is not directly followed by `.` (a `*` at the end of the host pattern counts), the line `warning: host pattern '<host pattern>' has a '*' that is not followed by '.', so it also matches hostnames in other domains; prefer an exact hostname or a suffix pattern that starts with '*.', such as '*.corp.example'`. A CIDR rule (BR-39) has no host pattern and gets no `warning:` line (A-53).
  4. `binding:` line: `binding: <path>:<line> <pattern>`, generic mode only, one line per rule that names the entry, in file order.
  5. `entry:` line: `entry: <entry>`, or `entry: none` when pass-through applies.
  6. `host check:` line: `host check: each password prompt` (mapping mode with a matched rule, generic mode) or `host check: none (--pass)` (plain wrapper mode with `--pass`); written when an entry is selected.
  7. `backend:` line: `backend: macOS Keychain`, `backend: Secret Service`, `backend: test` (fake backend) or, changed in 3.0, `backend: 1Password` (a 1Password entry, BR-44), written after the existence check or the availability check (BR-45).
  8. `entry status:` line: `entry status: exists`, `entry status: not found`, `entry status: locked` (E-10) or `entry status: unavailable` (E-11), written after the existence check. Changed in 3.0: for a 1Password entry, written after the availability check: `entry status: not checked (1Password)` when `op` was found (the item is not read, A-59), or `entry status: unavailable` when it was not (E-73).
  9. `command:` line: `command: <word> <word> ...`, `--dry-run` only, written when steps 1 to 5 passed, or pass-through applies, and, in generic mode, the command lookup of FR-170 succeeded. The words are those the wrapper would execute: in plain wrapper mode the `ssh` executable path, `-o`, `NumberOfPasswordPrompts=1` and the ssh arguments; in pass-through the `ssh` executable path and the ssh arguments (FR-189); in generic mode the command and its arguments as given. A word that is empty or contains a space, TAB, `"`, `'` or `\` is enclosed in `"`, with `"` and `\` preceded by `\`.
- BR-37: Text of `docs/usage.md` (the README until 2026-12-29) for mapping mode and generic mode (FR-165; revision 2.1 adds the first section, and adds one sentence to and changes one sentence of the second, A-55). The two sections read exactly, one directly after the other (line breaks as shown):
```markdown
## Mapping mode (`nyckel user@host`)

`nyckel [ssh arguments]` picks the password entry from the `[[host]]` rules in `config.toml`:
the first rule that matches the `user@hostname` that `ssh -G` resolves from the arguments. When no
rule matches, nyckel runs `ssh` with your arguments and your environment unchanged and reads no
password: `ssh` then uses your keys, your agent or its own password prompt, as it does without
nyckel. With `unmatched = "pick"` in `config.toml` you choose an entry at the password prompt
instead. `nyckel explain <ssh arguments>` shows which rule applies. To use nyckel for every `ssh`
command, define a shell function that passes `--ssh`, for example in fish:

    function ssh; nyckel --ssh $argv; end

nyckel reads none of the arguments after `--ssh`, so `ssh -v host`, `ssh -V` and a host named
`ls` reach `ssh` unchanged. Without `--ssh`, a first argument such as `-v`, `-V`, `ls`, `rm` or
`explain` is a nyckel option or command.

Through the function, nyckel stops with its own exit status instead of running `ssh` in these
cases: 6 when `ssh` is not OpenSSH 8.4 or later, 10 when `config.toml` is invalid, and 11 when
`config.toml` has a rule or `unmatched = "pick"` and `ssh -G` fails, for example for `ssh -h` or
`ssh -p 22` without a host, or when `Match exec` or hostname canonicalisation takes longer than 5 s.

A `match` value is a pattern such as `root@*.lab.example`, or an address range such as
`root@10.0.5.0/24` or `2001:db8:5::/48`. An address range matches only a numeric address that
`ssh -G` prints, never a name. `ssh -G` prints addresses in a normalised form: `10.0.5.7`, and
IPv6 in lowercase with `::` (`2001:db8:5::7`). An IPv6 address with a zone, such as
`fe80::1%en0`, matches no range, and `::ffff:10.0.5.7` matches IPv6 ranges only.

## Generic mode (`--`): bound to hosts

`nyckel --pass <entry> -- <command> ...` runs any command that starts OpenSSH `ssh`, for example
`git` over SSH, `scp`, or a script that calls `ssh` several times. An `ssh` process that the
command starts gets the password of `<entry>` only if the first `[[host]]` rule in `config.toml`
that matches its destination names `<entry>`. The destination is the `user@hostname` that
`ssh -G` resolves from that process's own arguments, not the host named in the password prompt.
Any other `ssh` process does not get the password; its prompt goes to your original
`SSH_ASKPASS` or to the terminal. When nyckel checks a destination and it is not bound, or
cannot be determined, nyckel prints a line that says so. The `ssh` processes that `ProxyJump`
or `ProxyCommand` starts for a hop never get the password, and nyckel prints no line for them.
nyckel refuses to start (exit 9) when no rule names `<entry>`. Add a rule with `match = "*"` to
bind an entry to every host that no earlier rule matches. `nyckel user@host` without `--pass`
checks the destination of its `ssh` process in the same way when a rule selected the entry; if
that rule is `match = "*"`, every host that no earlier rule matches passes the check.

Write exact hostnames, or suffix patterns that start with `*.`, such as `*.corp.example`. A `*`
that is not followed by `.` also matches other domains: `10.0.0.*` matches
`10.0.0.1.attacker.example`, and `*corp.example` matches `evilcorp.example`. For numeric
addresses write an address range, such as `10.0.0.0/24`.

The binding protects against commands that connect to an unintended server. It binds the names
and addresses that `ssh -G` prints, not the machines behind them, and relies on OpenSSH's host-key
check: keep `known_hosts` filled and do not set `StrictHostKeyChecking` to `no` or `accept-new`.
It does not notice an OpenSSH configuration whose `ProxyCommand`, `ProxyJump` or `Match exec`
sends a bound name to another machine. It does not protect against other programs that run under
your user account: they can change the configuration or start `ssh` with nyckel themselves.
```
- BR-38 (the texts of the v0.1 code): Usage message: one stderr line `nyckel: <reason>` followed by the usage text that FR-04 writes, exit 2. Reasons:

  | Case | `<reason>` |
  |---|---|
  | No argument (E-50) | `no arguments` |
  | Only nyckel options (E-50) | `no destination after the options` |
  | A nyckel option given twice (E-50) | `option <option> given twice` |
  | nyckel options before `-h`, `--help`, `-V`, `--version`, `add`, `set`, `rm`, `ls`, `migrate` or `fill` (E-50) | `<first option> cannot be used with <word>` |
  | `--dry-run` with `explain` (E-50) | `--dry-run cannot be used with explain` |
  | `explain` without a following argument (E-50) | `explain needs ssh arguments` |
  | `--` without `--pass` (E-51, FR-124) | `generic mode needs --pass <entry>` |
  | `--pass` without a value (E-01) | `--pass needs an entry name` |
  | `-h`, `--help`, `-V` or `--version` followed by another argument (E-01) | `unrecognised arguments` |
  | Invalid entry name (E-02): a value that does not start with `op://` and violates BR-02 | `invalid entry name: use 1 to 128 characters from A-Z a-z 0-9 . _ @ / + -, not starting with '-'` |
  | `--pass` value that starts with `op://` and violates BR-43 (E-72; added in 3.0) | `invalid 1Password reference: use op://<vault>/<item>/<field> or op://<vault>/<item>/<section>/<field>, each part made of A-Z a-z 0-9 - _ . and single spaces between them, at most 512 bytes` |
  | `add`, `set` or `rm` with one argument that starts with `op://` (E-80; added in 3.0) | `1Password entries are read-only; manage them in 1Password` |
  | No argument after the entry name (E-03) | `no ssh arguments after the entry name` |
  | No argument after `--` (E-04) | `no command after --` |
  | `add`, `set` or `rm` without or with more than one entry name (E-49, E-30) | `<command> takes exactly one entry name` |
  | `ls` with an argument (E-30) | `ls takes no arguments` |
  | `--eval` without a shell, with another shell name, or `--eval=<x>` (E-82; added in 3.3) | `--eval needs a shell: fish, bash or zsh` |
  | `fill` without `--pane` (E-93; added in 3.5) | `fill needs --pane <pane_id>` |
  | `fill`: `--pane` without a valid pane ID (E-93) | `--pane needs a tmux pane ID such as %3` |
  | `fill`: any other argument (E-93) | `fill takes only --pane <pane_id> and --no-enter` |
  | `fill`: `--pane` or `--no-enter` given twice (E-93) | `option <option> given twice` |
  | Anything after the shell of `--eval` other than one `--no-git` (E-82; added in 3.3) | `--eval takes a shell and at most --no-git` |
  | nyckel options before `--eval` (E-82; added in 3.3) | `<first option> cannot be used with --eval` |
  | `--eval` as the first ssh argument after `--pass` (E-82; added in 3.3) | `--pass cannot be used with --eval` |

  `<option>`, `<first option>` and `<word>` are `-v`, `--dry-run` or the command word as given; `<entry>` and `<command>` are literal text and the given command word. No reason repeats any other argument (E-30).
- BR-39 (A-51 to A-53): CIDR rules. A rule whose host part (Terms) contains `/` is a CIDR rule; its host part is an address range.
  a. Syntax, checked in this order at the first `/` of the host part: the text before it is an address, either IPv4 (four decimal numbers from 0 to 255 separated by `.`, each without a leading zero unless it is `0`) or IPv6 (a text form of RFC 4291 section 2.2: groups of 1 to 4 hexadecimal digits in either case, separated by `:`; eight groups, or fewer groups with exactly one `::` that stands for one or more all-zero groups so that the total is eight; `::` occurs at most once; the last 32 bits, and only they, can be written in the IPv4 form above, counting as two groups), with no zone index (`%`) and no brackets; otherwise `'match' is not a valid address range`. The text after it is the prefix length: one or more of the digits `0` to `9` only (no sign), without a leading zero unless it is `0`, from 0 to 32 for an IPv4 address and from 0 to 128 for an IPv6 address; otherwise, also for an empty text or a second `/`, `'match' has an invalid prefix length`.
  b. Host bits: every bit of the address after the first <prefix length> bits is 0; otherwise `'match' has host bits set beyond the prefix length` (`10.0.5.7/24`, `2001:db8::1/64`).
  c. Numeric address: a hostname printed by `ssh -G` is a numeric IPv4 address if it has the IPv4 form of a., and a numeric IPv6 address if it has the IPv6 form of a. (so without a zone index and without brackets). `::ffff:10.0.5.7` is a numeric IPv6 address only. Every other hostname is a name, for example `10.0.5.7.attacker.example`, `fe80::1%en0`, `[::1]`, `10.0.5.7.` and `010.0.5.7`.
  d. Match: the host part of a CIDR rule matches a hostname if and only if the hostname is a numeric address of the same family as the rule's address and its first <prefix length> bits equal those of the rule's address. Addresses are compared as numbers, so the letter case and the compression of IPv6 digits do not matter. A name never matches. The user part, if the `match` value has an `@`, matches the user as in BR-30 b (glob, case-sensitive); without `@` any user matches.
  Examples: `root@10.0.5.0/24` matches `root@10.0.5.7`, and does not match `admin@10.0.5.7`, `root@10.0.6.1` or `root@10.0.5.7.attacker.example`; `2001:DB8::/32` matches `u@2001:db8::7`; `10.0.5.0/24` does not match `u@::ffff:10.0.5.7`; `fe80::/10` does not match `u@fe80::1%en0`; `0.0.0.0/0` matches every numeric IPv4 address and no name. Invalid: `10.0.5.0/33`, `10.0.5.0/`, `10.0.5.0/024`, `10.0.5.*/24`, `010.0.5.0/24`, `[2001:db8::]/32`, `fe80::%en0/64`, `db/1`.
- BR-40 (A-44 to A-50): Pass-through.
  a. Applicability: in mapping mode (bare or proxy form), also with `--dry-run`, and for the report of `explain`, after steps 1 to 3 of BR-14 have passed, pass-through applies when (1) the ssh argument list is empty (FR-193); (2) the config file yields no rules (FR-194; not for `explain`); (3) `ssh -G` reports no destination (BR-27 e); or (4) BR-29 selects no entry. Changed in 3.6: (2) and (4) do not apply to a pick run (BR-69).
     Added in 3.3: pass-through also applies when (5) the invocation is a command of a wrapper (BR-50, `reqs/shell-setup.md`). This is decided after step 2 of BR-14, before the config file is read, also for `explain`.
  b. Target: the `ssh` executable that passed the version check (FR-07, FR-09), with the ssh arguments unchanged and nothing added (FR-189).
  c. Environment: the environment of nyckel, unchanged; no variable is set, changed or removed, including `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE` and every `NYCKEL_*` variable (FR-191, FR-203, FR-204). Started under another nyckel wrapper, the `ssh` keeps that wrapper's variables and is subject to its binding like any other `ssh` process (BR-04, BR-32; E-70).
  d. No backend access (FR-190, FR-202, FR-103); no `NYCKEL_BINDING` is written; nothing is written to stdout or stderr without `-v` (FR-192).
  e. Never a fallback: a failure at steps 1 to 4 of BR-14 ends nyckel with its status (2, 6, 10 or 11), and an entry that a rule selected but that does not exist ends it with 3 (E-09); changed in 3.0: a selected 1Password entry whose availability check fails ends it with 5 (FR-219, E-73, E-74); pass-through is not chosen after a failure (FR-195, FR-205, E-71).
- BR-41 (A-55; content, not exact text; checked by inspection): The guidance for devices with changing addresses (FR-201) covers these points:
  a. Situation: devices, such as embedded Linux on DHCP, whose addresses are not known in advance, that share one user and password and cannot hold SSH keys.
  b. Prefer names: when the devices announce a name through mDNS (`<name>.local`) or register it in DNS through DHCP, write a suffix rule with the user, such as `root@*.local` or `root@*.lab.example`. Any machine on the local network can claim an mDNS name, so the host-key check of d. is still needed.
  c. Otherwise write an address range with the user that is not wider than the DHCP pool, such as `root@10.0.5.0/24`, not `root@10.0.5.*`.
  d. Host keys for reused addresses: give the range an OpenSSH `Host` block (for example `Host 10.0.5.* *.local`) with `UserKnownHostsFile` set to a separate file for these devices and `CheckHostIP no`; when a device is replaced, remove its old key from that file with `ssh-keygen -R <address> -f <file>`; never set `StrictHostKeyChecking no` or `accept-new` for the range, because then any machine that obtains an address in the range receives the password (A-38 e, k).
- BR-42 (A-56; revision 3.0): Entry names. An entry name is valid if and only if it is a valid native entry name (BR-02) or a valid 1Password reference (BR-43). A value that starts with the five bytes `op://` is checked against BR-43 only; every other value against BR-02 only. The two forms cannot overlap, because BR-02 excludes `:`. Places that take an entry name: `--pass` (FR-208), `entry` of a rule of the config file (FR-209, FR-210), `NYCKEL_ENTRY` (FR-211), the entry of a binding record (DN-12). `add`, `set` and `rm` take native entry names only (FR-236). Exception (added in 3.6): `NYCKEL_ENTRY` = `?` marks a pick run and is not checked as a name (BR-70).
- BR-43 (A-57; revision 3.0): 1Password reference grammar, a subset of `op`'s (C-23):
  a. It starts with the five bytes `op://` (lowercase).
  b. The rest consists of 3 or 4 segments separated by `/`: `<vault>/<item>/<field>` or `<vault>/<item>/<section>/<field>`.
  c. Each segment is 1 or more characters from `A-Z a-z 0-9 - _ .` and the space (0x20); a space is allowed only between two characters that are not spaces, so a segment neither starts nor ends with a space and holds no two consecutive spaces.
  d. Any other byte makes the reference invalid, in particular `?` (query parameters), `$` (variable expansion), `%`, `:` after the scheme, `@`, TAB and every other control character, and every byte above 0x7E.
  e. The whole reference, `op://` included, is at most 512 bytes long.
  f. nyckel compares references byte for byte, without case folding, wherever it compares entry names (BR-31, BR-32 c, E-58), although `op` treats them case-insensitively (C-23).
  Valid: `op://Infra/router/password`, `op://a/b/c` (10 bytes, the shortest), `op://Private/Core switch/admin/password`, `op://xg4r2kq7vmtc3ahzbn5duj6wpe/ycm3ahdqkzf7nb2xstw5p4gjre/password` (IDs), a reference of exactly 512 bytes. Invalid: `op://Infra/router` (2 segments), `op://Infra/router/admin/x/password` (5 segments), `op://Infra//password` (empty segment), `op://Infra/ router/password` (leading space), `op://Infra/router /password` (trailing space), `op://Infra/core  switch/password` (two spaces), `op://Infra/router/password?attribute=otp`, `op://$VAULT/router/password`, `op://Infra/rötuer/password` (non-ASCII), `op://Infra/router/pass\tword`, a reference of 513 bytes. `OP://Infra/router/password` and `op:/Infra/router/password` do not start with `op://`, so they are checked against BR-02, which they violate (`:`).
- BR-44 (A-56; revision 3.0): Backend selection. A 1Password reference selects the 1Password backend; a native entry name selects the native backend of the platform (the fake backend in a `test-backend` build when `NYCKEL_TEST_BACKEND` is set, NFR-05). The selection depends on the entry name alone, is made once per invocation (FR-140) and has no fallback to the other backend. Pass-through selects none (BR-40).
- BR-45 (A-59, A-60, A-65; revision 3.0): Availability check of a 1Password entry (step 5 of BR-14):
  a. Lookup (changed in 3.1; A-81): nyckel searches the elements of the `PATH` of the nyckel process in their order, and only the absolute ones (starting with `/`); an empty element (a leading, trailing or doubled `:`) and a relative element (for example `.` or `bin`) are skipped, so the working directory never decides which `op` is found. The first absolute element that holds a regular file named `op` (symbolic links followed) gives the path `<element>/op`. With `PATH` unset, no `op` is found. This lookup is not the lookup of the target command (FR-10, FR-170), which stays unchanged. Examples: `PATH` `:/opt/op/bin` and `.:/opt/op/bin` find `/opt/op/bin/op` when that file exists, never `./op`; `PATH` `bin:.` finds no `op`. Failure: no `op` found (cause `op not found`), or the file found is not executable (cause `op is not executable: <path>`).
  b. Version (wrapper mode without `--dry-run` only): nyckel runs the found `op` with the single argument `--version`, stdin `/dev/null`, stdout and stderr on pipes (FR-223) and the environment of BR-47. It passes when the child exits 0 within 5 s and the first line of its stdout (up to the first LF; at most 4096 bytes of stdout are read, and when those hold no LF, the 4096 bytes are the first line) starts with `<major>.<minor>.<patch>` (decimal integers) with major >= 2. Failures and causes, the first applicable: not exited after 5 s (nyckel sends SIGKILL and reaps the child; cause `op --version timed out`); cannot be started (cause `cannot run op: <OS error description>`); non-zero exit or a signal (cause `op --version failed: <first line of its stderr, or exit status <n>, or killed by signal <n>>`); the first line does not start with that form (cause `unrecognised op version '<first line>'`); major below 2 (cause `op <major>.<minor>.<patch> is older than 2.0.0`). Every quoted text from the child (its first stdout or stderr line) is cut at 200 raw bytes first and then converted to display form, as in BR-46 f. The child runs in its own process group (like the `ssh -V` and `ssh -G` children); at the 5 s deadline nyckel sends SIGKILL to that group and reaps the child. Examples: `2.41.1` passes; `2.0.0` passes; `2.30.0-beta.01` passes; `10.1.0` passes; `1.12.4` fails as older; `op version 2` and empty output fail as unrecognised.
  c. `explain` and `--dry-run` perform a. only and start no `op` (FR-218).
  d. A failure of a. or b. ends the run with exit 5 (FR-219; A-65) and the stderr line `nyckel: 1Password unavailable: <cause>` (FR-220), cause in display form (BR-21 h); the target is not started; `explain` and `--dry-run` write the report up to `entry status: unavailable` (BR-36).
  e. The check never reads an item, never runs `op read` and never causes an authorisation prompt (A-59). It therefore never reports "not found" or "locked" (no exit 3 or 4 for a 1Password entry).
- BR-46 (A-58, A-61, A-62, A-64; revision 3.0): The 1Password read in askpass mode (step 5 of BR-24):
  a. Program and arguments (changed in 3.1): `op` resolved through the absolute elements of the `PATH` of the askpass process (which ssh passes on from the wrapper or the wrapped command, C-19) by the lookup of BR-45 a, empty and relative elements skipped, except that askpass makes no separate executable check: a found `op` that is not executable fails at the start and gives the start-failure reason of f (`cannot run op: <OS error description>`), not BR-45 a's `op is not executable`; the arguments after the program name are exactly `read`, `--no-newline` and the reference from `NYCKEL_ENTRY` (FR-221). No version check runs at this point.
  b. Child setup: stdin `/dev/null` (FR-222); stdout and stderr on pipes that nyckel reads concurrently (FR-223); no other file descriptor of nyckel open in the child; working directory that of the askpass process; environment of BR-47 (FR-224); the child stays in the session and process group of the askpass process (A-64).
  c. Bounds: nyckel reads stdout until end of file, up to 1024 bytes (FR-225); a 1025th byte ends the read (FR-227). It keeps the first 4096 bytes of stderr and reads and discards the rest until end of file, so that a full stderr pipe never blocks `op`.
  d. Success: the child exits 0 within the read timeout, its stdout reaches end of file, and the stdout bytes, after removal of one trailing LF if present, satisfy BR-07 (FR-226). These bytes are the secret; it is released per FR-21 and FR-66.
  e. Ending the child: nyckel sends SIGKILL to the `op` process only, never to its process group (A-78), when the read timeout of 60 s after the child's start ends first (FR-229; A-62), when stdout exceeds 1024 bytes (FR-227), and on a handled signal in the release state (FR-234). It then stops reading the pipes and waits for the `op` process to end, polling for at most 2000 ms, and reaps it; an `op` process still running after 2000 ms is left unreaped (A-78). A process that `op` started is never signalled: if it keeps stdout open after `op` exits, stdout does not reach end of file, the read ends at the read timeout with the reason `1Password read timed out after 60 s`, and nothing is released (FR-229). Apart from that exception no `op` child is running when the abort begins or nyckel exits (FR-233).
  f. Abort reasons (the `<reason>` of BR-13 a), the first applicable: no `op` found -> `1Password unavailable: op not found`; start failure -> `1Password unavailable: cannot run op: <OS error description>`; read timeout -> `1Password read timed out after 60 s`; stdout over 1024 bytes -> `invalid secret from 1Password`; non-zero exit or a signal that nyckel did not send -> `1Password read failed: <cause>`, where `<cause>` is the first line of the child's stderr when that line is not empty: nyckel first cuts the raw line at 200 bytes and then converts the cut bytes to display form (BR-21, including g), so the shown text can exceed 200 characters (a control byte becomes two characters, a cut UTF-8 sequence becomes U+FFFD; changed in 3.1: a character of BR-21 i or j, two to four bytes, becomes one `?`, so it never makes the text longer), otherwise `exit status <n>` or `killed by signal <n>`; exit 0 with bytes that violate BR-07 after d. -> `invalid secret from 1Password`. No reason contains a byte of the child's stdout.
  g. Every failure of a. to f. is an abort (FR-24, BR-13): the prompt is never delegated, `op` is never started a second time (FR-235), and no other backend is tried (BR-44).
- BR-47 (A-63; revision 3.0): Environment of every `op` child (BR-45 b, BR-46 b): the environment of the nyckel process with `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE` and every variable whose name starts with `NYCKEL_` removed. Every other variable, including every variable whose name starts with `OP_` (C-27), is passed unchanged. No variable is added.
- BR-48 (revision 3.0; content, not exact text; checked by inspection): The page "1Password entries" (FR-242) states:
  a. The two reference forms `op://<vault>/<item>/<field>` and `op://<vault>/<item>/<section>/<field>`, the allowed characters and the 512-byte limit of BR-43, that a name with other characters is written as its 1Password ID, that a reference with spaces is quoted in the shell, and that nyckel compares references with their letter case as written.
  b. Where a reference can be used: after `--pass`, and as `entry` of a rule; that the host binding and the host check work for references as for other entry names (changed in 3.6).
  c. The prerequisites: `op` version 2 or later on `PATH`, and the 1Password desktop app with the CLI integration turned on (or another `op` sign-in that the operator has set up); the `OP_*` variables reach `op` unchanged (BR-47).
  d. When 1Password is asked: at the password prompt only. `explain` and `--dry-run` do not ask 1Password: they check only that `op` is on `PATH`, and the wrapper additionally checks its version (exit 5 otherwise); neither checks that the reference names an existing field or that 1Password is unlocked, so the report shows `entry status: not checked (1Password)`.
  e. What happens on a failure: a 1Password read that fails, is dismissed or takes longer than 60 s aborts the connection with a line that gives the reason; nyckel never sends an empty password instead.
  f. That nyckel only reads 1Password: `add`, `set` and `rm` refuse references, and `ls` lists only the entries stored by nyckel.
  g. That an authorised 1Password session lets other programs of the same user read items too (A-69), with the advice to lock 1Password before leaving the machine.

### Inputs
| Name | Type | Required | Constraints |
|---|---|---|---|
| `--pass <entry>` / `--pass=<entry>` | CLI argument, string | Yes (plain wrapper mode with `--pass`, generic mode) | First argument after the nyckel options (BR-26); entry name per BR-42 (changed in 3.0: a native entry name per BR-02 or a 1Password reference per BR-43) |
| nyckel options `-v`, `--dry-run` | CLI arguments | No | Leading position only, each at most once (BR-26) |
| `--ssh` | CLI argument | No | First argument after the nyckel options; every following argument is an ssh argument (proxy form, BR-26 f, FR-186, FR-187); reserved word (BR-12) |
| `--eval <shell> [--no-git]` | CLI arguments | No | Added in 3.3 (BR-26 g); `<shell>` is `fish`, `bash` or `zsh`; output per BR-49 on stdout |
| ssh arguments (mapping mode, `explain`) | CLI arguments, strings | Yes, >= 1 (bare mapping form, `explain`); >= 0 (proxy form) | Passed unchanged to `ssh -G` (BR-27) and, in mapping mode, to `ssh` (FR-129; in pass-through FR-189) |
| ssh arguments | CLI arguments, strings | Yes, >= 1 (plain wrapper mode) | Passed to `ssh` unchanged after the injected option (FR-56, FR-104) |
| `--` and command | CLI arguments, strings | Yes, >= 1 after `--` (generic mode) | First argument after `--` resolved through `PATH` |
| Management command | CLI arguments | Yes (management) | `add <entry>`, `set <entry>`, `rm <entry>`, `ls`; a missing entry name -> E-49, surplus arguments -> E-30; native entry names only, an argument that starts with `op://` -> E-80 (revision 3.0) |
| Prompt | argv[1], byte string | Yes (askpass mode) | Supplied by `ssh`; classified per BR-03 |
| `NYCKEL_ENTRY` | Environment, string | Yes (askpass mode) | Entry name per BR-42 (changed in 3.0; was BR-02) |
| `NYCKEL_WRAPPER_PID` | Environment, decimal integer | No | Missing or non-numeric -> not bound (BR-04 b) |
| `NYCKEL_WRAPPER_START` | Environment, string (BR-15 textual form) | No | Missing or mismatching -> not bound (BR-04 b, d) |
| `NYCKEL_ORIG_ASKPASS` | Environment, path string | No | Used only when it is a usable original askpass |
| `SSH_ASKPASS_PROMPT` | Environment, string | No | Set by `ssh`: unset, `confirm` or `none` |
| `SSH_ASKPASS` (inherited) | Environment, path string | No | Read by the wrapper for FR-15 to FR-17 |
| `PATH` | Environment, string | Yes (wrapper mode) | Used to resolve `ssh`, the generic-mode command and BR-17 |
| `XDG_RUNTIME_DIR`, `TMPDIR` | Environment, path strings | No | Select the record directory (BR-10 a) |
| `XDG_CONFIG_HOME`, `HOME` | Environment, path strings | No | Select the config file location (BR-25); a value not starting with `/` is ignored |
| Config file | File, UTF-8 TOML | No | Location BR-25; checks and schema BR-28; each `match` is a glob rule (BR-30) or a CIDR rule (BR-39); `entry` per BR-42 (a 1Password reference allowed since 3.0); holds no secret |
| `ssh -G` output | stdout + stderr of child, text | Yes (mapping mode unless FR-193 or FR-194 applies, `explain`, host check) | BR-27 c; no-destination outcome BR-27 e (not in the host check); child must exit within 5 s; stdout at most 1 MiB |
| `NYCKEL_BINDING` | Environment, string | No (askpass mode: generic mode, mapping mode with a matched rule) | BR-34, encoding DN-12; removed in plain wrapper mode with `--pass` (FR-143) |
| `NYCKEL_VERBOSE` | Environment, string | No | `1` enables askpass debug lines (FR-161); any other value or unset: none |
| Secret input | Terminal or stdin, bytes | Yes (`add`, `set`) | Valid per BR-07 |
| Terminal answer | `/dev/tty` line, bytes | Yes (terminal delegation, FR-27) | A line ends at its LF or, after at least one byte, at end of input; at most 1023 bytes, LF not counted (FR-73); a longer line is discarded up to its LF (FR-78) |
| `DBUS_SESSION_BUS_ADDRESS` | Environment, string | No (Linux backend) | Unset or empty: the D-Bus client's default session bus; otherwise every `;`-separated address starts with `unix:` (BR-23, FR-74) |
| `ssh -V` output | stdout + stderr of child, text | Yes (wrapper mode) | Parsed per BR-08; child must exit within 5 s |
| Backend items | OS secret store | n/a | Only `nyckel` namespace (BR-01) |
| Process information | OS process table | Yes (askpass mode) | BR-15, BR-16; boot ID per BR-18; argument list of R per BR-33 (host check) |
| Signals SIGINT, SIGTERM, SIGHUP, SIGQUIT | OS signals | No | Caught only in a signal-protected state (BR-22): FR-70 to FR-72, FR-80, FR-81, FR-90, FR-91, FR-119; a signal ignored when nyckel started stays ignored (BR-20 a); in the release state also FR-234 (`op read` child) |
| `op` program (revision 3.0) | Executable file found through the absolute elements of `PATH` (changed in 3.1) | Yes (1Password entry: wrapper pre-flight, `explain`, `--dry-run`, askpass release) | Resolved per BR-45 a and BR-46 a, absolute `PATH` elements only (changed in 3.1); version 2 or later (BR-45 b); in tests the fake `op` only (NFR-20) |
| `op --version` output (revision 3.0) | stdout + stderr of child, text | Yes (1Password entry, wrapper pre-flight without `--dry-run`) | Child must exit 0 within 5 s; first stdout line starts `<major>.<minor>.<patch>`, major >= 2; at most 4096 bytes of stdout read (BR-45 b) |
| `op read` output (revision 3.0) | stdout bytes + stderr text + exit status of child | Yes (askpass release of a 1Password entry) | Exit 0 within 60 s; stdout at most 1024 bytes, after removal of one trailing LF valid per BR-07; first 4096 bytes of stderr kept (BR-46 c, d) |
| `OP_*` variables (revision 3.0) | Environment, strings | No | Passed to every `op` child unchanged (BR-47; A-63); nyckel reads none of them |

### Outputs
| Name | Type | Constraints |
|---|---|---|
| Target program start | exec of `ssh` or the generic-mode command | Same PID and start time as the wrapper; arguments per FR-56, FR-104 (plain), FR-129 (mapping), FR-189 (pass-through) or FR-57 (generic) |
| Target environment | Environment variables | FR-11 to FR-18, FR-67, FR-142, FR-143, FR-159, FR-160, FR-168; in pass-through the environment of nyckel unchanged (BR-40 c); never contains a secret set by nyckel |
| Released secret | stdout bytes in askpass mode | Secret + one LF, delivered completely, then exit 0 (FR-21, FR-66, FR-106) |
| Delegated answer | stdout bytes in askpass mode | Original askpass stdout unchanged (FR-26) or terminal line of at most 1023 bytes + LF (FR-27, FR-183, FR-73) |
| Terminal prompt text | `/dev/tty` | FR-29, FR-35, FR-53, FR-111; delegated prompts (FR-29, FR-53) in display form (BR-21) |
| Diagnostics | stderr text | Lines prefixed `nyckel: ` (BR-09); never contain a secret or a rejected surplus argument; an unvalidated entry name appears only in display form (BR-13 a); config diagnostics contain no value from the file (BR-28 g); host-check lines FR-145, FR-146 |
| Debug lines | stderr text | BR-35; only with `-v` or `NYCKEL_VERBOSE=1`; never a secret, its length, a terminal answer or original-askpass output (FR-163) |
| Report | stdout text (`explain`, `--dry-run`) | BR-36 |
| `ssh -G` child | process | BR-27; stdin `/dev/null` (FR-130); output read by nyckel, never copied to its stdout (FR-131) |
| `op --version` child (revision 3.0) | process | Wrapper pre-flight without `--dry-run`, 1Password entry only (BR-45 b); stdin `/dev/null`, stdout and stderr on pipes, environment BR-47; killed and reaped after 5 s |
| `op read` child (revision 3.0) | process | Askpass mode, step 5 of BR-24 for a 1Password entry, at most one per invocation (BR-46, FR-235); arguments exactly `read`, `--no-newline`, `<reference>` (FR-240); ended and reaped before nyckel aborts or exits (FR-233). Never started by the wrapper, `explain`, `--dry-run`, `ls`, `add`, `set` or `rm` |
| 1Password report values (revision 3.0) | stdout text (`explain`, `--dry-run`) | `backend: 1Password`; `entry status: not checked (1Password)` or `entry status: unavailable` (BR-36 items 7, 8) |
| Exit status | integer | BR-09, BR-19 |
| Entry list | stdout text | FR-34 |
| Backend items | OS secret store | Created, replaced, deleted per FR-31 to FR-33 |
| Release records | Records in a private directory | BR-05, BR-10; no secret |
| SIGTERM / SIGKILL to the requesting ssh process | signals | Only by the abort action (BR-13) |

### Error Cases
| ID | Condition | Expected behaviour |
|---|---|---|
| E-01 | FR-01 does not apply and `--pass` has no value, or `-h`, `--help`, `-V` or `--version` is followed by another argument. `add`, `set` or `rm` without an entry name is E-49; the other argument lists that violate BR-26 are E-50 and E-51 | Usage message of BR-38, exit 2; no backend access, no program started |
| E-02 | Entry name that does not start with `op://` violates BR-02 (wrapper, `add`, `set`, `rm`). Changed in 3.0: a `--pass` value that starts with `op://` and violates BR-43 is E-72; `add`, `set` or `rm` with an argument that starts with `op://` is E-80 | Exit 2 before version check and backend access |
| E-03 | Plain wrapper mode with no argument after the entry name | Exit 2; `ssh` not started |
| E-04 | Generic mode with no argument after `--` | Exit 2 |
| E-05 | `ssh` not found through `PATH` | Exit 6, stderr names the missing `ssh` |
| E-06 | `ssh -V` output contains no `OpenSSH_<major>.<minor>` | Exit 6, stderr quotes the first line of the output |
| E-07 | OpenSSH version below 8.4 | Exit 6, stderr states the found version and the minimum 8.4 |
| E-08 | `ssh -V` has not exited after 5 s | nyckel kills the child, exits 6 |
| E-09 | Entry does not exist at pre-flight: the `--pass` entry, or the entry of the matched rule (changed in 3.6). Changed in 3.0: native entries only; a 1Password entry is not looked up at pre-flight (BR-45 e, A-59) | Exit 3, stderr names the entry; target not started; `explain` and `--dry-run` report `entry status: not found` (BR-36) |
| E-10 | Native backend (changed in 3.0: never for a 1Password entry, BR-45 e) locked and unlock not completed, or access denied (pre-flight, `explain`, management). Covers: the operator cancels or denies; interaction is not possible (macOS returns `errSecInteractionNotAllowed`; on Linux the unlock prompt completes as dismissed or cannot be created; see A-17 for a provider that waits instead); the operator denies access to the item (macOS `errSecAuthFailed` or `errSecUserCanceled`) | Exit 4, stderr line; nothing changed in the backend; target not started |
| E-11 | Native backend unavailable (pre-flight, `explain`, management; for `op` see E-73, E-74). Linux: no D-Bus session bus, a `DBUS_SESSION_BUS_ADDRESS` that fails BR-23 (FR-74), no `org.freedesktop.secrets` service, or D-Bus error `org.freedesktop.DBus.Error.NoReply` / `org.freedesktop.DBus.Error.Timeout`. macOS: any keychain error other than item-not-found and the errors of E-10 | Exit 5, stderr names the backend |
| E-12 | Target program not found (exec, or the lookup of FR-170 with `--dry-run`) | Exit 127, stderr line `nyckel: <program>: not found` |
| E-13 | Target program found but not executable (exec, or the lookup of FR-170 with `--dry-run`) | Exit 126, stderr line naming the program and the OS error |
| E-14 | Second password prompt from a bound ssh process that already has a release record | Abort (BR-13); backend not read (FR-23, FR-107) |
| E-15 | Askpass, native entry (changed in 3.0; a 1Password entry: E-75 to E-78): entry not found at prompt time (deleted after the wrapper pre-flight, in any wrapper mode, for example while a long generic-mode command runs) | Abort with reason `entry not found` |
| E-16 | Askpass, native entry: backend locked and unlock not completed, or access denied (E-10 definitions) | Abort with reason `backend locked or access denied` |
| E-17 | Askpass, native entry: backend unavailable (E-11 definitions) | Abort with reason `backend unavailable` |
| E-18 | Askpass: `NYCKEL_ENTRY` violates BR-42 (changed in 3.0; was BR-02), for example `op://Infra/router` (2 segments). Exception (3.6): the marker `?` of a pick run (BR-70) | Abort with reason `invalid entry name`, the entry shown in display form (BR-13 a, BR-21); backend not read. When BR-32 a applies (generic mode, mapping mode with a matched rule), the host check runs first: an invalid name is bound to no destination, so the prompt is delegated (E-59), unless a release record exists or its lookup fails (BR-32 g) |
| E-19 | Askpass: release record cannot be created (directory not writable, disk full, BR-10 b ownership/permission/symbolic-link violation, current boot ID unreadable (BR-18)) | Abort with reason `cannot record attempt`; backend not read (fail closed) (FR-58, FR-107) |
| E-20 | Askpass: writing to stdout fails (pipe closed; EPIPE per C-11) | Secret buffer zeroed, stderr line, exit 1 |
| E-21 | Askpass: original askpass program cannot be started | Stderr line, no stdout, exit 1; no terminal fallback |
| E-22 | Askpass: `/dev/tty` cannot be opened for a delegated prompt | Stderr line, no stdout, exit 1. OpenSSH then uses an empty answer (C-07): host-key confirmation counts as "no", a key passphrase prompt skips the key, a password or keyboard-interactive prompt sends an empty response |
| E-23 | Askpass: end of input before the first byte of the line, or SIGINT, while reading `/dev/tty` for terminal delegation | Terminal echo state restored, stderr line (for SIGINT the BR-20 c line), no stdout, exit 1 (for SIGINT: FR-90) |
| E-24 | Askpass: password prompt from a requesting process that is not bound. Covers: a non-ssh parent such as `git`; a renamed ssh executable; argv[0] spoofed as `ssh`; a nested ssh (ProxyJump), also with a shell in between; a parent chain longer than 64 steps; missing or invalid `NYCKEL_WRAPPER_PID`/`NYCKEL_WRAPPER_START`; W's start time differs (PID reuse); unreadable process information; in generic mode or mapping mode with a matched rule, a destination that fails the host check (BR-04 g; E-59 to E-61, which add a stderr line) | Delegated per FR-25/FR-27; backend not read |
| E-25 | `add` for an existing entry | Exit 7; stored secret unchanged |
| E-26 | `rm` for a missing entry | Exit 3 |
| E-27 | `add`/`set` on a terminal: the two answers differ | Exit 8; nothing stored |
| E-28 | `add`/`set`: secret violates BR-07, or end of input before any byte | Exit 8; nothing stored |
| E-29 | `add`/`set`: SIGINT during terminal input, including at the first prompt before any byte is typed (BR-22 b) | Echo restored, stderr line of BR-20 c, nothing stored, exit 130 (FR-71, FR-72, FR-80, FR-81) |
| E-30 | Management command with surplus arguments | Exit 2; surplus arguments not echoed (FR-37, FR-112) |
| E-31 | Two concurrent askpass invocations for the same bound ssh process | At most one release (BR-05); the other aborts per E-14 |
| E-32 | `NYCKEL_ORIG_ASKPASS` resolves to the nyckel executable | Not a usable original askpass; terminal fallback (FR-27) |
| E-33 | Server rejects the released password and offers no other password method (password-only server; plain wrapper mode with NumberOfPasswordPrompts=1) | Target `ssh` exits 255; status unchanged. If the server offers another password method, the next password prompt is aborted (E-14) |
| E-34 | Stale release records exist: the OS reports no such process, the PID is reused with another start time, or the record is from another boot (including a macOS record written with the boot ID format of spec 1.4 and earlier, DN-03) | Deleted during the next askpass invocation (BR-10 d); a reused PID is treated as a new process |
| E-35 | Abort: R ignores or blocks SIGTERM | SIGKILL after 2000 ms (BR-13 f); askpass exits 1 |
| E-36 | Abort: R is gone or its identity changed before a signal is sent | No signal sent, stderr line, exit 1 (BR-13 c) |
| E-37 | Abort: sending SIGTERM or SIGKILL fails | Stderr line `could not stop ssh process`, exit 1; R continues with an empty answer (C-07) |
| E-38 | A handled signal (SIGINT, SIGTERM, SIGHUP or SIGQUIT; BR-20) in the signal-protected state of a release or of `add`/`set` (BR-22 a, b) | Buffers that hold a secret zeroed (except the A-18 transient copy), echo restored if disabled, stderr line of BR-20 c, nothing stored or released, exit 128 + signal number (FR-70 to FR-72, FR-80, FR-81). In the release state (BR-22 a), after the buffers are zeroed (FR-246; changed in 3.1) and after a running `op read` child is ended (FR-234, E-79), SIGTERM is sent to R if R is still the parent process (FR-94; no SIGKILL, A-21). A signal that was ignored when nyckel started stays ignored (BR-20 a) |
| E-39 | Askpass: the terminal answer for a delegated prompt is longer than 1023 bytes (FR-73) | The rest of the typed line up to its LF is read and discarded (FR-78), terminal echo state restored, stderr line, no stdout, exit 1. OpenSSH then uses an empty answer (C-07) |
| E-40 | Askpass: the process lookup for a release record's PID fails for a reason other than "no such process" (permission denied, resource exhaustion, unparsable data) | Record kept unless its boot ID differs from the current one (BR-10 d); no stderr line; the invocation continues |
| E-41 | `add` runs concurrently with another `add` for the same entry, each call with a valid secret (BR-07) and no other error case | At most one call stores and exits 0; every other call exits 7 and leaves no item of its own (FR-79, FR-84, FR-85). All calls exiting 7 with nothing stored is permitted (Linux, DN-09); a later `add` stores. A call that meets another error case exits with that case's status (for example 2, 4, 5, 8 or 130) |
| E-42 | Askpass: process hardening fails, that is, the core-dump limit cannot be set to 0 (FR-48) or, on Linux, the process cannot be made non-dumpable (FR-75), and the prompt is a password prompt from the bound ssh process | Abort (BR-13) with reason `cannot disable core dumps: <cause>` (`<cause>`: the operating system's error description); backend not read; no release record created (FR-86, FR-95, FR-96) |
| E-43 | `add`/`set`: the core-dump limit cannot be set to 0 (FR-180), on Linux the process cannot be made non-dumpable (FR-181), or the signal handlers of BR-20 cannot be installed | Stderr line `nyckel: cannot disable core dumps: <cause>` (first two conditions) or `nyckel: cannot install the signal handlers: <cause>` (`<cause>`: the operating system's error description), exit 1, before the prompts of FR-35 and FR-111 are written and before any input is read; nothing stored (FR-92, FR-182, FR-100, FR-118) |
| E-44 | Askpass: process hardening fails (conditions of E-42) and the prompt is an other prompt or comes from a process that is not bound | Stderr line `nyckel: cannot disable core dumps: <cause>`, no stdout, exit 1; the original askpass is not started and `/dev/tty` is not opened. OpenSSH then uses an empty answer (C-07) (FR-87, FR-97, FR-108) |
| E-45 | Askpass: the signal handlers of BR-20 cannot be installed before a release (password prompt from the bound ssh process, BR-22 a) | Abort (BR-13) with reason `cannot install the signal handlers: <cause>`; backend not read; no release record created (FR-88, FR-95, FR-96) |
| E-46 | Askpass: the signal handlers of BR-20 cannot be installed for terminal delegation (BR-22 c) | Stderr line `nyckel: cannot install the signal handlers: <cause>`, no stdout, nothing written to `/dev/tty`, exit 1. OpenSSH then uses an empty answer (C-07) (FR-89, FR-98, FR-108) |
| E-47 | Askpass: SIGHUP, SIGTERM or SIGQUIT during terminal delegation (BR-22 c) | Answer buffer zeroed, terminal echo state restored if echo was disabled, stderr line of BR-20 c, no stdout, exit 129, 143 or 131 (FR-71, FR-80, FR-91, FR-99, FR-119). OpenSSH then uses an empty answer (C-07) |
| E-48 | Askpass: a handled signal (BR-20) arrives during the abort action (BR-13) | The signal is held and does not end nyckel; the abort completes (SIGTERM to R, SIGKILL after 2000 ms if needed) and exits 1; no BR-20 c line (FR-93) |
| E-49 | The only argument is `add`, `set` or `rm` (no entry name) and FR-01 does not apply (`NYCKEL_ENTRY` unset or empty) | Usage message of BR-38 with the reason `<command> takes exactly one entry name`, exit 2; no backend access, no prompt written, no input read (FR-113 to FR-115). With `NYCKEL_ENTRY` non-empty the argument is a prompt instead (BR-12, SC-103) |
| E-50 | Arguments violate BR-26: no argument or only nyckel options, a nyckel option given twice, nyckel options before `-h`, `--help`, `-V`, `--version`, `add`, `set`, `rm`, `ls` or `fill`, `--dry-run` with `explain`, or `explain` without a following argument | Usage message of BR-38, exit 2; no program started, config file not read, no backend access (FR-123) |
| E-51 | `--` as the first argument after the nyckel options (generic mode without `--pass`, A-36) | Usage message of BR-38 with the reason `generic mode needs --pass <entry>`, exit 2; no program started (FR-123, FR-124) |
| E-52 | Mapping mode (bare or proxy form), `explain` or `--dry-run` in mapping mode: no rule matches the destination including a missing config file and no location (BR-25). Changed in 2.1 (contract change 11) and 3.6. A pick run (3.6, BR-69) does not pass through | Pass-through (BR-40, FR-188 to FR-192): `ssh` started with the ssh arguments and the environment unchanged; no backend access; nothing written to stdout or stderr without `-v`. `explain` and `--dry-run` report `rule: none (pass-through)` and `entry: none` and exit 0 (FR-152, FR-157). Before 2.1: exit 9 with a `no entry for` line |
| E-53 | `ssh -G` fails (BR-27 d): cannot be started, exits non-zero or by a signal, writes more than 1 MiB to stdout, or prints no `user` or `hostname` line or an empty value | Exit 11; stderr line `nyckel: cannot resolve the destination with ssh -G: <cause>` (cause per BR-27 d); no backend access, target not started (FR-128). Not for an `ssh -G` that exits 0 without `user` and `hostname` lines in the pre-flight: that passes through (BR-27 e, E-69) |
| E-54 | `ssh -G` has not exited after 5 s | Child killed with SIGKILL and reaped; exit 11 with cause `timed out` (FR-128) |
| E-55 | Config file cannot be opened (permission denied, I/O error), or the opened file is not a regular file, is owned by a user other than the operator and root, or is writable by group or others (BR-28 b) | Exit 10, BR-28 g line; file not used (FR-137, FR-138) |
| E-56 | The opened config file cannot be read (I/O error) or is longer than 65536 bytes (BR-28 c) | Exit 10, BR-28 g line (FR-137, FR-138) |
| E-57 | Config file content is not UTF-8, not TOML, or violates the schema: unknown key or table, wrong value type, `match` empty, longer than 255 bytes or containing a control character, `entry` violating BR-02, or starting with `op://` and violating BR-43 (changed in 3.0, FR-215), the top-level key `default` (3.6, BR-67), more than 1000 rules, a CIDR rule that is not a valid address range, has an invalid prefix length or has host bits set beyond the prefix length (BR-28 d to f, BR-39 a, b; FR-197, FR-198). Also (3.6) an `unmatched` that violates BR-68 (E-109) | Exit 10, BR-28 g line with the line number where known and without any value from the file (FR-137, FR-138) |
| E-58 | Generic mode, also with `--dry-run`: no rule names the `--pass` entry, including a missing config file | Exit 9; stderr line `nyckel: entry '<entry>' is bound to no host in <path>`, or `nyckel: entry '<entry>' is bound to no host: no config file location` when BR-25 yields no location; no backend access, target not started (FR-141) |
| E-59 | Askpass, generic mode or mapping mode with a matched rule: the destination of R was determined and the entry is not bound to it (BR-32 c), including an invalid `NYCKEL_ENTRY` and, in mapping mode, a destination that differs from the wrapper's (A-40); not when a release record for R exists (BR-32 g) | Stderr line of FR-145; prompt delegated (FR-25, FR-27); backend not read, no release record (FR-147, FR-30); exit status of the delegation. If FR-87 applies, exit 1 without the line (E-44) |
| E-60 | Askpass, generic mode or mapping mode with a matched rule: R's arguments cannot be read, or R is no longer the parent process after the read (BR-33) | Stderr line of FR-146 with the cause of BR-32 d; prompt delegated; backend not read (FR-146, FR-147) |
| E-61 | Askpass, generic mode or mapping mode with a matched rule: `ssh -G` for R fails or times out (BR-27 d), or `NYCKEL_BINDING` is absent while R differs from W, or cannot be parsed (BR-34) | As E-60 |
| E-62 | Askpass: a handled signal arrives during the host check, before the release state (BR-22 a) | nyckel ends with its inherited signal disposition; R receives an empty answer (C-07). A running `ssh -G` child is not stopped and ends by itself. Accepted residual risk A-41 (Q29) |
| E-63 | With `-v` or `NYCKEL_VERBOSE=1`: stderr cannot be written (closed or failing) | Debug lines are dropped; behaviour and exit status unchanged (FR-164) |
| E-64 | The config file changes while a generic-mode or mapping-mode command runs | The host check keeps using the binding data read at wrapper start (BR-34); the change applies to the next invocation (A-30) |
| E-65 | Exec of the target fails for a reason other than "not found" and "permission denied", for example an argument list or environment that is too large (E2BIG) or missing memory (ENOMEM) | Exit 1, stderr line `nyckel: <program>: <OS error description>` (BR-09 row 1) |
| E-66 | nyckel starts with file descriptor 0, 1 or 2 closed | Each closed descriptor is connected to `/dev/null` before any file is opened (FR-169); diagnostics and debug lines then go to `/dev/null` and never into the config file, a release record or a child's pipe |
| E-67 | Askpass, host check due (BR-32 a): the release-record lookup fails for a reason other than the absence of the record (record directory fails BR-10 b, permission denied, I/O error) | No `ssh -G`; abort (BR-13) with reason `cannot record attempt`, no release record created, backend not read (FR-185, FR-184, FR-58). The abort applies also when the destination would not be bound (fail closed): no `ssh -G` runs, so the destination is never determined |
| E-68 | Mapping mode with an empty ssh argument list (proxy form `nyckel --ssh`, also with `-v` or `--dry-run`) | Config file checked (a failure exits 10, E-71); no `ssh -G`; pass-through to `ssh` without arguments (FR-193); with `--dry-run` the report `rule: none (pass-through)`, `entry: none`, `command: <ssh path>`, exit 0 |
| E-69 | Mapping mode, `explain` or `--dry-run`: `ssh -G` exits 0 within 5 s with neither a `user` nor a `hostname` line, for example for `-V` or `-Q cipher` (BR-27 e, C-21) | Pass-through (FR-188); `explain` and `--dry-run` report no `destination:` line, `rule: none (pass-through)`, `entry: none`, exit 0. In the host check the same output is undeterminable (E-61) |
| E-70 | Pass-through started with an inherited `SSH_ASKPASS` that resolves to nyckel (under another nyckel wrapper, for example a generic-mode command that runs the `ssh` shell function) | Environment unchanged (BR-40 c); the prompts of that `ssh` reach nyckel in askpass mode with the outer wrapper's variables and are decided by BR-04 and BR-32 of that wrapper: released when bound, otherwise delegated (A-45) |
| E-71 | A pre-flight step fails in a mapping-mode invocation that would otherwise pass through: usage error (E-50), version check (E-05 to E-08), config file (E-55 to E-57), `ssh -G` failure (E-53, E-54) | Exit with that step's status (2, 6, 10 or 11) and its stderr line; `ssh` not started; no pass-through (FR-195, A-47, A-50) |
| E-72 | (revision 3.0) The `--pass` value starts with `op://` and violates BR-43 | Usage message of BR-38 with the reason `invalid 1Password reference: ...`, exit 2; before the version check; no `op` started, no backend access (FR-213, FR-214) |
| E-73 | (revision 3.0) Wrapper pre-flight, `explain` or `--dry-run` with a 1Password entry: no `op` found through `PATH` (changed in 3.1: only absolute elements are searched, so an `op` reachable only through an empty or relative element is not found), or the file found is not executable (BR-45 a) | Exit 5 (A-65), stderr line `nyckel: 1Password unavailable: op not found` or `... op is not executable: <path>`; target not started; no pass-through in mapping mode (BR-40 e); `explain` and `--dry-run` report `backend: 1Password` and `entry status: unavailable` (FR-219, FR-220) |
| E-74 | (revision 3.0) Wrapper pre-flight without `--dry-run`, 1Password entry: `op --version` cannot be started, has not exited after 5 s, exits non-zero or by a signal, prints an unrecognised version, or a version below 2 (BR-45 b) | A running child is killed with SIGKILL and reaped; exit 5 with the cause of BR-45 b in the line `nyckel: 1Password unavailable: <cause>`; target not started; no `op read` (FR-219, FR-220) |
| E-75 | (revision 3.0) Askpass, 1Password entry, at step 5 of BR-24: no `op` in an absolute element of the `PATH` of the askpass process (changed in 3.1, BR-46 a; for example removed after the pre-flight, reachable only through an empty or relative element, or a wrapped command changed `PATH`), or `op` cannot be started | Abort (BR-13) with reason `1Password unavailable: op not found` or `1Password unavailable: cannot run op: <OS error description>`; not delegated; release record kept (FR-232, BR-46 f, g) |
| E-76 | (revision 3.0) Askpass, 1Password entry: `op read` exits non-zero or is ended by a signal that nyckel did not send. Covers, indistinguishably (C-25, A-61): a vault, item, section or field that does not exist; 1Password locked; authorisation prompt dismissed or denied; app integration off; not signed in; a network or service error of `op` | Abort with reason `1Password read failed: <cause>` (first stderr line, display form, at most 200 bytes, or `exit status <n>` / `killed by signal <n>`); nothing released; not delegated; `op` not started again (FR-231, FR-235, BR-46 f) |
| E-77 | (revision 3.0) Askpass, 1Password entry: the `op read` child has not exited, or its stdout has not reached end of file, 60 s after it started (for example an unanswered authorisation prompt) | SIGKILL to the child and reap; abort with reason `1Password read timed out after 60 s`; nothing released (FR-229, FR-230, FR-233) |
| E-78 | (revision 3.0) Askpass, 1Password entry: the `op read` stdout exceeds 1024 bytes, or `op` exits 0 and its stdout, after removal of one trailing LF, is empty, longer than 1023 bytes, or contains NUL, CR or LF (BR-07) | For more than 1024 bytes the child is killed and reaped without further reading; abort with reason `invalid secret from 1Password`; nothing released; the read bytes are zeroed; no byte of them in any output (FR-227, FR-228, FR-225) |
| E-79 | (revision 3.0) Askpass, 1Password entry: a handled signal (BR-20) arrives in the release state (BR-22 a) while the `op read` child runs | In this order (changed in 3.1): buffers zeroed (FR-246); SIGKILL to the child and wait for it at most 2000 ms (FR-234, BR-46 e); SIGTERM to R if R is still the parent process (FR-94); stderr line of BR-20 c; exit 128 + signal number. Nothing released (FR-246, FR-234, FR-233, FR-70 to FR-72, FR-80, FR-81) |
| E-80 | (revision 3.0) `add`, `set` or `rm` with exactly one argument that starts with `op://` (valid reference or not) | Usage message of BR-38 with the reason `1Password entries are read-only; manage them in 1Password`, exit 2; no backend access, no `op` started, no prompt written, no input read (FR-236 to FR-238) |
| E-81 | (audit pass 2026-12-13) Wrapper pre-flight, 1Password entry: a handled signal (SIGINT, SIGTERM, SIGHUP or SIGQUIT) arrives while the `op --version` child runs | nyckel ends with its inherited signal disposition; no target started, no `op read`; the `op --version` child, in its own process group, is not stopped by nyckel and ends by itself. Accepted residual risk A-77 |
| E-82 | (revision 3.3) A use of `--eval` that BR-26 g refuses | Usage message of BR-38, exit 2, nothing on stdout; no program started, no backend access (FR-249) |

### Acceptance Criteria

Test fixtures used below:
- Timing: every scenario runs under a test timeout of 30 s. Scenarios state a tighter time bound only where a requirement defines one (E-08, BR-13 e/f).
- Fake backend: test backend available only in builds with the cargo feature `test-backend` (NFR-05), and selected when `NYCKEL_TEST_BACKEND` holds the absolute path of a state file. All nyckel processes of one test share that state file, using an exclusive advisory lock per operation. The backend is preloaded with entry `router`, whose secret is the canary `canary-7f3a9c`. It counts `exists`, `read`, `write`, `delete`, `list` and `unlock` operations, per entry name. It can be configured to report locked (unlock succeeds or is cancelled) or unavailable, and to block in `read` until a file `<state file>.go` exists. The state file is the test's secret store; it is excluded from the file scan of SC-66 and never exists in release builds.
- Release records: tests set `XDG_RUNTIME_DIR` (Linux) or `TMPDIR` (macOS) to a fresh temporary directory and locate records through DN-04.
- fake-ssh: a compiled test executable (not a script, because BR-04 reads the executable path, which for a script is the interpreter) whose file name is `ssh`, first in `PATH`.
  - With `-V` it writes a configurable version string (default `OpenSSH_10.6p1, OpenSSL 4.1.0 23 Oct 2026`) to stderr and exits 0.
  - With `-Q` it writes the line `aes128-ctr` to stdout and exits 0. With `-G`, `-V` and `-Q` take precedence, so `-G -V` and `-G -Q cipher` print no `user` or `hostname` line (C-21). It records the PID, argv and environment of every `-V` and `-Q` invocation.
  - Otherwise it records its PID, start time, executable path, argv and environment, and writes nothing to its stdout and stderr.
  - When `SSH_ASKPASS` is unset or empty, it records the answer `no askpass` for each configured prompt instead of running a program. Otherwise it runs `$SSH_ASKPASS` once per configured prompt (with configurable `SSH_ASKPASS_PROMPT`), reading the output exactly as C-07 describes: at most 1023 bytes until end of file, close the pipe, wait for exit, cut at the first CR or LF, and record an empty answer on non-zero exit or signal. It records the answer and the exit status.
  - Options: ignore SIGTERM, or catch it and record its arrival time (otherwise the default disposition applies, and the harness observes the terminating signal); start a child fake-ssh directly or through `/bin/sh -c "<child>; true"`; exit right after starting askpass without waiting ("orphan"); on Linux mark itself non-dumpable or delete its own executable file before running askpass; "self-bind", which sets `NYCKEL_WRAPPER_PID`/`NYCKEL_WRAPPER_START` to its own values.
  - Copies of the same binary named `ssh2` or `notssh` (optionally started with argv[0] = `ssh`) are used for BR-04 a.
- chain: a compiled helper; `chain N <program> [args]` starts itself N times nested, and the innermost level replaces itself with `<program>`. In generic mode W execs `chain` and is its outermost level, so `<program>` reaches W in N parent steps, with N-1 chain processes in between. Used for BR-04 c.
- fake-scp / fake-git: compiled test executables named `scp` / `git` that record argv and environment and start fake-ssh (or, for fake-git, run `$SSH_ASKPASS` directly).
- orig-askpass: test executable that records argv[1] and `SSH_ASKPASS_PROMPT`, writes `orig-answer` + LF and exits with a configurable status (default 0).
- pty harness: runs a process under a pseudo-terminal, types input, sends signals and records terminal output and the ECHO flag (test-only).
- fake-ssh with `-G`: with `-G` (and without `-V`) fake-ssh records the invocation (argv, executable path, working directory, and whether its stdin is the null device), writes the lines `host <destination argument>`, `user <user>`, `hostname <hostname>` and `port 22` to stdout and exits 0. Default resolution: the destination argument is the first argument that does not start with `-` and is not the value of an option that takes a value (`-B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -P -p -Q -R -S -W -w`); the user is the `-l` value if given, otherwise the part before the last `@` of the destination argument, otherwise `$USER`; the hostname is the part after the last `@`, ASCII-lowercased. Options: a table that maps a destination argument to a fixed user and hostname; exit status and stderr text; a sleep before the output; leaving out the `user` line, the `hostname` line or both, or printing one of them with an empty value; writing 2 MiB to stdout; ending itself with SIGKILL; writing an extra line `MARKER-G`; printing a second `user` line, or a hostname value that contains a CR; using a second table, or failing with exit 255, from its second -G invocation on.
- ssh-runner: a compiled helper for generic mode. `ssh-runner [--wait <file>] [--chdir <dir>] [--unset <VAR>] [--set <VAR>=<value>] [--exe <path>] <args> [--next <args>]...` starts `ssh` through `PATH` (or the executable given by `--exe`) once per argument group, one after another, and waits for each to exit. `--wait` waits until `<file>` exists before the first start; `--chdir`, `--unset` and `--set` change the working directory and the environment of the started processes.
- Config file: tests set `XDG_CONFIG_HOME` to a fresh temporary directory; config files that scenarios write have mode 0600 unless stated otherwise. Unless a scenario gives its own config file, every scenario that runs generic mode (including the v0.1 scenarios SC-11, SC-24, SC-25, SC-34, SC-46, SC-48, SC-66, SC-74 and SC-81) has a config file with the single rule `match = "*"`, `entry = "<the --pass entry of its generic-mode wrapper>"`, and fake-ssh resolves destinations by the default resolution. `<P>` stands for the config file's path.
- fake-op (revision 3.0): a compiled test executable, built only with the `test-backend` feature like fake-ssh, whose file name is `op`. Scenarios of the 1Password sections have it in the sandbox's `bin/` unless they state "no `op` on PATH". It opens no network connection, starts no program and never reads a terminal. Configuration through the environment (the `FAKE_OP_*` variables hold no secret):
  - Items: `FAKE_OP_ITEMS` names an items file with one line per item, `<reference>` TAB `<value in hexadecimal>`, so that any byte sequence, NUL, CR and LF included, can be a value. The default items file holds `op://Infra/router/password` with the value `op-canary-4b1d9e` (the 1Password canary). The items file is the test's 1Password; it is excluded from the file scan of SC-66.
  - `op --version` (exactly that one argument): writes `FAKE_OP_VERSION` (default `2.41.1` + LF) to stdout. Knobs: `FAKE_OP_VERSION_EXIT=<n>`, `FAKE_OP_VERSION_STDERR=<text>`, `FAKE_OP_VERSION_SLEEP_MS=<ms>`, `FAKE_OP_VERSION_KILL=1` (end itself with SIGKILL before any output).
  - `op read --no-newline <reference>`: when the reference is in the items file (byte for byte), writes its value to stdout without adding anything and exits 0; otherwise writes `[ERROR] fake-op: no item for <reference>` + LF to stderr and exits 1. Knobs, applied in this order: `FAKE_OP_READ_WAIT=<file>` (block until the file exists), `FAKE_OP_READ_SLEEP_MS=<ms>`, `FAKE_OP_READ_KILL=1` (end itself with SIGKILL), `FAKE_OP_READ_STDERR=<text>` (written to stderr as given), `FAKE_OP_READ_STDERR_BIG=1` (2 MiB to stderr), `FAKE_OP_READ_BIG=1` (2 MiB of the repeated 1Password canary to stdout instead of the value), `FAKE_OP_READ_EXIT=<n>` (exit status instead of 0, after the output), `FAKE_OP_READ_HOLD=1` (before the output, start a child process that keeps stdout open for 120 s and records its PID in `holder_pid`; then write the value and exit 0).
  - Any other argument list: records it and exits 64.
  - Recording: with `FAKE_OP_RECORD_DIR` set, every invocation appends `version`, `read` or `other` to `invocations` and writes `argv`, `env` (NUL-terminated lists), `pid`, `sid`, `pgid` and `fds` (lines `<fd> <kind>` for 0, 1 and 2 as for fake-ssh, then `max <n>`, the highest open descriptor) with the suffix `_<kind>`, and `.<n>` from the second invocation of that kind on. A `read` invocation appends `done` to `read_end` only after its output is complete, so a test can tell an `op` that was killed before it finished.
- 1Password canary: `op-canary-4b1d9e`, the value of `op://Infra/router/password` in the default items file. SC-66 covers it like `canary-7f3a9c`.
- Label `[harness self-test]` (revision 3.0): the scenario tests the test harness itself, in the style of `tests/fixtures_selftest.rs`; it starts no nyckel process unless it says so.
- Label `[unit (design)]`: the scenario runs as a unit test through an internal seam. Its Given and When name design elements (types, routing decisions, replaced operating-system calls); its Then states the outcome that the seam reports.
- E2E environment (NFR-11, NFR-14): a Linux container with three OpenSSH servers, all logging at `LogLevel VERBOSE` to files:
  - `sshd-pw` (port 2201: `UsePAM no`, password authentication only);
  - `sshd-ki` (port 2202: `UsePAM yes`, keyboard-interactive and password authentication);
  - `sshd-jump` (port 2203: password authentication, TCP forwarding allowed).

  Test users with fixed passwords: `admin` (secret `canary-7f3a9c`), `jumpuser` (`jump-pw-1`), `longuser` (1023-byte password of `a`). The client side has a nyckel config file with the rule `match = "*"`, `entry = "router"` unless a scenario gives its own, and a resolver entry (hosts file or DNS stub) that maps `target.e2e.test` to 127.0.0.1. Clients: the distribution's OpenSSH (every pull request, NFR-11) and OpenSSH 8.4p1 built from source (nightly and before each release, NFR-14). The client's `known_hosts` is pre-populated with the host keys of all three servers. nyckel in E2E runs with the fake backend.

Mode selection
```
Scenario SC-01: Askpass mode delegates an other prompt to the original askpass (FR-01, FR-25, FR-26, FR-51)
  Given NYCKEL_ENTRY=router and NYCKEL_ORIG_ASKPASS points to orig-askpass
  When fake-ssh runs nyckel as askpass with prompt "Enter passphrase for key '/k': "
  Then orig-askpass records argv[1] = "Enter passphrase for key '/k': "
  And nyckel stdout = "orig-answer\n" and exit status = 0
  And the fake backend read count = 0

Scenario SC-02: Reserved word is not treated as a prompt (FR-01, FR-03, BR-12, BR-19)
  Given NYCKEL_ENTRY=router and the fake backend contains only entry "router"
  When the operator runs "nyckel ls"
  Then stdout = "router\n" and exit status = 0

Scenario SC-03: Wrapper mode with --pass=<entry> form (FR-02)
  When the operator runs "nyckel --pass=router admin@10.0.0.1"
  Then fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1", "admin@10.0.0.1"]

Scenario Outline SC-04: Usage errors (E-01, E-50, BR-38)
  Given NYCKEL_ENTRY is unset
  When the operator runs "nyckel <args>"
  Then exit status = 2 and stderr starts with "nyckel: <reason>\nUsage:"
  And fake-ssh records no invocation (not even -V) and the fake backend operation count = 0
  Examples:
    | <args>          | <reason>                     |
    | "--pass"        | "--pass needs an entry name" |
    | "" (no arguments) | "no arguments"             |
    | "--help extra"  | "unrecognised arguments"     |
  (Contract change 1: the former rows "foo" and "get router" select mapping mode; SC-114 covers them.)

Scenario SC-05: Help (FR-04, BR-19)
  When the operator runs "nyckel --help"
  Then stdout contains "--pass" and "add" and exit status = 0

Scenario SC-06: Version (FR-05, BR-19)
  When the operator runs "nyckel --version"
  Then stdout matches "^nyckel [0-9]+\.[0-9]+\.[0-9]+\n$" and exit status = 0

Scenario SC-103: A non-reserved single argument is a prompt when NYCKEL_ENTRY is set (FR-01, BR-12)
  Given NYCKEL_ENTRY=router and NYCKEL_ORIG_ASKPASS points to orig-askpass
  When the operator runs "nyckel add" (no entry name)
  Then orig-askpass records argv[1] = "add", nyckel stdout = "orig-answer\n" and exit status = 0
  And the fake backend operation count = 0
```

Wrapper mode
```
Scenario Outline SC-07: Invalid entry name is rejected before anything else (FR-06, E-02, BR-02, BR-14)
  When the operator runs "<command>"
  Then exit status = 2
  And fake-ssh records no -V invocation and the fake backend operation count = 0
  Examples: "nyckel --pass 'bad name' h" | "nyckel --pass -x h" | "nyckel --pass op://vault/x h"
          | "nyckel set ''" | "nyckel add <129 x 'a'>" | "nyckel rm 'tab\there'"
  (Revision 3.0: "op://vault/x" is now an invalid 1Password reference with two segments, E-72; the outcome is unchanged. SC-178 checks its reason.)

Scenario SC-08: Entry name boundary accepted (BR-02)
  When the operator runs "nyckel set <128 x 'a'>" with stdin "pw\n"
  Then exit status = 0 and the fake backend contains an entry with that 128-byte name

Scenario SC-09: Plain wrapper argv and process replacement (FR-09, FR-56, FR-104)
  When the operator runs "nyckel --pass router -p 2222 admin@10.0.0.1 uptime"
  Then fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1", "-p", "2222", "admin@10.0.0.1", "uptime"]
  And fake-ssh's recorded PID = the value of its NYCKEL_WRAPPER_PID
  And fake-ssh's executable path = the path that answered "ssh -V"

Scenario SC-10: Injected option precedes a user-supplied NumberOfPasswordPrompts (FR-56, FR-104)
  When the operator runs "nyckel --pass router -o NumberOfPasswordPrompts=3 h"
  Then fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1", "-o", "NumberOfPasswordPrompts=3", "h"]

Scenario SC-11: Generic mode argv (FR-10, FR-57)
  When the operator runs "nyckel --pass router -- scp -P 2222 f admin@h:/tmp/"
  Then fake-scp records argv[1..] = ["-P", "2222", "f", "admin@h:/tmp/"]
  And fake-scp's recorded PID = the value of its NYCKEL_WRAPPER_PID

Scenario SC-12: SSH_ASKPASS is the resolved absolute executable path (FR-11)
  Given nyckel is invoked through a relative symbolic link "./bin/sp" pointing to the built executable
  When the operator runs "./bin/sp --pass router h"
  Then fake-ssh records SSH_ASKPASS = the canonical absolute path of the built executable

Scenario SC-13: Askpass control variables (FR-12, FR-13, FR-14, FR-67, BR-15)
  Given SSH_ASKPASS_REQUIRE=never in the operator environment
  When the operator runs "nyckel --pass router h"
  Then fake-ssh records SSH_ASKPASS_REQUIRE = "force", NYCKEL_ENTRY = "router"
  And NYCKEL_WRAPPER_PID = fake-ssh's own PID in decimal
  And NYCKEL_WRAPPER_START = fake-ssh's own start time in the BR-15 textual form

Scenario SC-14: Original askpass is preserved (FR-15)
  Given SSH_ASKPASS=/usr/local/bin/my-askpass
  When the operator runs "nyckel --pass router h"
  Then fake-ssh records NYCKEL_ORIG_ASKPASS = "/usr/local/bin/my-askpass"

Scenario Outline SC-15: Stale original-askpass value is removed (FR-16)
  Given SSH_ASKPASS is <state> and NYCKEL_ORIG_ASKPASS=/stale/path
  When the operator runs "nyckel --pass router h"
  Then fake-ssh's environment has no NYCKEL_ORIG_ASKPASS
  Examples: <state> = unset | ""

Scenario SC-16: Nested wrapper keeps the operator's original askpass (FR-17, BR-17)
  Given SSH_ASKPASS = a symbolic link to the nyckel executable and NYCKEL_ORIG_ASKPASS=/usr/local/bin/my-askpass
  When the operator runs "nyckel --pass router h"
  Then fake-ssh records NYCKEL_ORIG_ASKPASS = "/usr/local/bin/my-askpass"

Scenario SC-17: Other environment variables pass unchanged (FR-18)
  Given FOO=bar, LANG=sv_SE.UTF-8 and DISPLAY=:0 in the operator environment
  When the operator runs "nyckel --pass router h"
  Then fake-ssh records FOO=bar, LANG=sv_SE.UTF-8 and DISPLAY=:0
  And the set of variable names differs from the operator's only by FR-11 to FR-16, FR-67, FR-143 and FR-160

Scenario SC-18: Missing destination (E-03)
  When the operator runs "nyckel --pass router"
  Then exit status = 2 and fake-ssh records no non -V invocation

Scenario SC-19: Missing command after -- (E-04)
  When the operator runs "nyckel --pass router --"
  Then exit status = 2

Scenario Outline SC-20: OpenSSH version check (FR-07, BR-08, E-05..E-08)
  Given fake-ssh is configured as <ssh>
  When the operator runs "nyckel --pass router h"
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
  When the operator runs "nyckel --pass nosuch h"
  Then exit status = 3 and stderr contains "nosuch" and no target was started

Scenario SC-22: Pre-flight never reads the secret (FR-08, FR-103)
  Given fake-ssh is configured with no prompts
  When the operator runs "nyckel --pass router h"
  Then the fake backend exists count = 1 and read count = 0

Scenario Outline SC-23: Backend state at pre-flight (E-10, E-11)
  Given the fake backend is <state>
  When the operator runs "nyckel --pass router h"
  Then the outcome is <outcome>
  Examples:
    | <state>                               | <outcome>                                         |
    | locked, unlock succeeds               | unlock count = 1, fake-ssh started                |
    | locked, unlock cancelled              | unlock count = 1, exit 4, stderr line, no target started |
    | unavailable                           | exit 5, stderr names the backend, no target started |

Scenario SC-24: Target not found (E-12)
  When the operator runs "nyckel --pass router -- no-such-cmd"
  Then exit status = 127 and stderr contains "nyckel: no-such-cmd: not found"

Scenario SC-25: Target not executable (E-13)
  Given a file "tool" with mode 0644 is the only "tool" on PATH
  When the operator runs "nyckel --pass router -- tool"
  Then exit status = 126 and stderr starts with "nyckel: " and contains "tool"

Scenario SC-26: Authentication failure status passes through (E-33, C-10)
  Given fake-ssh asks one password prompt and then exits 255
  When the operator runs "nyckel --pass router h"
  Then the observed exit status = 255 and fake-ssh ran askpass exactly once

Scenario SC-88: Only the named entry is read (BR-11)
  Given the fake backend contains entries "router" and "other"
  When the operator runs "nyckel --pass router h" and fake-ssh asks "admin@h's password: "
  Then the fake backend recorded read operations only for "router" (read count for "other" = 0)
  And fake-ssh's environment contains exactly one entry name, NYCKEL_ENTRY = "router"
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
  And the second run writes a stderr line starting "nyckel: " containing "router" and "aborting connection"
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
    | NYCKEL_ENTRY is "bad name"                         | "invalid entry name"                |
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
  Then askpass exits with status 1 (not terminated by a signal) and writes a stderr line starting "nyckel: "

Scenario SC-34: Separate ssh processes each get one release (BR-05, A-05)
  Given generic mode "nyckel --pass router -- scp ..." and fake-scp starts two fake-ssh processes one after another, each with one password prompt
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
  Given no NYCKEL_ORIG_ASKPASS and the pty harness as controlling terminal
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and the harness types "pp\n"
  Then the terminal shows the prompt, the terminal output does not contain "pp"
  And askpass stdout = "pp\n" and exit status = 0

Scenario SC-40: Host-key confirmation read with echo on (FR-68, BR-06)
  Given no NYCKEL_ORIG_ASKPASS and the pty harness
  When fake-ssh runs askpass with "Are you sure you want to continue connecting (yes/no/[fingerprint])? " and the harness types "yes\n"
  Then the terminal output contains "yes" and askpass stdout = "yes\n"

Scenario SC-41: Notification prompt (FR-29, FR-102, FR-109, BR-19)
  Given no NYCKEL_ORIG_ASKPASS, SSH_ASKPASS_PROMPT=none and the pty harness
  When fake-ssh runs askpass with "Confirm user presence for key ED25519-SK SHA256:abc"
  Then the terminal shows the prompt followed by a line break, stdout is empty
  And askpass exits 0 without input being typed

Scenario SC-42: No controlling terminal (E-22)
  Given no NYCKEL_ORIG_ASKPASS and fake-ssh started in a new session without a controlling terminal
  When fake-ssh runs askpass with "Enter passphrase for key '/k': "
  Then askpass stdout is empty, exit status = 1, stderr starts with "nyckel: "
  And fake-ssh records an empty answer

Scenario Outline SC-43: Terminal input aborted (E-23, FR-90)
  Given no NYCKEL_ORIG_ASKPASS and the pty harness
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and the harness sends <input>
  Then askpass stdout is empty, exit status = 1, stderr starts with "nyckel: ", and the pty ECHO flag equals its value before the run
  Examples: <input> = Ctrl-D | Ctrl-C

Scenario SC-44: Original askpass cannot be started (E-21)
  Given NYCKEL_ORIG_ASKPASS=/nonexistent/askpass and the pty harness
  When fake-ssh runs askpass with "(admin@h) Verification code: "
  Then askpass stdout is empty, exit status = 1, stderr starts with "nyckel: ", and the terminal shows no prompt

Scenario SC-45: Original askpass pointing to nyckel itself (E-32, BR-17)
  Given NYCKEL_ORIG_ASKPASS = the bare name "nyckel" (found through PATH) and the pty harness
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and the harness types "pp\n"
  Then the terminal shows the prompt and askpass stdout = "pp\n"

Scenario Outline SC-91: Terminal answer length limit (FR-27, FR-73, FR-78, FR-82, FR-83, E-39, C-07)
  Given Linux, no NYCKEL_ORIG_ASKPASS and the pty harness
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and the harness types <input>
  Then <outcome>
  Examples:
    | <input>             | <outcome>                                                                                                   |
    | 1023 x "a" + "\n"   | askpass stdout = 1023 x "a" + "\n" and exit status = 0                                                       |
    | 1024 x "a" + "\n"   | askpass stdout is empty, exit status = 1, stderr starts with "nyckel: ", the pty ECHO flag equals its value before the run, fake-ssh records an empty answer |
    | 1100 x "a" + "\n" + "echo next\n" | askpass stdout is empty, exit status = 1, and the input still queued on the pty after askpass exits is exactly "echo next\n" |
  Linux only: the macOS terminal driver caps a canonical input line at MAX_CANON (1024 bytes), so these lines cannot be typed there. The 1023/1024-byte boundary of the line reader is also covered by a unit test on both platforms.

Scenario Outline SC-102: Handled signal during terminal delegation (FR-71, FR-80, FR-90, FR-99, FR-119, BR-22 c, E-23, E-47)
  Given no NYCKEL_ORIG_ASKPASS and the pty harness
  When the harness runs nyckel directly as askpass (as ssh would: NYCKEL_ENTRY=router, argument "Enter passphrase for key '/k': ", stdout redirected to a file) and, once the prompt is shown with echo off, sends <signal> to the askpass process
  Then exit status = <code>, the terminal output contains <notice>, the stdout file is empty and the pty ECHO flag is on again
  And the fake backend operation count = 0
  Examples:
    | <signal> | <code> | <notice>                          |
    | SIGINT   | 1      | "nyckel: interrupted by SIGINT" |
    | SIGHUP   | 129    | "nyckel: terminated by SIGHUP"  |
    | SIGQUIT  | 131    | "nyckel: terminated by SIGQUIT" |
    | SIGTERM  | 143    | "nyckel: terminated by SIGTERM" |

Scenario Outline SC-46: Password prompt from a process that is not bound is delegated (FR-20, E-24, BR-04, BR-16)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass and <setup>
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
    | NYCKEL_WRAPPER_PID unset                                                         | "admin@h's password: "                      |
    | NYCKEL_WRAPPER_PID = "abc"                                                       | "admin@h's password: "                      |
    | NYCKEL_WRAPPER_START replaced by a different value (simulated PID reuse of W)    | "admin@h's password: "                      |
    | Linux: fake-ssh marks itself non-dumpable before running askpass (unreadable exe)  | "admin@h's password: "                      |

Scenario SC-47: Outer ssh still receives the secret after a nested delegation (BR-04, FR-30)
  Given plain wrapper mode; fake-ssh's child (ProxyJump) asks "jump@j's password: " and then fake-ssh asks "admin@h's password: "
  When both askpass runs complete
  Then the child's run is delegated and the outer run outputs "canary-7f3a9c\n"

Scenario SC-48: Nested wrapper supplies a per-hop entry (FR-17, BR-04)
  Given the fake backend also contains entry "jumppw" with secret "canary-jump-21"
  And fake-ssh for "nyckel --pass router h" starts "nyckel --pass jumppw -- ssh -W h:22 j" as its proxy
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
  And fake-ssh records an empty answer and stderr contains "nyckel: terminated by SIGTERM"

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
  Given generic mode "nyckel --pass router -- chain 64 ssh h" (63 chain processes, 64 steps from fake-ssh to W)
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

Scenario Outline SC-93: Control characters in a delegated prompt are shown in display form (FR-29, FR-53, BR-21; changed in 3.1: rows for BR-21 i and j)
  Given no NYCKEL_ORIG_ASKPASS, SSH_ASKPASS_PROMPT = <hint> and the pty harness
  When fake-ssh runs askpass with the prompt bytes <prompt>, and the harness types "x\n" when <hint> is unset
  Then the terminal output contains <shown>
  And the terminal output contains none of the bytes 0x00, 0x07, 0x1B, 0x7F, 0x9B, 0xFF, and none of the byte sequences E2 80 AE, E2 81 A6, E2 80 A8 (U+202E, U+2066, U+2028; added in 3.1)
  Examples:
    | <prompt> (bytes)                        | <hint> | <shown>                                        |
    | "a\x1b[2Jb\rc\x07d\x00e: "              | unset  | "a^[[2Jb^Mc^Gd^@e: "                           |
    | "x\x7fy\xc2\x9bz: " (U+009B as UTF-8)   | unset  | "x^?y?z: "                                     |
    | "a\x9bb\xffc: " (invalid UTF-8)         | unset  | "a" U+FFFD "b" U+FFFD "c: "                    |
    | "Code\tfor \xc3\xa9: "                  | unset  | "Code\tfor \xc3\xa9: " (TAB and UTF-8 kept)    |
    | "Touch\x1b[2J\x07 key"                  | none   | "Touch^[[2J^G key" followed by a line break    |
    | "a\xe2\x80\xaeb\xe2\x81\xa6c: " (U+202E, U+2066; 3.1) | unset | "a?b?c: " (BR-21 i)                         |
    | "x\xe2\x80\xa8y: " (U+2028; 3.1)        | unset  | "x?y: " (BR-21 j)                              |

Scenario SC-94: The original askpass receives the raw prompt (FR-25, BR-21)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass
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
  When the operator runs "printf 'pw1\r\n' | nyckel add sw1"
  Then exit status = 0 and the fake backend secret of "sw1" = "pw1" (3 bytes)

Scenario SC-51: Add refuses an existing entry (E-25)
  When the operator runs "printf 'other\n' | nyckel add router"
  Then exit status = 7, stderr starts with "nyckel: " and the secret of "router" = "canary-7f3a9c"

Scenario Outline SC-52: Set creates or replaces (FR-32, FR-110, BR-19)
  Given the fake backend <state> entry "sw1"
  When the operator runs "printf 'pw2\n' | nyckel set sw1"
  Then exit status = 0 and the secret of "sw1" = "pw2"
  Examples: <state> = has (secret "pw1") | has no

Scenario SC-53: Remove (FR-33, BR-19)
  When the operator runs "nyckel rm router"
  Then exit status = 0 and the fake backend has no entry "router"

Scenario SC-54: Remove a missing entry (E-26)
  When the operator runs "nyckel rm nosuch"
  Then exit status = 3

Scenario SC-55: List sorted (FR-34, BR-19)
  Given entries "b", "A", "a.1" in the nyckel namespace
  When the operator runs "nyckel ls"
  Then stdout = "A\na.1\nb\n" and exit status = 0

Scenario SC-56: List empty namespace (FR-34, BR-19)
  Given no entries in the nyckel namespace
  When the operator runs "nyckel ls"
  Then stdout is empty and exit status = 0

Scenario SC-57: Terminal input twice without echo (FR-35, FR-177, FR-111, FR-178, FR-63)
  Given the pty harness
  When the operator runs "nyckel set sw1" and types "pw\n" twice
  Then the terminal shows "Secret for sw1: " and "Repeat secret: ", the terminal output does not contain "pw" after the prompts
  And exit status = 0 and the secret of "sw1" = "pw"

Scenario Outline SC-58: Invalid secret input (E-27, E-28, E-29, BR-07)
  When the operator runs "nyckel set sw1" with <input>
  Then exit status = <code>, stderr starts with "nyckel: " and the fake backend write count = 0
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
  When the operator runs "nyckel set sw1" with stdin of 1023 x "a" + "\n"
  Then exit status = 0 and the stored secret is 1023 bytes

Scenario SC-60: Surplus arguments are not echoed (FR-37, FR-112, E-30)
  When the operator runs "nyckel set sw1 hunter2"
  Then exit status = 2, stderr does not contain "hunter2", and the fake backend write count = 0

Scenario Outline SC-109: Management command without an entry name (FR-113, FR-114, FR-115, BR-38, E-49)
  Given NYCKEL_ENTRY is unset and stdin is a pipe that holds "pw\n", of which the test keeps its own read end
  When the operator runs "nyckel <command>"
  Then exit status = 2, stdout is empty and stderr starts with "nyckel: <command> takes exactly one entry name\nUsage:"
  And the fake backend operation count = 0
  And a read from the test's read end of the stdin pipe returns "pw\n" (no input consumed)
  Examples: <command> = add | set | rm

Scenario SC-61: Item label (FR-38)
  When the operator runs "printf 'pw\n' | nyckel add sw1"
  Then the fake backend item for "sw1" has label "nyckel: sw1"

Scenario SC-62: Foreign items are untouched (FR-42, BR-01)
  Given the fake backend holds an item with service "other" and account "router2", and no nyckel entry "router2"
  When the operator runs "nyckel rm router2" and "nyckel ls"
  Then rm exits 3, ls output does not contain "router2", and the foreign item still exists

Scenario Outline SC-63: Backend state during management (E-10, E-11)
  Given the fake backend is <state>
  When the operator runs "nyckel ls"
  Then exit status = <code>
  Examples: locked, unlock cancelled -> 4 | unavailable -> 5 | locked, unlock succeeds -> 0

Scenario Outline SC-89: Signal while a secret is in memory (FR-71, FR-72, FR-80, FR-81, E-38, BR-20 c, BR-22 b)
  Given the pty harness and the operator runs "nyckel set sw1"
  When the operator has typed "pw\n" at "Secret for sw1: " and the harness sends <signal> at "Repeat secret: "
  Then exit status = <code>, stderr (the pty output) contains <notice>, the pty ECHO flag equals its value before the run
  And the fake backend write count = 0
  Examples:
    | <signal> | <code> | <notice>                          |
    | SIGTERM  | 143    | "nyckel: terminated by SIGTERM" |
    | SIGHUP   | 129    | "nyckel: terminated by SIGHUP"  |
    | SIGINT   | 130    | "nyckel: interrupted by SIGINT" |
    | SIGQUIT  | 131    | "nyckel: terminated by SIGQUIT" |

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
  Given the pty harness starts "nyckel set sw1" with SIGHUP ignored (as under nohup) and SIGINT, SIGTERM, SIGQUIT at their default disposition
  When the operator has typed "pw\n" at "Secret for sw1: ", the harness sends SIGHUP at "Repeat secret: " and then types "pw\n"
  Then exit status = 0 and the secret of "sw1" = "pw"
  And the pty output does not contain "terminated by SIGHUP"
```

Native backends (CI jobs of NFR-13)
```
Scenario SC-64: macOS Keychain round trip (FR-39, FR-38, FR-42)
  Given a macOS CI runner with a temporary keychain created by "security create-keychain", set as default and unlocked
  And a foreign generic password item with service "other" and account "it-test-1"
  When the operator runs "printf 'pw\n' | nyckel set it-test-1", "nyckel ls", then "nyckel rm it-test-1"
  Then "security find-generic-password -s nyckel -a it-test-1" (attributes only) finds the item with label "nyckel: it-test-1" after set
  And ls lists "it-test-1" exactly once, rm exits 0, the nyckel item is gone and the foreign item still exists

Scenario SC-65: Linux Secret Service round trip, headless (FR-40, FR-38, FR-42)
  Given a Linux CI job running under "dbus-run-session" with "gnome-keyring-daemon --unlock --components=secrets" (password from stdin)
  And a foreign item with attributes service="other", account="it-test-1"
  When the operator runs "printf 'pw\n' | nyckel set it-test-1", "nyckel ls", then "nyckel rm it-test-1"
  Then after set the default collection holds an item with service "nyckel" and label "nyckel: it-test-1"
  And ls lists "it-test-1" exactly once, the nyckel item is gone after rm and the foreign item still exists

Scenario SC-86: macOS locked keychain without interaction (FR-41, E-10)
  Given the CI keychain of SC-64 holding entry "it-test-2", locked with "security lock-keychain", and no GUI session
  When the operator runs "nyckel ls"
  Then exit status = 4 and stderr starts with "nyckel: "

Scenario SC-87: Linux locked collection without a prompter (FR-65, E-10, A-17)
  Given the CI session of SC-65 with the default collection locked through the Secret Service "Lock" method
  When the operator runs "nyckel ls"
  Then exit status = 4
  Accepted fallback (A-17): gnome-keyring exits when its prompter has no display, and only the caller of "Unlock" may dismiss a prompt, so the test provides a prompter that cancels every prompt and still expects exit 4.

Scenario SC-99: Concurrent add for one entry stores at most one secret (FR-79, FR-84, FR-85, E-41)
  Given the CI session of SC-65 with no nyckel entry "race-1"
  When 8 processes "printf 'pw<N>\n' | nyckel add race-1" (N = 1 to 8) are started concurrently
  Then at most one process exits 0 and every other process exits 7
  And the default collection holds at most one item with service "nyckel" and account "race-1"; if a process exited 0, that item's secret is that process's "pw<N>", otherwise no such item exists
  And when no process exited 0, a following "printf 'pw9\n' | nyckel add race-1" exits 0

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
  When the operator runs "nyckel --pass router -p 2201 admin@localhost echo ok"
  Then stdout = "ok\n", exit status = 0 and the sshd-pw log has exactly one "Accepted password for admin"

Scenario SC-79: Wrong password, password-only server: one attempt (E-33, C-15)
  Given entry "router" holds "wrong-pw"
  When the operator runs "nyckel --pass router -p 2201 admin@localhost true"
  Then exit status = 255, the sshd-pw log has exactly one "Failed password for admin" and the fake backend read count = 1

Scenario SC-80: Wrong password, server offers keyboard-interactive and password (FR-23, BR-13, C-15)
  Given entry "router" holds "wrong-pw"
  When the operator runs "nyckel --pass router -p 2202 admin@localhost true"
  Then the sshd-ki log has exactly one "Failed keyboard-interactive/pam for admin" line and zero "Failed password for admin" lines
  And ssh terminated by SIGTERM (status 143) and stderr contains "aborting connection"

Scenario SC-81: Generic mode with real scp, default NumberOfPasswordPrompts (FR-23, BR-13)
  Given entry "router" holds "wrong-pw"
  When the operator runs "nyckel --pass router -- scp -P 2201 /etc/hostname admin@localhost:/tmp/x"
  Then the sshd-pw log has exactly one "Failed password for admin" and scp exits non-zero

Scenario SC-82: ProxyJump: jump host prompt delegated, target receives the secret (BR-04 e, C-16)
  Given SSH_ASKPASS points to an askpass that prints "jump-pw-1"
  When the operator runs "nyckel --pass router -J jumpuser@localhost:2203 -p 2201 admin@localhost true"
  Then exit status = 0, the sshd-jump log has one "Accepted password for jumpuser" and no failed attempt
  And the sshd-pw log has one "Accepted password for admin" and the fake backend read count = 1

Scenario SC-83: 1023-byte password with a real client and server (FR-66, BR-07, C-07)
  Given entry "long" holds the 1023-byte password of longuser
  When the operator runs "nyckel --pass long -p 2201 longuser@localhost true"
  Then exit status = 0

Scenario SC-84: Minimum client version 8.4p1, unprefixed keyboard-interactive prompt (BR-08, BR-03, C-08)
  Given PATH starts with the OpenSSH 8.4p1 client
  When the operator runs "nyckel --pass router -p 2202 admin@localhost true"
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
Scenario SC-66: Canaries never leak (FR-43, FR-44, FR-45, FR-46, FR-117, FR-163, NFR-03; changed in 3.0: second canary)
  Given the full integration test suite runs with the canary secret "canary-7f3a9c" and the 1Password canary "op-canary-4b1d9e"
  When every scenario of this document that runs nyckel with the fake backend or the fake op has completed, including the `-v`, `explain`, `--dry-run` and 1Password scenarios
  Then neither canary occurs in any recorded argv (including the `ssh -G` and `op` invocations), any recorded environment (including the `op` children's), any nyckel stderr (including debug lines and abort lines), any report
  And neither canary occurs in any file created or modified under the test's HOME, TMPDIR and XDG_RUNTIME_DIR, except the fake backend state file and the fake op items file
  And each canary occurs on stdout only in askpass runs that FR-21 classifies as releases

Scenario SC-67 [unit (design)]: Secret buffer type zeroes its contents (FR-47, FR-179, FR-70, FR-91)
  Given a value of the secret buffer type holding "canary-7f3a9c"
  When the zeroize operation that its drop handler and the signal path of FR-70 call runs on the value
  Then reading the value's storage before deallocation yields only 0x00 bytes
  And inspection confirms that every secret held by nyckel's own code is stored only in that type, that in `add`/`set` the secret stays in the signal-registered input buffer until the backend write returns, and that the FR-70 signal path calls the zeroize operation, with the A-18 transient copy (askpass mode, and `fill` for a native entry) as the only accepted exception

Scenario Outline SC-68: Core dumps disabled (FR-48, FR-180)
  Given Linux, the pty harness, and a fake backend whose read blocks until released by the test
  When <process> is waiting at <point>
  Then /proc/<pid>/limits of that process shows "Max core file size" soft limit 0
  Examples:
    | <process>                                   | <point>                   |
    | askpass mode for "admin@h's password: "     | the backend read          |
    | "nyckel set sw1"                          | the prompt "Repeat secret: " |

Scenario Outline SC-97: Process memory is closed to same-user processes (FR-75, FR-181)
  Given Linux, the tests run as a non-root user, the pty harness, and a fake backend whose read blocks until released by the test
  When <process> is waiting at <point>
  Then opening /proc/<pid>/mem of that process for reading from the test process fails with EACCES
  Examples:
    | <process>                                   | <point>                   |
    | askpass mode for "admin@h's password: "     | the backend read          |
    | "nyckel set sw1"                          | the prompt "Repeat secret: " |

Scenario SC-98: A refused swap exclusion is silent (FR-77)
  Given Linux, a non-root user, and nyckel started with RLIMIT_MEMLOCK soft and hard limit 0
  When the operator runs "printf 'pw\n' | nyckel set sw1"
  Then exit status = 0, stderr is empty and the fake backend secret of "sw1" = "pw"

Scenario Outline SC-100 [unit (design)]: Failed process hardening in askpass mode (FR-86, FR-87, FR-97, FR-108, E-42, E-44)
  Given a unit test with the result of the process hardening (FR-48, FR-75) replaced by the error "prctl refused", and <requester>
  When the askpass routing decision runs
  Then the decision is <outcome>
  And the decision is neither a release nor a delegation
  Examples:
    | <requester>                                                             | <outcome>                                                                                       |
    | a password prompt from the bound ssh process R                          | abort (BR-13) of R with reason "cannot disable core dumps: prctl refused"                       |
    | an other prompt, or a password prompt from a process that is not bound  | exit status 1 with the message "cannot disable core dumps: prctl refused" (stderr line "nyckel: " + message, BR-09) |

Scenario SC-101: Secret input buffers are locked in memory (FR-76)
  Given Linux, the pty harness, and nyckel started with an RLIMIT_MEMLOCK soft limit of at least 64 KiB
  When the operator runs "nyckel set sw1" and has typed "pw\n" at "Secret for sw1: "
  Then while nyckel waits at "Repeat secret: ", the "VmLck" value in /proc/<pid>/status of nyckel is at least 4 kB
```

Mapping mode, config file and destination (v0.2)
```
Scenario Outline SC-110: Mapping-mode arguments (FR-120, FR-121, FR-125, FR-126, FR-129, FR-168, BR-26, BR-27 a)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "nyckel <args>"
  Then fake-ssh records a -G invocation with argv[1..] = ["-G"] followed by <ssh args>
  And the connecting fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1"] followed by <ssh args>, NYCKEL_ENTRY = "router", and a non-empty NYCKEL_BINDING (FR-168)
  And the wrapper's stderr <debug> a line starting with "nyckel: debug: "
  Examples:
    | <args>                   | <ssh args>                           | <debug>          |
    | "admin@h"                | ["admin@h"]                          | contains no      |
    | "-p 2222 admin@h uptime" | ["-p", "2222", "admin@h", "uptime"]  | contains no      |
    | "-vv admin@h"            | ["-vv", "admin@h"]                   | contains no      |
    | "-v admin@h -v"          | ["admin@h", "-v"]                    | contains         |

Scenario Outline SC-111: Argument lists that are usage errors (FR-123, FR-124, BR-26, BR-38, E-50, E-51)
  Given NYCKEL_ENTRY is unset
  When the operator runs "nyckel <args>"
  Then exit status = 2, stdout is empty and stderr starts with "nyckel: <reason>\nUsage:"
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

Scenario SC-112: A single-argument mapping invocation under NYCKEL_ENTRY runs askpass mode (FR-01, BR-12, A-22)
  Given NYCKEL_ENTRY=router and NYCKEL_ORIG_ASKPASS points to orig-askpass
  When the operator runs "nyckel myhost"
  Then orig-askpass records argv[1] = "myhost", nyckel stdout = "orig-answer\n" and exit status = 0
  And fake-ssh records no invocation and the fake backend operation count = 0

Scenario Outline SC-113: The first matching rule selects the entry (FR-126, BR-29, BR-30)
  Given the fake backend holds the entries "router", "lan", "rootpw", "other", "ad" and "fallback", fake-ssh is configured with no prompts, and the config file is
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
    [[host]]
    match = "*"
    entry = "fallback"
  And fake-ssh's -G table maps the destination argument "t" to user <user> and hostname <hostname>
  When the operator runs "nyckel t"
  Then the connecting fake-ssh records NYCKEL_ENTRY = <entry>
  And the fake backend exists count for <entry> = 1 and the read count for every entry = 0
  Examples:
    | <user>       | <hostname>  | <entry>    | (reason)                                 |
    | "admin"      | "10.0.0.7"  | "router"   | rule 1 matches before rule 4             |
    | "bob"        | "sw1.lan"   | "lan"      | host pattern, any user, case folded      |
    | "root"       | "10.0.1.9"  | "rootpw"   |                                          |
    | "Root"       | "10.0.0.7"  | "other"    | user compared case-sensitively           |
    | "alice@corp" | "h"         | "ad"       | user containing "@"                      |
    | "nobody"     | "x.example" | "fallback" | only the last rule, "*", matches     |
    | "admin"      | "10.0.0.7.attacker.example" | "router" | counter-example: "*" also matches dots (A-38 h) |

Scenario Outline SC-114: No rule: pass-through (FR-121, FR-188, FR-189, FR-190, BR-14, BR-29, BR-40, E-52; changed in 2.1)
  Given the config file holds only the rule match = "admin@other", entry = "router", fake-ssh is configured with no prompts, and SSH_ASKPASS is unset in the operator environment
  When the operator runs "nyckel <args>"
  Then fake-ssh records one -G invocation with argv[1..] = ["-G"] followed by <ssh args>
  And the connecting fake-ssh records argv[1..] = <ssh args>, no SSH_ASKPASS, no SSH_ASKPASS_REQUIRE and no NYCKEL_ENTRY
  And the observed exit status = 0 (fake-ssh's), and the fake backend operation count = 0
  Examples:
    | <args>        | <ssh args>          |
    | "admin@h"     | ["admin@h"]         |
    | "foo"         | ["foo"]             |
    | "get router"  | ["get", "router"]   |
  (The last two rows were usage errors in v0.1, contract change 1; all rows exited 9 in 2.0, contract change 11.)

Scenario Outline SC-115: Missing config file (FR-136, FR-194, BR-28 a, BR-40, E-52; changed in 2.1)
  Given the config file path <state>, and fake-ssh is configured with no prompts
  When the operator runs "nyckel admin@h", and then "nyckel --pass router admin@h"
  Then the first run starts a connecting fake-ssh with argv[1..] = ["admin@h"] and no NYCKEL_ENTRY, fake-ssh records no -G invocation, and the first run writes nothing to stderr
  And the second run starts fake-ssh with NYCKEL_ENTRY = "router"
  Examples: <state> = does not exist | is a symbolic link to a file that does not exist

Scenario Outline SC-116: Config file checks (FR-134, FR-137, FR-138, FR-194, BR-28 b to g, E-55, E-56, E-57)
  Given the config file is <file>
  When the operator runs "nyckel admin@h"
  Then the outcome is <outcome>
  And when the outcome is exit 10: stderr starts with "nyckel: <P>", stderr does not contain "canary-7f3a9c", fake-ssh records no -G invocation, no connecting fake-ssh was started and the fake backend operation count = 0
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
    | default = 5                                                                    | exit 10, stderr contains "'default' was removed" |
    | 1001 rules match = "x<N>", entry = "router" (shorter than 64 KiB)              | exit 10                                |
    | the rule admin@h -> router, mode 0400                                          | connecting fake-ssh started            |
    | a symbolic link to a mode-0600 file with the rule admin@h -> router            | connecting fake-ssh started            |
    | an empty file                                                                  | pass-through: connecting fake-ssh started without NYCKEL_ENTRY, no -G invocation (FR-194; exit 9 before 2.1) |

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
  When the operator runs "nyckel --pass router admin@h" and "nyckel --dry-run --pass router admin@h"
  Then the first run starts fake-ssh with NYCKEL_ENTRY = "router" and the second run exits 0
  And fake-ssh records no -G invocation in either run

Scenario SC-119: An explicit entry wins over the matching rules (FR-132, BR-29, A-31)
  Given the config file holds the rules match = "admin@h", entry = "lan" and match = "*", entry = "fallback"
  When the operator runs "nyckel --pass router admin@h"
  Then fake-ssh records NYCKEL_ENTRY = "router" and the fake backend exists count for "lan" and for "fallback" = 0

Scenario Outline SC-120: Config file location (BR-25, FR-194)
  Given XDG_CONFIG_HOME = <xdg>, HOME = <home>, and a config file with the rule match = "admin@h", entry = "router" only at <location> (T is the test's temporary directory)
  When the operator runs "nyckel admin@h"
  Then <outcome>
  Examples:
    | <xdg>          | <home>   | <location>                         | <outcome>                                                   |
    | "T/xdg"        | "T/h"    | T/xdg/nyckel/config.toml         | fake-ssh records NYCKEL_ENTRY = "router"                  |
    | unset          | "T/h"    | T/h/.config/nyckel/config.toml   | fake-ssh records NYCKEL_ENTRY = "router"                  |
    | "relative/xdg" | "T/h"    | T/h/.config/nyckel/config.toml   | fake-ssh records NYCKEL_ENTRY = "router"                  |
    | unset          | unset    | none                               | pass-through: fake-ssh records no NYCKEL_ENTRY and no -G invocation, and stderr is empty (FR-194; exit 9 before 2.1) |

Scenario Outline SC-121: ssh -G failure (FR-128, BR-27 d, E-53, E-54)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh with -G is configured to <behaviour>
  When the operator runs "nyckel admin@h"
  Then exit status = 11 and stderr contains "nyckel: cannot resolve the destination with ssh -G: " and <cause>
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
    | sleep 30 s                                               | "timed out"; nyckel exits within 7 s and the -G child no longer runs |

Scenario SC-122: The ssh -G child reads the null device and its output stays private (FR-130, FR-131)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh with -G also writes the line "MARKER-G"
  When the operator runs "nyckel explain admin@h" with stdin a pipe that holds "data\n"
  Then fake-ssh records that the stdin of its -G invocation is the null device
  And nyckel stdout does not contain "MARKER-G"

SC-123: retired in 3.6 (FR-139 retired).
```

explain, --dry-run and -v (v0.2)
```
Scenario SC-124: explain reports the selected entry without reading it (FR-122, FR-150, FR-151, FR-152, FR-153, BR-36)
  Given the config file <P> holds these lines, starting at line 1:
    # example
    (empty line)
    # rules
    [[host]]
    match = "admin@h"
    entry = "router"
    [[host]]
    match = "*"
    entry = "fallback"
  When the operator runs "nyckel explain -p 2222 admin@h"
  Then stdout = "destination: admin@h\nrule: <P>:4 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: exists\n" and exit status = 0
  And the fake backend exists count = 1 and read count = 0
  And fake-ssh records one -V and one -G invocation (argv[1..] = ["-G", "-p", "2222", "admin@h"]) and no other invocation

Scenario Outline SC-125: explain outcomes (FR-152, BR-14, BR-36, BR-40, E-09, E-10, E-11, E-52, E-53, E-57)
  Given <setup>
  When the operator runs "nyckel explain admin@h"
  Then exit status = <code> and stdout = <stdout>
  Examples:
    | <setup>                                                                          | <code> | <stdout>                                                                                           |
    | config: one rule (line 1) match = "*", entry = "fallback"; the fake backend also holds "fallback"        | 0      | "destination: admin@h\nrule: <P>:1 *\nentry: fallback\nhost check: each password prompt\nbackend: test\nentry status: exists\n"       |
    | config: one rule match = "admin@x", entry = "router"                 | 0      | "destination: admin@h\nrule: none (pass-through)\nentry: none\n" (exit 9 and "rule: none" before 2.1) |
    | config: one rule (line 1) match = "admin@h", entry = "nosuch"                    | 3      | "destination: admin@h\nrule: <P>:1 admin@h\nentry: nosuch\nhost check: each password prompt\nbackend: test\nentry status: not found\n" |
    | config: one rule (line 1) admin@h -> router; fake backend locked, unlock cancelled | 4      | "destination: admin@h\nrule: <P>:1 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: locked\n"  |
    | config: one rule (line 1) admin@h -> router; fake backend unavailable             | 5      | "destination: admin@h\nrule: <P>:1 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: unavailable\n" |
    | config: one rule admin@h -> router; fake-ssh -G exits 255                         | 11     | empty                                                                                              |
    | config: a TOML syntax error                                                       | 10     | empty                                                                                              |

Scenario Outline SC-126: --dry-run reports and starts nothing (FR-103, FR-154, FR-155, FR-156, FR-157, BR-36)
  Given the config file <P> holds at line 1 the rule match = "admin@h", entry = "router", and <S> is the path of the fake-ssh executable on PATH
  When the operator runs "nyckel <args>"
  Then exit status = 0 and stdout = <report>
  And no connecting fake-ssh and no fake-scp was started, and the fake backend read count = 0
  Examples:
    | <args>                                               | <report>                                                                                                                                       |
    | "--dry-run --pass router admin@h"                    | "rule: --pass\nentry: router\nhost check: none (--pass)\nbackend: test\nentry status: exists\ncommand: <S> -o NumberOfPasswordPrompts=1 admin@h\n"                          |
    | "--dry-run admin@h 'echo hi'"                        | "destination: admin@h\nrule: <P>:1 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: exists\ncommand: <S> -o NumberOfPasswordPrompts=1 admin@h \"echo hi\"\n" |
    | "--dry-run --pass router -- scp f admin@h:/tmp/"     | "rule: --pass\nbinding: <P>:1 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: exists\ncommand: scp f admin@h:/tmp/\n"                    |

Scenario SC-127: --dry-run stops at a failing step (FR-157, BR-14, BR-36, E-09)
  When the operator runs "nyckel --dry-run --pass nosuch admin@h"
  Then exit status = 3 and stdout = "rule: --pass\nentry: nosuch\nhost check: none (--pass)\nbackend: test\nentry status: not found\n"

Scenario SC-128: -v logs the pre-flight steps on stderr (FR-158, FR-159, FR-162, BR-35 a)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "nyckel -v admin@h"
  Then the wrapper's stderr has lines starting with "nyckel: debug: ssh: ", "nyckel: debug: config: <P>: 1 rules", "nyckel: debug: destination: admin@h", "nyckel: debug: rule: <P>:1 admin@h", "nyckel: debug: entry: router", "nyckel: debug: host check: each password prompt" and "nyckel: debug: exec: ", in this order
  And the connecting fake-ssh records NYCKEL_VERBOSE = "1"

Scenario SC-129: -v in askpass mode logs decisions, never values (FR-161, FR-162, FR-163, FR-175, FR-176, BR-35 b, BR-09)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass, and fake-ssh asks "Are you sure you want to continue connecting (yes/no/[fingerprint])? " and then "admin@h's password: "
  When the operator runs "nyckel -v --pass router admin@h" and both askpass runs complete
  Then the first askpass run's stdout = "orig-answer\n", and its stderr contains "nyckel: debug: prompt: other prompt: " and "nyckel: debug: action: delegate: original askpass"
  And the second askpass run's stdout = "canary-7f3a9c\n", and its stderr contains "nyckel: debug: prompt: password prompt: admin@h's password: ", "nyckel: debug: requester ", ": bound" and "nyckel: debug: action: release"
  And neither askpass run's stderr contains "canary-7f3a9c" or "orig-answer"

Scenario SC-130: Without -v nothing is logged, and an inherited marker is removed (FR-160, FR-161)
  Given NYCKEL_VERBOSE=1 in the operator environment
  When the operator runs "nyckel --pass router admin@h" and fake-ssh asks "admin@h's password: "
  Then fake-ssh's environment has no NYCKEL_VERBOSE
  And neither the wrapper nor the askpass run writes a line containing "nyckel: debug: "

Scenario Outline SC-131: A failed debug write changes nothing (FR-164, FR-169, E-63)
  Given the config file holds the rule match = "admin@h", entry = "router"
  When the operator runs "nyckel -v explain admin@h" with stderr <stderr>
  Then stdout and exit status equal those of "nyckel explain admin@h" with stderr open
  And the config file content is unchanged
  Examples: <stderr> = closed | a pipe whose read end is closed
```

Host binding in generic mode and mapping mode (v0.2)
```
Scenario Outline SC-132: Generic mode refuses an entry that no rule names (FR-141, E-58)
  Given <config>
  When the operator runs "nyckel --pass router -- scp f admin@h:/tmp/"
  Then exit status = 9 and stderr contains "nyckel: entry 'router' is bound to no host in <P>"
  And fake-scp was not started and the fake backend operation count = 0
  Examples: <config> = the config file holds only the rule match = "admin@h", entry = "other" | there is no config file

Scenario Outline SC-133: Binding data reaches generic mode and mapping mode with a matched rule only (FR-142, FR-143, FR-168, BR-34)
  Given the config file holds the rules match = "*@h", entry = "router" and match = "*", entry = "fallback", the fake backend also holds "fallback", and NYCKEL_BINDING = "stale" in the operator environment
  When the operator runs "<command>"
  Then <outcome>
  Examples:
    | <command>                                  | <outcome>                                                                 |
    | "nyckel --pass router -- scp f h:/tmp/"  | fake-scp records a non-empty NYCKEL_BINDING that differs from "stale"   |
    | "nyckel admin@h"                         | fake-ssh records a non-empty NYCKEL_BINDING that differs from "stale"   |
    | "nyckel admin@other"                     | fake-ssh records NYCKEL_BINDING = "1\nrouter\t*@h\nfallback\t*"        |
    | "nyckel --pass router h"                 | fake-ssh's environment has no NYCKEL_BINDING                            |

Scenario Outline SC-134: Host check in generic mode (FR-144, FR-145, FR-147, FR-30, BR-04 g, BR-31, BR-32, E-59)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass, the fake backend holds "router" and "other", and the config file is
    [[host]]
    match = "admin@good"
    entry = "router"
    [[host]]
    match = "*@good"
    entry = "other"
    [[host]]
    match = "*@*.lan"
    entry = "router"
  When the operator runs "nyckel --pass router -- ssh-runner <dest>" and the fake-ssh started by ssh-runner asks "admin@good's password: "
  Then that fake-ssh records the answer <answer>, and the askpass stderr <stderr>
  And the fake backend read count = <reads>, and for the delegated rows the record directory holds no record for that fake-ssh
  Examples:
    | <dest>       | <answer>        | <stderr>                                                                          | <reads> |
    | admin@good   | "canary-7f3a9c" | is empty                                                                          | 1       |
    | bob@good     | "orig-answer"   | contains "nyckel: entry 'router' is not bound to bob@good; prompt delegated"    | 0       |
    | admin@SW.lan | "canary-7f3a9c" | is empty                                                                          | 1       |
    | admin@evil   | "orig-answer"   | contains "nyckel: entry 'router' is not bound to admin@evil; prompt delegated"  | 0       |
  (Every fake-ssh sends the same prompt naming admin@good: the prompt text does not decide, A-29.)

Scenario SC-135: Generic mode releases only to bound destinations, as the documentation states (BR-37, BR-31, BR-32, A-05, E-59)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass, and the config file holds only the rule match = "admin@good.example", entry = "router"
  When the operator runs "nyckel --pass router -- ssh-runner admin@good.example --next admin@evil.example", and each fake-ssh asks "admin@good.example's password: "
  Then the fake-ssh for admin@good.example records the answer "canary-7f3a9c"
  And the fake-ssh for admin@evil.example records the answer "orig-answer", and nothing recorded for it contains "canary-7f3a9c"
  And the askpass stderr contains "nyckel: entry 'router' is not bound to admin@evil.example; prompt delegated", and the fake backend read count = 1

Scenario Outline SC-136: Undeterminable destination (FR-146, FR-147, BR-27 e, BR-32 d, BR-34, E-61, E-69)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass, the config file holds the rule match = "*", entry = "router", and <condition>
  When the operator runs "nyckel --pass router -- ssh-runner <runner options> admin@h" and fake-ssh asks "admin@h's password: "
  Then fake-ssh records the answer "orig-answer", the askpass stderr contains "nyckel: cannot determine the destination of ssh process " and <cause>, and the fake backend read count = 0
  Examples:
    | <condition>                                           | <runner options>                    | <cause>                                         |
    | fake-ssh with -G exits 255 with stderr "bad config"   | (none)                              | "bad config"                                    |
    | fake-ssh with -G sleeps 30 s                          | (none)                              | "timed out"; the askpass run ends within 7 s    |
    | (none)                                                | --unset NYCKEL_BINDING            | "no binding data"                               |
    | (none)                                                | --set NYCKEL_BINDING=garbage      | "invalid binding data"                          |
    | fake-ssh with -G exits 0 and leaves out both the user and the hostname line | (none)        | "no user or hostname" (BR-27 e is a failure in the host check) |
  (Unreadable arguments of R, E-60: SC-140.)

Scenario SC-137: The host check resolves R's own arguments with R's executable (FR-130, BR-27 a, BR-27 b, BR-33, C-19)
  Given the config file holds the rule match = "admin@h", entry = "router", and a copy of fake-ssh named "ssh" in a directory D that is not on PATH
  When the operator runs "nyckel --pass router -- ssh-runner --exe D/ssh --chdir T/wd -F cfg -p 2222 admin@h" and D/ssh asks "admin@h's password: "
  Then D/ssh records a -G invocation with argv[1..] = ["-G", "-F", "cfg", "-p", "2222", "admin@h"], working directory T/wd and the null device as stdin
  And the connecting D/ssh records the answer "canary-7f3a9c"

Scenario SC-138: The binding is fixed at wrapper start (FR-135, BR-34, A-30, E-64)
  Given the config file holds the rule match = "admin@h", entry = "router"
  When the operator runs "nyckel --pass router -- ssh-runner --wait <go> admin@h", the test then rewrites the config file to the rule match = "admin@h", entry = "other" and creates <go>, and fake-ssh asks "admin@h's password: "
  Then fake-ssh records the answer "canary-7f3a9c"

Scenario Outline SC-139: Which prompts get a host check (BR-32 a, FR-133, FR-149, FR-168)
  Given the config file holds the rule match = "admin@good", entry = "router", and NYCKEL_ORIG_ASKPASS points to orig-askpass
  When the operator runs "<command>" and fake-ssh asks <prompt>
  Then fake-ssh records the answer <answer> and <g> -G invocations
  Examples:
    | <command>                                  | <prompt>                           | <answer>        | <g> |
    | "nyckel --pass router -- ssh admin@good" | "admin@good's password: "          | "canary-7f3a9c" | 1   |
    | "nyckel --pass router -- ssh admin@evil" | "admin@evil's password: "          | "orig-answer"   | 1   |
    | "nyckel --pass router admin@evil"        | "admin@evil's password: "          | "canary-7f3a9c" | 0   |
    | "nyckel --pass router -- ssh admin@good" | "Enter passphrase for key '/k': "  | "orig-answer"   | 0   |
    | "nyckel admin@good"                      | "admin@good's password: "          | "canary-7f3a9c" | 2   |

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
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass, the config file holds the rule match = "admin@evil", entry = "other" followed by the rule match = "*", entry = "router", and fake-ssh's -G resolves "t" to user "admin" and hostname "good" on its first invocation and to <second> from its second invocation on
  When the operator runs "nyckel t" and fake-ssh asks "admin@good's password: "
  Then fake-ssh records NYCKEL_ENTRY = "router", 2 -G invocations, the answer <answer>, and an askpass stderr that <stderr>
  Examples:
    | <second>         | <answer>        | <stderr>                                                                         | (reason)                                         |
    | "admin", "good"  | "canary-7f3a9c" | is empty                                                                         | same destination                                 |
    | "admin", "other" | "canary-7f3a9c" | is empty                                                                         | the matched catch-all rule binds every destination that no earlier rule matches (BR-31) |
    | "admin", "evil"  | "orig-answer"   | contains "nyckel: entry 'router' is not bound to admin@evil; prompt delegated" | the earlier rule in the binding data names "other" (BR-31) |

Scenario Outline SC-145: A second password prompt after a release is aborted without a second host check (FR-166, FR-167, BR-32 g, BR-24, E-14)
  Given the config file holds the rule match = "*", entry = "router", fake-ssh's -G uses its default resolution for its first <n> invocations and exits 255 from invocation <n> + 1 on, and fake-ssh catches SIGTERM, records its arrival, and asks "admin@h's password: " twice
  When the operator runs "<command>"
  Then the first askpass run outputs "canary-7f3a9c"
  And the second askpass run writes a stderr line containing "aborting connection" and no line containing "cannot determine the destination", and fake-ssh records the SIGTERM arrival
  And fake-ssh records exactly <n> -G invocations and the fake backend read count = 1
  Examples:
    | <command>                                     | <n> | (mode)                                               |
    | "nyckel --pass router -- ssh-runner admin@h" | 1   | generic mode: the first prompt's host check          |
    | "nyckel admin@h"                            | 2   | mapping mode: the wrapper's and the first prompt's   |

Scenario SC-146: A nested ssh in generic mode is delegated without a host check (BR-04 e, BR-32 a, E-24)
  Given the fixture config file (rule "*" for "router"), NYCKEL_ORIG_ASKPASS points to orig-askpass, and the fake-ssh started by ssh-runner starts a child fake-ssh directly (ProxyJump) that asks "jump@j's password: ", and then asks "admin@h's password: " itself
  When the operator runs "nyckel --pass router -- ssh-runner admin@h" and both askpass runs complete
  Then the child's askpass run outputs "orig-answer" and its stderr contains neither "not bound" nor "cannot determine the destination"
  And the outer fake-ssh records the answer "canary-7f3a9c", and fake-ssh records exactly one -G invocation (for the outer process)

Scenario SC-147: An invalid NYCKEL_ENTRY in generic mode is delegated (E-59, BR-24 step 3)
  Given the fixture config file (rule "*" for "router") and NYCKEL_ORIG_ASKPASS points to orig-askpass
  When the operator runs "nyckel --pass router -- ssh-runner --set 'NYCKEL_ENTRY=bad name' admin@h" and fake-ssh asks "admin@h's password: "
  Then fake-ssh records the answer "orig-answer" and is not terminated by a signal
  And the askpass stderr contains "nyckel: entry 'bad name' is not bound to admin@h; prompt delegated" and the fake backend read count = 0

Scenario Outline SC-148: Warning for a host pattern with a "*" not followed by "." (FR-171, FR-172, FR-173, BR-35 a, BR-36, A-38 h)
  Given the config file holds at line 1 the rule match = <pattern>, entry = "router", fake-ssh's -G table maps "t" to user "admin" and hostname <hostname>, and W is the line "warning: host pattern '<host pattern>' has a '*' that is not followed by '.', so it also matches hostnames in other domains; prefer an exact hostname or a suffix pattern that starts with '*.', such as '*.corp.example'"
  When the operator runs "<command>"
  Then <outcome>
  Examples:
    | <command>                                                  | <pattern>            | <hostname>          | <host pattern> | <outcome>                                                                                      |
    | "nyckel explain t"                                       | "admin@10.0.0.*"     | "10.0.0.7"          | 10.0.0.*       | the stdout line after the "rule: " line is W                                                   |
    | "nyckel explain t"                                       | "10.0.0.*"           | "10.0.0.7"          | 10.0.0.*       | the stdout line after the "rule: " line is W                                                   |
    | "nyckel explain t"                                       | "*corp.example"      | "evilcorp.example"  | *corp.example  | the stdout line after the "rule: " line is W                                                   |
    | "nyckel explain t"                                       | "admin@10.0.0.7"     | "10.0.0.7"          | -              | stdout has no line starting with "warning:"                                                    |
    | "nyckel explain t"                                       | "*.corp.example"     | "db.corp.example"   | -              | stdout has no line starting with "warning:"                                                    |
    | "nyckel explain t"                                       | "db*.corp.example"   | "db1.corp.example"  | -              | stdout has no line starting with "warning:"                                                    |
    | "nyckel explain t"                                       | "admin@*"            | "10.0.0.7"          | -              | stdout has no line starting with "warning:"                                                    |
    | "nyckel --dry-run --pass router -- scp f t:/tmp/"        | "10.0.0.*"           | "10.0.0.7"          | 10.0.0.*       | the stdout line after the "binding: " line is W                                                |
    | "nyckel -v t" (no prompt)                                | "admin@10.0.0.*"     | "10.0.0.7"          | 10.0.0.*       | the stderr line after the "nyckel: debug: rule: " line is "nyckel: debug: " followed by W |
    | "nyckel t" (fake-ssh asks "admin@10.0.0.7's password: ") | "admin@10.0.0.*"     | "10.0.0.7"          | 10.0.0.*       | no stdout or stderr line of the wrapper or the askpass run contains "warning"                  |

Scenario Outline SC-149: --dry-run in generic mode looks up the command (FR-170, FR-157, BR-14, E-12, E-13)
  Given the fixture config file (rule "*" for "router") and <setup>
  When the operator runs "nyckel --dry-run --pass router -- <cmd> x"
  Then exit status = <code>, stderr contains <text>, and stdout has no line starting with "command:"
  Examples:
    | <cmd>        | <setup>                                           | <code> | <text>                            |
    | no-such-cmd  | no "no-such-cmd" on PATH                          | 127    | "nyckel: no-such-cmd: not found" |
    | tool         | a file "tool" with mode 0644 is the only "tool" on PATH | 126 | "tool"                        |

Scenario SC-150: Closed standard descriptors are connected to the null device (FR-169, E-66)
  Given the config file holds the rule match = "admin@h", entry = "router", and fake-ssh is configured with no prompts
  When nyckel is started as "nyckel admin@h" with the file descriptors 0, 1 and 2 closed
  Then fake-ssh records that its file descriptors 0, 1 and 2 are the null device
  And the config file content is unchanged

Scenario SC-151 [unit (design)]: Other exec failures exit 1 (E-65, BR-09)
  Given a unit test with the exec of the target replaced by one that fails with E2BIG
  When the wrapper maps the exec failure for the program "scp"
  Then the outcome is exit status 1 with the message "scp: " followed by the operating system's description of E2BIG

Scenario Outline SC-152: Generic-mode refusals and the catch-all rule, as the documentation states (FR-141, BR-31, BR-37, A-31, E-58)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass and the config file <config>
  When the operator runs "<command>" and a started fake-ssh asks "admin@evil.example's password: "
  Then <outcome>
  Examples:
    | <config>                                                  | <command>                                                     | <outcome>                                                       |
    | holds only the rule match = "admin@good.example", entry = "router" | "nyckel --pass other -- ssh-runner admin@good.example" | exit 9 and ssh-runner was not started                        |
    | holds only the rule match = "*", entry = "router"         | "nyckel --pass router -- ssh-runner admin@evil.example"     | fake-ssh records the answer "canary-7f3a9c"                     |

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
  Given no NYCKEL_ORIG_ASKPASS, the pty harness, and the operator runs "nyckel -v --pass router admin@h"
  When fake-ssh runs askpass with "Enter passphrase for key '/k': " and its stderr redirected to a file, and the harness types "pp-5d2e\n"
  Then askpass stdout = "pp-5d2e\n"
  And the stderr file contains "nyckel: debug: action: delegate: terminal" and does not contain "pp-5d2e"

Scenario SC-153: The usage page states mapping mode and the generic-mode binding (FR-165, BR-37; text changed in 2.1)
  Given docs/usage.md of the repository
  When its text is compared with BR-37 (line endings normalised to LF)
  Then docs/usage.md contains the text of BR-37 exactly
  And that text names the exit statuses 6, 10 and 11 with which the `--ssh` function stops before `ssh` runs (A-46, A-47, A-50)
  And neither docs/usage.md nor README.md contains a heading "Generic mode (`--`): trusted commands only"
  And README.md links to docs/usage.md
```

Pass-through and the proxy form (v0.2, revision 2.1)
```
Scenario Outline SC-158: Pass-through starts ssh as plain ssh would be started (FR-188, FR-189, FR-191, FR-192, FR-203, FR-204, BR-40 b, c, d, A-45)
  Given the config file holds only the rule match = "admin@other", entry = "router", the operator environment holds SSH_ASKPASS = the path of orig-askpass, SSH_ASKPASS_REQUIRE = "prefer", NYCKEL_VERBOSE = "1" and NYCKEL_BINDING = "stale", and fake-ssh asks "admin@h's password: " once
  When the operator runs "nyckel <args>"
  Then the connecting fake-ssh records argv[1..] = <ssh args>, an environment equal to the environment that nyckel was started with, the executable path that answered "ssh -V", and the PID of the started nyckel process
  And fake-ssh records the answer "orig-answer", and the fake backend operation count = 0
  And the run's stdout and stderr are empty: nyckel writes nothing before the exec (FR-192), and fake-ssh writes nothing to them
  Examples:
    | <args>                                         | <ssh args>                                       |
    | "admin@h"                                      | ["admin@h"]                                      |
    | "-p 2222 admin@h uptime"                       | ["-p", "2222", "admin@h", "uptime"]              |
    | "--ssh -o NumberOfPasswordPrompts=3 admin@h"   | ["-o", "NumberOfPasswordPrompts=3", "admin@h"]   |

Scenario SC-159: Pass-through does not touch a locked backend (FR-190, FR-202, BR-40 d)
  Given the fake backend is configured to report locked with the unlock cancelled, the config file holds only the rule match = "admin@other", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "nyckel admin@h"
  Then a connecting fake-ssh is started with argv[1..] = ["admin@h"]
  And the fake backend operation count = 0, unlock included

Scenario Outline SC-160: The proxy form passes every argument to ssh (FR-186, FR-187, BR-26 f, A-48)
  Given the config file holds only the rule match = "admin@other", entry = "router", the fake backend holds "router", fake-ssh is configured with no prompts, and NYCKEL_ENTRY is unset
  When the operator runs "nyckel --ssh <ssh args>"
  Then fake-ssh records a -G invocation with argv[1..] = ["-G"] followed by the words of <ssh args>
  And the connecting fake-ssh records argv[1..] = <argv> and NYCKEL_ENTRY <entry>
  And the fake backend delete and write counts = 0, the fake backend still holds "router", and the wrapper's stderr contains no line starting with "nyckel: "
  Examples:
    | <ssh args>         | <argv>                                                  | <entry>         |
    | "-v admin@h"       | ["-v", "admin@h"]                                       | unset           |
    | "-v -v admin@h"    | ["-v", "-v", "admin@h"]                                 | unset           |
    | "--dry-run admin@h"| ["--dry-run", "admin@h"]                                | unset           |
    | "ls"               | ["ls"]                                                  | unset           |
    | "rm router"        | ["rm", "router"]                                        | unset           |
    | "explain admin@h"  | ["explain", "admin@h"]                                  | unset           |
    | "-v admin@other"   | ["-o", "NumberOfPasswordPrompts=1", "-v", "admin@other"] | = "router"     |
  (Without --ssh, the first six rows are nyckel options or commands, A-48.)

Scenario Outline SC-161: The proxy form never selects askpass mode (FR-01, FR-186, BR-12, A-48)
  Given NYCKEL_ENTRY = "router", NYCKEL_ORIG_ASKPASS points to orig-askpass, the config file holds only the rule match = "admin@other", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "nyckel <args>"
  Then orig-askpass is not started, the connecting fake-ssh records argv[1..] = <ssh args>, and fake-ssh records <g> -G invocations
  Examples:
    | <args>          | <ssh args>   | <g> |
    | "--ssh"         | []           | 0   |
    | "--ssh myhost"  | ["myhost"]   | 1   |
  (Compare SC-112: "nyckel myhost" under NYCKEL_ENTRY runs askpass mode.)

Scenario Outline SC-162: Invocations without a destination pass through (FR-188, FR-193, BR-27 e, BR-40 a, E-68, E-69, C-21)
  Given the config file holds the rule match = "*", entry = "router", and fake-ssh is configured with no prompts
  When the operator runs "nyckel --ssh <ssh args>"
  Then the fake-ssh that replaced nyckel (same PID) records argv[1..] = <argv> and no NYCKEL_ENTRY
  And fake-ssh records <g> -G invocations, and the fake backend operation count = 0
  Examples:
    | <ssh args>   | <argv>               | <g> | (reason)                                          |
    | (none)       | []                   | 0   | no ssh arguments (FR-193)                         |
    | "-V"         | ["-V"]               | 1   | -G -V exits 0 without user and hostname lines     |
    | "-Q cipher"  | ["-Q", "cipher"]     | 1   | -G -Q exits 0 without user and hostname lines     |

Scenario Outline SC-163: Pre-flight failures never pass through (FR-195, FR-205, BR-40 e, E-09, E-71)
  Given <setup>
  When the operator runs "nyckel <options> --ssh <ssh args>"
  Then exit status = <code>, stderr contains <text>, no connecting fake-ssh was started, and stdout has no line starting with "command:"
  Examples:
    | <options>   | <setup>                                                                                       | <ssh args> | <code> | <text>                                                      |
    | (none)      | the config file holds a TOML syntax error                                                     | (none)     | 10     | "nyckel: <P>"                                             |
    | (none)      | the config file holds a TOML syntax error                                                     | "admin@h"  | 10     | "nyckel: <P>"                                             |
    | --dry-run   | the config file holds a TOML syntax error                                                     | "admin@h"  | 10     | "nyckel: <P>"                                             |
    | (none)      | the rule match = "*", entry = "router"; fake-ssh with -G exits 255 with stderr "usage: ssh"   | "-G"       | 11     | "cannot resolve the destination with ssh -G: usage: ssh"    |
    | --dry-run   | the rule match = "*", entry = "router"; fake-ssh with -G exits 255 with stderr "usage: ssh"   | "-G"       | 11     | "cannot resolve the destination with ssh -G: usage: ssh"    |
    | (none)      | the rule match = "*", entry = "router"; fake-ssh with -G sleeps 30 s                          | "admin@h"  | 11     | "timed out"                                                 |
    | (none)      | no config file; fake-ssh -V reports "OpenSSH_8.3p1"                                           | "admin@h"  | 6      | "8.4"                                                       |
    | (none)      | no config file; no "ssh" on PATH                                                              | "admin@h"  | 6      | "ssh"                                                       |
    | (none)      | the rule match = "admin@h", entry = "nosuch"                                                  | "admin@h"  | 3      | "nosuch"                                                    |
    | --dry-run   | the rule match = "admin@h", entry = "nosuch"                                                  | "admin@h"  | 3      | "nosuch"                                                    |
    | (none)      | the config file holds only the rule match = "*", entry = "nosuch"                              | "admin@h"  | 3      | "nosuch"                                                    |
    | --dry-run   | the config file holds only the rule match = "*", entry = "nosuch"                              | "admin@h"  | 3      | "nosuch"                                                    |

Scenario Outline SC-164: -v in pass-through (FR-158, FR-191, FR-192, BR-35 a, A-50)
  Given <config>, fake-ssh is configured with no prompts, NYCKEL_VERBOSE is unset in the operator environment, and <S> is the path of the fake-ssh executable on PATH
  When the operator runs "nyckel -v admin@h"
  Then the lines of the wrapper's stderr that start with "nyckel: debug: " start, in this order and with no other such line, with <lines>
  And the connecting fake-ssh's environment has no NYCKEL_VERBOSE and no SSH_ASKPASS
  Examples:
    | <config>                                                                    | <lines>                                                                                                                                                                                                 |
    | the config file holds only the rule match = "admin@other", entry = "router" | "nyckel: debug: ssh: ", "nyckel: debug: config: <P>: 1 rules", "nyckel: debug: destination: admin@h", "nyckel: debug: rule: none (pass-through)", "nyckel: debug: entry: none", "nyckel: debug: exec: <S> admin@h" |
    | there is no config file                                                     | "nyckel: debug: ssh: ", "nyckel: debug: config: <P>: not found", "nyckel: debug: rule: none (pass-through)", "nyckel: debug: entry: none", "nyckel: debug: exec: <S> admin@h" |

Scenario Outline SC-165: explain and --dry-run report pass-through (FR-151, FR-152, FR-156, FR-157, BR-36, BR-40, E-52, E-68, E-69)
  Given the config file <P> holds at line 1 the rule match = "admin@x", entry = "router", and <S> is the path of the fake-ssh executable on PATH
  When the operator runs "nyckel <args>"
  Then exit status = 0 and stdout = <report>
  And no connecting fake-ssh was started, and the fake backend operation count = 0
  Examples:
    | <args>                              | <report>                                                                                        |
    | "explain admin@h"                   | "destination: admin@h\nrule: none (pass-through)\nentry: none\n"                                |
    | "--dry-run admin@h"                 | "destination: admin@h\nrule: none (pass-through)\nentry: none\ncommand: <S> admin@h\n"          |
    | "--dry-run --ssh -p 2222 admin@h"   | "destination: admin@h\nrule: none (pass-through)\nentry: none\ncommand: <S> -p 2222 admin@h\n"  |
    | "--dry-run --ssh"                   | "rule: none (pass-through)\nentry: none\ncommand: <S>\n"                                         |
    | "explain -V"                        | "rule: none (pass-through)\nentry: none\n"                                                      |

Scenario SC-166: Without rules, mapping mode skips ssh -G and explain does not (FR-194, FR-150, BR-14, BR-40 a)
  Given the config file holds only the line "# no rules", and fake-ssh is configured with no prompts
  When the operator runs "nyckel admin@h", and then "nyckel explain admin@h"
  Then the first run starts a connecting fake-ssh with argv[1..] = ["admin@h"], and fake-ssh records no -G invocation during the first run
  And the second run exits 0 with stdout = "destination: admin@h\nrule: none (pass-through)\nentry: none\n", and fake-ssh records exactly one -G invocation during the second run

Scenario Outline SC-167: Pass-through under a generic-mode wrapper is decided by that wrapper's binding (FR-191, FR-203, FR-204, BR-40 c, A-45, E-70)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass, the config file holds only the rule match = "admin@good", entry = "router", T/empty is an empty directory, and <X> is the path of the nyckel executable under test
  When the operator runs "nyckel --pass router -- ssh-runner --exe <X> --set XDG_CONFIG_HOME=T/empty --ssh <dest>" (ssh-runner starts <X> with the arguments "--ssh <dest>"), and the fake-ssh that the inner nyckel replaced itself with asks "admin@good's password: "
  Then that fake-ssh records NYCKEL_ENTRY = "router" and SSH_ASKPASS_REQUIRE = "force" (the outer wrapper's values, unchanged) and the answer <answer>
  And the askpass stderr <stderr>, and fake-ssh records exactly one -G invocation (the host check; the inner nyckel finds no config file and runs none)
  Examples:
    | <dest>      | <answer>        | <stderr>                                                                           |
    | admin@good  | "canary-7f3a9c" | is empty                                                                           |
    | admin@evil  | "orig-answer"   | contains "nyckel: entry 'router' is not bound to admin@evil; prompt delegated"   |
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
  When the operator runs "nyckel admin@h"
  Then exit status = 10, stderr contains the line "nyckel: <P>:2: <reason>", and stderr does not contain <value>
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
  When the operator runs "nyckel t"
  Then the connecting fake-ssh records <outcome>
  Examples:
    | <user> | <hostname>                   | <outcome>                                   | (reason)                           |
    | "root" | "10.0.5.7"                   | NYCKEL_ENTRY = "router"                   |                                    |
    | "root" | "10.0.5.255"                 | NYCKEL_ENTRY = "router"                   | last address of the range          |
    | "Root" | "10.0.5.7"                   | no NYCKEL_ENTRY (pass-through)            | user compared case-sensitively     |
    | "root" | "10.0.6.1"                   | no NYCKEL_ENTRY (pass-through)            | outside the range                  |
    | "root" | "10.0.5.7.attacker.example"  | no NYCKEL_ENTRY (pass-through)            | a name never matches               |
    | "root" | "::ffff:10.0.5.7"            | no NYCKEL_ENTRY (pass-through)            | IPv6, not IPv4                     |
    | "bob"  | "2001:db8:5::7"              | NYCKEL_ENTRY = "lan"                      | any user                           |
    | "bob"  | "2001:db8:6::7"              | no NYCKEL_ENTRY (pass-through)            | outside the range                  |
    | "bob"  | "fe80::1%en0"                | no NYCKEL_ENTRY (pass-through)            | zone index                         |

Scenario Outline SC-171: The host check applies the same CIDR rule at the prompt (FR-168, FR-199, FR-200, BR-31, BR-32, BR-34, BR-39, A-54, E-59)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass, the config file holds only the rule match = "root@10.0.5.0/24", entry = "router", and fake-ssh's -G resolves "t" to user "root" and hostname "10.0.5.7" on its first invocation and to <second> from its second invocation on
  When the operator runs "nyckel t" and fake-ssh asks "root@10.0.5.7's password: "
  Then fake-ssh records NYCKEL_BINDING = "2\nrouter\troot@10.0.5.0/24" (format version 2, DN-12), 2 -G invocations, the answer <answer>, and an askpass stderr that <stderr>
  Examples:
    | <second>                             | <answer>        | <stderr>                                                                                         |
    | "root", "10.0.5.9"                   | "canary-7f3a9c" | is empty                                                                                         |
    | "root", "10.0.6.1"                   | "orig-answer"   | contains "nyckel: entry 'router' is not bound to root@10.0.6.1; prompt delegated"              |
    | "root", "10.0.5.9.attacker.example"  | "orig-answer"   | contains "nyckel: entry 'router' is not bound to root@10.0.5.9.attacker.example; prompt delegated" |

Scenario SC-172: Generic mode binds through a CIDR rule (FR-142, FR-199, BR-31, BR-39, E-59)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass, and the config file holds only the rule match = "admin@10.0.5.0/24", entry = "router"
  When the operator runs "nyckel --pass router -- ssh-runner admin@10.0.5.7 --next admin@10.0.6.1", and each fake-ssh asks "admin@10.0.5.7's password: "
  Then the fake-ssh for admin@10.0.5.7 records the answer "canary-7f3a9c"
  And the fake-ssh for admin@10.0.6.1 records the answer "orig-answer", the askpass stderr contains "nyckel: entry 'router' is not bound to admin@10.0.6.1; prompt delegated", and the fake backend read count = 1

Scenario Outline SC-173: A CIDR rule gets no wildcard warning (FR-171, FR-172, BR-36, A-53)
  Given the config file <P> holds at line 1 the rule match = "*@10.0.5.0/24", entry = "router", and fake-ssh's -G table maps "t" to user "admin" and hostname "10.0.5.7"
  When the operator runs "<command>"
  Then <stream> has the line <line> and no line containing "warning"
  Examples:
    | <command>                                             | <stream> | <line>                                                    |
    | "nyckel explain t"                                  | stdout   | "rule: <P>:1 *@10.0.5.0/24"                               |
    | "nyckel --dry-run --pass router -- scp f t:/tmp/"   | stdout   | "binding: <P>:1 *@10.0.5.0/24"                            |
    | "nyckel -v t" (no prompt)                           | stderr   | "nyckel: debug: rule: <P>:1 *@10.0.5.0/24"              |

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
  When the operator runs "nyckel --pass router -- scp -P 2201 /etc/hostname admin@localhost:/tmp/x"
  Then exit status = 0, the sshd-pw log has exactly one "Accepted password for admin" and the fake backend read count = 1

Scenario Outline SC-143: Destination as resolved by the real ssh -G (C-17, BR-27, A-34)
  Given the E2E client with the OpenSSH client configuration <ssh config> and a nyckel config file with the rule match = "*", entry = "router"
  When the operator runs "nyckel explain <args>"
  Then stdout starts with "destination: <destination>\n"
  Examples:
    | <args>                                                                    | <ssh config>                                                                 | <destination>           |
    | "-p 2201 ADMIN@LocalHost"                                                 | none                                                                         | ADMIN@localhost         |
    | "myalias"                                                                 | "Host myalias" with "Hostname 127.0.0.1", "User admin", "HostKeyAlias other" | admin@127.0.0.1         |
    | "-o CanonicalizeHostname=yes -o CanonicalDomains=e2e.test admin@target"   | none                                                                         | admin@target.e2e.test   |
    | "-l alice@corp localhost"                                                 | none                                                                         | alice@corp@localhost    |

Scenario SC-154: Generic mode with real OpenSSH: an unbound destination is delegated (BR-32, C-19, C-20, E-59)
  Given the client config file holds only the rule match = "admin@localhost", entry = "router", and SSH_ASKPASS points to an askpass that prints "jump-pw-1"
  When the operator runs "nyckel --pass router -- ssh -p 2203 jumpuser@localhost true"
  Then exit status = 0, stderr contains "not bound to jumpuser@localhost", the sshd-jump log has exactly one "Accepted password for jumpuser", and the fake backend read count = 0

Scenario SC-155: Mapping mode with real OpenSSH checks the host at the prompt (FR-168, BR-32, A-42, C-19, C-20)
  Given the client config file of the E2E environment (rule "*" for "router")
  When the operator runs "nyckel -p 2201 admin@localhost echo ok"
  Then stdout = "ok\n", exit status = 0, the sshd-pw log has exactly one "Accepted password for admin", and the fake backend read count = 1

Scenario Outline SC-175: Address ranges and the no-destination outcome with the real ssh -G (C-17, C-21, BR-27 e, BR-39, A-52)
  Given the E2E client with a nyckel config file <P> that holds the rules match = "admin@127.0.0.0/8" (line 1), match = "admin@::1/128" (line 4), match = "admin@10.0.0.0/8" (line 7) and match = "admin@fe80::/10" (line 10), each with entry = "router", and <lo> is the name of the client's loopback interface (`lo` on Linux, `lo0` on macOS)
  When the operator runs "nyckel explain <args>"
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
  When the operator runs "nyckel --ssh -p 2203 jumpuser@localhost true"
  Then exit status = 0, stderr contains no line starting with "nyckel: ", the sshd-jump log has exactly one "Accepted password for jumpuser", and the fake backend operation count = 0
```

1Password entries: names, selection and configuration (v0.3, revision 3.0)
```
Scenario Outline SC-177 [unit]: Entry names and the 1Password reference grammar (BR-42, BR-43)
  When the entry name <value> is checked against BR-42
  Then the result is <result>
  Examples:
    | <value>                                          | <result>                                        |
    | "op://Infra/router/password"                     | 1Password reference                             |
    | "op://a/b/c"                                     | 1Password reference (shortest form, 10 bytes)   |
    | "op://Private/Core switch/admin/password"        | 1Password reference (4 segments, inner space)   |
    | "op://V-1_x.y/I.2/f_3-z"                         | 1Password reference (every allowed character class) |
    | "op://" followed by 3 segments, 512 bytes in all | 1Password reference                             |
    | "op://" followed by 3 segments, 513 bytes in all | invalid 1Password reference                     |
    | "op://Infra/router"                              | invalid 1Password reference (2 segments)        |
    | "op://Infra/router/admin/x/password"             | invalid 1Password reference (5 segments)        |
    | "op://Infra//password"                           | invalid 1Password reference (empty segment)     |
    | "op://Infra/router/password/"                    | invalid 1Password reference (empty last segment) |
    | "op://Infra/ router/password"                    | invalid 1Password reference (leading space)     |
    | "op://Infra/router /password"                    | invalid 1Password reference (trailing space)    |
    | "op://Infra/core  switch/password"               | invalid 1Password reference (two spaces)        |
    | "op://Infra/router/password?attribute=otp"       | invalid 1Password reference (query)             |
    | "op://$VAULT/router/password"                    | invalid 1Password reference ($)                 |
    | "op://Infra/r%C3%B6uter/password"                | invalid 1Password reference (%)                 |
    | "op://Infra/admin@r/password"                    | invalid 1Password reference (@)                 |
    | "op://Infra/rötuer/password"                     | invalid 1Password reference (non-ASCII)         |
    | "op://Infra/router/pass\tword"                   | invalid 1Password reference (TAB)               |
    | "OP://Infra/router/password"                     | invalid native entry name (BR-02)               |
    | "op:/Infra/router/password"                      | invalid native entry name (BR-02)               |
    | "router"                                         | native entry name                               |
    | "op"                                             | native entry name                               |
  And the references "op://infra/router/password" and "op://Infra/router/password" compare as different entry names (BR-43 f)

Scenario Outline SC-178: An invalid reference after --pass is a usage error (FR-213, FR-214, BR-38, E-72)
  Given NYCKEL_ENTRY is unset
  When the operator runs "nyckel <args> admin@h"
  Then exit status = 2, stdout is empty and stderr starts with "nyckel: invalid 1Password reference: use op://<vault>/<item>/<field> or op://<vault>/<item>/<section>/<field>"
  And stderr does not contain <value>, fake-ssh records no invocation (not even -V), fake-op records no invocation, and the fake backend operation count = 0
  Examples:
    | <args>                                              | <value>                                   |
    | "--pass op://vault/x"                               | "op://vault/x"                            |
    | "--pass=op://Infra/router"                          | "op://Infra/router"                       |
    | "--pass op://Infra/router/password?attribute=otp"   | "?attribute=otp"                          |
    | "--pass 'op://Infra/ router/password'"              | "op://Infra/ router"                      |
    | "--pass op://Infra/router/admin/x/password"         | "router/admin/x"                          |
    | "--pass <a reference of 513 bytes>"                 | that reference                            |

Scenario Outline SC-188: Rules select 1Password references (FR-209, FR-210, FR-212, FR-168, BR-29, BR-34, BR-44, DN-12)
  Given the fake backend holds "router", fake-ssh is configured with no prompts, and the config file is
    [[host]]
    match = "admin@h"
    entry = "op://Infra/router/password"
    [[host]]
    match = "root@h"
    entry = "router"
    [[host]]
    match = "*"
    entry = "op://Private/fallback/password"
  When the operator runs "nyckel <dest>"
  Then the connecting fake-ssh records NYCKEL_ENTRY = <entry> and <binding>
  And fake-op records <v> "version" invocations and no "read" invocation, and the fake backend exists count = <e>
  Examples:
    | <dest>    | <entry>                            | <binding>                                                                         | <v> | <e> |
    | "admin@h" | "op://Infra/router/password"       | NYCKEL_BINDING = "1\nop://Infra/router/password\tadmin@h"                       | 1   | 0   |
    | "root@h"  | "router"                           | NYCKEL_BINDING = "1\nop://Infra/router/password\tadmin@h\nrouter\troot@h"       | 0   | 1   |
    | "bob@x"   | "op://Private/fallback/password"   | NYCKEL_BINDING = "1\nop://Infra/router/password\tadmin@h\nrouter\troot@h\nop://Private/fallback/password\t*" | 1   | 0   |

Scenario Outline SC-189: References are compared byte for byte (BR-43 f, BR-31, FR-141, E-58)
  Given the config file holds only the rule match = "*", entry = "op://Infra/router/password"
  When the operator runs "nyckel --pass <value> -- scp f admin@h:/tmp/"
  Then <outcome>
  Examples:
    | <value>                        | <outcome>                                                                                                                             |
    | "op://Infra/router/password"   | fake-scp is started                                                                                                                   |
    | "op://infra/router/password"   | exit 9, stderr contains "nyckel: entry 'op://infra/router/password' is bound to no host in <P>", fake-scp is not started, fake-op records no invocation |

Scenario Outline SC-190: Invalid references in the config file (FR-215, FR-137, FR-138, BR-28 f, g, E-57)
  Given the config file holds <content>
  When the operator runs "nyckel admin@h"
  Then exit status = 10, stderr contains the line "nyckel: <P>:<n>: <reason>", and stderr does not contain <value>
  And fake-ssh records no -G invocation, fake-op records no invocation, and the fake backend operation count = 0
  Examples:
    | <content>                                                      | <value>                     | <n> | <reason>                                      |
    | "[[host]]\nmatch = \"admin@h\"\nentry = \"op://Infra/router\"\n" | "op://Infra/router"       | 3   | 'entry' is not a valid 1Password reference    |
    | "[[host]]\nentry = \"op://Infra/ x/password\"\nmatch = \"*\"\n" | "op://Infra/ x"             | 2   | 'entry' is not a valid 1Password reference    |
    | "[[host]]\nmatch = \"admin@h\"\nentry = \"op:/Infra/r/p\"\n"   | "op:/Infra/r/p"             | 3   | 'entry' is not a valid entry name             |
  And with entry = "op://Infra/router/password" in the first row's file, "nyckel admin@h" starts a connecting fake-ssh (FR-209)

Scenario Outline SC-199 [unit]: Binding data carries references unchanged (BR-34, BR-42, DN-12, A-76)
  When <action>
  Then the result is <result>
  Examples:
    | <action>                                                                                                        | <result>                                                   |
    | the wrapper encodes the rule (match "admin@h", entry "op://Private/Core switch/password")                       | "1\nop://Private/Core switch/password\tadmin@h"            |
    | the wrapper encodes the rules ("root@10.0.5.0/24", "op://Infra/router/password") and ("*", "router")            | "2\nop://Infra/router/password\troot@10.0.5.0/24\nrouter\t*" |
    | askpass mode parses "1\nop://Private/Core switch/password\tadmin@h" and looks up admin@h                         | rule 1 names "op://Private/Core switch/password"           |
    | askpass mode parses "1\nop://Infra/router\tadmin@h" and looks up admin@h                                         | invalid binding data (the entry violates BR-42)            |
    | askpass mode parses "1\nop://Infra/router/password?attr=otp\tadmin@h" and looks up admin@h                       | invalid binding data                                       |
```

1Password entries: pre-flight, explain, --dry-run and -v (v0.3, revision 3.0)
```
Scenario SC-179: The wrapper checks op without reading the item (FR-208, FR-212, FR-216, FR-217, FR-103, BR-44, BR-45 a, b)
  Given fake-ssh is configured with no prompts
  When the operator runs "nyckel --pass op://Infra/router/password -p 2222 admin@h"
  Then the connecting fake-ssh records argv[1..] = ["-o", "NumberOfPasswordPrompts=1", "-p", "2222", "admin@h"], NYCKEL_ENTRY = "op://Infra/router/password" and no NYCKEL_BINDING
  And fake-op records exactly one invocation, of kind "version", with argv[1..] = ["--version"], fd 0 the null device and fds 1 and 2 pipes
  And the fake backend operation count = 0

Scenario Outline SC-191: Availability check at pre-flight (FR-216, FR-219, FR-220, BR-45 a, b, d, BR-40 e, E-73, E-74)
  Given <op>, and fake-ssh is configured with no prompts
  When the operator runs "<command>"
  Then the outcome is <outcome>
  And for the exit-5 rows: stderr contains "nyckel: 1Password unavailable: " followed by <text>, no target was started, fake-op records no "read" invocation, and the fake backend operation count = 0
  Examples:
    | <op>                                                       | <command>                                                                                              | <outcome>                                                 | <text>                                   |
    | no op on PATH                                              | "nyckel --pass op://Infra/router/password h"                                                         | exit 5                                                    | "op not found"                           |
    | a file "op" with mode 0644 is the only "op" on PATH        | "nyckel --pass op://Infra/router/password h"                                                         | exit 5                                                    | "op is not executable: "                 |
    | FAKE_OP_VERSION = "2.41.1\n"                               | "nyckel --pass op://Infra/router/password h"                                                         | connecting fake-ssh started                               | -                                        |
    | FAKE_OP_VERSION = "2.0.0\n"                                | "nyckel --pass op://Infra/router/password h"                                                         | connecting fake-ssh started                               | -                                        |
    | FAKE_OP_VERSION = "2.30.0-beta.01\n"                       | "nyckel --pass op://Infra/router/password h"                                                         | connecting fake-ssh started                               | -                                        |
    | FAKE_OP_VERSION = "10.1.0\n"                               | "nyckel --pass op://Infra/router/password h"                                                         | connecting fake-ssh started                               | -                                        |
    | FAKE_OP_VERSION = "1.12.4\n"                               | "nyckel --pass op://Infra/router/password h"                                                         | exit 5                                                    | "op 1.12.4 is older than 2.0.0"          |
    | FAKE_OP_VERSION = "op version 2\n"                         | "nyckel --pass op://Infra/router/password h"                                                         | exit 5                                                    | "unrecognised op version 'op version 2'" |
    | FAKE_OP_VERSION = "" (no output)                           | "nyckel --pass op://Infra/router/password h"                                                         | exit 5                                                    | "unrecognised op version ''"             |
    | FAKE_OP_VERSION_EXIT = 3, FAKE_OP_VERSION_STDERR = "boom\n" | "nyckel --pass op://Infra/router/password h"                                                        | exit 5                                                    | "op --version failed: boom"              |
    | FAKE_OP_VERSION_SLEEP_MS = 30000                           | "nyckel --pass op://Infra/router/password h"                                                         | exit 5 within 7 s; the op --version process no longer exists | "op --version timed out"              |
    | the only "op" on PATH is a file with mode 0755 holding the text "not a program" (no "#!" line) | "nyckel --pass op://Infra/router/password h"                                  | exit 5                                                    | Linux: "cannot run op: " (the OS description of ENOEXEC); macOS: "op --version failed: " or "unrecognised op version " (the file runs as a shell script, C-28; clarified in implementation (V3-T5), 2026-12-13) |
    | FAKE_OP_VERSION_KILL = 1                                   | "nyckel --pass op://Infra/router/password h"                                                         | exit 5                                                    | "op --version failed: killed by signal 9" |
    | FAKE_OP_VERSION_EXIT = 3 and no stderr                     | "nyckel --pass op://Infra/router/password h"                                                         | exit 5                                                    | "op --version failed: exit status 3"    |
    | FAKE_OP_VERSION = 300 x "x" + "\n"                         | "nyckel --pass op://Infra/router/password h"                                                         | exit 5; the stderr line holds 200 x "x" and not 201 x "x" | "unrecognised op version '" + 200 x "x" + "'" |
    | FAKE_OP_VERSION = "2" + 5000 x "9" (no LF)                | "nyckel --pass op://Infra/router/password h"                                                         | exit 5; the quoted version text is exactly "2" followed by 199 x "9" (200 raw bytes) | "unrecognised op version '2"          |
    | FAKE_OP_VERSION = "2.41.1" + 5000 x "x" (no LF)           | "nyckel --pass op://Infra/router/password h"                                                         | connecting fake-ssh started (the first 4096 bytes start with 2.41.1) | -                              |
    | no op on PATH                                              | "nyckel admin@h" with the rule match = "admin@h", entry = "op://Infra/router/password"               | exit 5, no pass-through                                   | "op not found"                           |
    | no op on PATH                                              | "nyckel --pass op://Infra/router/password -- scp f admin@h:/tmp/" (rule "*" for that reference)      | exit 5, fake-scp not started                              | "op not found"                           |
    | no op on PATH                                              | "nyckel --pass router h" (native entry)                                                              | connecting fake-ssh started; `op` is not needed           | -                                        |

Scenario Outline SC-192: explain and --dry-run never start op (FR-218, FR-151, FR-156, FR-152, FR-157, BR-36 items 7, 8, BR-45 c, E-73)
  Given the config file <P> holds at line 1 the rule match = "admin@h", entry = "op://Infra/router/password", <op>, and <S> is the path of the fake-ssh executable on PATH
  When the operator runs "nyckel <args>"
  Then exit status = <code> and stdout = <report>
  And fake-op records no invocation, no connecting fake-ssh was started, and the fake backend operation count = 0
  Examples:
    | <op>             | <args>                                                         | <code> | <report>                                                                                                                                                                                           |
    | fake-op on PATH  | "explain admin@h"                                              | 0      | "destination: admin@h\nrule: <P>:1 admin@h\nentry: op://Infra/router/password\nhost check: each password prompt\nbackend: 1Password\nentry status: not checked (1Password)\n"                       |
    | fake-op on PATH  | "--dry-run admin@h"                                            | 0      | "destination: admin@h\nrule: <P>:1 admin@h\nentry: op://Infra/router/password\nhost check: each password prompt\nbackend: 1Password\nentry status: not checked (1Password)\ncommand: <S> -o NumberOfPasswordPrompts=1 admin@h\n" |
    | fake-op on PATH  | "--dry-run --pass 'op://Private/Core switch/password' admin@h" | 0      | "rule: --pass\nentry: op://Private/Core switch/password\nhost check: none (--pass)\nbackend: 1Password\nentry status: not checked (1Password)\ncommand: <S> -o NumberOfPasswordPrompts=1 admin@h\n" |
    | no op on PATH    | "explain admin@h"                                              | 5      | "destination: admin@h\nrule: <P>:1 admin@h\nentry: op://Infra/router/password\nhost check: each password prompt\nbackend: 1Password\nentry status: unavailable\n"                                  |
    | no op on PATH    | "--dry-run --pass op://Infra/router/password admin@h"          | 5      | "rule: --pass\nentry: op://Infra/router/password\nhost check: none (--pass)\nbackend: 1Password\nentry status: unavailable\n"                                                                      |
    | fake-op on PATH  | "--dry-run --pass op://Infra/router/password -- scp f admin@h:/tmp/" | 0 | "rule: --pass\nbinding: <P>:1 admin@h\nentry: op://Infra/router/password\nhost check: each password prompt\nbackend: 1Password\nentry status: not checked (1Password)\ncommand: scp f admin@h:/tmp/\n" (generic mode; fake-scp is not started) |

Scenario SC-193: -v with a 1Password entry logs the decisions, never the value (FR-158, FR-161, FR-162, FR-163, BR-35 a item 7a, BR-35 b item 5a, BR-46 f)
  Given FAKE_OP_READ_STDERR = "warning: a newer version of op is available\n", fake-ssh asks "admin@h's password: ", and <O> is the path of fake-op on PATH
  When the operator runs "nyckel -v --pass op://Infra/router/password admin@h"
  Then the wrapper's stderr has the line "nyckel: debug: op: <O>: version 2.41.1" after the line "nyckel: debug: host check: none (--pass)" and before the line that starts with "nyckel: debug: exec: "
  And the askpass run's stderr has, in this order, a line that starts with "nyckel: debug: 1Password: <O>: exit status 0 after ", the line "nyckel: debug: 1Password: stderr: warning: a newer version of op is available" and the line "nyckel: debug: action: release"
  And fake-ssh records the answer "op-canary-4b1d9e", and no stderr line of the wrapper or the askpass run contains "op-canary"
  And the same invocation without -v writes no stderr line that contains "newer version" (op's stderr after a successful read is shown only with -v)
```

1Password entries: the read in askpass mode (v0.3, revision 3.0)
```
Scenario SC-180: Release from 1Password (FR-21, FR-22, FR-211, FR-221, FR-222, FR-223, FR-226, FR-240, BR-24, BR-46 a, b, d)
  Given plain wrapper mode "nyckel --pass op://Infra/router/password admin@h" and fake-ssh configured with the prompt "admin@h's password: "
  When fake-ssh runs askpass
  Then fake-ssh records the answer "op-canary-4b1d9e" and the askpass exit status = 0
  And fake-op records exactly one "read" invocation with argv[1..] = ["read", "--no-newline", "op://Infra/router/password"], fd 0 the null device, fds 1 and 2 pipes and no open descriptor above 2
  And the session ID that fake-op records for the "read" invocation equals the one fake-ssh records (A-64)
  And the record directory holds exactly one release record, for fake-ssh's identity (BR-05), and the fake backend operation count = 0

Scenario SC-181: Environment of the op children (FR-224, BR-47)
  Given the operator environment holds OP_ACCOUNT = "acme.1password.com", OP_SERVICE_ACCOUNT_TOKEN = "ops-test-token", OP_CACHE = "true" and FOO = "bar", and fake-ssh asks "admin@h's password: "
  When the operator runs "nyckel --pass op://Infra/router/password admin@h" and the askpass run completes
  Then the environment that fake-op records for its "version" invocation equals the environment nyckel was started with, without SSH_ASKPASS, SSH_ASKPASS_REQUIRE and every variable whose name starts with "NYCKEL_"
  And the environment that fake-op records for its "read" invocation equals the environment fake-ssh records, without SSH_ASKPASS, SSH_ASKPASS_REQUIRE and every variable whose name starts with "NYCKEL_"
  And both contain OP_ACCOUNT = "acme.1password.com", OP_SERVICE_ACCOUNT_TOKEN = "ops-test-token", OP_CACHE = "true" and FOO = "bar"

Scenario Outline SC-182: The read output at its limits (FR-225, FR-226, FR-227, FR-228, FR-233, BR-07, BR-46 c, d, f, E-78)
  Given plain wrapper mode "nyckel --pass op://Infra/router/password admin@h", NYCKEL_ORIG_ASKPASS points to orig-askpass, fake-ssh asks "admin@h's password: ", and the fake op output for the reference is <output>
  When fake-ssh runs askpass
  Then <outcome>
  And fake-op records exactly one "read" invocation, orig-askpass is not started, and the fake op process no longer exists when the askpass run has exited
  Examples:
    | <output>                                         | <outcome>                                                     |
    | 1023 x "a"                                       | fake-ssh records the answer 1023 x "a"; askpass exit 0        |
    | 1023 x "a" + "\n"                                | fake-ssh records the answer 1023 x "a"; askpass exit 0 (one trailing LF removed) |
    | "op-canary-4b1d9e\n"                             | fake-ssh records the answer "op-canary-4b1d9e"; askpass exit 0 |
    | "a"                                              | fake-ssh records the answer "a"; askpass exit 0               |
    | 1024 x "a"                                       | abort                                                         |
    | 1024 x "a" + "\n" (1025 bytes)                   | abort                                                         |
    | "" (no output)                                   | abort                                                         |
    | "\n"                                             | abort                                                         |
    | "op-canary-4b1d9e\n\n"                           | abort (an LF remains after one is removed)                    |
    | "op-canary\r4b1d9e"                              | abort (CR)                                                    |
    | "op-canary\x004b1d9e"                            | abort (NUL)                                                   |
    | FAKE_OP_READ_BIG = 1 (2 MiB)                     | abort; fake-op's read_end has no "done"; the askpass run ends within 5 s |
  Where "abort" means: the askpass stderr contains the line "nyckel: invalid secret from 1Password (entry 'op://Infra/router/password'); aborting connection", askpass stdout is empty, the harness observes fake-ssh terminated by SIGTERM, fake-ssh records no answer, and no stderr line of the askpass run contains "op-canary" or 16 consecutive "a"

Scenario Outline SC-183: A failed read at the prompt aborts and is never delegated (FR-24, FR-231, FR-232, FR-235, BR-46 f, g, E-75, E-76)
  Given the config file holds the rule match = "*", entry = "op://Infra/router/password", NYCKEL_ORIG_ASKPASS points to orig-askpass, <setup>, and the fake-ssh started by ssh-runner asks "admin@h's password: "
  When the operator runs "nyckel --pass op://Infra/router/password -- ssh-runner <runner options> admin@h" and fake-ssh runs askpass
  Then the askpass stderr contains the line "nyckel: <reason> (entry 'op://Infra/router/password'); aborting connection"
  And the harness observes fake-ssh terminated by SIGTERM, fake-ssh records no answer, orig-askpass is not started, and fake-op records <reads> "read" invocations
  Examples:
    | <setup>                                                                                            | <runner options>                           | <reason>                                                                                   | <reads> |
    | FAKE_OP_READ_EXIT = 1, FAKE_OP_READ_STDERR = "[ERROR] 2026/12/13 10:00:00 authorization prompt dismissed\n" | (none)                    | "1Password read failed: [ERROR] 2026/12/13 10:00:00 authorization prompt dismissed"        | 1       |
    | the items file has no line for the reference                                                       | (none)                                     | "1Password read failed: [ERROR] fake-op: no item for op://Infra/router/password"           | 1       |
    | FAKE_OP_READ_EXIT = 6 and no stderr                                                                 | (none)                                     | "1Password read failed: exit status 6"                                                     | 1       |
    | FAKE_OP_READ_EXIT = 1, FAKE_OP_READ_STDERR = 300 x "x" + "\nsecond\n"                               | (none)                                     | "1Password read failed: " + 200 x "x" (the line holds neither 201 x "x" nor "second")      | 1       |
    | FAKE_OP_READ_EXIT = 1, FAKE_OP_READ_STDERR = "a\x1b[2Jb\n"                                          | (none)                                     | "1Password read failed: a^[[2Jb"                                                           | 1       |
    | FAKE_OP_READ_KILL = 1                                                                               | (none)                                     | "1Password read failed: killed by signal 9"                                                | 1       |
    | FAKE_OP_READ_EXIT = 1, FAKE_OP_READ_STDERR = 199 x "\x01" + "ZY" + "tail\n"                    | (none)                                     | "1Password read failed: " + 199 x "^A" + "Z" (cut at 200 raw bytes before the display form; the line holds neither "Y" nor "tail") | 1 |
    | a directory D holds only a copy of fake-ssh named "ssh"                                             | --set PATH=D                               | "1Password unavailable: op not found"                                                      | 0       |
    | a directory D holds a copy of fake-ssh named "ssh" and a file "op" with mode 0644                   | --set PATH=D                               | starts with "1Password unavailable: cannot run op: "                                       | 0       |
  (The wrapper's pre-flight uses the sandbox PATH and passes; ssh-runner gives the ssh process another PATH, so the askpass run looks `op` up anew, BR-46 a.)

Scenario Outline SC-184: The read times out after 60 s (FR-229, FR-230, FR-233, BR-46 e, A-78, E-77)
  Given plain wrapper mode "nyckel --pass op://Infra/router/password admin@h", <knob>, and fake-ssh asks "admin@h's password: "
  When fake-ssh runs askpass
  Then the askpass stderr contains the line "nyckel: 1Password read timed out after 60 s (entry 'op://Infra/router/password'); aborting connection"
  And that line is written no earlier than 59.5 s and no later than 62 s after fake-op recorded its "read" invocation
  And fake-ssh records no answer, the fake op process no longer exists when the askpass run has exited, the harness observes fake-ssh terminated by SIGTERM, and <also>
  Examples:
    | <knob>                         | <also>                                                                                                                  |
    | FAKE_OP_READ_SLEEP_MS = 120000 | fake-op's read_end has no "done"                                                                                        |
    | FAKE_OP_READ_HOLD = 1          | fake-op's read_end has "done" (op exited 0 with the value, but stdout never reached end of file); the process in holder_pid still exists after the askpass run has exited (not signalled, A-78), and the test then kills it |
  (Exception to the 30 s test timeout of the fixtures: this scenario runs under a test timeout of 90 s per row.)

Scenario Outline SC-185: A handled signal during the read ends op too (FR-234, FR-233, FR-94, FR-72, FR-80, FR-81, BR-22 a, E-79)
  Given plain wrapper mode "nyckel --pass op://Infra/router/password admin@h", fake-ssh catches SIGTERM and records its arrival, FAKE_OP_READ_WAIT names a file the test never creates, and fake-ssh asks "admin@h's password: "
  When fake-op has recorded its "read" invocation and the harness sends <signal> to the askpass process
  Then the askpass exit status = <code>, askpass stdout is empty and its stderr contains <notice>
  And fake-ssh records exactly one SIGTERM arrival and an empty answer
  And the fake op process no longer exists when the askpass run has exited, and fake-op's read_end has no "done"
  Examples:
    | <signal> | <code> | <notice>                          |
    | SIGTERM  | 143    | "nyckel: terminated by SIGTERM" |
    | SIGINT   | 130    | "nyckel: interrupted by SIGINT" |
    | SIGHUP   | 129    | "nyckel: terminated by SIGHUP"  |
    | SIGQUIT  | 131    | "nyckel: terminated by SIGQUIT" |

Scenario SC-186: A second password prompt starts no second read (FR-23, FR-107, FR-235, BR-24, E-14)
  Given plain wrapper mode "nyckel --pass op://Infra/router/password admin@h", and fake-ssh asks "(admin@h) Password: " and then "admin@h's password: "
  When fake-ssh runs askpass for both prompts
  Then the first run outputs "op-canary-4b1d9e\n" with exit 0
  And the second run writes a stderr line that contains "op://Infra/router/password" and "aborting connection", and the harness observes fake-ssh terminated by SIGTERM
  And fake-op records exactly one "read" invocation

Scenario Outline SC-187: The host check applies to a 1Password entry (FR-144, FR-145, FR-147, BR-31, BR-32, E-59)
  Given NYCKEL_ORIG_ASKPASS points to orig-askpass, the config file holds only the rule match = "admin@good", entry = "op://Infra/router/password", and <setup>
  When the operator runs "<command>" and fake-ssh asks "admin@good's password: "
  Then fake-ssh records the answer <answer>, the askpass stderr <stderr>, and fake-op records <reads> "read" invocations
  Examples:
    | <command>                                                              | <setup>                                                                                     | <answer>           | <stderr>                                                                                                 | <reads> |
    | "nyckel --pass op://Infra/router/password -- ssh-runner admin@good"  | (none)                                                                                      | "op-canary-4b1d9e" | is empty                                                                                                 | 1       |
    | "nyckel --pass op://Infra/router/password -- ssh-runner admin@evil"  | (none)                                                                                      | "orig-answer"      | contains "nyckel: entry 'op://Infra/router/password' is not bound to admin@evil; prompt delegated"     | 0       |
    | "nyckel t"                                                           | fake-ssh's -G resolves "t" to user "admin", hostname "good" first and to "admin", "evil" from the second invocation on | "orig-answer" | contains "nyckel: entry 'op://Infra/router/password' is not bound to admin@evil; prompt delegated" | 0 |

Scenario SC-196: A large stderr from op does not block the read (BR-46 c, FR-226)
  Given plain wrapper mode "nyckel --pass op://Infra/router/password admin@h", FAKE_OP_READ_STDERR_BIG = 1, and fake-ssh asks "admin@h's password: "
  When fake-ssh runs askpass
  Then fake-ssh records the answer "op-canary-4b1d9e", the askpass exit status = 0, and the askpass run ends within 5 s
  And fake-op's read_end has "done"

Scenario SC-197: The release record exists before op runs (FR-22, BR-24 step 4, BR-10 c)
  Given plain wrapper mode "nyckel --pass op://Infra/router/password admin@h", FAKE_OP_READ_WAIT = <go>, and fake-ssh asks "admin@h's password: "
  When fake-op has recorded its "read" invocation and the test has not yet created <go>
  Then exactly one release record for fake-ssh's identity (BR-05) exists in the record directory, and it does not contain "op-canary"
  And after the test creates <go>, fake-ssh records the answer "op-canary-4b1d9e"

Scenario Outline SC-198: NYCKEL_ENTRY forms in askpass mode (FR-211, BR-24 step 3, BR-42, E-18)
  Given plain wrapper mode passed pre-flight with "--pass router" and then NYCKEL_ENTRY is <value> (as in SC-32)
  When fake-ssh runs askpass with "admin@h's password: "
  Then <outcome>
  Examples:
    | <value>                                       | <outcome>                                                                                                                       |
    | "op://Infra/router/password"                  | fake-ssh records the answer "op-canary-4b1d9e", fake-op records one "read" invocation, and the fake backend read count = 0       |
    | "op://Infra/router"                           | abort with a stderr line that contains "invalid entry name" and "op://Infra/router"; fake-op records no "read"; fake backend read count = 0 |
    | "op://Infra/router/password?attribute=otp"    | abort with a stderr line that contains "invalid entry name"; fake-op records no "read"; fake backend read count = 0             |
```

1Password entries: management commands and the test suite (v0.3, revision 3.0)
```
Scenario Outline SC-194: add, set and rm refuse 1Password references (FR-236, FR-237, FR-238, BR-38, E-80)
  Given NYCKEL_ENTRY is unset and stdin is a pipe that holds "pw\n", of which the test keeps its own read end
  When the operator runs "nyckel <command> <arg>"
  Then exit status = 2, stdout is empty and stderr starts with "nyckel: 1Password entries are read-only; manage them in 1Password\nUsage:"
  And the fake backend operation count = 0, fake-op records no invocation, and a read from the test's read end of the stdin pipe returns "pw\n"
  Examples:
    | <command> | <arg>                          |
    | add       | op://Infra/router/password     |
    | set       | op://Infra/router/password     |
    | rm        | op://Infra/router/password     |
    | set       | op://Infra/router              |
  And under the pty harness, "nyckel set op://Infra/router/password" exits 2 and the terminal shows no "Secret for" prompt

Scenario SC-195: ls lists the native entries only and starts no op (FR-34, FR-239, A-66)
  Given the fake backend holds only "router", and the config file holds the rules match = "admin@h", entry = "op://Infra/router/password" and match = "*", entry = "op://Private/fallback/password"
  When the operator runs "nyckel ls"
  Then stdout = "router\n", exit status = 0, and fake-op records no invocation

Scenario SC-200: Version 0.3.0 (FR-241, FR-05)
  When the operator runs "nyckel --version"
  Then stdout = "nyckel 0.3.0\n" and exit status = 0

Scenario Outline SC-201 [harness self-test]: No test PATH reaches a real op (NFR-20, NFR-21, A-75; extended in the audit pass)
  Given the sandbox of the integration tests and the client environment of the E2E harness
  When <path setting> and the PATH guard checks the resulting PATH before anything is started with it
  Then <outcome>
  Examples:
    | <path setting>                                                                                 | <outcome>                                                                                   |
    | the sandbox sets its default PATH                                                              | accepted: every directory on it that holds an entry named "op" lies inside the sandbox directory, and "op" resolves to fake-op or to nothing |
    | a test adds a directory outside the sandbox that holds a file named "op"                        | the test fails before nyckel or any fake executable is started                            |
    | a test passes "--set PATH=<dir outside the sandbox holding a file named op>" to ssh-runner      | the test fails before ssh-runner is started                                                 |
    | a test sets PATH on a command directly (cmd.env("PATH", ...)) to a directory outside the sandbox holding "op" | the test fails before the command is started                                    |
    | a test passes "--set PATH=D" to ssh-runner, with D inside the sandbox holding a test file named "op" (SC-183) | accepted                                                                       |
    | the E2E harness on macOS sets the client PATH                                                  | accepted, and the PATH holds no "/opt/homebrew/bin"; "ssh" resolves to a symbolic link inside the sandbox |

Scenario Outline SC-204: A handled signal during the wrapper's op --version (E-81, A-77, BR-22)
  Given FAKE_OP_VERSION_SLEEP_MS = 3000 and fake-ssh is configured with no prompts
  When the operator runs "nyckel --pass op://Infra/router/password admin@h" and, once fake-op has recorded its "version" invocation, the harness sends <signal> to the nyckel process
  Then the harness observes nyckel terminated by <signal>, no connecting fake-ssh was started, and fake-op records no "read" invocation
  And the fake op --version process is not killed by nyckel: it ends by itself within 4 s of its start (its record shows the version output was written)
  Examples: <signal> = SIGTERM | SIGQUIT | SIGINT

Scenario Outline SC-205 [harness self-test]: No automated test reaches the operator's keychain (NFR-24, NFR-25, A-75)
  When <check>
  Then <outcome>
  Examples:
    | <check>                                                                                                          | <outcome>                                                                                 |
    | every test function in tests/native_keychain.rs and tests/native_secret_service.rs is listed                     | each is #[ignore] and its file is limited to its platform with #[cfg(target_os)]           |
    | a native test is run with --ignored and NYCKEL_NATIVE_TESTS unset (macOS: KeychainGuard::enter with a fake `security`) | it fails before any keychain or Secret Service call; the fake `security` records no invocation |
    | the sandbox starts the nyckel executable under test                                                            | the harness has confirmed that the executable is a test-backend build (it holds the fake backend's selector NYCKEL_TEST_BACKEND), otherwise the test fails before starting it |
    | the sandbox environment of any test that starts nyckel                                                         | NYCKEL_TEST_BACKEND names the test's own state file                                     |

Scenario SC-203: Every op start of the suite uses one of the two allowed argument lists (FR-240, FR-217)
  Given the full integration test suite with fake-op recording every invocation
  When every scenario has completed
  Then every recorded fake-op argv[1..] is ["--version"] or ["read", "--no-newline", <a reference>], and no invocation of kind "other" is recorded
```

Revision 3.1 (security findings F1 to F3; unit tests name their file, fake tests run in the fake harness)
```
Scenario SC-206 [unit, src/process_guard/tests.rs]: The handler zeroes the buffer, then ends the op child, then signals R (FR-246, FR-234, FR-94, BR-22 a, E-79, A-79)
  Test: the_handler_zeroes_the_buffer_before_it_ends_the_op_child
  Given the test forks an R stand-in that catches SIGTERM and records, in a MAP_SHARED page, that SIGTERM arrived and whether the op stand-in still existed at that moment
  And the R stand-in forks an askpass stand-in that installs the handlers of the release state (BR-22 a) with R as the bound ssh process (its parent, so getppid() equals R), registers a MAP_SHARED page holding 64 non-zero bytes as a secret region, starts an op stand-in that does not exit by itself and publishes it as its `op read` child
  And a test-only step log (a MAP_SHARED page, compiled only for tests) in which the handler records each step it performs
  When the test sends SIGTERM to the askpass stand-in and waits for it and for the R stand-in
  Then the askpass stand-in has exited with status 143
  And the step log holds, in this order, "zero the registered regions", "SIGKILL to the op child" (followed by its reap), "SIGTERM to R"
  And the registered page holds only zero bytes, the R stand-in recorded exactly one SIGTERM, and at that SIGTERM the op stand-in no longer existed
  (op_is_gone_before_the_sigterm_reaches_ssh, tests/op_read_signals.rs, still pins the same op-before-R order end to end, unchanged in meaning.)

Scenario SC-212 [unit, src/process_guard/tests.rs]: Without an op child the handler zeroes the buffer before it signals R (FR-246, FR-94, FR-70, BR-22 a, E-38)
  Test: the_handler_zeroes_the_buffer_before_it_signals_the_requester
  Given the setup of SC-206 without an op stand-in (a native entry: no `op read` child is published)
  When the test sends SIGTERM to the askpass stand-in and waits for it and for the R stand-in
  Then the askpass stand-in has exited with status 143
  And the step log holds "zero the registered regions" before "SIGTERM to R" and holds no "SIGKILL to the op child"
  And the registered page holds only zero bytes, and the R stand-in recorded exactly one SIGTERM

Scenario SC-207 [unit, src/display.rs]: Every Unicode format character is made visible, its neighbours are kept (BR-21 i, f, g, h; A-80; DN-18)
  Test: unicode_format_characters_are_made_visible
  Given the 170 code points of BR-21 i, listed in the test independently of the implementation's table, and the 40 code points directly below and above each of its ranges that are not in BR-21 i or j: U+00AC, U+00AE, U+05FF, U+0606, U+061B, U+061D, U+06DC, U+06DE, U+070E, U+0710, U+088F, U+0892, U+08E1, U+08E3, U+180D, U+180F, U+200A, U+2010, U+202F, U+205F, U+2065, U+2070, U+FEFE, U+FF00, U+FFF8, U+FFFC, U+110BC, U+110BE, U+110CC, U+110CE, U+1342F, U+13440, U+1BC9F, U+1BCA4, U+1D172, U+1D17B, U+E0000, U+E0002, U+E001F, U+E0080
  When display_safe converts "a" c "b" for each of these code points c (table-driven)
  Then the result is "a?b" for each code point of BR-21 i
  And the result is "a" c "b", unchanged, for each of the 40 neighbours
  And display_one_line converts "x" U+202E "y" LF to "x?y^J"

Scenario SC-208 [unit, src/display.rs]: Line and paragraph separators are made visible (BR-21 j, b; A-80)
  Test: line_and_paragraph_separators_are_made_visible
  When display_safe converts "a\u{2028}b\u{2029}c\u{2027}d\te\n"
  Then the result is "a?b?c\u{2027}d\te\n" (U+2027 HYPHENATION POINT, the neighbour below U+2028, kept; TAB and LF kept)

Scenario SC-209: A bidi override in op's stderr is made visible in the abort line (BR-21 h, i, BR-46 f, BR-13 a, FR-231)
  Test: a_bidi_override_in_the_stderr_of_op_is_made_visible (tests/op_read_failures.rs)
  Given plain wrapper mode "nyckel --pass op://Infra/router/password admin@h", FAKE_OP_READ_EXIT = 1, FAKE_OP_READ_STDERR = "[ERROR] " U+202E "dekcol" LF (UTF-8), and fake-ssh asks "admin@h's password: "
  When fake-ssh runs askpass
  Then the askpass stderr contains "nyckel: 1Password read failed: [ERROR] ?dekcol (entry 'op://Infra/router/password'); aborting connection"
  And the askpass stderr contains no byte sequence E2 80 AE, and the askpass stdout is empty

Scenario Outline SC-210 [unit, src/backend/onepassword/lookup_tests.rs]: find_op skips empty and relative PATH elements (BR-46 a, A-81)
  Test: find_op_skips_empty_and_relative_path_entries
  Given an absolute temporary directory D that holds a regular file "op", and Rel, a relative path that names D from the working directory of the test process (".." components followed by D without its leading "/")
  When find_op is called with the PATH value <path>
  Then the result is <result>
  Examples:
    | <path>            | <result>   |
    | Rel               | none       |
    | Rel ":" D         | D "/op"    |
    | "bin:" D          | D "/op"    |
    | ":" D             | D "/op"    |
    | D ":"             | D "/op"    |
    | ".::" D           | D "/op"    |
    | ":.:"             | none       |
    | PATH unset        | none       |
  (Row 2 tells the 3.1 lookup from the 3.0 lookup, which returned Rel "/op".)

Scenario Outline SC-211 [unit, src/backend/onepassword/lookup_tests.rs]: locate_op skips empty and relative PATH elements (BR-45 a, E-73, A-81)
  Test: locate_op_skips_empty_and_relative_path_entries
  Given D and Rel as in SC-210, the file D/op with mode 0755
  When locate_op is called with the PATH value <path>
  Then the result is <result>
  Examples:
    | <path>            | <result>                                  |
    | Rel               | Err(NotFound), shown as "op not found"    |
    | Rel ":" D         | Ok(D "/op")                               |
    | "::" D ":"        | Ok(D "/op")                               |
    | PATH unset        | Err(NotFound), shown as "op not found"    |

Scenario Outline SC-213: At the prompt, an op reachable only through an empty or relative PATH element is not found (FR-232, BR-46 a, f, g, E-75, A-81)
  Test: an_op_reachable_only_through_an_empty_or_relative_path_element_is_not_found_at_the_prompt (tests/op_read_failures.rs)
  Given the setup of SC-183 (rule match = "*" for the reference, NYCKEL_ORIG_ASKPASS points to orig-askpass), a sandbox directory C that holds a copy of fake-op named "op" (mode 0755) and a subdirectory "sub" that holds another such copy, and a sandbox directory E that holds no "op"
  When the operator runs "nyckel --pass op://Infra/router/password -- ssh-runner --chdir C --exe <path of fake-ssh> --set PATH=<path> admin@h" and fake-ssh, with working directory C, runs askpass for "admin@h's password: "
  Then the askpass stderr contains the line "nyckel: <reason> (entry 'op://Infra/router/password'); aborting connection" and fake-op records <reads> "read" invocations
  And for the abort rows: the harness observes fake-ssh terminated by SIGTERM, fake-ssh records no answer and orig-askpass is not started
  Examples:
    | <path>            | <reason>                                         | <reads> |
    | "."               | "1Password unavailable: op not found"            | 0       |
    | ":" E             | "1Password unavailable: op not found"            | 0       |
    | E ":"             | "1Password unavailable: op not found"            | 0       |
    | "sub:" E          | "1Password unavailable: op not found"            | 0       |
    | C                 | (no abort: fake-ssh records the answer "op-canary-4b1d9e") | 1 |
  (The wrapper's pre-flight uses the sandbox PATH and passes. The NFR-21 guard checks every PATH value; C, sub and E lie in the sandbox, so the guard accepts them.)

Scenario Outline SC-214: At pre-flight, an op reachable only through an empty or relative PATH element is exit 5 (FR-216, FR-218, FR-219, FR-220, BR-45 a, d, E-73, A-81)
  Test: an_op_reachable_only_through_an_empty_or_relative_path_element_is_exit_5 (tests/op_preflight_failures.rs)
  Given a sandbox directory S that holds fake-ssh named "ssh" and no "op", the working directory of nyckel is a sandbox directory C that holds a copy of fake-op named "op" (mode 0755) and a subdirectory "sub" with another such copy, and the PATH of nyckel is <path>
  When the operator runs "<command>"
  Then the outcome is <outcome>
  And for the exit-5 rows: stderr contains "nyckel: 1Password unavailable: op not found", no target was started, fake-op records no invocation, and the fake backend operation count = 0
  Examples:
    | <path>     | <command>                                                   | <outcome>                    |
    | ".:" S     | "nyckel --pass op://Infra/router/password h"              | exit 5                       |
    | ":" S      | "nyckel --pass op://Infra/router/password h"              | exit 5                       |
    | S ":"      | "nyckel --pass op://Infra/router/password h"              | exit 5                       |
    | "sub:" S   | "nyckel --pass op://Infra/router/password h"              | exit 5                       |
    | ".:" S     | "nyckel --dry-run --pass op://Infra/router/password h"    | exit 5                       |
    | C ":" S    | "nyckel --pass op://Infra/router/password h"              | connecting fake-ssh started  |
```

End-to-end with real OpenSSH (v0.3; NFR-11, NFR-12, NFR-14)
```
Scenario SC-202: A 1Password entry with real OpenSSH and the fake op (FR-209, FR-221, FR-226, BR-46, C-07)
  Given the E2E client with fake-op on its PATH, whose items file gives op://E2E/admin/password the value "canary-7f3a9c", and a nyckel config file that holds only the rule match = "admin@localhost", entry = "op://E2E/admin/password"
  When the operator runs "nyckel -p 2201 admin@localhost echo ok"
  Then stdout = "ok\n", exit status = 0, the sshd-pw log has exactly one "Accepted password for admin", fake-op records exactly one "read" invocation, and the fake backend operation count = 0
```

### Non-Functional Requirements
- NFR-01 [Should]: Wrapper pre-exec overhead (process start to exec of the target, backend unlocked, no operator prompt) p95 <= 150 ms over 50 consecutive runs on the macOS development machine with the native Keychain backend.
- NFR-02 [Should]: Askpass release latency without a host check (plain wrapper mode with `--pass`; process start to exit 0 after the release, backend unlocked, no access prompt) p95 <= 150 ms over 50 consecutive runs on the macOS development machine with the native Keychain backend.
- NFR-03 [Must]: The canary check of SC-66 finds 0 occurrences outside releases.
- NFR-04 [Must] (changed in 3.0: no real `op`): The fake-backend test suite passes on macOS and on Linux CI runners with network access disabled, with no native keychain or Secret Service configured, no SSH server running and no real `op` reachable (NFR-20); the 1Password scenarios use the fake `op`. The suite is every test not marked native (NFR-13), E2E (NFR-11, NFR-14) or Linux-only.
- NFR-05 [Must]: A release build (`cargo build --release` with default features) contains no fake backend. The fake backend exists only with the cargo feature `test-backend`. A release binary started with `NYCKEL_TEST_BACKEND` set uses the native backend.
- NFR-06 [Must] (changed in 3.0): All secret-store operations go through one backend interface with exactly one native implementation per platform, one fake implementation for tests and one 1Password implementation (the same on both platforms), which supports reading only (FR-240).
- NFR-07 [Must]: Prompt classification (BR-03) is tested on every pull request against committed prompt fixtures (SC-27). The fixtures are recorded by SC-85 in the nightly and pre-release job (NFR-14), from OpenSSH 8.4p1 and from the distribution's client, for password and keyboard-interactive authentication. They are committed as text files whose names include the client version. Until the first nightly run's fixtures are committed, only the spec-examples fixture is tested (A-19).
- NFR-08 [Must]: Target platforms: macOS 14 or later on arm64 and x86_64; Linux on x86_64 and aarch64 with glibc 2.31 or later and a Secret Service provider.
- NFR-09 [Must] (changed in 3.2, owner 2026-12-28: 1.85 before; `zbus` 5.19.1 fixes RUSTSEC-2026-0724 and needs 1.87): The crate builds with stable Rust, edition 2024, minimum supported Rust version 1.87, and produces one executable named `nyckel`.
- NFR-10 [Must] (changed in 3.0: scope): The nyckel process opens no IP network sockets (D-Bus Unix-domain sockets on Linux are permitted; other bus transports are refused by FR-74 and FR-116). The `op` children are separate programs whose network use is `op`'s own (C-22); nyckel passes them no socket (BR-46 b).
- NFR-11 [Must] (changed in 3.0: adds SC-202): On every pull request, Linux CI runs SC-78 to SC-83, SC-142, SC-143, SC-154, SC-155, SC-175, SC-176 and SC-202 in the E2E environment with the distribution's OpenSSH client.
- NFR-12 [Should] (changed in 3.0: adds SC-202 and the PATH rule of NFR-20): Before each release, the E2E scenarios SC-78 to SC-83, SC-142, SC-143, SC-154, SC-155, SC-175, SC-176 and SC-202 run on the macOS development machine, with the local OpenSSH 10.6p1 client against the E2E server container. The client is reached through a symbolic link in a sandbox directory, never by putting `/opt/homebrew/bin` (which also holds the real `op`, C-22) on the test `PATH` (NFR-20).
- NFR-13 [Must]: Native-backend tests run in CI on every pull request: SC-64 and SC-86 on a macOS runner with a temporary default keychain; SC-65, SC-87 and SC-99 on a Linux runner under `dbus-run-session` with `gnome-keyring-daemon --unlock --components=secrets`.
- NFR-14 [Must] (changed in 3.0: adds SC-202): Nightly and before each release, Linux CI builds OpenSSH 8.4p1 from source and runs SC-78 to SC-85, SC-142, SC-143, SC-154, SC-155, SC-175, SC-176 and SC-202 with it, and runs SC-85 with the distribution's client.
- NFR-15 [Must]: On every pull request, Linux CI on x86_64 and aarch64 runs the NFR-04 suite together with every Linux-only test (including SC-68, SC-75, SC-91, SC-92, SC-97, SC-98, SC-101 and the Linux row of SC-46), as a non-root user with network access disabled.
- NFR-16 [Should] (the host check at the prompt is measured by NFR-17): Mapping-mode pre-exec overhead (process start to exec of `ssh`, including `ssh -V`, the config file and `ssh -G`; backend unlocked, no operator prompt) p95 <= 200 ms over 50 consecutive runs on the macOS development machine with the native Keychain backend, a config file of 100 rules of which only the last matches, and an OpenSSH client configuration without `Match exec` and without hostname canonicalisation.
- NFR-17 [Should]: Askpass release latency with the host check (generic mode, and mapping mode with a matched rule; process start to exit 0 after the release, including the release-record lookup, the argument read and `ssh -G`) p95 <= 200 ms over 50 consecutive runs under the conditions of NFR-16.
- NFR-18 [Should] (including the warning check of FR-171): `explain` run time (process start to exit 0) p95 <= 200 ms over 50 consecutive runs under the conditions of NFR-16, with no unlock dialog.
- NFR-19 [Should] (A-44; budget of NFR-16): Pass-through pre-exec overhead (process start to exec of `ssh`, including `ssh -V`, the config file and `ssh -G`; no backend access) p95 <= 200 ms over 50 consecutive runs on the macOS development machine, with a config file of 100 rules of which none matches the destination, and an OpenSSH client configuration without `Match exec` and without hostname canonicalisation. Applies to pick runs too (3.6).
- NFR-20 [Must] (A-75; owner instruction 2026-12-13): Every automated test (unit, integration, harness self-test, E2E and native CI) starts every process with an environment whose `PATH` the test sets explicitly, after clearing the inherited environment, so that `op` resolves to the fake `op` or to nothing: 0 starts of a real `op`, and 0 accesses to the operator's keychain or 1Password, per test run. A test that needs a program from a directory that also holds a real `op` (Homebrew's `ssh` in `/opt/homebrew/bin` on the development Mac, NFR-12) reaches it through a symbolic link in a sandbox directory and never puts that directory on `PATH`.
- NFR-21 [Must] (A-75; extended in the audit pass): Every `PATH` value that a test, the sandbox, a test helper (`ssh-runner --set PATH=`, a direct `Command::env("PATH", ...)`) or the E2E harness gives to a process is checked by the test harness before that process starts: every directory on it that holds an entry named `op` lies inside the test's own sandbox directory. Otherwise the test fails without starting the process (SC-201).
- NFR-22 [Must] (A-73, A-74; changed to [Must] in the audit pass, to be confirmed at Gate A): Operator demonstration on the owner's Mac (macOS, the real `op` 2.x, the 1Password desktop app with the CLI integration on, a dedicated 1Password test item that holds the password of the E2E user `admin`, the E2E server container), run before Gate C of v0.3 and recorded in the release checklist. It records: (1) `nyckel --pass <reference of the test item> -p 2201 admin@localhost true` exits 0 and the sshd-pw log has exactly one "Accepted password for admin"; (2) the number of authorisation prompts for two consecutive runs of (1) from the same terminal tab within 10 minutes, and for one run from a new tab; (3) with the prompt dismissed: the abort line `1Password read failed: ...` with `op`'s text, ssh ended by SIGTERM, and no "Failed password" line in the sshd-pw log; (4) with 1Password locked and the unlock dismissed: the abort line; (5) during the read no text from `op` appears on the terminal and `op` consumes no typed input (A-64); (6) a run without a controlling terminal, as a Git GUI application starts it through `GIT_SSH_COMMAND='nyckel --ssh'`, with these actions per outcome: (6a) a prompt appears and the read succeeds: recorded in A-73, no change; (6b) the read fails at once with an `op` error: A-73 and the README section of BR-48 state that 1Password entries need a terminal context, not release-blocking; (6c) no prompt and the read ends at the read timeout: same as (6b), and the README names the 60 s wait; (6d) `op` writes to or reads from a terminal: counts as a failure of (5); (7) `explain` and `--dry-run` with the reference cause no authorisation prompt; (8) the first line of `op --version` has the form of BR-45 b (A-60); (9) the measurement of NFR-23; (10) with `OP_FORMAT=json` and with `OP_DEBUG=true` in the environment, `op read --no-newline <reference>` writes the same stdout bytes as without them (A-63, C-27). A failure of (1), (3), (5), (7) or (8) blocks the v0.3 release (item 8 added in the audit pass, A-74). A changed stdout in (10) goes to the owner before the release, who decides whether BR-47 removes that variable. The observations update A-60, A-63, A-64 and A-73.
- NFR-23 [Should]: Wrapper pre-exec overhead with a 1Password entry (process start to exec of `ssh`, plain wrapper mode with `--pass <reference>`, including the `op` lookup and `op --version`) p95 <= 300 ms over 50 consecutive runs on the macOS development machine with the real `op` 2.x, measured by the operator during NFR-22 (`op --version` reads no item and causes no prompt; this run is not an automated test, NFR-20).
- NFR-24 [Must] (A-75; audit pass, existing mechanism): Every test that can reach a native backend (the native keychain or a Secret Service) is in `tests/native_keychain.rs` or `tests/native_secret_service.rs`, is limited to its platform with `#[cfg(target_os)]`, is `#[ignore]`, and refuses to run, before any keychain or Secret Service call, unless `NYCKEL_NATIVE_TESTS=1` (environment gate EG-2; on macOS `KeychainGuard`, which also works on a temporary default keychain and restores the previous default afterwards). Only the CI workflow `native.yml` sets the variable (NFR-13). SC-205.
- NFR-25 [Must] (A-75; audit pass): Every test that starts nyckel starts a `test-backend` build with `NYCKEL_TEST_BACKEND` naming the test's own state file; the harness confirms before the first start that the executable under test holds the fake backend selector and fails the test otherwise, so a build without the fake backend (README developer note) never reaches the keychain from a test. SC-205.

### Verification
| Requirement | Method |
|---|---|
| FR-01 to FR-05, BR-12 | test (fake): SC-01 to SC-06, SC-103, SC-112, SC-161 (`--ssh` reserved) |
| FR-06 to FR-18, FR-56, FR-57, FR-67, FR-103, FR-104, BR-11 | test (fake): SC-07 to SC-26, SC-88; pass-through exceptions of FR-08, FR-11 to FR-17, FR-56, FR-67 and BR-11: SC-114, SC-158, SC-159 |
| FR-19 | test (unit, table-driven): SC-27 with NFR-07 fixtures |
| FR-20 | test (fake): SC-46 to SC-48, SC-74, SC-75; test (E2E): SC-82 |
| FR-21 to FR-24, FR-30, FR-58, FR-66, FR-105 to FR-107 | test (fake): SC-28 to SC-36, SC-49, SC-69, SC-72 (FR-105), SC-76, SC-90; test (E2E): SC-78 to SC-81, SC-83 |
| FR-25 to FR-29, FR-183, FR-51, FR-53, FR-68, FR-101, FR-102, FR-109, BR-21 | test (fake + pty harness): SC-01, SC-37 to SC-45, SC-93, SC-94; test (unit): display form of BR-21 a to f, including a kept LF; (3.1) test (unit): SC-207, SC-208 (BR-21 i, j); test (fake): SC-93 (rows for i and j), SC-209 |
| FR-73, FR-78, FR-82, FR-83 | test (pty harness, Linux): SC-91; test (unit, both platforms): line reader accepts 1023 bytes, refuses 1024 bytes, and discards the rest of a refused line but not the following line |
| FR-31 to FR-38, FR-42, FR-63, FR-64, FR-110 to FR-112, FR-177, FR-178 | test (fake + pty harness): SC-50 to SC-63; test (native CI): SC-64, SC-65 |
| FR-113 to FR-115 (E-49) | test (fake): SC-109; test (unit): argument parsing of `add`, `set`, `rm` without an entry name |
| FR-79, FR-84, FR-85 | test (native CI, Linux; mechanism DN-09): SC-99. macOS: inspection that `add` creates the item with `SecItemAdd`, which reports `errSecDuplicateItem` (-25299, Security/SecBase.h: "The specified item already exists in the keychain") for an existing item, and test (unit): -25299 maps to "entry exists" (exit 7). Concurrent `add` on macOS is not tested (A-20) |
| FR-39, FR-40 | test (native CI): SC-64, SC-65 |
| FR-41 | test (native CI): SC-86; demonstration: unlock dialog completes on the macOS development machine |
| FR-65 | test (native CI): SC-87; demonstration: unlock prompt completes on a Linux desktop session |
| FR-74, FR-116, BR-23 | test (unit, Linux): SC-92 + inspection (FR-116: the address check precedes every bus connection) |
| FR-43 to FR-46, FR-117 | test (fake): SC-66 + inspection of every output and process-spawn path |
| FR-47, FR-179, FR-70 | test (unit (design)): SC-67 + inspection; the security inspection records the A-18 window (askpass mode, and `fill` for a native entry) as accepted residual risk. SC-89 does not observe the zeroing; SC-67 covers it |
| FR-48, FR-180 | test (Linux): SC-68 (askpass and `set` rows) + inspection (macOS; mechanism DN-07) |
| FR-75, FR-181 | test (Linux, non-root): SC-97 (askpass and `set` rows); test (unit, Linux): the process reports itself non-dumpable after the setup (mechanism DN-07) |
| FR-86, FR-87, FR-97, FR-108 (E-42, E-44) | test (unit (design)): SC-100; inspection: in askpass mode the hardening runs before the backend read, the release-record creation, the start of the original askpass and the opening of `/dev/tty` (FR-97) |
| FR-92, FR-182, FR-100, FR-118 (E-43) | test (unit (design)): SC-106 (FR-92: hardening row; FR-182: handler row); inspection: on either failure `add`/`set` returns before the first prompt and the first input read (FR-118) and before the backend write (FR-100) |
| FR-88, FR-95, FR-96 (E-45) | test (unit (design)): SC-104 (FR-88 path); inspection (FR-86 path: the abort is chosen before the release starts) |
| FR-89, FR-98, FR-108 (E-46) | test (unit (design)): SC-105 |
| FR-93 (E-48) | test (fake): SC-107 |
| FR-94, E-38 (3.1 order) | test (fake): SC-108; test (unit): SC-206, SC-212 (SIGTERM to R only after the zeroing, 3.1); inspection: R is signalled only while it is the parent process, through the pidfd of DN-05 where one exists |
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
| NFR-05 | test (release binary with `NYCKEL_TEST_BACKEND` set) + inspection (feature gating) |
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
| FR-140 | test (fake): SC-113 |
| FR-141 to FR-143, FR-168, BR-31, BR-34 | test (fake): SC-110, SC-123, SC-132, SC-133, SC-135, SC-138, SC-139, SC-144, SC-152, SC-171 (CIDR rule in the binding data), SC-172; test (E2E): SC-155; test (unit): encoding round trip and rejection of malformed binding data (DN-12), SC-174 (CIDR rules) |
| FR-144 to FR-149, FR-166, FR-167, FR-184, FR-185, E-67, BR-04 g, BR-32, BR-33 | test (fake): SC-134 to SC-139, SC-144 to SC-147; test (unit (design)): SC-140, SC-156 (E-60: the arguments of a live ssh process of the same user are always readable, C-20 and DN-11, so E-60 has no deterministic integration test); test (E2E): SC-142, SC-154, SC-155; inspection: the host check completes before the release-record creation and the backend read (FR-148) |
| BR-30 | test (unit): SC-141, SC-168 (d) |
| FR-188 to FR-195, FR-202 to FR-205, BR-40, E-52, E-68 to E-71 (pass-through, revision 2.1) | test (fake): SC-114, SC-115, SC-116 (row "an empty file"), SC-120 (last row), SC-158 (FR-188, FR-189, FR-191, FR-192, FR-203, FR-204), SC-159 (FR-190, FR-202), SC-161, SC-162 (FR-193, E-68, E-69), SC-163 (FR-195, FR-205, E-71), SC-136 (E-69 in the host check), SC-164, SC-165, SC-166 (FR-194), SC-167 (E-70); test (E2E): SC-176 |
| FR-196 to FR-200, FR-206, FR-207, BR-39 (CIDR rules, revision 2.1) | test (unit): SC-168 (FR-199, FR-200, FR-206, FR-207); test (fake): SC-169 (FR-197, FR-198), SC-170 (FR-196, FR-199, FR-200, FR-206, FR-207), SC-171 (host check), SC-172 (generic mode); test (E2E): SC-175 |
| FR-150 to FR-153, BR-36 | test (fake): SC-124, SC-125, SC-122, SC-165, SC-166 (pass-through report) |
| FR-154 to FR-157 | test (fake): SC-126, SC-127, SC-118, SC-149 (FR-157 with the command lookup), SC-165 (pass-through report) |
| FR-158 to FR-164, FR-174 to FR-176, BR-35 | test (fake): SC-110 (last row), SC-128 to SC-131, SC-157 (FR-175), SC-164 (pass-through lines; FR-159, FR-160 exception), SC-66 (runs with `-v`); test (unit): the debug lines of a release of the 13-byte canary contain neither the canary (FR-163) nor its length (FR-174); inspection: every debug call site writes names and decisions only |
| FR-165, BR-37 | test (documentation check): SC-153; test (fake): SC-135, SC-152, SC-158, SC-160, SC-170 (the behaviour the text states); inspection: the `known_hosts` advice of BR-37 (A-38 e) |
| FR-201, BR-41 | inspection: `docs/changing-addresses.md` covers points a. to d. of BR-41 |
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
| FR-208 to FR-212, BR-42 to BR-44 (revision 3.0) | test (unit): SC-177 (grammar), SC-199 (binding data); test (fake): SC-179, SC-180, SC-188, SC-189, SC-198 |
| FR-213 to FR-215, BR-28 f, g (reference rows), BR-38 (reference rows), E-57 (changed), E-72 | test (fake): SC-07, SC-178, SC-190 |
| FR-216 to FR-220, BR-45, BR-14 (3.0 note), BR-40 e (3.0), E-73, E-74 | test (fake): SC-179, SC-191, SC-192; (3.1) test (unit): SC-211 (BR-45 a, E-73); test (fake): SC-214 |
| BR-35 items 7a and 5a, BR-36 items 7 and 8 (3.0 values) | test (fake): SC-192, SC-193 |
| FR-221 to FR-224, FR-226 to FR-232, FR-235, BR-24 (3.0), BR-46, BR-47, E-75 to E-78 | test (fake): SC-180 to SC-187, SC-196, SC-197, SC-198; test (E2E): SC-202; (3.1) test (unit): SC-210 (BR-46 a, E-75); test (fake): SC-213 |
| FR-225 (no transient copy) | test (unit (design)): SC-67 for the buffer type + inspection: the `op read` stdout is read straight into the signal-registered secret buffer type, and every error path zeroes it; the security inspection records that the A-18 window does not apply to 1Password entries |
| FR-233, FR-234, FR-246 (3.1), E-79 | test (fake): SC-182 (2 MiB row), SC-184, SC-185 (four signals), SC-191 (`op --version` timeout row), `op_is_gone_before_the_sigterm_reaches_ssh` (`tests/op_read_signals.rs`; FR-234: `op` reaped before R receives SIGTERM); test (unit): SC-206 (FR-246, FR-234 with an op child), SC-212 (FR-246 without an op child); inspection (changed in 3.1): the signal handler of the release state zeroes the registered buffers, then sends SIGKILL to the recorded `op` child and waits for it, then performs the remaining steps of DN-10 |
| FR-236 to FR-240, E-80 | test (fake): SC-194, SC-195, SC-203 |
| FR-241 | test (fake): SC-200 |
| FR-242, BR-48 | inspection: `docs/1password.md` covers points a. to g. of BR-48 |
| NFR-24, NFR-25 | test (harness self-test): SC-205; inspection: `native.yml` is the only workflow that sets `NYCKEL_NATIVE_TESTS` |
| FR-243 to FR-245 (audit-pass splits), E-81, A-77, A-78 | test (fake): SC-180, SC-182 (FR-243), SC-183 (FR-244: kill row; FR-245: mode 0644 row), SC-184 (HOLD row, A-78), SC-204 (E-81) |
| FR-247 to FR-253, BR-49, BR-50, E-82, NFR-26 (revision 3.3) | test, inspection and manual checks: SC-215 to SC-235 in `reqs/shell-setup.md` |
| NFR-20, NFR-21 | test (harness self-test): SC-201; inspection: every test, test helper and CI job that starts a process sets `PATH` through the sandbox (or the E2E harness) after clearing the environment, and no CI image installs `op` |
| NFR-22 | demonstration (operator run on the owner's Mac, recorded in the release checklist) |
| NFR-23 | analysis (operator benchmark during NFR-22, 50 runs, p95 reported) |
| C-23 to C-27 | inspection (documentation reading, 2026-12-13); demonstration: NFR-22 items 2, 5, 6 and 8 for the unverified points of C-26 |

Safety rule for every automated test (revision 3.0; owner instruction 2026-12-13; NFR-20, NFR-21, A-75): the real `op` is installed on the development Mac at `/opt/homebrew/bin/op`, next to Homebrew's OpenSSH. Every automated test runs with a `PATH` that the test sets explicitly and that cannot reach a real `op`: the sandbox's `bin/` (with the fake `op`, or without any `op` for the "no op on PATH" rows) followed only by system directories that hold no `op` (`/usr/bin`, `/bin`), checked by the PATH guard (SC-201, NFR-21) before anything starts, for every PATH a test sets, including `ssh-runner --set PATH=` and a direct `Command::env("PATH", ...)`. `/opt/homebrew/bin` is never on a test `PATH`; the E2E run on macOS (NFR-12) links Homebrew's `ssh` into a sandbox directory instead. No automated test touches the operator's keychain or the real 1Password vault: tests run only in `test-backend` builds with the fake backend (`NYCKEL_TEST_BACKEND`) and the fake `op`; the native-backend tests (NFR-13) are `#[ignore]`, platform-limited and refuse to run without `NYCKEL_NATIVE_TESTS=1`, which only `native.yml` sets, on CI runners with a temporary keychain or a throwaway Secret Service collection (NFR-24); every other test starts a `test-backend` build that the harness has confirmed (NFR-25). The real `op` is used only by the operator in the demonstration of NFR-22 and the measurement of NFR-23.

### Design notes (informative)
These notes record mechanisms chosen while specifying the behaviour above. They are not requirements; the design may replace them as long as the referenced BR/FR behaviour holds and the tests that locate records (DN-04) are updated with it.
- DN-01 (BR-15, start time): macOS: `pbi_start_tvsec` and `pbi_start_tvusec` from `proc_pidinfo(PROC_PIDTBSDINFO)`, textual form `<sec>.<usec as 6 digits>`. Linux: field 22 (`starttime`, clock ticks since boot) of `/proc/<pid>/stat`, textual form decimal; fields are counted after the last `)` of the file, because field 2 can contain spaces and parentheses.
- DN-02 (BR-16, process information): executable path: macOS `proc_pidpath(pid)`; Linux `readlink(/proc/<pid>/exe)` with one trailing ` (deleted)` removed (EACCES for non-dumpable processes). Parent PID: macOS `pbi_ppid` from `proc_pidinfo(PROC_PIDTBSDINFO)`; Linux field 4 of `/proc/<pid>/stat`.
- DN-03 (BR-18, boot ID): Linux `/proc/sys/kernel/random/boot_id` without the trailing LF. macOS `kern.bootsessionuuid` from `sysctl`, textual form the UUID string without its terminating NUL; empty or non-UTF-8 text counts as unreadable. Spec 1.4 and earlier used `kern.boottime` (`<sec>.<usec as 6 digits>`) on macOS; it was replaced because the kernel moves `kern.boottime` when the wall clock is stepped (NTP, manual change), which made every record of the current boot look like another boot's record, so BR-10 d deleted it. Records written by a build that used `kern.boottime` never equal a UUID, so they count as another boot's records and are deleted (BR-10 d (3)). Transition effect: an ssh process that received its release from such a build and is still running after the upgrade loses its record.
- DN-04 (BR-05, BR-10, record store): directory `$XDG_RUNTIME_DIR/nyckel`, else `$TMPDIR/nyckel-<uid>`, else `/tmp/nyckel-<uid>` (`<uid>` = decimal real user ID). The directory check uses `lstat` on the final component. One file per record named `<pid>-<start time>`, mode 0600, created with exclusive create (`O_CREAT|O_EXCL`); line 1 boot ID, line 2 entry name. For BR-10 d (1), "no such process" is `ENOENT` or `ESRCH` from the start-time query of DN-01; every other error (for example `EACCES`, `EMFILE`, `ENOMEM`) and unparsable data are inconclusive.
- DN-05 (BR-13 c, A-16): on Linux 5.3 or later, open a pidfd for R during FR-20 and use it for the identity check and for `pidfd_send_signal`, which closes the PID-reuse window. If `pidfd_open` fails (for example on a kernel before 5.3), the abort uses the start-time identity check of BR-13 c and `kill(pid)`, with the residual window of A-16. Design-level test: run the abort under `strace` and expect `pidfd_open`/`pidfd_send_signal` and no `kill` (former SC-77).
- DN-06 (FR-66): pass the secret and its LF to the operating system in one `write` call of at most 1024 bytes, rewriting only an unwritten remainder after a partial write. A separate LF write could hit a closed pipe after ssh read 1023 bytes. Design-level test: under `strace` on Linux, exactly one write to fd 1 of 1024 bytes for a 1023-byte secret (former SC-70).
- DN-07 (FR-48, FR-75): the core-dump limit is the soft `RLIMIT_CORE` set to 0 with `setrlimit`. On Linux, `prctl(PR_SET_DUMPABLE, 0)` additionally makes the process non-dumpable, which blocks ptrace attach and reads of `/proc/<pid>/mem` by non-root processes of the same user. macOS: no counterpart is set in v0.1; FR-75 applies to Linux only. Both are set at the start of every askpass invocation and in `add`/`set` before the first input byte. In askpass mode a failure of either call is kept until the prompt is classified (BR-03) and the binding is decided (BR-04), and is then handled per FR-86 (abort for a password prompt from the bound ssh process, E-42) or FR-87 (exit 1 for every other prompt, E-44).
- DN-08 (FR-76, FR-77): the signal-registered secret buffers are fixed 1024-byte heap buffers, each locked with `mlock` when allocated. Any `mlock` error (for example a low `RLIMIT_MEMLOCK`) is ignored. There is no `munlock`: a locked page can be shared with another live buffer, and the process is short-lived.
- DN-09 (FR-79, Linux): the Secret Service has no atomic create-only operation (the `replace` flag only replaces an item with identical attributes; without it a second item is created). `add` therefore searches first, creates the item, searches again, and if any other item of the entry exists, deletes the item it just created and reports "entry exists" (exit 7). Of two racing calls both can withdraw, so both exit 7; one never overwrites the other. macOS: `add` relies on the Keychain to refuse a duplicate item (`errSecDuplicateItem`); that this also holds between concurrent calls is assumption A-20.
- DN-10 (BR-20): handlers are installed with `sigaction` and each previous action is saved; if the previous action was `SIG_IGN`, it is put back before the setup returns, and no handler stays installed for that signal. The handler blocks all signals while it runs. Changed in 3.1 (FR-246): it first zeroes the registered buffers; in BR-22 a it then ends a recorded `op read` child (DN-17) and then sends SIGTERM to R, through the pidfd of DN-05 where one exists and otherwise with `kill`, and only while `getppid()` equals R (FR-94). It then restores the ECHO flag, writes the BR-20 c line with one `write` and ends the process with `_exit` (SIGINT: 130 in BR-22 a and b, FR-72; 1 in BR-22 c, FR-90). Leaving the protected state reinstalls the saved actions. The abort blocks the four signals with `pthread_sigmask` before BR-13 a; its final `exit` discards any held signal (FR-93).

- DN-11 (BR-33; verified 2026-12-11): Linux: read `/proc/<pid>/cmdline` until end of file and split it at NUL bytes; the last argument ends with a NUL. The file has mode 0444 and no ptrace-access check (`fs/proc/base.c` `get_mm_cmdline`), so the arguments of a non-dumpable process of the same user are readable; the content is empty for a process without memory (zombie). The `hidepid` mount option hides only processes of other users. macOS: `sysctl` `{CTL_KERN, KERN_PROCARGS2, pid}` with a buffer of `KERN_ARGMAX` bytes. Layout: an `int` argc; the executable path with its NUL; NUL padding; argc NUL-terminated argument strings; then environment strings (xnu `bsd/kern/kern_sysctl.c` `sysctl_procargsx`; observed on the development machine: an empty argument is a single NUL, and a process of another user or a missing PID gives `EINVAL`). The parser skips the executable path and the padding up to the first non-NUL byte, which is argv[0] (the argv[0] of ssh is never empty), then takes argc strings; fewer strings than argc is unreadable. On both platforms `getppid()` is compared with R after the read.
- DN-12 (BR-34; format version `2` added in 2.1, A-54): encoding of `NYCKEL_BINDING`: the format version, `2` when at least one rule of the binding data is a CIDR rule (BR-39) and `1` otherwise, then one record per rule (in mapping mode the rules up to and including the matched rule): LF, the entry name, TAB, the pattern. Entry names contain no TAB or LF (BR-02) and patterns no control character (BR-28 f), so the encoding is unambiguous. A value that does not start with `1` or `2`, a version `1` value with a pattern whose host part contains `/`, a record without TAB, an entry name that violates BR-42 (changed in 3.0; was BR-02) or a pattern that violates BR-28 f cannot be parsed. A 1Password reference (BR-43) holds no TAB, no LF and no other control character, so it travels in either format version unchanged; no new version is needed, because an askpass of 2.1 rejects a record with a reference as unparsable (fail closed, A-76). Every pattern and entry name also occurs in the config file, which is at most 65536 bytes (TOML escapes never decode to more bytes than their source), so the value is at most 65536 + 2 x 1000 + 1 bytes, below the Linux limit of 131072 bytes for one environment string. A CIDR rule is written as its unchanged `match` value; the parser applies BR-39 a and b to it, as BR-28 f does. A version `2` value without a CIDR rule is accepted (the wrapper never writes one).
- DN-13 (BR-27): start the child with stdin opened on `/dev/null` and stdout and stderr on pipes that are read concurrently (poll) until end of file or the 5 s deadline, so that a full pipe cannot block the child; at the deadline send SIGKILL and reap the child. Keep at most 1 MiB + 1 byte of stdout and the first 4 KiB of stderr. In askpass mode the child is started after the classification and BR-04 a to f, before the release state (BR-22 a), while no secret is in memory (FR-148).
- DN-14 (FR-169, FR-164): the Rust standard library runtime connects closed descriptors 0 to 2 to `/dev/null` before `main` on Linux and macOS and ignores SIGPIPE in nyckel, so a debug line written to a closed pipe returns EPIPE instead of ending the process; `std::process::Command` restores the default SIGPIPE disposition in the exec'd target. Both are behaviours of the standard library that SC-150 checks at run time; if a toolchain changes them, nyckel does both itself.
- DN-15 (BR-28 a to c): open the config path with `O_RDONLY | O_NONBLOCK | O_CLOEXEC` (no `O_NOFOLLOW`, symbolic links are followed), take `fstat` of the returned descriptor for the checks of BR-28 b, and read at most 65537 bytes from the same descriptor. `ENOENT` from the open is BR-28 a. The non-blocking open keeps a FIFO at the path from blocking nyckel; `fstat` then reports it as not a regular file.
- DN-16 (BR-39): parse the address before `/` with `std::net::Ipv4Addr` or `std::net::Ipv6Addr` (`FromStr`), which accept neither a zone index nor brackets, and the prefix length only after checking that it consists of 1 to 3 digits without a leading zero (Rust's integer parser alone also accepts a leading `+`); then compare as `u32` or `u128` with the mask of the prefix length. The same parser classifies the `ssh -G` hostname (BR-39 c) and, in askpass mode, decides whether a rule of the binding data is a CIDR rule, which sets the format version of DN-12 on the wrapper side and is rejected in version `1` data on the askpass side. SC-168 and SC-169 pin the leading-zero, zone, bracket and `::ffff:` rows, so a parser that differs from BR-39 fails these tests.
- DN-17 (BR-45, BR-46, FR-225, FR-233, FR-234; revision 3.0): find `op` by splitting `PATH` with `std::env::split_paths`, skipping every element for which `Path::is_absolute` is false (the empty element included), and taking the first `<element>/op` that is a regular file (changed in 3.1, BR-45 a); FR-10 and FR-170 keep their own lookup of the target command. Start each `op` child with `std::process::Command`: `env_clear` followed by the filtered variables of BR-47, stdin `Stdio::null()`, stdout and stderr `Stdio::piped()`; the standard library opens its descriptors with close-on-exec, so no other descriptor reaches the child. Read both pipes with `poll` until both reach end of file and the child has exited, or until the deadline (5 s for `--version`, 60 s for `read`); at the deadline send SIGKILL and `waitpid`: for `op --version` to its own process group (as `preflight::kill_group` does for `ssh -V`), for `op read` to the `op` PID only (A-78), followed by `waitpid` with `WNOHANG` every 10 ms for at most 2000 ms. Read the `op read` stdout straight into the 1024-byte signal-registered secret buffer of DN-08, then try to read one more byte into a 1-byte buffer that is zeroed at once: if that read returns a byte, the output is too large (FR-227). Keep the first 4096 bytes of stderr in an ordinary buffer and discard the rest. Before the release state starts the child, store its PID where the signal handler of DN-10 can read it; the handler sends SIGKILL to that PID and polls `waitpid` with `WNOHANG` every 10 ms for at most 2000 ms (`kill`, `waitpid` and `nanosleep` are async-signal-safe) after it has zeroed the registered buffers and before it sends SIGTERM to R (changed in 3.1; DN-10, FR-246). Version text: take stdout up to the first LF and match `^[0-9]+\.[0-9]+\.[0-9]+` with the major part parsed as a decimal integer.
- DN-18 (BR-21 i, j; revision 3.1): `display_safe` checks each character against a sorted, fixed table of the code-point ranges of BR-21 i and j (Unicode 17.0, taken from `DerivedGeneralCategory.txt`) before it keeps the character; the Rust standard library has no general-category query (only `char::is_control`, which is Cc) and no crate is added. The table shall be checked by SC-207 and SC-208, which test every code point of BR-21 i and j and the code points directly below and above every range against a list kept in the test, independent of the table.

### Out of Scope
- [Won't, v0.2] An option or environment variable that changes the config file location - the fixed location of BR-25 suffices (A-37).
- [Won't, v0.2] OpenSSH-style conditions in rules (`Match`, negation `!`, pattern lists) - an earlier rule gives the exception, first match wins (A-33).
- [Won't, v0.2] Rules on the port, on the alias typed on the command line or on `HostKeyAlias` - the destination is user and hostname only (A-34).
- [Won't, v0.2; for 1Password in scope since v0.3] A backend per rule - since 3.0 a rule's `entry` can be a 1Password reference, which selects the 1Password backend for that rule (FR-209, FR-210, BR-44); other backends per rule stay out with the rest of item 13.
- [Won't, v0.2] Shell completion of hosts from the config file - nice-to-have with item 16.
- [Won't, v0.2] `explain` for a generic-mode command (which hosts a command would reach) - `--dry-run` lists the binding rules instead (A-37).
- [Won't, v0.2] A host check in plain wrapper mode with `--pass` - the destination is the one the operator gave (A-05, A-42).
- [Won't, v0.2] Generic mode without `--pass` (entry selection per ssh process) - A-36.
- [Won't, v0.2] A `--host` option for ad-hoc binding - config rules only (A-30).
- [Won't, v0.2] More than one debug level (`-vv`) - A-25.
- [Won't, v0.2] An option, variable or config key that turns pass-through off (exit 9 for an unmapped destination as in 2.0) - pass-through is the default without opt-in, and `explain` shows `rule: none (pass-through)` (A-44).
- [Won't, v0.2] Interpreting OpenSSH's option grammar to find a missing destination without `ssh -G` - `ssh -G` decides (A-46).
- [Won't, v0.2] Dispatch on argv[0] (nyckel installed or linked under the name `ssh`) - the shell function with `--ssh` covers this use (A-48).
- [Won't, v0.2] Matching a CIDR rule against the addresses a name resolves to - a CIDR rule matches only the numeric address that `ssh -G` prints (A-52); nyckel performs no name lookups (NFR-10).
- [Won't, v0.2] IPv6 zone indexes in CIDR rules, and IPv4-mapped IPv6 addresses matching IPv4 ranges - A-52.
- [Won't, v0.3] Exec-adapter backends `pass`/gopass, Bitwarden (`rbw`) and KeePassXC (`keepassxc-cli`), the rest of item 13 - not scheduled; v0.3 brings only the 1Password part of item 13 (A-56). BR-02 keeps rejecting `:`, so URI-style names such as `pass:...` stay free for them.
- [Won't, v0.3] Answering OTP prompts (`Verification code:`) from `op` or `pass otp` (item 14) - not scheduled; such prompts stay delegated to the operator, and BR-43 refuses `?attribute=otp` in a reference (A-57).
- [Won't, v0.3] Creating, changing, deleting or listing 1Password items (`add`, `set`, `rm` with a reference; references in `ls`) - nyckel only reads 1Password (A-56, A-68); 1Password's own tools manage items. `ls` scope decided, Q40 (A-66).
- [Won't, v0.3] Reading the 1Password item at pre-flight, in `explain` or with `--dry-run` - one vault access and at most one authorisation prompt per connection; decided, Q39 (A-59).
- [Won't, v0.3] The full `op` reference grammar: query parameters (`?attribute=`, `?attr=`, `?ssh-format=`), `$VAR` expansion, names with characters outside BR-43 other than through their IDs, and case-insensitive comparison - A-57.
- [Won't, v0.3] A config key, option or environment variable that names the `op` program or adds `op` arguments - `op` is found through the absolute elements of `PATH` (BR-45 a, BR-46 a; changed in 3.1).
- [Won't, 3.1] Passing the `op` path that the wrapper pre-flight checked on to askpass mode, so that both use the same `op` (finding F4) - accepted by the owner on 2026-12-13 (A-81).
- [Won't, 3.1] Making visible characters outside BR-21 c to e, i and j that render invisibly or look like other characters (combining marks, variation selectors, space separators such as U+3000, U+3164 HANGUL FILLER, homoglyphs) - BR-21 covers characters that move, reorder, hide or break text (A-80).
- [Won't, v0.3] A 1Password SDK, the Connect API or any network access by nyckel itself - C-22, NFR-10.
- [Won't, v0.3] Sorting `op` failures into "not found", "locked" and "unavailable" (exit 3 or 4, E-15 to E-17 for a 1Password entry) - `op` documents neither its exit statuses nor its messages (C-25, A-61).
- [Won't, v0.3] Keeping a 1Password secret between prompts or connections - every release runs `op read` anew; caching inside `op` is `op`'s own (C-27).
- [Won't, v0.3] `op run`, `op inject` and the 1Password SSH agent - SSH key handling is a non-goal; nyckel supplies passwords only.
- [Won't, v0.3] A read timeout per rule or per entry - one fixed read timeout (A-62).
- [Won't, v0.3] A demonstration of the 1Password desktop-app integration on Linux - the real `op` is demonstrated on the owner's Mac only (A-71).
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
- A command that prints a stored secret (`get`, `show`) - not provided, so that nyckel is not a general secret-dump tool; the OS keychain tools already offer this.
- Answering key passphrases, FIDO PINs, host-key confirmations and password-change prompts (`New password:`) - always delegated to the operator.
- Checking the version of an `ssh` that a wrapped command selects itself (`rsync -e`, `GIT_SSH_COMMAND`) - only the `ssh` found through `PATH` is checked.
- Protection against malicious code running as the same OS user - outside the v0.1 to v0.3 threat model (decisions A-02, A-38, A-69; residual risk documented there).
- Zeroing memory inside OS libraries (Security.framework, libsecret, D-Bus) - out of reach of nyckel's own code (FR-47).
- Automated tests of interactive unlock dialogs and of 1Password authorisation prompts - verified by demonstration only (FR-41, FR-65, NFR-22); automated tests never start a real `op` (NFR-20).
- Renaming entries, import and export of entries, and copying entries between the native backend and 1Password - not needed for v0.1 to v0.3.

### Open Questions
None.

History: Q1-Q9 (v0.1) were answered on 2026-12-11 (all defaults accepted) and are recorded as decisions A-02 to A-10. Q10-Q25 (v0.2) were answered on 2026-12-11 (all proposed defaults accepted) and are recorded as decisions A-22 to A-37. Q31-Q38 (revision 2.1: no-destination invocations, pass-through environment, version check, proxy form, skipping `ssh -G` without rules, host bits, numeric address forms, `/` in `match`) were answered by the owner on 2026-12-12 and are recorded, with the owner's feature decisions of the same day, as A-44 to A-55; C-21 was observed with the 10.6p1 client the same day. Revision 2.1 stays `draft` until Gate A. After the audit of revision 2.0 the owner accepted A-38 to A-41 as Q26 to Q29, decided F-04 as Q30 (host check in mapping mode, A-42) and decided F-01 (wildcard caveat: warn and document, A-38 h). C-07 and C-08 were checked against the OpenSSH 10.6p1 and 8.4p1 sources, and C-17 to C-20 for revision 2.0; the E2E suites (NFR-11, NFR-14) re-check them at run time. The gnome-keyring behaviour without a prompter (SC-87) is accepted with its fallback (A-17). Revision 2.0 passed the requirements audit and was approved by the owner at Gate A on 2026-12-11. Revision 3.0 (2026-12-13) extends the approved 2.1 with the v0.3 1Password backend from the orchestrator brief and the `op` research; Q39 to Q47 (revision 3.0: pre-flight scope, `ls` scope, `op` environment, read timeout, exit status for an unavailable `op`, crate version, session of the `op` child, minimum `op` version, timing of the operator demonstration) were answered by the owner on 2026-12-13, every proposed default accepted, and are recorded as A-59, A-60, A-62 to A-67 and A-74. Revision 3.0 was approved by the owner at Gate A on 2026-12-13 (status ready). Revision 3.1 (2026-12-13) applies the owner's Gate C input on findings F1 to F3 of the v0.3 security inspection (F4 accepted unchanged); Q48 and Q49 (shown form of format characters; U+2028 and U+2029) were answered by the owner at Gate A on 2026-12-13, both proposed defaults accepted, and are recorded as A-80. Revision 3.1, with the audit fixes M2 to M5 and m6 to m8 applied, was approved by the owner at Gate A on 2026-12-13 (status ready). TAB and LF are not affected by BR-21 i and j (they are Cc), so no question is needed for them. Clarification 3.0 (implementation V3-T5, 2026-12-13): C-28 added and the SC-191 row with a mode 0755 file without a `#!` line annotated as Linux-only with the macOS expected cause. The clarification records platform behaviour found while implementing; it changes no required behaviour (exit codes and abort rules are unchanged), so no new Gate A is needed. The version stayed 3.0 for that clarification.
