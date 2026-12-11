## Plan: Supply SSH passwords from the OS secret store (ssh-pass v0.1 MVP)          spec: REQS.md (v1.6, ready)   planned: 2026-12-11   status: approved

### Assumptions / open risks
Assumptions
- A1. Greenfield crate, branch `feat/ssh-pass-v0.1`. Single package `ssh-pass` (edition 2024, MSRV 1.85). Test helper executables (fake-ssh, fake-scp, fake-git, chain, orig-askpass) are `[[bin]]` targets of the same package with `required-features = ["test-backend"]`, so a default `cargo build --release` yields only `ssh-pass` (NFR-05, C-01) and integration tests can use `CARGO_BIN_EXE_*`. Tests copy `fake-ssh` to a temp dir as `ssh` (BR-04 reads the executable file name).
- A2. Module layout (fixes file ownership; T-01 creates every file as a compiling stub so later tasks own disjoint files):
  `src/main.rs, cli.rs (mode dispatch), error.rs (exit codes, `ssh-pass: ` diagnostics), secret.rs (zeroizing buffer), backend/{mod.rs, fake.rs, macos.rs, linux.rs}, procinfo/{mod.rs, macos.rs, linux.rs}, selfpath.rs (BR-17), classify.rs, delegate.rs, tty.rs, process_guard.rs (signals, core limit), wrapper.rs, preflight.rs, askpass.rs, binding.rs, records.rs, abort.rs, mgmt.rs`; tests in `tests/*.rs` and `tests/common/**`; helper bins in `testbins/*.rs`.
- A3. Backend trait (NFR-06), defined in T-01: `exists`, `read`, `write(create_only|replace, label)`, `delete`, `list`, errors `NotFound | Exists | Locked | AccessDenied | Unavailable`. Unlock is part of the native implementations; the fake backend reports locked/unlock via its configuration.
- A4. Cargo.toml: T-01 declares the common dependency set (`libc`, `zeroize`; dev: `tempfile`). T-04 adds only lines under `[target.'cfg(target_os = "macos")'.dependencies]`, T-05 only under `[target.'cfg(target_os = "linux")'.dependencies]`. `Cargo.lock` is not owned by any task: the orchestrator regenerates it after each merge (`cargo build --locked` must pass afterwards). Any other new dependency is requested in the task report and added by the orchestrator, not in parallel.
- A5. Test-target contract used by CI (T-06) before the tests exist: `cargo test --features test-backend` = full fake-backend suite (NFR-04); `cargo test --test native_keychain -- --ignored` (macOS, T-04); `cargo test --test native_secret_service -- --ignored` (Linux, T-05); `cargo test --features test-backend --test e2e -- --ignored` with `SSH_PASS_E2E=1` (T-12). E2E container contract (owned by T-06, consumed by T-12): `e2e/run.sh up|down|logs`, servers on `127.0.0.1:2201/2202/2203`, logs under `$E2E_LOG_DIR/sshd-{pw,ki,jump}.log`, `known_hosts` file path in `$E2E_KNOWN_HOSTS`, users from the spec fixture, client OpenSSH chosen by `PATH` (8.4p1 build output in `$E2E_OPENSSH84_BIN`).
- A6. The E2E sshd container is small and owned by CI (T-06), so `container-engineer` is not used. If a reviewer wants it split out, that is a 13th task and exceeds the budget cap.
- A7. FR-72 for askpass mode has no stable pause point for an automated test (spec: inspection). T-09 therefore verifies it by unit test of the signal path plus a documented inspection note; `add`/`set` are tested by SC-89 in T-11.
- A8. SC-73 (EPERM signal sender) is a unit test: `abort.rs` takes the signal sender and the process-identity source as injected traits.
- A9. Fixtures of NFR-07: T-07 commits hand-authored fixtures built from the BR-03 examples (names include the client version tag `spec-examples`). The recorded fixtures from OpenSSH 8.4p1 and the distribution client are produced by SC-85 in T-12 and committed afterwards.

Environment gates (none are hardware gates)
- EG-1 Docker: `/usr/local/bin/docker` exists on the dev box, but the daemon was not running when this plan was made (`docker info` failed: no socket). All E2E work (T-06 container, T-12) and Linux-only scenarios that cannot be run natively are CONDITIONAL: verified locally only if the Docker daemon is started, else verified by the CI job result. A verifier must report `CONDITIONAL` (not PASS) when the Docker or CI result is missing.
- EG-2 Native macOS keychain: SC-64/SC-86/NFR-01/NFR-02 need a real keychain. Local run is allowed on the dev box only through the guarded test harness in T-04 (temporary keychain, saves and restores the operator's default keychain and search list, refuses to run unless `SSH_PASS_NATIVE_TESTS=1`). Otherwise CI on a macOS runner.
- EG-3 Linux runner: SC-65, SC-87, SC-68, SC-75, the Linux rows of SC-46, the pidfd strace test (DN-05) and the Linux half of the `procinfo` tests need Linux (CI runner, or a Linux Docker container, which depends on EG-1).
- EG-4 OpenSSH 8.4p1 from source (NFR-14, SC-84, SC-85) is built in the nightly/pre-release job only.

Open risks
- R1 (high) `ssh-pass` must exec a target with a clean one-attempt guarantee: the abort path (T-10) depends on process identity (T-03, T-09). Start-time textual form must be byte-identical before and after exec on both platforms (DN-01).
- R2 (high) Native crate choice (T-04 and T-05 start with a time-boxed spike): `security-framework` for macOS and a blocking Secret Service client for Linux, both must build with MSRV 1.85, expose the locked/unlock states of FR-41/FR-65, set the `ssh-pass: <entry>` label and the `service`/`account` attributes (BR-01), and add no IP sockets (NFR-10). Fallback for either: direct FFI (`security-framework-sys`) or a minimal D-Bus client.
- R3 (high) Building OpenSSH 8.4p1 against a current OpenSSL may fail (8.4 predates OpenSSL 3). The T-06 job spikes this first; fallback is building a matching older OpenSSL from source in the job or using a distro image that ships a compatible OpenSSL.
- R4 (medium) gnome-keyring headless behaviour (A-17) can make SC-87 wait for a prompter; the spec's fallback (the test dismisses the prompt itself) is part of T-05.
- R5 (medium) Running keychain tests on the dev box can alter the operator's default keychain; mitigated by the guard in T-04 (EG-2).
- R6 (medium) T-07 and T-09 are the largest tasks. They are ordered internally in the task text; if a task exceeds one agent context, the executing agent reports and the orchestrator decides (the plan is at the 12-task budget cap, so a split needs approval).

### Definition of Done (all tasks)
- code formatted (`cargo fmt --check`) and linted (`cargo clippy --all-targets --features test-backend -- -D warnings`), builds with `cargo build` and `cargo build --release` (no fake backend in release); task acceptance criteria verified by qa-verifier; unit tests for new logic to the test-quality tier; no skipped/weakened tests (a test that needs a gate is `#[ignore]` with the gate named, never deleted); no new warnings; docs/config updated; no secrets committed; every stderr diagnostic that ssh-pass determines itself starts with `ssh-pass: ` (BR-09); no task prints, logs or records a secret (FR-43 to FR-46).

### Execution order
Walking skeleton: T-01 (crate, mode dispatch, fake backend, fake-ssh, wrapper exec, askpass release; one end-to-end test).
Dependencies and parallel groups (file sets are disjoint inside a group; the Cargo.toml/Cargo.lock rule of A4 applies):
- G0 {T-01} alone.
- G1 {T-02, T-03, T-04, T-05, T-06} after T-01. Recommend at most 4 concurrent worktrees (one worktree per task, `git worktree add --no-track` branches; orchestrator merges and regenerates Cargo.lock).
- G2 {T-07, T-08}: T-07 after T-02; T-08 after T-02 and T-03. Disjoint (T-07: classify/delegate/tty/process_guard; T-08: wrapper/preflight).
- G3 {T-09, T-11}: T-09 after T-03, T-07, T-08; T-11 after T-02, T-07 (reuses tty.rs and process_guard.rs, does not modify them). Disjoint (T-09: askpass.rs/binding.rs/records.rs; T-11: mgmt.rs).
- T-10 after T-09 (also owns askpass.rs wiring for abort, therefore sequential after T-09).
- T-12 after T-06, T-10, T-11 (and T-04/T-05 for the native-backend checks in NFR-05).
Sequential-only chain on `src/askpass.rs`: T-01 -> T-07 -> T-09 -> T-10 (each owns the file in turn).
Critical path: T-01 -> T-02 -> T-07 -> T-09 -> T-10 -> T-12 (T-03 -> T-08 -> T-09 joins at T-09; T-06 -> T-12 runs beside it).
Spikes (time-boxed, output is a decision record in `docs/decisions/`, no production code): spike step S1 inside T-04, S2 inside T-05, S3 inside T-06 (OpenSSH 8.4p1 build).

### Tasks

#### T-01 — Walking skeleton: crate, mode dispatch, fake backend, fake-ssh, wrapper exec, askpass release          [x] done
- Type: skeleton
- Requirements: FR-01, FR-02, FR-03 (dispatch only), FR-04, FR-05, FR-09, FR-10, FR-11, FR-12, FR-13, FR-14, FR-21 (minimal release), FR-47, FR-56, FR-57, BR-12, BR-19 (usage/version/release), NFR-05, NFR-06, NFR-09; scenarios SC-03, SC-05, SC-06, SC-28, SC-67
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G0
- Depends on: none
- Files owned (may modify): `Cargo.toml`, `rust-toolchain.toml` (optional), `rustfmt.toml`, `clippy.toml`, `src/**` (creates all stub files of A2; implements `main.rs`, `cli.rs`, `error.rs`, `secret.rs`, `backend/mod.rs`, `backend/fake.rs` (exists/read/state file/lock only), `wrapper.rs` (minimal: env FR-11..14, exec), `askpass.rs` (minimal: every password-looking prompt is released, no binding yet)), `testbins/fake_ssh.rs` (minimal: `-V` string, record argv/env/PID, run `$SSH_ASKPASS` once, C-07 reader), `tests/skeleton.rs`, `tests/common/mod.rs` (minimal), `README.md` (build/test commands only).    Must not touch: `.github/**`, `REQS.md`, `FEATURES.md`
- Context: Proves toolchain, feature gating, process replacement and the askpass round trip on both platforms before any variant work. Spec: Primary flow steps 3 and 5, C-03. `procinfo`, `records`, `abort`, `mgmt`, native backends are compiling stubs (return `Unavailable` / `unimplemented` exit 1) owned by later tasks.
- Acceptance criteria (verifiable):
  - [ ] Given a build with `--features test-backend`, when the test runs `ssh-pass --pass router admin@10.0.0.1` with fake-ssh first in `PATH` (SC-03 form `--pass=router`), then fake-ssh records argv[1..] = `["-o","NumberOfPasswordPrompts=1","admin@10.0.0.1"]` and `SSH_ASKPASS_REQUIRE=force`, `SSH_PASS_ENTRY=router`, `SSH_ASKPASS` = canonical absolute path of the executable (FR-02, FR-09 to FR-13, FR-56)
  - [ ] Given plain wrapper mode and fake-ssh configured with prompt `admin@10.0.0.1's password: `, when fake-ssh runs askpass, then askpass stdout = `canary-7f3a9c\n` and exit status 0 (SC-28, FR-21 minimal, BR-19)
  - [ ] `ssh-pass --help` prints text containing `--pass` and `add`, exit 0; `ssh-pass --version` matches `^ssh-pass [0-9]+\.[0-9]+\.[0-9]+\n$`, exit 0 (SC-05, SC-06, FR-04, FR-05)
  - [ ] Given `SSH_PASS_ENTRY=router` and the single argument `ls`, then mode selection is management, not askpass (FR-01, BR-12; unit test of the dispatcher over `ls`, `-h`, `--help`, `-V`, `--version`)
  - [ ] Given `--pass router -- scp a b`, then the target `scp` receives `a b` unchanged (FR-10, FR-57; fake-scp is not needed: a temp executable that records argv is enough here)
  - [ ] Secret buffer type holding `canary-7f3a9c`: after its zeroize operation (also called by Drop) the storage is all 0x00 (SC-67, FR-47); the askpass path stores the secret only in that type
  - [ ] `cargo build --release` produces only the `ssh-pass` executable (no `fake-ssh` etc.), and a release binary started with `SSH_PASS_TEST_BACKEND=<state file>` does not read that state file (NFR-05, NFR-06; asserted by a test that builds with default features and checks `strings` for the test-backend symbol names plus behaviour)
  - [ ] `cargo +1.85.0 check` passes (MSRV, NFR-09) when the 1.85 toolchain is installed, else reported as not run
- Verification: `cargo fmt --check && cargo clippy --all-targets --features test-backend -- -D warnings && cargo test --features test-backend && cargo build --release && ls target/release | grep -c '^ssh-pass$'`
- Gate: host    Risk/notes: Fix the backend trait (A3) and module layout (A2) here; later tasks must not change trait signatures without orchestrator approval. Keep `fake-ssh` minimal; T-02 extends it.

#### T-02 — Test infrastructure: full fake backend, fake-ssh options, helper executables, pty harness, canary guard          [x] done (CONDITIONAL: Linux-only fixture options on CI)
- Type: enabling (it supplies every fixture of the spec's "Test fixtures" section, so each later slice can write its scenarios; verified by fixture self-tests)
- Requirements: none directly (enables NFR-03, NFR-04; supports SC-66); scenarios none (self-tests only)
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G1
- Depends on: T-01
- Files owned (may modify): `src/backend/fake.rs`, `testbins/**` (fake_ssh.rs, fake_scp.rs, fake_git.rs, chain.rs, orig_askpass.rs), `tests/common/**` (env builder, process runner with 30 s timeout, record-dir locator (DN-04), pty harness, canary scanner), `tests/fixtures_selftest.rs`    Must not touch: other `src/**`, `.github/**`
- Context: Spec "Test fixtures used below". The fake backend and the helpers must be behaviourally faithful to C-07 (1023-byte read, close pipe, wait, cut at CR/LF, empty answer on non-zero exit or signal) because later tests rely on that. The pty harness is test-only code.
- Acceptance criteria (verifiable):
  - [ ] Fake backend: preloaded entry `router` = `canary-7f3a9c`; counts `exists/read/write/delete/list/unlock` per entry name across processes sharing the state file (exclusive advisory lock per operation); configurable states locked-unlock-succeeds, locked-unlock-cancelled, unavailable; `read` blocks until `<state file>.go` exists when configured; supports foreign items (other service) and item label; verified by backend unit tests and a multi-process counter test
  - [ ] fake-ssh implements all options of the spec: configurable `-V` string, prompts list with per-prompt `SSH_ASKPASS_PROMPT`, C-07 reader (1023 bytes, close pipe early option, wait, cut at CR/LF, empty answer on non-zero/signal), record of PID/start time/exe path/argv/env/answers/exit statuses, ignore-SIGTERM, catch-SIGTERM-and-record-arrival-time, child start direct or via `/bin/sh -c "<child>; true"`, orphan mode, Linux non-dumpable and delete-own-exe, self-bind, new session without controlling terminal, close-askpass-pipe-before-read, concurrent double askpass; verified by self-tests that exercise each option against a trivial askpass stub
  - [ ] `chain N <program> ...` starts itself N times nested then runs the program (parent chain length verified by a self-test counting ancestors); fake-scp and fake-git record argv/env and start fake-ssh (fake-git runs `$SSH_ASKPASS` directly); orig-askpass records argv[1] and `SSH_ASKPASS_PROMPT`, prints `orig-answer\n`, configurable exit status
  - [ ] pty harness types input, sends SIGINT/SIGTERM/SIGHUP/EOF, records terminal output and the ECHO flag; self-test proves it detects echo on and off
  - [ ] Canary guard: a helper that every test using `tests/common` calls at teardown, scanning recorded argv/env/stderr and files under the test's `HOME`, `TMPDIR`, `XDG_RUNTIME_DIR` (excluding the fake state file) for `canary-7f3a9c`, with a self-test proving it fails on a planted canary (supports SC-66, NFR-03)
  - [ ] Error/boundary: the process runner kills the whole process group on the 30 s timeout and reports the test as failed, never hangs
- Verification: `cargo test --features test-backend --test fixtures_selftest` (Linux-only options are `#[cfg(target_os = "linux")]`; on macOS they are reported as not run)
- Gate: host (Linux-only options: CONDITIONAL on EG-3)    Risk/notes: Resist implementing product behaviour here. If a fixture needs product code (e.g. start time), use the independent code path in `testbins` (a second implementation of DN-01), not `src/procinfo`.

#### T-03 — Process identity primitives: start time, executable path, parent PID, boot ID, self-path resolution          [x] done (CONDITIONAL: Linux runtime on CI)
- Type: enabling (it supplies BR-15/16/17/18 to the wrapper and to binding; verified by unit tests on both platforms)
- Requirements: BR-15, BR-16, BR-17, BR-18; supports FR-14, FR-67, FR-20 (DN-01 to DN-03)
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G1
- Depends on: T-01
- Files owned (may modify): `src/procinfo/**` (`mod.rs`, `macos.rs`, `linux.rs`), `src/selfpath.rs`, unit tests inside those files, `tests/procinfo.rs`    Must not touch: `src/askpass.rs`, `src/wrapper.rs`, `Cargo.toml` (libc is already declared by T-01)
- Context: BR-04 and BR-13 rest on these values being identical before and after exec and on the unreadable-information rules. Spec BR-15 to BR-18, DN-01 to DN-03, C-13.
- Acceptance criteria (verifiable):
  - [ ] Given a process, when its start time is read before and after `exec` of another program (test re-executes a helper), then the textual forms are byte-identical; macOS form `<sec>.<usec as 6 digits>`, Linux form decimal field 22 (BR-15, DN-01)
  - [ ] Linux `/proc/<pid>/stat` parsing counts fields after the last `)`; table-driven tests with command names containing spaces and parentheses (e.g. `a) b (c`) return the right start time and parent PID (DN-01, DN-02)
  - [ ] Executable path and file name of a running process are returned; a Linux path ending in ` (deleted)` has exactly one such marker removed (unit test on the parsing function) (BR-16)
  - [ ] An unreadable query (process gone, permission denied, Linux non-dumpable process, unparsable value) returns `Unreadable`, never a guessed value (BR-16)
  - [ ] Boot ID returns `/proc/sys/kernel/random/boot_id` without trailing LF on Linux and `kern.boottime` in `<sec>.<usec 6 digits>` on macOS; stable within a run (BR-18, DN-03)
  - [ ] `resolves_to_self(value)`: true for the executable path, a symlink to it, and the bare name found through `PATH`; false for a different program, an unresolvable value, an empty value (BR-17, E-32)
- Verification: `cargo test --features test-backend procinfo selfpath` on macOS; same on Linux (container or CI)
- Gate: host (macOS); Linux half CONDITIONAL on EG-3    Risk/notes: R1. No `ptrace`-like probing; no shelling out to `ps`.

#### T-04 — macOS Keychain backend (spike first, then implementation)          [x] done (CONDITIONAL: native keychain on CI macOS runner; CLI SC-64/SC-86 PENDING-T-11)
- Type: slice (spike-first)
- Requirements: FR-38, FR-39, FR-41, FR-42, BR-01, NFR-06 (macOS implementation), NFR-08 (macOS 14, arm64 and x86_64 build); scenarios SC-64, SC-86
- Agent: rust-engineer    Priority: P1    Size: M    Parallel group: G1
- Depends on: T-01
- Files owned (may modify): `src/backend/macos.rs`, `tests/native_keychain.rs`, `tests/common/keychain_guard.rs` (guard only, new file), `docs/decisions/macos-backend.md`, `Cargo.toml` (only lines under `[target.'cfg(target_os = "macos")'.dependencies]`)    Must not touch: `src/backend/mod.rs` trait (change requests go to the orchestrator), `src/backend/linux.rs`, `.github/**`
- Context: Spec FR-39, FR-41, SC-64, SC-86, E-10, E-11. Spike S1 (time-box 2 h): pick the crate or FFI route that (a) builds on MSRV 1.85, (b) stores generic password items with service `ssh-pass`, account = entry and label `ssh-pass: <entry>`, (c) lists only service `ssh-pass`, (d) distinguishes locked keychain (`errSecInteractionNotAllowed`), denied/cancelled (`errSecAuthFailed`, `errSecUserCanceled`) from other errors, (e) can target a non-login default keychain in tests. The output is a decision record, then implement.
- Acceptance criteria (verifiable):
  - [ ] Given a temporary default keychain (created by `security create-keychain`, unlocked) and a foreign item (service `other`, account `it-test-1`), when `printf 'pw\n' | ssh-pass set it-test-1`, `ssh-pass ls`, `ssh-pass rm it-test-1` run, then `security find-generic-password -s ssh-pass -a it-test-1` finds the item with label `ssh-pass: it-test-1` after set, `ls` lists `it-test-1` exactly once, `rm` exits 0, the ssh-pass item is gone, the foreign item still exists (SC-64; depends on T-11 for the management commands, see note)
  - [ ] Given the keychain locked with `security lock-keychain` and no GUI session, when `ssh-pass ls` runs, then exit status 4 and stderr starts with `ssh-pass: ` (SC-86, FR-41, E-10)
  - [ ] Backend-level tests (usable before T-11): create, read, replace, delete, list, exists against the temporary keychain through the backend trait; `read` of a missing entry is `NotFound`; `write(create_only)` on an existing entry is `Exists`; foreign items are never listed, read or deleted (FR-42, BR-01)
  - [ ] An unrelated keychain error maps to `Unavailable` (exit 5 path, E-11)
  - [ ] Guard: the test harness refuses to run without `SSH_PASS_NATIVE_TESTS=1`, never touches the login keychain, and restores the previous default keychain and the keychain search list even after a failed test (test of the guard with a fake `security` command)
  - [ ] The spike decision record names the chosen crate/FFI, its MSRV and the rejected alternatives
- Verification: `SSH_PASS_NATIVE_TESTS=1 cargo test --features test-backend --test native_keychain -- --ignored` (macOS). The SC-64 and SC-86 end-to-end assertions run once T-11 has landed; until then the backend-level tests carry the verification (qa-verifier marks the SC-64/SC-86 CLI assertions PENDING-T-11, then re-verifies them after T-11).
- Gate: simulator (native macOS keychain, environment gate EG-2): local on the dev box through the guard, else CONDITIONAL on the CI macOS runner    Risk/notes: R2, R5. NFR-01/NFR-02 performance measurement is in T-12.

#### T-05 — Linux Secret Service backend (spike first, then implementation)          [x] done (CONDITIONAL: native Secret Service on Linux CI; CLI SC-65/SC-87 PENDING-T-11)
- Type: slice (spike-first)
- Requirements: FR-38, FR-40, FR-42, FR-65, BR-01, NFR-06 (Linux implementation), NFR-08 (Linux x86_64/aarch64, glibc 2.31), NFR-10; scenarios SC-65, SC-87
- Agent: rust-engineer    Priority: P1    Size: M    Parallel group: G1
- Depends on: T-01
- Files owned (may modify): `src/backend/linux.rs`, `tests/native_secret_service.rs`, `tests/common/secret_service_session.rs` (new), `docs/decisions/linux-backend.md`, `Cargo.toml` (only lines under `[target.'cfg(target_os = "linux")'.dependencies]`)    Must not touch: `src/backend/mod.rs`, `src/backend/macos.rs`, `.github/**`
- Context: Spec FR-40, FR-65, SC-65, SC-87, A-17, E-10, E-11. Spike S2 (time-box 2 h, in a Linux container or CI): choose a blocking Secret Service client (or minimal D-Bus code) that builds on MSRV 1.85 and glibc 2.31, opens no IP socket (NFR-10), sets attributes `service=ssh-pass`, `account=<entry>` and label, reports the default collection as locked, calls `Unlock`, waits for the prompt result and distinguishes dismissed prompt (exit 4) from no service / no bus / `NoReply` / `Timeout` (exit 5). Output: decision record.
- Acceptance criteria (verifiable):
  - [ ] Given a CI session under `dbus-run-session` with `gnome-keyring-daemon --unlock --components=secrets` and a foreign item (service `other`, account `it-test-1`), when `printf 'pw\n' | ssh-pass set it-test-1`, `ssh-pass ls`, `ssh-pass rm it-test-1` run, then after set the default collection holds an item with service `ssh-pass` and label `ssh-pass: it-test-1`, `ls` lists it exactly once, the item is gone after `rm`, the foreign item still exists (SC-65; CLI assertions PENDING-T-11 as in T-04, backend-level tests first)
  - [ ] Given the default collection locked through the Secret Service `Lock` method and no prompter, when `ssh-pass ls` runs, then exit status 4; if the provider waits for a prompter (A-17), the test dismisses the prompt through the prompt's `Dismiss` method and still expects exit 4 (SC-87, FR-65, E-10)
  - [ ] No session bus, no `org.freedesktop.secrets` owner, `NoReply` and `Timeout` errors map to `Unavailable` (exit 5) (E-11; unit tests with a mocked transport plus one run with `DBUS_SESSION_BUS_ADDRESS` unset)
  - [ ] Backend-level create/read/replace/delete/list/exists tests through the trait; foreign items (other `service` attribute) are invisible (FR-42, BR-01)
  - [ ] The built dependency tree contains no crate that opens IP sockets for this backend (`cargo tree -e normal` reviewed; the decision record lists it) (NFR-10)
- Verification: in a Linux container or CI: `dbus-run-session -- bash -c 'printf "" | gnome-keyring-daemon --unlock --components=secrets && cargo test --features test-backend --test native_secret_service -- --ignored'`
- Gate: simulator (real Secret Service provider in a session): environment gates EG-1/EG-3, CONDITIONAL until a Linux run exists    Risk/notes: R2, R4. Code must still compile on macOS (cfg-gated file; `cargo check` on macOS passes).

#### T-06 — CI workflows and E2E sshd container (spike first for OpenSSH 8.4p1)          [x] done (CONDITIONAL: container + all CI jobs unrun; Docker down)
- Type: enabling
- Requirements: NFR-04, NFR-05 (CI check), NFR-07 (CI wiring), NFR-08, NFR-09, NFR-10 (CI check), NFR-11, NFR-13, NFR-14; supports NFR-12
- Agent: ci-pipeline-engineer    Priority: P1    Size: M    Parallel group: G1
- Depends on: T-01
- Files owned (may modify): `.github/workflows/ci.yml`, `.github/workflows/native.yml`, `.github/workflows/e2e.yml`, `.github/workflows/nightly.yml`, `e2e/**` (Dockerfile, sshd configs for the three servers, user setup, `known_hosts` generation, `run.sh`, `build-openssh-8.4.sh`), `docs/decisions/openssh-84-build.md`    Must not touch: `src/**`, `tests/**`, `Cargo.toml`
- Context: Spec NFR-04, NFR-11, NFR-13, NFR-14 and the E2E environment (three sshd on 2201/2202/2203, `LogLevel VERBOSE`, users `admin`, `jumpuser`, `longuser` with the fixed passwords). Spike S3 (time-box 2 h): get an OpenSSH 8.4p1 client built from source on the CI Linux image; decide the OpenSSL strategy (R3). The jobs run the test-target contract of A5; jobs whose test targets do not exist yet must skip cleanly (documented `if: hashFiles(...)`) so CI is green from the start and turns on as tasks land.
- Acceptance criteria (verifiable):
  - [ ] `ci.yml` on pull request: fmt, clippy `-D warnings`, `cargo test --features test-backend` on macOS (arm64) and Linux x86_64 and Linux aarch64 with network disabled for the test step (NFR-04, NFR-08), a build job on a glibc 2.31 container (NFR-08), an MSRV job with Rust 1.85 (NFR-09), a release job that builds default features and runs the NFR-05 check (no fake backend symbols; `SSH_PASS_TEST_BACKEND` ignored) and the NFR-10 check (`cargo tree` shows no networking crates beyond the permitted D-Bus Unix-socket path)
  - [ ] `native.yml` on pull request: macOS runner with a temporary default keychain runs `native_keychain` (SC-64, SC-86); Linux runner under `dbus-run-session` + `gnome-keyring-daemon --unlock --components=secrets` runs `native_secret_service` (SC-65, SC-87) (NFR-13)
  - [ ] `e2e.yml` on pull request: builds the container, runs `e2e/run.sh up`, runs the E2E target against the distribution's OpenSSH client, uploads sshd logs on failure (NFR-11); `nightly.yml` (schedule + `workflow_dispatch`) builds OpenSSH 8.4p1 per the spike decision, runs SC-78 to SC-85 with it and SC-85 with the distribution client (NFR-14)
  - [ ] `actionlint` (or `yamllint` if actionlint is unavailable) passes on all workflows; every job has a timeout and least-privilege `permissions`
  - [ ] Container contract of A5 holds: given `e2e/run.sh up`, when probing with `ssh -p 2201/2202/2203`, then the three servers answer, `sshd-pw` has `UsePAM no` with password authentication only, `sshd-ki` has `UsePAM yes` with keyboard-interactive and password, `sshd-jump` allows TCP forwarding; users and passwords match the spec fixture (`longuser` password is 1023 × `a`); logs appear under `$E2E_LOG_DIR` (CONDITIONAL on EG-1)
  - [ ] The spike decision record states how 8.4p1 was built, with versions, and the build script runs on the CI image
- Verification: `actionlint .github/workflows/*.yml`; with Docker running: `e2e/run.sh up && ssh -o BatchMode=yes -p 2201 admin@127.0.0.1 true; e2e/run.sh down` (expects an authentication failure message from the server, proving it is up); CI result for the rest
- Gate: simulator (CI/Docker): environment gates EG-1, EG-4; CONDITIONAL until a CI run or local Docker run exists    Risk/notes: R3. Never print secrets in workflow logs; the fixed E2E passwords are test fixtures from the spec, not real secrets.

#### T-07 — Prompt routing: classification, delegation (original askpass, terminal, notification), signal/echo guard          [x] done (CONDITIONAL: Linux runtime on CI)
- Type: slice
- Requirements: FR-19, FR-25, FR-26, FR-27, FR-28, FR-29, FR-51, FR-53, FR-68, FR-30 (delegation creates no record), FR-48 (helper), FR-70, FR-71, FR-72 (helpers), BR-03, BR-06, BR-12, BR-17 (use), BR-19 (terminal delegation, notification), NFR-07 (fixtures); E-21, E-22, E-23, E-32; scenarios SC-01, SC-27, SC-37, SC-38, SC-39, SC-40, SC-41, SC-42, SC-43, SC-44, SC-45
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G2
- Depends on: T-02 (and T-03 for BR-17 in SC-45; T-03 is in G1 so it is finished before G2 starts)
- Files owned (may modify): `src/classify.rs`, `src/delegate.rs`, `src/tty.rs`, `src/process_guard.rs`, `src/askpass.rs` (routing only: classify, then delegate non-password prompts; password prompts still go to the T-01 release path), `tests/prompt_routing.rs`, `tests/classify.rs`, `tests/fixtures/prompts/spec-examples.txt`    Must not touch: `src/wrapper.rs`, `src/mgmt.rs`, `src/binding.rs`, `src/records.rs`, `src/abort.rs`
- Context: The askpass side of FEATURES items 4-5: everything that is not a password prompt, and every prompt from a non-bound process, goes to the operator. `tty.rs` provides read-line with echo off or on and echo restoration, and `process_guard.rs` provides the core-limit helper and the signal guard (zero buffers, restore echo, stderr line, exit 128+n); T-09 and T-11 consume both without modifying them. Internal order: (1) classifier + fixtures, (2) original-askpass delegation, (3) tty fallback and notification, (4) signal guard.
- Acceptance criteria (verifiable):
  - [ ] Classification is table-driven over every password example and every other-prompt example in BR-03, `Password:` with hint `confirm` = other, `PASSWORD:  \r\n` with hint unset = password, and the committed fixture file (class stated per line); one `(<X>) ` prefix removed only when X contains `@` and no `)`; `Password for 'https://alice@github.com': ` = other (SC-27, FR-19, BR-03)
  - [ ] Given `SSH_PASS_ORIG_ASKPASS` pointing to orig-askpass and an other prompt, when askpass runs with `Enter passphrase for key '/k': `, then orig-askpass records argv[1] equal to the prompt, ssh-pass stdout = `orig-answer\n`, exit 0, fake backend read count 0 (SC-01, FR-25, FR-26)
  - [ ] orig-askpass exits 1 with no output: ssh-pass stdout empty, exit 1, stderr empty (SC-37, FR-51); `SSH_ASKPASS_PROMPT=confirm` reaches orig-askpass and no backend read happens (SC-38)
  - [ ] pty, no original askpass, prompt `Enter passphrase for key '/k': ` and typed `pp\n`: terminal shows the prompt, output does not contain `pp`, stdout = `pp\n`, exit 0 (SC-39, FR-27, FR-28, FR-53); host-key prompt `Are you sure you want to continue connecting (yes/no/[fingerprint])? ` read with echo on, stdout `yes\n` (SC-40, FR-68, BR-06); `SSH_ASKPASS_PROMPT=none`: prompt plus line break on the terminal, stdout empty, exit 0 with no input (SC-41, FR-29)
  - [ ] No controlling terminal: stdout empty, exit 1, stderr starts `ssh-pass: `, fake-ssh records an empty answer (SC-42, E-22); Ctrl-D and Ctrl-C at the terminal prompt: stdout empty, exit 1, stderr starts `ssh-pass: `, pty ECHO flag equals its value before the run (SC-43, E-23)
  - [ ] `SSH_PASS_ORIG_ASKPASS=/nonexistent/askpass`: stdout empty, exit 1, stderr starts `ssh-pass: `, terminal shows no prompt (SC-44, E-21); `SSH_PASS_ORIG_ASKPASS` = bare `ssh-pass` found through `PATH`: treated as not usable, terminal fallback, stdout `pp\n` (SC-45, E-32, BR-17)
  - [ ] Signal guard unit tests: SIGINT/SIGTERM/SIGHUP while a registered secret buffer is live zero it, restore a changed echo state, write a `ssh-pass: ` stderr line and exit 130/143/129 without writing stdout (FR-70, FR-71, FR-72); core limit helper sets soft limit 0 (FR-48, unit test)
  - [ ] Delegation never creates, modifies or deletes a release record (FR-30; test with the record directory empty before and after)
- Verification: `cargo test --features test-backend --test classify --test prompt_routing`
- Gate: host    Risk/notes: Hint `none`/`confirm` precedence: BR-03 a makes any non-empty hint "other", so FR-29 only applies when no original askpass exists. The classifier must be pure and have no I/O.

#### T-08 — Wrapper mode: pre-flight, argument and environment contract          [x] done (CONDITIONAL: Linux runtime on CI)
- Type: slice
- Requirements: FR-02, FR-06, FR-07, FR-08, FR-09, FR-10, FR-11, FR-12, FR-13, FR-14, FR-15, FR-16, FR-17, FR-18, FR-56, FR-57, FR-67, BR-02, BR-08, BR-09, BR-11, BR-14, BR-17 (use); E-01 to E-13, E-02, E-03, E-04; scenarios SC-04, SC-07 (wrapper rows), SC-09 to SC-26, SC-88
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G2
- Depends on: T-02, T-03
- Files owned (may modify): `src/wrapper.rs`, `src/preflight.rs`, `src/cli.rs` (usage errors, argument shapes only), `src/error.rs` (exit-code table additions), `tests/wrapper_*.rs` (`wrapper_args.rs`, `wrapper_env.rs`, `wrapper_preflight.rs`)    Must not touch: `src/askpass.rs`, `src/mgmt.rs`, `src/backend/**`
- Context: BR-14 order: (1) validation, (2) `ssh -V` with 5 s timeout, (3) backend existence check (unlock handled by backend), (4) exec. Resolve `ssh` through `PATH` once and exec that same file (SC-09 requires the exec'd path to equal the one that answered `-V`).
- Acceptance criteria (verifiable):
  - [ ] Usage: `foo`, `--pass`, no arguments, `get router` give exit 2 and stderr starts `ssh-pass: `; fake-ssh records no invocation (not even `-V`) and the fake backend operation count is 0 (SC-04, E-01)
  - [ ] Invalid entry names (`bad name`, `-x`, `op://vault/x`, 129 × `a`, tab, empty) for wrapper mode give exit 2 before the version check and backend access; 128 × `a` is accepted by BR-02 (SC-07 wrapper rows; management rows are verified in T-11; E-02, FR-06, BR-02, BR-14)
  - [ ] `--pass router -p 2222 admin@10.0.0.1 uptime` gives fake-ssh argv[1..] = `-o NumberOfPasswordPrompts=1 -p 2222 admin@10.0.0.1 uptime`, its PID equals its `SSH_PASS_WRAPPER_PID`, and its executable path equals the path that answered `-V` (SC-09); `-o NumberOfPasswordPrompts=3 h` keeps the injected option first (SC-10); generic mode argv exactly as given, PID equals `SSH_PASS_WRAPPER_PID` (SC-11, FR-57)
  - [ ] Invoked through relative symlink `./bin/sp`: `SSH_ASKPASS` = canonical absolute path (SC-12); with `SSH_ASKPASS_REQUIRE=never` in the environment fake-ssh sees `force`, `SSH_PASS_ENTRY=router`, `SSH_PASS_WRAPPER_PID` = its own PID, `SSH_PASS_WRAPPER_START` = its own start time in BR-15 form (SC-13)
  - [ ] Original askpass: inherited `/usr/local/bin/my-askpass` becomes `SSH_PASS_ORIG_ASKPASS` (SC-14); unset or empty `SSH_ASKPASS` removes a stale `SSH_PASS_ORIG_ASKPASS` (SC-15); `SSH_ASKPASS` being a symlink to ssh-pass keeps the inherited `SSH_PASS_ORIG_ASKPASS` (SC-16); all other variables unchanged and the variable-name set differs only by the FR-11 to FR-16 and FR-67 names (SC-17)
  - [ ] `--pass router` without destination: exit 2, no non-`-V` fake-ssh invocation (SC-18, E-03); `--pass router --`: exit 2 (SC-19, E-04)
  - [ ] Version check table (SC-20, BR-08): `ssh` not on PATH exit 6 and stderr contains `ssh`; `OpenSSH_8.3p1` exit 6 with `8.3` and `8.4`; `8.4p1`, `10.0p2`, `9.9p2, LibreSSL` start the target; `dropbear v2022.83` exit 6 and stderr quotes `dropbear`; `-V` sleeping 30 s: exit 6 within 6 s, child no longer running, stderr contains `timed out`; for exit 6 the backend operation count is 0 and no target started (also unit tests for the parser with `OpenSSH_10.0p2` > `8.4`, numeric compare)
  - [ ] Missing entry: exit 3, stderr contains `nosuch`, no target (SC-21, E-09); pre-flight never reads the secret: exists count 1, read count 0 (SC-22, FR-08); backend locked/unlock succeeds starts fake-ssh with unlock count 1, unlock cancelled exit 4 and no target, unavailable exit 5 naming the backend (SC-23, E-10, E-11)
  - [ ] Target not found exit 127 with stderr containing `ssh-pass: no-such-cmd: not found` (SC-24, E-12); `tool` with mode 0644 exit 126 with stderr starting `ssh-pass: ` and containing `tool` (SC-25, E-13)
  - [ ] fake-ssh asks one password prompt then exits 255: observed exit 255 and askpass ran exactly once (SC-26, E-33 plain wrapper, C-10); with entries `router` and `other`, only `router` is read and fake-ssh's environment has exactly one entry name (SC-88, BR-11)
- Verification: `cargo test --features test-backend --test wrapper_args --test wrapper_env --test wrapper_preflight`
- Gate: host    Risk/notes: `exec` must not fork; the 5 s timeout kills the `-V` child and reaps it. No secret exists in this path (FR-44 holds by construction).

#### T-09 — Askpass release for the bound ssh process: binding, release records, single-write delivery          [x] done (CONDITIONAL: Linux runtime, strace single-write on CI)
- Type: slice
- Requirements: FR-20, FR-21, FR-22, FR-30, FR-48 (askpass use), FR-66, FR-70 to FR-72 (askpass wiring), BR-04, BR-05, BR-10, BR-11, BR-19 (release), NFR-02 (design), DN-04, DN-06; E-20, E-24, E-34; scenarios SC-28 (full), SC-29, SC-30, SC-33, SC-34, SC-36, SC-46, SC-47, SC-48, SC-49, SC-68, SC-69, SC-74, SC-75, SC-76, SC-90
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G3
- Depends on: T-03, T-07, T-08
- Files owned (may modify): `src/askpass.rs`, `src/binding.rs`, `src/records.rs`, `tests/release_*.rs` (`release_basic.rs`, `release_binding.rs`, `release_records.rs`, `release_delivery.rs`), `tests/strace_write.rs` (Linux)    Must not touch: `src/abort.rs`, `src/mgmt.rs`, `src/wrapper.rs`, `src/tty.rs`, `src/process_guard.rs`
- Context: A password prompt from the bound ssh process gets exactly one release; everything else is delegated through T-07. Order inside `askpass.rs`: classify -> bind (BR-04, records R's PID/start time/boot ID and, on Linux, opens the pidfd for T-10) -> create the record (O_EXCL, dir checks of BR-10 b) -> read -> single `write` of secret + LF. The record-failure and second-prompt branches call `abort` and are wired by T-10; until then T-09 uses a clearly marked stub `abort::abort_connection(...)` that exits 1 with a stderr line.
- Acceptance criteria (verifiable):
  - [ ] Plain wrapper, prompt `admin@10.0.0.1's password: ` and `(admin@10.0.0.1) Password: `: stdout `canary-7f3a9c\n`, exit 0 (SC-28, SC-29, FR-21, C-08)
  - [ ] While the fake backend read is blocked, exactly one release record for fake-ssh's identity (boot ID, PID, start time) exists in the DN-04 record directory, mode 0600, at most 256 bytes, and it does not contain the canary (SC-30, FR-22, BR-10 c)
  - [ ] fake-ssh closes the read end of the askpass pipe before reading: askpass exits 1 (not by signal), stderr starts `ssh-pass: `, secret buffer zeroed (SC-33, E-20, C-11)
  - [ ] Two fake-ssh processes started one after another by fake-scp (generic mode) each get `canary-7f3a9c\n` (SC-34, BR-05, A-05); two exited processes' records are removed by the next askpass run (SC-36, E-34, BR-10 d); pre-existing records with a different start time or a different boot ID do not block a release and are replaced or removed (SC-76, BR-15, BR-18)
  - [ ] Non-bound requesters are delegated to orig-askpass (`orig-answer\n`, backend read count 0): fake-git directly (both prompts), nested fake-ssh child direct and through `/bin/sh -c`, copy named `ssh2`, copy `notssh` with argv[0] `ssh`, chain of 64 processes (65 steps), `SSH_PASS_WRAPPER_PID` unset, `abc`, `SSH_PASS_WRAPPER_START` replaced, Linux non-dumpable fake-ssh (SC-46, BR-04 a to f, E-24, BR-16)
  - [ ] Chain of 63 processes (64 steps) still binds: `canary-7f3a9c\n` (SC-74, BR-04 c); Linux deleted executable still binds (SC-75, BR-16); nested child delegated and then the outer ssh still receives the secret (SC-47); nested wrapper with per-hop entry: inner `canary-jump-21\n`, outer `canary-7f3a9c\n` (SC-48, FR-17)
  - [ ] A delegated host-key prompt creates no record and a following password prompt from the same fake-ssh is released (SC-49, FR-30)
  - [ ] Symbolic link in a parent component of the record directory (e.g. `/var` -> `/private/var` form) is accepted (SC-90, BR-10 b)
  - [ ] 1023-byte secret with fake-ssh closing the pipe right after the 1023rd byte: answer is exactly 1023 `a`, exit 0, identical in 100 consecutive runs (SC-69, FR-66, BR-07); on Linux under `strace` exactly one `write(1, ..., 1024)` for that secret (DN-06 design-level test; CONDITIONAL on EG-3)
  - [ ] Linux: while askpass is blocked in the backend read, `/proc/<pid>/limits` shows `Max core file size` soft limit 0 (SC-68, FR-48; macOS: inspection of the `setrlimit` call)
  - [ ] FR-70 to FR-72 in askpass mode: the signal guard of T-07 is installed before the backend read and the secret lives only in the `Secret` type (unit test of the wiring; inspection note, A7)
- Verification: `cargo test --features test-backend --test release_basic --test release_binding --test release_records --test release_delivery`; Linux: `cargo test --features test-backend --test strace_write -- --ignored`
- Gate: host (macOS); Linux scenarios CONDITIONAL on EG-3    Risk/notes: R1. The deterministic order "record before read" is itself tested by SC-30.

#### T-10 — Abort action: one-attempt guarantee (second prompt, backend/record failure, SIGTERM then SIGKILL)          [x] done (CONDITIONAL: Linux pidfd + strace on CI)
- Type: slice
- Requirements: FR-23, FR-24, FR-58, BR-13, BR-10 (b failures), BR-09 (exit 1 rows), E-14 to E-19, E-31, E-35, E-36, E-37, A-04, A-15, A-16, DN-05; scenarios SC-31, SC-32, SC-35, SC-71, SC-72, SC-73
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: -
- Depends on: T-09
- Files owned (may modify): `src/abort.rs`, `src/askpass.rs` (replace the T-09 stub calls: second prompt, backend failures, record failures), `src/records.rs` (error classification for E-19 only), `tests/abort_*.rs` (`abort_basic.rs`, `abort_failures.rs`, `abort_timing.rs`, unit tests in `src/abort/tests.rs`), `tests/strace_pidfd.rs` (Linux)    Must not touch: `src/mgmt.rs`, `src/wrapper.rs`, `src/binding.rs`
- Context: BR-13 steps a to g in this order: stderr line, close stdout, identity check (parent PID equals R and start time equals the recorded value), SIGTERM, poll every 50 ms up to 2000 ms, SIGKILL if still matching, exit 1. On Linux use the pidfd opened in T-09 for identity and signalling (DN-05); on macOS the identity check precedes the signal and A-16 documents the window. Signal sender and identity source are injected traits (A8).
- Acceptance criteria (verifiable):
  - [ ] Prompts `(admin@h) Password: ` then `admin@h's password: ` from one fake-ssh: first run `canary-7f3a9c\n` exit 0; second writes a stderr line starting `ssh-pass: ` containing `router` and `aborting connection`, fake-ssh is observed terminated by SIGTERM, records no answer for the second prompt, fake backend read count 1 (SC-31, FR-23, E-14)
  - [ ] Failure at prompt time (SC-32, FR-24, FR-58, E-15 to E-19): entry deleted -> stderr contains `entry not found`; locked with unlock cancelled -> `backend locked or access denied`; unavailable -> `backend unavailable`; `SSH_PASS_ENTRY=bad name` -> `invalid entry name`; record directory mode 0500, mode 0777, or a symbolic link to a 0700 directory -> `cannot record attempt`; in every case fake-ssh is terminated by SIGTERM and records no answer, and for the last four rows the fake backend read count is 0
  - [ ] Two askpass runs for one fake-ssh (SIGTERM ignored) started at the same time: exactly one recorded answer equals `canary-7f3a9c`, the other run aborts per BR-13 (SC-35, E-31, BR-05)
  - [ ] fake-ssh catches SIGTERM, records its arrival and ignores it, asks twice: fake-ssh records the SIGTERM arrival, then is terminated by SIGKILL no earlier than 1.9 s after that arrival, no answer for the second prompt (SC-71, E-35); total abort time bounded by about 2.2 s
  - [ ] fake-ssh in orphan mode exits at once after starting the second askpass: stderr contains `ssh process <PID> already gone; no signal sent`, exit 1, no signal sent (SC-72, E-36)
  - [ ] Unit test with a signal sender returning EPERM: stderr contains `could not stop ssh process`, exit status 1, the sequence continues to step g (SC-73, E-37); the abort never reads the backend for FR-23 and FR-58 cases; stdout is closed without any write (BR-13 b, unit test)
  - [ ] Linux design-level test under `strace`: `pidfd_open` and `pidfd_send_signal` occur, `kill` does not (DN-05; CONDITIONAL on EG-3)
- Verification: `cargo test --features test-backend --test abort_basic --test abort_failures --test abort_timing` plus `cargo test --features test-backend --bin ssh-pass abort::`; Linux: `cargo test --features test-backend --test strace_pidfd -- --ignored`
- Gate: host (macOS); Linux items CONDITIONAL on EG-3    Risk/notes: R1. Timing assertions use a lower bound (>= 1.9 s) and a generous upper bound to avoid CI flakiness; no sleeps beyond the 2 s protocol.

#### T-11 — Entry management: add, set, rm, ls with terminal and pipe input          [x] done (CONDITIONAL: native CLI SC-64/65/86/87 + Linux runtime on CI)
- Type: slice
- Requirements: FR-01 (reserved word, end to end), FR-03, FR-06 (management), FR-31 to FR-38, FR-42, FR-47 (both answers), FR-48 (add/set), FR-63, FR-64, FR-70 to FR-72 (add/set), BR-01, BR-02, BR-07, BR-09, BR-19 (add/set/rm/ls); E-02 (management), E-10, E-11, E-25 to E-30, E-38; scenarios SC-02, SC-07 (management rows), SC-08, SC-50 to SC-63, SC-89
- Agent: rust-engineer    Priority: P1    Size: M    Parallel group: G3
- Depends on: T-02, T-07
- Files owned (may modify): `src/mgmt.rs`, `src/cli.rs` (management argument shapes only; coordinate with T-08's usage-error code by touching only the management branch), `tests/mgmt_*.rs` (`mgmt_basic.rs`, `mgmt_input.rs`, `mgmt_signals.rs`, `mgmt_backend_state.rs`)    Must not touch: `src/askpass.rs`, `src/wrapper.rs`, `src/tty.rs`, `src/process_guard.rs`, `src/backend/**`
- Context: Management commands reuse `tty.rs` (echo-off reading, echo restore) and `process_guard.rs` (signal guard, core limit) from T-07. No command prints a secret (A-07).
- Acceptance criteria (verifiable):
  - [ ] `printf 'pw1\r\n' | ssh-pass add sw1`: exit 0, stored secret is `pw1` (3 bytes) (SC-50, FR-31, FR-36, FR-64); `add router` for an existing entry: exit 7, stderr starts `ssh-pass: `, secret unchanged (SC-51, E-25); `set sw1` creates or replaces (SC-52, FR-32); `rm router` exits 0 and removes it (SC-53, FR-33); `rm nosuch` exits 3 (SC-54, E-26)
  - [ ] `ls` with entries `b`, `A`, `a.1` prints `A\na.1\nb\n`, exit 0 (SC-55, FR-34); empty namespace: empty stdout, exit 0 (SC-56); with `SSH_PASS_ENTRY=router` set, `ssh-pass ls` still lists (SC-02, FR-01, BR-12)
  - [ ] pty `set sw1` with `pw\n` twice: terminal shows `Secret for sw1: ` then `Repeat secret: `, output does not contain `pw` after the prompts, exit 0, stored `pw` (SC-57, FR-35, FR-63)
  - [ ] Invalid input leaves the store unchanged, write count 0, stderr starts `ssh-pass: `: pty mismatching answers, empty line, empty stdin, 1024 × `a`, `a\x00b`, `a\rb` give exit 8; pty Ctrl-C at the first prompt gives exit 130 with ECHO restored (SC-58, E-27, E-28, E-29, BR-07); 1023 × `a` stores 1023 bytes, exit 0 (SC-59)
  - [ ] `set sw1 hunter2` exits 2, stderr does not contain `hunter2`, write count 0 (SC-60, FR-37, E-30); surplus argument cases for `add`, `rm`, `ls` behave the same
  - [ ] Item label for `sw1` is `ssh-pass: sw1` in the fake backend (SC-61, FR-38); a foreign item (service `other`, account `router2`) is not listed, `rm router2` exits 3, foreign item remains (SC-62, FR-42, BR-01)
  - [ ] Backend state for `ls`: locked + unlock cancelled exit 4, unavailable exit 5, locked + unlock succeeds exit 0 (SC-63, E-10, E-11)
  - [ ] Management name rows of SC-07: `set ''`, `add <129 × a>`, `rm 'tab\there'` exit 2 with backend operation count 0 (E-02, FR-06); `set <128 × a>` with stdin `pw\n` succeeds (SC-08)
  - [ ] Signals: pty `set sw1`, `pw\n` at the first prompt, then SIGTERM/SIGHUP/SIGINT at `Repeat secret: ` gives exit 143/129/130, stderr starts `ssh-pass: `, ECHO restored, write count 0 (SC-89, FR-70, FR-71, FR-72, E-38); both answer buffers are `Secret` values, zeroed on every path (unit test, FR-47); core limit set before reading (FR-48, unit test)
  - [ ] After landing, the CLI assertions of SC-64/SC-65/SC-86/SC-87 deferred in T-04/T-05 can be run: noted in the task status log
- Verification: `cargo test --features test-backend --test mgmt_basic --test mgmt_input --test mgmt_signals --test mgmt_backend_state`
- Gate: host    Risk/notes: Reading input must never leave a secret in a non-zeroed `String`/`Vec`; use the `Secret` type from the first byte (FR-47).

#### T-12 — End-to-end with real OpenSSH, prompt-fixture recording, canary sweep, benchmark and NFR checks          [x] done (CONDITIONAL: E2E runtime, nightly 8.4p1, bench p95 on native keychain)
- Type: slice
- Requirements: FR-20 (E2E), FR-21, FR-23, FR-66, FR-56, BR-03, BR-04 e, BR-07, BR-08, BR-13, FR-43 to FR-46, NFR-03, NFR-01, NFR-02, NFR-05, NFR-07, NFR-10 (inspection), NFR-11, NFR-12, NFR-14; C-07, C-08, C-14, C-15 (run-time re-check); scenarios SC-66, SC-78 to SC-85
- Agent: rust-engineer    Priority: P1    Size: M    Parallel group: -
- Depends on: T-06, T-10, T-11 (T-04 for the NFR-01/NFR-02 benchmark and the NFR-05 native check on macOS)
- Files owned (may modify): `tests/e2e.rs`, `tests/e2e_common/**`, `tests/canary_sweep.rs`, `tests/fixtures/prompts/openssh-*.txt` (committed recorded fixtures), `scripts/bench.sh`, `scripts/e2e-local.sh` (NFR-12), `docs/security-inspection.md` (FR-43 to FR-46, FR-48 macOS, FR-70 to FR-72 askpass inspection results, NFR-06, NFR-10)    Must not touch: `src/**` (a defect found here is reported to the orchestrator and fixed in the owning task), `.github/**`, `e2e/**`
- Context: Closes the loop with a real client and server and proves the one-attempt guarantee against sshd logs. Uses the container contract of A5. ssh-pass runs with the fake backend (spec E2E environment). `canary_sweep.rs` aggregates the canary guard of T-02 across the whole suite (SC-66).
- Acceptance criteria (verifiable):
  - [ ] SC-78: `--pass router -p 2201 admin@localhost echo ok` prints `ok\n`, exit 0, the sshd-pw log has exactly one `Accepted password for admin`; SC-79: entry holds `wrong-pw`: exit 255, the log has exactly one `Failed password for admin`, fake backend read count 1
  - [ ] SC-80: wrong password against sshd-ki: exactly one `Failed keyboard-interactive/pam for admin` line, zero `Failed password for admin`, ssh terminated by SIGTERM (status 143), stderr contains `aborting connection`; SC-81: generic mode `scp -P 2201 /etc/hostname admin@localhost:/tmp/x` with a wrong password: exactly one `Failed password for admin` and scp exits non-zero
  - [ ] SC-82: `-J jumpuser@localhost:2203 -p 2201 admin@localhost true` with `SSH_ASKPASS` printing `jump-pw-1`: exit 0, sshd-jump log has one `Accepted password for jumpuser` and no failed attempt, sshd-pw log has one `Accepted password for admin`, fake backend read count 1; SC-83: 1023-byte password for `longuser` exit 0
  - [ ] SC-84 with the 8.4p1 client first in `PATH`: `--pass router -p 2202 admin@localhost true` exit 0, read count 1, and the recorded fixture lists the keyboard-interactive password prompt without a `(user@host) ` prefix; SC-85: one fixture file per client version and server (`openssh-<version>-sshd-pw.txt`, `-sshd-ki.txt`) with each prompt, hint and expected BR-03 class; committed fixtures run through the T-07 classifier test (NFR-07, SC-27)
  - [ ] SC-66 / NFR-03: after the full fake-backend suite, the canary occurs in no recorded argv, environment, ssh-pass stderr, and in no file under the tests' `HOME`, `TMPDIR`, `XDG_RUNTIME_DIR` except the fake state file, and on stdout only in askpass runs that are releases (`cargo test --features test-backend --test canary_sweep`)
  - [ ] `scripts/bench.sh` runs 50 consecutive wrapper pre-exec runs and 50 askpass releases on macOS with the native backend and prints p95; targets <= 150 ms (NFR-01, NFR-02 are Should: a miss is reported as a finding, not a failure); `scripts/e2e-local.sh` runs SC-78 to SC-83 with the local OpenSSH against the container (NFR-12, release checklist)
  - [ ] `docs/security-inspection.md` records the inspection of every output and process-spawn path for FR-43 to FR-46 and the dependency-tree review for NFR-10, each with file/line references
  - [ ] Error/boundary: when the E2E environment is not up, the E2E target is `#[ignore]` and reports that reason; it is never reported as passed
- Verification: with Docker: `e2e/run.sh up && SSH_PASS_E2E=1 cargo test --features test-backend --test e2e -- --ignored; e2e/run.sh down`; `cargo test --features test-backend --test canary_sweep`; `scripts/bench.sh` (macOS dev box); nightly job for 8.4p1
- Gate: simulator (real OpenSSH client and server): environment gates EG-1, EG-2 (benchmark), EG-4; CONDITIONAL until the CI e2e/nightly run or a local Docker run exists    Risk/notes: R1, R3. SC-80 is the central one-attempt proof: if it fails, T-10 reopens.

### Traceability
| Requirement | Tasks | Verified by (test/procedure) |
|---|---|---|
| FR-01 | T-01, T-11 | dispatcher unit test; SC-02 |
| FR-02 | T-01, T-08 | SC-03, SC-09 |
| FR-03 | T-01 (dispatch), T-11 | dispatcher test; SC-50 to SC-56 |
| FR-04, FR-05 | T-01 | SC-05, SC-06 |
| FR-06 | T-08, T-11 | SC-07, SC-08 |
| FR-07, FR-08 | T-08 | SC-20, SC-21, SC-22 |
| FR-09, FR-56 | T-01, T-08 | SC-03, SC-09, SC-10 |
| FR-10, FR-57 | T-01, T-08 | SC-11 |
| FR-11, FR-12, FR-13, FR-14 | T-01, T-08 | SC-12, SC-13 |
| FR-67 | T-03, T-08 | SC-13 |
| FR-15, FR-16, FR-17, FR-18 | T-08 | SC-14, SC-15, SC-16, SC-17 |
| FR-19 | T-07 | SC-27 |
| FR-20 | T-09, T-12 | SC-46 to SC-48, SC-74, SC-75; SC-82 |
| FR-21, FR-22 | T-01, T-09 | SC-28, SC-29, SC-30 |
| FR-66 | T-09, T-12 | SC-69; DN-06 strace test; SC-83 |
| FR-23, FR-24, FR-58 | T-10, T-12 | SC-31, SC-32; SC-80, SC-81 |
| FR-25, FR-26, FR-51 | T-07 | SC-01, SC-37, SC-38 |
| FR-27, FR-28, FR-53, FR-68, FR-29 | T-07 | SC-39, SC-40, SC-41, SC-42, SC-43 |
| FR-30 | T-07, T-09 | SC-49 |
| FR-31 to FR-37 | T-11 | SC-50 to SC-60 |
| FR-38 | T-04, T-05, T-11 | SC-61, SC-64, SC-65 |
| FR-39, FR-41 | T-04 | SC-64, SC-86 |
| FR-40, FR-65 | T-05 | SC-65, SC-87 |
| FR-42 | T-04, T-05, T-11 | SC-62, SC-64, SC-65 |
| FR-43, FR-44, FR-45, FR-46 | T-02 (guard), T-12 | SC-66 + `docs/security-inspection.md` |
| FR-47 | T-01, T-11 | SC-67; add/set unit test |
| FR-48 | T-07 (helper), T-09, T-11 | SC-68 (Linux); inspection (macOS) |
| FR-63, FR-64 | T-11 | SC-50, SC-57 |
| FR-70, FR-71, FR-72 | T-07, T-09, T-11 | signal guard unit tests; SC-89; inspection for askpass (A7) |
| BR-01 | T-04, T-05, T-11 | SC-62, SC-64, SC-65 |
| BR-02 | T-08, T-11 | SC-07, SC-08 |
| BR-03, BR-06 | T-07, T-12 | SC-27 with NFR-07 fixtures; SC-40 |
| BR-04, BR-05 | T-09 | SC-46 to SC-48, SC-74, SC-75, SC-34 |
| BR-07 | T-11, T-09 | SC-58, SC-59, SC-69 |
| BR-08 | T-08 | SC-20 |
| BR-09 | all tasks (each verifies its codes and the `ssh-pass: ` prefix rule) | per-scenario exit-code assertions |
| BR-10 | T-09, T-10 | SC-30, SC-32 (record rows), SC-36, SC-76, SC-90 |
| BR-11 | T-08 | SC-88 |
| BR-12 | T-01, T-11 | dispatcher test; SC-02 |
| BR-13 | T-10, T-12 | SC-31, SC-32, SC-71, SC-72, SC-73; SC-80, SC-81 |
| BR-14 | T-08 | SC-04, SC-07, SC-20 |
| BR-15, BR-16, BR-18 | T-03, T-09 | procinfo unit tests; SC-13, SC-46, SC-75, SC-76 |
| BR-17 | T-03, T-07, T-08 | unit tests; SC-16, SC-45 |
| BR-19 | T-01, T-07, T-09, T-11 | SC-02, SC-05, SC-06, SC-28, SC-39, SC-41, SC-50, SC-52, SC-53, SC-55, SC-56, SC-69 |
| NFR-01, NFR-02 | T-12 (T-04 for the backend) | `scripts/bench.sh` p95 report |
| NFR-03 | T-02, T-12 | SC-66 |
| NFR-04 | T-02, T-06 | CI fake-backend job, network disabled |
| NFR-05 | T-01, T-06, T-12 | release-binary test; CI release job |
| NFR-06 | T-01, T-04, T-05 | trait inspection; one native implementation per platform |
| NFR-07 | T-07, T-12 | SC-27 (spec-examples fixture), SC-85 (recorded fixtures) |
| NFR-08, NFR-09 | T-01, T-04, T-05, T-06 | CI build matrix, MSRV job |
| NFR-10 | T-05, T-06, T-12 | dependency-tree review, CI check |
| NFR-11 | T-06, T-12 | PR e2e job: SC-78 to SC-83 |
| NFR-12 | T-12 | `scripts/e2e-local.sh` in the release checklist |
| NFR-13 | T-04, T-05, T-06 | native CI jobs: SC-64, SC-65, SC-86, SC-87 |
| NFR-14 | T-06, T-12 | nightly job: SC-78 to SC-85 with 8.4p1 |
| Error cases E-01 to E-38 | E-01..E-04, E-05..E-13: T-08; E-10/E-11: T-04, T-05, T-11; E-14..E-19, E-31, E-35..E-37: T-10; E-20, E-24, E-34: T-09; E-21..E-23, E-32: T-07; E-25..E-30, E-38: T-11; E-33: T-08, T-12 | scenarios cited in the task acceptance criteria |

Scenario coverage (all 90 numbered scenarios): SC-01 T-07; SC-02 T-11; SC-03 T-01; SC-04 T-08; SC-05, SC-06 T-01; SC-07 T-08 (wrapper rows) and T-11 (management rows); SC-08 T-11; SC-09 to SC-26 T-08; SC-27 T-07 (+T-12 fixtures); SC-28 T-01, T-09; SC-29, SC-30 T-09; SC-31, SC-32 T-10; SC-33, SC-34 T-09; SC-35 T-10; SC-36 T-09; SC-37 to SC-45 T-07; SC-46 to SC-49 T-09; SC-50 to SC-63 T-11; SC-64, SC-86 T-04; SC-65, SC-87 T-05; SC-66 T-12; SC-67 T-01; SC-68, SC-69 T-09; SC-71 to SC-73 T-10; SC-74 to SC-76 T-09; SC-78 to SC-85 T-12; SC-88 T-08; SC-89 T-11; SC-90 T-09. (SC-70 and SC-77 are retired; their design-level tests are in T-09 and T-10.)

### Task status log
(orchestrator updates checkboxes; never delete history)
- 2026-12-11: plan created, all tasks `[ ] todo`.
- 2026-12-11: Gate B approved by user. Local per-task commits on feat/ssh-pass-v0.1 approved (never pushed). Starting T-01.
- 2026-12-11: T-01 done. qa-verifier PASS (46/46 tests, AC 8/8, MSRV 1.85 check ok). Low notes carried to T-02: N1 no Drop-zeroize test (SC-67), N2 version test should assert the regex shape (SC-06). Env: Xcode license accepted by user; plain cargo links (DEVELOPER_DIR workaround no longer needed).
- 2026-12-11: T-03 done, merged (ca4f57b, 506600e). qa-verifier CONDITIONAL: Linux runtime (/proc readers, EACCES/non-dumpable) to confirm on Linux CI (EG-3); F-1 non-UTF-8 comm fixed in 506600e and re-checked (57+12 tests, Linux clippy clean).
- 2026-12-11: T-04 done, merged (badfa2c, cb71d26). qa-verifier CONDITIONAL: 9 native tests run only on CI macOS (SSH_PASS_NATIVE_TESTS=1); F-1 in-process default-keychain assert and F-2 no-blank-restore fixed in cb71d26 and re-checked. Residual: Security.framework CFData copies not zeroed (FR-47 scope). Cargo.lock regenerated on merge.
- 2026-12-11: T-06 done, merged (2eb5f87, 8b457e0, 7ea04b4). Verifier FAIL -> fixed B1 (1023-byte pw via perl crypt), B2 (SSH_PASS_NATIVE_TESTS=1), B3 (single keychain setup in T-04 guard), B4 (native skip guards removed; e2e/nightly guards marked TODO(T-12)); N1 broken getpwnam probe removed, 256-byte negative login added (re-checked: shellcheck/actionlint clean). CONDITIONAL: Docker build, probe, 8.4p1 Linux build and every CI job unrun (EG-1).
- 2026-12-11: T-05 done, merged (62c5076, 1009a6c). qa-verifier CONDITIONAL: native tests + Linux unit tests run on Linux CI only; B1 panic->Unavailable via catch_unwind (requires panic=unwind; do not set panic=abort), B2 non-unix: bus addresses rejected (NFR-10), B3 FDO AccessDenied mapped; fixes self-checked. Cargo.toml/lock conflict with T-04 resolved by union + regenerate; 1.85 --locked check ok.
- 2026-12-11: T-02 done, merged (521aafa). qa-verifier CONDITIONAL: Linux runtime of FAKE_SSH_NON_DUMPABLE/DELETE_OWN_EXE, /proc parsing, openpty on CI. Low: QA-1 non-dumpable selftest fails if CI runs tests as root (keep tests non-root), QA-2 canary skips unreadable files / follows dir symlinks, QA-3 malformed !count lines. After merge: 184 tests pass, clippy clean (macOS + Linux target). G1 complete.
- 2026-12-11: T-08 done, merged (5d1fd1e, d0b32da). qa-verifier CONDITIONAL (11/11 AC on host). B-1 SC-26 now asserts askpass ran once + read count 1; B-4 grandchild kill asserted. NOTE for T-09: SC-26 uses a shell ssh stand-in that binding will delegate, so its read-count assertion will break; switch it to fake-ssh with a new FAKE_SSH_EXIT knob. NOTE for T-09: re-cover askpass-level failures under locked/unavailable/foreign stores (pre-flight now stops the wrapper earlier). procinfo dead_code allow to be removed in T-09.
- 2026-12-11: T-07 done, merged (7b38b7a, 82d2a71, 943ceda, 0f5f245). qa-verifier CONDITIONAL (8/8 AC on host; 43 adversarial prompts matched BR-03). Fixed: integration with T-08 (tests set SSH_ASKPASS, not SSH_PASS_ORIG_ASKPASS), F-1 echo-restore race (watch before tcsetattr), F-3 registry 64 slots + error instead of panic. SPEC GAP (sync REQS at end): delegated terminal answers > 1023 bytes are refused (exit 1) per C-07/BR-07 rationale; FR-27 does not state it. NOTE for T-09: register the release-path secret with the signal guard (FR-70/72 end to end); tests/classify.rs routes password prompts via wrapper + fake-ssh and must keep passing.
- 2026-12-11: SAFETY NOTE: during T-11 verification the qa-verifier ran a binary built without test-backend once, which reached the real macOS keychain backend; it returned "backend unavailable" (exit 5), nothing was written. Future verifier prompts must require `--features test-backend` binaries and SSH_PASS_TEST_BACKEND for every manual run.
- 2026-12-11: T-11 done, merged (bf9df4c, bdd02cf). Verifier FAIL -> fixed BUG-1 (1023+CRLF accepted), BUG-2 (CR at EOF kept, exit 8 per FR-64); self-checked with test-backend build. Native CLI assertions for SC-64/65/86/87 now exist behind SSH_PASS_NATIVE_TESTS (CI only). Accepted/advisory: secret is read before backend checks (user types it before exit 7/4/5; no spec order; CreateOnly avoids TOCTOU); brief unregistered Secret copy before backend write (same pattern as askpass, FR-70 window) -> security audit.
- 2026-12-11: FLAKE observed after T-11 merge: tests/fixtures_selftest/ssh.rs reader_stops_at_1023_bytes_and_closes_the_pipe failed once (askpass_stdout assert, line 142) in 1 of 5 full parallel runs; passes 6/6 alone. Fix after T-09 merge (debugger).
- 2026-12-11: T-09 done, merged (aa3bf9b). qa-verifier CONDITIONAL (11/11 mutants killed; SC-35 one-release already holds via O_EXCL). Notes a-e handled. Abort is a stub (exit 1, TODO(T-10)). Fixed inline: chain.rs/release_binding.rs comments (N steps = N-1 chain processes). SPEC SYNC pending: SC-46 should say chain 65, SC-74 chain 64. Residual: unregistered Secret between backend read and ProtectedLine copy (cores off, _exit) -> state in FR-70 inspection note. 3 full runs green after merge.
- 2026-12-11: Flake fixed, merged (936d365): root cause SIGPIPE race in the test stub (writer killed after reader closed at 1023 B -> empty answer per C-07), not the reader; stub now ignores SIGPIPE and writes until EPIPE; +2 regression tests (chunked reads, SIGPIPE path). 0/3000 and 0/150 failures after. RISK for CI: pty::signals_reach_the_program_and_its_trap_output_is_recorded fails when the test runner has no controlling tty (seen in background jobs) -> check on GitHub Actions (no tty) in T-12/CI.
- 2026-12-11: T-10 done, merged (b5598ce, 5024b08). qa-verifier CONDITIONAL; F-1 exit status now asserted via run_abort() unit tests (final process::exit unobservable: ssh is dead), F-2 stdout-closed-without-write proven by integration tests with FAKE_SSH_SIGTERM=catch (mutants exit(0) and write("\n") now fail), F-4 SC-71 upper bound 10 s, pre-5.3 kernel kill(pid) fallback documented. 3 full runs green after merge.
- 2026-12-11: T-12 done, merged (f8ab6b9, ac6e97c). qa-verifier CONDITIONAL: E2E SC-78..85 compile-checked, fail loudly without env; SC-66 canary sweep PASS (2 planted leaks caught); pty CI fix = reset ignored signal dispositions in child; workflow guards removed. BUG-1 sshd log 0600 fixed in 010bffa. F-3 kbd-int method forced and asserted, F-4 static guard ignores comments. OPEN: commit nightly prompt fixtures (tests/fixtures/prompts/openssh-*.txt) after first nightly; run scripts/bench.sh (SSH_PASS_BENCH_NATIVE=1, touches login keychain) by the user. All 12 tasks implemented.
- 2026-12-11: Final audits: code-reviewer 0 blocker/0 major/7 minor; code-quality 90% (all >=4); test-quality 87% est. (all >=4); security 0 crit/0 high/3 medium. Spec synced to v1.4 (80c1d9a). cargo-deny CI merged (ac0acae): advisories/bans/licenses/sources ok; 3 unmaintained zbus 5.x split-crate notices (RUSTSEC-2026-0370/0371/0372) ignored with reasons until zbus 6 (blocked by MSRV 1.85). OPEN: project license (Cargo.toml has none; deny.toml clarify workaround). Cleanup round 1 (security/correctness) in progress; round 2 (quality) after.
- 2026-12-11: Final rounds done. Cleanup 1 (security), cleanup 2 (quality), gap round, final code round (E-45 abort, BR-21 display in abort, signal blocking during abort FR-93, SIGTERM to ssh on release-state signal FR-94/A-21). Spec synced v1.4->v1.8; final audit 33/40 (5,4,3,4,4,4,4,5), READY, P3 Atomic=3 (14 compound FRs) accepted for v0.1. Final qa-verifier (b713744): CONDITIONAL, 0 high/medium; after final round 500 tests x2 green. Ready for Gate C.
- 2026-12-11: Gate C approved by user: local main created from feat/ssh-pass-v0.1 (nothing pushed; no remote).
