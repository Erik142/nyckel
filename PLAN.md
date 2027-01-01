## Plan: Supply SSH passwords from the OS secret store (nyckel v0.1 MVP)          spec: REQS.md (v1.6, ready)   planned: 2026-12-11   status: approved

### Assumptions / open risks
Assumptions
- A1. Greenfield crate, branch `feat/ssh-pass-v0.1`. Single package `nyckel` (edition 2024, MSRV 1.85). Test helper executables (fake-ssh, fake-scp, fake-git, chain, orig-askpass) are `[[bin]]` targets of the same package with `required-features = ["test-backend"]`, so a default `cargo build --release` yields only `nyckel` (NFR-05, C-01) and integration tests can use `CARGO_BIN_EXE_*`. Tests copy `fake-ssh` to a temp dir as `ssh` (BR-04 reads the executable file name).
- A2. Module layout (fixes file ownership; T-01 creates every file as a compiling stub so later tasks own disjoint files):
  `src/main.rs, cli.rs (mode dispatch), error.rs (exit codes, `nyckel: ` diagnostics), secret.rs (zeroizing buffer), backend/{mod.rs, fake.rs, macos.rs, linux.rs}, procinfo/{mod.rs, macos.rs, linux.rs}, selfpath.rs (BR-17), classify.rs, delegate.rs, tty.rs, process_guard.rs (signals, core limit), wrapper.rs, preflight.rs, askpass.rs, binding.rs, records.rs, abort.rs, mgmt.rs`; tests in `tests/*.rs` and `tests/common/**`; helper bins in `testbins/*.rs`.
- A3. Backend trait (NFR-06), defined in T-01: `exists`, `read`, `write(create_only|replace, label)`, `delete`, `list`, errors `NotFound | Exists | Locked | AccessDenied | Unavailable`. Unlock is part of the native implementations; the fake backend reports locked/unlock via its configuration.
- A4. Cargo.toml: T-01 declares the common dependency set (`libc`, `zeroize`; dev: `tempfile`). T-04 adds only lines under `[target.'cfg(target_os = "macos")'.dependencies]`, T-05 only under `[target.'cfg(target_os = "linux")'.dependencies]`. `Cargo.lock` is not owned by any task: the orchestrator regenerates it after each merge (`cargo build --locked` must pass afterwards). Any other new dependency is requested in the task report and added by the orchestrator, not in parallel.
- A5. Test-target contract used by CI (T-06) before the tests exist: `cargo test --features test-backend` = full fake-backend suite (NFR-04); `cargo test --test native_keychain -- --ignored` (macOS, T-04); `cargo test --test native_secret_service -- --ignored` (Linux, T-05); `cargo test --features test-backend --test e2e -- --ignored` with `NYCKEL_E2E=1` (T-12). E2E container contract (owned by T-06, consumed by T-12): `e2e/run.sh up|down|logs`, servers on `127.0.0.1:2201/2202/2203`, logs under `$E2E_LOG_DIR/sshd-{pw,ki,jump}.log`, `known_hosts` file path in `$E2E_KNOWN_HOSTS`, users from the spec fixture, client OpenSSH chosen by `PATH` (8.4p1 build output in `$E2E_OPENSSH84_BIN`).
- A6. The E2E sshd container is small and owned by CI (T-06), so `container-engineer` is not used. If a reviewer wants it split out, that is a 13th task and exceeds the budget cap.
- A7. FR-72 for askpass mode has no stable pause point for an automated test (spec: inspection). T-09 therefore verifies it by unit test of the signal path plus a documented inspection note; `add`/`set` are tested by SC-89 in T-11.
- A8. SC-73 (EPERM signal sender) is a unit test: `abort.rs` takes the signal sender and the process-identity source as injected traits.
- A9. Fixtures of NFR-07: T-07 commits hand-authored fixtures built from the BR-03 examples (names include the client version tag `spec-examples`). The recorded fixtures from OpenSSH 8.4p1 and the distribution client are produced by SC-85 in T-12 and committed afterwards.

Environment gates (none are hardware gates)
- EG-1 Docker: `/usr/local/bin/docker` exists on the dev box, but the daemon was not running when this plan was made (`docker info` failed: no socket). All E2E work (T-06 container, T-12) and Linux-only scenarios that cannot be run natively are CONDITIONAL: verified locally only if the Docker daemon is started, else verified by the CI job result. A verifier must report `CONDITIONAL` (not PASS) when the Docker or CI result is missing.
- EG-2 Native macOS keychain: SC-64/SC-86/NFR-01/NFR-02 need a real keychain. Local run is allowed on the dev box only through the guarded test harness in T-04 (temporary keychain, saves and restores the operator's default keychain and search list, refuses to run unless `NYCKEL_NATIVE_TESTS=1`). Otherwise CI on a macOS runner.
- EG-3 Linux runner: SC-65, SC-87, SC-68, SC-75, the Linux rows of SC-46, the pidfd strace test (DN-05) and the Linux half of the `procinfo` tests need Linux (CI runner, or a Linux Docker container, which depends on EG-1).
- EG-4 OpenSSH 8.4p1 from source (NFR-14, SC-84, SC-85) is built in the nightly/pre-release job only.

Open risks
- R1 (high) `nyckel` must exec a target with a clean one-attempt guarantee: the abort path (T-10) depends on process identity (T-03, T-09). Start-time textual form must be byte-identical before and after exec on both platforms (DN-01).
- R2 (high) Native crate choice (T-04 and T-05 start with a time-boxed spike): `security-framework` for macOS and a blocking Secret Service client for Linux, both must build with MSRV 1.85, expose the locked/unlock states of FR-41/FR-65, set the `nyckel: <entry>` label and the `service`/`account` attributes (BR-01), and add no IP sockets (NFR-10). Fallback for either: direct FFI (`security-framework-sys`) or a minimal D-Bus client.
- R3 (high) Building OpenSSH 8.4p1 against a current OpenSSL may fail (8.4 predates OpenSSL 3). The T-06 job spikes this first; fallback is building a matching older OpenSSL from source in the job or using a distro image that ships a compatible OpenSSL.
- R4 (medium) gnome-keyring headless behaviour (A-17) can make SC-87 wait for a prompter; the spec's fallback (the test dismisses the prompt itself) is part of T-05.
- R5 (medium) Running keychain tests on the dev box can alter the operator's default keychain; mitigated by the guard in T-04 (EG-2).
- R6 (medium) T-07 and T-09 are the largest tasks. They are ordered internally in the task text; if a task exceeds one agent context, the executing agent reports and the orchestrator decides (the plan is at the 12-task budget cap, so a split needs approval).

### Definition of Done (all tasks)
- code formatted (`cargo fmt --check`) and linted (`cargo clippy --all-targets --features test-backend -- -D warnings`), builds with `cargo build` and `cargo build --release` (no fake backend in release); task acceptance criteria verified by qa-verifier; unit tests for new logic to the test-quality tier; no skipped/weakened tests (a test that needs a gate is `#[ignore]` with the gate named, never deleted); no new warnings; docs/config updated; no secrets committed; every stderr diagnostic that nyckel determines itself starts with `nyckel: ` (BR-09); no task prints, logs or records a secret (FR-43 to FR-46).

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
  - [ ] Given a build with `--features test-backend`, when the test runs `nyckel --pass router admin@10.0.0.1` with fake-ssh first in `PATH` (SC-03 form `--pass=router`), then fake-ssh records argv[1..] = `["-o","NumberOfPasswordPrompts=1","admin@10.0.0.1"]` and `SSH_ASKPASS_REQUIRE=force`, `NYCKEL_ENTRY=router`, `SSH_ASKPASS` = canonical absolute path of the executable (FR-02, FR-09 to FR-13, FR-56)
  - [ ] Given plain wrapper mode and fake-ssh configured with prompt `admin@10.0.0.1's password: `, when fake-ssh runs askpass, then askpass stdout = `canary-7f3a9c\n` and exit status 0 (SC-28, FR-21 minimal, BR-19)
  - [ ] `nyckel --help` prints text containing `--pass` and `add`, exit 0; `nyckel --version` matches `^nyckel [0-9]+\.[0-9]+\.[0-9]+\n$`, exit 0 (SC-05, SC-06, FR-04, FR-05)
  - [ ] Given `NYCKEL_ENTRY=router` and the single argument `ls`, then mode selection is management, not askpass (FR-01, BR-12; unit test of the dispatcher over `ls`, `-h`, `--help`, `-V`, `--version`)
  - [ ] Given `--pass router -- scp a b`, then the target `scp` receives `a b` unchanged (FR-10, FR-57; fake-scp is not needed: a temp executable that records argv is enough here)
  - [ ] Secret buffer type holding `canary-7f3a9c`: after its zeroize operation (also called by Drop) the storage is all 0x00 (SC-67, FR-47); the askpass path stores the secret only in that type
  - [ ] `cargo build --release` produces only the `nyckel` executable (no `fake-ssh` etc.), and a release binary started with `NYCKEL_TEST_BACKEND=<state file>` does not read that state file (NFR-05, NFR-06; asserted by a test that builds with default features and checks `strings` for the test-backend symbol names plus behaviour)
  - [ ] `cargo +1.85.0 check` passes (MSRV, NFR-09) when the 1.85 toolchain is installed, else reported as not run
- Verification: `cargo fmt --check && cargo clippy --all-targets --features test-backend -- -D warnings && cargo test --features test-backend && cargo build --release && ls target/release | grep -c '^nyckel$'`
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
- Context: Spec FR-39, FR-41, SC-64, SC-86, E-10, E-11. Spike S1 (time-box 2 h): pick the crate or FFI route that (a) builds on MSRV 1.85, (b) stores generic password items with service `nyckel`, account = entry and label `nyckel: <entry>`, (c) lists only service `nyckel`, (d) distinguishes locked keychain (`errSecInteractionNotAllowed`), denied/cancelled (`errSecAuthFailed`, `errSecUserCanceled`) from other errors, (e) can target a non-login default keychain in tests. The output is a decision record, then implement.
- Acceptance criteria (verifiable):
  - [ ] Given a temporary default keychain (created by `security create-keychain`, unlocked) and a foreign item (service `other`, account `it-test-1`), when `printf 'pw\n' | nyckel set it-test-1`, `nyckel ls`, `nyckel rm it-test-1` run, then `security find-generic-password -s nyckel -a it-test-1` finds the item with label `nyckel: it-test-1` after set, `ls` lists `it-test-1` exactly once, `rm` exits 0, the nyckel item is gone, the foreign item still exists (SC-64; depends on T-11 for the management commands, see note)
  - [ ] Given the keychain locked with `security lock-keychain` and no GUI session, when `nyckel ls` runs, then exit status 4 and stderr starts with `nyckel: ` (SC-86, FR-41, E-10)
  - [ ] Backend-level tests (usable before T-11): create, read, replace, delete, list, exists against the temporary keychain through the backend trait; `read` of a missing entry is `NotFound`; `write(create_only)` on an existing entry is `Exists`; foreign items are never listed, read or deleted (FR-42, BR-01)
  - [ ] An unrelated keychain error maps to `Unavailable` (exit 5 path, E-11)
  - [ ] Guard: the test harness refuses to run without `NYCKEL_NATIVE_TESTS=1`, never touches the login keychain, and restores the previous default keychain and the keychain search list even after a failed test (test of the guard with a fake `security` command)
  - [ ] The spike decision record names the chosen crate/FFI, its MSRV and the rejected alternatives
- Verification: `NYCKEL_NATIVE_TESTS=1 cargo test --features test-backend --test native_keychain -- --ignored` (macOS). The SC-64 and SC-86 end-to-end assertions run once T-11 has landed; until then the backend-level tests carry the verification (qa-verifier marks the SC-64/SC-86 CLI assertions PENDING-T-11, then re-verifies them after T-11).
- Gate: simulator (native macOS keychain, environment gate EG-2): local on the dev box through the guard, else CONDITIONAL on the CI macOS runner    Risk/notes: R2, R5. NFR-01/NFR-02 performance measurement is in T-12.

#### T-05 — Linux Secret Service backend (spike first, then implementation)          [x] done (CONDITIONAL: native Secret Service on Linux CI; CLI SC-65/SC-87 PENDING-T-11)
- Type: slice (spike-first)
- Requirements: FR-38, FR-40, FR-42, FR-65, BR-01, NFR-06 (Linux implementation), NFR-08 (Linux x86_64/aarch64, glibc 2.31), NFR-10; scenarios SC-65, SC-87
- Agent: rust-engineer    Priority: P1    Size: M    Parallel group: G1
- Depends on: T-01
- Files owned (may modify): `src/backend/linux.rs`, `tests/native_secret_service.rs`, `tests/common/secret_service_session.rs` (new), `docs/decisions/linux-backend.md`, `Cargo.toml` (only lines under `[target.'cfg(target_os = "linux")'.dependencies]`)    Must not touch: `src/backend/mod.rs`, `src/backend/macos.rs`, `.github/**`
- Context: Spec FR-40, FR-65, SC-65, SC-87, A-17, E-10, E-11. Spike S2 (time-box 2 h, in a Linux container or CI): choose a blocking Secret Service client (or minimal D-Bus code) that builds on MSRV 1.85 and glibc 2.31, opens no IP socket (NFR-10), sets attributes `service=nyckel`, `account=<entry>` and label, reports the default collection as locked, calls `Unlock`, waits for the prompt result and distinguishes dismissed prompt (exit 4) from no service / no bus / `NoReply` / `Timeout` (exit 5). Output: decision record.
- Acceptance criteria (verifiable):
  - [ ] Given a CI session under `dbus-run-session` with `gnome-keyring-daemon --unlock --components=secrets` and a foreign item (service `other`, account `it-test-1`), when `printf 'pw\n' | nyckel set it-test-1`, `nyckel ls`, `nyckel rm it-test-1` run, then after set the default collection holds an item with service `nyckel` and label `nyckel: it-test-1`, `ls` lists it exactly once, the item is gone after `rm`, the foreign item still exists (SC-65; CLI assertions PENDING-T-11 as in T-04, backend-level tests first)
  - [ ] Given the default collection locked through the Secret Service `Lock` method and no prompter, when `nyckel ls` runs, then exit status 4; if the provider waits for a prompter (A-17), the test dismisses the prompt through the prompt's `Dismiss` method and still expects exit 4 (SC-87, FR-65, E-10)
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
  - [ ] `ci.yml` on pull request: fmt, clippy `-D warnings`, `cargo test --features test-backend` on macOS (arm64) and Linux x86_64 and Linux aarch64 with network disabled for the test step (NFR-04, NFR-08), a build job on a glibc 2.31 container (NFR-08), an MSRV job with Rust 1.85 (NFR-09), a release job that builds default features and runs the NFR-05 check (no fake backend symbols; `NYCKEL_TEST_BACKEND` ignored) and the NFR-10 check (`cargo tree` shows no networking crates beyond the permitted D-Bus Unix-socket path)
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
  - [ ] Given `NYCKEL_ORIG_ASKPASS` pointing to orig-askpass and an other prompt, when askpass runs with `Enter passphrase for key '/k': `, then orig-askpass records argv[1] equal to the prompt, nyckel stdout = `orig-answer\n`, exit 0, fake backend read count 0 (SC-01, FR-25, FR-26)
  - [ ] orig-askpass exits 1 with no output: nyckel stdout empty, exit 1, stderr empty (SC-37, FR-51); `SSH_ASKPASS_PROMPT=confirm` reaches orig-askpass and no backend read happens (SC-38)
  - [ ] pty, no original askpass, prompt `Enter passphrase for key '/k': ` and typed `pp\n`: terminal shows the prompt, output does not contain `pp`, stdout = `pp\n`, exit 0 (SC-39, FR-27, FR-28, FR-53); host-key prompt `Are you sure you want to continue connecting (yes/no/[fingerprint])? ` read with echo on, stdout `yes\n` (SC-40, FR-68, BR-06); `SSH_ASKPASS_PROMPT=none`: prompt plus line break on the terminal, stdout empty, exit 0 with no input (SC-41, FR-29)
  - [ ] No controlling terminal: stdout empty, exit 1, stderr starts `nyckel: `, fake-ssh records an empty answer (SC-42, E-22); Ctrl-D and Ctrl-C at the terminal prompt: stdout empty, exit 1, stderr starts `nyckel: `, pty ECHO flag equals its value before the run (SC-43, E-23)
  - [ ] `NYCKEL_ORIG_ASKPASS=/nonexistent/askpass`: stdout empty, exit 1, stderr starts `nyckel: `, terminal shows no prompt (SC-44, E-21); `NYCKEL_ORIG_ASKPASS` = bare `nyckel` found through `PATH`: treated as not usable, terminal fallback, stdout `pp\n` (SC-45, E-32, BR-17)
  - [ ] Signal guard unit tests: SIGINT/SIGTERM/SIGHUP while a registered secret buffer is live zero it, restore a changed echo state, write a `nyckel: ` stderr line and exit 130/143/129 without writing stdout (FR-70, FR-71, FR-72); core limit helper sets soft limit 0 (FR-48, unit test)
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
  - [ ] Usage: `foo`, `--pass`, no arguments, `get router` give exit 2 and stderr starts `nyckel: `; fake-ssh records no invocation (not even `-V`) and the fake backend operation count is 0 (SC-04, E-01)
  - [ ] Invalid entry names (`bad name`, `-x`, `op://vault/x`, 129 × `a`, tab, empty) for wrapper mode give exit 2 before the version check and backend access; 128 × `a` is accepted by BR-02 (SC-07 wrapper rows; management rows are verified in T-11; E-02, FR-06, BR-02, BR-14)
  - [ ] `--pass router -p 2222 admin@10.0.0.1 uptime` gives fake-ssh argv[1..] = `-o NumberOfPasswordPrompts=1 -p 2222 admin@10.0.0.1 uptime`, its PID equals its `NYCKEL_WRAPPER_PID`, and its executable path equals the path that answered `-V` (SC-09); `-o NumberOfPasswordPrompts=3 h` keeps the injected option first (SC-10); generic mode argv exactly as given, PID equals `NYCKEL_WRAPPER_PID` (SC-11, FR-57)
  - [ ] Invoked through relative symlink `./bin/sp`: `SSH_ASKPASS` = canonical absolute path (SC-12); with `SSH_ASKPASS_REQUIRE=never` in the environment fake-ssh sees `force`, `NYCKEL_ENTRY=router`, `NYCKEL_WRAPPER_PID` = its own PID, `NYCKEL_WRAPPER_START` = its own start time in BR-15 form (SC-13)
  - [ ] Original askpass: inherited `/usr/local/bin/my-askpass` becomes `NYCKEL_ORIG_ASKPASS` (SC-14); unset or empty `SSH_ASKPASS` removes a stale `NYCKEL_ORIG_ASKPASS` (SC-15); `SSH_ASKPASS` being a symlink to nyckel keeps the inherited `NYCKEL_ORIG_ASKPASS` (SC-16); all other variables unchanged and the variable-name set differs only by the FR-11 to FR-16 and FR-67 names (SC-17)
  - [ ] `--pass router` without destination: exit 2, no non-`-V` fake-ssh invocation (SC-18, E-03); `--pass router --`: exit 2 (SC-19, E-04)
  - [ ] Version check table (SC-20, BR-08): `ssh` not on PATH exit 6 and stderr contains `ssh`; `OpenSSH_8.3p1` exit 6 with `8.3` and `8.4`; `8.4p1`, `10.0p2`, `9.9p2, LibreSSL` start the target; `dropbear v2022.83` exit 6 and stderr quotes `dropbear`; `-V` sleeping 30 s: exit 6 within 6 s, child no longer running, stderr contains `timed out`; for exit 6 the backend operation count is 0 and no target started (also unit tests for the parser with `OpenSSH_10.0p2` > `8.4`, numeric compare)
  - [ ] Missing entry: exit 3, stderr contains `nosuch`, no target (SC-21, E-09); pre-flight never reads the secret: exists count 1, read count 0 (SC-22, FR-08); backend locked/unlock succeeds starts fake-ssh with unlock count 1, unlock cancelled exit 4 and no target, unavailable exit 5 naming the backend (SC-23, E-10, E-11)
  - [ ] Target not found exit 127 with stderr containing `nyckel: no-such-cmd: not found` (SC-24, E-12); `tool` with mode 0644 exit 126 with stderr starting `nyckel: ` and containing `tool` (SC-25, E-13)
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
  - [ ] fake-ssh closes the read end of the askpass pipe before reading: askpass exits 1 (not by signal), stderr starts `nyckel: `, secret buffer zeroed (SC-33, E-20, C-11)
  - [ ] Two fake-ssh processes started one after another by fake-scp (generic mode) each get `canary-7f3a9c\n` (SC-34, BR-05, A-05); two exited processes' records are removed by the next askpass run (SC-36, E-34, BR-10 d); pre-existing records with a different start time or a different boot ID do not block a release and are replaced or removed (SC-76, BR-15, BR-18)
  - [ ] Non-bound requesters are delegated to orig-askpass (`orig-answer\n`, backend read count 0): fake-git directly (both prompts), nested fake-ssh child direct and through `/bin/sh -c`, copy named `ssh2`, copy `notssh` with argv[0] `ssh`, chain of 64 processes (65 steps), `NYCKEL_WRAPPER_PID` unset, `abc`, `NYCKEL_WRAPPER_START` replaced, Linux non-dumpable fake-ssh (SC-46, BR-04 a to f, E-24, BR-16)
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
  - [ ] Prompts `(admin@h) Password: ` then `admin@h's password: ` from one fake-ssh: first run `canary-7f3a9c\n` exit 0; second writes a stderr line starting `nyckel: ` containing `router` and `aborting connection`, fake-ssh is observed terminated by SIGTERM, records no answer for the second prompt, fake backend read count 1 (SC-31, FR-23, E-14)
  - [ ] Failure at prompt time (SC-32, FR-24, FR-58, E-15 to E-19): entry deleted -> stderr contains `entry not found`; locked with unlock cancelled -> `backend locked or access denied`; unavailable -> `backend unavailable`; `NYCKEL_ENTRY=bad name` -> `invalid entry name`; record directory mode 0500, mode 0777, or a symbolic link to a 0700 directory -> `cannot record attempt`; in every case fake-ssh is terminated by SIGTERM and records no answer, and for the last four rows the fake backend read count is 0
  - [ ] Two askpass runs for one fake-ssh (SIGTERM ignored) started at the same time: exactly one recorded answer equals `canary-7f3a9c`, the other run aborts per BR-13 (SC-35, E-31, BR-05)
  - [ ] fake-ssh catches SIGTERM, records its arrival and ignores it, asks twice: fake-ssh records the SIGTERM arrival, then is terminated by SIGKILL no earlier than 1.9 s after that arrival, no answer for the second prompt (SC-71, E-35); total abort time bounded by about 2.2 s
  - [ ] fake-ssh in orphan mode exits at once after starting the second askpass: stderr contains `ssh process <PID> already gone; no signal sent`, exit 1, no signal sent (SC-72, E-36)
  - [ ] Unit test with a signal sender returning EPERM: stderr contains `could not stop ssh process`, exit status 1, the sequence continues to step g (SC-73, E-37); the abort never reads the backend for FR-23 and FR-58 cases; stdout is closed without any write (BR-13 b, unit test)
  - [ ] Linux design-level test under `strace`: `pidfd_open` and `pidfd_send_signal` occur, `kill` does not (DN-05; CONDITIONAL on EG-3)
- Verification: `cargo test --features test-backend --test abort_basic --test abort_failures --test abort_timing` plus `cargo test --features test-backend --bin nyckel abort::`; Linux: `cargo test --features test-backend --test strace_pidfd -- --ignored`
- Gate: host (macOS); Linux items CONDITIONAL on EG-3    Risk/notes: R1. Timing assertions use a lower bound (>= 1.9 s) and a generous upper bound to avoid CI flakiness; no sleeps beyond the 2 s protocol.

#### T-11 — Entry management: add, set, rm, ls with terminal and pipe input          [x] done (CONDITIONAL: native CLI SC-64/65/86/87 + Linux runtime on CI)
- Type: slice
- Requirements: FR-01 (reserved word, end to end), FR-03, FR-06 (management), FR-31 to FR-38, FR-42, FR-47 (both answers), FR-48 (add/set), FR-63, FR-64, FR-70 to FR-72 (add/set), BR-01, BR-02, BR-07, BR-09, BR-19 (add/set/rm/ls); E-02 (management), E-10, E-11, E-25 to E-30, E-38; scenarios SC-02, SC-07 (management rows), SC-08, SC-50 to SC-63, SC-89
- Agent: rust-engineer    Priority: P1    Size: M    Parallel group: G3
- Depends on: T-02, T-07
- Files owned (may modify): `src/mgmt.rs`, `src/cli.rs` (management argument shapes only; coordinate with T-08's usage-error code by touching only the management branch), `tests/mgmt_*.rs` (`mgmt_basic.rs`, `mgmt_input.rs`, `mgmt_signals.rs`, `mgmt_backend_state.rs`)    Must not touch: `src/askpass.rs`, `src/wrapper.rs`, `src/tty.rs`, `src/process_guard.rs`, `src/backend/**`
- Context: Management commands reuse `tty.rs` (echo-off reading, echo restore) and `process_guard.rs` (signal guard, core limit) from T-07. No command prints a secret (A-07).
- Acceptance criteria (verifiable):
  - [ ] `printf 'pw1\r\n' | nyckel add sw1`: exit 0, stored secret is `pw1` (3 bytes) (SC-50, FR-31, FR-36, FR-64); `add router` for an existing entry: exit 7, stderr starts `nyckel: `, secret unchanged (SC-51, E-25); `set sw1` creates or replaces (SC-52, FR-32); `rm router` exits 0 and removes it (SC-53, FR-33); `rm nosuch` exits 3 (SC-54, E-26)
  - [ ] `ls` with entries `b`, `A`, `a.1` prints `A\na.1\nb\n`, exit 0 (SC-55, FR-34); empty namespace: empty stdout, exit 0 (SC-56); with `NYCKEL_ENTRY=router` set, `nyckel ls` still lists (SC-02, FR-01, BR-12)
  - [ ] pty `set sw1` with `pw\n` twice: terminal shows `Secret for sw1: ` then `Repeat secret: `, output does not contain `pw` after the prompts, exit 0, stored `pw` (SC-57, FR-35, FR-63)
  - [ ] Invalid input leaves the store unchanged, write count 0, stderr starts `nyckel: `: pty mismatching answers, empty line, empty stdin, 1024 × `a`, `a\x00b`, `a\rb` give exit 8; pty Ctrl-C at the first prompt gives exit 130 with ECHO restored (SC-58, E-27, E-28, E-29, BR-07); 1023 × `a` stores 1023 bytes, exit 0 (SC-59)
  - [ ] `set sw1 hunter2` exits 2, stderr does not contain `hunter2`, write count 0 (SC-60, FR-37, E-30); surplus argument cases for `add`, `rm`, `ls` behave the same
  - [ ] Item label for `sw1` is `nyckel: sw1` in the fake backend (SC-61, FR-38); a foreign item (service `other`, account `router2`) is not listed, `rm router2` exits 3, foreign item remains (SC-62, FR-42, BR-01)
  - [ ] Backend state for `ls`: locked + unlock cancelled exit 4, unavailable exit 5, locked + unlock succeeds exit 0 (SC-63, E-10, E-11)
  - [ ] Management name rows of SC-07: `set ''`, `add <129 × a>`, `rm 'tab\there'` exit 2 with backend operation count 0 (E-02, FR-06); `set <128 × a>` with stdin `pw\n` succeeds (SC-08)
  - [ ] Signals: pty `set sw1`, `pw\n` at the first prompt, then SIGTERM/SIGHUP/SIGINT at `Repeat secret: ` gives exit 143/129/130, stderr starts `nyckel: `, ECHO restored, write count 0 (SC-89, FR-70, FR-71, FR-72, E-38); both answer buffers are `Secret` values, zeroed on every path (unit test, FR-47); core limit set before reading (FR-48, unit test)
  - [ ] After landing, the CLI assertions of SC-64/SC-65/SC-86/SC-87 deferred in T-04/T-05 can be run: noted in the task status log
- Verification: `cargo test --features test-backend --test mgmt_basic --test mgmt_input --test mgmt_signals --test mgmt_backend_state`
- Gate: host    Risk/notes: Reading input must never leave a secret in a non-zeroed `String`/`Vec`; use the `Secret` type from the first byte (FR-47).

#### T-12 — End-to-end with real OpenSSH, prompt-fixture recording, canary sweep, benchmark and NFR checks          [x] done (CONDITIONAL: E2E runtime, nightly 8.4p1, bench p95 on native keychain)
- Type: slice
- Requirements: FR-20 (E2E), FR-21, FR-23, FR-66, FR-56, BR-03, BR-04 e, BR-07, BR-08, BR-13, FR-43 to FR-46, NFR-03, NFR-01, NFR-02, NFR-05, NFR-07, NFR-10 (inspection), NFR-11, NFR-12, NFR-14; C-07, C-08, C-14, C-15 (run-time re-check); scenarios SC-66, SC-78 to SC-85
- Agent: rust-engineer    Priority: P1    Size: M    Parallel group: -
- Depends on: T-06, T-10, T-11 (T-04 for the NFR-01/NFR-02 benchmark and the NFR-05 native check on macOS)
- Files owned (may modify): `tests/e2e.rs`, `tests/e2e_common/**`, `tests/canary_sweep.rs`, `tests/fixtures/prompts/openssh-*.txt` (committed recorded fixtures), `scripts/bench.sh`, `scripts/e2e-local.sh` (NFR-12), `docs/security-inspection.md` (FR-43 to FR-46, FR-48 macOS, FR-70 to FR-72 askpass inspection results, NFR-06, NFR-10)    Must not touch: `src/**` (a defect found here is reported to the orchestrator and fixed in the owning task), `.github/**`, `e2e/**`
- Context: Closes the loop with a real client and server and proves the one-attempt guarantee against sshd logs. Uses the container contract of A5. nyckel runs with the fake backend (spec E2E environment). `canary_sweep.rs` aggregates the canary guard of T-02 across the whole suite (SC-66).
- Acceptance criteria (verifiable):
  - [ ] SC-78: `--pass router -p 2201 admin@localhost echo ok` prints `ok\n`, exit 0, the sshd-pw log has exactly one `Accepted password for admin`; SC-79: entry holds `wrong-pw`: exit 255, the log has exactly one `Failed password for admin`, fake backend read count 1
  - [ ] SC-80: wrong password against sshd-ki: exactly one `Failed keyboard-interactive/pam for admin` line, zero `Failed password for admin`, ssh terminated by SIGTERM (status 143), stderr contains `aborting connection`; SC-81: generic mode `scp -P 2201 /etc/hostname admin@localhost:/tmp/x` with a wrong password: exactly one `Failed password for admin` and scp exits non-zero
  - [ ] SC-82: `-J jumpuser@localhost:2203 -p 2201 admin@localhost true` with `SSH_ASKPASS` printing `jump-pw-1`: exit 0, sshd-jump log has one `Accepted password for jumpuser` and no failed attempt, sshd-pw log has one `Accepted password for admin`, fake backend read count 1; SC-83: 1023-byte password for `longuser` exit 0
  - [ ] SC-84 with the 8.4p1 client first in `PATH`: `--pass router -p 2202 admin@localhost true` exit 0, read count 1, and the recorded fixture lists the keyboard-interactive password prompt without a `(user@host) ` prefix; SC-85: one fixture file per client version and server (`openssh-<version>-sshd-pw.txt`, `-sshd-ki.txt`) with each prompt, hint and expected BR-03 class; committed fixtures run through the T-07 classifier test (NFR-07, SC-27)
  - [ ] SC-66 / NFR-03: after the full fake-backend suite, the canary occurs in no recorded argv, environment, nyckel stderr, and in no file under the tests' `HOME`, `TMPDIR`, `XDG_RUNTIME_DIR` except the fake state file, and on stdout only in askpass runs that are releases (`cargo test --features test-backend --test canary_sweep`)
  - [ ] `scripts/bench.sh` runs 50 consecutive wrapper pre-exec runs and 50 askpass releases on macOS with the native backend and prints p95; targets <= 150 ms (NFR-01, NFR-02 are Should: a miss is reported as a finding, not a failure); `scripts/e2e-local.sh` runs SC-78 to SC-83 with the local OpenSSH against the container (NFR-12, release checklist)
  - [ ] `docs/security-inspection.md` records the inspection of every output and process-spawn path for FR-43 to FR-46 and the dependency-tree review for NFR-10, each with file/line references
  - [ ] Error/boundary: when the E2E environment is not up, the E2E target is `#[ignore]` and reports that reason; it is never reported as passed
- Verification: with Docker: `e2e/run.sh up && NYCKEL_E2E=1 cargo test --features test-backend --test e2e -- --ignored; e2e/run.sh down`; `cargo test --features test-backend --test canary_sweep`; `scripts/bench.sh` (macOS dev box); nightly job for 8.4p1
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
| BR-09 | all tasks (each verifies its codes and the `nyckel: ` prefix rule) | per-scenario exit-code assertions |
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
- 2026-12-11: T-04 done, merged (badfa2c, cb71d26). qa-verifier CONDITIONAL: 9 native tests run only on CI macOS (NYCKEL_NATIVE_TESTS=1); F-1 in-process default-keychain assert and F-2 no-blank-restore fixed in cb71d26 and re-checked. Residual: Security.framework CFData copies not zeroed (FR-47 scope). Cargo.lock regenerated on merge.
- 2026-12-11: T-06 done, merged (2eb5f87, 8b457e0, 7ea04b4). Verifier FAIL -> fixed B1 (1023-byte pw via perl crypt), B2 (NYCKEL_NATIVE_TESTS=1), B3 (single keychain setup in T-04 guard), B4 (native skip guards removed; e2e/nightly guards marked TODO(T-12)); N1 broken getpwnam probe removed, 256-byte negative login added (re-checked: shellcheck/actionlint clean). CONDITIONAL: Docker build, probe, 8.4p1 Linux build and every CI job unrun (EG-1).
- 2026-12-11: T-05 done, merged (62c5076, 1009a6c). qa-verifier CONDITIONAL: native tests + Linux unit tests run on Linux CI only; B1 panic->Unavailable via catch_unwind (requires panic=unwind; do not set panic=abort), B2 non-unix: bus addresses rejected (NFR-10), B3 FDO AccessDenied mapped; fixes self-checked. Cargo.toml/lock conflict with T-04 resolved by union + regenerate; 1.85 --locked check ok.
- 2026-12-11: T-02 done, merged (521aafa). qa-verifier CONDITIONAL: Linux runtime of FAKE_SSH_NON_DUMPABLE/DELETE_OWN_EXE, /proc parsing, openpty on CI. Low: QA-1 non-dumpable selftest fails if CI runs tests as root (keep tests non-root), QA-2 canary skips unreadable files / follows dir symlinks, QA-3 malformed !count lines. After merge: 184 tests pass, clippy clean (macOS + Linux target). G1 complete.
- 2026-12-11: T-08 done, merged (5d1fd1e, d0b32da). qa-verifier CONDITIONAL (11/11 AC on host). B-1 SC-26 now asserts askpass ran once + read count 1; B-4 grandchild kill asserted. NOTE for T-09: SC-26 uses a shell ssh stand-in that binding will delegate, so its read-count assertion will break; switch it to fake-ssh with a new FAKE_SSH_EXIT knob. NOTE for T-09: re-cover askpass-level failures under locked/unavailable/foreign stores (pre-flight now stops the wrapper earlier). procinfo dead_code allow to be removed in T-09.
- 2026-12-11: T-07 done, merged (7b38b7a, 82d2a71, 943ceda, 0f5f245). qa-verifier CONDITIONAL (8/8 AC on host; 43 adversarial prompts matched BR-03). Fixed: integration with T-08 (tests set SSH_ASKPASS, not NYCKEL_ORIG_ASKPASS), F-1 echo-restore race (watch before tcsetattr), F-3 registry 64 slots + error instead of panic. SPEC GAP (sync REQS at end): delegated terminal answers > 1023 bytes are refused (exit 1) per C-07/BR-07 rationale; FR-27 does not state it. NOTE for T-09: register the release-path secret with the signal guard (FR-70/72 end to end); tests/classify.rs routes password prompts via wrapper + fake-ssh and must keep passing.
- 2026-12-11: SAFETY NOTE: during T-11 verification the qa-verifier ran a binary built without test-backend once, which reached the real macOS keychain backend; it returned "backend unavailable" (exit 5), nothing was written. Future verifier prompts must require `--features test-backend` binaries and NYCKEL_TEST_BACKEND for every manual run.
- 2026-12-11: T-11 done, merged (bf9df4c, bdd02cf). Verifier FAIL -> fixed BUG-1 (1023+CRLF accepted), BUG-2 (CR at EOF kept, exit 8 per FR-64); self-checked with test-backend build. Native CLI assertions for SC-64/65/86/87 now exist behind NYCKEL_NATIVE_TESTS (CI only). Accepted/advisory: secret is read before backend checks (user types it before exit 7/4/5; no spec order; CreateOnly avoids TOCTOU); brief unregistered Secret copy before backend write (same pattern as askpass, FR-70 window) -> security audit.
- 2026-12-11: FLAKE observed after T-11 merge: tests/fixtures_selftest/ssh.rs reader_stops_at_1023_bytes_and_closes_the_pipe failed once (askpass_stdout assert, line 142) in 1 of 5 full parallel runs; passes 6/6 alone. Fix after T-09 merge (debugger).
- 2026-12-11: T-09 done, merged (aa3bf9b). qa-verifier CONDITIONAL (11/11 mutants killed; SC-35 one-release already holds via O_EXCL). Notes a-e handled. Abort is a stub (exit 1, TODO(T-10)). Fixed inline: chain.rs/release_binding.rs comments (N steps = N-1 chain processes). SPEC SYNC pending: SC-46 should say chain 65, SC-74 chain 64. Residual: unregistered Secret between backend read and ProtectedLine copy (cores off, _exit) -> state in FR-70 inspection note. 3 full runs green after merge.
- 2026-12-11: Flake fixed, merged (936d365): root cause SIGPIPE race in the test stub (writer killed after reader closed at 1023 B -> empty answer per C-07), not the reader; stub now ignores SIGPIPE and writes until EPIPE; +2 regression tests (chunked reads, SIGPIPE path). 0/3000 and 0/150 failures after. RISK for CI: pty::signals_reach_the_program_and_its_trap_output_is_recorded fails when the test runner has no controlling tty (seen in background jobs) -> check on GitHub Actions (no tty) in T-12/CI.
- 2026-12-11: T-10 done, merged (b5598ce, 5024b08). qa-verifier CONDITIONAL; F-1 exit status now asserted via run_abort() unit tests (final process::exit unobservable: ssh is dead), F-2 stdout-closed-without-write proven by integration tests with FAKE_SSH_SIGTERM=catch (mutants exit(0) and write("\n") now fail), F-4 SC-71 upper bound 10 s, pre-5.3 kernel kill(pid) fallback documented. 3 full runs green after merge.
- 2026-12-11: T-12 done, merged (f8ab6b9, ac6e97c). qa-verifier CONDITIONAL: E2E SC-78..85 compile-checked, fail loudly without env; SC-66 canary sweep PASS (2 planted leaks caught); pty CI fix = reset ignored signal dispositions in child; workflow guards removed. BUG-1 sshd log 0600 fixed in 010bffa. F-3 kbd-int method forced and asserted, F-4 static guard ignores comments. OPEN: commit nightly prompt fixtures (tests/fixtures/prompts/openssh-*.txt) after first nightly; run scripts/bench.sh (NYCKEL_BENCH_NATIVE=1, touches login keychain) by the user. All 12 tasks implemented.
- 2026-12-11: Final audits: code-reviewer 0 blocker/0 major/7 minor; code-quality 90% (all >=4); test-quality 87% est. (all >=4); security 0 crit/0 high/3 medium. Spec synced to v1.4 (80c1d9a). cargo-deny CI merged (ac0acae): advisories/bans/licenses/sources ok; 3 unmaintained zbus 5.x split-crate notices (RUSTSEC-2026-0370/0371/0372) ignored with reasons until zbus 6 (blocked by MSRV 1.85). OPEN: project license (Cargo.toml has none; deny.toml clarify workaround). Cleanup round 1 (security/correctness) in progress; round 2 (quality) after.
- 2026-12-11: Final rounds done. Cleanup 1 (security), cleanup 2 (quality), gap round, final code round (E-45 abort, BR-21 display in abort, signal blocking during abort FR-93, SIGTERM to ssh on release-state signal FR-94/A-21). Spec synced v1.4->v1.8; final audit 33/40 (5,4,3,4,4,4,4,5), READY, P3 Atomic=3 (14 compound FRs) accepted for v0.1. Final qa-verifier (b713744): CONDITIONAL, 0 high/medium; after final round 500 tests x2 green. Ready for Gate C.
- 2026-12-11: Gate C approved by user: local main created from feat/ssh-pass-v0.1 (nothing pushed; no remote).


---

## Plan: nyckel v0.2 host mapping and binding          spec: REQS.md (v2.0, ready, Gate A 2026-12-11, commit 6905712)   planned: 2026-12-11   status: planned

Scope: the v0.2 delta of spec 2.0 on top of the finished v0.1 code (v0.1 plan above is kept unchanged; its 12 tasks are done). Delta = FR-103..FR-185, BR-04 g, BR-09, BR-11, BR-12, BR-14, BR-19, BR-21 h, BR-24..BR-38, E-49..E-67, NFR-16..NFR-18, SC-109..SC-157 (and SC-04 row removal), and the 10 contract changes of the Problem Statement (the request named 1-9; change 10, the record check before the host check, is included).

### Assumptions / open risks
Assumptions
- V2-A1. Same crate and branch family as v0.1 (edition 2024, MSRV 1.85). New work lands on a new branch from `main`, one worktree per parallel task (`git worktree add --no-track`), orchestrator merges.
- V2-A2. Module layout (fixes file ownership; V2-01 creates every new file as a compiling stub, as T-01 did in v0.1):
  `src/cli.rs` (BR-26 forms, `Options{verbose,dry_run}`, new `Mode::{Mapping, Explain}`), `src/config.rs` + `src/config/{load,schema,pattern,binding_data}.rs` (BR-25, BR-28, BR-29, BR-30, BR-31, DN-12), `src/destination.rs` (BR-27, DN-13), `src/preflight.rs` + `preflight/probe.rs` (returns a `Plan`: ssh path, entry, rule, destination, binding rules, command words), `src/wrapper.rs`, `src/explain.rs`, `src/report.rs` (BR-36), `src/debug.rs` (BR-35 writer), `src/display.rs` (BR-21 display form, moved out of `delegate.rs`), `src/procinfo/args.rs` + `procinfo/{linux,macos}.rs` (DN-11), `src/records.rs` (adds `lookup`), `src/askpass.rs`, `src/binding.rs`, `testbins/{fake_ssh,ssh_runner}.rs`.
- V2-A3. Dependencies: V2-01 alone edits `Cargo.toml` (one TOML crate chosen by spike S1, `[[bin]] ssh-runner` with `required-features = ["test-backend"]`), `Cargo.lock` and `deny.toml`. Any later task that needs another dependency stops and reports (orchestrator decides). No new dependency may open a network socket (NFR-10).
- V2-A4. Backend label for the `backend:` report line (BR-36 item 7) is a free function `backend::label()` (`macOS Keychain`, `Secret Service`, `test`), not a change of the `Backend` trait (A3 of v0.1 stays fixed).
- V2-A5. Split FRs FR-103..FR-119, FR-174..FR-183 are mostly covered by existing v0.1 tests (checked by grep of scenario ids and test names on 2026-12-11): FR-103 SC-22 (`tests/wrapper_preflight.rs`); FR-104 SC-09/SC-10 (`tests/wrapper_args.rs`); FR-105 SC-30/SC-72 (`tests/release_records.rs`, `src/abort/tests.rs`); FR-106 SC-69 (`tests/release_delivery.rs`); FR-107 SC-31/SC-32 (`tests/abort_*.rs`); FR-108 SC-100/SC-105 (`src/askpass/tests.rs`, `src/delegate.rs`); FR-109 SC-41 (`tests/prompt_routing.rs`); FR-110 SC-52, FR-112 SC-60 (`tests/mgmt_basic.rs`); FR-111/177/178 SC-57 (`tests/mgmt_input.rs`); FR-116 SC-92 (`src/backend/linux.rs`, Linux CI); FR-117 SC-66 (`tests/canary_sweep.rs`); FR-118/FR-182 SC-106 (unit tests in `src/mgmt.rs`, unlabelled); FR-119 SC-102 (`tests/prompt_delegation.rs`); FR-183 SC-39; FR-179 SC-67. No new production code for these. Gaps found: (a) SC-109 / FR-113..FR-115 have only a unit test in `src/cli.rs`, no integration test with "no backend access, no prompt, no input" -> V2-01; (b) SC-104, SC-105, SC-106 exist as unlabelled unit tests -> relabel in the test names/comments only when a task touches that file (not a task of its own); (c) the `-v` row of SC-66 (canary sweep with `-v`) is new -> V2-08; (d) FR-174..FR-176 (no secret length, terminal answer or original-askpass output in a debug line) are new -> V2-08.
- V2-A6. The E2E scenarios of v0.2 are SC-142, SC-143, SC-154 and SC-155 (spec NFR-11/NFR-14 list all four; the request named three; SC-154 is included). They are `#[ignore]` + `NYCKEL_E2E=1` tests like SC-78..SC-85, run on CI only.
- V2-A7. NFR-16..NFR-18 are `Should` targets measured by the operator with the native Keychain on the macOS development machine; `scripts/bench.sh` is extended and checked statically; no agent executes it.
- V2-A8. Where the spec leaves a harness knob unnamed (environment variable names of the new fake-ssh `-G` options, `ssh-runner` flags beyond the spec's list), V2-02 chooses and documents them in the header comment of `testbins/fake_ssh.rs` (the existing style); later tasks use them as documented.
- V2-A9. Linux-only checks (live `/proc/<pid>/cmdline` read, SC-97 etc. already existing) are CONDITIONAL on Linux CI because the dev box is macOS; every such acceptance line says so.

Open risks
- V2-R1 (high) TOML crate: must build at MSRV 1.85, pass `cargo deny` (licences, bans, no network crate), give TOML 1.0 validation and a line number for "unknown key", "wrong type", `[[host]]` header and the 1001st rule (BR-28 g). Spike S1 first, inside V2-01. Fallback: parse with the crate and recover line numbers from byte offsets.
- V2-R2 (high) The host check (V2-08) is the security core: it must run before the record creation and the backend read, never run `ssh -G` for a second prompt (record check first, BR-32 g), fail closed, and keep E-14 aborts intact. Review focus for `code-reviewer`/`security-auditor` afterwards (not tasks).
- V2-R3 (medium) macOS `KERN_PROCARGS2` parser (DN-11) is only verified by the spec; V2-04 checks it live against a spawned fake-ssh on the dev box (read-only sysctl, safe) and against synthetic buffers.
- V2-R4 (medium) E2E SC-143 depends on `ssh -G` canonicalisation and a resolver entry for `target.e2e.test` that exists only on CI; SC-142/154/155 depend on the real OpenSSH reading its own arguments (C-19, C-20). None can be run locally, so the first CI run may need one fix round (budgeted in V2-10/V2-11).
- V2-R5 (medium) Performance (NFR-16..18): mapping mode adds a second child process (`ssh -G`) and the host check adds argument read + `ssh -G` per prompt. Measured only by the operator on the dev machine; a miss is a FINDING (Should).
- V2-R6 (medium) V2-08 is the largest task. If it exceeds one agent context, the agent reports and the orchestrator decides; the natural cut is (record lookup + host check core) vs (debug lines, docs/security-inspection.md). The plan is at the 12-task budget.
- V2-R7 (low) Migration of the v0.1 generic-mode tests (contract change 2) touches about 8 test files; done once in V2-02, before the product enforces E-58 (V2-07), so the suite stays green at every merge.

### Definition of Done (all tasks)
- code formatted (`cargo fmt --check`) and linted (`cargo clippy --all-targets --features test-backend -- -D warnings`), also `cargo clippy -- -D warnings` for default features; builds; task acceptance criteria verified by qa-verifier; unit tests for new logic to the test-quality tier; no skipped or weakened tests (a test that needs a gate is `#[ignore]` with the gate named, never deleted); no new warnings; docs/config updated; no secrets committed; every stderr diagnostic that nyckel determines itself starts with `nyckel: ` (BR-09, BR-21 h); no task prints, logs or records a secret, its length, a terminal answer or original-askpass output (FR-43..FR-46, FR-163, FR-174..FR-176); no value from the config file appears in a diagnostic (BR-28 g).
- SAFETY (binding for every engineer, verifier and orchestrator step; repeated in each agent prompt):
  1. Never touch the real keychain or Secret Service. Only a build with `--features test-backend` may be executed, and the binary must contain `NYCKEL_TEST_BACKEND` (`strings <bin> | grep -c NYCKEL_TEST_BACKEND` non-zero) before it runs.
  2. Every manual run and every test run uses a separate target directory: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend` (never plain `cargo test`, which would leave a binary without the fake backend in `target/debug`). `cargo build --release` (default features) is allowed only as a build; the release binary is never executed.
  3. Never run native or E2E or strace tests locally: no `--ignored`, no `--include-ignored`, no `tests/native_*.rs`, no `--test e2e`, no `scripts/bench.sh`, no `scripts/e2e-local.sh`, no `e2e/*.sh` that starts containers. These run on CI or by the operator.
  4. Engineers do not commit, push, tag or change git config. The orchestrator commits after verification.
  5. Test code only creates files under its own temporary directory; `HOME`, `XDG_*`, `TMPDIR` are always set to sandbox paths (the `Sandbox` helper does this); no test reads or writes the operator's `~/.config/nyckel`.

### Execution order
Walking skeleton: V2-01 (spike S1 for the TOML crate, CLI forms of BR-26, mapping mode end to end for one exact rule through fake-ssh `-V`/`-G`).
Parallel groups (file sets disjoint inside a group; recommend at most 4 concurrent worktrees):
- G0 {V2-01, V2-05}: V2-05 is README only.
- G1 {V2-02, V2-03, V2-04} after V2-01 (V2-02 also after V2-05 because it adds the README check test). Disjoint: V2-02 = `testbins/**`, `tests/**` support and migrated tests; V2-03 = `src/config*`; V2-04 = `src/procinfo/**`.
- G2 {V2-06} after V2-02, V2-03 (alone: owns `preflight.rs`, `wrapper.rs`, `destination.rs`). V2-04 may still be running.
- G3 {V2-07} after V2-06 (same files).
- G4 {V2-08, V2-09} after V2-07 (V2-08 also after V2-04). Disjoint: V2-08 = `askpass.rs`, `binding.rs`, `records.rs`, `docs/security-inspection.md`; V2-09 = `explain.rs`, `report.rs`, `backend/**`.
- G5 {V2-10, V2-11, V2-12} after V2-08 and V2-09. Disjoint: tests/e2e*, `.github/** e2e/**`, `scripts/bench.sh`.
Critical path: V2-01 -> V2-02 -> V2-06 -> V2-07 -> V2-08 -> V2-10 (V2-03 joins at V2-06, V2-04 at V2-08, V2-09 at V2-10).
Sequential-only chain on `src/preflight.rs` and `src/wrapper.rs`: V2-01 -> V2-06 -> V2-07 (-> V2-09 for the dry-run hook already left by V2-07). On `src/askpass.rs`: V2-08 only (v0.1 owners are done).
Spikes (output is a decision record, no production code): S1 inside V2-01 (`docs/decisions/toml-parser.md`).

### Tasks

#### V2-01 — Walking skeleton: spike S1 (TOML crate), BR-26 argument forms, mapping mode end to end for one exact rule          [x] done
- Type: skeleton (includes spike S1)
- Requirements: FR-01, FR-02, FR-03, FR-04, FR-120..FR-124, FR-113..FR-115, FR-125 (success path), FR-126 (exact rule), BR-12, BR-26, BR-38, BR-09 (codes 9, 10, 11), E-01 (narrowed), E-49, E-50, E-51; scenarios SC-04 (rows `foo`, `get router` removed), SC-05, SC-103, SC-109, SC-111, SC-112, SC-110 row 1; contract changes 1, 7
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G0
- Depends on: none
- Files owned (may modify): `Cargo.toml`, `Cargo.lock`, `deny.toml`, `docs/decisions/toml-parser.md`, `src/cli.rs`, `src/main.rs`, `src/error.rs`, `src/wrapper.rs` (mapping branch only), creates compiling stubs of every new file in V2-A2 (`src/config.rs`, `src/config/*.rs`, `src/destination.rs`, `src/explain.rs`, `src/report.rs`, `src/debug.rs`, `src/display.rs`, `src/procinfo/args.rs`, `testbins/ssh_runner.rs`) and thin real versions of `src/config.rs` (location BR-25, read, parse, schema keys, first exact match) and `src/destination.rs` (success path of BR-27 c), `testbins/fake_ssh.rs` (only `-G` with the default resolution), `tests/common/mod.rs` (`Sandbox::write_config`, `Sandbox::catch_all_config(entry)`, `XDG_CONFIG_HOME` set to a sandbox directory), `tests/wrapper_args.rs` (SC-04 rows removed; its generic-mode test gets the catch-all config), `tests/mapping_basic.rs` (new).    Must not touch: `.github/**`, `REQS.md`, `README.md`, `scripts/**`, `src/askpass.rs`, `src/binding.rs`, `src/records.rs`
- Context: Proves toolchain (new dependency, MSRV, deny), the new dispatch and the whole mapping path (`ssh -V`, config, `ssh -G`, exec) before any variant work. Spec: Primary flow mapping mode steps 1-4, BR-14 mapping column, BR-26, BR-38. Later tasks own the complete config, destination and pre-flight code.
- Acceptance criteria (verifiable):
  - [ ] S1: `docs/decisions/toml-parser.md` names the crate and exact version, shows `cargo +1.85.0 check` result (or "not run: toolchain missing"), `cargo deny check` result, `cargo tree` with no networking crate, and the method for line numbers of keys and `[[host]]` headers (BR-28 g)
  - [ ] Given NYCKEL_ENTRY unset, when `nyckel <args>` runs for the SC-111 table (11 rows), the SC-04 rows (`--pass`, none, `--help extra`), then exit 2, stderr starts with `nyckel: <reason>\nUsage:` with the BR-38 reason, fake-ssh records no invocation (not even -V), backend operation count 0
  - [ ] Given `nyckel add`, `set`, `rm` (no entry name) with NYCKEL_ENTRY unset, then exit 2 with reason `<command> takes exactly one entry name`, no backend access, no prompt written, no input read; with NYCKEL_ENTRY=router and orig-askpass, `nyckel add` is a prompt (SC-103, SC-109)
  - [ ] SC-112: `NYCKEL_ENTRY=router`, `nyckel myhost` runs askpass mode and delegates; fake-ssh records no invocation
  - [ ] Unit table of every argument form of BR-26 (a to e and the usage-error list) including `-vv admin@h` and `-v admin@h -v` (nyckel option only in leading position); `-h`/`-V` followed by an argument is E-01
  - [ ] SC-110 row 1: config with rule `match = "admin@h"`, `entry = "router"` (mode 0600), `nyckel admin@h` makes fake-ssh record `-V`, then `-G admin@h`, then a connecting run with argv[1..] = `-o NumberOfPasswordPrompts=1 admin@h` and `NYCKEL_ENTRY=router`; with no `-v` no stderr line starts with `nyckel: debug: `
  - [ ] `nyckel --help` usage text lists mapping mode, `explain`, `-v`, `--dry-run`, `--pass`, `add` (SC-05, FR-04); exit codes 9, 10, 11 exist in `error.rs` (BR-09)
  - [ ] `cargo build --release` produces only `nyckel`; the existing suite still passes
- Verification: `CARGO_TARGET_DIR=target/tb cargo fmt --check && CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend && cargo deny check` (cargo-deny if installed, else reported as not run) and `cargo +1.85.0 check` when the toolchain is installed
- Gate: host    Risk/notes: V2-R1. The thin config and destination code is replaced inside their files by V2-03 and V2-06, not duplicated. If the CLI part pushes this task beyond one context, split CLI forms out (orchestrator decision, would be a 13th task). The wrapper keeps the BR-14 order (version, config, `-G`, existence) from the start so later tasks only fill steps.

#### V2-02 — Test infrastructure: fake-ssh `-G` knobs, ssh-runner, config fixture, migration of the v0.1 generic-mode tests, README check          [x] done
- Type: enabling (supplies every fixture of the spec's "Test fixtures" section for v0.2; verified by fixture self-tests; migration keeps the v0.1 suite green)
- Requirements: none directly (enables SC-110..SC-157, NFR-04); contract change 2 (tests); scenario SC-153 (test written here, passes once V2-05 has landed); fixtures of the Acceptance Criteria section "fake-ssh with -G", "ssh-runner", "Config file"
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G1
- Depends on: V2-01, V2-05
- Files owned (may modify): `testbins/fake_ssh.rs`, `testbins/ssh_runner.rs`, `testbins/support.rs`, `testbins/fake_scp.rs`, `testbins/fake_git.rs`, `tests/common/**`, `tests/fixtures_selftest.rs`, `tests/fixtures_selftest/**`, `tests/skeleton.rs`, `tests/wrapper_preflight.rs`, `tests/release/support.rs`, `tests/release_*.rs`, `tests/canary_sweep.rs`, `tests/prompt_*.rs`, `tests/abort/**`, `tests/abort_*.rs`, `tests/e2e_common/world.rs` (config file for generic mode only), `tests/readme_binding.rs` (new).    Must not touch: `src/**`, `Cargo.toml`, `tests/wrapper_args.rs` and `tests/mapping_basic.rs` (V2-01 owns them), `.github/**`, `README.md`
- Context: Every v0.2 scenario needs the harness knobs, and contract change 2 turns every v0.1 generic-mode scenario into a config-dependent one; doing both once, before the product enforces E-58, keeps every merge green. Spec: Acceptance Criteria preamble (fake-ssh with -G, ssh-runner, Config file).
- Acceptance criteria (verifiable):
  - [ ] fake-ssh with `-G` (and without `-V`) records argv, executable path, working directory and whether stdin is the null device, writes `host`, `user`, `hostname`, `port 22` lines and exits 0; default resolution exactly as specified (first non-option argument, value-taking options `-B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -P -p -Q -R -S -W -w`, user from `-l` or before the last `@` or `$USER`, hostname after the last `@` ASCII-lowercased); fixture self-tests cover each of these
  - [ ] each option works and has a self-test: destination table (argument -> user, hostname); exit status and stderr text; sleep before output; missing `user` or `hostname` line; empty value; 2 MiB stdout; kill itself with SIGKILL; extra line `MARKER-G`; second `user` line; hostname with CR; second table or exit 255 from the second `-G` invocation on; the count of `-G` invocations is observable by tests
  - [ ] fake-ssh records the file type of its descriptors 0, 1, 2 (SC-150 needs "null device") and keeps the existing v0.1 options unchanged
  - [ ] `ssh-runner [--wait <file>] [--chdir <dir>] [--unset <VAR>] [--set <VAR>=<value>] [--exe <path>] <args> [--next <args>]...` starts `ssh` through `PATH` (or `--exe`) once per argument group, one after another, waits for each, `--wait` blocks until the file exists; self-tests for every flag
  - [ ] `Sandbox` helpers: `write_config(text)` (mode 0600, `XDG_CONFIG_HOME` = sandbox dir), `write_config_mode(text, mode)`, `catch_all_config(entry)`; `canary_findings` scan also covers the config directory
  - [ ] every v0.1 test that runs generic mode (`tests/skeleton.rs`, `tests/wrapper_preflight.rs` generic rows, `tests/release/support.rs::generic` and its users in `release_binding.rs`, `release_records.rs`, `canary_sweep.rs`, `tests/e2e_common/world.rs::generic`) runs with the catch-all config of its `--pass` entry (SC-11, SC-24, SC-25, SC-34, SC-46, SC-48, SC-66, SC-74, SC-81); the suite passes unchanged in outcome; no test asserts anything weaker than before
  - [ ] `tests/readme_binding.rs` (SC-153): README.md contains the text of BR-37 exactly (LF normalised; the expected text is a committed constant copied from REQS.md BR-37) and no heading "Generic mode (`--`): trusted commands only"
- Verification: `CARGO_TARGET_DIR=target/tb cargo fmt --check && CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend` (Linux-only fixture options: CONDITIONAL on CI, as in v0.1)
- Gate: host (Linux runtime CONDITIONAL)    Risk/notes: V2-R7. The fixtures must not use `src/` (v0.1 rule). Keep each knob a documented environment variable in the `fake_ssh.rs` header. `-G` invocations must never run askpass or start children.

#### V2-03 — Config file: location, checks, schema, patterns, first-match selection, binding data encoding, warning predicate          [x] done
- Type: slice (library plus end-to-end through the mapping path of V2-01)
- Requirements: FR-132 (config part), FR-134..FR-139, BR-25, BR-28, BR-29, BR-30, BR-31, BR-34 (encoding), DN-12, FR-171 (predicate only), E-55, E-56, E-57; scenarios SC-115, SC-116, SC-117, SC-120, SC-141
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G1
- Depends on: V2-01
- Files owned (may modify): `src/config.rs`, `src/config/**`, `tests/config_file.rs` (new; SC-115, SC-116, SC-120 integration)    Must not touch: `src/preflight*`, `src/wrapper.rs`, `src/askpass.rs`, `testbins/**`, `tests/common/**` (uses V2-01/V2-02 helpers; a missing helper is reported, not added)
- Context: The config is the data model for mapping, binding and reports; its checks are security-relevant (A-38 c). Spec: BR-25, BR-28, BR-30, BR-31, DN-12, DN-15.
- Acceptance criteria (verifiable):
  - [ ] BR-25 location: SC-120 four rows (XDG set, XDG unset with HOME, relative XDG ignored, nothing set -> exit 9 with "no config file location")
  - [ ] SC-115: missing file and symbolic link to a missing file are "no config file" (exit 9 with "(file not found)", then `--pass router` run works)
  - [ ] SC-116: all 17 rows as written (modes 0620/0602/0000/0400, directory, FIFO without writer returns within the test timeout with "not a regular file", 65537-byte file, byte 0xFF, TOML error at `<P>:3: not valid TOML`, unknown key with neither key name nor value in stderr, empty/invalid `match`, bad entry name, `default = 5`, 1001 rules, symlink to 0600 file accepted, empty file -> exit 9); exit-10 rows show fake-ssh recorded no `-G`, no connecting run, backend operation count 0, stderr never contains `canary-7f3a9c`
  - [ ] SC-117 unit rows (501/0600 accepted, 0/0444 accepted, 502/0644 "not owned by you or root", 0/0664 "writable by group or others") through an injected file status; open uses `O_RDONLY|O_NONBLOCK|O_CLOEXEC`, checks `fstat` of the opened descriptor (DN-15), reads at most 65537 bytes
  - [ ] BR-28 g diagnostic table: every `<reason>` text of the table, `nyckel: <path>:<line>: <reason>` where a line exists; the line of the first invalid UTF-8 byte; the line of the 1001st `[[host]]` header
  - [ ] SC-141 unit: all 13 rows of BR-30 including `caf?` vs `café`, user bytes 0xFF, `admin@10.0.0.*` vs `admin@10.0.0.1.attacker.example` (match); `alice@corp@h` splits at the last `@`; case rules (user case-sensitive, host ASCII-folded only)
  - [ ] BR-29 selection (first match, then `default`, else none) and BR-31 `is_bound(binding_rules, entry, destination)` (first matching rule decides) as pure functions with unit tests, including the catch-all rule and "an earlier rule names another entry"
  - [ ] DN-12 encode/decode round trip; rejection of a value not starting with `1`, a record without TAB, an entry name violating BR-02, a pattern violating BR-28 f; maximum size bound test
  - [ ] FR-171 predicate `needs_wildcard_warning(pattern)` unit-tested on the SC-148 table (`10.0.0.*`, `admin@10.0.0.*`, `*corp.example` true; `admin@10.0.0.7`, `*.corp.example`, `db*.corp.example`, `admin@*` false)
  - [ ] no value from the file appears in any diagnostic (canary strings in key and value positions)
- Verification: `CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend config`; the SC-116 mode-0000 row runs as a non-root user
- Gate: host    Risk/notes: V2-R1. The file-status injection seam is required by SC-117 (unit (design)). Tests that run as root (CI container) must skip the mode-0000 row loudly, not silently.

#### V2-04 — Process argument readers for Linux (`/proc/<pid>/cmdline`) and macOS (`KERN_PROCARGS2`)          [x] done
- Type: slice (platform library with unit seams and one live check per platform)
- Requirements: BR-33, DN-11, E-60 (cause strings only); scenario SC-140
- Agent: rust-engineer    Priority: P1    Size: S    Parallel group: G1
- Depends on: V2-01
- Files owned (may modify): `src/procinfo/args.rs`, `src/procinfo/linux.rs`, `src/procinfo/macos.rs`, `src/procinfo/mod.rs`, `src/procinfo/tests.rs` (new if needed), `tests/procinfo_args.rs` (new)    Must not touch: everything else
- Context: The host check (V2-08) needs R's argument list from the operating system (A-29, C-20); this isolates the only platform-specific code and its parsers. Spec: BR-33, DN-11, SC-140.
- Acceptance criteria (verifiable):
  - [ ] SC-140 all 7 rows through injected query results: Linux `ssh\0-p\0` `2222\0h\0` -> `["ssh","-p","2222","h"]`; `ssh\0\0h\0` -> `["ssh","","h"]`; empty cmdline -> unreadable; macOS argc 3 buffer with executable path, NUL padding, argv, environment -> `["ssh","","h"]`; macOS with only 2 of 3 strings -> unreadable; query error EINVAL -> unreadable; parent PID after the read is 1 instead of R -> unreadable with cause `ssh process is gone`
  - [ ] causes are the strings the host check prints: `cannot read the arguments: <OS error>` and `ssh process is gone` (BR-32 d)
  - [ ] the macOS parser compiles and is unit-tested on Linux and macOS (`cfg(any(target_os = "macos", test))`, as `procinfo/linux.rs` already is); `getppid()` is compared with R after the read on both platforms
  - [ ] live check, no mocks: a test spawns the compiled fake-ssh (sleeping, with arguments `-p 2222 admin@h`) as a child of the test and reads its argument list through the real query, expects argv[1..] equal; also an argument that is the empty string and one with a space. macOS: runs on the dev box (read-only `sysctl`); Linux: CONDITIONAL on CI
  - [ ] argument bytes that are not valid UTF-8 are preserved as `OsString`
- Verification: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend procinfo` plus the full suite
- Gate: host (Linux live read CONDITIONAL on CI)    Risk/notes: V2-R3. The read must tolerate argument areas larger than `KERN_ARGMAX` failing with an error rather than panicking. No `unsafe` outside the single syscall wrapper per platform, with a SAFETY comment.

#### V2-05 — README: generic-mode section of BR-37          [x] done
- Type: docs
- Requirements: FR-165, BR-37; scenario SC-153 (checked by the test of V2-02)
- Agent: docs-writer    Priority: P1    Size: S    Parallel group: G0
- Depends on: none
- Files owned (may modify): `README.md`    Must not touch: everything else
- Context: Contract change 2 and A-05 replace the v0.1 "trusted commands only" text. The README text is normative: BR-37 gives it verbatim.
- Acceptance criteria (verifiable):
  - [ ] README.md contains the BR-37 section exactly as in REQS.md (heading, all three paragraphs, line breaks as shown) in the place of "Generic mode (`--`): trusted commands only"; no heading with the old title remains
  - [ ] the sentence "Binding the entry to a host is planned for v0.2" and the old paragraph are gone; the rest of the README (build and test notes, developer note on the fake backend, licence) is unchanged
  - [ ] no other new claim about behaviour is added (additional usage docs are out of this task)
- Verification: byte comparison of the README section with the fenced `markdown` block of BR-37 in REQS.md (for example with `diff` on the two extracted line ranges); once V2-02 has landed, `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test readme_binding`
- Gate: host    Risk/notes: none. The `known_hosts` advice stays exactly as written (A-38 e).

#### V2-06 — Mapping mode: `ssh -G` destination, entry selection, pre-flight, debug lines          [x] done
- Type: slice
- Requirements: FR-07 (unchanged), FR-08, FR-09, FR-13, FR-56, FR-125..FR-133, FR-136, FR-139, FR-140, FR-158, FR-162, FR-164, FR-172, BR-11, BR-14 (mapping column), BR-21 h, BR-27, BR-29, BR-35 a, E-09 (rule or default entry), E-52, E-53, E-54, E-63 (debug writer unit); scenarios SC-110, SC-113, SC-114, SC-118, SC-119, SC-121, SC-122, SC-123 (wrapper part), SC-128, SC-148 (`-v` row)
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G2
- Depends on: V2-02, V2-03
- Files owned (may modify): `src/destination.rs`, `src/preflight.rs`, `src/preflight/**`, `src/wrapper.rs`, `src/debug.rs`, `src/display.rs`, `src/delegate.rs` (only: move `display_safe`/`display_one_line` to `display.rs`, re-export), `tests/mapping_*.rs`, `tests/destination.rs`    Must not touch: `src/config*` (reads its API), `src/askpass.rs`, `src/explain.rs`, `src/report.rs`, `testbins/**`, `tests/common/**`
- Context: Completes the mapping path: destination through `ssh -G` with its timeout and failure causes, entry selection, existence check, and the BR-35 a debug lines. Spec: BR-14, BR-27, BR-29, DN-13.
- Acceptance criteria (verifiable):
  - [ ] SC-110 four rows: `-G` argv[1..] = `-G` + ssh args; connecting argv = `-o NumberOfPasswordPrompts=1` + ssh args unchanged (`-p 2222 admin@h uptime`, `-vv admin@h`, `-v admin@h -v`); `NYCKEL_ENTRY=router`; debug lines only in the `-v admin@h -v` row (the third `-v` is ssh's)
  - [ ] SC-113 seven rows (the first-match order, case rules, `alice@corp`, default, counter-example `10.0.0.7.attacker.example`): connecting fake-ssh records the entry; backend exists count for that entry is 1 and read count 0 for every entry
  - [ ] SC-114: three rows (`admin@h`, `foo`, `get router`) exit 9, stderr contains `nyckel: no entry for <destination> in `, backend operation count 0, no connecting fake-ssh; missing file adds ` (file not found)`; no location gives `: no config file location`
  - [ ] SC-121 eight rows: exit 11 with `nyckel: cannot resolve the destination with ssh -G: ` + the cause of BR-27 d in its priority order; the timeout row exits within 7 s and the child no longer runs; backend operation count 0, no connecting run
  - [ ] SC-122: `-G` child's stdin is the null device; `MARKER-G` never reaches nyckel stdout
  - [ ] SC-118, SC-119: `--pass` never reads the config (syntax error, mode 0666) and runs no `-G`, also with `--dry-run` wiring prepared by V2-07 (this task covers the non-dry-run run); explicit entry wins over rule and default
  - [ ] SC-123 wrapper part: default entry is used, no `NYCKEL_BINDING` in the connecting environment, exactly one `-G` invocation; E-09: a matched rule whose entry does not exist exits 3 naming the entry, target not started
  - [ ] SC-128: `-v admin@h` stderr lines in the order `ssh:`, `config: <P>: 1 rules, no default`, `destination: admin@h`, `rule: <P>:1 admin@h`, `entry: router`, `host check: each password prompt`, `exec: `, all prefixed `nyckel: debug: `; only the debug lines are checked here (the `NYCKEL_VERBOSE=1` variable is V2-07); the `warning:` debug line directly after `rule:` for SC-148's `-v` row
  - [ ] unit: debug writer ignores write errors (FR-164) and writes only to stderr (FR-162); display form applied to path, pattern, user, hostname, cause (BR-21 h) with a control-character case
  - [ ] a failure at one pre-flight step prevents all later steps (config error before `-G`; `-G` error before the existence check)
- Verification: `CARGO_TARGET_DIR=target/tb cargo fmt --check && CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend`
- Gate: host    Risk/notes: `ssh -G` child: stdin `/dev/null`, stdout and stderr on pipes read concurrently, 1 MiB + 1 and 4 KiB caps, SIGKILL and reap at 5 s (DN-13). The `Plan` struct is the single source for exec, dry-run and explain (V2-07, V2-09).

#### V2-07 — Generic mode: binding data, refusals, verbose and descriptor contract, dry-run hook          [x] done
- Type: slice
- Requirements: FR-10 (dry-run exception hook), FR-18, FR-141, FR-142, FR-143, FR-159, FR-160, FR-168 (wrapper side), FR-169, BR-14 (generic column), BR-34 (writer), BR-35 a (generic lines `binding:`), FR-172 (binding lines), E-58, E-65, E-66; scenarios SC-17 (updated variable list), SC-130 (wrapper side), SC-132, SC-133, SC-150, SC-151, SC-152 (rows 1 and 2); contract changes 2, 4, 8, 9
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G3
- Depends on: V2-06
- Files owned (may modify): `src/preflight.rs`, `src/preflight/**`, `src/wrapper.rs`, `src/main.rs` (only a contingency call for FR-169), `src/fds.rs` (new, only if SC-150 fails with the std runtime alone), `tests/generic_*.rs` (new), `tests/wrapper_env.rs`    Must not touch: `src/config*`, `src/askpass.rs`, `src/explain.rs`, `src/report.rs`, `testbins/**`, `tests/common/**`
- Context: Generic mode must refuse to start when no rule names its entry, and every wrapper invocation with a matched rule or generic mode hands the binding data and the verbose marker to the target. Spec: FR-141..FR-143, FR-168, BR-34, FR-159, FR-160.
- Acceptance criteria (verifiable):
  - [ ] SC-132 two rows (only rule names `other`; no config file): exit 9, stderr contains `nyckel: entry 'router' is bound to no host in <P>` (no-location form per E-58), fake-scp not started, backend operation count 0
  - [ ] SC-152 rows 1 and 2 (`--pass other` with a rule for `router`; config holding only `default = "router"`): exit 9 and ssh-runner not started (row 3, the release to a catch-all destination, is verified by V2-08)
  - [ ] SC-133 four rows with `NYCKEL_BINDING=stale` in the operator environment: generic and mapping-with-rule give a non-empty value different from `stale` (mapping: the rules from the first up to and including the matched rule, FR-168); default entry and `--pass` plain mode have the variable removed
  - [ ] SC-17 updated: every variable except those of FR-11..FR-17, FR-67, FR-142, FR-143, FR-159, FR-160, FR-168 passes unchanged (FR-18); `NYCKEL_VERBOSE=1` set with `-v` and removed without it, also when inherited (SC-130 wrapper side, with `--pass`)
  - [ ] SC-150: started with descriptors 0, 1, 2 closed, the connecting fake-ssh records them as the null device and the config file is unchanged; if the std runtime alone does not guarantee it on a platform, `src/fds.rs` does it before any file is opened
  - [ ] SC-151 unit: exec failure E2BIG maps to exit 1 and message `scp: ` + the OS description; ENOMEM likewise (E-65)
  - [ ] `binding:` and `warning:` debug lines for generic mode (`binding: <path>:<line> <pattern>` per rule naming the entry, or `binding: none`), `exec:` line; `--dry-run` calls `report::dry_run(&plan)` (stub from V2-01) instead of exec and never starts the target (FR-155, hook only; behaviour is V2-09)
  - [ ] generic mode still replaces the process (same PID, FR-10) and passes arguments unchanged (SC-11)
- Verification: `CARGO_TARGET_DIR=target/tb cargo fmt --check && CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend`
- Gate: host    Risk/notes: the value of `NYCKEL_BINDING` is not a secret (A-11); keep the encoding in `config/binding_data.rs` (V2-03) and only call it.

#### V2-08 — Askpass host check: record lookup, argument read, `ssh -G`, first-match binding, abort and delegation paths          [x] done
- Type: slice (security core)
- Requirements: FR-20, FR-23, FR-105 (kept), FR-107, FR-135, FR-144..FR-149, FR-161, FR-163, FR-166, FR-167, FR-174, FR-175, FR-176, FR-184, FR-185, BR-04 g, BR-09 (relay note), BR-11, BR-24 (steps 3 and 4), BR-32, BR-33 (use), BR-35 b, E-14, E-18, E-24, E-59, E-60, E-61, E-62 (inspection), E-64, E-67; scenarios SC-129, SC-130 (askpass side), SC-134, SC-135, SC-136, SC-137, SC-138, SC-139, SC-144, SC-145, SC-146, SC-147, SC-152 (row 3), SC-156, SC-157, SC-66 (`-v` row), SC-148 (askpass row); contract changes 3, 5, 6, 8, 10
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G4
- Depends on: V2-02, V2-03, V2-04, V2-06, V2-07
- Files owned (may modify): `src/askpass.rs`, `src/askpass/**`, `src/binding.rs`, `src/binding/**`, `src/records.rs`, `src/records/**`, `docs/security-inspection.md`, `tests/hostcheck_*.rs` (new), `tests/canary_sweep.rs` (adds `-v` rows), `tests/release_binding.rs` (only the new rows)    Must not touch: `src/preflight*`, `src/wrapper.rs`, `src/config*`, `src/explain.rs`, `src/report.rs`, `testbins/**`, `tests/common/**`
- Context: At each password prompt of an ssh process in generic mode or in mapping mode with a matched rule, nyckel decides release, abort or delegation from the process's own arguments, never from the prompt. Spec: BR-32, BR-04 g, BR-24, FR-144..FR-149, FR-166, FR-167, FR-184, FR-185, A-26, A-29, A-42, A-43.
- Acceptance criteria (verifiable):
  - [ ] SC-134 four rows (`admin@good`, `bob@good`, `admin@SW.lan`, `admin@evil`) with the same prompt naming `admin@good`: answers `canary-7f3a9c`, `orig-answer` (with stderr `nyckel: entry 'router' is not bound to bob@good; prompt delegated`), `canary-7f3a9c`, `orig-answer`; read counts 1, 0, 1, 0; delegated rows leave no release record
  - [ ] SC-135: one run, two `ssh` processes, good gets the canary, evil gets `orig-answer`, nothing recorded for evil contains the canary, read count 1
  - [ ] SC-136 four rows (`-G` exits 255 with "bad config"; `-G` sleeps 30 s -> `timed out` within 7 s; `--unset NYCKEL_BINDING` -> `no binding data`; `--set NYCKEL_BINDING=garbage` -> `invalid binding data`): `orig-answer`, stderr `nyckel: cannot determine the destination of ssh process <R>: <cause>; prompt delegated`, read count 0
  - [ ] SC-137: the check runs R's own executable (a copy named `ssh` outside `PATH`) with R's arguments and working directory, stdin null; the connecting run gets the canary
  - [ ] SC-138: config rewritten after wrapper start does not change the result (binding fixed at start, E-64); askpass never reads the config (FR-135)
  - [ ] SC-139 five rows: `-G` invocation counts 1, 1, 0, 0, 2 and the listed answers; an other prompt never runs `-G` (FR-149); plain `--pass` has no host check
  - [ ] SC-144 three rows (mapping mode, binding data = rules up to and including the matched catch-all, second `-G` answer same / other / evil): answers canary, canary, `orig-answer` with the `not bound to admin@evil` line; 2 `-G` invocations each
  - [ ] SC-145 two rows: the second password prompt of an ssh process that already has a record aborts with `aborting connection`, no `cannot determine the destination` line, SIGTERM arrival recorded, exactly n `-G` invocations (1 generic, 2 mapping), read count 1 (contract change 10)
  - [ ] SC-146: nested ssh (ProxyJump) delegated without a host check or a `not bound` line; exactly one `-G` for the outer process. SC-147: invalid `NYCKEL_ENTRY` in generic mode is delegated with the line naming `'bad name'` in display form, read count 0, ssh not signalled (E-59 beats E-18)
  - [ ] SC-152 row 3: `match = "*"` rule releases to `admin@evil.example`
  - [ ] SC-156 six unit rows through injected lookup and `ssh -G` stub: record directory missing or no record -> host check, stub count 1; record exists -> abort with E-14 reason, count 0; directory fails BR-10 b, permission denied, I/O error -> abort `cannot record attempt`, count 0 (E-67, FR-185, FR-184); lookup never creates, changes or deletes a record
  - [ ] SC-129: with `-v`, other prompt: `prompt: other prompt: `, `action: delegate: original askpass`; password prompt: `prompt: password prompt: admin@h's password: `, `requester <pid>: bound`, `action: release`; neither run's stderr contains the canary or `orig-answer`. SC-157: terminal answer `pp-5d2e` absent from the debug lines (pty harness). SC-130 askpass side: no `nyckel: debug: ` line without `NYCKEL_VERBOSE=1`
  - [ ] unit (FR-163, FR-174): debug lines of a release of the 13-byte canary contain neither the canary nor `13`; SC-66 canary sweep also runs with `-v`
  - [ ] FR-148 ordering (host check, then record creation, then backend read) and E-62 (no signal handler installed before the release state) recorded in `docs/security-inspection.md` as inspection items with the code location; existing abort/E-14/E-19 tests (SC-31, SC-32) still pass
- Verification: `CARGO_TARGET_DIR=target/tb cargo fmt --check && CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend`
- Gate: host (Linux `/proc` argument path CONDITIONAL on CI)    Risk/notes: V2-R2, V2-R6. `ssh -G` starts after classification and BR-04 a to f and before the release state, while no secret is in memory (FR-148, DN-13). No stored per-prompt state (BR-32 f).

#### V2-09 — `explain`, `--dry-run` and the report; wildcard warning; backend label          [x] done
- Type: slice
- Requirements: FR-03 (`explain` word), FR-09, FR-10 (dry-run exceptions), FR-103, FR-122, FR-150..FR-157, FR-170, FR-171, FR-172, FR-173, BR-14 (explain and dry-run columns), BR-19, BR-36, E-09, E-10, E-11, E-12, E-13, E-52, E-53, E-57, E-63; scenarios SC-124, SC-125, SC-126, SC-127, SC-131, SC-148, SC-149, SC-118 (dry-run half), SC-22 re-check
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G4
- Depends on: V2-07 (V2-03 for the warning predicate)
- Files owned (may modify): `src/explain.rs`, `src/report.rs`, `src/backend/mod.rs`, `src/backend/fake.rs`, `src/backend/fake/**`, `src/backend/macos.rs`, `src/backend/linux.rs` (label only), `tests/explain_*.rs`, `tests/dry_run.rs` (new)    Must not touch: `src/preflight*`, `src/wrapper.rs` (calls the existing `Plan` API), `src/askpass.rs`, `src/config*`, `testbins/**`, `tests/common/**`
- Context: The operator can see which entry and rule would be used without the secret being read, with a stable key-value report. Spec: BR-36, FR-150..FR-157, A-23, A-24.
- Acceptance criteria (verifiable):
  - [ ] SC-124: stdout exactly `destination: admin@h\nrule: <P>:4 admin@h\nentry: router\nhost check: each password prompt\nbackend: test\nentry status: exists\n`, exit 0, backend exists count 1, read count 0, one `-V` and one `-G` (argv[1..] = `-G -p 2222 admin@h`) and nothing else
  - [ ] SC-125 seven rows exactly as written (default entry; no rule 9; missing entry 3 with `entry status: not found`; locked 4; unavailable 5; `-G` exit 255 -> 11 and empty stdout; TOML error -> 10 and empty stdout); a line is written only when its value was determined
  - [ ] SC-126 three rows (`--dry-run --pass router admin@h`; `--dry-run admin@h 'echo hi'` with the quoted word `"echo hi"`; generic with a `binding:` line and `command: scp f admin@h:/tmp/`): exit 0, no connecting fake-ssh and no fake-scp started, read count 0; `<S>` is the fake-ssh path
  - [ ] SC-127: `--dry-run --pass nosuch admin@h` exits 3 with the report up to `entry status: not found` and no `command:` line
  - [ ] SC-149: generic dry-run of a missing command exits 127 with `nyckel: no-such-cmd: not found`; a mode-0644 file exits 126; neither writes a `command:` line (lookup through `PATH` without exec, FR-170)
  - [ ] SC-148 explain, dry-run rows: `warning: host pattern '10.0.0.*' has a '*' that is not followed by '.', so it also matches hostnames in other domains; prefer an exact hostname or a suffix pattern that starts with '*.', such as '*.corp.example'` directly after the `rule:` or `binding:` line for the three wildcard rows and the dry-run generic row; no `warning:` line for the four clean rows; the warning appears nowhere else (FR-173)
  - [ ] SC-131: `-v explain admin@h` with stderr closed, and with stderr a pipe whose read end is closed, gives the same stdout and exit status as with stderr open; config file unchanged
  - [ ] `--dry-run` with `explain` is a usage error (E-50, covered in V2-01) and `explain` never reads a secret (FR-153): fake backend read count 0 in every test
- Verification: `CARGO_TARGET_DIR=target/tb cargo fmt --check && CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend`
- Gate: host    Risk/notes: Reports are predictions (BR-36): do not claim a release. Values in display form (BR-21 h). Report goes to stdout only; debug lines only on stderr.

#### V2-10 — E2E scenarios SC-142, SC-143, SC-154, SC-155 (implemented, run on CI only)          [x] done (CONDITIONAL)
- Type: slice (CI-gated)
- Requirements: C-17..C-20 (run-time re-check), NFR-11, NFR-12, NFR-14; scenarios SC-142, SC-143, SC-154, SC-155
- Agent: rust-engineer    Priority: P1    Size: S    Parallel group: G5
- Depends on: V2-08, V2-09
- Files owned (may modify): `tests/e2e.rs`, `tests/e2e_common/**`    Must not touch: `src/**`, `testbins/**`, `.github/**`, `e2e/**`, `scripts/**`
- Context: The real OpenSSH client must agree with the sources read for spec 2.0: what `ssh -G` prints, that arguments are readable at the prompt, and that the host check releases only to the bound destination. Spec: SC-142, SC-143, SC-154, SC-155, E2E environment.
- Acceptance criteria (verifiable):
  - [ ] SC-142 (`#[ignore]`, `NYCKEL_E2E=1`): config holds only `admin@localhost` -> `router`; `nyckel --pass router -- scp -P 2201 /etc/hostname admin@localhost:/tmp/x` exits 0, the sshd-pw log has exactly one `Accepted password for admin`, backend read count 1
  - [ ] SC-143 four rows (`-p 2201 ADMIN@LocalHost`; alias `myalias` with `Hostname 127.0.0.1`, `User admin`, `HostKeyAlias other`; `-o CanonicalizeHostname=yes -o CanonicalDomains=e2e.test admin@target`; `-l alice@corp localhost`): `nyckel explain <args>` stdout starts with `destination: ADMIN@localhost`, `admin@127.0.0.1`, `admin@target.e2e.test`, `alice@corp@localhost` respectively, with a catch-all rule for `router`
  - [ ] SC-154: config holds only `admin@localhost`, askpass prints `jump-pw-1`; `nyckel --pass router -- ssh -p 2203 jumpuser@localhost true` exits 0, stderr contains `not bound to jumpuser@localhost`, sshd-jump log has exactly one `Accepted password for jumpuser`, read count 0
  - [ ] SC-155: catch-all config; `nyckel -p 2201 admin@localhost echo ok` prints `ok`, exit 0, one `Accepted password for admin`, read count 1
  - [ ] the E2E world writes the nyckel config (`XDG_CONFIG_HOME` in the world sandbox), the existing v0.1 E2E tests run with the catch-all config (done in V2-02 for generic) and still compile; SC-143 row 3 fails with a clear message when `target.e2e.test` does not resolve (resolver is V2-11's contract)
  - [ ] the tests compile and lint; none is executed locally
- Verification: `CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test e2e --no-run` (compile only; do not run with `--ignored`)
- Gate: host (compile) / CI (run)    Risk/notes: V2-R4. "Verified" for these four scenarios means a green CI e2e job, not the local compile.

#### V2-11 — CI: E2E and nightly workflows for SC-142, SC-143, SC-154, SC-155; resolver entry; new Linux tests          [x] done (CONDITIONAL)
- Type: enabling (CI)
- Requirements: NFR-11, NFR-14, NFR-15 (new tests stay in the Linux job), NFR-04 (network-disabled suite still passes with the new fixtures); contract with V2-10 (resolver `target.e2e.test` -> 127.0.0.1)
- Agent: ci-pipeline-engineer    Priority: P1    Size: S    Parallel group: G5
- Depends on: V2-08, V2-09 (V2-10 for the scenario names)
- Files owned (may modify): `.github/workflows/e2e.yml`, `.github/workflows/nightly.yml`, `.github/workflows/ci.yml` (only comments and step names if needed), `e2e/run.sh`, `e2e/probe.sh`, `e2e/Dockerfile`, `e2e/entrypoint.sh`    Must not touch: `src/**`, `tests/**`, `scripts/bench.sh`, `.github/workflows/native.yml`
- Context: The E2E job is the only place where SC-142, SC-143, SC-154 and SC-155 run; the nightly job repeats them with OpenSSH 8.4p1 (which prints no `host` line, C-17). Spec: NFR-11, NFR-14, E2E environment ("resolver entry").
- Acceptance criteria (verifiable):
  - [ ] the e2e job gets a resolver entry mapping `target.e2e.test` to 127.0.0.1 before the tests (hosts file entry), and `e2e/probe.sh` checks that it resolves; step names and header comment list SC-78..SC-83, SC-142, SC-143, SC-154, SC-155
  - [ ] the nightly job runs SC-78..SC-85, SC-142, SC-143, SC-154, SC-155 with the 8.4p1 client, with the same resolver entry
  - [ ] the PR `test` matrix (macOS, Linux x86_64 and aarch64) still runs the full fake-backend suite with the network disabled and as a non-root user; the new tests need no network (confirm there is no step to change, or change it)
  - [ ] workflows stay SHA-pinned, `permissions: contents: read`, no secrets, no cache; `actionlint` (if installed) and `bash -n e2e/*.sh` pass
- Verification: `actionlint .github/workflows/*.yml` (if installed, else reported as not run), `bash -n e2e/run.sh e2e/probe.sh e2e/entrypoint.sh`, `git diff --stat` shows only owned files; the workflow run itself is on GitHub, never locally
- Gate: CI    Risk/notes: V2-R4. Do not execute `e2e/run.sh` or docker locally. Local result is static review only; mark CONDITIONAL until the first green CI run.

#### V2-12 — Benchmark script extension for NFR-16, NFR-17, NFR-18          [x] done (CONDITIONAL)
- Type: slice (operator-run measurement)
- Requirements: NFR-16, NFR-17, NFR-18 (and NFR-01/NFR-02 kept)
- Agent: rust-engineer    Priority: P2    Size: S    Parallel group: G5
- Depends on: V2-08, V2-09
- Files owned (may modify): `scripts/bench.sh`    Must not touch: everything else
- Context: The v0.2 budgets are Should targets with a fixed method: 50 consecutive runs, p95 <= 200 ms, config file of 100 rules of which only the last matches, no `Match exec`, no canonicalisation, native Keychain, no unlock dialog. Spec: NFR-16..NFR-18, A-35.
- Acceptance criteria (verifiable):
  - [ ] the script measures (1) mapping-mode pre-exec overhead (NFR-16: start to exec of `ssh`, including `ssh -V`, config, `ssh -G`), (2) askpass release with the host check (NFR-17: generic mode and mapping mode with a matched rule, including record lookup, argument read, `ssh -G`), (3) `explain` run time to exit 0 (NFR-18), each over `BENCH_RUNS` (default 50) runs with p95 and baseline subtraction as for NFR-01/02, budget 200 ms, a miss printed as a FINDING and not a failure
  - [ ] the generated config has 100 `[[host]]` rules, only the last matching, mode 0600, in a temporary `XDG_CONFIG_HOME`; a stub `ssh` answers `-V` and `-G`; the existing refusal without `NYCKEL_BENCH_NATIVE=1` and the entry cleanup (`trap`) stay; the header comment documents the three new measurements and the conditions
  - [ ] statically checked only: `bash -n scripts/bench.sh` passes and `shellcheck` (if installed) is clean; the script is NOT executed (it uses the real login keychain)
- Verification: `bash -n scripts/bench.sh` and `shellcheck scripts/bench.sh` (if installed); review of the diff against the method of NFR-16..NFR-18
- Gate: host (static) / operator (measurement on the macOS dev machine, release checklist)    Risk/notes: V2-R5. "Verified" means the script is correct by review; the p95 numbers are produced by the operator.

### Traceability
| Requirement | Tasks | Verified by (test/procedure) |
|---|---|---|
| FR-01, FR-02, FR-03, FR-04, FR-05, BR-12 | V2-01 (V2-09 for `explain`) | SC-02, SC-03, SC-05, SC-06, SC-103, SC-112; unit table of BR-26 |
| FR-06..FR-18, FR-56, FR-57, FR-67, FR-103, FR-104 | existing v0.1 tests; V2-06 (FR-13, FR-56 in mapping), V2-07 (FR-18) | SC-07..SC-26, SC-88, SC-17 (updated), SC-22, SC-126 |
| FR-19, FR-21, FR-22, FR-24, FR-25..FR-29, FR-51, FR-53, FR-68, FR-101, FR-102, FR-109, FR-183 | existing v0.1 tests (unchanged wording) | SC-01, SC-27..SC-45, SC-93, SC-94 |
| FR-20, FR-23, FR-105, FR-107 | existing + V2-08 | SC-30, SC-31, SC-32, SC-72, SC-145 |
| FR-106, FR-66 | existing | SC-69 |
| FR-30..FR-38, FR-42, FR-63, FR-64, FR-110..FR-112, FR-177, FR-178 | existing | SC-50..SC-63 |
| FR-113, FR-114, FR-115 | V2-01 | SC-109, unit test of arguments |
| FR-116, FR-74 | existing | SC-92 (Linux CI) |
| FR-117, FR-43..FR-46 | existing + V2-08 (`-v` row) | SC-66 |
| FR-118, FR-182, FR-92, FR-100, FR-180, FR-181, FR-179, FR-47, FR-48, FR-75..FR-77, FR-70..FR-72, FR-80, FR-81, FR-86..FR-91, FR-93..FR-99, FR-119 | existing | SC-67, SC-68, SC-89, SC-97..SC-102, SC-104..SC-108 (SC-104..106 unlabelled units) |
| FR-120..FR-124 | V2-01 | SC-04, SC-110, SC-111, unit table |
| FR-125..FR-129 | V2-01 (tracer), V2-06 | SC-110, SC-113, SC-114, SC-121, SC-125; E2E SC-143 |
| FR-130, FR-131 | V2-06, V2-08 | SC-122, SC-137 |
| FR-132, FR-133 | V2-03, V2-06 | SC-118, SC-119, SC-139 |
| FR-134..FR-138 | V2-03 | SC-114..SC-116, SC-118, SC-120, SC-117, SC-138 |
| FR-139, FR-140 | V2-03, V2-06 | SC-113, SC-123 |
| FR-141, FR-142, FR-143, FR-168 | V2-07 (wrapper), V2-08 (consumption) | SC-132, SC-133, SC-135, SC-144, SC-152; E2E SC-155 |
| FR-144..FR-149, FR-166, FR-167, FR-184, FR-185 | V2-08 | SC-134..SC-139, SC-144..SC-147, SC-156; E2E SC-142, SC-154 |
| FR-150..FR-157, FR-170 | V2-09 (hook in V2-07) | SC-124..SC-127, SC-149 |
| FR-158..FR-164, FR-172, FR-173, FR-174..FR-176 | V2-06 (pre-flight), V2-07 (env, generic lines), V2-08 (askpass), V2-09 (explain, dry-run) | SC-128..SC-131, SC-148, SC-157, SC-66 (`-v` row), unit test of the canary release |
| FR-159, FR-160 | V2-07 | SC-128, SC-130 |
| FR-165 | V2-05 (text), V2-02 (test) | SC-153 |
| FR-169 | V2-07 | SC-131 (V2-09), SC-150 |
| FR-171 | V2-03 (predicate), V2-09 (report), V2-06 (debug) | SC-148 |
| BR-04 g, BR-32, BR-33, BR-24 | V2-08 (+V2-04 for BR-33) | SC-134..SC-140, SC-144..SC-147, SC-156 |
| BR-09 | V2-01 (codes 9, 10, 11), all tasks (prefix rule) | exit-code assertions per scenario |
| BR-11 | V2-06, V2-08 | SC-88, SC-113, SC-123 |
| BR-14 | V2-06 (mapping), V2-07 (generic), V2-09 (explain, dry-run) | SC-110, SC-114, SC-121, SC-125, SC-126, SC-127, SC-132, SC-149 |
| BR-19 | V2-09 | SC-124, SC-125, SC-126 |
| BR-21 h | V2-06 (display module) and every user | unit test with control characters; SC-147 |
| BR-25, BR-28, BR-29, BR-30, BR-31, BR-34, DN-12 | V2-03 (V2-07 writes, V2-08 reads) | SC-113, SC-115..SC-117, SC-120, SC-133, SC-141, unit round trip |
| BR-26, BR-38 | V2-01 | SC-04, SC-109, SC-111 |
| BR-27 | V2-06 | SC-110, SC-121, SC-122, SC-137 |
| BR-35 | V2-06, V2-07, V2-08, V2-09 | SC-128, SC-129, SC-130, SC-131, SC-148, SC-157 |
| BR-36 | V2-09 | SC-124..SC-127, SC-148 |
| BR-37 | V2-05, V2-02 | SC-153 |
| E-01 (narrowed), E-49, E-50, E-51 | V2-01 | SC-04, SC-109, SC-111 |
| E-09 (rule/default entry), E-52, E-53, E-54 | V2-06 | SC-113, SC-114, SC-121, SC-125 |
| E-55, E-56, E-57 | V2-03 | SC-116 |
| E-58 | V2-07 | SC-132, SC-152 |
| E-59, E-60, E-61, E-64, E-67 | V2-08 | SC-134..SC-138, SC-144, SC-147, SC-156, SC-140 (E-60 by unit only, spec A) |
| E-62 | V2-08 (inspection) | docs/security-inspection.md |
| E-63 | V2-06 (unit), V2-09 | SC-131 |
| E-65, E-66 | V2-07 | SC-151, SC-150 |
| NFR-04, NFR-10 | all (suite network-free, no network crate) | CI fake-backend job; cargo tree check in V2-01 |
| NFR-11, NFR-12, NFR-14 | V2-10, V2-11 | CI e2e job; nightly job; release checklist (`scripts/e2e-local.sh`, operator) |
| NFR-15 | V2-11 (confirm), V2-04 | CI Linux job |
| NFR-16, NFR-17, NFR-18 | V2-12 | operator runs `scripts/bench.sh`; p95 report |
| C-17..C-20 | V2-10 | E2E SC-142, SC-143, SC-154, SC-155 |
| Contract changes 1..10 | 1: V2-01; 2: V2-02, V2-07; 3: V2-08; 4: V2-07; 5: V2-08; 6: V2-06, V2-08; 7: V2-01; 8: V2-07, V2-08; 9: V2-07; 10: V2-08 | the scenarios named per task |

Scenario coverage (SC-109..SC-157, 49 ids, plus the SC-04 row change): SC-109, SC-111, SC-112 V2-01; SC-110, SC-113, SC-114, SC-118, SC-119, SC-121, SC-122, SC-123, SC-128 V2-06; SC-115, SC-116, SC-117, SC-120, SC-141 V2-03; SC-140 V2-04; SC-132, SC-133, SC-150, SC-151 V2-07; SC-129, SC-130, SC-134..SC-139, SC-144..SC-147, SC-152, SC-156, SC-157 V2-08; SC-124..SC-127, SC-131, SC-148, SC-149 V2-09; SC-153 V2-02 (test) + V2-05 (text); SC-142, SC-143, SC-154, SC-155 V2-10 (+V2-11 CI). No scenario is unmapped. SC-103, SC-104..SC-108 are v0.1 ids that already have tests (see V2-A5).

### v2.1 additions: pass-through, --ssh, CIDR          spec: REQS.md (v2.1, ready, Gate A 2026-12-12, HEAD 20665d8)   planned: 2026-12-12   status: planned

Scope: the delta of spec 2.1 on top of the finished v0.2 code (V2-01..V2-12 above are unchanged and done). Delta = FR-186..FR-207, BR-39..BR-41, E-68..E-71, SC-158..SC-176, NFR-19, C-21, DN-16, decisions A-44..A-55, the retirement of FR-127, the changed rows of SC-114, SC-115, SC-116, SC-120, SC-125, SC-136, SC-153, the changed text of FR-08, FR-11..FR-17, FR-56, FR-67, FR-121, FR-125, FR-129, FR-150..FR-157, FR-159, FR-160, BR-11, BR-12, BR-14, BR-26, BR-27 e, BR-34, BR-35, BR-36, BR-37, DN-12, E-52, E-53, and contract changes 11 to 19 of the Problem Statement. The Assumptions, Definition of Done and SAFETY rules of the v0.2 plan above apply to every task below unchanged (test-backend only; no native, E2E, strace or bench execution locally; separate `CARGO_TARGET_DIR`; engineers do not commit).

#### Assumptions / open risks (v2.1)
Assumptions
- V2-A10. No new dependency and no `Cargo.toml` edit: CIDR parsing uses `std::net::Ipv4Addr`/`Ipv6Addr` (DN-16). A task that finds it needs one stops and reports.
- V2-A11. Existing code shape (checked 2026-12-12): `Plan` and `Trace` in `src/preflight/plan.rs` feed exec, `--dry-run` and `explain` (so `-v`, the report and the exec cannot disagree); `Mode::Mapping { options, ssh_args }` already carries the ssh arguments, so the proxy form needs no new `Mode` variant (engineer may add one); `Rule::matches` calls `config::pattern::matches(pattern, user, hostname)`, so CIDR dispatch lives in `src/config/pattern.rs` and `src/config.rs` needs no CIDR change; the host check decodes through `binding_data::decode`, so version 2 handling and the rejection of CIDR rules in version 1 data live in `src/config/binding_data.rs` and askpass needs no change (a one-line change in `src/askpass/**` would be reported to the orchestrator, not made).
- V2-A12. Ownership across the three behaviour tasks is by file, not by scenario: V2-13 owns the pass-through outcome in `Plan` and its exec; V2-15 later narrows the same files for the no-destination triggers (sequential); V2-16 owns `src/config/**` (disjoint, parallel with V2-15).
- V2-A13. Interim states between merges (the tree is unreleased; the suite is green at every merge): after V2-13, `nyckel --ssh` with no argument and `-V`/`-Q` arguments still behave as in 2.0 (`ssh -G` runs; exit 11 for `-V`), until V2-15; after V2-13 and before V2-16 a `match` with `/` is still a glob. The status log records these until the last merge.
- V2-A14. Fixture knob names the spec leaves open (leaving out both `-G` lines; `-Q` recording) are chosen by V2-15 and documented in the header of `testbins/fake_ssh.rs` (continues V2-A8).
- V2-A15. The SC-153 test (`tests/readme_binding.rs`) is a text comparison with a committed constant; `docs-writer` updates the constant together with the README in one task (V2-14), so the pair is always consistent at a merge. If `docs-writer` cannot edit the Rust test file, the orchestrator makes that one edit.
- V2-A16. Platform differences in `ssh -G` output (SC-175 row `admin@010.0.5.7`: macOS keeps `10.0.5.7`, glibc prints `8.0.5.7`; loopback interface `lo` or `lo0`) are expressed with `cfg(target_os)` in the test; the macOS expectations run only on the operator machine (NFR-12).
- V2-A17. The step-6 re-audits (code-reviewer, code-quality-auditor, test-quality-auditor, security-auditor) that the owner deferred until the 2.1 additions exist are orchestrator steps after V2-19, not tasks. Review focus for them: pass-through never changes the environment or touches the backend (V2-R8), the CIDR parser (V2-R9), format version 2 (A-54).

Open risks
- V2-R8 (high) Pass-through must be exact: the exec environment equals the incoming environment byte for byte (SC-158 compares it, including inherited `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE`, `NYCKEL_VERBOSE`, `NYCKEL_BINDING`), no `-o NumberOfPasswordPrompts=1`, no backend call (not even unlock), and never a fallback after an error (FR-195, FR-205). A mistake here silently changes every `ssh` the operator types. Tests compare whole environments and operation counts, not single variables.
- V2-R9 (high) The CIDR parser decides which hosts receive a password (A-38 k). It must match BR-39 exactly: no leading zeros, no `+`/`-` in the prefix, no zone, no brackets, `::ffff:a.b.c.d` is IPv6 only, a name never matches. Rust's `FromStr` impls differ from BR-39 in places (prefix length parsing; check each BR-39 a row), so SC-168 and SC-169 are the acceptance tests, not the std docs.
- V2-R10 (medium) V2-13 is the largest task (it also replaces the 2.0 exit-9 tests). Cut line if it exceeds one context: (a) `--ssh` proxy form with SC-160/SC-161 row 2 and the CLI unit table, then (b) pass-through with the rest. The orchestrator decides; the plan is at 7 tasks, a split would be an 8th.
- V2-R11 (medium) SC-175 depends on how the real `ssh -G` prints numeric hosts (`10.5`, `0x0a.0.5.7`, zone indexes) on each client version and platform (C-21). None can run locally; the first CI run may need one fix round, budgeted in V2-18. A platform difference changes C-21 and the SC-175 table, never BR-39.
- V2-R12 (medium) `ssh -G` is skipped when there are no rules and no default (FR-194) but `explain` still runs it. A shared "has rules or default" decision must not leak into the host check, which always runs `ssh -G` (BR-32).
- V2-R13 (low) NFR-19 is a Should target measured by the operator on the macOS development machine; a miss is a FINDING.

#### Execution order (v2.1)
Walking skeleton: already in place (V2-01..V2-12). V2-13 is the tracer for the new path: the shell function `nyckel --ssh $argv` for one unmapped destination, end to end through the fake-ssh `-V`, `-G` and the exec.
Parallel groups (file sets disjoint inside a group; at most 3 concurrent worktrees):
- G0 {V2-13, V2-14}: V2-13 = `src/**` (cli, main, wrapper, preflight, config.rs, report, explain) and the migrated mapping tests; V2-14 = `README.md`, `tests/readme_binding.rs`.
- G1 {V2-15, V2-16, V2-17} after V2-13 (V2-14 not required). Disjoint: V2-15 = `src/destination*`, `src/preflight/**`, `src/report*`, `src/explain.rs`, `testbins/**`, `tests/fixtures_selftest/**`, `tests/common/**`, its own new tests; V2-16 = `src/config/**`, `tests/cidr_*.rs`, `tests/hostcheck_cidr.rs`; V2-17 = `scripts/bench.sh`.
- G2 {V2-18, V2-19} after V2-15 and V2-16. Disjoint: V2-18 = `tests/e2e*`; V2-19 = `.github/workflows/e2e.yml`, `.github/workflows/nightly.yml`, `e2e/**`.
Critical path: V2-13 -> V2-15 -> V2-18 (V2-16 joins at V2-18, V2-19 follows V2-18's scenario names; V2-14 and V2-17 are off the critical path).
Sequential-only chains: `src/preflight/plan.rs`, `src/wrapper.rs`, `src/report.rs`, `src/explain.rs`: V2-13 -> V2-15. `src/config/**`: V2-13 (only `src/config/tests.rs` and `src/config.rs`) -> V2-16. `tests/e2e*.rs`: V2-18 only.
Spikes: none (no unknown technology; the CIDR parser decision is in DN-16).

#### V2-13 — Pass-through for unmapped destinations and the `--ssh` proxy form (tracer for the shell function)          [x] done
- Type: slice (replaces the 2.0 exit-9 behaviour; includes migration of the tests that asserted it)
- Requirements: FR-186, FR-187, FR-188, FR-189, FR-190, FR-191, FR-192, FR-194, FR-195, FR-202, FR-203, FR-204, FR-205; changed text of FR-08, FR-11..FR-17, FR-56, FR-67, FR-121, FR-129, FR-150, FR-152, FR-154, FR-156, FR-157, FR-159, FR-160, BR-11, BR-12, BR-14 (mapping, explain and dry-run columns), BR-26 f, BR-35 a (items 2, 3, 4, 6, 8 for pass-through), BR-36 (items 2, 5, 9 for pass-through), BR-40 a (2) and (4), b, c, d, e, E-52 (changed), E-70, E-71; FR-127 retired; contract changes 11, 12, 13 (mapping and `--dry-run`; `explain` keeps `ssh -G`), 15, 17; scenarios SC-114, SC-115, SC-116 (row "an empty file"), SC-120 (last row), SC-125 (row 2), SC-158, SC-159, SC-160, SC-161 (row 2), SC-163, SC-164, SC-165 (rows 1 to 3), SC-166, SC-167; SC-111 and SC-112 re-run
- Agent: rust-engineer    Priority: P0    Size: M (largest of the v2.1 tasks, V2-R10)    Parallel group: G0
- Depends on: none
- Files owned (may modify): `src/cli.rs`, `src/cli/tests.rs`, `src/main.rs`, `src/wrapper.rs`, `src/wrapper/tests.rs`, `src/preflight.rs`, `src/preflight/plan.rs`, `src/preflight/plan/tests.rs`, `src/preflight/tests.rs`, `src/config.rs` (only: retire `no_entry`/E-52 text, add the "no rules and no default" accessor), `src/config/tests.rs` (only the E-52 test), `src/report.rs`, `src/report/tests.rs`, `src/explain.rs`, `docs/security-inspection.md` (one new inspection item), `tests/pass_through.rs` (new), `tests/mapping_basic.rs`, `tests/mapping_selection.rs`, `tests/mapping_debug.rs`, `tests/config_file.rs`, `tests/dry_run.rs`, `tests/explain_report.rs`    Must not touch: `src/config/**` other than `src/config/tests.rs`, `src/destination*`, `src/askpass/**`, `src/binding*`, `src/records*`, `testbins/**`, `tests/common/**`, `tests/fixtures_selftest/**`, `tests/readme_binding.rs`, `README.md`, `scripts/**`, `.github/**`, `e2e/**`, `Cargo.toml`, `Cargo.lock`, `REQS.md`
- Context: The owner's use case is the shell function `nyckel --ssh $argv`: every `ssh` the operator types must behave as plain `ssh` unless a rule or `default` maps the destination (A-44). This task adds the proxy form to the CLI and turns "no entry selected" from exit 9 into a pass-through exec of the `ssh` that passed the version check, with the environment untouched, no injected option and no backend access. The `Plan` outcome (design left to the engineer, for example an `Option` entry or an outcome enum) stays the single source for exec, `--dry-run` and `explain`. Spec: BR-40, BR-26 f, BR-14, A-44 to A-50.
- Acceptance criteria (verifiable):
  - [ ] Unit table of BR-26 f and FR-121: `--ssh`, `--ssh h`, `-v --ssh h`, `--dry-run --ssh h`, `-v --dry-run --ssh` are mapping mode with the exact ssh arguments; after `--ssh` these words are ssh arguments and never usage errors or modes: `-v`, `--dry-run`, `ls`, `rm x`, `add x`, `explain h`, `--pass`, `--pass=x`, `--`, `-h`, `--help`, `-V`, `--version`, `--ssh`; `h --ssh` (bare form) keeps `--ssh` as an ssh argument; `--ssh` is a reserved word (BR-12), so `NYCKEL_ENTRY=router nyckel --ssh` (one argument) is not askpass mode; the usage text of `--help` lists the `--ssh` form; the SC-111 table (11 rows) and SC-112 still pass
  - [ ] SC-160 seven rows exactly: `-G` argv[1..] = `-G` + the words; connecting argv as listed (the first six unchanged with no `NumberOfPasswordPrompts` and NYCKEL_ENTRY unset, the seventh `-o NumberOfPasswordPrompts=1 -v admin@other` with NYCKEL_ENTRY = "router"); backend delete and write counts 0, "router" still held, wrapper stderr has no line starting with `nyckel: `
  - [ ] SC-161 row 2 (`--ssh myhost` under NYCKEL_ENTRY = "router" with NYCKEL_ORIG_ASKPASS set: orig-askpass not started, connecting argv[1..] = ["myhost"], one `-G` invocation); row 1 (`--ssh` alone) is V2-15
  - [ ] SC-114 three rows (`admin@h`, `foo`, `get router` with only the rule `admin@other`): one `-G` with argv[1..] = `-G` + args; connecting fake-ssh argv[1..] = the ssh args, no SSH_ASKPASS, no SSH_ASKPASS_REQUIRE, no NYCKEL_ENTRY; exit status = fake-ssh's (0); backend operation count 0; the former exit-9 assertions are replaced, not deleted
  - [ ] SC-115 (missing file and symlink to a missing file): the first run starts a connecting fake-ssh with argv[1..] = ["admin@h"], no NYCKEL_ENTRY, no `-G` invocation (FR-194), empty stderr; the second run (`--pass router admin@h`) starts fake-ssh with NYCKEL_ENTRY = "router". SC-116 row "an empty file": pass-through with no `-G`; every other SC-116 row unchanged (17 rows). SC-120 last row (nothing set): pass-through, no NYCKEL_ENTRY, no `-G`, empty stderr; rows 1 to 3 unchanged. SC-125 row 2: exit 0, stdout exactly `destination: admin@h\nrule: none (pass-through)\nentry: none\n`, no connecting fake-ssh, backend count 0 (`explain` still runs `-G`)
  - [ ] SC-158 three rows (`admin@h`; `-p 2222 admin@h uptime`; `--ssh -o NumberOfPasswordPrompts=3 admin@h`) with the operator environment of the scenario: the connecting fake-ssh records an environment equal to the one nyckel started with (compared as a whole, including SSH_ASKPASS = orig-askpass path, SSH_ASKPASS_REQUIRE = "prefer", NYCKEL_VERBOSE = "1", NYCKEL_BINDING = "stale"), the same PID as the nyckel process, the executable path that answered `ssh -V`, answer "orig-answer"; backend operation count 0; stdout and stderr empty
  - [ ] SC-159: locked backend with the unlock cancelled, rule `admin@other` only: connecting fake-ssh started with argv[1..] = ["admin@h"]; backend operation count 0, unlock included
  - [ ] SC-163 all 12 rows exactly (config TOML error with and without `--dry-run` and with empty or non-empty ssh arguments -> exit 10 and `nyckel: <P>`; `-G` exit 255 with rule `*` -> 11 with `cannot resolve the destination with ssh -G: usage: ssh`; `-G` sleeping -> 11 `timed out`; OpenSSH 8.3 -> 6 `8.4`; no `ssh` on PATH -> 6; selected rule or `default` naming a missing entry, with and without `--dry-run` -> 3 `nosuch`): no connecting fake-ssh, no `command:` line, never a pass-through after a failure
  - [ ] SC-164 two rows: the lines of stderr that start with `nyckel: debug: ` are, in this order and with no other such line, those listed (row 1: `ssh: `, `config: <P>: 1 rules, no default`, `destination: admin@h`, `rule: none (pass-through)`, `entry: none`, `exec: <S> admin@h`; row 2 with no config file: `ssh: `, `config: <P>: not found`, `rule: none (pass-through)`, `entry: none`, `exec: <S> admin@h`, no `destination:` line); the connecting fake-ssh environment has no NYCKEL_VERBOSE and no SSH_ASKPASS
  - [ ] SC-165 rows 1 to 3 (`explain admin@h`; `--dry-run admin@h`; `--dry-run --ssh -p 2222 admin@h`): exit 0, stdout exactly as listed (the `command:` line without `-o NumberOfPasswordPrompts=1`, display form), no connecting fake-ssh, backend count 0. SC-166: with the config file `# no rules`, `nyckel admin@h` starts a connecting fake-ssh with argv[1..] = ["admin@h"] and records no `-G`; `nyckel explain admin@h` exits 0 with stdout exactly `destination: admin@h\nrule: none (pass-through)\nentry: none\n` and exactly one `-G`; `--dry-run admin@h` with the same file records no `-G` and reports no `destination:` line
  - [ ] SC-167 two rows (generic-mode outer wrapper, inner `nyckel --ssh <dest>` through `ssh-runner --exe <X> --set XDG_CONFIG_HOME=T/empty`): the fake-ssh the inner nyckel became records NYCKEL_ENTRY = "router" and SSH_ASKPASS_REQUIRE = "force" (outer values unchanged); `admin@good` -> answer "canary-7f3a9c" with empty askpass stderr; `admin@evil` -> "orig-answer" with the `not bound to admin@evil; prompt delegated` line; exactly one `-G` invocation in both
  - [ ] unit: the pass-through exec applies no `AskpassEnv` (environment of the built command is unchanged and holds no added or removed variable); `Plan` for no selected entry carries no entry and no binding data; `Config::no_entry` and the 2.0 `nyckel: no entry for` text are gone; exit 9 remains only for E-58 (SC-132 and SC-152 rows 1 and 2 pass unchanged)
  - [ ] `docs/security-inspection.md` has one inspection item with code locations: pass-through never calls the backend and never builds the askpass environment (FR-190, FR-191, FR-202, FR-203, FR-204)
  - [ ] every other test that asserted the 2.0 behaviour is migrated, not weakened or deleted (`grep -rn 'no entry for\|Some(9)' src tests` shows only E-58 uses); the whole suite passes
- Verification: `CARGO_TARGET_DIR=target/tb cargo fmt --check && CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo clippy -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend` (never `--ignored`)
- Gate: host    Risk/notes: V2-R8, V2-R10, V2-A13 (after this task `--ssh` with no arguments and `-V`/`-Q` arguments still follow 2.0; V2-15 completes them). In `--dry-run` and `explain` the step-5 existence check is skipped for pass-through, so `backend:` and `entry status:` lines are not written (BR-36). The host check is untouched.

#### V2-14 — README: mapping-mode section, BR-37 exact text, BR-41 guidance, SC-153 test          [x] done
- Type: docs
- Requirements: FR-165 (text changed in 2.1), FR-201, BR-37, BR-41; contract change 18; scenario SC-153
- Agent: docs-writer    Priority: P1    Size: S    Parallel group: G0
- Depends on: none
- Files owned (may modify): `README.md`, `tests/readme_binding.rs`    Must not touch: everything else
- Context: BR-37 now holds two sections, "Mapping mode" and "Generic mode (`--`): bound to hosts", whose text is normative, and BR-41 asks for guidance (content, not exact text) on devices with changing addresses. The existing test compares the 2.0 text and must change with the README, in the same task, so the pair is consistent at every merge (V2-A15).
- Acceptance criteria (verifiable):
  - [ ] README.md contains, one directly after the other and in this order, the two sections of the fenced `markdown` block of BR-37 in REQS.md exactly (headings, paragraphs, the indented fish function line, line breaks as shown; LF normalised); the 2.0 generic-mode section is replaced by the 2.1 one; no heading "Generic mode (`--`): trusted commands only" remains
  - [ ] `tests/readme_binding.rs` holds the new BR-37 text as its committed constant (copied from REQS.md, not retyped), checks that README.md contains it, checks (SC-153 third Then) that the text names the exit statuses 6, 10 and 11 for the `--ssh` function, and keeps its other checks (whole section, old heading absent, no v0.2 promise)
  - [ ] a README section that starts with its own `##` heading and follows the generic-mode section states BR-41 a to d: devices on DHCP sharing one user and password without keys; prefer names (`root@*.local`, `root@*.lab.example`, with the warning that any machine on the local network can claim an mDNS name); otherwise `root@10.0.5.0/24`, not wider than the DHCP pool and not `root@10.0.5.*`; an OpenSSH `Host` block (`Host 10.0.5.* *.local`) with a separate `UserKnownHostsFile`, `CheckHostIP no`, `ssh-keygen -R <address> -f <file>` when a device is replaced, and never `StrictHostKeyChecking no` or `accept-new` for the range
  - [ ] no other sentence of the README contradicts pass-through (for example a statement that an unmapped host exits 9); the build and test notes, developer note on the fake backend and licence are unchanged; no other new claim about behaviour is added
- Verification: extract the fenced `markdown` block of BR-37 from REQS.md and `diff` it against the README range; `grep -c 'ssh-keygen -R' README.md`, `grep -c 'UserKnownHostsFile' README.md`, `grep -c 'CheckHostIP no' README.md`, `grep -c '10.0.5.0/24' README.md` all non-zero; `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test readme_binding`
- Gate: host    Risk/notes: BR-41 is checked by inspection (FR-201 is a Should); the grep lines only prove presence. The `known_hosts` advice stays exactly as BR-37 gives it (A-38 e).

#### V2-15 — Pass-through without a destination (`--ssh` alone, `-V`, `-Q`) and the fixture changes of C-21          [x] done
- Type: slice (includes the fixture changes the spec names, which only this task needs)
- Requirements: FR-193, FR-188 (triggers BR-40 a (1) and (3)), changed text of FR-150, FR-152, FR-156, FR-157, BR-14 (step 4 skipped), BR-27 e, BR-35 a 3, BR-36 items 1 and 9, BR-40 a (1) and (3), E-53 (narrowed: pre-flight no longer fails with `no user or hostname` when both lines are absent), E-61 (host check still fails), E-68, E-69, C-21 (fixture and unit); contract changes 13, 14, 17; scenarios SC-161 (row 1), SC-162, SC-165 (rows 4 and 5), SC-136 (row 5), SC-121 (all rows re-run, unchanged outcomes)
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G1
- Depends on: V2-13
- Files owned (may modify): `src/destination.rs`, `src/destination/tests.rs`, `src/preflight.rs`, `src/preflight/plan.rs`, `src/preflight/plan/tests.rs`, `src/wrapper.rs` (only if the empty-argument path needs it), `src/report.rs`, `src/report/tests.rs`, `src/explain.rs`, `testbins/fake_ssh.rs`, `testbins/fake_ssh_g.rs`, `testbins/support.rs`, `tests/fixtures_selftest/**`, `tests/common/**` (helpers only), `tests/pass_through_nodest.rs` (new), `tests/destination.rs`, `tests/hostcheck_generic.rs` (only the SC-136 row)    Must not touch: `src/config*`, `src/cli*`, `src/askpass/**`, `src/binding*`, `tests/pass_through.rs`, `tests/mapping_*.rs`, `tests/config_file.rs`, `tests/readme_binding.rs`, `README.md`, `scripts/**`, `.github/**`, `Cargo.*`
- Context: With no ssh arguments there is no destination (FR-193), and `ssh -V`/`ssh -Q cipher` make `ssh -G` exit 0 without a `user` or `hostname` line (C-21): both must pass through in the pre-flight, `explain` and `--dry-run`, while the host check keeps failing on the same output (BR-27 e). The fixture changes are needed only here. Spec: A-46, BR-27 e, BR-40 a, C-21, fixture list in "Test fixtures".
- Acceptance criteria (verifiable):
  - [ ] fixtures (each with a self-test in `tests/fixtures_selftest/`): `fake-ssh -Q <arg>` writes `aes128-ctr` to stdout, exits 0 and records `Q` in `invocations` with argv and environment; `fake-ssh -G -V` and `fake-ssh -G -Q cipher` exit 0 and print no `user` and no `hostname` line; an option leaves out both the `user` and the `hostname` line (name documented in the header, V2-A14), next to the existing leave-out-one options; a connecting run writes nothing to stdout and stderr; all v0.1 and v0.2 knobs unchanged
  - [ ] SC-162 three rows (rule `*` -> router; `--ssh` with no arguments, `--ssh -V`, `--ssh -Q cipher`): the process that replaced nyckel has the same PID, records argv[1..] = [], ["-V"], ["-Q", "cipher"] and no NYCKEL_ENTRY; `-G` invocation counts 0, 1, 1; backend operation count 0
  - [ ] SC-161 row 1: `--ssh` alone under NYCKEL_ENTRY = "router" with NYCKEL_ORIG_ASKPASS set: orig-askpass not started, connecting fake-ssh argv[1..] = [], zero `-G` invocations
  - [ ] SC-165 row 4 (`--dry-run --ssh`): stdout exactly `rule: none (pass-through)\nentry: none\ncommand: <S>\n`, exit 0; row 5 (`explain -V`): stdout exactly `rule: none (pass-through)\nentry: none\n`, exit 0; no connecting fake-ssh, backend count 0; `-v` writes no `destination:` debug line for either
  - [ ] E-68 order: with a TOML syntax error in the config, `--ssh` with no arguments, with and without `--dry-run`, exits 10 (config checked before the skip), with no `-G` and no connecting run; with a valid config and no arguments no `-G` is run
  - [ ] BR-27 d and e boundary (unit and fake): output without any `user ` and `hostname ` line and exit 0 is "no destination" in the pre-flight, `explain` and `--dry-run`; only one of the two lines missing, an empty value, a second line, more than 1 MiB, a non-zero exit remain failures with exit 11 (SC-121 eight rows unchanged); `destination::lookup` used by the host check still returns `no user or hostname` for the no-destination output
  - [ ] SC-136 row 5: fake-ssh with `-G` leaving out both lines at the host check: answer "orig-answer", the askpass stderr contains `nyckel: cannot determine the destination of ssh process ` and `no user or hostname`, backend read count 0; rows 1 to 4 unchanged
  - [ ] the existing suite passes (the host check, SC-134..SC-157, is unchanged)
- Verification: `CARGO_TARGET_DIR=target/tb cargo fmt --check && CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo clippy -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend`
- Gate: host    Risk/notes: V2-R8, V2-R12. The `explain` command with no ssh arguments stays a usage error (E-50); only the proxy form accepts an empty list. This task closes the interim state of V2-A13 for `--ssh`, `-V` and `-Q`.

#### V2-16 — CIDR rules: parsing, validation, matching, selection, binding data format 2          [x] done
- Type: slice (library plus end to end through mapping mode, generic mode and the host check)
- Requirements: FR-196, FR-197, FR-198, FR-199, FR-200, FR-206, FR-207, BR-39, BR-28 f (CIDR rows), BR-30 d, BR-31, BR-34 and DN-12 (format version 2), DN-16, A-52, A-53, A-54, E-57 (CIDR rows), E-59 (CIDR), changed text of FR-171, FR-172 and BR-36 item 3 (no warning for a CIDR rule); contract changes 16, 19; scenarios SC-168, SC-169, SC-170, SC-171, SC-172, SC-173, SC-174; SC-141 (13 rows) and SC-116 (17 rows) re-run unchanged
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G1
- Depends on: V2-13 (the non-matching rows of SC-170 and the SC-171 delegated rows need pass-through; V2-13 also removes the last use of `Config::no_entry`)
- Files owned (may modify): `src/config/pattern.rs`, `src/config/cidr.rs` (new), `src/config/schema.rs`, `src/config/binding_data.rs`, `src/config/tests.rs`, `tests/cidr_rules.rs` (new; SC-169, SC-170, SC-173), `tests/hostcheck_cidr.rs` (new; SC-171, SC-172)    Must not touch: `src/config.rs` (a needed change there is reported, not made), `src/destination*`, `src/preflight/**`, `src/askpass/**`, `src/cli*`, `testbins/**`, `tests/common/**`, `README.md`, `Cargo.*`
- Context: A `match` whose host part contains `/` is an address range; it matches only numeric addresses that `ssh -G` prints and never a name, which closes the `10.0.5.*` versus `10.0.5.1.attacker.example` hole for devices on DHCP (A-38 h, k). The same parser classifies the `ssh -G` hostname and decides, on the askpass side, whether data is readable. Spec: BR-39, DN-16, BR-34, DN-12, A-51 to A-54.
- Acceptance criteria (verifiable):
  - [ ] SC-168 all 23 rows as written (unit): user compared case-sensitively and as a glob (`*@10.0.5.0/24` matches user `x`), `10.0.5.7.attacker.example`, `010.0.5.7` and `[10.0.5.7]` are names (no match), `/32` and `/0` rows, IPv6 case and compression (`2001:DB8::/32` matches `2001:db8::7`, `2001:db8::/32` matches `2001:DB8:0:0:0:0:0:7`), `::ffff:10.0.5.7` matches IPv6 ranges only, `fe80::/10` does not match `fe80::1%en0`, `2001:db8::/33` boundary
  - [ ] SC-169 all 17 rows (end to end): exit 10, stderr contains the line `nyckel: <P>:2: <reason>` with the reason of the row (`'match' has host bits set beyond the prefix length`, `'match' has an invalid prefix length`, `'match' is not a valid address range`), stderr does not contain the value, no `-G`, no connecting fake-ssh, backend operation count 0; the order of BR-39 a is kept (address first, then prefix length: `db/1` is an invalid address, `10.0.5.0/24/8` an invalid prefix length); prefix length `+24`, `-1`, `024`, empty rejected (Rust's integer parser alone would accept `+24`)
  - [ ] classification unit rows: a `match` is a CIDR rule only when its host part (after the last `@`) contains `/`; a `/` in the user part only is a glob rule (derived from the Terms entry; if the spec is ambiguous the engineer reports instead of guessing); a host part with `/` is never matched as a glob
  - [ ] SC-170 nine rows (mapping mode): `root@10.0.5.7` and `root@10.0.5.255` -> NYCKEL_ENTRY "router"; `Root@10.0.5.7`, `root@10.0.6.1`, `root@10.0.5.7.attacker.example`, `root@::ffff:10.0.5.7`, `bob@2001:db8:6::7`, `bob@fe80::1%en0` -> pass-through (no NYCKEL_ENTRY); `bob@2001:db8:5::7` -> "lan"
  - [ ] SC-171 three rows (mapping mode, matched CIDR rule): the connecting fake-ssh records NYCKEL_BINDING = `2\nrouter\troot@10.0.5.0/24`, 2 `-G` invocations, answers "canary-7f3a9c" (second `-G` 10.0.5.9), "orig-answer" with `not bound to root@10.0.6.1; prompt delegated`, and "orig-answer" with `not bound to root@10.0.5.9.attacker.example; prompt delegated`
  - [ ] SC-172: generic mode `--pass router -- ssh-runner admin@10.0.5.7 --next admin@10.0.6.1`: first gets "canary-7f3a9c", second "orig-answer" with the `not bound to admin@10.0.6.1` line, backend read count 1
  - [ ] SC-173 three rows: `explain t`, `--dry-run --pass router -- scp f t:/tmp/` and `-v t` show `rule: <P>:1 *@10.0.5.0/24` (stdout, stdout `binding:`, debug line) and no line containing `warning`; `needs_wildcard_warning` is false for every CIDR rule and the SC-148 table (7 rows) still holds
  - [ ] SC-174 nine unit rows: encode of one CIDR rule `2\nrouter\troot@10.0.5.0/24`; of a CIDR rule and `*` `2\nrouter\troot@10.0.5.0/24\nother\t*`; of a glob-only list `1\nrouter\troot@*.lab` (unchanged bytes, as before); decode of version 2 with `10.0.5.7` hit, with `10.0.5.7.attacker.example` no match; decode of `2` with `root@10.0.5.7/24`, with `10.0.5.0/33`, of `3...`, and of `1` with a CIDR rule -> invalid binding data; a version `2` value without a CIDR rule is accepted (DN-12); the version is decided over the rules actually encoded (mapping mode writes the rules up to the matched one, so a CIDR rule after the match leaves the version at `1`)
  - [ ] DN-12 round trip and size bound unchanged; no value from the config file appears in a diagnostic (canary strings in key and value positions, as SC-116)
- Verification: `CARGO_TARGET_DIR=target/tb cargo fmt --check && CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo clippy -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend config cidr hostcheck_cidr` and then the full `cargo test --features test-backend`
- Gate: host    Risk/notes: V2-R9, V2-A10, V2-A11. Parse with `std::net` plus the explicit prefix-length check of DN-16; compare as `u32`/`u128` under a mask (a /0 mask must not shift by the full width). If BR-39 a rows are not met by `FromStr` alone, add the check, never relax a row.

#### V2-17 — Benchmark script extension for NFR-19          [x] done
- Type: slice (operator-run measurement)
- Requirements: NFR-19 (NFR-16..NFR-18 kept)
- Agent: rust-engineer    Priority: P2    Size: S    Parallel group: G1
- Depends on: V2-13
- Files owned (may modify): `scripts/bench.sh`    Must not touch: everything else
- Context: NFR-19 is a Should target with a fixed method: pass-through pre-exec overhead (start to exec of `ssh`, including `ssh -V`, the config file and `ssh -G`; no backend access) p95 <= 200 ms over 50 consecutive runs, config file of 100 rules of which none matches the destination and no `default`, no `Match exec`, no canonicalisation.
- Acceptance criteria (verifiable):
  - [ ] the script adds a measurement for NFR-19 next to NFR-16..NFR-18, over `BENCH_RUNS` (default 50) runs, with p95 and baseline subtraction as for the others, budget 200 ms, a miss printed as a FINDING and not a failure
  - [ ] the generated config has 100 `[[host]]` rules, none of which matches the benchmark destination, no `default`, mode 0600, in a temporary `XDG_CONFIG_HOME`; a stub `ssh` answers `-V` and `-G` (printing `user` and `hostname` lines) and ends at the exec; the run touches no entry (no backend access is part of the claim, so the measurement needs no entry)
  - [ ] the existing refusal without `NYCKEL_BENCH_NATIVE=1`, the `TMPDIR` guard, the cleanup `trap` and the NFR-01/02/16/17/18 measurements are unchanged; the header comment documents NFR-19 and its conditions
  - [ ] statically checked only: `bash -n scripts/bench.sh` passes and `shellcheck` (if installed) is clean; the script is NOT executed
- Verification: `bash -n scripts/bench.sh` and `shellcheck scripts/bench.sh` (if installed, else reported as not run); review of the diff against the method of NFR-19
- Gate: host (static) / operator (measurement on the macOS development machine, release checklist)    Risk/notes: V2-R13. "Verified" means correct by review; the p95 numbers come from the operator. The script is meaningful only on code that includes V2-13.

#### V2-18 — E2E scenarios SC-175 and SC-176 (implemented, run on CI only)          [x] done (CONDITIONAL)
- Type: slice (CI-gated)
- Requirements: NFR-11, NFR-12, NFR-14 (list extended by SC-175 and SC-176), C-17, C-21 (run-time re-check), BR-27 e, BR-39 (with the real `ssh -G`), BR-40; scenarios SC-175, SC-176
- Agent: rust-engineer    Priority: P1    Size: S    Parallel group: G2
- Depends on: V2-15, V2-16
- Files owned (may modify): `tests/e2e.rs`, `tests/e2e_common/**`    Must not touch: `src/**`, `testbins/**`, `tests/common/**`, `.github/**`, `e2e/**`, `scripts/**`
- Context: The real OpenSSH client must agree with what the address-range rules and the no-destination outcome assume: which hostname `ssh -G` prints for `10.5`, `0x0a.0.5.7`, `010.0.5.7`, IPv6 forms and zone indexes (C-21), and that the proxy form passes through with a real server. Spec: SC-175, SC-176, E2E environment.
- Acceptance criteria (verifiable):
  - [ ] SC-175 (`#[ignore]`, `NYCKEL_E2E=1`): the config file has the four rules `admin@127.0.0.0/8`, `admin@::1/128`, `admin@10.0.0.0/8`, `admin@fe80::/10` (each with entry "router") with `[[host]]` headers at lines 1, 4, 7 and 10; the 12 rows run `nyckel explain <args>` and check exit 0 and the start of stdout exactly as listed (`<P>:1`, `<P>:4`, `<P>:7`, `<P>:10` or `rule: none (pass-through)`), with `<lo>` = `lo` on Linux and `lo0` on macOS; the row `admin@010.0.5.7` has both expectations under `cfg(target_os)` (macOS `10.5.7` form and rule line 7; Linux `8.0.5.7` and pass-through); no connection is made
  - [ ] SC-176 (`#[ignore]`, `NYCKEL_E2E=1`): config holds only `admin@localhost` -> `router`, SSH_ASKPASS is an askpass that prints `jump-pw-1`, SSH_ASKPASS_REQUIRE = "force"; `nyckel --ssh -p 2203 jumpuser@localhost true` exits 0, stderr has no line starting with `nyckel: `, the sshd-jump log has exactly one `Accepted password for jumpuser`, backend operation count 0
  - [ ] the existing E2E tests (SC-78..SC-85, SC-142, SC-143, SC-154, SC-155) are unchanged and still compile; a failing row names the row and the printed destination
  - [ ] the tests compile and lint; none is executed locally
- Verification: `CARGO_TARGET_DIR=target/tb cargo clippy --all-targets --features test-backend -- -D warnings && CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test e2e --no-run` (compile only; never `--ignored`)
- Gate: host (compile) / CI (run)    Risk/notes: V2-R11. "Verified" means a green CI e2e job (and the nightly with OpenSSH 8.4p1), not the local compile; the macOS rows are an operator step (NFR-12).

#### V2-19 — CI: name SC-175 and SC-176 in the E2E and nightly jobs; confirm nothing else changes          [x] done (CONDITIONAL)
- Type: enabling (CI)
- Requirements: NFR-11, NFR-14 (lists extended), NFR-15 and NFR-04 (the new fake-backend tests stay in the Linux and macOS jobs, network disabled, non-root; confirm)
- Agent: ci-pipeline-engineer    Priority: P1    Size: S    Parallel group: G2
- Depends on: V2-15, V2-16 (scenario names from V2-18)
- Files owned (may modify): `.github/workflows/e2e.yml`, `.github/workflows/nightly.yml`, `.github/workflows/ci.yml` (only comments and step names if needed), `e2e/probe.sh`, `e2e/run.sh` (only if a check below needs it)    Must not touch: `src/**`, `tests/**`, `scripts/**`, `.github/workflows/native.yml`, `e2e/Dockerfile`, `e2e/entrypoint.sh`
- Context: `cargo test ... --test e2e -- --ignored` already runs every ignored E2E test, so SC-175 and SC-176 run on every pull request (NFR-11) and nightly with OpenSSH 8.4p1 (NFR-14) once V2-18 lands; the job headers and step names must say so, and anything the new rows need from the container (no resolver entry is needed; the loopback interface is `lo`) must be confirmed.
- Acceptance criteria (verifiable):
  - [ ] the header comment and the step names of `e2e.yml` list SC-78..SC-83, SC-142, SC-143, SC-154, SC-155, SC-175 and SC-176; the nightly step and header list SC-78..SC-85, SC-142, SC-143, SC-154, SC-155, SC-175, SC-176 with the 8.4p1 client
  - [ ] the PR `test` matrix (macOS, Linux x86_64 and aarch64) still runs the full fake-backend suite with the network disabled and as a non-root user; the new tests need no network (no step to change, confirmed in the task report, or changed)
  - [ ] if `probe.sh` is touched, it still ends by truncating the sshd logs and `bash -n` passes; workflows stay SHA-pinned, `permissions: contents: read`, no secrets, no cache
- Verification: `actionlint .github/workflows/*.yml` (if installed, else reported as not run), `bash -n e2e/run.sh e2e/probe.sh e2e/entrypoint.sh`, `git diff --stat` shows only owned files; the workflow run itself is on GitHub, never locally
- Gate: CI    Risk/notes: V2-R11. Do not execute `e2e/run.sh` or docker locally. Mark CONDITIONAL until the first green CI run; if no file needs a change beyond names and comments the task is names only.

#### Traceability (v2.1 additions)
| Requirement | Tasks | Verified by (test/procedure) |
|---|---|---|
| FR-186, FR-187, BR-26 f, BR-12 (`--ssh` reserved), FR-121 | V2-13 | unit table of BR-26 f, SC-160, SC-161 (row 2), SC-111, SC-112 |
| FR-188, BR-40 a (2) and (4), b | V2-13 | SC-114, SC-115, SC-116 (empty file), SC-120 (last row), SC-158 |
| FR-188 (triggers BR-40 a (1) and (3)), BR-40 a (1) and (3) | V2-15 | SC-161 (row 1), SC-162 |
| FR-189, FR-190, FR-202 | V2-13 | SC-158, SC-159, SC-160 |
| FR-191, FR-203, FR-204, BR-40 c, E-70 | V2-13 | SC-158 (whole environment), SC-164, SC-167, unit (no `AskpassEnv`) |
| FR-192, BR-40 d | V2-13 | SC-158 (empty stdout and stderr), SC-115, SC-120 |
| FR-193, E-68 | V2-15 | SC-162 (row 1), SC-161 (row 1), SC-165 (row 4) |
| FR-194 | V2-13 | SC-115, SC-116, SC-120, SC-166 |
| FR-195, FR-205, BR-40 e, E-71 | V2-13 (V2-15 for the empty-argument ordering) | SC-163 (12 rows) |
| FR-196, FR-197, FR-198, BR-39 a, b, BR-28 f (CIDR rows), E-57 | V2-16 | SC-168, SC-169 (17 rows), classification unit rows |
| FR-199, FR-200, FR-206, FR-207, BR-39 c, d, BR-30 d, A-52, A-53 | V2-16 | SC-168 (23 rows), SC-170, SC-175 (E2E, V2-18) |
| FR-201, BR-41 | V2-14 | inspection (README), greps of the verification line |
| FR-127 (retired), E-52 (changed), E-53 (narrowed), contract change 11 | V2-13, V2-15 | SC-114, SC-115, SC-125 (row 2), SC-121 (rows unchanged), SC-136 (row 5) |
| BR-27 e, E-69, C-21 | V2-15 (fixture, unit, fake); V2-18 (E2E) | SC-162, SC-165 (rows 4 and 5), SC-136, SC-175 (rows `-V`, `-Q cipher`) |
| BR-34, DN-12 (format 2), DN-16, A-54, contract change 19 | V2-16 | SC-171, SC-172, SC-174 |
| FR-08, FR-11..FR-17, FR-56, FR-67, FR-129, FR-159, FR-160, BR-11 (pass-through exceptions), contract change 12 | V2-13 | SC-158, SC-164, SC-160 (row 7 keeps the option and variables) |
| FR-150, FR-152, FR-154, FR-156, FR-157, BR-14 (dry-run and explain columns), BR-36 (items 1, 2, 5, 9), BR-35 a, FR-171/FR-172 (CIDR gets no warning), contract change 17 | V2-13 (rule none, entry none, command), V2-15 (no destination line), V2-16 (warning) | SC-125, SC-164, SC-165, SC-166, SC-173 |
| FR-165, BR-37 (2.1 text), contract change 18 | V2-14 | SC-153 |
| NFR-19 | V2-17 | operator runs `scripts/bench.sh`; static check `bash -n` and shellcheck |
| NFR-11, NFR-12, NFR-14 (lists extended) | V2-18, V2-19 (NFR-12: operator) | CI e2e and nightly jobs; release checklist |
| Contract changes 11..19 | 11: V2-13, V2-15; 12: V2-13; 13: V2-13, V2-15; 14: V2-15; 15: V2-13; 16: V2-16; 17: V2-13, V2-15, V2-16; 18: V2-14; 19: V2-16 | the scenarios named per task |

Coverage of the new IDs (51 of 51 mapped, none unmapped): FR-186..FR-207 (22): FR-186, 187, 188, 189, 190, 191, 192, 194, 195, 202, 203, 204, 205 V2-13; FR-193 V2-15; FR-196..FR-200, FR-206, FR-207 V2-16; FR-201 V2-14. BR-39 V2-16; BR-40 V2-13 + V2-15; BR-41 V2-14. E-68, E-69 V2-15; E-70, E-71 V2-13. NFR-19 V2-17. C-21 V2-15 (fixture) + V2-18 (E2E). DN-16 V2-16. Decisions A-44..A-55 are implemented by the same tasks (A-44..A-50 V2-13/V2-15, A-51..A-54 V2-16, A-55 V2-14, A-48 V2-13); they are not requirement IDs.
Scenario coverage (SC-158..SC-176, 19 ids, plus the changed rows of SC-114, SC-115, SC-116, SC-120, SC-125, SC-136, SC-153): SC-158, SC-159, SC-160, SC-161 (row 2), SC-163, SC-164, SC-165 (rows 1 to 3), SC-166, SC-167, SC-114, SC-115, SC-116, SC-120, SC-125 V2-13; SC-161 (row 1), SC-162, SC-165 (rows 4 and 5), SC-136 (row 5) V2-15; SC-168, SC-169, SC-170, SC-171, SC-172, SC-173, SC-174 V2-16; SC-153 V2-14; SC-175, SC-176 V2-18 (+V2-19 CI). No scenario is unmapped.

### Task status log
(orchestrator updates checkboxes; never delete history)
- 2026-12-11: v0.2 plan created from spec 2.0, all V2 tasks `[ ] todo`. Awaiting plan approval (Gate B).
- 2026-12-11: Gate B approved by user (parallel groups in worktrees, local commit per verified task on claude/angry-tereshkova-ffdd53, never pushed). Starting G0: V2-01, V2-05.
- 2026-12-11: V2-05 done (README generic-mode section = BR-37, verified byte-identical by orchestrator diff; SC-153 test lands in V2-02).
- 2026-12-11: V2-01 done, merged. qa-verifier CONDITIONAL (cargo deny not installed for verifier; orchestrator ran cargo-deny 0.21: advisories/bans/licenses/sources ok, duplicate warnings only). S1: toml_edit =0.22.27. Out-of-list edits accepted: preflight.rs (check_ssh split, check_entry_exists pub; tell V2-06), fixtures_selftest/infra.rs, skeleton.rs. Interim: mapping mode has no config file checks (V2-03), no ssh -G deadline (V2-06), no host check (V2-08) - not releasable before those. procinfo/args.rs not declared (V2-04 adds mod).
- 2026-12-12: V2-02 done, merged. qa-verifier FAIL -> F-1 (SC-48 inner generic wrapper had no config rule; fixed with catch_all_config, KillOnDrop guard, 128+signal test) -> re-verified PASS (579 tests).
- 2026-12-12: V2-03 done, merged. qa-verifier PASS (595 tests, 11/11 mutations killed). Advisories: L1 inline `host=[{}]` reported as wrong type (not in REQS); L2 "(os error N)" suffix in "cannot read" messages; L3 blanket allow(dead_code)/unused_imports in src/config.rs, to be removed by V2-06/07/08. Out-of-list edit accepted: src/wrapper.rs uses `Selection`.
- 2026-12-12: V2-04 done, merged. qa-verifier CONDITIONAL -> F-1 (read_args composition untested) fixed via read_args_with + 2 tests, F-2 unsafe getppid replaced with safe parent_id, F-5 doc -> re-verified PASS (591 tests). Residual low: mutation M1b (parent-call ordering) survives; Linux live /proc read runs on CI only. V2-08 must reject R <= 1 (F-4).
- 2026-12-12: G1 merge interaction fixed by orchestrator: canary scan (tests/common/canary.rs) blocked on SC-116's FIFO; now scans regular files only (selftest added); config_file.rs SC-116 tests remove their deliberately planted canary config before the sandbox guard runs. Merged tree: fmt, clippy -D warnings clean; 678 passed, 0 failed, 19 ignored.
- 2026-12-12: V2-06 done, merged. Owner approved (2026-12-12) additive read-only accessors in src/config* (rule_lines, summary, rule_text, warning_text) for SC-128. qa-verifier PASS (709 passed, 0 failed; 4 mutations killed). Advisories: F-1 low, ssh -G output caps lack exact-boundary tests (`>=` mutation survives; carry to step-6 test audit); F-2 low, plain `--pass` -v lines (BR-35 a item 2) not yet emitted, owned by V2-07; destination.rs 403 lines; test helpers invocations/stderr_of duplicated in 3 files. Out-of-list edits accepted: main.rs, cli.rs, preflight/probe.rs, preflight/tests.rs.
- 2026-12-12: V2-07 done, merged. qa-verifier CONDITIONAL, accepted: all criteria PASS (736 passed, 0 failed; 5 mutations killed) except the --dry-run hook, DEFERRED to V2-09 (V2-01 left no report::dry_run stub; report.rs is V2-09's). V2-09 must add report::dry_run(&Plan), replace reject_dry_run in main.rs, split plan building out of wrapper::exec/exec_mapping, and remove allow(dead_code) on Plan.destination/host_check (L2). Advisory L1 low: E-65 message carries the "(os error N)" suffix (same as V2-03 L2; decide project-wide at step 6). Generic -v prints binding: lines instead of rule: (BR-35 a 4). V2-08 verifies SC-152 row 3.
- 2026-12-12: V2-09 done, committed on the feature branch (engineer worked in the main worktree after its isolated one was removed; disjoint from V2-08). Orchestrator-approved scope: Trace + Plan::*_traced in src/preflight/plan.rs; wrapper::command_words and program_and_args pub(crate); main.rs wiring; cli.rs stale allow removed. qa-verifier CONDITIONAL -> fix loop 1 (F1 E-58 dry-run report = `rule: --pass`, `entry: <entry>`, exit 9, `binding: none` debug-only; F2 PATH-order + generic SC-127 tests, mutant killed; F3 look_up via access(X_OK), directory -> 126; F4 exact warning check + -v rows; F5 no duplicated -o literal) -> re-verified PASS (761 tests). Assumption to record in REQS at step 6: E-58 dry-run report lines and no `host check:` line when no entry is selected. Advisories for step 6: Backend::label default "unknown" (only test stubs use it); Plan.destination unused with allow(dead_code); last SC-148 row (askpass has no warning) untested; `explain --dry-run` accepted as ssh args (V2-01 CLI).
- 2026-12-12: V2-08 done, merged with V2-09 (a9fdeb1, no conflicts; merged tree fmt/clippy clean, 812 passed, 0 failed, 19 ignored). qa-verifier CONDITIONAL (18/21 mutations killed, fail-closed order verified) -> fix loop 1 (F-1 SC-135 asserts the good ssh gets the canary directly; F-2 doc refs; F-3 delegate::usable_original pub(crate) and reused, delegation_action tests, 3 surviving mutants now killed; F-4 pid<=1 gate before executable read; read_args allow(dead_code) removed) -> re-verified, all fixed except F-5 low: stale askpass.rs/wrapper.rs line refs in docs/security-inspection.md (pending: docs-writer re-anchors against the merged tree). Test-integrity: release_binding.rs proxy fixture now has a destination (legitimate, verified by revert); dropped SC-135 stale-record assertion was trivially true. Approved out-of-list edits: delegate.rs and procinfo/args.rs (one keyword / one line). Linux /proc live read: CI only.
- 2026-12-12: G5 merged (d7cfa56): merged tree fmt/clippy clean, 812 passed, 0 failed, 23 ignored (4 new E2E). V2-10 CONDITIONAL: 4 E2E tests compile, match spec rows (qa read), run only on CI (V2-R4); orchestrator added order comments for write_config after generic (F2). Open: NFR-12 local macOS run lacks getent and /etc/hostname (F1). V2-11 CONDITIONAL: resolver entry, probe check, scenario ids in e2e and nightly; actionlint/shellcheck clean; orchestrator moved the probe comment (F1). Pending first green CI e2e and nightly run. V2-12 CONDITIONAL: bench.sh NFR-16..18 static review PASS; orchestrator moved the TMPDIR guard before mktemp (F-01); p95 numbers are operator-run; ssh -G is stubbed, so results are lower bounds; NFR-18 has no wildcard pattern (F-02). Docs: security-inspection.md re-anchored (58 refs) and 10 stale claims corrected; terminate_requester in on_signal marked pending security review (step 6).
- 2026-12-12: Step 6 audits: code-reviewer 0 blocker/0 major (2 minor, 1 nit); code-quality 78% (DIP 3, Simplicity 3); test-quality 82% (all >= 4); security 0 critical/0 high, 2 medium (macOS empty argv[0] misparse; env-var trust anchors, accepted by A-38 d and stated in README), terminate_requester approved async-signal-safe. Fix round merged (851c51e): security (parse_procargs2 requires the kernel 8-byte exec-path padding, else ambiguous -> delegate; O_NOCTTY; e2e resolver CI-only; doc verdicts), quality refactor (blanket allows and Plan.destination removed; destination::lookup cause; Env/Probe seam + 13 plan unit tests; Plan::for_target; cap boundary tests, `>=` mutant killed; Backend::label required; config paths in display form; report unit tests), tests (SC-148 askpass rows, SC-143 split, shared helpers, 4.5-20 s deadline bounds). Merged tree: fmt/clippy (host, default, linux) clean; 845 passed, 0 failed, 26 ignored. Deferred (spec changes): ssh -G user/hostname length cap (glob DoS, low), bidi/format chars in display form (low), "(os error N)" suffix. Accepted: orphan ssh -G after parent kill (no secret). Open risk: macOS padding rule measured on one macOS version (fails closed; CI macOS live-read test gives a 2nd data point). Re-audits deferred until the v2.1 additions (pass-through, CIDR; owner decision 2026-12-12) are implemented.
- 2026-12-12: v2.1 additions planned from spec 2.1 (Gate A approved 2026-12-12): tasks V2-13..V2-19 added under "### v2.1 additions: pass-through, --ssh, CIDR", all `[ ] todo`, V2-01..V2-12 unchanged. Groups G0 {V2-13, V2-14}, G1 {V2-15, V2-16, V2-17}, G2 {V2-18, V2-19}; critical path V2-13 -> V2-15 -> V2-18. Awaiting plan approval (Gate B).
- 2026-12-12: Gate B for v2.1 approved by the owner (V2-13..V2-19, groups G0 {13,14}, G1 {15,16,17}, G2 {18,19}; local commit per verified task, never pushed). Starting G0.
- 2026-12-12: G0 merged (8de622c + rustfmt fix): 867 passed, 0 failed, 26 ignored. V2-13 qa PASS (13/13; 9 mutations killed). Accepted: macOS CoreFoundation adds __CF_USER_TEXT_ENCODING when absent (pass-through env exact otherwise; documented in security-inspection item 4). Out-of-list fix accepted: testbins/fake_ssh_g.rs two-letter bare words were read as options. Carry to V2-15: F1 fixture selftest row for a bare two-letter destination; F2 tautological unit test a_pass_through_exec_applies_no_askpass_environment (rewrite around replace_process or drop); F3 SC-115 symlink test should assert no NYCKEL_ENTRY; F4 sc125_row should assert no connecting ssh. V2-14 done: BR-37 2.1 text verified byte-identical by orchestrator script; BR-41 section; SC-153 exit-status test. Test files over 400 lines: cli/tests.rs 427, preflight/plan/tests.rs 425, config/tests.rs 407.
- 2026-12-12: G1 merged (2b02c50): fmt/clippy (host, linux) clean; 905 passed, 0 failed, 26 ignored (after cargo clean -p nyckel of target/tb: a stale fake-ssh build had caused 2 false failures in QA). V2-15 qa PASS (6 mutations killed); out-of-list edits approved for V2-13 carry-overs (tests/config_file.rs, tests/explain_report.rs, src/wrapper/tests.rs); F2 tautological test dropped (SC-158 covers it). Advisories: SC-162 asserts only NYCKEL_ENTRY absence for no-destination rows; fake-ssh `-v -Q x` takes the connect path. V2-16 qa PASS (BR-39 a parser fuzzed vs an independent reference, 5M+ inputs, 0 disagreements; 10 mutations killed); approved one-line `mod cidr;` in src/config.rs; orchestrator rewrapped a 158-column doc line. Open: no test drives HostCheck::run with version-3 or v1-with-CIDR binding data (decode-level only; behaviour checked by QA scratch matrix) -> add at step 6. V2-17 done (static review by orchestrator: bash -n, shellcheck clean; plain and --ssh forms).
- 2026-12-12: G2 merged (3c64499): all V2 tasks done. V2-18 CONDITIONAL: 13 E2E tests (SC-175 12 rows with cfg(target_os) for row 6/7, SC-176) compile and match spec rows (qa read); orchestrator added ("Failed", 0) to SC-176 (QA-1). -o NumberOfPasswordPrompts added in pass-through is not visible in E2E (unit/fake-covered). Linux/glibc and 8.4p1 values unobserved until the first CI run (V2-R11); macOS rows are the NFR-12 operator step. V2-19 CONDITIONAL: comments and step names only (orchestrator review, actionlint clean).
- 2026-12-12: Re-audits over the whole feature at 90a670e: code-reviewer 0 findings (dry-run against real OpenSSH 10.6 matched spec); code-quality 49/60 82%, all pillars >= 4 (DIP and Simplicity 3 -> 4); test-quality 40/45 89%, all >= 4; security 0 critical/high/medium, 2 low. Low fixes merged (86236e7): HostCheck tests for binding format 3 / v1-with-CIDR / v2; IPv6 is_bound; macOS live padding test for all 8 residues + empty argv[0] (pass on this host); README Notes (IPv6 ranges match IPv4-embedding forms, ranges fall through, use --ssh everywhere); deny.toml review date 2027-06-01. Deferred minors: (os error N) suffix, duplicated child runner, Range parsed per match, >400-line test files, name collisions, Backend ISP split, ssh -G name length cap, bidi display, orphan ssh -G. Release hygiene: Cargo.toml version still 0.1.0.
- 2026-12-12: Final qa-verifier over c51d3c5..c2c86de: CONDITIONAL, no blocker. 909 passed, 0 failed, 39 ignored; fmt, clippy (host, default, linux), MSRV, cargo-deny clean; release build has no test backend (NFR-05). No missing evidence for v0.2 IDs; test-integrity 0 high/medium. Orchestrator fixed the security-inspection title and stale hostcheck line refs. Conditional: E2E SC-142/143/154/155/175/176 on CI, NFR-16..19 benchmarks and NFR-12 macOS run by the operator, Linux test execution, native backends. Note: same_family check in cidr.rs is redundant (equivalent mutant). Awaiting Gate C.
- 2026-12-12: Gate C approved by the user; merged claude/angry-tereshkova-ffdd53 into local main (not pushed).

## Plan: nyckel v0.3 1Password backend          spec: REQS.md (v3.0, ready, Gate A 2026-12-13, commit 8d15971)   planned: 2026-12-13   status: approved (Gate B 2026-12-13)

Scope: the 3.0 delta only: FR-208..FR-245, BR-42..BR-48 (+ changed BR-14/24/28/35/36/40), E-72..E-81, SC-177..SC-205, NFR-20..NFR-25, C-22..C-27, A-56..A-78, DN-17, contract changes 20..28. The v0.1 and v0.2 plans above are unchanged. Ids V3-T1..V3-T11.

### Assumptions / open risks
Assumptions
- V3-A1. New code: `src/backend/onepassword.rs` (reference grammar helpers, `op` lookup, env filter BR-47, child runner DN-17; NOT a change of the `Backend` trait: A3 of v0.1 stays; the askpass path selects it by entry-name form, BR-44), `testbins/fake_op.rs` (fake `op`, header comment documents its knobs, style of `testbins/fake_ssh.rs`), `tests/common/op_guard.rs` (PATH guard). V3-T1 fixes the public API of `onepassword.rs`; T3, T5 and T6 consume it and report instead of changing signatures.
- V3-A2. `Cargo.toml`: only V3-T1 (new `[[bin]] fake_op`/test registration, features as existing testbins) and V3-T7 (version 0.3.0) edit it; T7 runs after T1. No new dependency (libc and std suffice, DN-17); a need for one stops the task and goes to the orchestrator.
- V3-A3. Reference form is carried as a validated newtype next to `EntryName` (`src/backend/mod.rs`): native names stay BR-02, `op://` values BR-43 only (BR-42). Binding records and config store the raw string unchanged (SC-199).
- V3-A4. E2E SC-202 and the CI wiring are `#[ignore]` + `NYCKEL_E2E=1`, CI only. Workflow edits (`.github/workflows/*.yml`) are made in the working tree and listed, never pushed; no CI image installs `op`.
- V3-A5. NFR-23 (p95 <= 300 ms) is Should, measured by the owner in V3-T11 only; `scripts/bench.sh` is not touched and never run by an agent.
- V3-A6. README (V3-T10) is written from the spec; if NFR-22 item 6b/6c outcomes require extra README lines, V3-T11 returns them to docs-writer before Gate C.
Open risks
- V3-R1 (high) Safety: the real `op` is at /opt/homebrew/bin/op. Any test whose PATH contains it would start the real binary (prompt, vault). V3-T1 lands the PATH guard (NFR-20/21, SC-201) and the fake-backend check (NFR-25, SC-205) BEFORE any other test that starts a process; every later task builds on `Sandbox`.
- V3-R2 (high) Signal handler (V3-T4): kill + `waitpid` polling inside the async-signal handler (DN-17, DN-10) next to existing zeroing; ordering with BR-22 a release state and A-78 (signal `op` PID only, never the group).
- V3-R3 (high) Pipe reading with deadline, 1024-byte cap into the signal-registered buffer, no transient copy (FR-225); error paths must zero it.
- V3-R4 (medium) Unverified `op` behaviour (C-25, C-26, A-73): only NFR-22 on the owner's Mac settles it; release-blocking.
- V3-R5 (medium) E2E SC-202 runs on CI only; the first CI run may need one fix round.
- V3-R6 (low) Tests that pin the old version string or "invalid entry name" for `op://` values need migration (V3-T1, V3-T7).

### Definition of Done (all tasks)
- code formatted (`cargo fmt --check`) and linted (`cargo clippy --all-targets --features test-backend -- -D warnings`, also `cargo clippy -- -D warnings`); builds; acceptance tests written first and passing; unit tests for new logic to the test-quality tier; no skipped/weakened tests; no new warnings; docs/config updated; no secrets committed; verified by qa-verifier per task.
- SAFETY (repeat in every agent prompt):
  1. Never touch the real keychain, Secret Service or 1Password vault. The real `op` (/opt/homebrew/bin/op) is never started: every test PATH is set explicitly after clearing the environment, contains only sandbox directories, and `op` resolves to the fake `op` or to nothing (NFR-20/21; the guard of V3-T1 fails the test otherwise). No manual run of nyckel with an `op://` entry outside the harness.
  2. Only `CARGO_TARGET_DIR=target/tb cargo test --features test-backend` (never plain `cargo test`). The executable under test must hold `NYCKEL_TEST_BACKEND` (NFR-25).
  3. Never run `#[ignore]` tests (no `--ignored`/`--include-ignored`), `tests/native_*.rs`, `--test e2e`, `scripts/bench.sh`, `scripts/e2e-local.sh`, or anything that starts containers; these run on CI or by the owner.
  4. Engineers do not commit, push, tag or change git config; the orchestrator commits after verification. Workflow changes are listed, not pushed.
  5. Tests create files only under their sandbox; HOME, XDG_*, TMPDIR point into it.

### Execution order
Walking skeleton: V3-T1 (reference grammar + `--pass op://...` + fake `op` + askpass read happy path + PATH guard).
Parallel groups (disjoint file sets; at most 3 worktrees):
- G0 {V3-T1, V3-T10}: T10 is README only.
- G1 {V3-T2, V3-T3, V3-T5, V3-T7} after V3-T1. Disjoint: T2 = `src/config*`, `src/binding.rs`, `src/destination.rs`; T3 = `src/backend/onepassword.rs`, `src/askpass.rs`; T5 = `src/preflight*`, `src/wrapper.rs`; T7 = `src/mgmt.rs`, `src/cli.rs`, `Cargo.toml`. Recommend 3 at a time (T3, T5, then T2/T7).
- G2 {V3-T4, V3-T6} : T4 after T3 (`src/process_guard.rs`, `src/askpass.rs`); T6 after T5 and T2 (`src/report.rs`, `src/explain.rs`, `src/debug.rs`). Disjoint.
- G3 {V3-T8, V3-T9} after T3, T4, T5, T6, T7: T8 = `tests/e2e*`, `tests/common/e2e*`, `.github/**`; T9 = `docs/security-inspection.md` (read-only audit otherwise).
- G4 {V3-T11} owner, after all agent tasks and README.
Critical path: V3-T1 -> V3-T3 -> V3-T4 -> V3-T8 -> V3-T11 (T5 -> T6 joins at T8; T10 before T11).
Spikes: none (the spec's open `op` facts are settled by NFR-22, V3-T11).

### Tasks

#### V3-T1 — Walking skeleton: reference grammar, `--pass op://...` accepted, fake `op`, askpass reads one field, PATH guard          [x] done
- Type: skeleton (with enabling harness work)
- Requirements: FR-208, FR-211, FR-212, FR-213, FR-214, FR-221, FR-222, FR-223 (pipes), FR-224, FR-226 (success), FR-243, FR-240 (read list), BR-42, BR-43, BR-44, BR-47, BR-46 a/b/d (success path), C-23/C-24, E-72, NFR-20, NFR-21, NFR-25; scenarios SC-177, SC-178, SC-180, SC-198, SC-201, SC-205
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G0
- Difficulty: D3 — untrusted-input grammar, child process with secret on a pipe, new cross-cutting backend selection
- Depends on: none
- Files owned (may modify): `src/backend/mod.rs`, `src/backend/onepassword.rs` (new), `src/askpass.rs` (read branch for references), `src/cli.rs` (reference check after `--pass`, E-72 only), `src/error.rs`, `Cargo.toml`, `Cargo.lock`, `testbins/fake_op.rs` (new), `tests/common/**` (op_guard, Sandbox PATH check, fake-backend check), `tests/onepassword_skeleton.rs`, `tests/op_guard_selftest.rs`, migrated existing tests that pinned the old `op://` rejection.   Must not touch: `src/config*`, `src/preflight*`, `src/mgmt.rs`, `src/report.rs`, `src/process_guard.rs`, `README.md`
- Context: Proves the whole path (grammar -> wrapper accepts `--pass` -> ssh asks -> askpass runs `op read --no-newline <ref>` -> secret released via the existing buffer/release record) and installs the safety harness before anything else runs. Spec: BR-42..BR-47, DN-17, SC-177/178/180/198/201/205.
- Acceptance criteria (verifiable):
  - [ ] Given the valid and invalid tables of BR-43 (all listed examples, 512/513 bytes, `OP://`, `op:/`), when parsed, then valid ones are accepted and each invalid one is rejected with the BR-42 form decision (SC-177, unit)
  - [ ] Given `--pass` with an invalid `op://` value, then exit 2, BR-38 usage with `invalid 1Password reference:`, before the version check, fake-ssh and fake-op record 0 starts, backend op count 0 (SC-178, E-72)
  - [ ] Given fake `op` serving a valid field, when the askpass runs with `NYCKEL_ENTRY=<ref>`, then `op` is started with exactly `read --no-newline <ref>`, stdin `/dev/null`, environment without `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE`, `NYCKEL_*` and with `OP_*` unchanged, one trailing LF removed, the secret released once; native names still use the fake backend (SC-180, SC-198, BR-44)
  - [ ] Given any test PATH holding an `op` outside the sandbox, or an executable without the fake-backend selector, then the harness fails the test before starting a process; with the real `/opt/homebrew/bin/op` on PATH the guard test is red-by-design and asserted (SC-201, SC-205)
- Verification: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test onepassword_skeleton --test op_guard_selftest` then the whole `cargo test --features test-backend`; `strings target/tb/debug/nyckel | grep -c NYCKEL_TEST_BACKEND`
- Gate: host    Risk/notes: Fixes the API of `onepassword.rs` for T3/T5/T6 (lookup, env builder, child runner entry points). Never runs the real `op`.

#### V3-T2 — Rules, `default`, binding data and host check carry references          [x] done
- Type: slice
- Requirements: FR-209, FR-210, FR-215, FR-212, BR-28 f/g (reference rows), BR-31, BR-34, BR-43 f, E-57 (changed), E-58, E-59; scenarios SC-187, SC-188, SC-189, SC-190, SC-199, SC-07 (reference rows)
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G1
- Difficulty: D2 — known config/binding territory, byte-exact comparison is the security point
- Depends on: V3-T1
- Files owned (may modify): `src/config.rs`, `src/config/**`, `src/binding.rs`, `src/destination.rs`, `tests/config_reference.rs` (new), `tests/hostcheck_reference.rs` (new)   Must not touch: `src/askpass.rs`, `src/backend/onepassword.rs`, `src/preflight*`
- Context: A rule's `entry`, the `default`, and the entry of a binding record accept references; invalid `op://` values fail check f with the new reason; the host check compares references byte for byte.
- Acceptance criteria (verifiable):
  - [ ] Given a config whose rules/default hold valid references, when mapping mode selects a rule or the default, then that reference is the entry and the 1Password backend is chosen (SC-188)
  - [ ] Given two references differing only in letter case, then the binding/host check treats them as different entries (SC-189, E-58)
  - [ ] Given an invalid `op://` value in `entry` or `default`, then check f fails with `'<key>' is not a valid 1Password reference`, exit 10 (SC-190, E-57)
  - [ ] Given a binding record built from a reference, then the stored bytes equal the reference unchanged (SC-199); the host check for a reference entry accepts the bound host and fails closed on another (SC-187, E-59)
- Verification: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test config_reference --test hostcheck_reference` plus full suite
- Gate: host    Risk/notes: `default` stays unbound and unchecked (A-31).

#### V3-T3 — Read failure modes and limits of `op read`          [x] done
- Type: slice (error paths)
- Requirements: FR-222, FR-223, FR-225, FR-226, FR-227, FR-228, FR-229, FR-230, FR-231, FR-232, FR-233, FR-235, FR-243, FR-244, FR-245, BR-46 c/e/f/g, BR-47, BR-24 (3.0), BR-07, E-75, E-76, E-77, E-78; scenarios SC-181, SC-182, SC-183, SC-184, SC-186, SC-196, SC-197
- Agent: rust-engineer    Priority: P0    Size: M    Parallel group: G1
- Difficulty: D3 — pipe I/O with deadlines, secret buffer with zeroing on every path, child kill/reap
- Depends on: V3-T1
- Files owned (may modify): `src/backend/onepassword.rs`, `src/askpass.rs`, `testbins/fake_op.rs`, `tests/op_read_failures.rs` (new), `tests/op_read_limits.rs` (new)   Must not touch: `src/process_guard.rs`, `src/preflight*`, `src/config*`
- Context: Every failure aborts (BR-13), never delegates, never reads twice, and releases nothing; stdout goes straight into the signal-registered buffer (FR-225).
- Acceptance criteria (verifiable):
  - [ ] Given fake `op` rows (SC-182: 1024/1025/2 MiB bytes, empty, 1023, NUL/CR/LF, one trailing LF), then exact bytes are released only for valid rows, others abort with `invalid secret from 1Password`, over-limit child killed and reaped, no byte of stdout in any message
  - [ ] Given non-zero exit, killed by signal, missing `op`, mode-0644 `op` (SC-183, E-75, E-76), then abort reasons match BR-46 f exactly (first stderr line cut at 200 bytes then display form), askpass not delegated, `op` started once (SC-186)
  - [ ] Given an `op` that never exits or keeps stdout open (SC-184, scaled fake timeout knob), then SIGKILL to the `op` pid only, reaped within 2000 ms, abort `1Password read timed out after 60 s`; HOLD row per A-78
  - [ ] Given large stderr (SC-196) the read is not blocked; the release record exists before `op` starts (SC-197); env filter rows (SC-181)
  - [ ] No nyckel-held buffer outside the registered one holds the stdout bytes (unit on buffer type, SC-67; inspection noted for T9)
- Verification: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test op_read_failures --test op_read_limits` plus full suite
- Gate: host    Risk/notes: The 60 s timeout is tested through a test-backend-only override or a time knob in `fake_op`; no test waits 60 s; the knob must not exist in default builds.

#### V3-T4 — Handled signal during the `op read` (E-79)          [x] done
- Type: slice
- Requirements: FR-233, FR-234, E-79, BR-20, BR-22 a, DN-10, DN-17, A-78; scenario SC-185
- Agent: rust-engineer    Priority: P0    Size: S    Parallel group: G2
- Difficulty: D3 — async-signal-safe handler, kill + waitpid polling, unsafe
- Depends on: V3-T3
- Files owned (may modify): `src/process_guard.rs`, `src/askpass.rs` (child-PID registration only), `tests/op_read_signals.rs` (new)   Must not touch: `src/backend/onepassword.rs` beyond a PID-publish hook agreed in T3
- Context: A signal in the release state must end the `op` child before the existing zero/restore/exit steps, so no `op` outlives nyckel.
- Acceptance criteria (verifiable):
  - [ ] Given SIGINT, SIGTERM, SIGHUP, SIGQUIT each in turn while a fake `op` runs, then SIGKILL goes to the `op` pid only, the child is gone within 2000 ms, buffers zeroed, BR-20 c stderr line, nothing released, exit 128+signal, SIGTERM to R per FR-94 (SC-185)
  - [ ] Given a signal outside the release state, existing v0.1/v0.2 behaviour is unchanged (existing signal tests pass)
- Verification: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test op_read_signals --test abort_signals` plus full suite
- Gate: host    Risk/notes: Only `kill`, `waitpid`, `nanosleep` in the handler.

#### V3-T5 — Wrapper pre-flight: `op` lookup and `op --version`          [x] done
- Type: slice
- Requirements: FR-103 (3.0), FR-216, FR-217, FR-219, FR-220, FR-240, BR-14 (3.0), BR-40 e, BR-45 a/b/d/e, E-73, E-74, E-81, A-60, A-65, A-77; scenarios SC-179, SC-191, SC-204
- Agent: rust-engineer    Priority: P1    Size: M    Parallel group: G1
- Difficulty: D3 — child process with deadline in own process group, signal interaction (E-81)
- Depends on: V3-T1
- Files owned (may modify): `src/preflight.rs`, `src/preflight/**`, `src/wrapper.rs`, `tests/op_preflight.rs` (new), `testbins/fake_op.rs` (version knobs only, coordinate with T3: T5 adds only new env knobs)   Must not touch: `src/askpass.rs`, `src/backend/onepassword.rs` (consume only)
- Context: Instead of the FR-08 existence check, a reference entry checks only that `op` is present and version >= 2; no item read, no prompt; failure exits 5 even in mapping mode.
- Acceptance criteria (verifiable):
  - [ ] Given fake `op --version` rows (`2.41.1`, `2.0.0`, `2.30.0-beta.01`, `10.1.0` pass; `1.12.4`, `op version 2`, empty, non-zero, signal, not executable, missing, 5 s timeout fail), then pass starts the target and fails exit 5 with `nyckel: 1Password unavailable: <cause>` exactly per BR-45 b/d, target not started, no `op read` (SC-179, SC-191)
  - [ ] Given a mapped host (mapping mode) and a failing check, then exit 5 and no pass-through (BR-40 e)
  - [ ] Given a handled signal during `op --version`, then nyckel ends with its inherited disposition, no target, no `op read`, the version child left to end (SC-204, E-81)
  - [ ] Wrapper without `--dry-run` starts `op` only as `--version` (FR-217)
- Verification: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test op_preflight` plus full suite
- Gate: host    Risk/notes: Scaled timeout knob as in T3.

#### V3-T6 — `explain`, `--dry-run` and `-v` with a 1Password entry          [ ] todo
- Type: slice
- Requirements: FR-218, BR-35 (changed), BR-36 items 7/8, BR-45 c/d, E-73, FR-151, FR-152, FR-156, FR-157, FR-158, FR-161..FR-163; scenarios SC-192, SC-193
- Agent: rust-engineer    Priority: P1    Size: S    Parallel group: G2
- Difficulty: D2 — report formatting on an existing pattern
- Depends on: V3-T5, V3-T2
- Files owned (may modify): `src/report.rs`, `src/explain.rs`, `src/debug.rs`, `src/backend/mod.rs` (label only), `tests/op_report.rs` (new)   Must not touch: `src/preflight*`, `src/askpass.rs`
- Context: Reports show `backend: 1Password` and `entry status: not checked (1Password)` without starting `op`.
- Acceptance criteria (verifiable):
  - [ ] Given `explain`/`--dry-run` with a reference (wrapper, mapping, default), then the report equals the SC-192 rows, fake-op start count 0, no prompt
  - [ ] Given `op` missing, the report stops at `entry status: unavailable` with exit 5 (E-73)
  - [ ] Given `-v`, the log lines of SC-193 appear and contain no secret bytes (canary sweep)
- Verification: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test op_report --test explain_report --test dry_run` plus full suite
- Gate: host    Risk/notes: none.

#### V3-T7 — Management refusal, `ls`, version 0.3.0          [x] done
- Type: slice
- Requirements: FR-236, FR-237, FR-238, FR-239, FR-241, FR-05, E-80; scenarios SC-194, SC-195, SC-200
- Agent: rust-engineer    Priority: P1    Size: S    Parallel group: G1
- Difficulty: D2 — small CLI/mgmt change
- Depends on: V3-T1
- Files owned (may modify): `src/mgmt.rs`, `src/cli.rs` (mgmt branch only, after T1), `Cargo.toml`, `Cargo.lock`, `tests/mgmt_reference.rs` (new), tests that pin the old version   Must not touch: `src/askpass.rs`, `src/preflight*`
- Context: `add`/`set`/`rm` with one `op://` argument exit 2 before any backend, `op`, prompt or input; `ls` never starts `op`; `--version` prints `nyckel 0.3.0`.
- Acceptance criteria (verifiable):
  - [ ] Given `add|set|rm` with a valid or invalid `op://...`, then exit 2, reason `1Password entries are read-only; manage them in 1Password`, backend op count 0, fake-op starts 0, nothing written to the prompt, no input read (SC-194)
  - [ ] Given `ls`, then only native entries and fake-op starts 0 (SC-195)
  - [ ] Given `--version`/`-V` as only argument, stdout `nyckel 0.3.0\n` (SC-200)
- Verification: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test mgmt_reference --test mgmt_basic` plus full suite
- Gate: host    Risk/notes: none.

#### V3-T8 — E2E with real OpenSSH and fake `op`; suite-wide argument-list audit; CI wiring          [x] done
- Type: slice (tests)
- Requirements: FR-209, FR-221, FR-226, FR-240, FR-217, BR-46, C-07, NFR-20 (CI), NFR-24; scenarios SC-202, SC-203
- Agent: rust-engineer    Priority: P1    Size: M    Parallel group: G3
- Difficulty: D2 — existing E2E harness pattern
- Depends on: V3-T3, V3-T4, V3-T5, V3-T6, V3-T7
- Files owned (may modify): `tests/e2e.rs`, `tests/e2e_common/**`, `tests/op_argument_audit.rs` (new), `.github/workflows/e2e.yml`, `.github/workflows/native.yml` (only if needed; listed, not pushed)   Must not touch: `src/**`
- Context: Proves a reference entry works through a real `ssh` and that every `op` start in the suite uses one of the two allowed argument lists.
- Acceptance criteria (verifiable):
  - [ ] SC-203: the fake-op log of every test of the suite shows only `--version` or `read --no-newline <ref>` (host test, runnable)
  - [ ] SC-202: `#[ignore]` + `NYCKEL_E2E=1` test compiles, uses the fake `op` on a sandbox PATH, matches the spec rows (qa reads; runs on CI only)
  - [ ] NFR-24: native tests remain `#[ignore]`, `cfg(target_os)` and gated by `NYCKEL_NATIVE_TESTS=1`; `native.yml` is the only workflow that sets it (grep)
- Verification: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test op_argument_audit`; `cargo test --features test-backend --test e2e --no-run`; `grep -rn NYCKEL_NATIVE_TESTS .github/workflows`
- Gate: host (SC-202 CI only)    Risk/notes: V3-R5. The E2E is not executed locally.

#### V3-T9 — Security inspection update          [x] done
- Type: security
- Requirements: FR-225 (inspection), FR-233, FR-234, NFR-20, NFR-21, A-18 (not applicable to 1Password), A-62..A-64, A-69, A-77, A-78
- Agent: security-auditor    Priority: P1    Size: S    Parallel group: G3
- Difficulty: D3 — secret handling and signal path review
- Depends on: V3-T3, V3-T4, V3-T5
- Files owned (may modify): `docs/security-inspection.md`   Must not touch: `src/**`, `tests/**`
- Context: Records the inspection rows the traceability asks for: stdout read straight into the signal-registered buffer, every error path zeroes it, handler order, env passed to `op`, no secret in argv/logs.
- Acceptance criteria (verifiable):
  - [ ] The document lists, with file and line references, the buffer path of FR-225, the zeroing on each abort path, the signal handler order of DN-10/DN-17, and the env filter; any finding above medium is reported to the orchestrator
- Verification: read of the document against `src/backend/onepassword.rs`, `src/askpass.rs`, `src/process_guard.rs`; `git diff --stat` shows only the document changed
- Gate: host    Risk/notes: none.

#### V3-T10 — README section "1Password entries"          [x] done
- Type: docs
- Requirements: FR-242, BR-48 a-g
- Agent: docs-writer    Priority: P2    Size: S    Parallel group: G0
- Difficulty: D1 — documentation from the spec
- Depends on: none (final wording check after V3-T5)
- Files owned (may modify): `README.md`   Must not touch: `src/**`, `tests/**`, `REQS.md`
- Context: Points a. to g. of BR-48.
- Acceptance criteria (verifiable):
  - [ ] The section titled "1Password entries" states each of BR-48 a. to g.; existing README text and the generic-mode section stay byte-identical (existing README tests stay green)
- Verification: inspection against BR-48 a-g; `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --test readme_binding`
- Gate: host    Risk/notes: May get extra lines after NFR-22 (V3-A6).

#### V3-T11 — Owner demonstration NFR-22 (and NFR-23), release-blocking before Gate C          [x] done
- Type: hardware-validation (manual)
- Requirements: NFR-22, NFR-23, C-25, C-26, A-60, A-63, A-64, A-73, A-74
- Agent: OWNER (not an agent)    Priority: P0    Size: S    Parallel group: -
- Difficulty: D2 — manual run with the real `op` on the owner's Mac
- Depends on: V3-T1..V3-T10 merged
- Files owned (may modify): release checklist entry only    Must not touch: source
- Context: Only the owner's Mac has the real `op` 2.x, the desktop app and the E2E server container.
- Acceptance criteria (verifiable): record each item in the release checklist (environment: macOS, real `op` 2.x, 1Password app with CLI integration on, a dedicated test item holding the password of E2E user `admin`, E2E server container):
  - [x] 1. `nyckel --pass <test item reference> -p 2201 admin@localhost true` exits 0 and the sshd-pw log shows exactly one "Accepted password for admin"
    - Result: exit 0, 1 "Accepted password for admin", 0 "Failed password"
  - [x] 2. Number of authorisation prompts for two consecutive runs of (1) from the same tab within 10 minutes, and for one run from a new tab
    - Result: first run in a tab 1 prompt, second run in the same tab 0, run from a new tab 1
  - [x] 3. Prompt dismissed: abort line `1Password read failed: ...` with `op`'s text, ssh ended by SIGTERM, no "Failed password" in the sshd-pw log
    - Result: `1Password read failed: [ERROR] ... authorization prompt dismissed, please try again`, exit status 143 (SIGTERM), 0 "Failed password"
  - [x] 4. 1Password locked and unlock dismissed: the abort line
    - Result: same abort line, no password reached the server (app locked by the owner on request; the lock itself was not checked by the script)
  - [x] 5. During the read no text from `op` on the terminal and `op` consumes no typed input
    - Result: the terminal showed only the echo of the typed `abc`, and `abc` was still there for the shell afterwards
  - [x] 6. Run without a controlling terminal (`GIT_SSH_COMMAND='nyckel --ssh'`, as a Git GUI starts it): 6a prompt appears and read succeeds -> record in A-73; 6b read fails at once -> A-73 and README say 1Password entries need a terminal context (not blocking); 6c no prompt, read ends at the timeout -> same as 6b and README names the 60 s wait; 6d `op` writes to or reads from a terminal -> counts as a failure of item 5
    - Result: outcome 6a: prompt appeared, password accepted after 6 s. Simulated with `git ls-remote` in a new session without a terminal, not with a real Git GUI application
  - [x] 7. `explain` and `--dry-run` with the reference cause no authorisation prompt
    - Result: no prompt
  - [x] 8. First line of `op --version` has the form of BR-45 b
    - Result: `2.41.1`
  - [x] 9. NFR-23: 50 consecutive plain wrapper runs with `--pass <reference>`, p95 <= 300 ms (Should; a miss is a finding)
    - Result: p95 35 ms (minus the stub `ssh`), target met
  - [x] 10. With `OP_FORMAT=json` and with `OP_DEBUG=true` set, `op read --no-newline <reference>` writes the same stdout bytes as without; a change goes to the owner to decide whether BR-47 removes that variable
    - Result: plain, `OP_FORMAT=json` and `OP_DEBUG=true` gave the same stdout bytes; BR-47 stays as it is
  - A failure of 1, 3, 5, 7 or 8 blocks the v0.3 release. Observations update A-60, A-63, A-64, A-73.
- Run: 2026-12-28 on the owner's Mac: macOS 27.2.1, OpenSSH_10.6p1, `op` 2.41.1, 1Password 8.12.48, release build of `478fd0c`, E2E sshd container. The owner answered the prompts; a script in `.scratch/demo` (not committed) ran the commands and checked the results.
- Owner sign-off: signed off by the owner on 2026-12-28
- Verification: release checklist filled in and signed by the owner; orchestrator checks it before Gate C
- Gate: hardware    Risk/notes: Real vault touched only here, by the owner, on a dedicated test item.

### Traceability
| Requirement | Tasks | Verified by |
|---|---|---|
| FR-208, FR-211, FR-212, BR-42, BR-43, BR-44 | V3-T1 | SC-177, SC-198, SC-180 |
| FR-209, FR-210, FR-215, BR-28 f/g, BR-31, BR-34, E-57, E-58, E-59 | V3-T2 | SC-187..SC-190, SC-199 |
| FR-213, FR-214, E-72 | V3-T1 | SC-178 |
| FR-216, FR-217, FR-219, FR-220, BR-45 a/b/d/e, BR-40 e, E-73, E-74, E-81 | V3-T5 | SC-179, SC-191, SC-204 |
| FR-218, BR-45 c, BR-35/36 changes | V3-T6 | SC-192, SC-193 |
| FR-221..FR-224, BR-46 a/b, BR-47 | V3-T1 (happy path), V3-T3 | SC-180, SC-181 |
| FR-225..FR-232, FR-243..FR-245, FR-235, BR-46 c-g, E-75..E-78 | V3-T3 | SC-182..SC-184, SC-186, SC-196, SC-197; inspection V3-T9 |
| FR-233, FR-234, E-79 | V3-T3, V3-T4 | SC-185, SC-184 |
| FR-236..FR-239, E-80 | V3-T7 | SC-194, SC-195 |
| FR-240 | V3-T1, V3-T8 | SC-203 |
| FR-241 | V3-T7 | SC-200 |
| FR-242, BR-48 | V3-T10 | inspection |
| NFR-20, NFR-21, NFR-25 | V3-T1 (+DoD all tasks) | SC-201, SC-205 |
| NFR-24 | V3-T8 | SC-205, grep of workflows |
| NFR-22, NFR-23 | V3-T11 | owner demonstration, analysis |
| C-22..C-27, A-56..A-78, DN-17 | V3-T1, T3, T4, T5, T9, T11 | inspection; NFR-22 for unverified points |
| SC-202 (E2E) | V3-T8 | CI only |

### Task status log
(orchestrator updates checkboxes; never delete history)
- 2026-12-13: v0.3 plan created from spec 3.0 (Gate A 2026-12-13); all V3 tasks `[ ] todo`. Awaiting plan approval (Gate B).
- 2026-12-13: Gate B approved by the owner. Execution: T1 and T10 in parallel (disjoint files, same worktree), then T2, T3, T7; T5 after T3 (both edit testbins/fake_op.rs), T4 after T3, T6 after T5+T2; then T8, T9; T11 owner demo before Gate C.
- 2026-12-13: V3-T10 done (qa-verifier PASS; orchestrator fixed the quoting example and exit-5 wording), commit 6029608.
- 2026-12-13: V3-T1 done (qa-verifier CONDITIONAL -> fix loop 1 closed op-guard holes B1-B3 -> PASS; orchestrator tightened the raw-start allowlist to exact paths, N1). Notes: N2 E2E PATH must be guarded when T8 adds op:// E2E cases; pre-existing flakes fixtures_selftest ssh_g::g_records_argv (1/25-1/40, also on main) and procinfo_args default-feature failures (also on main) -> follow-ups, not v0.3.
- 2026-12-13: V3-T2 done (qa-verifier PASS), merged c46879b. Carry: T5 removes the native-store seeding in tests/hostcheck_reference.rs and re-runs full SC-188 (NYCKEL_ENTRY/BINDING record, one op --version); T8 adds an integration test for an invalid op:// NYCKEL_ENTRY in askpass (E-59/E-18); T6 updates tests/config_reference.rs sc188_* if the --dry-run format changes.
- 2026-12-13: V3-T7 done (qa-verifier CONDITIONAL -> fix loop 1 strengthened SC-194/195 tests -> PASS, mutation-checked). Pre-existing load-sensitive flake noted: procinfo::tests::start_time_is_identical_before_and_after_exec.
- 2026-12-13: V3-T3 done (qa-verifier CONDITIONAL -> 2 fix loops: LINGER knob implemented + kill mutation proven, timeout tests scaled to 2500 ms for load, closed-stdout check non-vacuous -> PASS), merged 4389f36; merged branch gates green, 1055 passed.
- 2026-12-13: V3-T4 done (qa CONDITIONAL -> fix loop: spawn-race (M3) and DN-17 order (M5) regression tests, SIG_DFL reset in signal tests, native crates use a spawn_watched stub; polish: balloon knob dropped, partial-read waits for drained pipe -> PASS), commit 3220d9b. Note: a PreToolUse hook blocks subagent writes to worktrees other than the session worktree, so T4 ran in the session worktree.
- 2026-12-13: V3-T5 done (qa CONDITIONAL -> fix loop: version-timeout test scaled to 2500 ms, 5 s default pinned, SIG_DFL reset, macOS no-#! row asserts the /bin/sh cause per new spec note C-28 -> PASS), merged 688325e. Merged branch: fmt, clippy (default, test-backend, Linux target type-check) clean; 1083 passed.
- 2026-12-13: V3-T8 done (qa PASS; mutation-checked SC-203 audit, F6a marker, E-59 test; SC-202 compiled only, runs on CI), commit 1eadad4; orchestrator added sc_202 to scripts/e2e-local.sh. Scope note: T8 also edited ci.yml (F5), tests/common/**, hostcheck_reference.rs, skeleton.rs, wrapper_env.rs, pass_through_support/mod.rs, op_guard_selftest.rs (routed F5/F6/E-59 items).
- 2026-12-13: V3-T9 done (security-auditor inspection, docs-writer wrote the section; qa CONDITIONAL -> doc refreshed for T8 state, stale refs fixed, TODOs resolved -> done). Open owner decisions: F1, F2, F3, F4, F7 (all low/info).
- 2026-12-13: Step-6 audits on main..d23f070: code-reviewer 0 blocker/0 major (3 minor, 2 nit); code-quality 83% (OCP 3); test-quality 89%; security-auditor 0 crit/high/med (F1-F4 low, F7/F8 info). Quality refactor 92b928f (backend::Source, plan Checked outcome, version.rs split, shared reap consts, test hardening) -> re-audit code quality 85% (all >= 4), test quality 91% (all >= 4); native-crate spawn stand-in restricted to the temp dir (293c98e); security doc refs refreshed (4328a54).
- 2026-12-13: Step-7 final qa-verifier: CONDITIONAL (no FAIL, no regression): 1119/1119 twice, clippy incl. Linux target clean, release build free of test knobs; all SC-177..205 verified except SC-202 (CI-only) and NFR-22/23 (owner demo, V3-T11). Low flake in the SC-204 SIGINT test under 8x load -> window widened to 8 s and assertion order fixed, 8x concurrent run green. Pre-existing on main, not worse: procinfo_args without test-backend, procinfo start_time flake under load, fixtures_selftest ssh_g flake. Status: ready for Gate C; V3-T11 (owner Mac demo, release-blocking) open.
- 2026-12-13: Gate C input from the owner: low findings F1-F3 deferred to a follow-up session (spec revision + fix); F4 accepted. Merge stays with the owner; V3-T11 (NFR-22/23 Mac demo) is release-blocking.

## Plan: nyckel revision 3.1, v0.3 low findings F1-F3          spec: REQS.md (v3.1, ready, Gate A 2026-12-13)   planned: 2026-12-13   status: merged into local main 2026-12-14
Branch `fix/ssh-pass-v0.3-low-findings` (from `feat/ssh-pass-v0.3`, no upstream). Size small, difficulty D3 (signal-handler ordering, untrusted text display, `PATH` trust). Planned in the main session, 4 sequential tasks, self-implemented (Opus). Same SAFETY rules as v0.3 (above).

- [x] R1 F1 handler order (FR-246, DN-10, DN-17, E-38, E-79): `on_signal` zeroes first, then `kill_and_wait`, then `terminate_requester`; test-only step log. Tests SC-206 `the_handler_zeroes_the_buffer_before_it_ends_the_op_child`, SC-212 `the_handler_zeroes_the_buffer_before_it_signals_the_requester` (`src/process_guard/tests.rs`); SC-185 `op_is_gone_before_the_sigterm_reaches_ssh` unchanged. Verify: `CARGO_TARGET_DIR=target/tb cargo test --features test-backend --bin nyckel process_guard`
- [x] R2 F2 display form (BR-21 i, j, DN-18): Cf (Unicode 17.0, 170 code points) and U+2028/U+2029 as `?`. Tests SC-207, SC-208 (`src/display.rs`), SC-209 (`tests/op_read_failures.rs`), SC-93 rows (`tests/prompt_terminal.rs`)
- [x] R3 F3 `op` lookup (BR-45 a, BR-46 a, A-81): only absolute `PATH` elements. Tests SC-210, SC-211 (`src/backend/onepassword/lookup_tests.rs`), SC-213 (`tests/op_read_failures.rs`), SC-214 (`tests/op_preflight_failures.rs`); NFR-21 guard also resolves relative elements against the command's working directory (`tests/common/op_guard.rs`, self-test in `tests/op_guard_selftest.rs`)
- [x] R4 `docs/security-inspection.md`: handler order, display form, `PATH` trust, findings table F1-F4
- Mutation check: every new test fails against the 3.0 code of its finding (handler order restored, `is_hidden_layout` removed, absolute filter removed) and passes on 3.1.

### Task status log
- 2026-12-13: spec revision 3.1 by requirements-engineer; requirements-auditor NOT READY (1 blocker = open Q48/Q49, 4 majors, 5 minors); owner at Gate A: Q48 `?`, Q49 yes, fix majors + minors 6-8, approve; fixes applied (SC-212 to SC-214 added).
- 2026-12-13: R1-R4 implemented in the main session; the code was written before the tests, so each new test was then run against the restored 3.0 behaviour and seen to fail. Gate: fmt, clippy (test-backend all targets, default, Linux target) clean; release build ok; 1135 passed, 0 failed, 40 ignored (not run).
- 2026-12-13: Review: qa-verifier PASS (10/10 criteria, 1135/1135, 3 mutants killed; low L1: SC-213 drives askpass directly via fake-ssh with `current_dir`/`PATH` instead of the spec's `ssh-runner --chdir --set PATH`; L2: no unkillable-`op` test, ordering is the guarantee). code-reviewer 0 blocker/0 major, 1 minor (R stand-in spun forever on a failed `fork`/non-EINTR `waitpid`; fixed: `requester_stand_in`, `reap`, `_exit(2|3|4)`), 1 nit (doc line refs; fixed). security-auditor: F1, F2, F3 CLOSED, 0 crit/high/med/low; Info: non-Cf invisible characters (CGJ, Hangul fillers, variation selectors, Braille blank) still pass, optional widening to Default_Ignorable_Code_Point; Info (pre-existing, local input): ssh path, original-askpass name and exec target in three diagnostics bypass the display form (preflight.rs:101-105, delegate.rs:66, wrapper.rs:124); stale doc refs fixed. Gate re-run green after the fixes (1135/0/40).
- 2026-12-14: Gate C: the owner ordered the merge of fix/ssh-pass-v0.3-low-findings into feat/ssh-pass-v0.3 and of that into local main (not pushed). V3-T11 (NFR-22/23 Mac demo) has not been run and stays release-blocking.
- 2026-12-28: V3-T11 (NFR-22/23 Mac demo) run on the owner's Mac: all ten items passed, git without a terminal had outcome 6a, p95 35 ms. Signed off by the owner the same day.

### Metrics
started: 2026-12-13 | finished: 2026-12-13 | size: small | difficulty: D3
dispatches: 6 (requirements-engineer:opus/high x2 (incl. resume), requirements-auditor:sonnet/high x1, qa-verifier:sonnet/high x1, code-reviewer:opus/high x1, security-auditor:opus/high x1; plus 1 FYI message) | self-implemented tasks: 4
gate reds: 3 (clippy too_many_lines, type_complexity, excessive_nesting) | escalations: none | review findings: 0/0/1 minor (+1 nit, 2 low QA notes, 2 info security)
spec rounds: 2 (audit NOT READY -> fixed after Gate A answers) | tokens: n/a

## Plan: Rename ssh-pass to nyckel and migrate existing users          spec: reqs/rename-nyckel.md (v3.4, ready)   planned: 2026-12-29   status: planned
D3. Branch `feat/rename-nyckel` (off origin/main bd920a1, no push to main). Sequential: one agent at a time, T-01 to T-08. The planner committed nothing.

### Assumptions / open risks
- **PR 15** (`claude/nohup-signal-and-ssh-timeouts`, open) touches ci.yml, docs/security-inspection.md, src/preflight.rs, src/preflight/probe.rs, src/process_guard.rs, src/destination.rs and several tests, with old-name lines among them. It will conflict with T-01 and T-06. Recommended: the owner merges PR 15 first and this branch is rebased before T-01. Otherwise, after its merge: take main's side in conflicts and re-run the T-01 script (kept for this).
- `reqs/rename-nyckel.md` and `reqs/index.md` are uncommitted. They must be tracked before T-02, because SC-236 reads tracked files and every allow-list row must match.
- Never on this machine: `cargo test -- --ignored` as a whole, `NYCKEL_NATIVE_TESTS` / the old native variable, `scripts/bench.sh`, or a hand-started build without `test-backend` that reaches `ls`/`add`/`migrate`. Listing tests (`--list`) is safe.
- A half-done rename of the fake-backend selector variable would send tests to the real keychain. T-01 renames product and harness in one pass and checks that before the first test run.
- BR-52, "an old config file exists" (dangling link at the new path): read as "opening the old path does not answer not-found".
- REQS.md gets the rename and the revision note only. The contract changes of 3.4 stay in the spec card (not merged into REQS.md rows).
- SC-238 and SC-239 live in `tests/old_name.rs` (allow-list reason) and are written in T-01; SC-236 is added there in T-02. Allow-list rows are added by the task that introduces the text; after T-07 the list equals the spec table.
- The 0.3.0 version expectation in `tests/mgmt_reference.rs` becomes 0.4.0. This is the only expectation change besides BR-51.
- Spec A-1 (deleting an old item shows no dialog) is unverified until SC-268. A-7: an unknown error on one item ends the run.

### Definition of Done (all tasks)
- Gate **G**: `cargo fmt --all --check && cargo clippy --locked --all-targets --features test-backend -- -D warnings && cargo clippy --locked --all-targets -- -D warnings && cargo clippy --locked -- -D warnings && cargo test --locked --features test-backend`
- Gate **GL** (Linux compile, from macOS): `cargo clippy --locked --all-targets --features test-backend --target x86_64-unknown-linux-gnu -- -D warnings`
- Gate **LT** (Linux runtime, Docker was running at planning time; command not yet tried): `docker run --rm --init -v "$PWD":/src:ro -w /src rust:1 bash -c 'useradd -m ci && runuser -u ci -- env HOME=/home/ci PATH=/usr/local/cargo/bin:/usr/bin:/bin RUSTUP_HOME=/usr/local/rustup CARGO_TARGET_DIR=/home/ci/target bash -c "git config --global --add safe.directory /src && cargo test --locked --features test-backend"'`. If Docker is down, report Linux runtime as CI-only.
- Acceptance tests written first and seen failing; one test per SC; no skipped or weakened tests; no new warnings; no new dependency; no secret in code, logs or commits.
- Commits are `feat:` or lower, without `!` and without a `BREAKING CHANGE:` footer. No push, tag, publish, repo or directory rename.

### Execution order
Walking skeleton: T-01. No parallel groups (shared files). Critical path: T-01 -> T-02 -> T-03 -> T-04 -> T-05 -> T-06 -> T-07 -> T-08.

### Tasks
#### T-01 — Mechanical rename of code, tests, build, CI, e2e, scripts and user pages; version 0.4.0          [x] done
- Type: skeleton
- Requirements: FR-254, FR-255, BR-51
- Agent: implementer    Priority: P0    Size: M (large but scripted)    Parallel group: -
- Difficulty: D3 — changes public names (binary, env, service); a partial rename can reach the real keychain
- Depends on: none (PR 15 decision first)
- Files owned: `src/**`, `tests/**`, `testbins/**`, `Cargo.toml`, `Cargo.lock`, `.github/workflows/**`, `e2e/**`, `scripts/**`, `book.toml`, `docs/*.md` except `security-inspection.md`, `docs/config.example.toml`, `docs/images/**`, `README.md`, `.scratch/rename/`    Must not touch: `REQS.md`, `PLAN.md`, `FEATURES.md`, `reqs/**`, `docs/decisions/**`, `docs/security-inspection.md`, `LICENSE-*`
- Context: spec "Rename" and BR-51. Behaviour is unchanged apart from names; no old-service or fallback code yet.
- Method: first record the test lists (SC-240) on macOS and in Docker to `.scratch/rename/before-{macos,linux}{,-ignored}.txt`. Then script `.scratch/rename/rename.sh`, in this order: repo URL; `SSH_PASS(?!WORD)` -> `NYCKEL`; `ssh-pass` -> `nyckel`; `ssh_pass(?!es)` -> `nyckel`; fix "an nyckel" -> "a nyckel". Never touch `SSH_PASSWORD` or `sshpass`. Names meaning "ssh passes ..." (`ssh_passes_through...`) also match the expression: reword by hand and record old -> new in `.scratch/rename/test-names.txt`.
- Acceptance criteria:
  - [ ] Before any test run: no `SSH_PASS_TEST_` text is left in `src`, `tests`, `testbins`; product and harness both use `NYCKEL_TEST_BACKEND`
  - [ ] `git grep -niE 'ssh[-_]?pass' -- src tests testbins Cargo.toml Cargo.lock .github e2e scripts book.toml README.md docs ':!docs/security-inspection.md' ':!docs/decisions'` shows only `"SSH_PASSWORD"` (2, `src/backend/onepassword/tests.rs`) and the old variables in `tests/old_name.rs`
  - [ ] SC-237 (`tests/skeleton.rs`), SC-238 and SC-239 (`tests/old_name.rs`) pass
  - [ ] `nyckel --help` columns stay aligned (the name is 2 characters shorter)
  - [ ] `Cargo.toml` and `Cargo.lock` say `nyckel` 0.4.0; service, label, record directories, build variable `NYCKEL_BUILD_VERSION`, archive names per BR-51
  - [ ] SC-241 (inspection): `ci.yml` release check searches the release binary for `NYCKEL_TEST_` and shows that the same search matches a `test-backend` build (own target dir)
  - [ ] SC-240: after-lists equal before-lists under the recorded name mapping, plus SC-237 to SC-239 new names; ignored list unchanged
- Verification: G; GL; LT; `cargo test --locked --features test-backend -- --list` and `-- --list --ignored` compared with the before-files; `scripts/e2e-local.sh` (Docker, fake backend, never the Keychain). Native tests: CI only (`native.yml`).
- Gate: host (+ Docker)    Risk/notes: do not hand-read REQS.md/PLAN.md; keep the script for a PR 15 replay.

#### T-02 — Rename history and project documents; enforce the allow-list (SC-236)          [x] done
- Type: docs
- Requirements: FR-254
- Agent: implementer    Priority: P0    Size: S    Parallel group: -
- Difficulty: D2 — new enforcement test with exact per-file counts over large history files
- Depends on: T-01
- Files owned: `REQS.md`, `PLAN.md`, `FEATURES.md`, `reqs/shell-setup.md`, `reqs/index.md`, `docs/decisions/**`, `docs/security-inspection.md`, `LICENSE-MIT`, `tests/old_name.rs`    Must not touch: `src/**`, `reqs/rename-nyckel.md`, **this plan section** (from its heading to the next plan heading or end of file)
- Context: spec "Allow-list" and the sentence after it. Edit the big files by script, never read them whole.
- Acceptance criteria:
  - [ ] `REQS.md` keeps `` or use `sshpass`, which exposes the password `` and gains the revision note `Until revision 3.3 the project was called ssh-pass`
  - [ ] `FEATURES.md` open name question becomes the answered line of the allow-list, exact text
  - [ ] `PLAN.md` keeps the three old git branch names with counts 3, 2, 2 outside this section; this section is byte-identical before and after
  - [ ] `reqs/index.md` keeps only `Rename the project from ssh-pass to nyckel`; `LICENSE-MIT` names "The nyckel contributors"; `OpenSSH password` and `SSH passwords` unchanged
  - [ ] SC-236 `the_old_name_appears_only_on_the_allow_list` passes, checks paths and lines of `git ls-files`, fails on an extra match, a wrong count and a row without a match (show each once by a temporary edit)
- Verification: G; `cargo test --locked --features test-backend --test old_name`; `git diff --stat`
- Gate: host    Risk/notes: `reqs/` files must be tracked first.

#### T-03 — Config file fallback to the old directory          [x] done
- Type: slice
- Requirements: FR-256, BR-52
- Agent: implementer    Priority: P0    Size: S    Parallel group: -
- Difficulty: D3 — decides which rules bind a secret to a host; `lstat` edge cases
- Depends on: T-02
- Files owned: `src/config.rs`, `src/config/load.rs`, `src/config/tests.rs`, `src/preflight/plan/inputs.rs`, `tests/config_file.rs`, `tests/common/mod.rs`, `tests/old_name.rs` (list rows)    Must not touch: `src/backend/**`
- Context: spec BR-52. One constant `"ssh-pass"` in `src/config.rs`, one in `tests/common/mod.rs`; all other code and tests use the constants.
- Acceptance criteria:
  - [ ] SC-242 (rows `XDG_CONFIG_HOME`, `HOME`, `nyckel` directory without file), SC-243, SC-245
  - [ ] SC-244: invalid new file (group-writable; unknown key) is exit 10 with the new path, old file not read
  - [ ] SC-246: neither file, `-v` names the `nyckel` path and the run passes through
  - [ ] SC-274: dangling link, unsearchable directory, `nyckel` as regular file are exit 10 and start nothing; dangling link without old file stays "no config" (SC-115 unchanged)
  - [ ] Every message, report and debug line names the file that was read; files are never merged
- Verification: G; `cargo test --locked --features test-backend --test config_file --test old_name`; LT
- Gate: host    Risk/notes: the permission row is meaningless as root.

#### T-04 — `nyckel migrate` (copy only): old-service access, fake fault injections, errors, hardening, signals          [x] done
- Type: slice
- Requirements: FR-259, FR-260, FR-261, FR-263, FR-264, FR-265, FR-267, FR-268, BR-54, BR-55, BR-56, E-83, E-85 to E-91, NFR-27
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — secrets in memory, signals, native stores, no-overwrite guarantee
- Depends on: T-03
- Files owned: `src/backend/**`, `src/migrate.rs` (new), `src/migrate/**`, `src/main.rs`, `src/cli.rs`, `src/cli/tests.rs`, `src/mgmt.rs`, `src/process_guard.rs`, `src/process_guard/**`, `tests/migrate.rs` (new), `tests/canary_sweep.rs`, `tests/common/**`, `tests/old_name.rs` (list rows)    Must not touch: `src/preflight*`, `src/askpass*`
- Context: spec "Migration". Backends get a current/old service choice (constant `"ssh-pass"` once, in `src/backend/mod.rs`); the fake holds and counts per service and gets the injections for SC-258 (read), SC-259, SC-261, SC-262, SC-272, SC-276. `src/backend/mod.rs` is also compiled into the native tests via `#[path]`. `--delete-old` is parsed here but must delete nothing and fail until T-05. Each secret goes into a signal-registered `ProtectedLine` (1024 bytes) for the write.
- Acceptance criteria:
  - [ ] SC-252, SC-253, SC-254, SC-255 (copy, idempotent with 0 read/write/delete, never overwrite, `nothing to migrate`)
  - [ ] SC-259, SC-260 (1023 bytes copied, 0 and 1024 refused), SC-272 (create-only write reports `entry already exists`)
  - [ ] SC-261: locked/unavailable/list denied stop with exit 4/5; earlier copies stay
  - [ ] SC-262 (SIGINT -> 130, rerun finishes), SC-275 (buffer zeroed, 143), SC-265 (order hardening, handlers, list), SC-276 (Linux)
  - [ ] SC-263 usage errors with operation count 0, SC-264 prompt under `NYCKEL_ENTRY`, SC-273 help line with the exact allow-list description, SC-266 canary sweep
  - [ ] `ls`, `rm` and askpass still see only service `nyckel`; a dialog refusal maps to per-entry `access denied`, not a stop
- Verification: G; `cargo test --locked --features test-backend --test migrate --test canary_sweep --test old_name`; GL; LT (SC-276 runs only on Linux)
- Gate: host (+ Docker)    Risk/notes: native read/write of the old service is proved in CI by T-05.

#### T-05 — `migrate --delete-old` and native-store tests          [x] done
- Type: slice
- Requirements: FR-262, FR-263, FR-268, FR-269, BR-54, E-83, E-84, E-86, E-92, NFR-27
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — irreversible deletion of stored passwords
- Depends on: T-04
- Files owned: `src/migrate.rs`, `src/migrate/**`, `src/backend/**`, `tests/migrate.rs`, `tests/common/fake_store.rs`, `tests/native_keychain.rs`, `tests/native_secret_service.rs`, `tests/common/keychain_guard.rs`, `tests/common/secret_service_session.rs`, `tests/old_name.rs` (list rows)    Must not touch: `src/preflight*`, `src/askpass*`
- Context: spec FR-262, FR-269. Delete only after reading the new entry in the same run with identical bytes; count old items per name without reading secrets (`list` removes duplicates today).
- Acceptance criteria:
  - [ ] SC-256 (exact stdout; each old entry read once), SC-257 (differing bytes: both kept, exit 1)
  - [ ] SC-258 (write denied, read-back denied, new entry vanishes: old kept), SC-271 (failed delete reported, others continue)
  - [ ] SC-270: two old items of one name, equal and differing bytes: none deleted, E-92 line
  - [ ] SC-267 (bytes `61 00 0D 0A FF 62`, labels, foreign item unchanged) in both native test files and SC-277 in the Secret Service file: `#[ignore]`, guarded by `NYCKEL_NATIVE_TESTS`, one `"ssh-pass"` constant per file
- Verification: G; `cargo test --locked --features test-backend --test migrate`; GL; `cargo test --locked --test native_keychain --no-run`; LT. SC-267 and SC-277 run in CI only (`native.yml`); report them as not run until CI is green.
- Gate: host; real stores CI only    Risk/notes: never run native tests against the user's keychain.

#### T-06 — Missing entry points to `nyckel migrate`          [x] done
- Type: slice
- Requirements: FR-257, FR-258, BR-53
- Agent: implementer    Priority: P0    Size: S    Parallel group: -
- Difficulty: D2 — one existence check at known call sites, no secret read
- Depends on: T-05
- Files owned: `src/preflight.rs`, `src/preflight/**`, `src/mgmt.rs`, `src/error.rs`, `src/wrapper.rs`, `src/report.rs`, `src/explain.rs`, `src/main.rs`, `src/backend/fake*`, `src/backend/mod.rs`, `tests/migrate_hint.rs` (new), `tests/common/**`, `tests/old_name.rs` (list rows)    Must not touch: `src/askpass*`
- Context: spec "Missing entry". Hint text once, in `src/error.rs`; tests build it from the old-name constant. PR 15 also edits `src/preflight.rs`.
- Acceptance criteria:
  - [ ] SC-247: `--pass`, mapping, `--dry-run`, `explain`, `rm`: exit 3, one stderr line ending in the hint, `entry status: not found`, no target, 0 reads
  - [ ] SC-248 (exact lines without hint, one old check), SC-249 (present entry: 0 old operations)
  - [ ] SC-250: failed old check (denied, locked, unavailable): original line, exit 3
  - [ ] SC-251: askpass aborts with `entry not found` and 0 old operations; 1Password entries never look
- Verification: G; `cargo test --locked --features test-backend --test migrate_hint --test old_name`; GL
- Gate: host    Risk/notes: askpass path gets no new backend operation.

#### T-07 — Upgrade note and documentation for 0.4.0          [x] done
- Type: docs
- Requirements: FR-266, FR-254
- Agent: docs-writer    Priority: P0    Size: S    Parallel group: -
- Difficulty: D2 — eleven points where wrong wording can lose a user's passwords
- Depends on: T-06
- Files owned: `docs/upgrading.md` (new), `docs/SUMMARY.md`, `docs/installation.md`, `docs/getting-started.md`, `README.md`, `docs/command-line.md`, `docs/configuration.md`, `docs/troubleshooting.md`, `docs/usage.md`, `docs/security-model.md`, `tests/old_name.rs` (list rows only)    Must not touch: `src/**`, other tests, BR-37 text in `docs/usage.md`
- Context: spec "Documentation" and the allow-list rows for `docs/` and `README.md`.
- Acceptance criteria:
  - [ ] SC-269: `docs/upgrading.md` holds points 1 to 11, including the old and new setup line for fish, bash and zsh and what shells with the old line do
  - [ ] Link `[Upgrading from ssh-pass]` once each in SUMMARY.md, installation.md, README.md
  - [ ] Install commands use tag `v0.4.0` and `nyckel-0.4.0-*` archives; no `0.3.0` install command left
  - [ ] `command-line.md` documents `migrate` (description exact, output lines, exit statuses); `configuration.md` the fallback once; `troubleshooting.md` the hint once
  - [ ] `tests/old_name.rs` allow-list equals the spec table row for row; SC-236 and the docs tests pass
- Verification: `cargo test --locked --features test-backend --test old_name --test docs --test readme_binding --test config_reference`; G; `mdbook build` if installed (else report as not run)
- Gate: host

#### T-08 — Security review of migrate, fallback and rename; final suite check          [x] done
- Type: security
- Requirements: FR-260, FR-262, FR-264, FR-268, FR-269, BR-52, NFR-27
- Agent: security-auditor    Priority: P1    Size: S    Parallel group: -
- Difficulty: D3 — secrets, deletion, config trust
- Depends on: T-07
- Files owned: none (report only; fixes go back to implementer)    Must not touch: everything
- Context: independent check before the orchestrator's final qa-verifier and code-reviewer pass.
- Acceptance criteria:
  - [ ] No path deletes an old item without a same-run byte comparison, overwrites a new item, prints a secret or a property of one, or leaves a secret buffer unzeroed (A-18 excepted)
  - [ ] Environment rename leaves no old `op` filter or askpass selector; the BR-52 fallback never reads the old file when the new path exists in any form
  - [ ] No open critical or high finding
  - [ ] Orchestrator: repeat the SC-240 lists (macOS and Docker) against `.scratch/rename/before-*`: every old test present, ignored list grew only by SC-267 and SC-277 tests
- Verification: review report with file:line evidence; G and LT on the final tree
- Gate: host (+ Docker)

### Manual checks and steps (owner, not agent tasks)
- SC-268, on the owner's Mac after T-05: entries stored by released 0.3.0, migrated by the new binary; record dialog counts for the existence check, copy and `--delete-old` (expected 0, one per entry, 0 for deletion). Record in the PR. Release-blocking.
- PR description: the SC-240 record and the kept matches (the allow-list).
- CI before merge: `ci`, `e2e`, `native` green (SC-267, SC-277 and the non-Docker platforms are proved only there).
- Rename the GitHub repository to `nyckel` just before the merge (`docs.yml` publishes to `/nyckel/` on push to main; the old Pages address does not redirect).
- `git remote set-url origin` in each clone; rename the local directory.
- After the merge, run `build.yml` on `main` to tag and publish v0.4.0 (until then the install commands do not work).

### Traceability
| Requirement | Tasks | Verified by (test/procedure) |
|---|---|---|
| FR-254 | T-01, T-02, T-07 | SC-236, SC-240 |
| FR-255, BR-51 | T-01, T-04 | SC-237, SC-238, SC-239, SC-241, SC-252, SC-267 |
| FR-256, BR-52 | T-03, T-08 | SC-242 to SC-246, SC-274 |
| FR-257, FR-258, BR-53 | T-06 | SC-247 to SC-251 |
| FR-259 to FR-261 | T-04 | SC-252 to SC-255, SC-272 |
| FR-262, FR-269, E-84, E-92 | T-05 | SC-256, SC-257, SC-258, SC-267, SC-270, SC-277 |
| FR-263, E-83, E-86 | T-04, T-05 | SC-258, SC-259, SC-271, SC-272 |
| FR-264, FR-267, E-89 | T-04 | SC-265, SC-276 |
| FR-265 | T-04 | SC-273 |
| FR-266 | T-07 | SC-269 |
| FR-268, BR-56, E-88 | T-04, T-05 | SC-262, SC-275, SC-266 |
| BR-54, BR-55 | T-04, T-05 | SC-252, SC-256, SC-261, SC-263 |
| E-85, E-87, E-90, E-91 | T-04 | SC-260, SC-261, SC-263, SC-264 |
| NFR-27 | T-04, T-05 | SC-253, SC-256 |
| Constraint: 0.4.0 | T-01, T-07 | `nyckel --version`; inspection |
| SC-268 | manual | owner's Mac |

### Task status log   (orchestrator updates checkboxes; never delete history)
- 2026-12-29: planned (8 tasks, sequential).

### Metrics
started: 2026-12-29 | finished: 2026-12-29 (ready for merge decision) | size: feature | difficulty: D3
dispatches: 15 (requirements-engineer:opus/high x1, requirements-auditor:sonnet/high x1, task-planner:sonnet/high x1, implementer:opus/high x4, implementer:sonnet/medium x2, docs-writer:sonnet/medium x1, qa-verifier:sonnet/high x3, code-reviewer:opus/high x1, security-auditor:opus/high x1) | self-implemented tasks: 0
gate reds: 1 (T-05, newer clippy) | escalations: none | review findings: 0 blockers, 0 majors, minors/lows only
spec rounds: 2 | tokens: over 2.3M subagent tokens reported

## Plan: Type a stored password into a tmux pane (`nyckel fill`)          spec: reqs/fill.md (v3.5, approved)   planned: 2026-12-29   status: planned
D3. Branch `feat/fill`. Sequential, `implementer` unless named: T-01 to T-07. The planner committed nothing.

### Assumptions / open risks
- **A-1 (tmux 3.2)** is unverified. T-02 retires it early. If a 3.2 behaviour differs, stop and raise the minimum with the owner (SC-306, E-95, docs, spec).
- **Signal cleanup is the design risk (T-06).** `on_signal` calls `_exit` and runs no destructors. FIFO, directory, own pipe, `cat`, `fzf` and tmux children must still go (FR-289), also while waiting for the reader. A `cat` blocked on opening an unlinked FIFO never ends by itself. A blocking secret read cannot be left to a polled flag.
- **SC-311**: a reader that closes after 1 byte need not make a write fail (the FIFO buffers 1024 bytes). The shim keeps the pipe command alive after closing, so that `pane_pipe` stays 1.
- The spec names no minimum `fzf` version. Use only old, stable options (Ubuntu 22.04 has 0.29).
- SC-318 speaks of tmux only. Tests with the real `fzf` (SC-298) follow the same skip rule, and `NYCKEL_REQUIRE_TMUX` requires `fzf` too.
- tmux under a C locale can replace non-ASCII text: pass `-u` to tmux calls.
- A pipe made between the BR-60 check and the opening stays (`if-shell -F`); cleanup closes a pipe only while `@nyckel_fill` names the run.
- `reqs/fill.md` must be tracked with the first commit (SC-236 reads tracked files). No new text holds the old project name.
- The secret in a test pane's record trips the canary guard: record files are named `answer-*` (`tests/common/canary.rs`).

### Test shims (built in T-01, used by all later tasks)
- `tests/common/tmux.rs`: finds the real `tmux`/`fzf` in the test process's `PATH`; starts a private server (`-u -S <sandbox>/s -f /dev/null`, sandbox environment) and kills only that one on drop. Every harness call passes `-S`; `TMUX` is never inherited. Helper `require_tmux()` skips when tmux is missing or older than 3.2, and fails instead when `NYCKEL_REQUIRE_TMUX` is set.
- Never put `/opt/homebrew/bin` or another system tool directory on the sandbox `PATH` (the real `op` is there; `op_guard` panics).
- `bin/tmux`: `sh` script that logs its arguments and runs the real tmux by absolute path. A control file selects a fault: drop `pipe-pane` (SC-310), replace its command (SC-311), delay the second BR-60 call 3 s (SC-321), hang the first (SC-312).
- `bin/fzf`: `sh` script that records arguments, environment and stdin, then returns input line N, exits with a status, or blocks. SC-298 links the real `fzf` instead.
- `testbins/fake_pane.rs` (`test-backend` only): sets `ICANON`/`ECHO` as asked, records raw bytes (CR not translated; CR ends a canonical line). Copies named `ssh`, `picocom`, `screen`, ... give `pane_current_command` (SC-292); keep them out of the sandbox `bin/` that holds fake `ssh`.

### Definition of Done (all tasks)
- Gate **G**: `cargo fmt --all --check && cargo clippy --locked --all-targets --features test-backend -- -D warnings && cargo clippy --locked --all-targets -- -D warnings && cargo clippy --locked -- -D warnings && NYCKEL_REQUIRE_TMUX=1 cargo test --locked --features test-backend` (tmux 3.8, fzf 0.74 local)
- Gate **GL** (Linux compile): `cargo clippy --locked --all-targets --features test-backend --target x86_64-unknown-linux-gnu -- -D warnings`
- Gate **T32** (tmux 3.2a, Docker; verified 2026-12-29): the steps of job `tmux-32` in `.github/workflows/ci.yml`, run in `docker run --rm --init -v "$PWD":/src:ro -w /src ubuntu:22.04`.
- MSRV: `cargo +1.87.0 check --locked --all-targets --features test-backend` if that toolchain is installed.
- One test per SC, named as in the spec, written first and seen failing; no skipped or weakened tests; no new crate (NFR-29); no new warnings; no secret in code, logs or commits.
- Never on this machine: the user's tmux server, `cargo test -- --ignored`, `NYCKEL_NATIVE_TESTS`, `scripts/bench.sh`, or a hand-started build without `test-backend`.
- Commits are `feat:` or lower, without `!` or `BREAKING CHANGE:`. No push without the owner's order.
- Closing gate: besides the final `qa-verifier` and `code-reviewer` pass, `security-auditor` reviews the whole diff (argv/env/log/buffer leaks, wrong-pane typing, FIFO permissions and escaping, signal cleanup).

### Execution order
Walking skeleton: T-01. Parallel group G1 {T-02, T-03} (`.github/**` and `src/**`, `tests/**` are disjoint). Critical path: T-01 -> T-03 -> T-04 -> T-05 -> T-06 -> T-07. T-02 must be resolved (A-1) before T-05.

### Tasks
#### T-01 — Walking skeleton: binding, popup, picker, `pipe-pane` delivery on a private tmux server          [x] done
- Type: skeleton
- Requirements: FR-270, FR-271, FR-272, FR-287 (order of hardening), BR-57, BR-59 (native names), BR-63
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — secret delivery through tmux, path escaping, a new test harness
- Depends on: none
- Files owned: `src/fill.rs`, `src/fill/**`, `src/main.rs`, `src/cli.rs`, `src/cli/tests.rs`, `src/error.rs` (status 12), `tests/fill.rs`, `tests/fill_args.rs`, `tests/fill_binding.rs`, `tests/common/**`, `testbins/fake_pane.rs`, `Cargo.toml`, `docs/usage.md` (binding block only)    Must not touch: `.github/**`, `REQS.md`, `src/askpass*`
- Context: proves D-1 and A-2 end to end with the fake backend before the safety work. Reuse `Backend`, `Secret`, `ProtectedLine`, `mgmt::protect`; `tmux`/`fzf` are looked up in absolute `PATH` elements only. One BR-60 format call exists from the start (`pane is gone` and an existing pipe, exit 12) so that SC-317 has a failure to show.
- Acceptance: SC-278 `fill_types_the_chosen_secret_and_enter`, SC-279 `no_enter_types_only_the_secret`, SC-283 `a_temporary_path_with_special_characters_works`, SC-317 `the_documented_binding_fills_the_pane_it_was_pressed_in`, SC-301 `fill_usage_errors_touch_nothing`, SC-302 `a_host_named_fill_is_reached_with_ssh_or_a_user`, SC-303 `fill_under_an_entry_variable_is_a_prompt`, SC-304 `help_names_the_fill_form`
- Verification: `NYCKEL_REQUIRE_TMUX=1 cargo test --locked --features test-backend --test fill --test fill_args --test fill_binding`; G; GL
- Gate: host    Risk/notes: tmux expands `#` and `%` in the pipe command; attach needs `TERM` in the cleared environment; keep the socket path short (104 bytes on macOS). Not usable as a feature until T-03.

#### T-02 — CI: run the tmux tests, with one job on tmux 3.2          [x] done, CI run pending a push
- Type: enabling (retires A-1)
- Requirements: SC-318, A-1, D-9
- Agent: ci-pipeline-engineer    Priority: P0    Size: S    Parallel group: G1
- Difficulty: D2 — known workflow, one new job
- Depends on: T-01
- Files owned: `.github/workflows/ci.yml`, gate T32 line of this section    Must not touch: `src/**`, `tests/**`
- Context: spec SC-318. Failures of the 3.2 run that need product or test changes go back to `implementer` (after T-03).
- Acceptance criteria:
  - [ ] Linux and macOS test jobs install `tmux` and `fzf` while the network is up and set `NYCKEL_REQUIRE_TMUX`; on Linux it is also in the `env` list of the `off()` function, which drops all other variables
  - [ ] A further job (for example `ubuntu:22.04`, tmux 3.2a) prints `tmux -V`, fails unless it is 3.2 or 3.2a, and runs the fill tests with `NYCKEL_REQUIRE_TMUX`
  - [ ] `glibc-231` (tmux 3.0a) and `msrv` still pass: fill tests skip there
  - [ ] Actions stay pinned by commit SHA, `permissions` unchanged
- Verification: gate T32 locally (run SC-278, SC-283, SC-317 green on 3.2a); `actionlint` if installed; green `ci` run after the owner allows a push (report as not run until then)
- Gate: host (+ Docker), CI

#### T-03 — Pane refusals, second check, echo state and confirmation          [x] done
- Type: slice
- Requirements: FR-273, FR-282, FR-283, FR-284, BR-60, BR-61, BR-62, D-2, D-3, D-5, D-6, E-94 to E-98
- Agent: implementer    Priority: P0    Size: M    Parallel group: G1
- Difficulty: D3 — terminal state and ordering decide whether a password is shown or misdirected
- Depends on: T-01
- Files owned: `src/fill.rs`, `src/fill/**`, `src/tty.rs`, `tests/fill_refusals.rs`, `tests/fill.rs`, `tests/fill_args.rs`, `tests/common/**`, `testbins/fake_pane.rs`    Must not touch: `.github/**`, `src/askpass*`
- Context: spec "Safety", BR-60 to BR-62. BR-61 is a pure function of (command, terminal flags) with unit tests; `#{pane_tty}` is opened with `O_NOCTTY`.
- Acceptance: SC-280 `leaving_the_picker_types_nothing`, SC-285 `a_pane_that_cannot_take_the_secret_is_refused_before_the_picker`, SC-286 `the_pane_is_checked_again_before_typing`, SC-287 `a_changed_program_is_refused`, SC-288 `an_echo_state_that_changes_after_the_choice_is_refused`, SC-289 `a_pane_that_shows_input_needs_a_confirmation`, SC-290 `an_unreadable_terminal_needs_a_confirmation`, SC-291 `a_password_prompt_needs_no_confirmation`, SC-292 `a_relay_is_reported_as_not_checkable`, SC-305 `missing_programs_and_tmux_are_reported`, SC-306 `tmux_versions_before_3_2_are_refused`
- Verification: `NYCKEL_REQUIRE_TMUX=1 cargo test --locked --features test-backend --test fill --test fill_refusals --test fill_args`; G; GL
- Gate: host    Risk/notes: the confirmation tests run nyckel on a pseudo-terminal (`tests/common/pty.rs`). Read the secret only after the confirmation; assert read count 0 on every refusal and "no".

#### T-04 — Picker: references, `[[entry]]` descriptions, pane context, 1Password read          [x] done
- Type: slice
- Requirements: FR-270, FR-274 to FR-281, FR-285, FR-291, BR-58, BR-59, D-7, D-8, E-99, E-100
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — untrusted pane text and file text shown to the operator; selection integrity; environment of `fzf`
- Depends on: T-03
- Files owned: `src/config.rs`, `src/config/schema.rs`, `src/config/tests.rs`, `src/fill.rs`, `src/fill/**`, `src/display.rs`, `src/backend/onepassword.rs`, `tests/fill_picker.rs`, `tests/fill.rs`, `tests/config_file.rs`, `tests/common/**`    Must not touch: `src/askpass*`, `src/preflight*`
- Context: spec "Configuration" and "Picker". Select by line position, never by text; strip every `FZF_*` variable; reuse `display_one_line` and the `op` read of BR-46.
- Acceptance: SC-284 `fill_types_a_1password_secret`, SC-293 `the_picker_lists_native_entries_and_every_reference`, SC-294 `the_picker_shows_the_pane_context`, SC-295 `shown_text_has_no_control_characters`, SC-296 `fzf_gets_texts_on_stdin_only`, SC-297 `equal_looking_lines_select_the_right_entry`, SC-298 `the_real_fzf_searches_name_and_description`, SC-299 `references_are_offered_when_the_store_cannot_be_listed`, SC-300 `nothing_to_offer_is_an_error`, SC-307 `entry_tables_are_checked`, SC-308 `entry_tables_do_not_affect_other_modes`
- Verification: `NYCKEL_REQUIRE_TMUX=1 cargo test --locked --features test-backend --test fill_picker --test fill --test config_file`; `cargo test --locked --features test-backend --bin nyckel config`; G; GL
- Gate: host

#### T-05 — Secret bytes, failed reads, time limits and incomplete writes          [x] done
- Type: slice
- Requirements: FR-285, FR-289, BR-63, BR-64, BR-65, NFR-28, D-4, E-96, E-101 to E-105
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — deadlines around a FIFO with no reader and a partial secret in a pane
- Depends on: T-04, T-02
- Files owned: `src/fill.rs`, `src/fill/**`, `tests/fill.rs`, `tests/fill_failures.rs`, `tests/common/**`, `testbins/fake_pane.rs`    Must not touch: `src/askpass*`, `src/process_guard*`
- Context: spec BR-63, BR-64, error cases. Open the FIFO non-blocking against the NFR-28 deadline and write through that one opening.
- Acceptance: SC-281 `fill_types_long_and_non_ascii_secrets_unchanged`, SC-282 `a_secret_that_cannot_be_typed_is_refused`, SC-309 `a_failed_read_types_nothing`, SC-310 `a_pipe_without_a_reader_ends_in_time`, SC-311 `an_interrupted_write_is_reported_as_incomplete`, SC-312 `a_tmux_call_that_hangs_is_ended`, SC-321 `a_slow_second_check_types_nothing`
- Verification: `NYCKEL_REQUIRE_TMUX=1 cargo test --locked --features test-backend --test fill --test fill_failures`; G; GL; T32
- Gate: host (+ Docker)    Risk/notes: canonical terminals cut lines at 1024 bytes (SC-281 uses raw mode and `y`).

#### T-06 — Signals, hardening failures and the secrecy sweep          [x] done
- Type: security
- Requirements: FR-286 to FR-289, BR-66, E-106, E-107
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — async-signal-safe cleanup of files, a tmux pipe, children and secret buffers
- Depends on: T-05
- Files owned: `src/process_guard.rs`, `src/process_guard/**`, `src/fill.rs`, `src/fill/**`, `tests/fill_failures.rs`, `tests/canary_sweep.rs`, `tests/common/**`    Must not touch: `src/askpass*` (askpass behaviour and SC-185, SC-206, SC-212 stay unchanged)
- Context: spec FR-286 to FR-289 and the risk above. Settle the cleanup design first and state it in the report.
- Acceptance: SC-313 `a_signal_during_fill_leaves_nothing_behind` (SIGINT, SIGTERM, SIGHUP in the picker, at the confirmation, in a blocked read, waiting for the reader), SC-314 `a_signal_while_typing_zeroes_the_secret`, SC-315 `failed_hardening_or_handler_setup_ends_fill_before_any_store_access`, SC-316 `the_secret_appears_only_in_the_pane`
- Verification: `NYCKEL_REQUIRE_TMUX=1 cargo test --locked --features test-backend --test fill_failures --test canary_sweep`; `cargo test --locked --features test-backend --bin nyckel fill`; `cargo test --locked --features test-backend --bin nyckel process_guard`; G; GL; T32
- Gate: host (+ Docker)    Risk/notes: SC-316 has a positive control (the target pane got the secret) and also checks `list-buffers`, `show-messages` and process arguments and environment.

#### T-07 — Documentation and `REQS.md` revision 3.5          [x] done
- Type: docs
- Requirements: FR-290, NFR-29, spec "Documentation" 1 to 6 and "Contract changes"
- Agent: docs-writer    Priority: P1    Size: S    Parallel group: -
- Difficulty: D2 — security wording that must not promise more than the code does
- Depends on: T-06
- Files owned: `README.md`, `docs/usage.md`, `docs/command-line.md`, `docs/configuration.md`, `docs/config.example.toml`, `docs/security-model.md`, `docs/security-inspection.md`, `REQS.md`, `reqs/index.md`    Must not touch: `src/**`, `tests/**`, `reqs/fill.md`
- Context: edit `REQS.md` by search, never read it whole. SC-317 reads the binding from `docs/usage.md`: keep that line exact.
- Acceptance criteria:
  - [ ] SC-320: every point of "Documentation" 1 to 6 is present, including no host binding, the echo risk and the `screen` confirmation; the `[[entry]]` block passes `tests/docs.rs`; A-3 (`pwfeedback`) is noted
  - [ ] `docs/command-line.md` has the form, exit status 12, the wider meaning of 1, 3, 5 and 8, `TMUX`, and `fill` among the names that need `--ssh` (BR-57)
  - [ ] `REQS.md` is version 3.5 with a revision line, and carries the contract changes: FR-121, BR-26 a, BR-38 (`fill` is a command word); BR-28 f (`[[entry]]`); additions to BR-09, BR-22, FR-42, FR-47, FR-70, FR-180, FR-181 per BR-65, BR-66, FR-287, FR-288
- Verification: `cargo test --locked --features test-backend --test docs --test config_reference --test readme_binding --test old_name`; `NYCKEL_REQUIRE_TMUX=1 cargo test --locked --features test-backend --test fill_binding`; `mdbook build` if installed
- Gate: host

### Manual check (owner, release-blocking)
- SC-319: on macOS and Linux with the real store, a local `sudo`, a `sudo` over SSH and a serial-console login with the documented binding. Record tmux and `fzf` versions, the state shown for each, and the keychain and 1Password dialogs (A-4) in the pull request.

### Traceability
| Requirement | Tasks | Verified by |
|---|---|---|
| FR-270 to FR-272, BR-57, BR-63 | T-01, T-04, T-05 | SC-278, SC-279, SC-283, SC-301 to SC-304, SC-317 |
| FR-273, D-5 | T-03 | SC-280, SC-289 |
| FR-274, FR-275, BR-58, D-7 | T-04 | SC-307, SC-308 |
| FR-276 to FR-281, FR-291, BR-59, D-8 | T-04 | SC-293 to SC-300 |
| FR-282 to FR-284, BR-60 to BR-62, D-2, D-3 | T-03 | SC-285 to SC-292 |
| FR-285 | T-04, T-05 | SC-284, SC-309 |
| FR-286 to FR-289, BR-66, D-1 | T-06 (order from T-01) | SC-313 to SC-316 |
| BR-64, BR-65, D-4, D-6 | T-05 | SC-281, SC-282 |
| NFR-28 | T-05 | SC-310, SC-321 |
| NFR-29, FR-290 | all, T-07 | inspection, SC-304, SC-320 |
| D-9, A-1, E-95 | T-02, T-03 | SC-306, SC-318 |
| E-93, E-94 | T-01, T-03 | SC-301, SC-305 |
| E-96 to E-98 | T-03, T-05 | SC-285 to SC-288, SC-312, SC-321 |
| E-99 to E-105 | T-04, T-05 | SC-282, SC-299, SC-300, SC-309 to SC-311 |
| E-106, E-107 | T-06 | SC-313, SC-315 |
| SC-319 | manual | owner |

### Task status log   (orchestrator updates checkboxes; never delete history)
- 2026-12-29: planned (7 tasks; G1 = T-02, T-03).

### Metrics
started: 2026-12-29T18:35 | finished: 2026-12-29T21:51 | size: feature | difficulty: D3
dispatches: 18 (requirements-engineer:opus/high x1, requirements-auditor:sonnet/high x1, task-planner:sonnet/high x1, implementer:opus/high x5, ci-pipeline-engineer:sonnet/medium x1, docs-writer:sonnet/medium x1, qa-verifier:sonnet/high x6, code-reviewer:opus/high x1, security-auditor:opus/high x1) | self-implemented tasks: 0
gate reds: 1 (racy fill_binding test, fixed by orchestrator) | escalations: none | review findings: 0 blockers / 0 majors / minors open (see Open items)
spec rounds: 2 | tokens: n/a

### Open items after final review (2026-12-29, not fixed)
- Security lows: echo state not re-read right before the write; FIFO reopen without O_NOFOLLOW/fstat; CI image and rustup not pinned; security-model.md "two exceptions" wording.
- Test/code hygiene: tmux-32 job does not run canary_sweep; DN-10 and an askpass cross-thread signal test; third copy of the check-and-copy secret code; files over 400 lines.
- SC-319 manual check (release-blocking); CI run needs a push.

## Plan: Pick an entry for a host without a rule, and remove `default`          spec: reqs/pick-unmatched.md (v3.6, approved)   planned: 2026-12-31   status: planned
D3. Branch `feat/pick-unmatched`. The planner committed nothing and touched only this section.

### Assumptions / open risks
- **One `feat!:` commit** holds T-01 and T-02. All later commits are `feat:`, `test:`, `docs:` or `ci:` without `!` or `BREAKING CHANGE:`. The pull request is merged with a merge commit, not squashed.
- Between T-02 and T-04 the BR-67 message names `unmatched = "pick"`, which is not yet accepted. Nothing is released from that state.
- **`fzf` behaviour is unverified** (A-4, first line preselected, header width, restore on SIGTERM, typed-ahead Enter). T-03 retires this before the skeleton. If a finding contradicts the spec, stop and ask the owner.
- **Controlling terminal (BR-73):** `/dev/tty` has one inode for all terminals. Planned lock key: the session ID (`getsid(0)`), one controlling terminal per session. File name `tty-<sid>.lock`, so `purge_stale` keeps it. "No release record" in tests must not count lock files.
- **Lock API:** MSRV 1.87 has no `File::lock`; use `libc::flock` with `LOCK_NB` polling.
- **BR-76:** write no rule when the hostname holds `@` (the pattern is split at the last `@`, so the rule would not match) or `<user>@<hostname>` is over 255 bytes (invalid pattern).
- **BR-74, `-v` wrapper with BR-69 d or e false:** `picker: off: ...` is followed by the pass-through lines, not the three picker lines. If d and e both fail, name d.
- **BR-79:** the FR-291 reason line also counts toward the height, else fewer than three list lines fit.
- **BR-75** has no reason for a failed `tcflush`: use `fzf failed: <cause>`. After any E-111 line the signal state is c, as after a left picker.
- **Display spoofing (not required by the spec):** a continuation line of a long hostname could read like `user: ...`. Indent continuation lines so they cannot be taken for a label (T-08).
- **Accepted:** FR-313 writes the rule after the lock has ended (BR-72 step 7), so a queued picker can cover it. An `fzf` whose nyckel got SIGKILL stays until it is closed, next to the next picker (SC-355).
- **Test safety:** every test with `unmatched = "pick"` runs on its own pseudo-terminal or in a `setsid` child, never on the developer's terminal. A new pty has size 0 x 0, which BR-79 refuses: set the size before nyckel can ask. `R` must not be the session leader (killing it would send SIGHUP to nyckel).
- **`fzf` on PATH:** CI has `/usr/bin/fzf`; rows without `fzf` need a restricted `PATH`.
- **Size limit:** `src/askpass.rs` is at 400 lines. New code goes in `src/askpass/pick.rs` and further modules.

### Definition of Done (all tasks)
- Tests first and seen failing; one test per SC, named as in the spec; no skipped or weakened tests; no new crate (NFR-31); no new warnings; no secret in arguments, environment, logs or commits.
- Gate **F**: `cargo fmt --all -- --check`
- Gate **CL**: `cargo clippy --locked --all-targets --features test-backend -- -D warnings && cargo clippy --locked --all-targets -- -D warnings`
- Gate **GL**: `cargo clippy --locked --all-targets --features test-backend --target x86_64-unknown-linux-gnu -- -D warnings`
- Gate **T**: `NYCKEL_REQUIRE_TMUX=1 NYCKEL_REQUIRE_SHELLS="bash zsh fish" cargo test --locked --features test-backend --no-fail-fast`
- Gate **M**: `cargo +1.87.0 check --locked --all-targets --features test-backend`
- **G** = F, CL, GL, T, M. Every code task passes G.
- Gate **T32**: the steps of job `tmux-32` of `.github/workflows/ci.yml` in `docker run --rm --init -v "$PWD":/src:ro -w /src ubuntu:22.04` (tmux 3.2a, fzf 0.29).
- Gate **E2E**: `e2e/run.sh up && eval "$(e2e/run.sh env)" && NYCKEL_E2E=1 cargo test --locked --features test-backend --test e2e -- --ignored --test-threads=1 pick_; e2e/run.sh down` (the full run, with the resolver entry, is `e2e.yml` and `nightly.yml`).
- CI only: `cargo deny check`, glibc 2.31, macOS sandbox, network namespace, NFR-05 and NFR-10 release checks.
- Never on this machine: `cargo test -- --ignored` without `--test e2e`, `NYCKEL_NATIVE_TESTS`, `scripts/bench.sh`. No push without the owner's order.
- Closing gate: final `qa-verifier` and `code-reviewer` over the whole diff; `security-auditor` is T-11.

### Execution order
Removal first: T-01, T-02 (one commit). Walking skeleton of the picker: T-04.
T-01, T-03 (G0) -> T-02 -> T-04 -> {T-05, T-06} (G1) -> T-07 -> T-08 -> T-09 -> {T-10, T-11} (G2) -> T-12.
Parallel tasks use separate worktrees. T-07 to T-09 share `src/askpass/**` and `tests/pick_prompt.rs`: sequential.
Critical path: T-01 -> T-02 -> T-04 -> T-06 -> T-07 -> T-08 -> T-09 -> T-10 -> T-12.

### Tasks
#### T-01 — Remove `default`: parser, selection, reports, tests          [x] done
- Type: slice
- Requirements: FR-292, FR-293, BR-67, BR-59 (`fill`), E-108
- Agent: implementer    Priority: P0    Size: M    Parallel group: G0
- Difficulty: D3 — breaking public config contract and the path that selects a password
- Depends on: none
- Files owned: `src/config.rs`, `src/config/**`, `src/preflight/**`, `src/wrapper/tests.rs`, `tests/{config_file,config_reference,mapping_selection,mapping_debug,explain_report,generic_binding,generic_debug,pass_through_report,pass_through_failures,op_report,op_preflight,mgmt_reference,fill,fill_picker,fill_failures,docs,readme_binding}.rs`, `tests/shell_setup_support/**`, `docs/usage.md` (BR-37 section only), `docs/config.example.toml`, `scripts/bench.sh` (comments), any other test that fails only because of `default`    Must not touch: `src/askpass*`, `src/fill*` behaviour, `REQS.md`, other `docs/**`
- Context: spec "Removal of default" and "Contract changes". `Selection::Default`, `HostCheck::DefaultEntry`, `rule: default` and `no default` go; the `config:` line is `config: <path>: <n> rules` until T-05. Where a test needs only an unmatched entry, a last rule `match = "*"` replaces `default`.
- SC: SC-325, SC-326, SC-327
- Acceptance criteria:
  - [x] A file with `default` of any type gives exit 10 with the BR-67 text, file and line, without the value, in bare, `explain`, `--pass` generic and `fill` runs, and for the old `ssh-pass` file; no target starts
  - [x] `nyckel --pass router admin@h` still connects with such a file
  - [x] `fill` offers references from `[[host]]` and `[[entry]]` only (SC-293 updated)
  - [x] BR-37 in `docs/usage.md` and `tests/readme_binding.rs` has no `default`: status 11 `has a rule`, the generic-mode sentences as in the spec, without the `unmatched` sentence (T-12)
  - [x] No test asserts less than before for rules, host check or binding
- Verification: `cargo test --locked --features test-backend --test config_file --test mapping_selection --test docs --test readme_binding`; G
- Gate: host    Risk/notes: many test files; do not commit, T-02 joins the same commit.

#### T-02 — Removal: documentation and `REQS.md` contract          [x] done
- Type: docs
- Requirements: FR-314 (removal part), spec "Contract changes" (removal), "Documentation" 2, 6 (partly)
- Agent: docs-writer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D2 — many IDs to change in a 3300-line file
- Depends on: T-01
- Files owned: `REQS.md`, `docs/configuration.md`, `docs/upgrading.md`, `docs/troubleshooting.md`, `docs/command-line.md`, `docs/security-model.md`, `docs/1password.md`, `docs/README.md`, `docs/getting-started.md`, `README.md`    Must not touch: `src/**`, `tests/**`, `reqs/**`
- Context: edit `REQS.md` by search, never read it whole. Retire FR-139, A-31 except `--pass` over rules, BR-29 step 2, SC-123; change the IDs listed under "Texts without `default`" and "Criteria that use `default`".
- SC: none (the documentation inspection belongs to T-12)
- Acceptance criteria:
  - [ ] `rg -n 'default = |rule: default|no default|default entry|default_entry' REQS.md README.md docs` finds only history, revision lines, the upgrading section and BR-67
  - [ ] `docs/upgrading.md` has the section for 0.4.0 and older with before, after and the two differences, without the picker
  - [ ] `REQS.md` has version 3.6 and a revision line that names `reqs/pick-unmatched.md`
- Verification: the `rg` above; `cargo test --locked --features test-backend --test docs --test readme_binding --test config_reference --test old_name`
- Gate: host    Risk/notes: after this, commit T-01 and T-02 together as `feat!:`.

#### T-03 — Spike: `fzf`, terminal and askpass behaviour          [x] done
- Type: spike (time box: one dispatch)
- Requirements: A-4, FR-299, FR-303, FR-312, FR-315, FR-317, BR-73, BR-79
- Agent: implementer    Priority: P0    Size: S    Parallel group: G0
- Difficulty: D3 — unfamiliar terminal behaviour across `fzf` versions
- Depends on: none
- Files owned: `.scratch/spike-pick/**`    Must not touch: everything else
- Context: decisions, not product code. Use shell scripts, `fzf` 0.29 (ubuntu:22.04), 0.44 (ubuntu:24.04) and the local 0.74.
- Acceptance criteria (each answered with the command and its output, or marked not verified):
  - [ ] Keys are read from `/dev/tty` with the list on stdin; the UI is drawn on a `/dev/tty` handle given as stderr while the parent's stderr is a file
  - [ ] With `--header-lines` and a first item, that item is preselected; Up then Enter takes the next one; statuses for Esc, Ctrl-C and Enter with no match
  - [ ] Usable header columns, truncation, header height limit and rows used by search, count and separator lines: a formula for BR-79
  - [ ] After SIGTERM, echo, canonical mode and screen are restored; what remains after SIGKILL
  - [ ] Whether a second Enter typed at once is consumed by `fzf` (decides how SC-365 row 4 is driven)
  - [ ] A session-ID lock key works on macOS and Linux
  - [ ] With the E2E container and real `ssh`, `scp` and `ssh -J`, the askpass child (jump host too) can open `/dev/tty`; its `ssh -G` arguments resolve
- Verification: the report lists each question with evidence; orchestrator copies the decisions into the status log
- Gate: host (+ Docker)

#### T-04 — Walking skeleton: `unmatched`, pick run, choose and release          [x] done
- Type: skeleton
- Requirements: FR-294 to FR-297, FR-299, FR-302, FR-305, FR-306 (basic), BR-68, BR-69, BR-70, BR-72, E-109, D-1, D-3
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — new secret release path, environment contract
- Depends on: T-02, T-03
- Files owned: `src/config.rs`, `src/config/**`, `src/preflight/**`, `src/wrapper.rs`, `src/wrapper/**`, `src/report.rs`, `src/askpass.rs`, `src/askpass/**`, `src/fill.rs`, `src/fill/**`, `src/picker/**`, `src/main.rs`, `src/tty.rs`, `tests/config_file.rs`, `tests/pick_wrapper.rs`, `tests/pick_prompt.rs`, `tests/pick_support/**`, `tests/common/**`    Must not touch: `docs/**`, `REQS.md`, `e2e/**`, `.github/**`
- Context: thinnest path from config key to released secret, reusing `binding`, `Release` and the `fill` picker (shared, not copied). Release only after BR-72 steps 1 to 4; every other case ends in the existing delegation to the terminal or an abort.
- SC: SC-328, SC-329, SC-330, SC-336, SC-341
- Acceptance criteria:
  - [x] `"ssh"` and `"pick"` accepted; other values, types and positions give exit 10 with line and BR-68 reason
  - [x] Without the option an unmatched host passes through unchanged; a pick run changes only the variables of BR-70, adds no ssh option and does no backend, `fzf` or `op` lookup before a prompt
  - [x] The chosen entry (native and `op://`) is released once, with a release record; `default`-free rules behave as before
  - [x] Esc and no match lead to the terminal prompt without record or read, also with `SSH_ASKPASS` set; the next prompt opens the picker again
  - [x] All `fill` tests stay green
- Verification: `cargo test --locked --features test-backend --test pick_wrapper --test pick_prompt --test config_file`; `NYCKEL_REQUIRE_TMUX=1 cargo test --locked --features test-backend --test 'fill*'`; G
- Gate: host    Risk/notes: the `tests/pick_support` harness built here (sized pty, repeated `fzf` records, record count without lock files) serves T-06 to T-09.

#### T-05 — Wrapper variants and reports          [x] done
- Type: slice
- Requirements: FR-298, BR-69, BR-74 (wrapper, `explain`, `--dry-run`, `config:` line), D-2, E-110
- Agent: implementer    Priority: P0    Size: M    Parallel group: G1
- Difficulty: D2 — existing report and pass-through patterns
- Depends on: T-04
- Files owned: `src/preflight/**`, `src/wrapper.rs`, `src/wrapper/**`, `src/report.rs`, `src/report/**`, `src/config.rs`, `src/config/**`, `tests/pick_wrapper.rs`, `tests/shell_setup.rs`, `tests/shell_setup_support/**`, `tests/{config_file,mapping_debug,generic_debug,pass_through_report,explain_report,dry_run}.rs`    Must not touch: `src/askpass*`, `src/picker/**`, `tests/pick_support/**`, `tests/pick_prompt.rs`
- Context: spec "Option and wrapper". SC-226 and SC-228 get `unmatched = "pick"` and must open no picker.
- SC: SC-331, SC-332, SC-333, SC-334, SC-335
- Acceptance criteria:
  - [ ] With no rules and `"pick"`, `ssh -G` runs once before `ssh`; its failure is exit 11
  - [ ] No controlling terminal, `SSH_ASKPASS_REQUIRE=force|prefer` with another program, no arguments and `-V` pass through with unchanged arguments and environment and no nyckel line
  - [ ] Matched hosts, generic mode, `--pass` and wrapper commands behave as with `"ssh"`
  - [ ] `explain`, `--dry-run` and `-v` print the BR-74 lines; `config:` ends in `, unmatched: ssh|pick` in all modes
- Verification: `cargo test --locked --features test-backend --test pick_wrapper --test shell_setup --test explain_report --test dry_run --test mapping_debug`; G
- Gate: host

#### T-06 — Askpass order: refusals, aborts, hardening, debug lines          [x] done
- Type: slice (security)
- Requirements: FR-308, BR-71 (BR-04 a to d, f), BR-72, BR-74 (askpass), BR-77, D-5, E-113 to E-115, E-118
- Agent: implementer    Priority: P0    Size: M    Parallel group: G1
- Difficulty: D3 — order of checks decides between prompt, abort and a second release
- Depends on: T-04
- Files owned: `src/askpass.rs`, `src/askpass/**`, `src/abort.rs`, `src/abort/**`, `src/binding.rs`, `src/binding/**`, `src/picker/**`, `tests/pick_prompt.rs`, `tests/pick_support/**`    Must not touch: `src/preflight/**`, `src/wrapper*`, `src/config*`, `src/report*`
- Context: spec BR-72 and BR-77. Askpass runs can be tested without the wrapper (`FAKE_SSH_SELF_BIND`, `NYCKEL_ENTRY=?`). Injected steps for hardening, as in SC-315.
- SC: SC-342, SC-343, SC-348, SC-349, SC-368, SC-369, SC-372, SC-373
- Acceptance criteria:
  - [ ] A second password prompt after a release aborts without a picker; a failed record lookup aborts before `ssh -G` and `fzf`
  - [ ] Every failure after the choice aborts with the E-15 to E-19 or E-75 to E-78 reason, stdout empty; no line shows `?` as an entry, and `(entry '...')` appears only after a choice
  - [ ] Failed hardening or handlers: abort on the way to a picker or an abort, else exit 1 without opening `/dev/tty` and without a BR-75 line
  - [ ] A requester that fails BR-04 gets the terminal prompt without a line or a read
  - [ ] `-v` writes the BR-74 lines in order
- Verification: `cargo test --locked --features test-backend --test pick_prompt --test release_records --test abort_basic`; `cargo test --locked --features test-backend --bin nyckel askpass`; G
- Gate: host

#### T-07 — Lock, waiting, signals, end of `ssh`, reasons of BR-75          [x] done
- Type: slice (concurrency)
- Requirements: FR-307, FR-310, FR-311, FR-312, FR-318, BR-73, BR-75, BR-80, D-7, D-9, E-111, E-116, E-117, E-119
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — inter-process lock, signal states, child and parent supervision
- Depends on: T-05, T-06
- Files owned: `src/askpass.rs`, `src/askpass/**`, `src/delegate.rs`, `src/picker/**`, `src/process_guard.rs`, `src/process_guard/**`, `src/records.rs`, `src/tty.rs`, `tests/pick_lock.rs`, `tests/pick_prompt.rs`, `tests/pick_support/**`, `tests/common/**`    Must not touch: `src/preflight/**`, `src/wrapper*`, `src/config*`
- Context: spec BR-73 and BR-80. Settle the state design (lock wait, `fzf` wait that watches `getppid`, change from state a to c, restore of the saved terminal state) first and state it in the report. The test limit is `NYCKEL_TEST_LOCK_TIMEOUT_MS`, `test-backend` only; the message keeps saying 60 s.
- SC: SC-344, SC-350, SC-351, SC-353, SC-354, SC-355, SC-370, SC-371
- Acceptance criteria:
  - [x] At most one `fzf` per terminal; other pick-run questions wait; two terminals do not wait for each other; SIGKILL of the holder frees the lock within 1 s
  - [x] After the limit the prompt appears without the lock, with the BR-75 line only when a picker was due
  - [x] Each BR-75 reason except size and timeout gives exactly its one line, a working prompt and no read
  - [x] Signals give the statuses of BR-80; SIGTERM reaches R only in state a; `fzf` has ended and echo is on
  - [x] R killed while waiting or picking: nyckel and `fzf` end within 1 s, exit 1, no read
- Verification: `cargo test --locked --features test-backend --test pick_lock --test pick_prompt --test abort_signals --test prompt_terminal`; `cargo test --locked --features test-backend --bin nyckel process_guard`; G; T32 extended with `--test 'pick_*'`
- Gate: host (+ Docker)    Risk/notes: highest risk of the feature; flaky timing tests are a defect, not a retry.

#### T-08 — Picker screen: destination, size, hidden characters, first line, typed input          [x] done
- Type: slice (security)
- Requirements: FR-300 to FR-304, FR-315 to FR-317, BR-78, BR-79, D-7, D-8, E-111, E-112
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — untrusted host text on the operator's screen and accidental release
- Depends on: T-07
- Files owned: `src/askpass/**`, `src/picker/**`, `src/tty.rs`, `src/display.rs`, `tests/pick_prompt.rs`, `tests/pick_support/**`, `tests/common/pty.rs`, `tests/common/tmux.rs`    Must not touch: `src/preflight/**`, `src/wrapper*`, `src/process_guard*`
- Context: spec FR-300 to FR-304 with the formula of T-03. Line splitting and escaping are pure functions with table tests. Real-`fzf` tests skip without `fzf` and fail with `NYCKEL_REQUIRE_TMUX`; use `tmux capture-pane` to read the screen.
- SC: SC-337, SC-338, SC-339, SC-340, SC-365, SC-366, SC-367, SC-374
- Acceptance criteria:
  - [x] `host:` and `user:` are complete, escaped per BR-78, with indented continuation lines, and nothing of the prompt
  - [x] Too small, 0 x 0 or shrunk terminal: BR-75 line, terminal prompt, no read
  - [x] Stray or typed-ahead Enter never releases; Up and Enter releases
  - [x] With stderr in a file the list is on the terminal and the file has no escape sequence
  - [x] Ctrl-C leads to the prompt; a second Ctrl-C ends `ssh` with echo on and no read
- Verification: `NYCKEL_REQUIRE_TMUX=1 cargo test --locked --features test-backend --test pick_prompt`; `cargo test --locked --features test-backend --bin nyckel picker`; G; T32 extended with `--test 'pick_*'`
- Gate: host (+ Docker)

#### T-09 — Other prompts, jump hosts, rule hint, secrecy sweep          [x] done
- Type: slice (security)
- Requirements: FR-301, FR-309, FR-313, BR-71, BR-76, D-4, D-6
- Agent: implementer    Priority: P0    Size: M    Parallel group: -
- Difficulty: D3 — relaxes "only the outermost ssh" (A-05) and touches secrecy
- Depends on: T-08
- Files owned: `src/askpass.rs`, `src/askpass/**`, `src/delegate.rs`, `src/binding.rs`, `src/binding/**`, `testbins/fake_ssh.rs`, `tests/pick_prompt.rs`, `tests/canary_sweep.rs`, `tests/pick_support/**`    Must not touch: `src/preflight/**`, `src/wrapper*`
- Context: spec BR-71. The relaxation of BR-04 e applies only to `NYCKEL_ENTRY=?`. `fake-ssh` needs a knob for the arguments of its child (today fixed to `-W child-host:22`, with no destination).
- SC: SC-345, SC-346, SC-347, SC-352, SC-356
- Acceptance criteria:
  - [x] Host key, passphrase, verification code and new password get the terminal prompt; `confirm` and `none` go to `SSH_ASKPASS`; no `fzf`
  - [x] Jump host and target each get a picker and their own secret once; a jump host with a rule, or behind a matched target, gets no picker and no read
  - [x] The written rule, added to the file, is named by `explain`; none for `fe80::1%en0`, a hostname with `@` or an over-long pattern; the file is unchanged
  - [x] No secret in arguments, environment, input or output of `fzf`, stderr, terminal or any regular file; positive control at `ssh`
  - [x] Rule and generic runs keep BR-04 e (existing tests unchanged)
- Verification: `cargo test --locked --features test-backend --test pick_prompt --test canary_sweep --test prompt_routing --test release_binding`; `cargo test --locked --features test-backend --bin nyckel binding`; G
- Gate: host

#### T-10 — End to end with real OpenSSH, CI and latency          [x] done (CONDITIONAL: CI not run)
- Type: slice
- Requirements: FR-299, FR-305, FR-309, NFR-19, NFR-30, NFR-31, D-3, E-113
- Agent: implementer    Priority: P0    Size: M    Parallel group: G2
- Difficulty: D3 — real `ssh` on a terminal, new authentication server
- Depends on: T-09
- Files owned: `tests/e2e.rs`, `tests/e2e_common/**`, `e2e/**`, `.github/workflows/{e2e,nightly,ci}.yml`, `scripts/bench.sh`, `scripts/e2e-local.sh`    Must not touch: `src/**`, `docs/**`
- Context: tests run nyckel on a pty with a stand-in `fzf`. A new server (port 2204) needs public-key authentication for a passphrase key (SC-359, SC-362) and a second question `Verification code: ` (small PAM module or equivalent); add it to `run.sh`, `entrypoint.sh`, `probe.sh`. In `ci.yml` the `tmux-32` job also runs `--test 'pick_*'`. Product defects go back to `implementer` with their own `src` scope.
- SC: SC-357, SC-358, SC-359, SC-360, SC-361, SC-362
- Acceptance criteria:
  - [x] `ssh` and `scp -S nyckel` log one accepted and no failed password; a wrong choice gives exactly one failed attempt on both servers
  - [x] Host key, passphrase and verification code are answered on the terminal without a picker; three tries remain after Esc
  - [x] `-J` logs one accepted password on each server; key login and `BatchMode=yes` never start `fzf`
  - [x] Passes with the distribution client; `nightly.yml` covers 8.4p1 (report as not run until CI has run)
  - [x] `scripts/bench.sh` measures NFR-30 (100 entries, 50 runs); the owner runs it, not the agent
  - [x] Actions stay pinned by SHA, `permissions` unchanged
- Verification: Gate E2E; `bash -n scripts/bench.sh`; `actionlint`; G
- Gate: host (+ Docker), CI

#### T-11 — Security audit of the whole diff          [x] done (audit: 0 critical, 0 high; 2 medium, 1 low being fixed)
- Type: security
- Requirements: FR-301, FR-304, FR-308, FR-309, FR-316, BR-71, BR-72, BR-73, BR-80
- Agent: security-auditor    Priority: P0    Size: S    Parallel group: G2
- Difficulty: D3 — a password can reach a host chosen by an untrusted URL
- Depends on: T-09
- Files owned: none (read only)    Must not touch: everything
- Context: review `git diff main`: second release, release to a non-`ssh` process, BR-04 e relaxation, lock file (symlink, mode), terminal spoofing, signal and hardening order, `fzf` environment, removal leftovers.
- Acceptance criteria:
  - [ ] Each of the points above has a result; every Critical or High finding is fixed by `implementer` with a regression test before T-12
- Verification: audit report; G after fixes
- Gate: host

#### T-12 — Documentation of the picker and remaining contracts          [x] done (SC-363 open, owner)
- Type: docs
- Requirements: FR-314, "Documentation" 1 to 8, "Contract changes"
- Agent: docs-writer    Priority: P1    Size: M    Parallel group: -
- Difficulty: D2 — security wording that must not promise more than the code does
- Depends on: T-10, T-11
- Files owned: `docs/**`, `README.md`, `REQS.md`, `reqs/index.md`, `reqs/fill.md`, `reqs/shell-setup.md`, `reqs/rename-nyckel.md`, `tests/docs.rs`, `tests/readme_binding.rs`, the usage text in `src/cli.rs` only if it names `default`    Must not touch: other `src/**`, `reqs/pick-unmatched.md`
- Context: contract changes "Exceptions for pick runs", NFR-29 in `reqs/fill.md`, SC-226, SC-228 and documentation point 4 in `reqs/shell-setup.md`, documentation point 8 and A-5 in `reqs/rename-nyckel.md`, new BR-37 sentences. State that the shown host is not proof of the machine.
- SC: SC-363 (manual, owner), SC-364
- Acceptance criteria:
  - [x] Every point of "Documentation" 1 to 8 is present; no page offers `default`; `# unmatched = "pick"` of the example is parsed by a test
  - [x] `REQS.md` carries every item of "Contract changes"
  - [ ] SC-363 is listed as an open owner check in the pull request text
- Verification: `cargo test --locked --features test-backend --test docs --test readme_binding --test config_reference --test old_name`; inspection per SC-364; `mdbook build` if installed (not installed here)
- Gate: host

### Manual checks (owner, release-blocking)
- SC-363: macOS and Linux with the real store: `ssh`, `scp`, `git fetch --jobs=4` with two submodules on unmatched hosts, plain terminal and tmux; record the store dialogs (A-5).
- NFR-30: `NYCKEL_BENCH_NATIVE=1 scripts/bench.sh`.

### Traceability
| Requirement | Tasks | Verified by |
|---|---|---|
| FR-292, FR-293, BR-67, E-108 | T-01, T-02 | SC-325 to SC-327 |
| FR-294 to FR-297, BR-68, BR-70, E-109 | T-04 | SC-328 to SC-330 |
| FR-298, BR-69, BR-74, D-2, E-110 | T-05, T-06 | SC-331 to SC-335, SC-372 |
| FR-299, FR-302, FR-305 | T-04, T-10 | SC-336, SC-357 |
| FR-300, FR-301, FR-303, FR-304, FR-315 to FR-317, BR-78, BR-79, D-8 | T-08 | SC-337 to SC-340, SC-365 to SC-367 |
| FR-306, E-112 | T-04, T-08 | SC-341, SC-365 |
| FR-307, BR-75, E-111 | T-07, T-08 | SC-344, SC-367, SC-370 |
| FR-308, BR-72, BR-77, D-5, E-113 to E-115, E-118 | T-06, T-10 | SC-342, SC-343, SC-349, SC-358, SC-368, SC-369, SC-373 |
| FR-309, D-3, D-4 | T-09, T-10 | SC-345, SC-359, SC-360, SC-362 |
| BR-71, D-6 | T-06, T-09 | SC-346 to SC-348, SC-361 |
| FR-310, FR-318, BR-73, D-9, E-119 | T-07 | SC-353 to SC-355, SC-370 |
| FR-311, FR-312, BR-80, D-7, E-116, E-117 | T-07, T-08 | SC-350, SC-351, SC-371, SC-374 |
| FR-313, BR-76 | T-09 | SC-352 |
| Secrecy | T-09, T-11 | SC-356 |
| FR-314, D-1 | T-02, T-12 | SC-364, SC-328 |
| NFR-19, NFR-30, NFR-31 | T-10, owner | SC-330, SC-362, bench, `Cargo.toml` unchanged |

### Task status log   (orchestrator updates checkboxes; never delete history)
- 2026-12-31: planned (12 tasks; G0 = T-01, T-03; G1 = T-05, T-06; G2 = T-10, T-11).
- 2026-12-31: T-01 implemented, uncommitted until T-02. Gates: fmt, clippy green; tests red only in `docs.rs` (T-02) and `old_name.rs` (allow-list).
- 2026-12-31: T-03 done (`.scratch/spike-pick/`), no contradiction with the spec. T-04: default fzf layout, header lines fed in reverse, fzf stderr on a `/dev/tty` handle, `--bind=ctrl-z:ignore`. T-07: lock key = session ID, `flock` on a close-on-exec fd; save the terminal state while in the foreground, restore it and reset the screen after fzf dies by a signal. T-08: big enough = `C > 3 && n + 5 <= R`, header text at most `C - 3`, checked before fzf starts.
- 2026-12-31: T-04 done, gates green (1332 tests). Not safe to release before T-07 to T-09.
- 2026-12-31: T-05 and T-06 done and merged, gates green (1349 tests). The first picker line (FR-315) was pulled forward from T-08.
- 2026-12-31: T-07 done, gates green (1364 tests, macOS; pick tests also on ubuntu:22.04 per implementer). FR-304 pulled forward from T-08. ci.yml tmux-32 job does not run pick_* yet (T-10).
- 2026-12-31: T-08 done, gates green. Open: two T-07 signal tests flaky on Linux under load; one unexplained 2.24 s run of the_picker_ends_when_ssh_ends (limit 1 s).
- 2027-01-01 T-09 done: gates green on macOS (1392 passed, 0 failed); new tests not run on Linux. Flaky signal/1 s tests fixed (test code only, verified on Linux). Open: flake in a_failure_after_the_choice_aborts; the FR-313 hint for a jump host leads to a delegated prompt (BR-71), decide in T-11/T-12.
- 2027-01-01 audit fixes (M-1, M-2, L-1, jump hint; spec 3.7) staged; macOS gates green, Linux run of the new behaviour still open.
- 2027-01-01 T-12 done, gates green (1403 passed, macOS). Open: SC-363 and the NFR-30 bench (owner), Linux run of the audit-fix behaviour, final review.
- 2027-01-01 final review: qa-verifier CONDITIONAL (46 pass, 0 fail; E2E and SC-363 open at that time), code-reviewer 0 blocker/major, security re-check 0 above low; review fixes done. Open: SC-363 and NFR-30 bench (owner); BR-72 step 6 still lists size before discard (code follows BR-79).

### Metrics
size: feature | difficulty: D3 | tasks: 12 | review findings: 0 blockers, 0 majors, minors fixed or listed in the PR | tokens: n/a
