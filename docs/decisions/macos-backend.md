# Decision: macOS Keychain backend (spike S1)

Status: accepted for ssh-pass v0.1. Checked on 2026-12-11 with Rust 1.91.1 on macOS (arm64).

## Decision

Use the `security-framework` crate 3.7.0 (MIT OR Apache-2.0, `rust-version = 1.85`, equal to
our MSRV) with `core-foundation` 0.10 for `CFData`. Both are declared only under
`[target.'cfg(target_os = "macos")'.dependencies]`. Neither opens a socket (`cargo tree -e normal`
shows only `bitflags`, `core-foundation(-sys)`, `libc`, `security-framework-sys`).

Items are written with the modern item API (`SecItemAdd`, `SecItemUpdate`, `SecItemCopyMatching`,
`SecItemDelete`) through `ItemAddOptions`, `ItemUpdateOptions` and `ItemSearchOptions`, because
only that API sets the label attribute (`ssh-pass: <entry>`). The legacy
`SecKeychainAddGenericPassword` wrapper in the crate cannot set a label.

One declaration of our own is needed: `SecKeychainGetStatus` (a single `unsafe extern "C"`
function, wrapped in one `// SAFETY:` block). The crate does not wrap it, and it is needed to
see whether the keychain is locked before a listing (see "Locked state").

## Criteria of the spike

| Criterion | Result |
|---|---|
| (a) builds on MSRV 1.85 | `rust-version = 1.85` in the crate; `cargo clippy`/`test` pass here on 1.91.1. A run with the 1.85 toolchain itself was not done (not installed). |
| (b) generic password, service `ssh-pass`, account = entry, label `ssh-pass: <entry>` | `ItemAddOptions::{set_service,set_account_name,set_label}` with `ItemClass::generic_password()`. Verified by the native tests on CI only. |
| (c) list only service `ssh-pass` | Search by class and service, scoped to the default keychain (`keychains(&[default])`), case-sensitive, plus a second service check on each result (FR-42). |
| (d) locked / denied / other errors | `OSStatus` mapping in `classify`: -25308 `errSecInteractionNotAllowed` to `Locked`; -25293 `errSecAuthFailed` and -128 `errSecUserCanceled` to `AccessDenied`; -25300 to `NotFound`; -25299 to `Exists`; everything else to `Unavailable` with code and system text. Unit-tested. |
| (e) non-login default keychain in tests | Yes, through the system tool, see "Test design". |

## Locked state (FR-41, SC-86)

Each operation resolves the default keychain, reads its status and, if locked, calls
`SecKeychain::unlock(None)`. That shows the system unlock dialog; without a GUI session the
system answers `errSecInteractionNotAllowed`, which becomes `Locked` (exit 4). The status check
is explicit because attribute-only queries (`ls`) may succeed on a locked file keychain, and the
requirement is that a locked store is reported as locked. This behaviour (a listing on a locked
keychain) is an assumption verified only by the CI test
`locked_keychain_without_interaction_is_locked_for_every_operation`.

## Test design and the safety guard

- The `security` man page says `create-keychain` adds the new keychain to the search list, and
  `SecKeychainCreate` is assumed to do the same (not tested, because testing it would change
  the search list). There is therefore no known way to create a test keychain without touching the keychain
  configuration, so native tests never run on a developer machine. They are `#[ignore]` and run
  on the CI macOS runner with `SSH_PASS_NATIVE_TESTS=1`.
- `tests/common/keychain_guard.rs` makes a temporary keychain the default one and the only
  search-list entry, checks that the switch took effect before any test touches the backend,
  and puts the previous default and list back on drop (also after a panic) before deleting the
  temporary keychain. All `security` calls go through an injectable program path; the guard has
  its own tests against a fake `security` script (refusal without the opt-in, restore after
  panic, failed creation, failed switch, the login keychain is never the target of create,
  delete, lock or unlock). A process killed by SIGKILL cannot restore anything.
- The package is a binary crate. `tests/native_keychain.rs` compiles `src/secret.rs` and
  `src/backend/mod.rs` through `#[path]` and uses the backend through `backend::open()`. Moving
  the core into a library crate would remove this; that belongs to the orchestrator.
- The CLI assertions of SC-64 and SC-86 (`ssh-pass set/ls/rm`, exit 4 on a locked keychain)
  are PENDING-T-11; the backend-level tests carry the verification until then.

## Rejected alternatives

- `keyring` crate: a different abstraction (one secret per service/account), no listing and no
  label control; it would not give FR-38 and FR-42.
- Direct FFI (`security-framework-sys` only): more `unsafe` code for no gain; kept only for the
  one status call.
- `security` command line tool as the backend: puts the secret on a command line (FR-43).
- The legacy `SecKeychain*Password` wrappers of the crate: no label support.
- Data-protection keychain (`Location::DataProtectionKeychain`): needs code signing with
  entitlements; FR-39 asks for the default (file) keychain.

## Known limits

- `security-framework` copies the secret into a `CFData` on write and returns a `Vec<u8>` on
  read. The `Vec` is handed to `Secret::new`, which zeroes it; the `CFData` copies made by the
  framework are freed without zeroing and are outside our control (FR-47 residual).
- The legacy keychain may compare account names case-insensitively despite
  `kSecMatchCaseInsensitive = false`; the CI test
  `entries_that_differ_only_in_case_are_distinct` decides. If it fails, BR-02 needs a decision.
- `Replace` is update-then-add; two concurrent writers of a missing entry can race
  (`Exists` is returned to the loser).
- The x86_64 build was not checked locally (target not installed).
