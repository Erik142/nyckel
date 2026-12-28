# Decision: Linux Secret Service client (spike S2)

Status: accepted for v0.1, pending a CI run against a real provider.
Spike method: source and dependency-tree review plus cross-compiling for `x86_64-unknown-linux-gnu`
from macOS. No Linux session was available, so no live provider run took part in this decision.

## Decision

Use the `secret-service` crate **5.1.0** (MIT OR Apache-2.0), blocking API, with
`default-features = false, features = ["rt-async-io-crypto-rust"]`, pinned with `=5.1.0` under
`[target.'cfg(target_os = "linux")'.dependencies]`. `zbus =5.19.1` is named directly in the same
table (same version the client already pulls in) to read D-Bus error names.

## Criteria

| Criterion | Result |
|---|---|
| MSRV 1.87 (1.85 until 2026-12-28, raised for the RUSTSEC-2026-0724 fix) | `secret-service` 5.1.0 declares 1.77, `zbus` 5.19.1 declares 1.87. `cargo +1.87.0 check --locked --all-targets --all-features --target x86_64-unknown-linux-gnu` passes. Newer releases (`secret-service` 5.2.0 needs 1.87, 6.0.0 needs 1.89) are excluded by the pin. |
| glibc 2.31 | No C code and no system library: `crypto-rust` (RustCrypto `aes`, `cbc`, `sha2`, `hkdf`, `num-bigint`) instead of `crypto-openssl`; D-Bus is implemented by `zbus` in Rust, no `libdbus-sys`, no `pkg-config`. Only `libc`/`rustix` symbols are used. The glibc 2.31 build job (T-06) confirms. |
| No IP sockets (NFR-10) | Normal dependency tree (`cargo tree -e normal --target x86_64-unknown-linux-gnu`, 121 unique packages) has no `socket2`, `mio`, `tokio`, `hyper`, `reqwest` or `openssl`. `zbus` connects to the address in `DBUS_SESSION_BUS_ADDRESS` (or `$XDG_RUNTIME_DIR/bus`), which is a Unix socket for every normal session. `zbus` could dial `tcp:` or run `unixexec:` addresses, so the backend refuses any `DBUS_SESSION_BUS_ADDRESS` whose `;`-separated entries are not all `unix:` (exit 5, "unsupported bus address scheme"). |
| Attributes and label (BR-01, FR-38) | `Collection::create_item(label, attributes, secret, replace, content_type)` sets `service=ssh-pass`, `account=<entry>` and the label `ssh-pass: <entry>`. |
| Locked state and Unlock (FR-65) | `Collection::is_locked()` reads the `Locked` property; `Collection::unlock()` calls `Service.Unlock`, runs the returned prompt and waits for the `Completed` signal. The backend re-checks `is_locked()` afterwards. |
| Dismissed prompt vs unavailable (E-10, E-11) | `Error::Prompt` (prompt completed as dismissed) and `Error::Locked` map to `BackendError::Locked` (exit 4); D-Bus `AccessDenied` maps to `AccessDenied` (exit 4). Everything else maps to `Unavailable` (exit 5): `Error::Unavailable` (no bus or no provider), `NoResult` (no default collection), and `NoReply`, `Timeout`, `ServiceUnknown` and any other D-Bus error. Mapping lives in one `From<secret_service::Error>` impl with unit tests for each class. |
| Transfer encryption | Session uses `EncryptionType::Dh` (Diffie-Hellman, AES-128-CBC), so secrets do not cross the bus in clear. |

## Unlock prompt handling

The backend never prompts itself. On a locked default collection it calls `Unlock` and lets the
provider's prompter (a desktop keyring dialog) run. If the provider completes the prompt as
dismissed, the result is exit 4. If no prompter exists and the provider waits instead (A-17), the
call blocks until the operator interrupts it; that is the accepted behaviour. The client has no
prompt timeout; adding one would need a thread around the call and is not done in v0.1.
The CI test (SC-87) dismisses the pending prompt itself through `org.freedesktop.Secret.Prompt.Dismiss`
as the spec's fallback, with a 60 s guard on the blocked call.

## Dependency footprint

`cargo tree -e normal --target x86_64-unknown-linux-gnu --prefix none | sort -u | wc -l` gives 121
(including `ssh-pass`, `libc`, `zeroize`; about 100 new packages). Main groups: `zbus`, `zvariant`,
`zbus_names` and `serde`; `async-io`, `async-lock`, `async-process`, `blocking`, `polling`,
`rustix` (zbus runtime, used here only through the blocking API); RustCrypto and `num-*`;
proc-macro crates (build time only). The weight is accepted as the price of avoiding C
dependencies. It affects Linux builds only; macOS builds do not compile any of it.

## Rejected alternatives

- `secret-service` 5.1.0 with `crypto-openssl`: needs OpenSSL headers and a C toolchain; breaks the glibc 2.31 and cross-build goals.
- `secret-service` 6.0.0 / 5.2.0: not needed for the 2026-12-28 fix; 6.0.0 needs 1.89, above MSRV 1.87.
- `keyring` crate: a cross-platform facade; it is not reviewed in depth here (UNVERIFIED) because it is not designed to expose the lock state and the prompt result that FR-65 and E-10 need.
- `libsecret` bindings (`libsecret-sys`): link the C `libsecret`, which needs system libraries (against NFR-08 build goals). `oo7` was not evaluated (UNVERIFIED); the chosen crate already met every criterion.
- Direct `zbus` code (the plan's fallback): about 300 lines of Secret Service session, DH encryption and prompt handling for no gain over the vetted crate.

## Known limits and residual risks

- Create-only is check-then-create (the Secret Service `replace=false` flag would create a duplicate): two concurrent `add` calls for one name can both succeed. Acceptable for a single-operator tool.
- The client does not zeroize its internal copies of a decrypted secret; the backend wraps the returned buffer in `Secret` immediately. Inside the crate, decrypted bytes live in the returned `Vec` only.
- `exec_prompt_blocking` in the client unwraps the `Completed` signal stream; a bus connection that drops during a prompt could panic. The process then aborts with a panic message and no secret.
- The `ls` of items works on `service=ssh-pass` search results of the default collection only; items in other collections are not seen.
- Verification of the prompt-dismiss path (`/org/freedesktop/secrets/prompt/*`) against gnome-keyring is UNVERIFIED until the first CI run.
