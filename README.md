# ssh-pass

Supplies SSH passwords from the OS secret store (macOS Keychain, Linux Secret
Service) to OpenSSH through `SSH_ASKPASS`.

## Build and test

```sh
cargo build                              # ssh-pass only, native backend
cargo build --release                    # release binary, no fake backend
cargo test --features test-backend       # fake-backend suite (no keychain touched)
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
```
