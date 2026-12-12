//! Self-tests of the test infrastructure: every fixture option is exercised once against a
//! trivial askpass stub, so later tasks can rely on the fixtures behaving as specified.
//! Linux-only options are `#[cfg(target_os = "linux")]`; on macOS they are not run.
#![cfg(feature = "test-backend")]

#[path = "fixtures_selftest/canary.rs"]
mod canary;
mod common;
#[path = "fixtures_selftest/helpers.rs"]
mod helpers;
#[path = "fixtures_selftest/infra.rs"]
mod infra;
#[path = "fixtures_selftest/pty.rs"]
mod pty;
#[path = "fixtures_selftest/ssh.rs"]
mod ssh;
#[path = "fixtures_selftest/ssh_g.rs"]
mod ssh_g;
#[path = "fixtures_selftest/ssh_options.rs"]
mod ssh_options;
#[path = "fixtures_selftest/ssh_runner.rs"]
mod ssh_runner;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use common::Sandbox;

/// Installs a trivial askpass program (a shell script) and returns its path.
fn install_askpass(sandbox: &Sandbox, body: &str) -> PathBuf {
    let path = sandbox.bin_dir().join("askpass-stub");
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// A record as text.
fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("record is UTF-8")
}
