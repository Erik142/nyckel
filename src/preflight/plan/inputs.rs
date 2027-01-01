//! What the pre-flight reads from outside: the process environment, the two `ssh` runs and the
//! process table.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::backend::{self, Backend};
use crate::binding;
use crate::config;
use crate::destination::{self, Destination};
use crate::error::Failure;
use crate::preflight::{SshCheck, check_ssh};
use crate::procinfo::Pid;
use crate::selfpath;
use crate::tty::Tty;

/// What the pre-flight reads from the process environment: `PATH` (BR-14 step 2) and the config
/// file location (BR-25, BR-52).
pub(super) struct Env {
    pub(super) path: Option<OsString>,
    pub(super) config_location: Option<PathBuf>,
}

impl Env {
    pub(super) fn of_process() -> Self {
        Self {
            path: std::env::var_os("PATH"),
            config_location: config::location_from_env(),
        }
    }
}

/// The two `ssh` runs of the pre-flight, its look at the process table and the old secret store
/// (IO boundary: tests answer without spawning `ssh` or reaching a real store).
pub(super) trait Probe {
    /// Step 2 of BR-14: finds `ssh` in `path_var` and checks its version.
    fn check_ssh(&self, path_var: Option<&OsStr>) -> Result<SshCheck, Failure>;
    /// Step 4 of BR-14: `ssh -G` with `ssh` and `args`; `None` when the arguments name no
    /// destination (BR-27 e).
    fn resolve(&self, ssh: &Path, args: &[OsString]) -> Result<Option<Destination>, Failure>;
    /// BR-50: the wrapper that this process is a command of, if any.
    fn outer_wrapper(&self) -> Option<Pid>;
    /// BR-69 d and e: why no picker can be used, as the `picker: off:` line says it (BR-74);
    /// `None` when `ssh` can ask on a terminal and no other program is meant to ask in its place.
    fn picker_off(&self) -> Option<&'static str>;
    /// The store of the old service, asked only about a missing entry (FR-258).
    fn old_store(&self) -> Box<dyn Backend>;
}

/// The real `ssh`.
pub(super) struct Live;

impl Probe for Live {
    fn check_ssh(&self, path_var: Option<&OsStr>) -> Result<SshCheck, Failure> {
        check_ssh(path_var)
    }

    fn resolve(&self, ssh: &Path, args: &[OsString]) -> Result<Option<Destination>, Failure> {
        destination::resolve(ssh, args)
    }

    fn outer_wrapper(&self) -> Option<Pid> {
        binding::outer_wrapper()
    }

    fn picker_off(&self) -> Option<&'static str> {
        // BR-74: when d and e both fail, d is named.
        if Tty::open().is_err() {
            return Some("no terminal");
        }
        let require = std::env::var_os("SSH_ASKPASS_REQUIRE");
        let askpass = std::env::var_os("SSH_ASKPASS").unwrap_or_default();
        let another_asks = prefers_askpass(require.as_deref());
        (another_asks && !selfpath::resolves_to_self(&askpass))
            .then_some("SSH_ASKPASS_REQUIRE is set")
    }

    fn old_store(&self) -> Box<dyn Backend> {
        backend::open_old()
    }
}

/// The values of `SSH_ASKPASS_REQUIRE` with which `ssh` uses askpass although it has a terminal. It
/// ignores their case.
fn prefers_askpass(require: Option<&OsStr>) -> bool {
    require.is_some_and(|value| {
        value.eq_ignore_ascii_case("force") || value.eq_ignore_ascii_case("prefer")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // BR-69 e
    #[test]
    fn only_force_and_prefer_put_askpass_before_the_terminal() {
        let rows = [
            (None, false),
            (Some(""), false),
            (Some("never"), false),
            (Some("prefer"), true),
            (Some("force"), true),
            (Some("Prefer"), true),
            (Some("FORCE"), true),
            (Some("Never"), false),
            (Some("force "), false),
        ];
        for (value, expected) in rows {
            assert_eq!(
                prefers_askpass(value.map(OsStr::new)),
                expected,
                "{value:?}"
            );
        }
    }
}
