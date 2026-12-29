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

    fn old_store(&self) -> Box<dyn Backend> {
        backend::open_old()
    }
}
