//! The `explain` command (FR-122, FR-150 to FR-153): the mapping-mode pre-flight, then the
//! report. It checks that the entry exists and never reads its secret.

use std::ffi::OsString;

use crate::backend::Backend;
use crate::debug::DebugLog;
use crate::error::Failure;
use crate::preflight::{Plan, Purpose};
use crate::report;

pub fn run(verbose: bool, ssh_args: &[OsString], backend: &dyn Backend) -> Result<(), Failure> {
    let log = DebugLog::new(verbose);
    let (outcome, trace) = Plan::mapping_traced(ssh_args, Purpose::Explain, backend, &log);
    report::explain(&trace, backend, outcome)
}
