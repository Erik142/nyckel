//! Entry management commands (`add`, `set`, `rm`, `ls`). Placeholder until the management task.

use std::ffi::OsString;

use crate::cli::MgmtCommand;
use crate::error::{Failure, code};

pub fn run(command: MgmtCommand, _args: &[OsString]) -> Failure {
    Failure::new(
        code::FAILURE,
        format!("{command:?} is not implemented yet").to_lowercase(),
    )
}
