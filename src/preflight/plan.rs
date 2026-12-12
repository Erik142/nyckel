//! The plan of a mapping-mode run: what the pre-flight of BR-14 steps 2 to 5 decided. Exec,
//! `--dry-run` and `explain` all read it, so they cannot disagree.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

use super::{check_entry_exists, check_ssh};
use crate::backend::{Backend, EntryName};
use crate::config::{self, Selection};
use crate::debug::DebugLog;
use crate::destination::{self, Destination};
use crate::display::display_one_line;
use crate::error::Failure;

/// Whether the host check runs at each password prompt (BR-36 item 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCheck {
    /// A rule matched: BR-32 decides each release.
    EachPrompt,
    /// The default entry was used: no binding data, no host check.
    DefaultEntry,
}

impl fmt::Display for HostCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EachPrompt => "each password prompt",
            Self::DefaultEntry => "none (default entry)",
        })
    }
}

impl From<&Selection<'_>> for HostCheck {
    fn from(selection: &Selection<'_>) -> Self {
        match selection {
            Selection::Rule { .. } => Self::EachPrompt,
            Selection::Default(_) => Self::DefaultEntry,
        }
    }
}

/// The outcome of the mapping-mode pre-flight.
#[derive(Debug)]
pub struct Plan {
    /// The `ssh` that passed the version check; the one to exec.
    pub ssh: PathBuf,
    #[allow(dead_code, reason = "read by --dry-run and explain, a later task")]
    pub destination: Destination,
    pub entry: EntryName,
    #[allow(dead_code, reason = "read by --dry-run and explain, a later task")]
    pub host_check: HostCheck,
}

impl Plan {
    /// BR-14 for mapping mode: version check, config file, `ssh -G` with entry selection,
    /// existence check. A failure at one step prevents all later steps; each step reached
    /// writes its debug line (BR-35 a).
    pub fn mapping(
        ssh_args: &[OsString],
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> Result<Self, Failure> {
        let path_var = std::env::var_os("PATH");
        let ssh = check_ssh(path_var.as_deref())?;
        log.line(&format!(
            "ssh: {}: OpenSSH {}",
            display_one_line(ssh.path.as_os_str()),
            ssh.version
        ));
        let config = config::load(config::location_from_env().as_deref())?;
        log.line(&format!("config: {}", config.summary()));
        let destination = destination::resolve(&ssh.path, ssh_args)?;
        log.line(&format!("destination: {destination}"));
        let selection = config
            .select(&destination)
            .ok_or_else(|| config.no_entry(&destination))?;
        log.line(&format!("rule: {}", config.rule_text(&selection)));
        if let Some(warning) = config.warning_text(&selection) {
            log.line(&warning);
        }
        let entry = selection.entry().clone();
        let host_check = HostCheck::from(&selection);
        log.line(&format!("entry: {entry}"));
        log.line(&format!("host check: {host_check}"));
        check_entry_exists(&entry, backend)?;
        Ok(Self {
            ssh: ssh.path,
            destination,
            entry,
            host_check,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_check_text_follows_the_selection() {
        // BR-36 item 6.
        assert_eq!(HostCheck::EachPrompt.to_string(), "each password prompt");
        assert_eq!(HostCheck::DefaultEntry.to_string(), "none (default entry)");
    }
}
