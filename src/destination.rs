//! Destination of an ssh invocation, resolved through `ssh -G` (BR-27, DN-13).
//!
//! Thin version of the walking skeleton: the success path of BR-27 c plus the failure causes
//! that need no extra machinery. The 5 s deadline, the 1 MiB read limit while the child runs
//! and the non-UTF-8 rule belong to the pre-flight task that completes this file.

use std::ffi::OsString;
use std::fmt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};

use crate::error::{Failure, code};

/// Largest `ssh -G` output that is accepted (BR-27 c).
const MAX_OUTPUT: usize = 1 << 20;

/// The user and host name that `ssh -G` reports (C-17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub user: String,
    pub hostname: String,
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.user, self.hostname)
    }
}

/// Runs `<ssh> -G <ssh_args>` with stdin on `/dev/null` (BR-27 a, b) and reads the destination.
/// The failure is exit status 11 with the cause of BR-27 d (E-53).
pub fn resolve(ssh: &Path, ssh_args: &[OsString]) -> Result<Destination, Failure> {
    let output = Command::new(ssh)
        .arg("-G")
        .args(ssh_args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| failure(&e.to_string()))?;
    if !output.status.success() {
        return Err(failure(&exit_cause(output.status, &output.stderr)));
    }
    parse_output(&output.stdout).map_err(failure)
}

fn failure(cause: &str) -> Failure {
    Failure::new(
        code::DESTINATION_FAILED,
        format!("cannot resolve the destination with ssh -G: {cause}"),
    )
}

/// First line of stderr if there is one, else the exit status (BR-27 d).
fn exit_cause(status: ExitStatus, stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    if let Some(line) = text.lines().find(|l| !l.is_empty()) {
        return line.to_owned();
    }
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit status {code}"),
        (None, Some(signal)) => format!("killed by signal {signal}"),
        (None, None) => "exit status unknown".to_owned(),
    }
}

/// BR-27 c: exactly one `user ` line and one `hostname ` line, both values non-empty and free of
/// control characters. The error is the cause text of BR-27 d.
fn parse_output(stdout: &[u8]) -> Result<Destination, &'static str> {
    if stdout.len() > MAX_OUTPUT {
        return Err("output too large");
    }
    let text = std::str::from_utf8(stdout).map_err(|_| "ambiguous output")?;
    let values =
        |key: &str| -> Vec<&str> { text.lines().filter_map(|l| l.strip_prefix(key)).collect() };
    let (users, hosts) = (values("user "), values("hostname "));
    let has_control = |v: &&str| v.chars().any(|c| c < ' ' || c == '\u{7f}');
    if users.len() > 1 || hosts.len() > 1 || users.iter().chain(&hosts).any(has_control) {
        return Err("ambiguous output");
    }
    match (users.first(), hosts.first()) {
        (Some(user), Some(hostname)) if !user.is_empty() && !hostname.is_empty() => {
            Ok(Destination {
                user: (*user).to_owned(),
                hostname: (*hostname).to_owned(),
            })
        }
        _ => Err("no user or hostname"),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;

    use super::*;

    #[test]
    fn user_and_hostname_lines_give_the_destination() {
        let out = b"host h\nuser admin\nhostname 10.0.0.1\nport 22\n";

        let destination = parse_output(out).unwrap();

        assert_eq!(destination.to_string(), "admin@10.0.0.1");
    }

    #[test]
    fn a_missing_or_empty_line_is_no_user_or_hostname() {
        for out in [
            &b"hostname h\n"[..],
            b"user u\n",
            b"user \nhostname h\n",
            b"",
        ] {
            assert_eq!(parse_output(out), Err("no user or hostname"), "{out:?}");
        }
    }

    #[test]
    fn repeated_lines_and_control_characters_are_ambiguous() {
        let cases = [
            &b"user a\nuser b\nhostname h\n"[..],
            b"user a\nhostname h\nhostname i\n",
            b"user a\nhostname h\x07\n",
            b"user a\x7f\nhostname h\n",
        ];
        for out in cases {
            assert_eq!(parse_output(out), Err("ambiguous output"), "{out:?}");
        }
    }

    #[test]
    fn oversized_output_is_refused() {
        let out = vec![b'x'; MAX_OUTPUT + 1];

        assert_eq!(parse_output(&out), Err("output too large"));
    }

    #[test]
    fn exit_cause_prefers_the_first_stderr_line() {
        let status = ExitStatus::from_raw(1 << 8);

        assert_eq!(exit_cause(status, b"\nbad option\nmore\n"), "bad option");
        assert_eq!(exit_cause(status, b""), "exit status 1");
        assert_eq!(
            exit_cause(ExitStatus::from_raw(9), b""),
            "killed by signal 9"
        );
    }

    #[test]
    fn a_missing_ssh_is_exit_11_with_the_os_error() {
        let failure = resolve(Path::new("/nonexistent/ssh"), &[]).unwrap_err();

        assert_eq!(failure.code, code::DESTINATION_FAILED);
        assert!(
            failure
                .message
                .starts_with("cannot resolve the destination with ssh -G: "),
            "{}",
            failure.message
        );
    }
}
