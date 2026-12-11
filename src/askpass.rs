//! Askpass mode. Password prompts are released from the backend; every other prompt is
//! delegated. There is no binding and no release record yet (later tasks).

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;

use crate::backend::{self, Backend, EntryName};
use crate::classify::{Hint, PromptClass, classify};
use crate::delegate::{Request, delegate};
use crate::error::{Failure, code};
use crate::process_guard::{self, SignalGuard};
use crate::secret::Secret;

fn failure(message: impl Into<String>) -> Failure {
    Failure::new(code::FAILURE, message)
}

/// Unbuffered handle to stdout: the secret goes to the file descriptor in one `write`, and
/// no standard-library buffer keeps a copy of it.
fn raw_stdout() -> io::Result<File> {
    io::stdout().as_fd().try_clone_to_owned().map(File::from)
}

/// Writes the secret and one LF with a single write call (FR-21).
fn release(backend: &dyn Backend, entry: &EntryName, out: &mut impl Write) -> Result<(), Failure> {
    let secret = backend
        .read(entry)
        .map_err(|e| failure(format!("{e} (entry '{entry}')")))?;
    let mut line = Vec::with_capacity(secret.as_bytes().len() + 1);
    line.extend_from_slice(secret.as_bytes());
    line.push(b'\n');
    // `Secret` zeroes the copy on drop, on success and on the error path alike.
    let line = Secret::new(line);
    out.write_all(line.as_bytes())
        .map_err(|e| failure(format!("cannot write the answer to stdout: {e}")))
}

/// Ends the process with the original askpass program's status when it is not 0 (FR-51). The
/// status is relayed silently (BR-09), which a `Failure` cannot do because it always writes a
/// diagnostic. Nothing is buffered on our side, so exiting here loses no output.
fn relay(status: u8) -> Result<(), Failure> {
    match status {
        0 => Ok(()),
        other => std::process::exit(i32::from(other)),
    }
}

/// Routing (FR-19): a password prompt is released from the backend; every other prompt is
/// delegated to the operator.
pub fn run(entry: &OsStr, prompt: &OsStr) -> Result<(), Failure> {
    let entry = EntryName::parse(entry).map_err(|_| failure("invalid entry name"))?;
    process_guard::limit_core_dump()
        .map_err(|e| failure(format!("cannot disable core dumps: {e}")))?;
    let hint = Hint::from_env(std::env::var_os("SSH_ASKPASS_PROMPT").as_deref());
    let mut stdout = raw_stdout().map_err(|e| failure(format!("cannot open stdout: {e}")))?;
    match classify(prompt, hint) {
        PromptClass::Password => {
            // Installed before the backend read, so a signal zeroes and exits cleanly (FR-70).
            let _guard = SignalGuard::install(process_guard::SIGINT_STATUS)
                .map_err(|e| failure(format!("cannot install the signal handlers: {e}")))?;
            release(backend::open().as_ref(), &entry, &mut stdout)
        }
        PromptClass::Other => {
            let orig_askpass = std::env::var_os("SSH_PASS_ORIG_ASKPASS");
            let request = Request {
                prompt,
                hint,
                orig_askpass: orig_askpass.as_deref(),
            };
            relay(delegate(&request, &mut stdout)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{BackendError, WriteRequest};

    /// Backend double: `read` yields the configured outcome.
    struct Stub(Result<&'static [u8], BackendError>);

    impl Backend for Stub {
        fn exists(&self, _: &EntryName) -> Result<bool, BackendError> {
            unreachable!("askpass must not call exists")
        }
        fn read(&self, _: &EntryName) -> Result<Secret, BackendError> {
            match &self.0 {
                Ok(bytes) => Ok(Secret::new(bytes.to_vec())),
                Err(BackendError::NotFound) => Err(BackendError::NotFound),
                Err(other) => panic!("unsupported stub error {other:?}"),
            }
        }
        fn write(&self, _: &WriteRequest<'_>) -> Result<(), BackendError> {
            unreachable!()
        }
        fn delete(&self, _: &EntryName) -> Result<(), BackendError> {
            unreachable!()
        }
        fn list(&self) -> Result<Vec<String>, BackendError> {
            unreachable!()
        }
    }

    /// Writer that always fails, like a closed pipe (EPIPE).
    struct ClosedPipe;

    impl Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn router() -> EntryName {
        EntryName::parse(OsStr::new("router")).unwrap()
    }

    #[test]
    fn release_writes_secret_and_one_lf() {
        let mut out = Vec::new();

        release(&Stub(Ok(b"canary-7f3a9c")), &router(), &mut out).unwrap();

        assert_eq!(out, b"canary-7f3a9c\n");
    }

    #[test]
    fn missing_entry_fails_with_status_1_and_writes_nothing() {
        let mut out = Vec::new();

        let failure = release(&Stub(Err(BackendError::NotFound)), &router(), &mut out).unwrap_err();

        assert_eq!(failure.code, 1);
        assert_eq!(failure.message, "entry not found (entry 'router')");
        assert!(out.is_empty());
    }

    #[test]
    fn closed_stdout_fails_with_status_1_and_no_secret_in_the_message() {
        let failure = release(&Stub(Ok(b"canary-7f3a9c")), &router(), &mut ClosedPipe).unwrap_err();

        assert_eq!(failure.code, 1);
        assert!(
            failure
                .message
                .starts_with("cannot write the answer to stdout")
        );
        assert!(!failure.message.contains("canary"));
    }

    #[test]
    fn relayed_status_zero_is_success_and_nothing_else_is_reported_by_us() {
        assert_eq!(relay(0), Ok(()));
    }

    #[test]
    fn invalid_entry_name_fails_before_any_backend_access() {
        let failure = run(OsStr::new("bad name"), OsStr::new("Password:")).unwrap_err();

        assert_eq!(failure.message, "invalid entry name");
    }
}
