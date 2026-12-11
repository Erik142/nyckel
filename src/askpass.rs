//! Askpass mode. Minimal: every password-looking prompt is released, there is no binding, no
//! release record and no delegation yet (later tasks).

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;

use crate::backend::{self, Backend, EntryName};
use crate::error::{Failure, code};
use crate::secret::Secret;

fn failure(message: impl Into<String>) -> Failure {
    Failure::new(code::FAILURE, message)
}

/// TEMPORARY placeholder for the prompt classification of BR-03. TODO(T-07): replace with `classify::classify`; must not ship.
fn looks_like_password_prompt(prompt: &OsStr) -> bool {
    prompt
        .to_string_lossy()
        .to_ascii_lowercase()
        .contains("password")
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

pub fn run(entry: &OsStr, prompt: &OsStr) -> Result<(), Failure> {
    let entry = EntryName::parse(entry).map_err(|_| failure("invalid entry name"))?;
    if !looks_like_password_prompt(prompt) {
        return Err(failure(
            "prompt delegation is not implemented yet; no answer given",
        ));
    }
    let mut stdout = raw_stdout().map_err(|e| failure(format!("cannot open stdout: {e}")))?;
    release(backend::open().as_ref(), &entry, &mut stdout)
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
    fn password_prompt_forms_are_recognised() {
        for prompt in [
            "admin@10.0.0.1's password: ",
            "(admin@h) Password: ",
            "Password:",
        ] {
            assert!(looks_like_password_prompt(OsStr::new(prompt)), "{prompt}");
        }
    }

    #[test]
    fn other_prompts_are_not_password_prompts() {
        let prompt = "Are you sure you want to continue connecting (yes/no)? ";
        assert!(!looks_like_password_prompt(OsStr::new(prompt)));
    }

    #[test]
    fn invalid_entry_name_fails_before_any_backend_access() {
        let failure = run(OsStr::new("bad name"), OsStr::new("Password:")).unwrap_err();

        assert_eq!(failure.message, "invalid entry name");
    }
}
