//! Debug lines of `-v` (BR-35). They go to stderr only (FR-162) and never change the outcome:
//! a failed write is ignored (FR-164). Callers pass values in display form (BR-21 h) and never
//! a secret (FR-163).

use std::io::Write;

const PREFIX: &str = "ssh-pass: debug: ";

/// Writes debug lines when `-v` was given, else nothing.
#[derive(Debug, Clone, Copy)]
pub struct DebugLog {
    enabled: bool,
}

impl DebugLog {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// One line `ssh-pass: debug: <text>` on stderr.
    pub fn line(&self, text: &str) {
        if self.enabled {
            write_line(&mut std::io::stderr(), text);
        }
    }
}

/// The line goes out in one write, so lines of concurrent writers do not interleave.
fn write_line(sink: &mut impl Write, text: &str) {
    // FR-164: a closed or full stderr must not change the run.
    drop(sink.write_all(format!("{PREFIX}{text}\n").as_bytes()));
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn a_line_has_the_prefix_and_ends_in_one_lf() {
        let mut sink = Vec::new();

        write_line(&mut sink, "entry: router");

        assert_eq!(sink, b"ssh-pass: debug: entry: router\n");
    }

    #[test]
    fn a_failed_write_is_ignored() {
        // FR-164, E-63: no panic, no error to the caller.
        write_line(&mut Broken, "entry: router");
    }

    #[test]
    fn a_disabled_log_has_no_effect() {
        DebugLog::new(false).line("entry: router");
    }
}
