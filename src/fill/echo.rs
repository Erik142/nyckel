//! Whether a pane shows what is typed into it (BR-61), and the question that is asked when it may.

use std::fmt;
use std::io;

use super::tmux::PaneState;
use crate::error::Failure;
use crate::process_guard::ProtectedLine;
use crate::tty::{self, InputFlags, LineEnd, ReadError, Tty};

/// Foreground commands that pass keys on to another machine or line. `screen` is not one: it
/// can also run local programs.
const RELAYS: [&str; 7] = [
    "ssh",
    "mosh-client",
    "telnet",
    "picocom",
    "minicom",
    "tio",
    "cu",
];

/// What nyckel knows about the echo of a pane (BR-61).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchoState {
    /// The terminal is in the state of a password prompt.
    Hidden,
    NotHidden,
    /// This relay runs: the terminal on this side says nothing about the far end.
    NotCheckable(String),
    /// The terminal cannot be read.
    Unknown,
}

impl EchoState {
    /// The state of `pane` now.
    pub fn of(pane: &PaneState) -> Self {
        Self::classify(&pane.command, tty::input_flags(&pane.tty).ok())
    }

    /// The table of BR-61; `None` for a terminal that cannot be read. An unknown command counts
    /// as local, which can ask once too often but not once too few.
    fn classify(command: &str, flags: Option<InputFlags>) -> Self {
        let Some(InputFlags { canonical, echo }) = flags else {
            return Self::Unknown;
        };
        let relay = RELAYS.contains(&command);
        match (canonical, echo) {
            (true, true) => Self::NotHidden,
            _ if relay => Self::NotCheckable(command.to_owned()),
            (true, false) => Self::Hidden,
            // A shell prompt has both off and still shows what is typed.
            (false, _) => Self::NotHidden,
        }
    }

    pub fn needs_confirmation(&self) -> bool {
        match self {
            Self::Hidden | Self::NotCheckable(_) => false,
            Self::NotHidden | Self::Unknown => true,
        }
    }
}

impl fmt::Display for EchoState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hidden => f.write_str("hidden"),
            Self::NotHidden => f.write_str("NOT hidden"),
            Self::NotCheckable(relay) => write!(f, "cannot be checked over {relay}"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

/// Asks `question` on the terminal; true only for the line `y` or `Y` (FR-283). Without a
/// terminal nobody can answer, so that is a failure.
pub fn confirm(question: &str) -> Result<bool, Failure> {
    let failed =
        |e: &dyn fmt::Display| Failure::general(format!("cannot ask for the confirmation: {e}"));
    let mut line = ProtectedLine::new().map_err(|e| failed(&e))?;
    let answer = Tty::open()
        .and_then(|mut tty| ask(&mut tty, question).map(|()| tty))
        .map_err(|e| failed(&e))?
        .read_line_with_end(&mut line);
    match answer {
        Ok(LineEnd::Lf) => Ok(matches!(line.as_bytes(), b"y" | b"Y")),
        Ok(LineEnd::EndOfInput) | Err(ReadError::EndOfInput | ReadError::TooLong) => Ok(false),
        Err(error @ ReadError::Io(_)) => Err(failed(&error)),
    }
}

fn ask(tty: &mut Tty, question: &str) -> io::Result<()> {
    tty.discard_typed_input()?;
    tty.write_all(question.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::super::tmux::PaneId;
    use super::*;

    /// The states of `command` for `ICANON` and `ECHO` on/on, on/off, off/on and off/off, each
    /// with the need for a confirmation.
    fn states(command: &str) -> [(String, bool); 4] {
        [(true, true), (true, false), (false, true), (false, false)].map(|(canonical, echo)| {
            let state = EchoState::classify(command, Some(InputFlags { canonical, echo }));
            (state.to_string(), state.needs_confirmation())
        })
    }

    // BR-61
    #[test]
    fn the_echo_state_follows_the_command_and_the_terminal() {
        let shown = || ("NOT hidden".to_owned(), true);
        for relay in RELAYS {
            let unchecked = || (format!("cannot be checked over {relay}"), false);
            let expected = [shown(), unchecked(), unchecked(), unchecked()];
            assert_eq!(states(relay), expected, "{relay}");
        }
        for local in ["bash", "sudo", "screen", "sshd", "SSH", ""] {
            let hidden = ("hidden".to_owned(), false);
            let expected = [shown(), hidden, shown(), shown()];
            assert_eq!(states(local), expected, "{local}");
        }
    }

    // SC-290
    #[test]
    fn an_unreadable_terminal_needs_a_confirmation() {
        for command in ["bash", "ssh"] {
            let state = EchoState::classify(command, None);

            assert_eq!(state, EchoState::Unknown, "{command}");
            assert_eq!(state.to_string(), "unknown", "{command}");
            assert!(state.needs_confirmation(), "{command}");
        }
    }

    // BR-61: neither a terminal that is gone nor a file that is none may count as hidden.
    #[test]
    fn a_terminal_that_cannot_be_read_is_unknown_and_not_hidden() {
        let pane = PaneId::parse(OsStr::new("%1")).unwrap();
        for tty in ["", "/nonexistent/tty", "/dev/null"] {
            let answer = format!("%1 0 0 0 0 0 42 {tty} sudo");
            let state = EchoState::of(&PaneState::parse(&pane, &answer).unwrap());

            assert_eq!(state, EchoState::Unknown, "{tty:?}");
            assert!(state.needs_confirmation(), "{tty:?}");
        }
    }
}
