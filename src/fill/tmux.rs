//! The tmux client calls of `fill`. `TMUX`, which every call inherits, names the server.

use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::display::text_one_line;
use crate::error::{Failure, code};
use crate::process_guard::spawn_watched;

/// How long one tmux call may take (E-96).
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_STEP: Duration = Duration::from_millis(5);
const MIN_VERSION: (u32, u32) = (3, 2);

/// A tmux pane ID: `%` and 1 to 10 digits (BR-57).
#[derive(Debug, PartialEq, Eq)]
pub struct PaneId(String);

impl PaneId {
    pub fn parse(raw: &OsStr) -> Option<Self> {
        let text = raw.to_str()?;
        let digits = text.strip_prefix('%')?;
        let valid =
            (1..=10).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit());
        valid.then(|| Self(text.to_owned()))
    }

    /// The failure when this pane cannot take the secret (E-97, E-98).
    pub fn refused(&self, reason: &str) -> Failure {
        let message = format!("cannot type into {self}: {reason}");
        Failure::new(code::PANE_REFUSED, message)
    }
}

impl std::fmt::Display for PaneId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The conditions of BR-60 in the order of `PANE_FORMAT`, after the pane ID: each must be `0`.
const MUST_BE_ZERO: [&str; 5] = [
    "the program in the pane has ended",
    "pane is in copy mode or another tmux mode",
    "synchronize-panes is on",
    "input to the pane is disabled",
    HAS_PIPE,
];
/// The command comes last: it alone can hold a space.
const PANE_FORMAT: &str = "#{pane_id} #{pane_dead} #{pane_in_mode} #{pane_synchronized} \
     #{pane_input_off} #{pane_pipe} #{pane_pid} #{pane_tty} #{pane_current_command}";
const PANE_FIELDS: usize = 9;
/// The reason when a pane has a pipe, at a check or when nyckel opens its own.
pub(super) const HAS_PIPE: &str = "pane already has a pipe (pipe-pane)";

/// The pane option that names the `fill` run whose pipe it is.
const OWNER: &str = "@nyckel_fill";

/// What became of the pipe of a pane.
#[derive(Debug, PartialEq, Eq)]
pub enum PipeState {
    Open,
    Ended,
    PaneGone,
}

/// A pane that can take the secret, as tmux described it (BR-60).
#[derive(Debug, PartialEq, Eq)]
pub struct PaneState {
    pid: String,
    pub tty: PathBuf,
    /// The foreground command.
    pub command: String,
}

impl PaneState {
    /// Reads the answer to `PANE_FORMAT`, or gives the reason why `pane` cannot take the secret.
    /// tmux exits 0 for a missing pane, with every value empty.
    pub(super) fn parse(pane: &PaneId, answer: &str) -> Result<Self, &'static str> {
        let mut fields = answer.splitn(PANE_FIELDS, ' ');
        let mut next = || fields.next().unwrap_or_default();
        if next() != pane.0 {
            return Err("pane is gone");
        }
        if let Some(reason) = MUST_BE_ZERO.into_iter().find(|_| next() != "0") {
            return Err(reason);
        }
        Ok(Self {
            pid: next().to_owned(),
            tty: next().into(),
            command: next().to_owned(),
        })
    }

    fn is_same_program(&self, other: &Self) -> bool {
        (&self.pid, &self.command) == (&other.pid, &other.command)
    }
}

/// `text` as one argument for the command parser of tmux. After a newline the parser drops blanks,
/// and it can take the byte 0xFF for the end of its input, so both are written in octal.
fn quoted(text: &[u8]) -> Vec<u8> {
    let mut quoted = vec![b'"'];
    for &byte in text {
        match byte {
            b'"' | b'\\' | b'$' => quoted.extend([b'\\', byte]),
            b'\n' => quoted.extend_from_slice(br"\012"),
            0xff => quoted.extend_from_slice(br"\377"),
            _ => quoted.push(byte),
        }
    }
    quoted.push(b'"');
    quoted
}

/// Whether `version`, the `#{version}` of a server, is 3.2 or later (E-95): `<major>.<minor>`
/// with an optional letter, and an optional `next-` before it.
fn is_supported(version: &str) -> bool {
    let number = version.strip_prefix("next-").unwrap_or(version);
    let number = number
        .strip_suffix(|last: char| last.is_ascii_alphabetic())
        .unwrap_or(number);
    let parse = |digits: &str| {
        let valid = digits.bytes().all(|byte| byte.is_ascii_digit());
        valid.then(|| digits.parse::<u32>().ok()).flatten()
    };
    let parsed = number
        .split_once('.')
        .and_then(|(major, minor)| Some((parse(major)?, parse(minor)?)));
    parsed.is_some_and(|version| version >= MIN_VERSION)
}

/// The tmux client program.
pub struct Tmux {
    program: PathBuf,
    /// When every call has to be over, however short that makes its own limit.
    deadline: Option<Instant>,
}

impl Tmux {
    /// Without `TMUX` the client would talk to the default server, so that is refused.
    pub fn from_environment() -> Result<Self, Failure> {
        if std::env::var_os("TMUX").is_none_or(|value| value.is_empty()) {
            return Err(Failure::general(
                "fill works only inside tmux: TMUX is not set",
            ));
        }
        let program = super::find_program("tmux")?;
        Ok(Self {
            program,
            deadline: None,
        })
    }

    #[cfg(test)]
    pub(super) fn with_program(program: PathBuf) -> Self {
        Self {
            program,
            deadline: None,
        }
    }

    /// The same client, with calls that are ended at `deadline` (NFR-28).
    pub fn until(&self, deadline: Instant) -> Self {
        Self {
            program: self.program.clone(),
            deadline: Some(deadline),
        }
    }

    /// Refuses a server older than 3.2 (E-95).
    pub fn check_version(&self) -> Result<(), Failure> {
        let version = self.call(&["display-message", "-p", "#{version}"].map(OsStr::new))?;
        if is_supported(&version) {
            return Ok(());
        }
        Err(Failure::general("fill needs tmux 3.2 or later"))
    }

    /// Refuses a pane that cannot take the secret (BR-60).
    pub fn check_pane(&self, pane: &PaneId) -> Result<PaneState, Failure> {
        let answer = self.format(pane, PANE_FORMAT)?;
        PaneState::parse(pane, &answer).map_err(|reason| pane.refused(reason))
    }

    /// Like `check_pane`, and refuses a pane whose program is not the one of `first` any more.
    pub fn check_pane_again(&self, pane: &PaneId, first: &PaneState) -> Result<PaneState, Failure> {
        let now = self.check_pane(pane)?;
        if !now.is_same_program(first) {
            return Err(pane.refused("the program in the pane has changed"));
        }
        Ok(now)
    }

    /// The last line of the visible screen of `pane` that is not empty; empty when all are.
    pub fn last_line(&self, pane: &PaneId) -> Result<String, Failure> {
        let screen = self.call(&["capture-pane", "-p", "-t", &pane.0].map(OsStr::new))?;
        let mut lines = screen.lines().map(str::trim_end);
        Ok(lines
            .rfind(|l| !l.is_empty())
            .unwrap_or_default()
            .to_owned())
    }

    /// Whether a `pipe-pane` command of `pane` still runs, and whether the pane still exists.
    pub fn pipe_state(&self, pane: &PaneId) -> Result<PipeState, Failure> {
        let answer = self.format(pane, "#{pane_id} #{pane_pipe}")?;
        Ok(match answer.split_once(' ') {
            Some((id, "0")) if id == pane.0 => PipeState::Ended,
            Some((id, _)) if id == pane.0 => PipeState::Open,
            _ => PipeState::PaneGone,
        })
    }

    /// Types the output of the shell command `command` into `pane`, unless the pane has a pipe
    /// already: then nothing happens and the answer is false. Both in one tmux command, so that
    /// no other client comes in between; a plain `pipe-pane` would replace the other pipe.
    /// `owner`, letters, digits and `-`, is noted on the pane for `close_pipe`.
    /// tmux expands `command` first: `delivery::reader_command` escapes it.
    pub fn pipe_into(&self, pane: &PaneId, owner: &str, command: &OsStr) -> Result<bool, Failure> {
        let mark = format!("set-option -p -t {pane} {OWNER} {owner}");
        let mut open = format!("{mark} ; pipe-pane -I -t {pane} ").into_bytes();
        open.extend(quoted(command.as_bytes()));
        let args = ["if-shell", "-F", "-t", &pane.0, "#{pane_pipe}"].map(OsStr::new);
        let taken = OsStr::new("display-message -p taken");
        let open = OsStr::from_bytes(&open);
        let answer = self.call(&[&args[..], &[taken, open]].concat())?;
        Ok(answer != "taken")
    }

    /// Ends the pipe of `pane` if the last `pipe_into` that opened one there was that of
    /// `owner`; what it has not typed yet is dropped.
    pub fn close_pipe(&self, pane: &PaneId, owner: &str) -> Result<(), Failure> {
        let ours = format!("#{{==:#{{{OWNER}}},{owner}}}");
        let close = format!("pipe-pane -t {pane}");
        let args = ["if-shell", "-F", "-t", &pane.0, &ours, &close].map(OsStr::new);
        self.call(&args).map(drop)
    }

    fn format(&self, pane: &PaneId, format: &str) -> Result<String, Failure> {
        let args = ["display-message", "-p", "-t", &pane.0, format].map(OsStr::new);
        self.call(&args)
    }

    /// Runs one tmux command and returns its output without the last LF (E-96). `-u`: under a C
    /// locale tmux would replace every character that is not ASCII.
    fn call(&self, args: &[&OsStr]) -> Result<String, Failure> {
        let mut command = Command::new(&self.program);
        command.arg("-u").args(args);
        let failed = |reason: &str| {
            let name = args[0].to_string_lossy();
            Failure::general(format!("tmux {name} failed: {}", text_one_line(reason)))
        };
        let too_late = || failed("no answer in time");
        let limit = self.time_limit();
        if limit.is_zero() {
            return Err(too_late());
        }
        let output = output_within(&mut command, limit)
            .map_err(|e| failed(&e.to_string()))?
            .ok_or_else(too_late)?;
        if !output.status.success() {
            return Err(failed(String::from_utf8_lossy(&output.stderr).trim_end()));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text.strip_suffix('\n').unwrap_or(&text).to_owned())
    }

    /// How long a call that starts now may take.
    fn time_limit(&self) -> Duration {
        let left = |deadline: Instant| deadline.saturating_duration_since(Instant::now());
        self.deadline
            .map_or(CALL_TIMEOUT, |deadline| CALL_TIMEOUT.min(left(deadline)))
    }
}

/// Runs `command` to its end, or kills it after `limit` and returns `None`. A thread takes the
/// output meanwhile, because a screen can be larger than a pipe; stderr has to fit into one.
fn output_within(command: &mut Command, limit: Duration) -> io::Result<Option<Output>> {
    let deadline = Instant::now() + limit;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (mut child, _watch) = spawn_watched(command)?;
    let reader = child.stdout.take().map(|mut stdout| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).map(|_| bytes)
        })
    });
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Ok(None);
        }
        std::thread::sleep(POLL_STEP);
    }
    let mut output = child.wait_with_output()?;
    if let Some(reader) = reader {
        let panicked = |_| io::Error::other("cannot read the output");
        output.stdout = reader.join().map_err(panicked)??;
    }
    Ok(Some(output))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_guard::CHILD_PID_TEST_LOCK;

    #[test]
    fn a_pane_id_is_a_percent_sign_and_1_to_10_digits() {
        for valid in ["%0", "%1234567890"] {
            assert!(PaneId::parse(OsStr::new(valid)).is_some(), "{valid}");
        }
        for invalid in ["", "%", "3", "%12345678901", "%1;x", "%+1", "%1 ", "%١"] {
            assert!(PaneId::parse(OsStr::new(invalid)).is_none(), "{invalid}");
        }
    }

    #[test]
    fn an_argument_for_the_tmux_parser_is_escaped() {
        let quoted = quoted(b"a'\"\\$\n \xff;#");
        assert_eq!(quoted, b"\"a'\\\"\\\\\\$\\012 \\377;#\"");
    }

    // SC-306
    #[test]
    fn tmux_versions_before_3_2_are_refused() {
        for accepted in ["3.2", "3.2a", "3.8", "3.10", "4.0", "next-3.4"] {
            assert!(is_supported(accepted), "{accepted}");
        }
        let refused = [
            "",
            "master",
            "2.9",
            "3.1c",
            "3.1",
            "next-3.1",
            "3",
            "3.",
            ".2",
            "3.2ab",
            "3.+2",
            "3.2.1",
            "openbsd-7.4",
            "3.2\n",
        ];
        for version in refused {
            assert!(!is_supported(version), "{version:?}");
        }
    }

    #[test]
    fn every_value_but_the_required_one_refuses_a_pane() {
        let good = ["%3", "0", "0", "0", "0", "0", "42", "/dev/pts/7", "my cat"];
        let pane = PaneId("%3".to_owned());
        let state = PaneState::parse(&pane, &good.join(" "));
        let expected = PaneState {
            pid: "42".to_owned(),
            tty: "/dev/pts/7".into(),
            command: "my cat".to_owned(),
        };
        assert_eq!(state, Ok(expected));
        let refusal_with = |field: usize, value| {
            let mut fields = good;
            fields[field] = value;
            PaneState::parse(&pane, &fields.join(" ")).err()
        };
        for (field, reason) in ["pane is gone"].iter().chain(&MUST_BE_ZERO).enumerate() {
            let refusals = ["", "1", "2"].map(|value| refusal_with(field, value));
            assert_eq!(refusals, [Some(*reason); 3], "field {field}");
        }
        assert_eq!(PaneState::parse(&pane, ""), Err("pane is gone"));
    }

    #[test]
    fn a_command_that_does_not_end_is_killed_at_the_limit() {
        let _one = CHILD_PID_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut command = Command::new("/bin/sleep");
        command.arg("60");
        let start = Instant::now();

        let output = output_within(&mut command, Duration::from_millis(100)).unwrap();

        assert!(output.is_none());
        assert!(start.elapsed() < Duration::from_secs(30));
    }
}
