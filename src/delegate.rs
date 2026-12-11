//! Delegation: a prompt that ssh-pass does not answer itself goes to the operator, through the
//! original askpass program (FR-25, FR-26, FR-51) or, when there is none, through the terminal
//! (FR-27 to FR-29, FR-53, FR-68). Delegation never touches release records (FR-30).

use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus};

use crate::classify::{Hint, is_host_key_confirmation};
use crate::error::{Failure, code};
use crate::process_guard::{ProtectedLine, SignalGuard, install_failure};
use crate::selfpath::resolves_to_self;
use crate::tty::{Echo, Tty};

/// SIGINT while the operator types a delegated answer is an abort, not a secret in flight
/// (E-23): exit 1 instead of 130.
const TERMINAL_SIGINT_STATUS: u8 = code::FAILURE;

/// What to ask and how: the inputs of one delegation, read from the environment by the caller.
pub struct Request<'a> {
    pub prompt: &'a OsStr,
    pub hint: Hint,
    /// Raw `SSH_PASS_ORIG_ASKPASS`.
    pub orig_askpass: Option<&'a OsStr>,
}

/// Answers `request`. Returns the exit status to relay: the original askpass program's status
/// (FR-51), or 0 after a terminal answer or notification. An answer from the terminal is
/// written to `out` as one write of the line and its LF.
pub fn delegate(request: &Request<'_>, out: &mut impl Write) -> Result<u8, Failure> {
    if let Some(program) = usable_original(request.orig_askpass) {
        return run_original(program, request.prompt);
    }
    let (mut tty, _guard) =
        open_guarded(Tty::open, || SignalGuard::install(TERMINAL_SIGINT_STATUS))?;
    answer_on_terminal(&mut tty, request, out).map(|()| 0)
}

/// Opens the terminal, then installs the signal handlers, before anything is written to it
/// (FR-89, BR-22 c). Both steps are injected so a test can fail the second one.
fn open_guarded(
    open: impl FnOnce() -> std::io::Result<Tty>,
    install: impl FnOnce() -> std::io::Result<SignalGuard>,
) -> Result<(Tty, SignalGuard), Failure> {
    let tty = open().map_err(|e| Failure::general(format!("cannot open /dev/tty: {e}")))?;
    let guard = install().map_err(|e| Failure::general(install_failure(&e)))?;
    Ok((tty, guard))
}

/// An original askpass is usable when it is set, not empty and not ssh-pass itself (E-32).
/// Whether it can be started is not checked here: failing to start it is E-21, not a reason to
/// fall back to the terminal.
fn usable_original(value: Option<&OsStr>) -> Option<&OsStr> {
    value.filter(|v| !v.is_empty() && !resolves_to_self(v))
}

/// Runs the program with the prompt as its only argument. It inherits our environment and
/// standard streams, so its stdout is ours byte for byte (FR-26) and no answer passes through
/// our memory.
fn run_original(program: &OsStr, prompt: &OsStr) -> Result<u8, Failure> {
    let status = Command::new(program).arg(prompt).status().map_err(|e| {
        Failure::general(format!(
            "cannot start the original askpass '{}': {e}",
            program.to_string_lossy()
        ))
    })?;
    Ok(relayed_status(status))
}

/// Exit status of the original askpass; death by signal `n` counts as 128 + n, like a shell.
fn relayed_status(status: ExitStatus) -> u8 {
    status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .map_or(code::FAILURE, |c| u8::try_from(c).unwrap_or(code::FAILURE))
}

/// The prompt as it is shown on `/dev/tty`. The server controls the text, so control characters
/// that could move the cursor, rewrite the screen or fake a prompt become visible: C0 controls
/// and DEL in caret form (ESC is `^[`), C1 controls as `?`, and each run of bytes that is not
/// UTF-8 as U+FFFD (BR-21 a). TAB and LF stay. Classification and the original askpass work on the raw prompt, never on this.
fn display_safe(prompt: &OsStr) -> String {
    let mut shown = String::new();
    for ch in String::from_utf8_lossy(prompt.as_bytes()).chars() {
        match ch {
            '\t' | '\n' => shown.push(ch),
            '\u{7f}' => shown.push_str("^?"),
            '\u{0}'..='\u{1f}' => {
                shown.push('^');
                // 0x00..=0x1f plus 0x40 is the printable letter or symbol: ESC -> '['.
                shown.push(char::from(ch as u8 + 0x40));
            }
            _ if ch.is_control() => shown.push('?'),
            _ => shown.push(ch),
        }
    }
    shown
}

/// The display form of BR-21 for one line of diagnostic text: LF is shown as `^J` as well
/// (BR-21 g), so the line stays one line.
pub fn display_one_line(text: &OsStr) -> String {
    display_safe(text).replace('\n', "^J")
}

fn answer_on_terminal(
    tty: &mut Tty,
    request: &Request<'_>,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let terminal_error =
        |e: std::io::Error| Failure::general(format!("cannot write to /dev/tty: {e}"));
    if request.hint == Hint::Notify {
        // FR-29: show the prompt, wait for nothing, answer nothing.
        let notice = [display_safe(request.prompt).as_bytes(), b"\n"].concat();
        return tty.write_all(&notice).map_err(terminal_error);
    }
    let echo = if is_host_key_confirmation(request.prompt) {
        Echo::On
    } else {
        Echo::Off
    };
    // Echo goes off before the prompt appears, so nothing typed at once is echoed.
    let quiet = tty
        .quiet(echo)
        .map_err(|e| Failure::general(format!("cannot turn off the terminal echo: {e}")))?;
    tty.write_all(display_safe(request.prompt).as_bytes())
        .map_err(terminal_error)?;
    let mut line = ProtectedLine::new().map_err(|e| Failure::general(e.to_string()))?;
    tty.read_line(&mut line)
        .map_err(|e| Failure::general(e.to_string()))?;
    if quiet.is_some() {
        // The operator's Enter was not echoed; end the prompt line for them.
        tty.write_all(b"\n").map_err(terminal_error)?;
    }
    drop(quiet);
    out.write_all(line.finish_with_lf())
        .map_err(|e| Failure::general(format!("cannot write the answer to stdout: {e}")))
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Read;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::tty::test_support::{open_pty, set_nonblocking};

    #[test]
    fn escape_and_other_c0_controls_are_shown_in_caret_form() {
        let shown = display_safe(OsStr::from_bytes(b"a\x1b[2Jb\rc\x07d\x00e"));

        assert_eq!(shown, "a^[[2Jb^Mc^Gd^@e");
    }

    #[test]
    fn del_and_c1_controls_are_made_visible() {
        let shown = display_safe(OsStr::new("x\u{7f}y\u{9b}z\u{85}"));

        assert_eq!(shown, "x^?y?z?");
    }

    #[test]
    fn invalid_utf8_is_replaced_not_passed_through() {
        // A lone 0x9b is a C1 CSI on a Latin-1 terminal.
        let shown = display_safe(OsStr::from_bytes(b"a\x9bb\xffc"));

        assert_eq!(shown, "a\u{fffd}b\u{fffd}c");
    }

    #[test]
    fn tab_lf_and_printable_text_including_utf8_are_unchanged() {
        let text = "Password:\tfor \u{e9}\u{2018}x\u{2019} \u{65e5}\u{672c}\n";

        assert_eq!(display_safe(OsStr::new(text)), text);
    }

    #[test]
    fn one_line_form_shows_lf_as_caret_j_and_keeps_the_rest_of_the_display_form() {
        // BR-21 g.
        let shown = display_one_line(OsStr::from_bytes(b"a\nb\x1bc\td"));

        assert_eq!(shown, "a^Jb^[c\td");
    }

    #[test]
    fn failed_handler_setup_after_open_is_exit_1_and_nothing_reaches_the_terminal() {
        // SC-102 setup row, E-46: the handlers come before every write to /dev/tty.
        let (tty, mut master) = pair();

        let result = open_guarded(
            || Ok(tty),
            || Err(std::io::Error::other("sigaction refused")),
        );

        let failure = result.err().expect("a failure");
        assert_eq!(failure.code, 1);
        assert_eq!(
            failure.message,
            "cannot install the signal handlers: sigaction refused"
        );
        let mut screen = Vec::new();
        drain(&mut master, &mut screen);
        assert!(screen.is_empty(), "{screen:?}");
    }

    #[test]
    fn unset_empty_and_self_askpass_are_not_usable() {
        let own = std::env::current_exe().unwrap();

        assert_eq!(usable_original(None), None);
        assert_eq!(usable_original(Some(OsStr::new(""))), None);
        assert_eq!(usable_original(Some(own.as_os_str())), None);
    }

    #[test]
    fn another_program_is_usable_even_when_it_does_not_exist() {
        // E-21: a missing program is an error at start, not a reason for the terminal.
        let missing = OsStr::new("/nonexistent/askpass");

        assert_eq!(usable_original(Some(missing)), Some(missing));
    }

    #[test]
    fn original_askpass_that_cannot_start_is_a_failure_naming_the_program() {
        let error = run_original(OsStr::new("/nonexistent/askpass"), OsStr::new("p")).unwrap_err();

        assert_eq!(error.code, 1);
        assert!(
            error
                .message
                .starts_with("cannot start the original askpass '/nonexistent/askpass'"),
            "{}",
            error.message
        );
    }

    #[test]
    fn exit_code_is_relayed_and_a_signal_death_counts_as_128_plus_signal() {
        assert_eq!(relayed_status(ExitStatus::from_raw(0)), 0);
        assert_eq!(relayed_status(ExitStatus::from_raw(1 << 8)), 1);
        assert_eq!(relayed_status(ExitStatus::from_raw(255 << 8)), 255);
        assert_eq!(relayed_status(ExitStatus::from_raw(libc::SIGKILL)), 137);
    }

    struct Outcome {
        result: Result<(), Failure>,
        stdout: Vec<u8>,
        screen: String,
    }

    /// Runs the terminal branch against a pseudo-terminal. A helper thread plays the operator:
    /// it types `typed` once `prompt` has appeared on the screen, which is after the echo
    /// setting was made, and records everything the terminal shows.
    fn ask(prompt: &str, hint: Hint, typed: &[u8]) -> Outcome {
        let (mut tty, master) = pair();
        let stop = Arc::new(AtomicBool::new(false));
        let operator = {
            let (stop, prompt, typed) = (Arc::clone(&stop), prompt.to_owned(), typed.to_vec());
            thread::spawn(move || operate(master, &prompt, &typed, &stop))
        };
        let request = Request {
            prompt: OsStr::new(prompt),
            hint,
            orig_askpass: None,
        };
        let mut stdout = Vec::new();

        let result = answer_on_terminal(&mut tty, &request, &mut stdout);

        stop.store(true, Ordering::SeqCst);
        let screen = operator.join().expect("operator thread");
        Outcome {
            result,
            stdout,
            screen,
        }
    }

    /// A terminal pair for the terminal branch: `Tty` on the slave side, the master for the
    /// operator. The slave stays open until the test ends, so no output is discarded.
    fn pair() -> (Tty, File) {
        let (master, slave) = open_pty();
        set_nonblocking(&master);
        (Tty::from_file(slave), master)
    }

    /// Appends what the terminal has produced so far (the master is non-blocking).
    fn drain(master: &mut File, screen: &mut Vec<u8>) {
        let mut buf = [0u8; 256];
        while let Ok(n @ 1..) = master.read(&mut buf) {
            screen.extend_from_slice(&buf[..n]);
        }
    }

    fn type_in(master: &mut File, bytes: &[u8]) {
        master.write_all(bytes).expect("type");
    }

    /// Plays the operator until `stop`, then returns everything the terminal showed.
    fn operate(mut master: File, prompt: &str, typed: &[u8], stop: &AtomicBool) -> String {
        let started = Instant::now();
        let mut screen = Vec::new();
        let mut to_type = (!typed.is_empty()).then_some(typed);
        while !stop.load(Ordering::SeqCst) {
            drain(&mut master, &mut screen);
            let ready = String::from_utf8_lossy(&screen).contains(prompt)
                || started.elapsed() > Duration::from_secs(10);
            // Types once, as soon as the prompt (and so the echo setting) is on the screen.
            to_type
                .take_if(|_| ready)
                .into_iter()
                .for_each(|bytes| type_in(&mut master, bytes));
            thread::sleep(Duration::from_millis(2));
        }
        drain(&mut master, &mut screen);
        String::from_utf8_lossy(&screen).into_owned()
    }

    #[test]
    fn passphrase_prompt_is_shown_read_without_echo_and_written_with_lf() {
        let outcome = ask("Enter passphrase: ", Hint::Absent, b"pp\n");

        assert!(outcome.result.is_ok());
        assert_eq!(outcome.stdout, b"pp\n");
        assert!(
            outcome.screen.starts_with("Enter passphrase: "),
            "{:?}",
            outcome.screen
        );
        assert!(!outcome.screen.contains("pp"), "{:?}", outcome.screen);
    }

    #[test]
    fn host_key_prompt_is_read_with_echo_on() {
        let prompt = "Are you sure you want to continue connecting (yes/no)? ";

        let outcome = ask(prompt, Hint::Absent, b"yes\n");

        assert!(outcome.result.is_ok());
        assert_eq!(outcome.stdout, b"yes\n");
        assert!(outcome.screen.contains("yes"), "{:?}", outcome.screen);
    }

    #[test]
    fn control_characters_in_a_prompt_never_reach_the_terminal_raw() {
        let outcome = ask("Touch\x1b[2J\x07 key", Hint::Notify, b"");

        assert!(outcome.result.is_ok());
        assert_eq!(outcome.screen, "Touch^[[2J^G key\r\n");
    }

    #[test]
    fn notification_shows_prompt_and_line_break_and_reads_and_writes_nothing() {
        let outcome = ask("Touch your key", Hint::Notify, b"");

        assert!(outcome.result.is_ok());
        assert!(outcome.stdout.is_empty());
        assert_eq!(outcome.screen, "Touch your key\r\n");
    }

    #[test]
    fn end_of_input_fails_without_output() {
        let outcome = ask("pass: ", Hint::Absent, &[0x04]);

        let error = outcome.result.unwrap_err();
        assert_eq!(error.code, 1);
        assert_eq!(error.message, "end of input while reading the answer");
        assert!(outcome.stdout.is_empty());
    }

    #[test]
    fn confirm_hint_without_original_askpass_still_asks_the_terminal() {
        let outcome = ask("Confirm? ", Hint::Confirm, b"y\n");

        assert!(outcome.result.is_ok());
        assert_eq!(outcome.stdout, b"y\n");
    }
}
