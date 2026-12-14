//! What the operator sees and what stays queued on the terminal when a prompt is answered at
//! `/dev/tty` (SC-91 line-tail row, SC-93, FR-29, FR-53, FR-73, FR-78, BR-21). The other
//! terminal-delegation scenarios are in `prompt_routing.rs`.
#![cfg(feature = "test-backend")]

mod common;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::process::Command;
use std::time::Duration;

use common::pty::Pty;
use common::{Sandbox, ssh_pass_exe};

const WAIT: Duration = Duration::from_secs(10);
/// Bytes that must never reach the terminal from a server-chosen prompt (SC-93).
const FORBIDDEN: [u8; 6] = [0x00, 0x07, 0x1b, 0x7f, 0x9b, 0xff];
/// UTF-8 of U+202E, U+2066 and U+2028, which must not reach the terminal either (SC-93, 3.1).
const FORBIDDEN_SEQUENCES: [&[u8]; 3] = [b"\xe2\x80\xae", b"\xe2\x81\xa6", b"\xe2\x80\xa8"];

/// `ssh-pass` in askpass mode with the raw prompt bytes as its argument. fake-ssh cannot carry
/// invalid UTF-8 in its environment, so these rows start askpass directly.
fn askpass(sandbox: &Sandbox, prompt: &[u8], hint: Option<&str>) -> Command {
    let mut cmd = sandbox.command(ssh_pass_exe());
    cmd.arg(OsStr::from_bytes(prompt))
        .env("SSH_PASS_ENTRY", "router");
    if let Some(hint) = hint {
        cmd.env("SSH_ASKPASS_PROMPT", hint);
    }
    cmd
}

/// Runs askpass for `prompt` on a terminal and returns the pty after it exited with 0.
fn show(prompt: &[u8], hint: Option<&str>, shown: &str) -> Pty {
    let sandbox = Sandbox::new();
    let mut pty = Pty::spawn(&mut askpass(&sandbox, prompt, hint));
    assert!(pty.wait_for_output(shown, WAIT), "{:?}", pty.output());
    if hint.is_none() {
        pty.send("x\n");
    }
    let code = pty.wait_exit(WAIT).expect("process exits").code();
    assert_eq!(code, Some(0), "{:?}", pty.output());
    let raw = pty.output_bytes();
    for byte in FORBIDDEN {
        assert!(!raw.contains(&byte), "byte {byte:#04x} in {raw:?}");
    }
    for sequence in FORBIDDEN_SEQUENCES {
        let found = raw.windows(sequence.len()).any(|w| w == sequence);
        assert!(!found, "{sequence:x?} in {raw:?}");
    }
    pty
}

// SC-93
#[test]
fn escape_and_other_c0_controls_reach_the_terminal_in_caret_form() {
    // The NUL of the spec row cannot be passed in an argument; the unit tests of the display
    // form cover it.
    show(b"a\x1b[2Jb\rc\x07d: ", None, "a^[[2Jb^Mc^Gd: ");
}

// SC-93
#[test]
fn del_and_a_utf8_c1_control_are_shown_as_caret_and_question_mark() {
    show("x\x7fy\u{9b}z: ".as_bytes(), None, "x^?y?z: ");
}

// SC-93 (3.1): BR-21 i
#[test]
fn bidi_controls_reach_the_terminal_as_question_marks() {
    show("a\u{202E}b\u{2066}c: ".as_bytes(), None, "a?b?c: ");
}

// SC-93 (3.1): BR-21 j
#[test]
fn a_line_separator_reaches_the_terminal_as_a_question_mark() {
    show("x\u{2028}y: ".as_bytes(), None, "x?y: ");
}

// SC-93
#[test]
fn invalid_utf8_is_shown_as_the_replacement_character() {
    show(b"a\x9bb\xffc: ", None, "a\u{fffd}b\u{fffd}c: ");
}

// SC-93
#[test]
fn tab_and_valid_utf8_are_kept() {
    show("Code\tfor \u{e9}: ".as_bytes(), None, "for \u{e9}: ");
}

// SC-93
#[test]
fn notification_is_shown_in_display_form_followed_by_a_line_break() {
    let pty = show(b"Touch\x1b[2J\x07 key", Some("none"), "Touch^[[2J^G key");

    assert!(
        pty.output().contains("Touch^[[2J^G key\r\n"),
        "{:?}",
        pty.output()
    );
}

/// SC-91, Linux only (a typed line of this length does not fit the macOS terminal driver).
#[cfg(target_os = "linux")]
mod line_tail {
    use super::*;

    // SC-91
    #[test]
    fn rest_of_a_refused_1100_byte_line_is_discarded_and_the_next_line_stays_queued() {
        let sandbox = Sandbox::new();
        // A shell after fake-ssh stands for the operator's shell: what is still queued on the
        // terminal when askpass is gone is what the shell reads next.
        let mut cmd = sandbox.command("/bin/sh");
        cmd.args([
            "-c",
            r#""$0" admin@10.0.0.1; read next; printf 'QUEUED:[%s]\n' "$next""#,
        ])
        .arg(sandbox.bin_dir().join("ssh"))
        .env("SSH_ASKPASS", ssh_pass_exe())
        .env("SSH_PASS_ENTRY", "router")
        .env("FAKE_SSH_PROMPTS", "Enter passphrase for key '/k': ");
        let mut pty = Pty::spawn(&mut cmd);
        assert!(
            pty.wait_for_output("Enter passphrase", WAIT),
            "{:?}",
            pty.output()
        );

        pty.send(&format!("{}\necho next\n", "a".repeat(1100)));

        let code = pty.wait_exit(WAIT).expect("process exits").code();
        assert_eq!(code, Some(0), "{:?}", pty.output());
        assert_eq!(sandbox.record("askpass_stdout"), b"");
        assert_eq!(sandbox.record("askpass_status"), b"exit 1");
        assert!(
            pty.output().contains("QUEUED:[echo next]"),
            "{:?}",
            pty.output()
        );
    }
}
