//! Display form of prompts, entry names and the values in diagnostics, debug lines and reports
//! (BR-21).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// The prompt as it is shown on `/dev/tty`. The server controls the text, so control characters
/// that could move the cursor, rewrite the screen or fake a prompt become visible: C0 controls
/// and DEL in caret form (ESC is `^[`), C1 controls as `?`, and each run of bytes that is not
/// UTF-8 as U+FFFD (BR-21 a). TAB and LF stay. Classification and the original askpass work on the raw prompt, never on this.
pub fn display_safe(prompt: &OsStr) -> String {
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

/// The display form of a text value in a one-line message (BR-21 h).
pub fn text_one_line(text: &str) -> String {
    display_one_line(OsStr::new(text))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn text_values_are_shown_in_one_line_display_form() {
        // BR-21 h: path, pattern, user, hostname and cause all pass through this form.
        assert_eq!(text_one_line("a\u{1b}b\nc\u{9b}d"), "a^[b^Jc?d");
    }
}
