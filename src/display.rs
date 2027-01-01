//! Display form of prompts, entry names and the values in diagnostics, debug lines and reports
//! (BR-21).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// Unicode general category Cf (format) as assigned in Unicode 17.0: 170 code points, first
/// and last of each range (BR-21 i, DN-18). They can reorder (bidi controls), hide (zero-width)
/// or tag text without being visible themselves.
const FORMAT_CHARACTERS: [(char, char); 21] = [
    ('\u{00AD}', '\u{00AD}'),
    ('\u{0600}', '\u{0605}'),
    ('\u{061C}', '\u{061C}'),
    ('\u{06DD}', '\u{06DD}'),
    ('\u{070F}', '\u{070F}'),
    ('\u{0890}', '\u{0891}'),
    ('\u{08E2}', '\u{08E2}'),
    ('\u{180E}', '\u{180E}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{202A}', '\u{202E}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206F}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFF9}', '\u{FFFB}'),
    ('\u{110BD}', '\u{110BD}'),
    ('\u{110CD}', '\u{110CD}'),
    ('\u{13430}', '\u{1343F}'),
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{E0001}', '\u{E0001}'),
    ('\u{E0020}', '\u{E007F}'),
];

/// A character that BR-21 i and j show as `?`: a format character, or the line or paragraph
/// separator (U+2028, U+2029), which some terminals treat as a line break.
fn is_hidden_layout(ch: char) -> bool {
    matches!(ch, '\u{2028}' | '\u{2029}')
        || FORMAT_CHARACTERS
            .iter()
            .any(|&(first, last)| (first..=last).contains(&ch))
}

/// The prompt as it is shown on `/dev/tty`. The server controls the text, so control characters
/// that could move the cursor, rewrite the screen or fake a prompt become visible: C0 controls
/// and DEL in caret form (ESC is `^[`), C1 controls, format characters (bidi, zero-width) and
/// the line and paragraph separators as `?`, and each run of bytes that is not UTF-8 as U+FFFD
/// (BR-21 a, i, j). TAB and LF stay. Classification and the original askpass work on the raw
/// prompt, never on this.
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
            _ if ch.is_control() || is_hidden_layout(ch) => shown.push('?'),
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

/// The form of BR-78, for a text that has to tell which host asks: only the characters U+0020 to
/// U+007E stay, so nothing is invisible and no other letter passes for an ASCII one.
pub fn ascii_form(text: &str) -> String {
    let mut shown = String::new();
    for ch in text.chars() {
        match ch {
            ' '..='~' => shown.push(ch),
            _ => shown.extend(ch.escape_unicode()),
        }
    }
    shown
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

    // BR-78
    #[test]
    fn the_ascii_form_shows_every_other_character_as_its_code_point() {
        let rows = [
            (" azAZ09.-_@:~", " azAZ09.-_@:~"),
            ("\u{0}\u{1f}\u{7f}", r"\u{0}\u{1f}\u{7f}"),
            ("\t\n\r", r"\u{9}\u{a}\u{d}"),
            ("\u{80}\u{85}\u{a0}", r"\u{80}\u{85}\u{a0}"),
            ("\u{200b}\u{202e}\u{3164}", r"\u{200b}\u{202e}\u{3164}"),
            ("p\u{430}ypal", r"p\u{430}ypal"),
            ("e\u{301}\u{fffd}", r"e\u{301}\u{fffd}"),
            ("\u{e0041}\u{10ffff}", r"\u{e0041}\u{10ffff}"),
        ];
        for (text, expected) in rows {
            assert_eq!(ascii_form(text), expected, "{text:?}");
        }
    }

    /// BR-21 i: the Cf code points of Unicode 17.0, kept apart from the implementation's table.
    const CF_RANGES: [(u32, u32); 21] = [
        (0x00AD, 0x00AD),
        (0x0600, 0x0605),
        (0x061C, 0x061C),
        (0x06DD, 0x06DD),
        (0x070F, 0x070F),
        (0x0890, 0x0891),
        (0x08E2, 0x08E2),
        (0x180E, 0x180E),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x2064),
        (0x2066, 0x206F),
        (0xFEFF, 0xFEFF),
        (0xFFF9, 0xFFFB),
        (0x110BD, 0x110BD),
        (0x110CD, 0x110CD),
        (0x13430, 0x1343F),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0001, 0xE0001),
        (0xE0020, 0xE007F),
    ];

    /// The code points just below and above each range of `CF_RANGES` (SC-207).
    const NEIGHBOURS: [u32; 40] = [
        0x00AC, 0x00AE, 0x05FF, 0x0606, 0x061B, 0x061D, 0x06DC, 0x06DE, 0x070E, 0x0710, 0x088F,
        0x0892, 0x08E1, 0x08E3, 0x180D, 0x180F, 0x200A, 0x2010, 0x202F, 0x205F, 0x2065, 0x2070,
        0xFEFE, 0xFF00, 0xFFF8, 0xFFFC, 0x110BC, 0x110BE, 0x110CC, 0x110CE, 0x1342F, 0x13440,
        0x1BC9F, 0x1BCA4, 0x1D172, 0x1D17B, 0xE0000, 0xE0002, 0xE001F, 0xE0080,
    ];

    fn framed(ch: char) -> String {
        format!("a{ch}b")
    }

    // SC-207: BR-21 i, f, g
    #[test]
    fn unicode_format_characters_are_made_visible() {
        let format: Vec<char> = CF_RANGES
            .iter()
            .flat_map(|&(first, last)| first..=last)
            .map(|code| char::from_u32(code).expect("scalar value"))
            .collect();
        assert_eq!(format.len(), 170, "BR-21 i lists 170 code points");
        for ch in format {
            assert_eq!(
                display_safe(OsStr::new(&framed(ch))),
                "a?b",
                "U+{:04X}",
                u32::from(ch)
            );
        }
        for code in NEIGHBOURS {
            let ch = char::from_u32(code).expect("scalar value");
            assert_eq!(
                display_safe(OsStr::new(&framed(ch))),
                framed(ch),
                "U+{code:04X}"
            );
        }
        assert_eq!(display_one_line(OsStr::new("x\u{202E}y\n")), "x?y^J");
    }

    // SC-208: BR-21 j, b
    #[test]
    fn line_and_paragraph_separators_are_made_visible() {
        let shown = display_safe(OsStr::new("a\u{2028}b\u{2029}c\u{2027}d\te\n"));

        assert_eq!(shown, "a?b?c\u{2027}d\te\n");
    }
}
