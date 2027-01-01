//! What the picker of a pick run shows above the entries: the destination, complete and with every
//! unusual character visible, or no picker at all (FR-300, FR-316, FR-317).

use super::Offer;
use crate::destination::Destination;
use crate::display::ascii_form;
use crate::tty::Size;

/// The columns that `fzf` 0.29 to 0.77 needs beside a header line, which it cuts otherwise.
const MARGIN: usize = 3;
/// The search line, the count line and three lines of the list (BR-79).
const OTHER_LINES: usize = 5;

/// The header for one width of the terminal.
#[derive(Debug, PartialEq, Eq)]
pub struct Header {
    /// From top to bottom.
    lines: Vec<String>,
    /// The width of the longest line of the destination.
    width: usize,
}

impl Header {
    /// `None` when a terminal of this `size` is too small.
    pub fn fitting(destination: &Destination, offer: &Offer, size: Size) -> Option<Self> {
        let width = size.columns.checked_sub(MARGIN)?;
        let mut lines = labelled("host: ", &destination.hostname, width)?;
        lines.extend(labelled("user: ", &destination.user, width)?);
        // ASCII only, so a byte is a column.
        let width = lines.iter().map(String::len).max()?;
        // `fzf` may cut this one.
        lines.extend(offer.unlisted_line());
        Some(Self { lines, width }).filter(|header| header.fits(size))
    }

    /// Whether a terminal of this `size` shows the destination completely, as it was split.
    pub fn fits(&self, size: Size) -> bool {
        self.width + MARGIN <= size.columns && self.lines.len() + OTHER_LINES <= size.lines
    }

    /// In the order of `fzf`, which shows its first header line at the bottom.
    pub fn fzf_lines(&self) -> Vec<String> {
        self.lines.iter().rev().cloned().collect()
    }
}

/// `text` behind `label`, on as many lines of `width` as it needs. The other lines are indented, so
/// that no part of a text can pass for a line with a label. `None` when no text fits beside it.
fn labelled(label: &str, text: &str, width: usize) -> Option<Vec<String>> {
    let room = width.checked_sub(label.len()).filter(|room| *room > 0)?;
    let text: Vec<char> = ascii_form(text).chars().collect();
    let indent = " ".repeat(label.len());
    let starts = std::iter::once(label).chain(std::iter::repeat(indent.as_str()));
    let lines = starts.zip(text.chunks(room));
    Some(
        lines
            .map(|(start, part)| start.chars().chain(part.iter().copied()).collect())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;
    use crate::backend::{BackendError, EntryName};

    fn header(hostname: &str, columns: usize, lines: usize) -> Option<Header> {
        header_with(hostname, None, Size { columns, lines })
    }

    fn header_with(hostname: &str, failure: Option<BackendError>, size: Size) -> Option<Header> {
        let destination = Destination {
            user: "admin".to_owned(),
            hostname: hostname.to_owned(),
        };
        let offer = Offer {
            entries: vec![EntryName::parse(OsStr::new("router")).unwrap()],
            list_failure: failure,
        };
        Header::fitting(&destination, &offer, size)
    }

    // FR-300
    #[test]
    fn a_text_is_split_at_the_width_of_the_terminal() {
        let rows: [(&str, usize, &[&str]); 6] = [
            ("abcd", 10, &["host: abcd"]),
            ("abcde", 10, &["host: abcd", "      e"]),
            ("abcdefghi", 10, &["host: abcd", "      efgh", "      i"]),
            ("ab", 7, &["host: a", "      b"]),
            ("a user: root", 12, &["host: a user", "      : root"]),
            ("\u{202e}", 11, &["host: \\u{20", "      2e}"]),
        ];
        for (text, width, expected) in rows {
            let lines = labelled("host: ", text, width).unwrap();
            assert_eq!(lines, expected, "{text:?} at {width}");
        }
        for width in [0, 5, 6] {
            assert_eq!(labelled("host: ", "a", width), None, "{width}");
        }
    }

    // BR-79
    #[test]
    fn the_destination_and_three_entries_have_to_fit() {
        // Two header lines need 7 lines; 9 columns leave no room beside a label.
        let rows = [
            (80, 7, true),
            (80, 6, false),
            (80, 0, false),
            (10, 24, true),
            (9, 24, false),
            (2, 24, false),
            (0, 0, false),
        ];
        for (columns, lines, fits) in rows {
            assert_eq!(
                header("h", columns, lines).is_some(),
                fits,
                "{columns}x{lines}"
            );
        }
        // 200 characters at 31 a line, and the user.
        let long = "x".repeat(200);
        assert!(header(&long, 40, 13).is_some());
        assert!(header(&long, 40, 12).is_none());
    }

    // BR-79: "the lines that were shown"
    #[test]
    fn the_lines_of_a_wide_terminal_do_not_fit_a_narrow_one() {
        let shown = header("twelve-chars", 80, 24).unwrap();

        for (columns, lines, fits) in [(21, 7, true), (20, 7, false), (21, 6, false)] {
            assert_eq!(
                shown.fits(Size { columns, lines }),
                fits,
                "{columns}x{lines}"
            );
        }
    }

    // FR-291
    #[test]
    fn the_failure_of_the_store_is_below_the_user_and_needs_a_line() {
        let size = |lines| Size { columns: 20, lines };
        let locked = || Some(BackendError::Locked);

        // Longer than 17 characters, which only the destination must not be.
        let shown = header_with("h", locked(), size(8)).unwrap();

        let failure = "the native entries cannot be listed: backend locked";
        assert_eq!(shown.fzf_lines(), [failure, "user: admin", "host: h"]);
        assert_eq!(header_with("h", locked(), size(7)), None);
        let without = header_with("h", None, size(7)).unwrap();
        assert_eq!(without.fzf_lines(), ["user: admin", "host: h"]);
    }
}
