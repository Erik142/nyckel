//! The `fzf` picker. It gets every text on standard input, and never a secret.

use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Stdio};

use super::shown;
use crate::error::Failure;
use crate::process_guard::spawn_watched_on_terminal;

/// Exit statuses of `fzf` when nothing matched and when the operator left it.
const LEFT: [Option<i32>; 2] = [Some(1), Some(130)];

/// Lets the operator choose one of `items` and returns its position; `None` when the picker was
/// left without a choice. The lines of `header` stay above the items.
///
/// Each item starts with its position, which `fzf` hides and returns: the position selects,
/// never the text shown (FR-281).
pub fn choose(fzf: &Path, header: &[String], items: &[String]) -> Result<Option<usize>, Failure> {
    let failed = |reason: &str| Failure::general(format!("fzf failed: {reason}"));
    let (mut child, _watch) = spawn_watched_on_terminal(&mut command(fzf, header.len()))
        .map_err(|e| failed(&e.to_string()))?;
    if let Some(mut stdin) = child.stdin.take() {
        // An `fzf` that has ended already does not read this; its status tells why.
        let _ = stdin.write_all(input(header, items).as_bytes());
    }
    let output = child
        .wait_with_output()
        .map_err(|e| failed(&e.to_string()))?;
    if LEFT.contains(&output.status.code()) {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(failed(&output.status.to_string()));
    }
    chosen_position(&output.stdout)
        .filter(|position| *position < items.len())
        .map(Some)
        .ok_or_else(|| failed("unexpected output"))
}

/// Without the `FZF_*` variables of the user: they can run commands or change the output
/// (FR-280). No argument holds a text of an entry or of the pane (FR-279).
fn command(fzf: &Path, header_lines: usize) -> Command {
    let mut command = Command::new(fzf);
    command
        .args(["--delimiter=\t", "--with-nth=2.."])
        .arg(format!("--header-lines={header_lines}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    for (name, _) in std::env::vars_os() {
        if name.as_bytes().starts_with(b"FZF_") {
            command.env_remove(name);
        }
    }
    command
}

/// One line for each text, made safe to show, behind its position (none for the header) and a
/// TAB. `shown` leaves no TAB or LF, so no text can start a line or change a position.
fn input(header: &[String], items: &[String]) -> String {
    let header = header.iter().map(|text| format!("\t{}\n", shown(text)));
    let numbered = items.iter().enumerate();
    let items = numbered.map(|(position, text)| format!("{position}\t{}\n", shown(text)));
    header.chain(items).collect()
}

fn chosen_position(output: &[u8]) -> Option<usize> {
    let (position, _) = std::str::from_utf8(output).ok()?.split_once('\t')?;
    position.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // FR-281
    #[test]
    fn the_position_selects_and_not_the_text() {
        assert_eq!(
            chosen_position(b"1\t0\tthe text of another line\n"),
            Some(1)
        );
        let refused: [&[u8]; 5] = [b"", b"\n", b"\ta header line\n", b"-1\ta\n", b"a\t1\n"];
        for output in refused {
            assert_eq!(chosen_position(output), None, "{output:?}");
        }
    }

    // FR-278
    #[test]
    fn a_text_stays_one_line_and_cannot_change_a_position() {
        let header = ["a\n9\tb".to_owned()];
        let items = ["x\t\u{1b}[2J".to_owned(), "\n0\ty\r".to_owned()];

        let input = input(&header, &items);

        assert_eq!(input, "\ta^J9 b\n0\tx ^[[2J\n1\t^J0 y^M\n");
    }
}
