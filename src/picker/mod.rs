//! The `fzf` picker of `fill` and of the password prompt of a pick run. It gets every text on
//! standard input, and never a secret.

use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;

use crate::backend::EntryName;
use crate::config::Config;
use crate::display::text_one_line;
use crate::error::Failure;
use crate::process_guard::{self, POLL_STEP, spawn_watched_on_terminal};
use crate::selfpath::is_executable_file;
pub use entries::{Offer, offer};
pub use header::Header;

mod entries;
mod header;

/// Exit statuses of `fzf` when nothing matched and when the operator left it.
const LEFT: [Option<i32>; 2] = [Some(1), Some(130)];

/// The first executable `name` in the absolute elements of `PATH`: an empty or relative element
/// would resolve against the working directory.
pub fn find_program(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path_var)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable_file(candidate))
}

/// The line of `entry` in the picker (FR-276). A name never has two spaces in a row, so it is
/// clear where the description starts.
pub fn item(entry: &EntryName, config: &Config) -> String {
    match config.description(entry) {
        Some(description) => format!("{entry}  {description}"),
        None => entry.to_string(),
    }
}

/// The form in which the picker shows a text that nyckel does not control (FR-278).
pub fn shown(text: &str) -> String {
    text_one_line(text).replace('\t', " ")
}

/// How a picker ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    /// The position of the chosen item.
    Item(usize),
    /// The operator left it, or confirmed with no match.
    Left,
    /// It was no longer wanted, so nyckel ended it.
    Ended,
}

/// Runs `fzf`, a `command`, and lets the operator choose one of `items`. Returns the position of
/// the item; `None` when the picker was left without a choice. The lines of `header` stay above
/// the items.
pub fn choose(fzf: Command, header: &[String], items: &[String]) -> Result<Option<usize>, Failure> {
    let choice = choose_while(fzf, header, items, &|| true)?;
    Ok(match choice {
        Choice::Item(position) => Some(position),
        Choice::Left | Choice::Ended => None,
    })
}

/// `choose`, ending `fzf` as soon as the picker is no longer `is_wanted`.
///
/// Each item starts with its position, which `fzf` hides and returns: the position selects,
/// never the text shown (FR-281).
pub fn choose_while(
    mut fzf: Command,
    header: &[String],
    items: &[String],
    is_wanted: &dyn Fn() -> bool,
) -> Result<Choice, Failure> {
    fzf.arg(format!("--header-lines={}", header.len()));
    let failed = |reason: &str| Failure::general(format!("fzf failed: {reason}"));
    let io_failed = |e: io::Error| failed(&e.to_string());
    let (mut child, _watch) = spawn_watched_on_terminal(&mut fzf).map_err(io_failed)?;
    if let Some(mut stdin) = child.stdin.take() {
        // An `fzf` that has ended already does not read this; its status tells why.
        let _ = stdin.write_all(input(header, items).as_bytes());
    }
    let Some(status) = wait_while(&mut child, is_wanted).map_err(io_failed)? else {
        return Ok(Choice::Ended);
    };
    if status.signal().is_some() {
        process_guard::restore_terminal();
    }
    if LEFT.contains(&status.code()) {
        return Ok(Choice::Left);
    }
    if !status.success() {
        return Err(failed(&status.to_string()));
    }
    // One line, which the pipe has kept.
    let mut output = Vec::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_end(&mut output).map_err(io_failed)?;
    }
    chosen_position(&output)
        .filter(|position| *position < items.len())
        .map(Choice::Item)
        .ok_or_else(|| failed("unexpected output"))
}

/// The exit status of the watched `child`; `None` when it had to be ended.
fn wait_while(child: &mut Child, is_wanted: &dyn Fn() -> bool) -> io::Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if !is_wanted() {
            process_guard::end_watched_child();
            return Ok(None);
        }
        sleep(POLL_STEP);
    }
}

/// Without the `FZF_*` variables of the user: they can run commands or change the output
/// (FR-280). No argument holds a text of an entry or of the pane (FR-279).
pub fn command(fzf: &Path) -> Command {
    let mut command = Command::new(fzf);
    command
        .args(["--delimiter=\t", "--with-nth=2.."])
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
