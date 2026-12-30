//! `nyckel fill`: the operator picks an entry in `fzf`, and its secret is typed into one tmux
//! pane (FR-270 to FR-272). The pane is named by its ID, never by "the active one".

use std::io;
use std::path::PathBuf;
use std::time::Instant;

use crate::backend::onepassword::{self, ReadError, ReadSpec};
use crate::backend::{Backend, BackendError, EntryName, Source};
use crate::config::{self, Config};
use crate::display::text_one_line;
use crate::error::{Failure, code};
use crate::mgmt;
use crate::process_guard::{self, LINE_CAPACITY, ProtectedLine, SignalGuard};
use crate::selfpath::is_executable_file;
use echo::EchoState;
use entries::Offer;
use tmux::{PaneState, Tmux};

mod delivery;
mod echo;
mod entries;
mod picker;
mod tmux;

pub use tmux::PaneId;

/// The validated arguments of `fill` (BR-57).
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub pane: PaneId,
    /// Type a CR after the secret (FR-272).
    pub enter: bool,
}

/// The order of BR-62: nothing reaches the store before the pane is checked and the process is
/// protected (FR-287), and no secret is read before the choice and the confirmation.
pub fn run(request: &Request, backend: &dyn Backend) -> Result<(), Failure> {
    let tmux = Tmux::from_environment()?;
    let fzf = find_program("fzf")?;
    tmux.check_version()?;
    let config = config::load(config::location_from_env().as_deref())?;
    let pane = &request.pane;
    let first = tmux.check_pane(pane)?;
    let install = || SignalGuard::install(process_guard::SIGINT_STATUS);
    let list = || entries::offer(backend.list(), &config);
    let (_guard, offer) = protect_then(process_guard::limit_core_dump, install, list)?;
    let header = header(pane, &first, &tmux.last_line(pane)?, &offer);
    let items: Vec<String> = offer.entries.iter().map(|e| item(e, &config)).collect();
    let Some(position) = picker::choose(&fzf, &header, &items)? else {
        return Ok(());
    };
    let entry = &offer.entries[position];
    // Read again: the picker can have been open for long.
    let echo = EchoState::of(&first);
    let confirmed = echo.needs_confirmation();
    if confirmed && !echo::confirm(&question(&echo, pane, &first.command, entry))? {
        return Ok(());
    }
    let typed = read_typed_bytes(entry, backend, request.enter)?;
    let start_by = Instant::now() + delivery::START_LIMIT;
    let now = tmux
        .until(start_by)
        .check_pane_again(pane, &first)
        .map_err(|failure| match failure.code {
            code::FAILURE => delivery::nothing_typed(failure.message),
            _ => failure,
        })?;
    if !confirmed && EchoState::of(&now).needs_confirmation() {
        return Err(pane.refused("the pane now shows what is typed"));
    }
    delivery::type_into(&tmux, pane, typed.as_bytes(), start_by)
}

/// Hardening, then the signal handlers, then `list`, the first store access (FR-287). The handlers
/// stay as long as the returned guard. Injected so tests can fail a step.
fn protect_then<T>(
    harden: impl FnOnce() -> io::Result<()>,
    install: impl FnOnce() -> io::Result<SignalGuard>,
    list: impl FnOnce() -> Result<T, Failure>,
) -> Result<(SignalGuard, T), Failure> {
    let guard = mgmt::protect(harden, install)?;
    Ok((guard, list()?))
}

/// The question of FR-283. `command` comes from the pane, so it is made safe to show.
fn question(echo: &EchoState, pane: &PaneId, command: &str, entry: &EntryName) -> String {
    let command = shown(command);
    format!("Input in pane {pane} ({command}): {echo}\nType the secret of {entry} there? [y/N] ")
}

/// What the picker says about the pane and, when the store cannot be listed, about the list
/// (FR-277, FR-291).
fn header(pane: &PaneId, state: &PaneState, last_line: &str, offer: &Offer) -> Vec<String> {
    let mut lines = vec![
        format!("pane {pane}, running {}", state.command),
        format!("last line: {last_line}"),
        format!("input in the pane: {}", EchoState::of(state)),
    ];
    if let Some(error) = &offer.list_failure {
        lines.push(format!("the native entries cannot be listed: {error}"));
    }
    lines
}

/// The line of `entry` in the picker (FR-276). A name never has two spaces in a row, so it is
/// clear where the description starts.
fn item(entry: &EntryName, config: &Config) -> String {
    match config.description(entry) {
        Some(description) => format!("{entry}  {description}"),
        None => entry.to_string(),
    }
}

/// The form in which `fill` shows a text that it does not control (FR-278).
fn shown(text: &str) -> String {
    text_one_line(text).replace('\t', " ")
}

/// The first executable `name` in the absolute elements of `PATH`: an empty or relative element
/// would resolve against the working directory.
fn find_program(name: &str) -> Result<PathBuf, Failure> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path_var)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable_file(candidate))
        .ok_or_else(|| Failure::general(format!("fill needs {name}: not found in PATH")))
}

/// Reads the secret of `entry` from the backend that serves it (FR-285, BR-44).
fn read_typed_bytes(
    entry: &EntryName,
    backend: &dyn Backend,
    enter: bool,
) -> Result<ProtectedLine, Failure> {
    match entry.source() {
        Source::Native => {
            let secret = backend.read(entry).map_err(|e| read_failure(entry, &e))?;
            typed_bytes(secret.as_bytes(), enter)
        }
        Source::OnePassword => {
            let mut line = protected_line()?;
            read_reference(entry, &mut line)
                .map_err(|e| Failure::new(code::BACKEND_UNAVAILABLE, e.to_string()))?;
            typed_bytes(line.as_bytes(), enter)
        }
    }
}

/// The entry was in the list, so that it is missing now needs its name (E-101).
fn read_failure(entry: &EntryName, error: &BackendError) -> Failure {
    let mut failure = Failure::from(error);
    if *error == BackendError::NotFound {
        failure.message = format!("entry '{entry}' not found");
    }
    failure
}

/// The `op` read of BR-46 into `line`.
fn read_reference(entry: &EntryName, line: &mut ProtectedLine) -> Result<(), ReadError> {
    let path_var = std::env::var_os("PATH");
    let op = onepassword::find_op(path_var.as_deref()).ok_or(ReadError::NotFound)?;
    let spec = ReadSpec {
        op: &op,
        reference: entry.as_str(),
        timeout: onepassword::read_timeout(),
    };
    let len = onepassword::read_into(line.spare(), &spec, &|_| {})?;
    line.advance(len);
    Ok(())
}

fn protected_line() -> Result<ProtectedLine, Failure> {
    ProtectedLine::new().map_err(|e| Failure::general(e.to_string()))
}

/// The secret, and the CR if asked for, in a buffer that the signal handler zeroes (FR-288).
/// Refuses what BR-64 excludes: a control character would act on the program in the pane.
fn typed_bytes(bytes: &[u8], enter: bool) -> Result<ProtectedLine, Failure> {
    // One byte of the buffer is for the CR.
    let fits = (1..LINE_CAPACITY).contains(&bytes.len());
    if !fits || bytes.iter().any(u8::is_ascii_control) {
        return Err(Failure::new(
            code::SECRET_NOT_TYPEABLE,
            "the secret is empty, too long or has a control character",
        ));
    }
    let mut line = protected_line()?;
    line.spare()[..bytes.len()].copy_from_slice(bytes);
    line.advance(bytes.len());
    if enter {
        line.spare()[0] = b'\r';
        line.advance(1);
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// Runs `protect_then` with steps that note themselves and fail on request; returns the
    /// failure and the steps that ran.
    fn steps_with(harden_fails: bool, install_fails: bool) -> (Option<Failure>, Vec<&'static str>) {
        let steps = RefCell::new(Vec::new());
        let step = |name, fails: bool| {
            steps.borrow_mut().push(name);
            let done = (!fails).then_some(());
            done.ok_or_else(|| io::Error::other("refused"))
        };
        let result = protect_then(
            || step("harden", harden_fails),
            || {
                step("install", install_fails)?;
                SignalGuard::install(process_guard::SIGINT_STATUS)
            },
            || step("list", false).map_err(|e| Failure::general(e.to_string())),
        );
        (result.err(), steps.into_inner())
    }

    // SC-315: E-106
    #[test]
    fn failed_hardening_or_handler_setup_ends_fill_before_any_store_access() {
        let (failure, steps) = steps_with(false, false);
        assert_eq!(failure, None);
        assert_eq!(steps, ["harden", "install", "list"]);

        let (failure, steps) = steps_with(true, false);
        let expected = Failure::general("cannot disable core dumps: refused");
        assert_eq!(failure, Some(expected));
        assert_eq!(steps, ["harden"]);

        let (failure, steps) = steps_with(false, true);
        let expected = Failure::general("cannot install the signal handlers: refused");
        assert_eq!(failure, Some(expected));
        assert_eq!(steps, ["harden", "install"]);
    }

    #[test]
    fn only_a_secret_of_1_to_1023_bytes_without_control_characters_is_typed() {
        let longest = [b'x'; 1023];
        let accepted: [&[u8]; 3] = [b"a", &longest, b" ~\x80\xff"];
        for bytes in accepted {
            let line = typed_bytes(bytes, true).ok().unwrap();
            assert_eq!(line.as_bytes(), [bytes, b"\r"].concat());
        }
        let refused: [&[u8]; 6] = [b"", &[b'x'; 1024], b"a\0", b"a\x1f", b"a\n", b"a\x7f"];
        for bytes in refused {
            let failure = typed_bytes(bytes, true).err();
            assert_eq!(failure.map(|f| f.code), Some(8), "{bytes:?}");
        }
    }
}
