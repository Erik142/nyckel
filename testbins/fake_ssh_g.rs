//! The `-G` half of fake-ssh (included by `fake_ssh.rs` with `#[path]`; the knobs are
//! documented in the header of that file). `-G` never runs askpass and never starts a child.

use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::thread;
use std::time::Duration;

use super::support;

/// Options of ssh whose value is the next argument.
const VALUE_OPTIONS: &str = "BbcDEeFIiJLlmOoPpQRSWw";
/// `$USER` is not part of the sandbox environment; tests that look at the default user set it.
const FALLBACK_USER: &str = "fakeuser";
/// Exit status of ssh when it cannot do what it was asked.
const SSH_FAILURE: i32 = 255;
/// 32768 lines of 64 bytes.
const PADDING_LINES: usize = 2 * 1024 * 1024 / 64;

/// What `ssh -G` reports for one destination.
struct Resolution {
    destination: String,
    user: String,
    hostname: String,
}

/// The destination argument: the first argument that is not an option or an option's value.
/// Also returns the value of `-l`.
fn destination_and_login(args: &[OsString]) -> (String, Option<String>) {
    let mut login = None;
    let mut iter = args.iter().map(|a| a.to_string_lossy().into_owned());
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-l" => login = iter.next(),
            option
                if option.len() == 2
                    && option.starts_with('-')
                    && VALUE_OPTIONS.contains(&option[1..]) =>
            {
                drop(iter.next());
            }
            flag if flag.starts_with('-') => {}
            _ => return (arg, login),
        }
    }
    (String::new(), login)
}

/// Rows `<destination> TAB <user> TAB <hostname>`, LF separated.
fn table_row(table: &str, destination: &str) -> Option<(String, String)> {
    table.lines().find_map(|row| {
        let mut cells = row.split('\t');
        (cells.next() == Some(destination)).then(|| {
            let user = cells.next().unwrap_or_default().to_owned();
            (user, cells.next().unwrap_or_default().to_owned())
        })
    })
}

fn resolve(args: &[OsString], table: Option<&str>) -> Resolution {
    let (destination, login) = destination_and_login(args);
    if let Some((user, hostname)) = table.and_then(|t| table_row(t, &destination)) {
        return Resolution {
            destination,
            user,
            hostname,
        };
    }
    let (at_user, host) = match destination.rsplit_once('@') {
        Some((name, host)) => (Some(name.to_owned()), host),
        None => (None, destination.as_str()),
    };
    let user = login
        .or(at_user)
        .or_else(|| env::var("USER").ok())
        .unwrap_or_else(|| FALLBACK_USER.into());
    let hostname = host.to_ascii_lowercase();
    Resolution {
        destination,
        user,
        hostname,
    }
}

fn text_knob(name: &str) -> Option<String> {
    env::var(name).ok()
}

/// What ssh prints for `-G` with `-V` or `-Q` (they take precedence, C-21): the query result for
/// `-Q`, nothing on stdout for `-V`; no `user` and no `hostname` line either way.
fn query_output(args: &[OsString]) -> Option<&'static str> {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    if has("-Q") {
        Some(support::QUERY_ANSWER)
    } else if has("-V") {
        Some("")
    } else {
        None
    }
}

/// The text of the lines `ssh -G` prints, with the knobs applied.
fn output_lines(resolved: &Resolution) -> String {
    let leave_out = text_knob("FAKE_SSH_G_OMIT");
    let empty = text_knob("FAKE_SSH_G_EMPTY");
    let line = |key: &str, value: &str| -> Option<String> {
        if leave_out
            .as_deref()
            .is_some_and(|k| k == key || k == "both")
        {
            return None;
        }
        let shown = if empty.as_deref() == Some(key) {
            ""
        } else {
            value
        };
        Some(format!("{key} {shown}\n"))
    };
    let hostname = if support::env_flag("FAKE_SSH_G_HOSTNAME_CR") {
        format!("{}\rx", resolved.hostname)
    } else {
        resolved.hostname.clone()
    };
    let mut text = format!("host {}\n", resolved.destination);
    text.extend(line("user", &resolved.user));
    text.extend(line("hostname", &hostname));
    text.push_str("port 22\n");
    if support::env_flag("FAKE_SSH_G_MARKER") {
        text.push_str("MARKER-G\n");
    }
    if let Some(second) = text_knob("FAKE_SSH_G_SECOND_USER") {
        text.push_str(&format!("user {second}\n"));
    }
    text
}

fn record(dir: &Path, suffix: &str, args: &[OsString]) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("cannot record: {e}");
    let write = |name: &str, content: Vec<u8>| {
        support::write_record(dir, &format!("{name}{suffix}"), content)
    };
    write(
        "argv_G",
        support::join_nul(args.iter().map(|a| a.as_bytes())),
    )
    .map_err(failed)?;
    let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    write("exe_G", exe.as_os_str().as_bytes().to_vec()).map_err(failed)?;
    let cwd = env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    write("cwd_G", cwd.as_os_str().as_bytes().to_vec()).map_err(failed)?;
    write("fds_G", support::fd_kinds().into_bytes()).map_err(failed)
}

/// Runs one `-G` invocation (`args` starts with `-G`).
pub fn run(dir: &Path, args: &[OsString]) -> Result<(), String> {
    super::log_invocation(dir, "G")?;
    let index = super::count_invocations(dir, "G")?;
    record(dir, &support::record_suffix(index), args)?;
    if index >= 2 && support::env_flag("FAKE_SSH_G_FAIL_FROM_SECOND") {
        std::process::exit(SSH_FAILURE);
    }
    let second_table = text_knob("FAKE_SSH_G_TABLE2").filter(|_| index >= 2);
    let table = second_table.or_else(|| text_knob("FAKE_SSH_G_TABLE"));
    let resolved = resolve(&args[1..], table.as_deref());
    if let Some(text) = text_knob("FAKE_SSH_G_STDERR") {
        eprint!("{text}");
    }
    if let Some(ms) = text_knob("FAKE_SSH_G_SLEEP_MS").and_then(|v| v.parse().ok()) {
        thread::sleep(Duration::from_millis(ms));
    }
    if support::env_flag("FAKE_SSH_G_KILL") {
        // SAFETY: kill on our own PID with SIGKILL touches no memory.
        unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
    }
    write_stdout(&resolved, query_output(&args[1..]));
    if let Some(code) = text_knob("FAKE_SSH_G_EXIT").and_then(|v| v.parse().ok()) {
        std::process::exit(code);
    }
    Ok(())
}

/// Write errors (a reader that went away) are the reader's decision, not a fixture error.
fn write_stdout(resolved: &Resolution, query: Option<&str>) {
    let mut out = std::io::stdout().lock();
    let text = query.map_or_else(|| output_lines(resolved), str::to_owned);
    drop(out.write_all(text.as_bytes()));
    if support::env_flag("FAKE_SSH_G_BIG") {
        drop(write_padding(&mut out));
    }
    drop(out.flush());
}

fn write_padding(out: &mut impl Write) -> std::io::Result<()> {
    let line = format!("padding {}\n", "x".repeat(55));
    (0..PADDING_LINES).try_for_each(|_| out.write_all(line.as_bytes()))
}
