//! Test double for OpenSSH `ssh`. Compiled, not a script, because BR-04 reads the executable
//! path. Tests copy it to a temporary directory as `ssh` (or `ssh2`, `notssh`).
//!
//! `fake-ssh -V` (exactly one argument) prints `FAKE_SSH_VERSION` to stderr. `fake-ssh -Q <arg>`
//! (first argument `-Q`) prints `aes128-ctr` to stdout and starts nothing. `fake-ssh -G <args>`
//! (first argument `-G`) prints the resolution of the destination in `<args>` (see below) and
//! starts nothing. When `FAKE_SSH_RECORD_DIR` is set, every invocation appends one line to
//! `invocations`: `V`, `Q`, `G` or `connect`. A `V` or `Q` invocation also records `argv_V` /
//! `argv_Q`, `env_V` / `env_Q` and `pid_V` / `pid_Q` (from the second one of that kind on with
//! the suffix `.<n>`), so the last `-V` is the one that replaced ssh-pass after the version
//! check; the names `argv`, `env` and `pid` mean "a connecting run" and stay absent. Otherwise it records its invocation and then, in this
//! order: starts the child (if configured), runs askpass once per prompt. Configuration is
//! through the environment (the `-G` knobs first, then the rest).
//!
//! `-G` knobs (`fake-ssh -G <args>`; code in `fake_ssh_g.rs`). Without a knob, `-G` writes
//! `host <destination>`, `user <user>`, `hostname <hostname>`, `port 22` and exits 0. The
//! destination is the first argument that is no option and no value of `-B -b -c -D -E -e -F
//! -I -i -J -L -l -m -O -o -P -p -Q -R -S -W -w`; user: the `-l` value, else the part before
//! the last `@`, else `$USER` (`fakeuser` when it is unset); hostname: the part after the last
//! `@`, ASCII-lowercased. Every `-G` invocation (and every other one) records `fds_G` / `fds`:
//! lines `<fd> <kind>` for 0, 1, 2, kind = `null` (the null device), `tty`, `pipe`, `file`,
//! `socket`, `other` or `closed`. `-G` records `argv_G`, `exe_G`, `cwd_G`, `fds_G`; from the
//! second `-G` invocation on the names carry the suffix `.<n>`. The number of `-G` invocations is
//! the number of `G` lines in `invocations`. Knobs:
//!
//! - `FAKE_SSH_G_TABLE`: rows `<destination> TAB <user> TAB <hostname>`, LF separated; a
//!   destination in the table gets that user and hostname. `FAKE_SSH_G_TABLE2` replaces it
//!   from the second invocation on.
//! - `FAKE_SSH_G_FAIL_FROM_SECOND=1`: from the second invocation on, exit 255 without output.
//! - `FAKE_SSH_G_EXIT=<n>`: exit status (after the output). `FAKE_SSH_G_STDERR=<text>`: written
//!   to stderr as it is (add the LF yourself), before anything else.
//! - `FAKE_SSH_G_SLEEP_MS=<ms>`: sleep before the output.
//! - `-G` with `-V` or `-Q` anywhere in the arguments (C-21): exit 0, no `user` and no
//!   `hostname` line; stdout is empty for `-V` and `aes128-ctr` for `-Q`.
//! - `FAKE_SSH_G_OMIT=user|hostname|both`: leave that line out (`both`: the `user` and the
//!   `hostname` line, V2-A14). `FAKE_SSH_G_EMPTY=user|hostname`:
//!   print `<key> ` with an empty value.
//! - `FAKE_SSH_G_BIG=1`: after the lines, 2 MiB of `padding xxx...` lines on stdout.
//! - `FAKE_SSH_G_KILL=1`: SIGKILL itself before any output.
//! - `FAKE_SSH_G_MARKER=1`: extra line `MARKER-G`. `FAKE_SSH_G_SECOND_USER=<name>`: a second
//!   `user <name>` line after `port 22`. `FAKE_SSH_G_HOSTNAME_CR=1`: the hostname value is
//!   followed by `CR x`.
//! - `-G` never runs askpass and never starts a child.
//!
//! Other knobs (`fds`, like `fds_G`, is recorded for a connection too):
//!
//! - `FAKE_SSH_VERSION`: text for `-V` (default: an OpenSSH 10.6p1 string).
//! - `FAKE_SSH_RECORD_DIR` (required): receives `argv`, `env` (NUL-terminated lists), `pid`,
//!   `start`, `exe`, `sid`, `ancestors`, and per askpass run `askpass_stdout`, `askpass_status`,
//!   `answer` (suffix `.<n>` from the second run on). `sigterm_arrival` gets one line per
//!   SIGTERM: nanoseconds since the Unix epoch.
//! - `FAKE_SSH_PROMPT`: one prompt. `FAKE_SSH_PROMPTS`: prompts separated by LF, each
//!   optionally followed by TAB and the value of `SSH_ASKPASS_PROMPT` for that run (the
//!   variable is removed otherwise).
//! - `FAKE_SSH_SIGTERM=ignore|catch`: ignore SIGTERM, or record its arrival and carry on.
//! - `FAKE_SSH_SIGTERM_PROBE_PID_FILE=<path>` (with `catch`): at each SIGTERM also appends
//!   `alive` or `gone` to `sigterm_probe`: whether the PID in that file still exists then.
//! - `FAKE_SSH_CHILD=<program>`: run a child first and wait for it; with
//!   `FAKE_SSH_CHILD_VIA_SH=1` as `/bin/sh -c "<program>; true"`. The child's environment is
//!   ours without `FAKE_SSH_CHILD*`, and every `FAKE_SSH_CHILD_<X>` replaces `FAKE_SSH_<X>`.
//! - `FAKE_SSH_ORPHAN=1`: exit right after starting the first askpass, without waiting.
//! - `FAKE_SSH_CLOSE_PIPE_BEFORE_READ=1`: close the askpass pipe before reading it.
//! - `FAKE_SSH_CONCURRENT=1`: start two askpass processes for each prompt at once. Each run is
//!   recorded when it completes (numbered in completion order), not after both have; its
//!   `askpass_stdout` is recorded as soon as the pipe is read, before the wait for the exit.
//! - `FAKE_SSH_SELF_BIND=1`: set `SSH_PASS_WRAPPER_PID` and `SSH_PASS_WRAPPER_START` to our own
//!   PID and start time.
//! - `FAKE_SSH_NEW_SESSION=1`: `setsid()`; fails when this process leads a process group, so
//!   start it below a shell then.
//! - `FAKE_SSH_EXIT=<n>`: exit with status `n` after the last askpass run (default 0), like ssh
//!   does after a failed connection (255).
//! - Linux only: `FAKE_SSH_NON_DUMPABLE=1`, `FAKE_SSH_DELETE_OWN_EXE=1` (after recording).
//!
//! The C-07 reader: at most 1023 bytes until end of file, close the pipe, wait for exit, cut at
//! the first CR or LF, empty answer when askpass fails or is killed. Reading stops after the
//! 1023rd byte without waiting for end of file, so a longer output hits a closed pipe: an askpass
//! that is still writing then dies of SIGPIPE (or sees EPIPE), non-deterministically for a single
//! write that is only a little longer, and the answer is empty.

#[path = "fake_ssh_g.rs"]
mod resolution;
#[path = "support.rs"]
mod support;

use std::env;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use support::env_flag;

const DEFAULT_VERSION: &str = "OpenSSH_10.6p1, OpenSSL 4.1.0 23 Oct 2026";
const CHILD_PREFIX: &str = "FAKE_SSH_CHILD_";
/// Arguments of the child (like ssh's own `ProxyCommand` helper); never `-V`.
const CHILD_ARGS: &str = "-W child-host:22";

mod sigterm {
    use std::ffi::c_int;
    use std::io;
    use std::os::fd::IntoRawFd;
    use std::path::Path;
    use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};

    static ARRIVAL_FD: AtomicI32 = AtomicI32::new(-1);
    /// Where the probe result goes, and the NUL-terminated path of the PID file; -1 / null: off.
    static PROBE_FD: AtomicI32 = AtomicI32::new(-1);
    static PROBE_PATH: AtomicPtr<libc::c_char> = AtomicPtr::new(std::ptr::null_mut());

    /// Async-signal-safe: open, read, close, kill and write only.
    fn probe() {
        let path = PROBE_PATH.load(Ordering::SeqCst);
        if path.is_null() {
            return;
        }
        let mut digits = [0u8; 16];
        // SAFETY: `path` is a leaked NUL-terminated string; `digits` is valid for its length.
        let count = unsafe {
            let fd = libc::open(path, libc::O_RDONLY);
            let count = libc::read(fd, digits.as_mut_ptr().cast(), digits.len());
            libc::close(fd);
            count
        };
        let pid = digits[..count.max(0) as usize]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .fold(0i32, |acc, b| acc * 10 + i32::from(b - b'0'));
        // SAFETY: signal 0 only checks that the PID exists.
        let alive = pid > 0 && unsafe { libc::kill(pid, 0) } == 0;
        let text: &[u8] = if alive { b"alive\n" } else { b"gone\n" };
        // SAFETY: the descriptor stays open; `text` is valid for its length.
        unsafe {
            libc::write(
                PROBE_FD.load(Ordering::SeqCst),
                text.as_ptr().cast(),
                text.len(),
            )
        };
    }

    /// Async-signal-safe: clock_gettime and write only, no allocation.
    extern "C" fn record_arrival(_signal: c_int) {
        probe();
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `now` is a valid timespec for the duration of the call.
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut now) };
        let mut nanos = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
        let mut buf = [0u8; 21];
        let mut at = buf.len();
        at -= 1;
        buf[at] = b'\n';
        while nanos > 0 {
            at -= 1;
            buf[at] = b'0' + (nanos % 10) as u8;
            nanos /= 10;
        }
        // SAFETY: the descriptor stays open for the life of the process; `buf[at..]` is valid.
        unsafe {
            libc::write(
                ARRIVAL_FD.load(Ordering::SeqCst),
                buf[at..].as_ptr().cast(),
                buf.len() - at,
            )
        };
    }

    pub fn ignore() {
        // SAFETY: SIG_IGN is a valid disposition for SIGTERM.
        unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
    }

    /// Turns the probe on: `pid_file` is read by the handler, the result goes to `probe_file`.
    pub fn probe_pid_file(pid_file: &Path, probe_file: &Path) -> io::Result<()> {
        let file = std::fs::File::create(probe_file)?;
        PROBE_FD.store(file.into_raw_fd(), Ordering::SeqCst);
        let path = std::ffi::CString::new(pid_file.as_os_str().as_encoded_bytes())
            .map_err(io::Error::other)?;
        PROBE_PATH.store(path.into_raw(), Ordering::SeqCst);
        Ok(())
    }

    pub fn catch_and_record(record_file: &Path) -> io::Result<()> {
        let file = std::fs::File::create(record_file)?;
        ARRIVAL_FD.store(file.into_raw_fd(), Ordering::SeqCst);
        // SAFETY: the handler only calls async-signal-safe functions.
        unsafe { libc::signal(libc::SIGTERM, record_arrival as libc::sighandler_t) };
        Ok(())
    }
}

/// One askpass run to perform: the prompt and the value of `SSH_ASKPASS_PROMPT`.
struct Prompt {
    text: String,
    prompt_var: Option<String>,
}

fn parse_prompts() -> Vec<Prompt> {
    let line = |raw: &str| match raw.split_once('\t') {
        Some((text, var)) => Prompt {
            text: text.into(),
            prompt_var: Some(var.into()),
        },
        None => Prompt {
            text: raw.into(),
            prompt_var: None,
        },
    };
    if let Ok(list) = env::var("FAKE_SSH_PROMPTS") {
        return list
            .split('\n')
            .filter(|l| !l.is_empty())
            .map(line)
            .collect();
    }
    env::var("FAKE_SSH_PROMPT")
        .map(|text| {
            vec![Prompt {
                text,
                prompt_var: None,
            }]
        })
        .unwrap_or_default()
}

fn shell_quote(value: &OsStr) -> String {
    format!(
        "'{}'",
        String::from_utf8_lossy(value.as_bytes()).replace('\'', r"'\''")
    )
}

/// Runs `FAKE_SSH_CHILD` and waits for it. The child is one more fake-ssh, configured through
/// the `FAKE_SSH_CHILD_<X>` variables.
fn run_child(program: &OsStr) -> Result<(), String> {
    let mut command = if env_flag("FAKE_SSH_CHILD_VIA_SH") {
        let mut sh = Command::new("/bin/sh");
        sh.arg("-c")
            .arg(format!("{} {CHILD_ARGS}; true", shell_quote(program)));
        sh
    } else {
        let mut direct = Command::new(program);
        direct.args(CHILD_ARGS.split(' '));
        direct
    };
    for (key, value) in env::vars_os() {
        let key = key.to_string_lossy().into_owned();
        if let Some(rest) = key.strip_prefix(CHILD_PREFIX) {
            command.env(format!("FAKE_SSH_{rest}"), value);
        }
        if key == "FAKE_SSH_CHILD" || key.starts_with(CHILD_PREFIX) {
            command.env_remove(&key);
        }
    }
    command
        .status()
        .map_err(|e| format!("cannot run child: {e}"))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_options() -> Result<(), String> {
    if env_flag("FAKE_SSH_NON_DUMPABLE") {
        // SAFETY: PR_SET_DUMPABLE with value 0 takes no pointers.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(format!("prctl: {}", std::io::Error::last_os_error()));
        }
    }
    if env_flag("FAKE_SSH_DELETE_OWN_EXE") {
        let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        std::fs::remove_file(exe).map_err(|e| format!("cannot delete own executable: {e}"))?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn linux_options() -> Result<(), String> {
    for name in ["FAKE_SSH_NON_DUMPABLE", "FAKE_SSH_DELETE_OWN_EXE"] {
        if env_flag(name) {
            return Err(format!("{name} is only supported on Linux"));
        }
    }
    Ok(())
}

fn self_bind() -> Result<(), String> {
    let pid = std::process::id();
    let start = support::start_time(pid).map_err(|e| format!("cannot read own start time: {e}"))?;
    // SAFETY: called on the main thread before any other thread exists.
    unsafe {
        env::set_var("SSH_PASS_WRAPPER_PID", pid.to_string());
        env::set_var("SSH_PASS_WRAPPER_START", start);
    }
    Ok(())
}

fn new_session() -> Result<(), String> {
    // SAFETY: setsid takes no arguments and touches no memory.
    if unsafe { libc::setsid() } < 0 {
        return Err(format!("setsid: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn apply_process_options(dir: &Path) -> Result<(), String> {
    if env_flag("FAKE_SSH_SELF_BIND") {
        self_bind()?;
    }
    // Before recording, so `sid` shows the new session.
    if env_flag("FAKE_SSH_NEW_SESSION") {
        new_session()?;
    }
    support::record_argv_and_env(dir).map_err(|e| format!("cannot record invocation: {e}"))?;
    support::record_process(dir).map_err(|e| format!("cannot record process: {e}"))?;
    support::write_record(dir, "fds", support::fd_kinds())
        .map_err(|e| format!("cannot record descriptors: {e}"))?;
    match env::var("FAKE_SSH_SIGTERM").as_deref() {
        Ok("ignore") => sigterm::ignore(),
        Ok("catch") => sigterm::catch_and_record(&dir.join("sigterm_arrival"))
            .map_err(|e| format!("cannot record SIGTERM: {e}"))?,
        _ => {}
    }
    if let Some(pid_file) = env::var_os("FAKE_SSH_SIGTERM_PROBE_PID_FILE") {
        sigterm::probe_pid_file(Path::new(&pid_file), &dir.join("sigterm_probe"))
            .map_err(|e| format!("cannot set up the SIGTERM probe: {e}"))?;
    }
    linux_options()
}

/// Starts askpass for `prompt`, `copies` times at once.
fn start_prompt(askpass: &OsString, prompt: &Prompt, copies: usize) -> Result<Vec<Child>, String> {
    let children = (0..copies)
        .map(|_| support::spawn_askpass(askpass, &prompt.text, prompt.prompt_var.as_deref()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("askpass failed to start: {e}"))?;
    if env_flag("FAKE_SSH_ORPHAN") {
        std::process::exit(0);
    }
    Ok(children)
}

/// Collects one askpass run and records it. The bytes askpass wrote are on record before the
/// wait for its exit, and a finished run stays on record when fake-ssh is killed while another
/// run is still going. Runs are numbered in the order their output was read.
fn finish_and_record(mut child: Child, dir: &Path, next_index: &AtomicUsize) -> Result<(), String> {
    let failed = |what: &str, e: std::io::Error| format!("{what}: {e}");
    if env_flag("FAKE_SSH_CLOSE_PIPE_BEFORE_READ") {
        let run =
            support::finish_askpass_pipe_closed(child).map_err(|e| failed("askpass failed", e))?;
        let index = next_index.fetch_add(1, Ordering::SeqCst);
        return run
            .record(dir, index)
            .map_err(|e| failed("cannot record askpass result", e));
    }
    let raw_stdout =
        support::read_askpass_stdout(&mut child).map_err(|e| failed("askpass failed", e))?;
    let index = next_index.fetch_add(1, Ordering::SeqCst);
    let name = format!("askpass_stdout{}", support::record_suffix(index));
    support::write_record(dir, &name, &raw_stdout)
        .map_err(|e| failed("cannot record askpass output", e))?;
    let status = child.wait().map_err(|e| failed("askpass failed", e))?;
    support::AskpassRun { raw_stdout, status }
        .record(dir, index)
        .map_err(|e| failed("cannot record askpass result", e))
}

fn run_prompts(dir: &Path, prompts: &[Prompt]) -> Result<(), String> {
    if prompts.is_empty() {
        return Ok(());
    }
    let askpass = env::var_os("SSH_ASKPASS").ok_or("SSH_ASKPASS is not set")?;
    let copies = if env_flag("FAKE_SSH_CONCURRENT") {
        2
    } else {
        1
    };
    let next_index = AtomicUsize::new(1);
    for prompt in prompts {
        let children = start_prompt(&askpass, prompt, copies)?;
        finish_all(children, dir, &next_index)?;
    }
    Ok(())
}

/// Finishes the runs side by side, so a slow one does not hold back the record of another.
fn finish_all(children: Vec<Child>, dir: &Path, next_index: &AtomicUsize) -> Result<(), String> {
    thread::scope(|scope| {
        let handles: Vec<_> = children
            .into_iter()
            .map(|child| scope.spawn(move || finish_and_record(child, dir, next_index)))
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join()).collect();
        results
            .into_iter()
            .try_for_each(|r| r.unwrap_or_else(|_| Err("run thread panicked".into())))
    })
}

/// Appends one line to `invocations` (see the header).
fn log_invocation(dir: &Path, kind: &str) -> Result<(), String> {
    use std::io::Write;
    let failed = |e: std::io::Error| format!("cannot log invocation: {e}");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("invocations"))
        .map_err(failed)?;
    writeln!(file, "{kind}").map_err(failed)
}

/// How many invocations of `kind` (the one being logged included) the invocation log holds.
fn count_invocations(dir: &Path, kind: &str) -> Result<usize, String> {
    let log = std::fs::read_to_string(dir.join("invocations"))
        .map_err(|e| format!("cannot read invocations: {e}"))?;
    Ok(log.lines().filter(|line| *line == kind).count())
}

/// Logs and records a `-V` or `-Q` invocation: `argv_<kind>`, `env_<kind>` and `pid_<kind>`,
/// with the suffix `.<n>` from the second invocation of that kind on. The names `argv` and `pid`
/// stay for connecting runs.
fn record_query(dir: &Path, kind: &str) -> Result<(), String> {
    log_invocation(dir, kind)?;
    let suffix = format!(
        "_{kind}{}",
        support::record_suffix(count_invocations(dir, kind)?)
    );
    let failed = |e: std::io::Error| format!("cannot record invocation: {e}");
    support::record_argv_and_env_as(dir, &suffix).map_err(failed)?;
    support::write_record(dir, &format!("pid{suffix}"), std::process::id().to_string())
        .map_err(failed)
}

fn run() -> Result<(), String> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let record_dir = env::var_os("FAKE_SSH_RECORD_DIR");
    if args.len() == 1 && args[0] == "-V" {
        if let Some(dir) = &record_dir {
            record_query(Path::new(dir), "V")?;
        }
        let version = env::var("FAKE_SSH_VERSION").unwrap_or_else(|_| DEFAULT_VERSION.into());
        eprintln!("{version}");
        return Ok(());
    }
    let dir = record_dir.ok_or("FAKE_SSH_RECORD_DIR is not set")?;
    let dir = Path::new(&dir);
    if args.first().is_some_and(|a| a == "-G") {
        return resolution::run(dir, &args);
    }
    if args.first().is_some_and(|a| a == "-Q") {
        record_query(dir, "Q")?;
        print!("{}", support::QUERY_ANSWER);
        return Ok(());
    }
    log_invocation(dir, "connect")?;
    apply_process_options(dir)?;
    if let Some(child) = env::var_os("FAKE_SSH_CHILD") {
        run_child(&child)?;
    }
    run_prompts(dir, &parse_prompts())?;
    exit_status()
}

/// Ends the process with `FAKE_SSH_EXIT` when it is set.
fn exit_status() -> Result<(), String> {
    let Some(value) = env::var_os("FAKE_SSH_EXIT") else {
        return Ok(());
    };
    let code: i32 = value
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or("FAKE_SSH_EXIT is not a number")?;
    std::process::exit(code)
}

fn main() {
    if let Err(message) = run() {
        eprintln!("fake-ssh: {message}");
        std::process::exit(1);
    }
}
