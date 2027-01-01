//! A private tmux server for the tests of `fill`, and the stand-ins that nyckel finds in the
//! sandbox `PATH`: `tmux`, which logs its arguments, can inject a fault and runs the real one,
//! and `fzf`, which records what it gets and answers as told.
//!
//! No test may reach the tmux server of the user: every call here names the socket in the
//! sandbox with `-S`, and `TMUX` is never inherited because the sandbox clears the environment.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::executable::copy_executable;
use super::op_guard::clear_env;
use super::pty::{Pty, WAIT, poll_until};
use super::{Sandbox, read_record, split_nul, stderr_of, stdout_of};

const FAKE_PANE_EXE: &str = env!("CARGO_BIN_EXE_fake-pane");
/// Turns a skipped test into a failed one (SC-318).
const REQUIRE_VARIABLE: &str = "NYCKEL_REQUIRE_TMUX";
const MIN_VERSION: (u32, u32) = (3, 2);
/// Typed into a pane by the harness after a run, to mark the end of its record.
const END: &str = "END";
/// How long a process may take to go after nyckel has ended it. Less than the `sleep 60` of a
/// stand-in that nyckel failed to end.
const LEFTOVER_LIMIT: Duration = Duration::from_secs(5);

/// The first `name` on the `PATH` of the test process.
pub fn real_program(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// `<major>.<minor>` of `tmux 3.2a` or `tmux next-3.4`.
fn parse_version(text: &str) -> Option<(u32, u32)> {
    let version = text.trim().strip_prefix("tmux ")?;
    let version = version.strip_prefix("next-").unwrap_or(version);
    let (major, minor) = version.split_once('.')?;
    let minor = minor.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// The real tmux, or `None` when the test has to be skipped: tmux is missing or older than 3.2.
/// With `NYCKEL_REQUIRE_TMUX` set the test fails instead.
pub fn require_tmux() -> Option<PathBuf> {
    let found = real_program("tmux").filter(|tmux| {
        let output = super::run(clear_env(&mut Command::new(tmux)).arg("-V"));
        parse_version(&stdout_of(&output)).is_some_and(|version| version >= MIN_VERSION)
    });
    if found.is_none() {
        let reason = "no tmux 3.2 or later in PATH";
        assert!(std::env::var_os(REQUIRE_VARIABLE).is_none(), "{reason}");
        eprintln!("skipped: {reason}");
    }
    found
}

/// Puts the real `fzf` in the place of the stand-in. False: skip the test, or fail it with
/// `NYCKEL_REQUIRE_TMUX` set.
pub fn use_real_fzf(sandbox: &Sandbox) -> bool {
    let Some(fzf) = real_program("fzf") else {
        assert!(std::env::var_os(REQUIRE_VARIABLE).is_none(), "no fzf");
        eprintln!("skipped: no fzf in PATH");
        return false;
    };
    let stand_in = sandbox.bin_dir().join("fzf");
    fs::remove_file(&stand_in).unwrap();
    std::os::unix::fs::symlink(fzf, stand_in).unwrap();
    true
}

/// `text` as one word of a shell command.
fn quoted(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

/// For `TmuxFault::ReplaceReader`: takes one byte and lives on, which keeps the pipe of the pane
/// open, until the sandbox goes.
pub const READS_ONE_BYTE: &str = r#"exec /bin/sh -c 'dd bs=1 count=1 < "$0" 2>/dev/null
    while [ -d "$HOME" ]; do sleep 0.1; done'"#;

/// What the `tmux` stand-in does wrong. A "check" is a call that asks for `#{pane_id}` (BR-60),
/// an "opening" one that starts a pipe into a pane (`if-shell` around `pipe-pane -I`).
pub enum TmuxFault {
    /// The opening is reported as done but not run.
    DropPipe,
    /// The opening is run, but its call never ends.
    HangPipe,
    /// The opening runs this shell text, followed by the quoted FIFO path, in place of
    /// `exec /bin/cat`.
    ReplaceReader(&'static str),
    /// The second check takes 3 s longer.
    DelaySecondCheck,
    /// The second check takes 1 s longer, and the reader starts 1.5 s after the opening.
    SlowCheckAndReader,
    /// The first check never ends.
    HangFirstCheck,
    /// `capture-pane` never ends. It comes after the handler setup.
    HangScreen,
    /// `capture-pane` prints this text in place of the screen of the pane.
    ReplaceScreen(String),
    /// Another pipe is opened on the pane just before the opening.
    RivalPipe,
    /// Another pipe is opened on the pane just before the opening, whose call never ends.
    HangAfterRival,
    /// The pane closes before nyckel asks whether the typing has ended.
    ClosePane,
}

/// `$dir` and `$real` are set before this text. `exec` where a call never ends: a kill of the
/// stand-in must not leave a child behind for longer than `LEFTOVER_LIMIT`. A call that never ends
/// ignores SIGHUP: the kernel sends one when nyckel, which leads the session, ends, and that
/// would hide a call that nyckel left behind.
const TMUX_STAND_IN: &str = r##"
env >> "$dir/env"
printf '%s\n' "$*" >> "$dir/calls"
fault=
if [ -f "$dir/fault" ]; then IFS= read -r fault < "$dir/fault"; fi
check=0
case "$*" in *'#{pane_id} #{pane_dead}'*)
    echo check >> "$dir/checks"
    check=$(($(wc -l < "$dir/checks")));;
esac
kind="$2 $3"
case "$2:$*" in if-shell:*"pipe-pane -I"*) kind=opening;; esac
case "$fault:$check:$kind" in
    drop-pipe:*:opening) exit 0;;
    hang-pipe:*:opening) "$real" "$@"; trap '' HUP; exec sleep 60;;
    hang-first-check:1:*) trap '' HUP; exec sleep 60;;
    hang-screen:*:"capture-pane "*) trap '' HUP; exec sleep 60;;
    replace-screen:*:"capture-pane "*) exec cat "$dir/screen";;
    delay-second-check:2:*) sleep 3;;
    slow-check-and-reader:2:*) sleep 1;;
    replace-reader:*:opening|slow-check-and-reader:*:opening)
        [ $# -eq 8 ] || exit 98
        reader=$(sed 's/[\\"$]/\\&/g' "$dir/reader")
        opening="${8%%exec /bin/cat *}$reader ${8#*exec /bin/cat }"
        exec "$real" "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$opening";;
    hang-after-rival:*:opening)
        "$real" pipe-pane -t "$5" 'cat >/dev/null'; "$real" "$@"; trap '' HUP; exec sleep 60;;
    rival-pipe:*:opening) "$real" pipe-pane -t "$5" 'cat >/dev/null';;
    close-pane:*:"display-message -p")
        case "$*" in *'#{pane_id} #{pane_pipe}') "$real" kill-pane -t "$5";; esac;;
esac
exec "$real" "$@"
"##;

/// What the `fzf` stand-in does after it has read its input.
#[derive(Clone, Copy)]
pub enum Pick {
    /// Prints this line of its input, counted from 1 and without the header lines.
    Line(usize),
    /// Ends with this status and no output.
    Exit(u8),
    /// Waits for `Tmux::release_picker`, then prints this line.
    BlockThenLine(usize),
}

/// `$dir` is set before this text. The record `stdin` appears complete. A blocking picker ignores
/// SIGHUP, like a tmux call that never ends.
const FZF_STAND_IN: &str = r#"
for argument in "$@"; do printf '%s\0' "$argument"; done > "$dir/argv"
header=0
for argument in "$@"; do
    case "$argument" in --header-lines=*) header=${argument#*=};; esac
done
env > "$dir/env"
cat > "$dir/stdin.tmp"
. "$dir/pick"
if [ "$block" = 1 ]; then
    trap '' HUP
fi
mv "$dir/stdin.tmp" "$dir/stdin"
if [ "$block" = 1 ]; then
    while [ ! -e "$dir/go" ]; do sleep 0.05; done
fi
if [ "$status" != 0 ]; then exit "$status"; fi
sed -n "$((header + line))p" "$dir/stdin"
"#;

/// A pane that runs `fake-pane`.
pub struct Pane {
    pub id: String,
    record: PathBuf,
}

/// The private server; dropping it ends the server and every program in it.
pub struct Tmux<'a> {
    sandbox: &'a Sandbox,
    real: PathBuf,
}

impl<'a> Tmux<'a> {
    /// Starts a server with one idle pane and installs the stand-ins. `None`: skip the test.
    pub fn start(sandbox: &'a Sandbox) -> Option<Self> {
        let tmux = Self {
            sandbox,
            real: require_tmux()?,
        };
        tmux.install_stand_ins();
        tmux.run(&["new-session", "-d", "-x", "200", "-y", "50", "/bin/cat"]);
        Some(tmux)
    }

    /// Starts a server without stand-ins, with the shell command `script` in a pane of `columns`
    /// by `lines`. `None`: skip the test.
    pub fn start_with(
        sandbox: &'a Sandbox,
        (columns, lines): (u16, u16),
        script: &str,
    ) -> Option<Self> {
        let tmux = Self {
            sandbox,
            real: require_tmux()?,
        };
        let size = [columns, lines].map(|n| n.to_string());
        // The status line would take a line of the pane.
        let no_status = [
            "start-server",
            ";",
            "set-option",
            "-g",
            "status",
            "off",
            ";",
        ];
        let session = ["new-session", "-d", "-x", &size[0], "-y", &size[1]];
        tmux.run(&[&no_status[..], &session, &["/bin/sh", "-c", script]].concat());
        let pane = tmux.run(&["display-message", "-p", "#{pane_width} #{pane_height}"]);
        assert_eq!(pane, size.join(" "));
        Some(tmux)
    }

    /// The lines on the screen of the active pane.
    pub fn screen(&self) -> Vec<String> {
        let screen = self.run(&["capture-pane", "-p"]);
        screen.lines().map(str::to_owned).collect()
    }

    fn install_stand_ins(&self) {
        let (tmux_dir, fzf_dir) = (self.records("tmux"), self.records("fzf"));
        for dir in [&tmux_dir, &fzf_dir] {
            fs::create_dir(dir).unwrap();
        }
        let tmux = format!(
            "dir={}\nreal={}\n{TMUX_STAND_IN}",
            quoted(&tmux_dir),
            quoted(&self.real)
        );
        self.sandbox.install_script("tmux", &tmux);
        let fzf = format!("dir={}\n{FZF_STAND_IN}", quoted(&fzf_dir));
        self.sandbox.install_script("fzf", &fzf);
    }

    fn records(&self, name: &str) -> PathBuf {
        self.sandbox.records_dir().join(name)
    }

    /// The real tmux as a client of the private server.
    fn client(&self) -> Command {
        let mut cmd = self.sandbox.command(&self.real);
        // The server passes these on to the programs in its panes and popups.
        cmd.env("SHELL", "/bin/sh")
            .env("TERM", "xterm-256color")
            .args(["-u", "-S"])
            .arg(self.sandbox.path("s"))
            .args(["-f", "/dev/null"]);
        cmd
    }

    /// Runs one tmux command and returns its output without the last LF.
    pub fn run(&self, args: &[&str]) -> String {
        let output = super::run(self.client().args(args));
        assert!(
            output.status.success(),
            "tmux {args:?}: {}",
            stderr_of(&output)
        );
        stdout_of(&output).trim_end_matches('\n').to_owned()
    }

    /// The value of a format such as `#{pane_pipe}` for `pane`.
    pub fn format(&self, pane: &Pane, format: &str) -> String {
        self.run(&["display-message", "-p", "-t", &pane.id, format])
    }

    /// Opens a pane with a program that records its input under `name`; its terminal has
    /// `ICANON` and `ECHO` as given. The new pane is the active one.
    pub fn open_pane(&self, name: &str, canonical: bool, echo: bool) -> Pane {
        let flag = |on| if on { "on" } else { "off" };
        let record = self.record_path(name);
        let state = [flag(canonical), flag(echo)];
        self.open_program(name, &[&[FAKE_PANE_EXE, &record][..], &state].concat())
    }

    /// Like `open_pane`, with the program under the name `command`, which tmux then gives as
    /// `#{pane_current_command}`. The record is named after it and the state.
    pub fn open_pane_as(&self, command: &str, canonical: bool, echo: bool) -> Pane {
        // Not in `bin/`: that holds the fake `ssh`.
        let dir = self.sandbox.path("pane-programs");
        fs::create_dir_all(&dir).unwrap();
        let program = dir.join(command);
        if !program.exists() {
            copy_executable(FAKE_PANE_EXE, &program);
        }
        let flag = |on| if on { "on" } else { "off" };
        let state = [flag(canonical), flag(echo)];
        let name = [&[command][..], &state].concat().join("-");
        let record = self.record_path(&name);
        let start = [program.to_str().unwrap(), &record];
        self.open_program(&name, &[&start[..], &state].concat())
    }

    /// Where `open_program` expects the record `name`. The canary guard skips this prefix.
    pub fn record_path(&self, name: &str) -> String {
        let path = self.records(&format!("answer-{name}"));
        path.to_str().unwrap().to_owned()
    }

    /// Opens a pane with `program`, which creates the record `name` once it is ready.
    pub fn open_program(&self, name: &str, program: &[&str]) -> Pane {
        let record = PathBuf::from(self.record_path(name));
        let split = ["split-window", "-P", "-F", "#{pane_id}"];
        let id = self.run(&[&split[..], program].concat());
        assert!(poll_until(WAIT, || record.exists()), "{name} did not start");
        Pane { id, record }
    }

    /// Waits until `format` has `value` in `pane`.
    pub fn wait_for_format(&self, pane: &Pane, format: &str, value: &str) {
        let reached = poll_until(WAIT, || self.format(pane, format) == value);
        assert!(reached, "{format}: {}", self.format(pane, format));
    }

    /// Switches `ICANON` and `ECHO` of the terminal of `pane` on, as a program in it would.
    pub fn show_input(&self, pane: &Pane) {
        let mut options = fs::OpenOptions::new();
        options.read(true).custom_flags(libc::O_NOCTTY);
        let terminal = options.open(self.format(pane, "#{pane_tty}")).unwrap();
        // SAFETY: all-zero is a valid `termios`; the descriptor is open and both pointers are
        // valid for the calls.
        let changed = unsafe {
            let mut termios: libc::termios = std::mem::zeroed();
            libc::tcgetattr(terminal.as_raw_fd(), &mut termios) == 0 && {
                termios.c_lflag |= libc::ICANON | libc::ECHO;
                libc::tcsetattr(terminal.as_raw_fd(), libc::TCSANOW, &termios) == 0
            }
        };
        assert!(changed, "{}", std::io::Error::last_os_error());
    }

    /// A pane at a password prompt: `ICANON` on, `ECHO` off, as `read -s` and `sudo` set it.
    pub fn password_prompt(&self, name: &str) -> Pane {
        self.open_pane(name, true, false)
    }

    /// What the program in `pane` has read so far.
    pub fn record_of(&self, pane: &Pane) -> Vec<u8> {
        fs::read(&pane.record).unwrap()
    }

    /// Everything typed into `pane`. Types an end mark behind it, so that a byte that comes late
    /// or twice is part of the result; call it once for each pane.
    pub fn typed_into(&self, pane: &Pane) -> String {
        // Literal: without `-l` tmux takes the word for a key name.
        self.run(&["send-keys", "-l", "-t", &pane.id, &format!("{END}\r")]);
        let end = format!("{END}\r");
        let arrived = poll_until(WAIT, || self.record_of(pane).ends_with(end.as_bytes()));
        let record = String::from_utf8_lossy(&self.record_of(pane)).into_owned();
        assert!(arrived, "no end mark in {record:?}");
        record.strip_suffix(&end).unwrap().to_owned()
    }

    /// nyckel has opened no pipe into any pane, and `panes` have read nothing.
    pub fn assert_nothing_typed(&self, panes: &[&Pane]) {
        assert!(!self.calls().contains("pipe-pane"), "{}", self.calls());
        for pane in panes {
            assert_eq!(self.record_of(pane), b"", "{}", pane.id);
        }
    }

    /// nyckel, which led the process group `group`, has left no pipe into `pane`, no FIFO or
    /// directory and no process (FR-289).
    pub fn assert_nothing_left(&self, pane: &Pane, group: u32) {
        assert_eq!(self.format(pane, "#{pane_pipe}"), "0", "a pipe is open");
        self.assert_no_files_or_processes(group);
    }

    /// The part of `assert_nothing_left` that holds when the pane has a pipe or is gone.
    pub fn assert_no_files_or_processes(&self, group: u32) {
        for dir in ["tmp", "xdg"] {
            let left = fs::read_dir(self.sandbox.path(dir)).unwrap().flatten();
            let names: Vec<_> = left.map(|entry| entry.file_name()).collect();
            let ours = |name: &std::ffi::OsString| name.to_string_lossy().contains("nyckel-fill");
            assert!(!names.iter().any(ours), "{names:?}");
        }
        // SAFETY: signal 0 only asks whether the group has a process; no memory is involved.
        let ended = || unsafe { libc::kill(-(group as libc::pid_t), 0) } != 0;
        assert!(poll_until(LEFTOVER_LIMIT, ended), "a process is left");
    }

    /// `nyckel fill --pane <pane>` and `more`, as a program in the server would run it.
    pub fn fill(&self, pane: &Pane, more: &[&str]) -> Command {
        let args = [&["fill", "--pane", &pane.id], more].concat();
        let mut cmd = self.sandbox.nyckel(&args);
        let server = self.run(&["display-message", "-p", "#{socket_path},#{pid},0"]);
        cmd.env("TMUX", server);
        cmd
    }

    /// Attaches a client on a terminal of 200 by 50 and waits until the server knows it.
    pub fn attach(&self) -> Pty {
        let client = self.client();
        let mut cmd = self.sandbox.command("/bin/sh");
        cmd.env("TERM", "xterm-256color")
            .args(["-c", r#"stty rows 50 cols 200; exec "$0" "$@" attach"#])
            .arg(client.get_program())
            .args(client.get_args());
        let pty = Pty::spawn(&mut cmd);
        let attached = || !self.run(&["list-clients"]).is_empty();
        assert!(poll_until(WAIT, attached), "{:?}", pty.output());
        pty
    }

    /// What the server keeps for later: its paste buffers and its message log.
    pub fn buffers_and_messages(&self) -> (String, String) {
        // tmux 3.2 shows the log only to a server with a client.
        let _client = self.attach();
        (self.run(&["list-buffers"]), self.run(&["show-messages"]))
    }

    pub fn inject(&self, fault: &TmuxFault) {
        let replace_reader =
            |reader: &str| fs::write(self.records("tmux").join("reader"), reader).unwrap();
        let name = match fault {
            TmuxFault::DropPipe => "drop-pipe",
            TmuxFault::HangPipe => "hang-pipe",
            TmuxFault::ReplaceReader(reader) => {
                replace_reader(reader);
                "replace-reader"
            }
            TmuxFault::DelaySecondCheck => "delay-second-check",
            TmuxFault::SlowCheckAndReader => {
                replace_reader("sleep 1.5; exec /bin/cat");
                "slow-check-and-reader"
            }
            TmuxFault::HangFirstCheck => "hang-first-check",
            TmuxFault::HangScreen => "hang-screen",
            TmuxFault::ReplaceScreen(screen) => {
                fs::write(self.records("tmux").join("screen"), screen).unwrap();
                "replace-screen"
            }
            TmuxFault::RivalPipe => "rival-pipe",
            TmuxFault::HangAfterRival => "hang-after-rival",
            TmuxFault::ClosePane => "close-pane",
        };
        fs::write(self.records("tmux").join("fault"), format!("{name}\n")).unwrap();
    }

    /// The arguments of each tmux call of nyckel, one line for each call.
    pub fn calls(&self) -> String {
        fs::read_to_string(self.records("tmux").join("calls")).unwrap_or_default()
    }

    pub fn use_real_fzf(&self) -> bool {
        use_real_fzf(self.sandbox)
    }

    pub fn pick(&self, pick: Pick) {
        let (line, status, block) = match pick {
            Pick::Line(line) => (line, 0, 0),
            Pick::Exit(status) => (0, status, 0),
            Pick::BlockThenLine(line) => (line, 0, 1),
        };
        let plan = format!("line={line}\nstatus={status}\nblock={block}\n");
        fs::write(self.records("fzf").join("pick"), plan).unwrap();
    }

    pub fn picker_opened(&self) -> bool {
        self.records("fzf").join("stdin").exists()
    }

    /// Waits until a `Pick::BlockThenLine` picker is open.
    pub fn wait_for_picker(&self) {
        assert!(
            poll_until(WAIT, || self.picker_opened()),
            "no picker opened"
        );
    }

    pub fn release_picker(&self) {
        fs::write(self.records("fzf").join("go"), b"").unwrap();
    }

    /// The arguments that `fzf` got.
    pub fn picker_argv(&self) -> Vec<String> {
        split_nul(&read_record(&self.records("fzf"), "argv"))
    }

    /// The environment (`env`) or the input (`stdin`) that `fzf` got.
    pub fn picker_record(&self, name: &str) -> String {
        String::from_utf8(read_record(&self.records("fzf"), name)).unwrap()
    }
}

impl Drop for Tmux<'_> {
    fn drop(&mut self) {
        // Not `run`: a panic here would hide the failure of the test.
        let _ = super::guarded(self.client().arg("kill-server")).output();
    }
}
