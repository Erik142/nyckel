//! Several runs on one terminal, and an `fzf` stand-in that stays open until the test ends it.

use std::cell::Cell;
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Read;
#[cfg(target_os = "linux")]
use std::os::{fd::FromRawFd, unix::ffi::OsStrExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{PickWorld, Size};
use crate::common::pty::{Pty, WAIT, poll_until};
use crate::common::tmux::Tmux;
use crate::common::{Sandbox, guarded, op_guard};

/// What an open `fzf` does before the plan tells its choice: it notes its own PID and that of
/// nyckel, and waits for `PickWorld::end_picker`. No child of it waits, so a signal ends all.
const STAY_OPEN: &str = r#"
mkfifo "$dir/$n/end"
echo "$$ $PPID" > "$dir/$n/open.tmp"
mv "$dir/$n/open.tmp" "$dir/$n/open"
read -r _ < "$dir/$n/end"
"#;

/// As the real `fzf`, which changes the terminal and puts it back only when it ends in order.
const CHANGE_TERMINAL: &str = "stty raw -echo < /dev/tty\n";

/// The `fzf` stand-in at one start, and the nyckel that started it.
#[derive(Clone, Copy)]
pub struct OpenPicker {
    pub fzf: i32,
    pub nyckel: i32,
}

/// One of the runs on a terminal. Its records are apart from those of the others.
pub struct Run {
    dir: PathBuf,
}

impl Run {
    /// Lets the run begin.
    pub fn start(&self) {
        fs::write(self.dir.join("start"), "").unwrap();
    }

    /// Waits until the fake `ssh` has written the record `name`; `answer` is its last one.
    pub fn wait_for(&self, name: &str) -> String {
        let is_there = poll_until(WAIT, || self.has(name));
        assert!(is_there, "{name}: {:?}", self.stderr());
        self.record(name)
    }

    pub fn has(&self, name: &str) -> bool {
        self.dir.join(name).exists()
    }

    pub fn record(&self, name: &str) -> String {
        fs::read_to_string(self.dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    /// The lines of nyckel on stderr.
    pub fn stderr(&self) -> Vec<String> {
        super::nyckel_lines(&self.dir.join("stderr"))
    }

    pub fn ssh(&self) -> i32 {
        self.wait_for("pid").parse().unwrap()
    }

    /// Waits until the askpass of this run has its signal handlers and, where the system shows
    /// the open files of another process, until it has the lock file open. On Linux the entries
    /// may still have to be listed then; `PickWorld::start_queued` waits for the lock there too.
    pub fn wait_until_queued(&self) -> i32 {
        let ssh = self.ssh();
        let nyckel = Cell::new(None);
        let is_queued = || {
            nyckel.set(child_of(ssh));
            nyckel.get().is_some_and(is_at_the_lock)
        };
        assert!(poll_until(WAIT, is_queued), "{:?}", self.stderr());
        nyckel.get().unwrap()
    }

    /// The fake `ssh` has read no answer; `status` is that of its askpass.
    pub fn assert_unanswered(&self, status: &str) {
        assert_eq!(self.wait_for("answer"), "");
        assert_eq!(self.record("askpass_stdout"), "");
        assert_eq!(self.record("askpass_status"), status);
    }

    /// How many SIGTERMs reached a fake `ssh` with `FAKE_SSH_SIGTERM=catch`, once it has ended. Its
    /// main thread notes them, and can do so after another thread has written the answer.
    pub fn sigterms(&self) -> usize {
        let ssh = self.ssh();
        assert!(poll_until(WAIT, || !exists(ssh)), "{:?}", self.stderr());
        self.record("sigterm_arrival").lines().count()
    }
}

/// What a program of the system prints.
fn output_of(program: &str, args: &[&str]) -> String {
    let mut cmd = Command::new(program);
    op_guard::clear_env(&mut cmd)
        .env("PATH", "/usr/bin:/bin")
        .args(args);
    let output = guarded(&mut cmd).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn child_of(parent: i32) -> Option<i32> {
    let children = output_of("pgrep", &["-P", &parent.to_string()]);
    children.trim().parse().ok()
}

/// The kernel does not show the files of a process that is not dumpable, but its handlers. The
/// fake `ssh` itself never handles SIGHUP.
#[cfg(target_os = "linux")]
fn is_at_the_lock(nyckel: i32) -> bool {
    let status = fs::read_to_string(format!("/proc/{nyckel}/status")).unwrap_or_default();
    let caught = status.lines().find_map(|l| l.strip_prefix("SigCgt:\t"));
    let caught = caught.and_then(|mask| u64::from_str_radix(mask, 16).ok());
    caught.is_some_and(|mask| mask & (1 << (libc::SIGHUP - 1)) != 0)
}

#[cfg(target_os = "macos")]
fn is_at_the_lock(nyckel: i32) -> bool {
    let files = output_of("/usr/sbin/lsof", &["-Fn", "-p", &nyckel.to_string()]);
    files
        .lines()
        .any(|file| file.contains("/tty-") && file.ends_with(".lock"))
}

/// Tells when another process opens the lock file, which Linux does not show in its `/proc`
/// directory (see `is_at_the_lock`).
#[cfg(target_os = "linux")]
struct LockWatch(fs::File);

#[cfg(target_os = "linux")]
impl LockWatch {
    fn new(lock_file: &Path) -> Self {
        let path = CString::new(lock_file.as_os_str().as_bytes()).unwrap();
        // SAFETY: inotify_init1 takes flags only.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        assert!(fd >= 0, "inotify: {}", std::io::Error::last_os_error());
        // SAFETY: the descriptor is new and nothing else owns it.
        let events = unsafe { fs::File::from_raw_fd(fd) };
        // SAFETY: the descriptor is open and `path` is a NUL-terminated string.
        let watch = unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_OPEN) };
        assert!(watch >= 0, "inotify: {}", std::io::Error::last_os_error());
        Self(events)
    }

    fn wait_until_opened(mut self) {
        let mut event = [0; 64];
        let mut is_opened = || self.0.read(&mut event).is_ok_and(|count| count > 0);
        assert!(poll_until(WAIT, &mut is_opened), "the lock is not opened");
    }
}

pub fn exists(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the PID exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

pub fn signal(pid: i32, signal: i32) {
    // SAFETY: kill takes no pointers.
    let rc = unsafe { libc::kill(pid, signal) };
    assert_eq!(rc, 0, "kill {pid}: {}", std::io::Error::last_os_error());
}

fn quoted(text: &std::ffi::OsStr) -> String {
    format!("'{}'", text.to_str().unwrap().replace('\'', r"'\''"))
}

/// `cmd` for a shell, with its whole environment.
fn shell_command(cmd: &Command) -> String {
    let set = cmd.get_envs().filter_map(|(name, value)| {
        let value = quoted(value?);
        Some(format!("{}={value}", name.to_str().unwrap()))
    });
    let words = std::iter::once(cmd.get_program()).chain(cmd.get_args());
    let words: Vec<String> = set.chain(words.map(quoted)).collect();
    format!("exec /usr/bin/env {}", words.join(" "))
}

/// `cmd` for a shell, with its records and stderr in `dir`, a new directory. It waits for
/// `Run::start`.
fn run_when_started(mut cmd: Command, dir: &Path) -> String {
    fs::create_dir(dir).unwrap();
    let command = shell_command(cmd.env("FAKE_SSH_RECORD_DIR", dir));
    let dir = dir.display();
    let wait = format!("until [ -e '{dir}/start' ]; do sleep 0.02; done");
    format!("({wait}; {command}) 2>'{dir}/stderr' ")
}

impl PickWorld {
    /// A world whose `fzf` stays open until `end_picker`.
    pub fn with_open_pickers(sandbox: Sandbox) -> Self {
        let world = Self::new(sandbox);
        world.while_picking(STAY_OPEN);
        world
    }

    /// `with_open_pickers` with an `fzf` that runs `setup`, changes the terminal and leaves it so
    /// when a signal ends it.
    pub fn with_raw_pickers(sandbox: Sandbox, setup: &str) -> Self {
        let world = Self::new(sandbox);
        world.while_picking(&format!("{setup}\n{CHANGE_TERMINAL}{STAY_OPEN}"));
        world
    }

    /// Runs `cmd` in a real tmux, which can tell what is on the screen. `None`: skip the test.
    pub fn in_tmux(&self, size: Size, cmd: &Command) -> Option<Tmux<'_>> {
        Tmux::start_with(&self.sandbox, size, &shell_command(cmd))
    }

    /// Waits for start number `start` of `fzf`.
    pub fn open_picker(&self, start: usize) -> OpenPicker {
        let path = self.fzf_dir().join(start.to_string()).join("open");
        assert!(poll_until(WAIT, || path.exists()), "no picker {start}");
        let text = fs::read_to_string(path).unwrap();
        let (fzf, nyckel) = text.trim().split_once(' ').unwrap();
        OpenPicker {
            fzf: fzf.parse().unwrap(),
            nyckel: nyckel.parse().unwrap(),
        }
    }

    /// Starts `run` while another run has the terminal. Returns its nyckel once that waits for the
    /// lock: until then it still works, for example on the list of entries.
    pub fn start_queued(&self, run: &Run) -> i32 {
        #[cfg(target_os = "linux")]
        let lock = LockWatch::new(&self.lock_file());
        run.start();
        let nyckel = run.wait_until_queued();
        #[cfg(target_os = "linux")]
        lock.wait_until_opened();
        nyckel
    }

    /// The lock file of the only terminal that is in use.
    #[cfg(target_os = "linux")]
    fn lock_file(&self) -> PathBuf {
        let entries = fs::read_dir(self.sandbox.release_record_dir()).unwrap();
        let paths = entries.flatten().map(|entry| entry.path());
        let locks: Vec<PathBuf> = paths
            .filter(|path| path.extension().is_some_and(|suffix| suffix == "lock"))
            .collect();
        let [lock] = &locks[..] else {
            panic!("not one lock file: {locks:?}");
        };
        lock.clone()
    }

    /// Lets the open `fzf` of start number `start` do what the plan says.
    pub fn end_picker(&self, start: usize) {
        let path = self.fzf_dir().join(start.to_string()).join("end");
        fs::write(path, "\n").unwrap();
    }

    /// Prepares `commands` on one terminal, each with its own records and stderr; `Run::start`
    /// lets one begin. The shell that leads the session stays, so that no end of a run hangs up
    /// the terminal. All but the last ignore SIGINT, as every background command of such a shell.
    pub fn on_one_terminal(&self, commands: Vec<Command>) -> (Pty, Vec<Run>) {
        let mut script = String::from("PATH=/usr/bin:/bin; stty rows 24 cols 80\n");
        // Ctrl-C reaches the shell too, which has to stay.
        script += "trap : INT\n";
        // Not on the terminal: that a run was killed.
        script += "exec 2>/dev/null\n";
        let last = commands.len() - 1;
        let mut runs = Vec::new();
        for (index, cmd) in commands.into_iter().enumerate() {
            let name = format!("run{}-{index}", self.sessions.get());
            let dir = self.sandbox.records_dir().join(name);
            script += &run_when_started(cmd, &dir);
            script += ["&\n", "\n"][usize::from(index == last)];
            runs.push(Run { dir });
        }
        self.sessions.set(self.sessions.get() + 1);
        script += "wait\nread -r _\n";
        let mut shell = self.sandbox.command("/bin/sh");
        shell.args(["-c", &script]);
        (Pty::spawn(&mut shell), runs)
    }

    /// Prepares `cmd` as a job of an interactive shell. Once Ctrl-Z has stopped it, the shell has
    /// the terminal back, sets it as its line editor would, and writes the record `stopped`.
    pub fn as_shell_job(&self, cmd: Command) -> (Pty, Run) {
        let dir = self.sandbox.records_dir().join("job");
        let mut script = String::from("PATH=/usr/bin:/bin; stty rows 24 cols 80\n");
        script += "exec 2>/dev/null\n";
        script += &run_when_started(cmd, &dir);
        script += "\nstty -icanon -echo\n";
        script += &format!(": > '{}/stopped'\nread -r _\n", dir.display());
        let mut shell = self.sandbox.command("/bin/sh");
        shell.args(["-ic", &script]);
        (Pty::spawn(&mut shell), Run { dir })
    }
}
