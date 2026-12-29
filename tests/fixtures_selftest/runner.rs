//! The process runner, and the installation of the files that tests execute.

use std::fs;
use std::io::{PipeReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::common::Sandbox;
use crate::common::pty::{WAIT, poll_until};
use crate::common::runner::{kill_group, run_for, run_with_stdin};

// --- runner ---

/// Makes `cmd` start a grandchild before it execs, so that one exists before the runner's clock
/// starts, however slow the machine is. The pipe gets the PID of the child, and reaches its end
/// only when the grandchild is gone.
fn with_grandchild(cmd: &mut Command) -> PipeReader {
    let (reader, writer) = std::io::pipe().unwrap();
    // SAFETY: the closure calls only getpid, write, fork, close and pause, which are all
    // async-signal-safe; the buffer outlives the write.
    unsafe {
        cmd.pre_exec(move || {
            let (fd, pid) = (writer.as_raw_fd(), libc::getpid().to_ne_bytes());
            if libc::write(fd, pid.as_ptr().cast(), pid.len()) != pid.len() as isize {
                return Err(std::io::Error::last_os_error());
            }
            match libc::fork() {
                -1 => Err(std::io::Error::last_os_error()),
                0 => {
                    // Also the pipe on which `spawn` waits for the exec of the child.
                    (0..1024).filter(|n| *n != fd).for_each(|n| {
                        libc::close(n);
                    });
                    loop {
                        libc::pause();
                    }
                }
                _ => Ok(()),
            }
        });
    }
    reader
}

/// Everything left in `pipe`; `None` when some process still holds it open after `WAIT`.
fn read_to_end_in_time(mut pipe: PipeReader) -> Option<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).unwrap();
        drop(tx.send(bytes));
    });
    rx.recv_timeout(WAIT).ok()
}

#[test]
fn runner_kills_the_whole_process_group_on_timeout_and_reports_it() {
    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("60");
    let pipe = with_grandchild(&mut cmd);

    let result = run_for(&mut cmd, b"", Duration::from_secs(1));
    // The command holds the write end of the pipe.
    drop(cmd);

    let timed_out = result.expect_err("a 60 s sleep must hit the 1 s timeout");
    assert_eq!(timed_out.after, Duration::from_secs(1));
    let written = read_to_end_in_time(pipe);
    if written.is_none() {
        kill_group(timed_out.pid);
    }
    let child = written.expect("the grandchild survived the group kill");
    assert_eq!(child, (timed_out.pid as libc::pid_t).to_ne_bytes());
    let gone = poll_until(WAIT, || {
        // SAFETY: signal 0 only checks that the process group has a member.
        unsafe { libc::kill(-(timed_out.pid as libc::pid_t), 0) != 0 }
    });
    assert!(gone, "process group {} is still there", timed_out.pid);
}

#[test]
fn runner_collects_output_and_feeds_stdin() {
    let mut cmd = Command::new("/bin/cat");

    let output = run_with_stdin(&mut cmd, b"hello");

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"hello");
}

#[test]
fn runner_does_not_hang_on_a_child_that_never_reads_a_large_stdin() {
    let mut cmd = Command::new("/usr/bin/true");

    let result = run_for(&mut cmd, &vec![b'x'; 4 << 20], Duration::from_secs(10));

    assert_eq!(result.expect("must finish").status.code(), Some(0));
}

// --- installed executables ---

// On macOS `write_script` runs a script named `ssh` or `op` once; its body must not run then.
#[test]
fn installing_a_script_named_ssh_or_op_does_not_run_its_body() {
    let sandbox = Sandbox::new();
    for name in ["ssh", "op"] {
        let ran = sandbox.home_dir().join(format!("{name}-ran"));

        sandbox.install_script(name, &format!(": > '{}'", ran.display()));

        assert!(
            !ran.exists(),
            "{name}: the body ran during the installation"
        );
        let output = sandbox.run(&mut sandbox.command(sandbox.bin_dir().join(name)));
        assert_eq!(output.status.code(), Some(0), "{name}");
        assert!(fs::exists(&ran).unwrap(), "{name}: the body did not run");
    }
}

// Linux refuses to execute a file that any process holds open for writing ("Text file busy"),
// and a process forked by another thread holds every descriptor of this one until its own exec.
// Each thread here installs an executable and starts it at once, while the others keep forking.
// Linux only: macOS executes such a file, so there the test could not fail, and the hundreds of
// new executables would hold up the first run of every other test's.
#[cfg(target_os = "linux")]
#[test]
fn a_freshly_installed_executable_can_be_started_while_other_threads_start_processes() {
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(install_and_start_repeatedly);
        }
    });
}

#[cfg(target_os = "linux")]
fn install_and_start_repeatedly() {
    let sandbox = Sandbox::new();
    for round in 0..40 {
        let (script, copy) = (format!("script{round}"), format!("copy{round}"));
        sandbox.install_script(&script, "exit 0");
        sandbox.install(&copy, crate::common::FAKE_SSH_EXE);
        start(&sandbox, &script);
        start(&sandbox, &copy);
    }
}

/// Starts `bin/<name>` with `-V`, which a script ignores and fake-ssh answers with status 0.
#[cfg(target_os = "linux")]
fn start(sandbox: &Sandbox, name: &str) {
    let mut cmd = sandbox.command(sandbox.bin_dir().join(name));
    cmd.arg("-V");
    assert_eq!(sandbox.run(&mut cmd).status.code(), Some(0), "{name}");
}
