//! Secret input buffers are locked in memory (SC-101, FR-76). Linux only: the lock is read
//! from `VmLck` in `/proc/<pid>/status`.
#![cfg(all(feature = "test-backend", target_os = "linux"))]

mod common;

use std::os::unix::process::CommandExt;
use std::time::Duration;

use common::Sandbox;
use common::pty::Pty;

const WAIT: Duration = Duration::from_secs(10);
/// The soft limit SC-101 requires at least, in bytes.
const MEMLOCK_SOFT_LIMIT: libc::rlim_t = 64 * 1024;

/// The `VmLck` value of `pid` in kB.
fn locked_kb(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("read status");
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|kb| kb.trim().parse().ok())
        .expect("VmLck line")
}

// SC-101
#[test]
fn set_holds_locked_memory_while_it_waits_at_the_second_prompt() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.ssh_pass(&["set", "sw1"]);
    // SAFETY: the closure only calls getrlimit and setrlimit, which are async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Raising the soft limit up to the hard limit needs no privilege.
            limit.rlim_cur = limit.rlim_cur.max(MEMLOCK_SOFT_LIMIT.min(limit.rlim_max));
            match libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    let mut pty = Pty::spawn(&mut cmd);
    assert!(
        pty.wait_for_output("Secret for sw1: ", WAIT),
        "{:?}",
        pty.output()
    );
    pty.send("pw\n");
    assert!(
        pty.wait_for_output("Repeat secret: ", WAIT),
        "{:?}",
        pty.output()
    );

    let locked = locked_kb(pty.pid());

    assert!(locked >= 4, "VmLck {locked} kB");
    pty.signal(libc::SIGTERM);
    pty.wait_exit(WAIT).expect("process exits");
}
