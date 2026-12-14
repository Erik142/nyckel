//! SC-202 (FR-209, FR-221, FR-226, BR-46, C-07): a 1Password entry with the real OpenSSH client
//! and the fake `op`. It lives here, not in `tests/e2e.rs`, to keep that file under the size
//! budget; the E2E job runs it with every other ignored test. No real `op` is involved: the
//! world's `PATH` holds only its own `bin/` (with the fake `op`) and `/usr/bin:/bin` (NFR-20).

use super::{E2eEnv, Server, World};
use crate::common::{CANARY, stderr_of};

const REFERENCE: &str = "op://E2E/admin/password";

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_202_a_1password_entry_logs_in_once_through_the_fake_op() {
    let env = E2eEnv::require();
    let world = World::new(&env);
    world.install_fake_op(&[(REFERENCE, CANARY)]);
    world.write_config(&format!(
        "[[host]]\nmatch = \"admin@localhost\"\nentry = \"{REFERENCE}\"\n"
    ));
    let log = world.log(Server::Pw);

    let output = world.run(&mut world.mapping(&["-p", "2201", "admin@localhost", "echo", "ok"]));

    assert_eq!(output.stdout, b"ok\n", "{}", stderr_of(&output));
    assert_eq!(output.status.code(), Some(0));
    log.assert_counts(&[("Accepted password for admin", 1), ("Failed password", 0)]);
    let op_reads = world
        .op_invocations()
        .iter()
        .filter(|kind| *kind == "read")
        .count();
    assert_eq!(op_reads, 1);
    assert_eq!(world.store().total_operations(), 0);
}
