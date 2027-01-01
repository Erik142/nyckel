//! SC-357 to SC-362 (FR-299, FR-305, FR-309, BR-71, D-3, E-113): a pick run with the real OpenSSH
//! client and servers, on a pseudo-terminal and with the `fzf` stand-in of the `pick_*` tests. They
//! live here, not in `tests/e2e.rs`, to keep that file under the size budget.

use std::fs;
use std::process::Command;

use super::world::link_client_programs;
use super::{E2eEnv, Server, World};
use crate::common::pty::{Pty, WAIT};
use crate::common::{CANARY, Sandbox, nyckel_exe};
use crate::pick_support::{OTHER_SECRET, Pick, PickWorld, finish, wait_for_count};

/// The fixtures of `e2e/Dockerfile` and `e2e/entrypoint.sh`.
const JUMP_PASSWORD: &str = "jump-pw-1";
const KEY_PASSPHRASE: &str = "e2e-passphrase";
const VERIFICATION_CODE: &str = "271828";

const PASSWORD_PROMPT: &str = "admin@localhost's password: ";

/// A pick run against the servers: `router` holds the password of `admin`, `jump` that of
/// `jumpuser`, and `other` a wrong one.
struct Scene {
    pick: PickWorld,
    /// The servers' logs, for one test at a time.
    servers: World,
}

impl Scene {
    fn new() -> Self {
        let servers = World::new(&E2eEnv::require());
        let pick = PickWorld::new(Sandbox::new());
        let store = pick.sandbox.fake_store();
        store
            .configure()
            .entry("other", OTHER_SECRET)
            .entry("jump", JUMP_PASSWORD)
            .save();
        link_client_programs(&pick.sandbox.bin_dir());
        Self { pick, servers }
    }

    /// `args` behind `-F` with the client config of the servers.
    fn with_config<'a>(&'a self, args: &[&'a str]) -> Vec<&'a str> {
        let config = self.servers.env.ssh_config.to_str().unwrap();
        [&["-F", config], args].concat()
    }

    fn nyckel(&self, args: &[&str]) -> Command {
        self.pick.nyckel(&self.with_config(args), "")
    }

    /// The real client `name`, without nyckel in front of it.
    fn client(&self, name: &str, args: &[&str]) -> Command {
        let program = self.pick.sandbox.bin_dir().join(name);
        let mut cmd = self.pick.sandbox.command(program);
        cmd.args(self.with_config(args));
        cmd
    }

    fn start(&self, cmd: &Command, picks: &[Pick<'_>]) -> Pty {
        self.pick.plan(picks);
        self.pick.on_terminal(cmd)
    }

    /// The private key `name` of `e2e/run.sh`.
    fn key(&self, name: &str) -> String {
        let path = self.servers.env.key_dir.join(name);
        path.to_str().unwrap().to_owned()
    }

    /// Picker number `start` asked for this destination.
    fn assert_picker_for(&self, start: usize, user: &str) {
        let input = self.pick.picker_input(start);
        let shown = [format!("\tuser: {user}"), "\thost: localhost".to_owned()];
        assert_eq!(input[..2], shown, "picker {start}: {input:?}");
    }

    fn reads(&self, entry: &str) -> u64 {
        self.pick.sandbox.fake_store().count("read", entry)
    }
}

fn exit_code(pty: &mut Pty) -> Option<i32> {
    pty.wait_exit(WAIT).expect("the run ends").code()
}

// SC-357
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn pick_logs_in_once_with_the_chosen_entry() {
    for program in ["ssh", "scp"] {
        let scene = Scene::new();
        let payload = scene.servers.tmp_dir().join("payload");
        fs::write(&payload, b"payload").unwrap();
        let payload = payload.to_str().unwrap();
        let cmd = match program {
            "ssh" => scene.nyckel(&["-p", "2201", "admin@localhost", "true"]),
            _ => {
                let target = "admin@localhost:/tmp/picked";
                let args = ["-S", nyckel_exe(), "-P", "2201", payload, target];
                scene.client("scp", &args)
            }
        };
        let log = scene.servers.log(Server::Pw);

        finish(&mut scene.start(&cmd, &[Pick::Entry("router")]));

        log.assert_counts(&[("Accepted password for admin", 1), ("Failed", 0)]);
        assert_eq!(scene.pick.picker_starts(), 1, "{program}");
        scene.assert_picker_for(1, "admin");
        assert_eq!(scene.reads("router"), 1, "{program}");
        scene.pick.assert_original_askpass_unused();
    }
}

// SC-358
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn pick_stops_after_one_wrong_choice() {
    let rows = [
        (Server::Pw, "Failed password for admin"),
        (Server::Ki, "Failed keyboard-interactive/pam for admin"),
    ];
    for (server, failed) in rows {
        let scene = Scene::new();
        let port = server.port().to_string();
        let cmd = scene.nyckel(&["-p", &port, "admin@localhost", "true"]);
        let log = scene.servers.log(server);

        // A second picker would offer the right entry.
        let mut pty = scene.start(&cmd, &[Pick::Entry("other"), Pick::Entry("router")]);

        let status = exit_code(&mut pty);
        let output = pty.output();
        let name = server.name();
        assert_eq!(status, Some(128 + libc::SIGTERM), "{name}: {output:?}");
        let reason = "nyckel: password requested again by the same ssh process";
        assert!(output.contains(reason), "{name}: {output:?}");
        log.assert_counts(&[(failed, 1), ("Failed", 1), ("Accepted", 0)]);
        assert_eq!(scene.pick.picker_starts(), 1, "{name}");
        let reads = ["other", "router"].map(|entry| scene.reads(entry));
        assert_eq!(reads, [1, 0], "{name}");
    }
}

// SC-359. The password between the other questions shows that the picker works in this run.
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn pick_leaves_the_other_questions_to_the_operator() {
    let scene = Scene::new();
    let known_hosts = scene.servers.tmp_dir().join("known_hosts");
    let known_hosts = format!("UserKnownHostsFile={}", known_hosts.display());
    let key = scene.key("with-passphrase");
    let cmd = scene.nyckel(&[
        "-o",
        "StrictHostKeyChecking=ask",
        "-o",
        &known_hosts,
        "-o",
        "IdentitiesOnly=yes",
        "-i",
        &key,
        "-p",
        "2204",
        "admin@localhost",
        "true",
    ]);
    let log = scene.servers.log(Server::Code);
    let mut pty = scene.start(&cmd, &[Pick::Entry("router")]);

    let questions = [
        ("continue connecting (yes/no", "yes", 0),
        ("Enter passphrase for key", KEY_PASSPHRASE, 0),
        ("Verification code: ", VERIFICATION_CODE, 1),
    ];
    for (question, answer, pickers_before) in questions {
        wait_for_count(&pty, question, 1);
        assert_eq!(scene.pick.picker_starts(), pickers_before, "{question}");
        pty.send(&format!("{answer}\n"));
    }
    finish(&mut pty);

    log.assert_counts(&[
        ("Partial publickey for admin", 1),
        ("Accepted keyboard-interactive/pam for admin", 1),
        ("Failed", 0),
    ]);
    assert_eq!(scene.pick.picker_starts(), 1);
    scene.assert_picker_for(1, "admin");
    assert_eq!(scene.reads("router"), 1);
    scene.pick.assert_original_askpass_unused();
}

// SC-360
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn pick_gives_three_tries_after_leaving_the_picker() {
    let scene = Scene::new();
    let cmd = scene.nyckel(&["-p", "2201", "admin@localhost", "true"]);
    let log = scene.servers.log(Server::Pw);
    let mut pty = scene.start(&cmd, &[Pick::Exit(130); 3]);

    for (index, password) in ["wrong-1", "wrong-2", CANARY].into_iter().enumerate() {
        let attempt = index + 1;
        wait_for_count(&pty, PASSWORD_PROMPT, attempt);
        assert_eq!(scene.pick.picker_starts(), attempt);
        pty.send(&format!("{password}\n"));
    }
    finish(&mut pty);

    log.assert_counts(&[
        ("Failed password for admin", 2),
        ("Accepted password for admin", 1),
    ]);
    scene.pick.assert_no_read();
}

// SC-361
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn pick_asks_for_the_jump_host_and_the_target() {
    let scene = Scene::new();
    let jump = ["-J", "jumpuser@localhost:2203"];
    let target = ["-p", "2201", "admin@localhost", "true"];
    let cmd = scene.nyckel(&[&jump[..], &target].concat());
    let logs = [Server::Jump, Server::Pw].map(|server| scene.servers.log(server));

    finish(&mut scene.start(&cmd, &[Pick::Entry("jump"), Pick::Entry("router")]));

    logs[0].assert_counts(&[("Accepted password for jumpuser", 1), ("Failed", 0)]);
    logs[1].assert_counts(&[("Accepted password for admin", 1), ("Failed", 0)]);
    assert_eq!(scene.pick.picker_starts(), 2);
    scene.assert_picker_for(1, "jumpuser");
    scene.assert_picker_for(2, "admin");
    assert_eq!(["jump", "router"].map(|entry| scene.reads(entry)), [1, 1]);
}

// SC-362
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn pick_never_opens_when_no_password_is_asked() {
    let scene = Scene::new();
    let key = scene.key("without-passphrase");
    let with_key = ["-o", "IdentitiesOnly=yes", "-i", &key, "-p", "2204"];
    let with_key = [&with_key[..], &["jumpuser@localhost", "exit 7"]].concat();
    let batch = ["-o", "BatchMode=yes", "-p", "2201"];
    let batch = [&batch[..], &["admin@localhost", "true"]].concat();
    let accepted_key = "Accepted publickey for jumpuser";
    let rows = [
        (Server::Code, with_key, 7, (accepted_key, 2)),
        (Server::Pw, batch, 255, ("Accepted", 0)),
    ];
    for (server, args, expected, logins) in rows {
        let log = scene.servers.log(server);

        let commands = [scene.client("ssh", &args), scene.nyckel(&args)];
        let statuses = commands.map(|cmd| exit_code(&mut scene.start(&cmd, &[])));

        assert_eq!(statuses, [Some(expected); 2], "{args:?}");
        // Control: a password prompt of this run would open the picker.
        let explain = [&["explain"], &scene.with_config(&args)[..]].concat();
        let mut pty = scene.start(&scene.pick.nyckel(&explain, ""), &[]);
        assert_eq!(exit_code(&mut pty), Some(0), "{args:?}");
        assert!(pty.output().contains("rule: none (picker)"), "{args:?}");
        log.assert_counts(&[logins]);
        assert_eq!(scene.pick.picker_starts(), 0, "{args:?}");
    }
    assert_eq!(scene.pick.sandbox.fake_store().total_operations(), 0);
}
