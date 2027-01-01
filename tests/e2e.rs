//! End-to-end with a real OpenSSH client and servers: SC-78 to SC-85 (NFR-11, NFR-14),
//! and SC-357 to SC-362 in `e2e_common/pick_scenarios.rs`.
//! nyckel runs with the fake backend; the proof that the one-attempt guarantee holds is in
//! the sshd logs (FR-21, FR-23, FR-66, BR-13, C-07, C-08, C-14, C-15).
//!
//! These tests are `#[ignore]`d in a plain `cargo test`, so they are reported as ignored with
//! the reason, never as passed. Run them with the servers up:
//!
//! ```text
//! e2e/run.sh up && eval "$(e2e/run.sh env)"
//! NYCKEL_E2E=1 cargo test --features test-backend --test e2e -- --ignored --test-threads=1
//! ```
//!
//! With `--ignored` and no environment they fail with a message that says what is missing.
//! Variables: `NYCKEL_E2E=1`, `E2E_LOG_DIR`, `E2E_SSH_CONFIG`, `E2E_KEY_DIR` (all from
//! `e2e/run.sh env`); optional `NYCKEL_E2E_CLIENT=distro|openssh-8.4p1` and `NYCKEL_E2E_RECORD_DIR`.
#![cfg(feature = "test-backend")]

mod common;
mod e2e_common;
mod pick_support;

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;

use common::{CANARY, stderr_of};
use e2e_common::prompts::{record, record_fixture};
use e2e_common::{Client, E2eEnv, Server, World};

const WRONG_PASSWORD: &str = "wrong-pw";

/// A world whose entry `router` holds `secret`.
fn world_with_router(env: &E2eEnv, secret: &str) -> World {
    let world = World::new(env);
    world
        .store()
        .configure()
        .without_router()
        .entry("router", secret)
        .save();
    world
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_78_correct_password_logs_in_once() {
    let env = E2eEnv::require();
    let world = World::new(&env);
    let log = world.log(Server::Pw);

    let output =
        world.run(&mut world.wrapper("router", &["-p", "2201", "admin@localhost", "echo", "ok"]));

    assert_eq!(output.stdout, b"ok\n", "{}", stderr_of(&output));
    assert_eq!(output.status.code(), Some(0));
    log.assert_counts(&[("Accepted password for admin", 1), ("Failed password", 0)]);
    assert_eq!(world.store().count("read", "router"), 1);
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_79_wrong_password_on_the_password_server_is_tried_once() {
    let env = E2eEnv::require();
    let world = world_with_router(&env, WRONG_PASSWORD);
    let log = world.log(Server::Pw);

    let output =
        world.run(&mut world.wrapper("router", &["-p", "2201", "admin@localhost", "true"]));

    assert_eq!(output.status.code(), Some(255), "{}", stderr_of(&output));
    log.assert_counts(&[("Failed password for admin", 1), ("Accepted", 0)]);
    assert_eq!(world.store().count("read", "router"), 1);
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_80_wrong_password_on_the_keyboard_interactive_server_aborts_the_second_prompt() {
    let env = E2eEnv::require();
    let world = world_with_router(&env, WRONG_PASSWORD);
    let log = world.log(Server::Ki);

    let output =
        world.run(&mut world.wrapper("router", &["-p", "2202", "admin@localhost", "true"]));

    assert_eq!(
        output.status.signal(),
        Some(libc::SIGTERM),
        "{}",
        stderr_of(&output)
    );
    assert!(
        stderr_of(&output).contains("aborting connection"),
        "{}",
        stderr_of(&output)
    );
    log.assert_counts(&[
        ("Failed keyboard-interactive/pam for admin", 1),
        ("Failed password for admin", 0),
        ("Accepted", 0),
    ]);
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_81_generic_mode_with_scp_stops_after_one_failed_password() {
    let env = E2eEnv::require();
    let world = world_with_router(&env, WRONG_PASSWORD);
    let payload = world.tmp_dir().join("payload");
    fs::write(&payload, b"payload").unwrap();
    let log = world.log(Server::Pw);

    let output = world.run(&mut world.generic(
        "router",
        "scp",
        &[
            "-P",
            "2201",
            payload.to_str().unwrap(),
            "admin@localhost:/tmp/x",
        ],
    ));

    assert_ne!(
        output.status.code(),
        Some(0),
        "scp must fail: {}",
        stderr_of(&output)
    );
    log.assert_counts(&[("Failed password for admin", 1), ("Accepted", 0)]);
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_82_proxy_jump_delegates_the_jump_prompt_and_releases_to_the_target() {
    let env = E2eEnv::require();
    let world = World::new(&env);
    let jump_askpass = world.script("jump-askpass", "printf 'jump-pw-1\\n'");
    let (jump_log, target_log) = (world.log(Server::Jump), world.log(Server::Pw));
    let mut cmd = world.wrapper(
        "router",
        &[
            "-J",
            "jumpuser@localhost:2203",
            "-p",
            "2201",
            "admin@localhost",
            "true",
        ],
    );
    cmd.env("SSH_ASKPASS", jump_askpass);

    let output = world.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    jump_log.assert_counts(&[("Accepted password for jumpuser", 1), ("Failed", 0)]);
    target_log.assert_counts(&[("Accepted password for admin", 1), ("Failed", 0)]);
    assert_eq!(world.store().count("read", "router"), 1);
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_83_a_1023_byte_password_is_delivered_whole() {
    let env = E2eEnv::require();
    let world = World::new(&env);
    world
        .store()
        .configure()
        .without_router()
        .entry("long", &"a".repeat(1023))
        .save();
    let log = world.log(Server::Pw);

    let output =
        world.run(&mut world.wrapper("long", &["-p", "2201", "longuser@localhost", "true"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    log.assert_counts(&[("Accepted password for longuser", 1)]);
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_84_keyboard_interactive_prompt_of_the_minimum_client_has_no_prefix() {
    let env = E2eEnv::require();
    let world = World::new(&env);

    let output =
        world.run(&mut world.wrapper("router", &["-p", "2202", "admin@localhost", "true"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(world.store().count("read", "router"), 1);
    let prompts = record(&world, Server::Ki);
    if env.client == Client::OpenSsh84 {
        // C-08: 8.4p1 shows the server's prompt as it is; newer clients add `(user@host) `.
        assert!(
            prompts.iter().all(|p| !p.prompt.starts_with('(')),
            "8.4p1 prompts must carry no `(user@host) ` prefix: {prompts:?}"
        );
    }
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_85_prompt_fixtures_are_recorded_for_both_servers() {
    let env = E2eEnv::require();
    let world = World::new(&env);

    for server in [Server::Pw, Server::Ki] {
        let prompts = record_fixture(&world, server);

        assert!(
            prompts
                .iter()
                .all(|p| p.prompt.to_lowercase().contains("password")),
            "{}: every prompt of a password login asks for the password: {prompts:?}",
            server.name()
        );
    }
}

const BOUND_ONLY: &str = "[[host]]\nmatch = \"admin@localhost\"\nentry = \"router\"\n";

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_142_generic_mode_releases_to_a_bound_destination() {
    let env = E2eEnv::require();
    let world = World::new(&env);
    let log = world.log(Server::Pw);
    // `generic` writes a catch-all config; the scenario needs the single bound rule instead.
    let mut cmd = world.generic(
        "router",
        "scp",
        &["-P", "2201", "/etc/hostname", "admin@localhost:/tmp/x"],
    );
    // Order matters: this must follow `generic`, which writes the catch-all config. Swapped,
    // the scenario would silently run against the catch-all rule.
    world.write_config(BOUND_ONLY);

    let output = world.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    log.assert_counts(&[("Accepted password for admin", 1)]);
    assert_eq!(world.store().count("read", "router"), 1);
}

fn assert_explain_destination(world: &World, ssh_config: Option<&Path>, args: &str, want: &str) {
    let words: Vec<&str> = args.split_whitespace().collect();
    let output = world.run(&mut world.explain(ssh_config, &words));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        stdout.starts_with(&format!("destination: {want}\n")),
        "args `{args}`: expected destination {want}, got:\n{stdout}"
    );
}

/// A world with the catch-all rule, for the SC-143 rows.
fn sc143_world(env: &E2eEnv) -> World {
    let world = World::new(env);
    world.catch_all_config("router");
    world
}

// SC-143 row 1: the hostname is lowercased by `ssh -G`, the user keeps its case (C-17)
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_143_row_1_explain_lowercases_the_hostname_as_resolved_by_ssh_g() {
    let env = E2eEnv::require();
    let world = sc143_world(&env);

    assert_explain_destination(&world, None, "-p 2201 ADMIN@LocalHost", "ADMIN@localhost");
}

// SC-143 row 2: a Host alias resolves to its Hostname and User; HostKeyAlias is not shown (A-34)
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_143_row_2_explain_resolves_a_host_alias_to_its_hostname_and_user() {
    let env = E2eEnv::require();
    let world = sc143_world(&env);
    let alias_config = world.ssh_config_file(
        "Host myalias\n    Hostname 127.0.0.1\n    User admin\n    HostKeyAlias other\n",
    );

    assert_explain_destination(&world, Some(&alias_config), "myalias", "admin@127.0.0.1");
}

// SC-143 row 3: CanonicalizeHostname appends the canonical domain (needs name resolution)
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_143_row_3_explain_shows_the_canonicalised_hostname() {
    let env = E2eEnv::require();
    let world = sc143_world(&env);
    e2e_common::require_resolvable("target.e2e.test");

    assert_explain_destination(
        &world,
        None,
        "-o CanonicalizeHostname=yes -o CanonicalDomains=e2e.test admin@target",
        "admin@target.e2e.test",
    );
}

// SC-143 row 4: an at sign inside the -l value stays part of the user
#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_143_row_4_explain_keeps_an_at_sign_in_the_login_name() {
    let env = E2eEnv::require();
    let world = sc143_world(&env);

    assert_explain_destination(
        &world,
        None,
        "-l alice@corp localhost",
        "alice@corp@localhost",
    );
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_154_generic_mode_delegates_an_unbound_destination() {
    let env = E2eEnv::require();
    let world = World::new(&env);
    let jump_askpass = world.script("jump-askpass", "printf 'jump-pw-1\\n'");
    let log = world.log(Server::Jump);
    let mut cmd = world.generic(
        "router",
        "ssh",
        &["-p", "2203", "jumpuser@localhost", "true"],
    );
    // Order matters: this must follow `generic`, which writes the catch-all config. Swapped,
    // the scenario would silently run against the catch-all rule.
    world.write_config(BOUND_ONLY);
    cmd.env("SSH_ASKPASS", jump_askpass);

    let output = world.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(
        stderr_of(&output).contains("not bound to jumpuser@localhost"),
        "{}",
        stderr_of(&output)
    );
    log.assert_counts(&[("Accepted password for jumpuser", 1)]);
    assert_eq!(world.store().count("read", "router"), 0);
}

#[test]
#[ignore = "needs the E2E sshd container: NYCKEL_E2E=1 and `e2e/run.sh up`"]
fn sc_155_mapping_mode_checks_the_host_at_the_prompt() {
    let env = E2eEnv::require();
    let world = World::new(&env);
    world.catch_all_config("router");
    let log = world.log(Server::Pw);

    let output = world.run(&mut world.mapping(&["-p", "2201", "admin@localhost", "echo", "ok"]));

    assert_eq!(output.stdout, b"ok\n", "{}", stderr_of(&output));
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    log.assert_counts(&[("Accepted password for admin", 1)]);
    assert_eq!(world.store().count("read", "router"), 1);
}

#[test]
fn the_environment_check_names_what_is_missing() {
    let none = |_: &str| None;
    let only_flag = |name: &str| (name == "NYCKEL_E2E").then(|| "1".to_owned());
    let all_but_client = |name: &str| match name {
        "NYCKEL_E2E" => Some("1".to_owned()),
        "E2E_LOG_DIR" => Some("/logs".to_owned()),
        "E2E_SSH_CONFIG" => Some("/cfg".to_owned()),
        "NYCKEL_E2E_CLIENT" => Some("openssh-9".to_owned()),
        _ => None,
    };

    let disabled = E2eEnv::from_lookup(none).unwrap_err();
    let no_logs = E2eEnv::from_lookup(only_flag).unwrap_err();
    let bad_client = E2eEnv::from_lookup(all_but_client).unwrap_err();

    assert_eq!(disabled, "NYCKEL_E2E=1 is not set");
    assert_eq!(no_logs, "E2E_LOG_DIR is not set");
    assert!(
        bad_client.contains("`distro`, `openssh-8.4p1`"),
        "{bad_client}"
    );
}

#[test]
fn the_environment_defaults_to_the_distribution_client_and_no_fixture_directory() {
    let lookup = |name: &str| match name {
        "NYCKEL_E2E" => Some("1".to_owned()),
        "E2E_LOG_DIR" => Some("/logs".to_owned()),
        "E2E_SSH_CONFIG" => Some("/cfg".to_owned()),
        "E2E_KEY_DIR" => Some("/keys".to_owned()),
        _ => None,
    };

    let env = E2eEnv::from_lookup(lookup).unwrap();

    assert_eq!(env.client, Client::Distro);
    assert_eq!(env.record_dir, None);
    assert_eq!(env.log_dir.to_str(), Some("/logs"));
    assert_eq!(env.key_dir.to_str(), Some("/keys"));
}

#[test]
fn client_versions_are_read_from_the_banner() {
    use e2e_common::version_of;

    assert_eq!(
        version_of("OpenSSH_8.4p1, OpenSSL 1.1.1w").as_deref(),
        Some("8.4p1")
    );
    assert_eq!(
        version_of("OpenSSH_9.6p1 Ubuntu-3ubuntu13.14, OpenSSL 3.0.13").as_deref(),
        Some("9.6p1")
    );
    assert_eq!(version_of("dropbear v2022.83"), None);
    assert_eq!(version_of("OpenSSH_, x"), None);
}

#[test]
fn the_container_gives_admin_the_canary_as_password() {
    // The suite's wrong-password scenarios rely on `router` = canary being right for `admin`.
    let dockerfile = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/e2e/Dockerfile"))
        .expect("read e2e/Dockerfile");

    assert!(
        dockerfile.contains(&format!("admin:{CANARY}")),
        "e2e/Dockerfile"
    );
}
