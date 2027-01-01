//! Which prompts of a pick run open the picker: none but password prompts (FR-309), and those of the
//! `ssh` for a jump host too (BR-71). And the rule that is shown after a release (FR-313, BR-76).
#![cfg(feature = "test-backend")]

mod common;
mod pick_support;

use std::fs;
use std::process::Command;

use common::pty::Pty;
use common::{CANARY, Sandbox, stderr_of, stdout_of};
use pick_support::{
    OTHER_SECRET, PASSWORD_PROMPT, PICK_CONFIG, Pick, PickWorld, finish, wait_for_count,
};

/// What the `ssh` for the jump host asks.
const JUMP_PROMPT: &str = "(admin@jump) Password: ";

// SC-345
#[test]
fn other_prompts_never_open_the_picker() {
    for prompt in [
        "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
        "Enter passphrase for key '/home/a/.ssh/id_ed25519': ",
        "(admin@h) Verification code: ",
        "New password: ",
    ] {
        let world = PickWorld::new(Sandbox::new());
        world.plan(&[Pick::Entry("router")]);
        let mut pty = world.on_terminal_with_stderr(&world.nyckel(&["admin@h"], prompt));

        wait_for_count(&pty, prompt, 1);
        pty.send("typed\n");
        finish(&mut pty);

        assert_eq!(world.sandbox.record("answer"), b"typed", "{prompt}");
        assert_eq!(world.stderr(), [""; 0], "{prompt}");
        assert_eq!(world.picker_starts(), 0, "{prompt}");
        world.assert_no_read();
        world.assert_original_askpass_unused();
    }
}

// SC-345, the prompts with a hint
#[test]
fn prompts_with_a_hint_go_to_the_program_of_ssh_askpass() {
    for hint in ["confirm", "none"] {
        let world = PickWorld::new(Sandbox::new());
        world.plan(&[Pick::Entry("router")]);
        let prompts = format!("{PASSWORD_PROMPT}\t{hint}");
        let mut pty = world.on_terminal_with_stderr(&world.nyckel(&["admin@h"], &prompts));

        finish(&mut pty);

        let asked = world.sandbox.record_in("orig", "argv1");
        assert_eq!(asked, PASSWORD_PROMPT.as_bytes(), "{hint}");
        let given = world.sandbox.record_in("orig", "prompt_var");
        assert_eq!(given, hint.as_bytes());
        assert_eq!(world.sandbox.record("answer"), b"orig-answer", "{hint}");
        assert_eq!(pty.output(), "", "{hint}");
        assert_eq!(world.stderr(), [""; 0], "{hint}");
        assert_eq!(world.picker_starts(), 0, "{hint}");
        world.assert_no_read();
    }
}

/// `nyckel admin@<target>`, whose `ssh` first starts another one for the jump host, as `-J` does.
fn through_jump_host(world: &PickWorld, target: &str, jump: &str) -> Command {
    let mut cmd = world.nyckel(&[&format!("admin@{target}")], PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_CHILD", world.sandbox.bin_dir().join("ssh"))
        .env("FAKE_SSH_CHILD_ARGS", format!("-l admin -W h:22 {jump}"))
        .env("FAKE_SSH_CHILD_PROMPTS", JUMP_PROMPT);
    cmd
}

/// The host that the picker showed at start number `start`.
fn host_in_picker(world: &PickWorld, start: usize) -> String {
    let input = world.picker_input(start);
    let host = input.iter().find_map(|line| line.strip_prefix("\thost: "));
    host.unwrap().to_owned()
}

// SC-346
#[test]
fn a_jump_host_gets_its_own_picker() {
    let world = PickWorld::new(Sandbox::new());
    world.plan(&[Pick::Entry("router"), Pick::Entry("other")]);

    let cmd = through_jump_host(&world, "h", "jump");
    finish(&mut world.on_terminal_with_stderr(&cmd));

    assert_eq!(world.picker_starts(), 2);
    assert_eq!(host_in_picker(&world, 1), "jump");
    assert_eq!(host_in_picker(&world, 2), "h");
    let for_jump = world.sandbox.record_in("child", "askpass_stdout");
    assert_eq!(for_jump, format!("{CANARY}\n").as_bytes());
    let for_target = world.sandbox.record("askpass_stdout");
    assert_eq!(for_target, format!("{OTHER_SECRET}\n").as_bytes());
    let store = world.sandbox.fake_store();
    for entry in ["router", "other"] {
        assert_eq!(store.count("read", entry), 1, "{entry}");
    }
    assert_eq!(world.stderr(), [""; 0]);
    world.assert_original_askpass_unused();
}

// SC-377
#[test]
fn a_jump_host_gets_no_rule() {
    let world = PickWorld::new(Sandbox::new());
    world.plan(&[Pick::Entry("router"), Pick::Entry("other")]);
    let mut pty = world.on_terminal_with_stderr(&through_jump_host(&world, "h", "jump"));

    finish(&mut pty);

    let path = world.sandbox.config_path();
    let intro = format!(
        "nyckel: if this password was right, this rule in {}",
        path.display()
    );
    let rule = "[[host]]\nmatch = \"admin@h\"\nentry = \"other\"\n";
    let expected = format!("{intro} skips the picker:\n{rule}");
    assert_eq!(pty.output().replace("\r\n", "\n"), expected);
}

// SC-347, first row
#[test]
fn a_jump_host_with_a_rule_gets_the_normal_prompt() {
    let world = PickWorld::new(Sandbox::new());
    world.plan(&[Pick::Entry("router")]);
    let cmd = through_jump_host(&world, "h", "other");
    let mut pty = world.on_terminal_with_stderr(&cmd);

    wait_for_count(&pty, JUMP_PROMPT, 1);
    assert_eq!(world.picker_starts(), 0);
    world.assert_no_read();
    pty.send("typed\n");
    finish(&mut pty);

    assert_eq!(world.sandbox.record_in("child", "answer"), b"typed");
    let line = "nyckel: no picker: a rule matches admin@other; prompt delegated";
    assert_eq!(world.stderr(), [line]);
    // The one picker is that of the target.
    assert_eq!(world.picker_starts(), 1);
    assert_eq!(host_in_picker(&world, 1), "h");
    assert_eq!(world.sandbox.fake_store().count("read", "other"), 0);
    world.assert_original_askpass_unused();
}

// SC-347, second row
#[test]
fn a_jump_host_behind_a_matched_target_goes_to_the_program_of_ssh_askpass() {
    let world = PickWorld::new(Sandbox::new());
    world.plan(&[Pick::Entry("router")]);

    let cmd = through_jump_host(&world, "other", "h");
    let mut pty = world.on_terminal_with_stderr(&cmd);
    finish(&mut pty);

    let asked = world.sandbox.record_in("orig", "argv1");
    assert_eq!(asked, JUMP_PROMPT.as_bytes());
    let for_jump = world.sandbox.record_in("child", "answer");
    assert_eq!(for_jump, b"orig-answer");
    let for_target = world.sandbox.record("answer");
    assert_eq!(for_target, OTHER_SECRET.as_bytes());
    assert_eq!(pty.output(), "");
    assert_eq!(world.stderr(), [""; 0]);
    assert_eq!(world.picker_starts(), 0);
    let store = world.sandbox.fake_store();
    assert_eq!(store.count("read", "router"), 0);
    assert_eq!(store.count("read", "other"), 1);
    assert_eq!(world.release_records().len(), 1);
}

/// Chooses `router` for the destination that `ssh -G` names. Returns what the terminal shows.
fn terminal_after_choice(world: &PickWorld, user: &str, hostname: &str) -> String {
    world.plan(&[Pick::Entry("router")]);
    let mut cmd = world.nyckel(&["target"], PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_G_TABLE", format!("target\t{user}\t{hostname}"));
    let mut pty: Pty = world.on_terminal_with_stderr(&cmd);
    finish(&mut pty);

    let answer = world.sandbox.record("answer");
    assert_eq!(answer, CANARY.as_bytes(), "{user} {hostname}");
    assert_eq!(world.stderr(), [""; 0], "{user} {hostname}");
    let config = fs::read_to_string(world.sandbox.config_path()).unwrap();
    assert_eq!(config, PICK_CONFIG, "{user} {hostname}");
    pty.output().replace("\r\n", "\n")
}

// SC-352
#[test]
fn the_rule_after_a_choice_matches_the_host() {
    for (user, hostname) in [("admin", "h"), ("a.b@corp", "FE80::1")] {
        let world = PickWorld::new(Sandbox::new());
        let path = world.sandbox.config_path();

        let shown = terminal_after_choice(&world, user, hostname);

        let intro = format!(
            "nyckel: if this password was right, this rule in {} skips the picker:\n",
            path.display()
        );
        let rule = shown
            .strip_prefix(&intro)
            .unwrap_or_else(|| panic!("{shown:?}"));
        let pattern = format!("{user}@{hostname}");
        let expected = format!("[[host]]\nmatch = \"{pattern}\"\nentry = \"router\"\n");
        assert_eq!(rule, expected);

        world.sandbox.write_config(&format!("{PICK_CONFIG}{rule}"));
        let mut explain = world.sandbox.nyckel(&["explain", "target"]);
        explain.env("FAKE_SSH_G_TABLE", format!("target\t{user}\t{hostname}"));
        let output = world.sandbox.run(&mut explain);
        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        let report = stdout_of(&output);
        // After the option and the three lines of the first rule.
        let named = format!("rule: {}:5 {pattern}\nentry: router\n", path.display());
        assert!(report.contains(&named), "{report}");
    }
}

// SC-352 and BR-76: hosts for which the rule would not work
#[test]
fn no_rule_is_shown_that_would_not_match_the_host() {
    let long = "x".repeat(250);
    for hostname in ["fe80::1%en0", "a@b", long.as_str()] {
        let world = PickWorld::new(Sandbox::new());

        let shown = terminal_after_choice(&world, "admin", hostname);

        assert_eq!(shown, "", "{hostname}");
    }
}
