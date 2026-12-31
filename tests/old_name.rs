//! The old name of the project after the rename: it appears only where the allow-list of
//! `reqs/rename-nyckel.md` puts it (FR-254), and the variables of the old program neither leave
//! nor steer this one (BR-51).
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use common::op_guard::clear_env;
use common::{ORIG_ASKPASS_EXE, Sandbox, invocations, run, stderr_of};

const ROUTER_RULE: &str = "[[host]]\nmatch = \"myhost\"\nentry = \"router\"\n";

// SC-238
#[test]
fn the_wrapper_sets_only_new_variables() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.nyckel(&["--pass", "router", "myhost"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let env = sandbox.record_list("env");
    for name in ["NYCKEL_ENTRY", "NYCKEL_WRAPPER_PID", "NYCKEL_WRAPPER_START"] {
        let prefix = format!("{name}=");
        assert!(
            env.iter().any(|var| var.starts_with(&prefix)),
            "{name} is missing: {env:?}"
        );
    }
    assert!(
        !env.iter().any(|var| var.starts_with("SSH_PASS_")),
        "{env:?}"
    );
}

// SC-239
#[test]
fn old_variables_do_not_select_askpass_mode() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);
    let mut cmd = sandbox.nyckel(&["myhost"]);
    // With the original askpass, a run that takes `myhost` for a prompt opens no terminal.
    cmd.env("SSH_PASS_ENTRY", "router")
        .env("SSH_PASS_ORIG_ASKPASS", ORIG_ASKPASS_EXE);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(output.stdout, b"", "myhost was answered as a prompt");
    assert_eq!(invocations(&sandbox), ["V", "G", "connect"]);
    assert_eq!(sandbox.fake_store().count("read", "router"), 0);
}

/// Where the old name may stand in a file.
enum Allow {
    /// Inside this exact text, with this number of matches in the file.
    Text(&'static str, usize),
    /// In the plan section that starts with this text, up to the next plan heading.
    Section(&'static str),
    WholeFile,
}

/// The allow-list of the spec.
const ALLOW_LIST: &[(&str, Allow)] = &[
    (
        "REQS.md",
        Allow::Text("or use `sshpass`, which exposes the password", 1),
    ),
    (
        "REQS.md",
        Allow::Text("Until revision 3.3 the project was called ssh-pass", 1),
    ),
    (
        "FEATURES.md",
        Allow::Text(
            "- Name: `nyckel` (decided 2026-12-29), because `ssh-pass` is close to `sshpass`.",
            2,
        ),
    ),
    // Before the branch names, so that their counts leave the section out.
    (
        "PLAN.md",
        Allow::Section("## Plan: Rename ssh-pass to nyckel"),
    ),
    ("PLAN.md", Allow::Text("feat/ssh-pass-v0.1", 3)),
    ("PLAN.md", Allow::Text("feat/ssh-pass-v0.3", 2)),
    ("PLAN.md", Allow::Text("fix/ssh-pass-v0.3-low-findings", 2)),
    ("PLAN.md", Allow::Text("for the old `ssh-pass` file", 1)),
    ("reqs/rename-nyckel.md", Allow::WholeFile),
    (
        "reqs/pick-unmatched.md",
        Allow::Text("Given only the `ssh-pass` file", 1),
    ),
    (
        "reqs/pick-unmatched.md",
        Allow::Text("apply only to an ssh-pass file", 1),
    ),
    (
        "reqs/pick-unmatched.md",
        Allow::Text("ssh-pass reads the changed file too", 1),
    ),
    (
        "reqs/index.md",
        Allow::Text("Rename the project from ssh-pass to nyckel", 1),
    ),
    (
        "src/backend/onepassword/tests.rs",
        Allow::Text("\"SSH_PASSWORD\"", 2),
    ),
    ("src/backend/mod.rs", Allow::Text("\"ssh-pass\"", 1)),
    ("src/config.rs", Allow::Text("\"ssh-pass\"", 1)),
    (
        "src/error.rs",
        Allow::Text(
            "; it is still stored under the old name ssh-pass: run 'nyckel migrate'",
            1,
        ),
    ),
    (
        "src/cli.rs",
        Allow::Text("copy the entries stored by ssh-pass", 1),
    ),
    ("tests/common/mod.rs", Allow::Text("\"ssh-pass\"", 1)),
    ("tests/native_keychain.rs", Allow::Text("\"ssh-pass\"", 1)),
    (
        "tests/native_secret_service.rs",
        Allow::Text("\"ssh-pass\"", 1),
    ),
    ("tests/old_name.rs", Allow::WholeFile),
    ("docs/upgrading.md", Allow::WholeFile),
    (
        "docs/SUMMARY.md",
        Allow::Text("[Upgrading from ssh-pass]", 1),
    ),
    (
        "docs/installation.md",
        Allow::Text("[Upgrading from ssh-pass]", 1),
    ),
    ("README.md", Allow::Text("[Upgrading from ssh-pass]", 1)),
    (
        "docs/command-line.md",
        Allow::Text("copy the entries stored by ssh-pass", 1),
    ),
    (
        "docs/configuration.md",
        Allow::Text("~/.config/ssh-pass/config.toml", 1),
    ),
    (
        "docs/troubleshooting.md",
        Allow::Text("it is still stored under the old name ssh-pass", 1),
    ),
];

/// The byte ranges of `ssh[-_]?pass` in `line`, without regard to case.
fn old_name_matches(line: &str) -> Vec<(usize, usize)> {
    let lower = line.to_ascii_lowercase();
    lower
        .match_indices("ssh")
        .filter_map(|(start, ssh)| {
            let rest = &lower[start + ssh.len()..];
            let tail = rest.strip_prefix(['-', '_']).unwrap_or(rest);
            let tail = tail.strip_prefix("pass")?;
            Some((start, lower.len() - tail.len()))
        })
        .collect()
}

fn lies_inside(line: &str, text: &str, (start, end): (usize, usize)) -> bool {
    line.match_indices(text)
        .any(|(at, _)| at <= start && end <= at + text.len())
}

/// Adds to `problems` every match in `content` that no row of `file` allows, and every row of
/// `file` that does not have its matches.
fn check_file(file: &str, content: &str, problems: &mut Vec<String>) {
    let rows: Vec<&Allow> = ALLOW_LIST
        .iter()
        .filter(|(path, _)| *path == file)
        .map(|(_, allow)| allow)
        .collect();
    let mut found = vec![0_usize; rows.len()];
    let mut section = None;
    for (number, line) in content.lines().enumerate() {
        if line.starts_with("## Plan:") {
            section = Some(line);
        }
        for range in old_name_matches(line) {
            let row = rows.iter().position(|allow| match allow {
                Allow::Text(text, _) => lies_inside(line, text, range),
                Allow::Section(head) => section.is_some_and(|line| line.starts_with(head)),
                Allow::WholeFile => true,
            });
            match row {
                Some(row) => found[row] += 1,
                None => problems.push(format!("{file}:{}: {}", number + 1, line.trim())),
            }
        }
    }
    for (allow, found) in rows.iter().zip(found) {
        match allow {
            Allow::Text(text, count) if found != *count => problems.push(format!(
                "{file}: `{text}` has {found} matches, the list says {count}"
            )),
            Allow::Section(head) if found == 0 => {
                problems.push(format!("{file}: section `{head}` matches nothing"));
            }
            Allow::WholeFile if found == 0 => {
                problems.push(format!("{file}: the whole-file row matches nothing"));
            }
            Allow::Text(..) | Allow::Section(_) | Allow::WholeFile => {}
        }
    }
}

fn tracked_files(root: &Path) -> Vec<String> {
    let mut git = Command::new("git");
    // A system PATH only (NFR-21); HOME holds `safe.directory` where CI needs it.
    clear_env(&mut git)
        .env("PATH", "/usr/bin:/bin")
        .envs(std::env::var_os("HOME").map(|home| ("HOME", home)))
        .args(["ls-files", "-z"])
        .current_dir(root);
    let output = run(&mut git);
    assert!(output.status.success(), "{}", stderr_of(&output));
    String::from_utf8(output.stdout)
        .expect("tracked paths are UTF-8")
        .split_terminator('\0')
        .map(str::to_owned)
        .collect()
}

// SC-236
#[test]
fn the_old_name_appears_only_on_the_allow_list() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = tracked_files(root);
    let mut problems = Vec::new();

    for file in &files {
        if !old_name_matches(file).is_empty() {
            problems.push(format!("{file}: the path holds the old name"));
        }
        let content = fs::read(root.join(file)).expect("a tracked file is readable");
        check_file(file, &String::from_utf8_lossy(&content), &mut problems);
    }
    for (path, _) in ALLOW_LIST {
        if !files.iter().any(|file| file == path) {
            problems.push(format!("{path}: listed, but not a tracked file"));
        }
    }

    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
