//! The debug lines and reports of pass-through (SC-164, SC-165) and its decision under another
//! nyckel wrapper (SC-167; E-70).
#![cfg(feature = "test-backend")]

mod common;
mod pass_through_support;

use std::fs;
use std::process::Output;

use common::{Sandbox, nyckel_exe, stderr_of, stdout_of};
use pass_through_support::{
    OTHER_RULE, connecting_ssh_started, g_count, has_variable, install_orig_askpass, words,
};

// SC-164
#[test]
fn sc164_v_in_pass_through_writes_the_debug_lines_and_sets_no_variable() {
    for config in [Some(OTHER_RULE), None] {
        let sandbox = Sandbox::new();
        if let Some(text) = config {
            sandbox.write_config(text);
        }

        let output = sandbox.run(&mut sandbox.nyckel(&["-v", "admin@h"]));

        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        let stderr = stderr_of(&output);
        let debug: Vec<&str> = stderr
            .lines()
            .filter(|l| l.starts_with("nyckel: debug: "))
            .collect();
        let expected = expected_debug_lines(&sandbox, config.is_some());
        assert_eq!(debug.len(), expected.len(), "{stderr}");
        for (line, wanted) in debug.iter().zip(&expected) {
            assert!(line.starts_with(wanted.as_str()), "{line} vs {wanted}");
        }
        assert_eq!(debug[1], expected[1], "the whole config line");
        assert!(!has_variable(&sandbox, "NYCKEL_VERBOSE"));
        assert!(!has_variable(&sandbox, "SSH_ASKPASS"));
    }
}

/// The line starts of SC-164 for `-v admin@h` with a one-rule config file or none.
fn expected_debug_lines(sandbox: &Sandbox, config_exists: bool) -> Vec<String> {
    let path = sandbox.config_path().display().to_string();
    let shown = sandbox.bin_dir().join("ssh").display().to_string();
    let mut lines = vec!["nyckel: debug: ssh: ".to_owned()];
    if config_exists {
        lines.push(format!(
            "nyckel: debug: config: {path}: 1 rules, unmatched: ssh"
        ));
        lines.push("nyckel: debug: destination: admin@h".to_owned());
    } else {
        lines.push(format!("nyckel: debug: config: {path}: not found"));
    }
    lines.push("nyckel: debug: rule: none (pass-through)".to_owned());
    lines.push("nyckel: debug: entry: none".to_owned());
    lines.push(format!("nyckel: debug: exec: {shown} admin@h"));
    lines
}

// SC-165 rows 1 to 3
#[test]
fn sc165_explain_and_dry_run_report_pass_through_without_starting_anything() {
    const HEAD: &str = "destination: admin@h\nrule: none (pass-through)\nentry: none\n";
    let rows = [
        ("explain admin@h", ""),
        ("--dry-run admin@h", "command: <S> admin@h\n"),
        (
            "--dry-run --ssh -p 2222 admin@h",
            "command: <S> -p 2222 admin@h\n",
        ),
    ];
    for (args, tail) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config("[[host]]\nmatch = \"admin@x\"\nentry = \"router\"\n");
        let shown = sandbox.bin_dir().join("ssh").display().to_string();

        let output = sandbox.run(&mut sandbox.nyckel(&words(args)));

        let report = format!("{HEAD}{}", tail.replace("<S>", &shown));
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(0), "{args}: {stderr}");
        assert_eq!(stdout_of(&output), report, "{args}");
        assert!(!connecting_ssh_started(&sandbox), "{args}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{args}");
    }
}

// SC-167
#[test]
fn sc167_pass_through_under_a_generic_wrapper_is_decided_by_that_wrappers_binding() {
    let evil = "nyckel: entry 'router' is not bound to admin@evil; prompt delegated";
    let rows = [
        ("admin@good", "canary-7f3a9c", None),
        ("admin@evil", "orig-answer", Some(evil)),
    ];
    for (dest, answer, notice) in rows {
        let sandbox = Sandbox::new();
        let output = run_nested(&sandbox, dest);

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(0), "{dest}: {stderr}");
        let env = sandbox.record_list("env");
        assert!(env.contains(&"NYCKEL_ENTRY=router".to_owned()), "{dest}");
        assert!(
            env.contains(&"SSH_ASKPASS_REQUIRE=force".to_owned()),
            "{dest}"
        );
        let recorded = String::from_utf8(sandbox.record("answer")).unwrap();
        assert_eq!(recorded.trim_end(), answer, "{dest}");
        match notice {
            Some(line) => assert!(stderr.contains(line), "{dest}: {stderr}"),
            None => assert_eq!(stderr, "", "{dest}"),
        }
        assert_eq!(g_count(&sandbox), 1, "{dest}");
    }
}

/// `nyckel --pass router -- ssh-runner --exe <nyckel> --set XDG_CONFIG_HOME=<empty> --ssh
/// <dest>`: the inner nyckel finds no config file and passes through under the outer wrapper.
fn run_nested(sandbox: &Sandbox, dest: &str) -> Output {
    let orig = install_orig_askpass(sandbox);
    sandbox.write_config("[[host]]\nmatch = \"admin@good\"\nentry = \"router\"\n");
    let empty = sandbox.home_dir().join("empty");
    fs::create_dir(&empty).unwrap();
    let set = format!("XDG_CONFIG_HOME={}", empty.display());
    let mut cmd = sandbox.nyckel(&[
        "--pass",
        "router",
        "--",
        "ssh-runner",
        "--exe",
        nyckel_exe(),
        "--set",
        &set,
        "--ssh",
        dest,
    ]);
    cmd.env("SSH_ASKPASS", orig)
        .env("FAKE_SSH_PROMPT", "admin@good's password: ");
    sandbox.run(&mut cmd)
}
