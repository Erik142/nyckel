//! `nyckel --eval` (FR-247 to FR-251, BR-49, NFR-26) and the pass-through of a command of a
//! wrapper (FR-252, BR-50): SC-215 to SC-232 of `reqs/shell-setup.md`.
#![cfg(feature = "test-backend")]

mod common;
mod shell_setup_support;

use std::process::Stdio;

use common::{CANARY, Sandbox, guarded, invocations, nyckel_exe, stderr_of, stdout_of};
use shell_setup_support::terminal::run_on_terminal;
use shell_setup_support::*;

// SC-215
#[test]
fn eval_prints_the_setup_code_of_each_shell() {
    for shell in SHELL_NAMES {
        let output = eval_output(shell, false);

        assert_eq!(output.status.code(), Some(0), "{shell}");
        assert_eq!(stdout_of(&output), block(shell, false), "{shell}");
        assert_eq!(stderr_of(&output), "", "{shell}");
    }
}

// SC-216
#[test]
fn eval_no_git_leaves_out_every_git_line() {
    for shell in SHELL_NAMES {
        let output = eval_output(shell, true);

        assert_eq!(output.status.code(), Some(0), "{shell}");
        assert_eq!(stdout_of(&output), block(shell, true), "{shell}");
        assert!(!stdout_of(&output).contains("GIT_"), "{shell}");
        assert_eq!(stderr_of(&output), "", "{shell}");
    }
}

// SC-217
#[test]
fn eval_reads_no_config_and_no_backend_and_starts_no_program() {
    let sandbox = Sandbox::new();
    sandbox.write_config("this is not toml [");
    let mut cmd = sandbox.nyckel(&["--eval", "bash"]);
    cmd.env("PATH", sandbox.bin_dir());

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_nothing_started(&sandbox, "--eval bash");
}

#[test]
fn eval_fails_with_status_one_when_stdout_cannot_be_written() {
    let sandbox = Sandbox::new();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut cmd = sandbox.nyckel(&["--eval", "zsh"]);
    cmd.stdout(writer).stderr(Stdio::null());

    let status = guarded(&mut cmd).status().unwrap();

    assert_eq!(status.code(), Some(1));
}

// SC-218
#[test]
fn eval_usage_errors_write_nothing_to_stdout() {
    for (args, reason, hidden) in E_82 {
        let sandbox = Sandbox::new();

        let output = sandbox.run(&mut sandbox.nyckel(args));

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert_eq!(output.stdout, b"", "{args:?}");
        let start = format!("nyckel: {reason}\n");
        assert!(stderr.starts_with(&start), "{args:?}: {stderr}");
        assert!(hidden.is_empty() || !stderr.contains(hidden), "{args:?}");
        assert_nothing_started(&sandbox, reason);
    }
}

// SC-219
#[test]
fn eval_alone_is_not_a_prompt_under_nyckel_entry() {
    let sandbox = Sandbox::new();
    let mut cmd = wrapped(&sandbox, &["--eval"], "");
    // Where askpass mode would hand a prompt that is not a password prompt.
    let original = sandbox.bin_dir().join("orig-askpass");
    cmd.env("NYCKEL_ENTRY", "router")
        .env("NYCKEL_ORIG_ASKPASS", original);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    assert_eq!(output.stdout, b"");
    assert_nothing_started(&sandbox, "--eval");
}

// SC-220
#[test]
fn help_names_the_eval_form() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.nyckel(&["--help"]));

    assert!(stdout_of(&output).contains("--eval <fish|bash|zsh> [--no-git]"));
}

// SC-221
#[test]
fn eval_code_routes_ssh_scp_and_sftp_in_real_shells() {
    for shell in installed_shells() {
        let sandbox = Sandbox::new();
        install_stubs(&sandbox);
        let script = format!("{}\nssh \"a b\" -v\nscp f h:\nsftp h\n", shell.setup(false));

        run_clean(&sandbox, &mut shell.command(&sandbox, &script), shell.name);

        let expected: [&[&str]; 3] = [
            &["nyckel", "--ssh", "a b", "-v"],
            &["scp", "-S", "nyckel", "f", "h:"],
            &["sftp", "-S", "nyckel", "h"],
        ];
        assert_eq!(stub_calls(&sandbox), expected, "{}", shell.name);
    }
}

// SC-222
#[test]
fn eval_code_exports_the_variables_to_child_processes() {
    for shell in installed_shells() {
        let sandbox = Sandbox::new();
        let script = format!("{}\n/usr/bin/env\n", shell.setup(false));

        let env = child_env(&sandbox, &mut shell.command(&sandbox, &script), shell.name);

        let value = |name| value_of(&env, name);
        assert_eq!(value("RSYNC_RSH"), Some("nyckel --ssh"), "{}", shell.name);
        assert_eq!(
            value("GIT_SSH_COMMAND"),
            Some("nyckel --ssh"),
            "{}",
            shell.name
        );
        assert_eq!(value("GIT_SSH_VARIANT"), Some("ssh"), "{}", shell.name);
        assert_eq!(value("GIT_SSH"), None, "{}", shell.name);
    }
}

// SC-223
#[test]
fn eval_code_keeps_variables_that_are_already_set() {
    for shell in installed_shells() {
        let names = ["RSYNC_RSH", "GIT_SSH_COMMAND", "GIT_SSH"];
        for (name, given) in names.iter().flat_map(|n| [(n, "mine -x"), (n, "")]) {
            assert_kept(&shell, name, given);
        }
    }
}

// SC-224
#[test]
fn eval_code_leaves_status_zero_in_real_shells() {
    let preset = [
        None,
        Some("RSYNC_RSH"),
        Some("GIT_SSH_COMMAND"),
        Some("GIT_SSH"),
        Some("GIT_SSH_VARIANT"),
    ];
    for shell in installed_shells() {
        for (name, no_git) in preset.iter().flat_map(|n| [(n, false), (n, true)]) {
            assert_status_zero(&shell, *name, no_git);
        }
    }
}

// SC-225
#[test]
fn eval_code_parses_when_an_alias_exists() {
    for shell in ["bash", "zsh"].into_iter().filter_map(shell) {
        let sandbox = Sandbox::new();
        install_stubs(&sandbox);
        let expand = if shell.name == "bash" {
            "shopt -s expand_aliases"
        } else {
            ":"
        };
        let script = format!(
            "{expand}\nalias ssh='echo alias' scp='echo alias' sftp='echo alias'\nset -eu\n\
             {}\necho \"status=$?\"\nunalias ssh scp sftp\nssh h\nscp f h:\nsftp h\n",
            shell.setup(false)
        );

        let output = run_clean(&sandbox, &mut shell.command(&sandbox, &script), shell.name);

        assert_eq!(stdout_of(&output), "status=0\n", "{}", shell.name);
        let expected: [&[&str]; 3] = [
            &["nyckel", "--ssh", "h"],
            &["scp", "-S", "nyckel", "f", "h:"],
            &["sftp", "-S", "nyckel", "h"],
        ];
        assert_eq!(stub_calls(&sandbox), expected, "{}", shell.name);
    }
}

// SC-226
#[test]
fn ssh_under_a_generic_wrapper_passes_through_for_a_host_without_a_rule() {
    let sandbox = Sandbox::new();
    good_and_pick(&sandbox);
    let inner = ["--ssh", "admin@evil"];

    let cmd = under_runner(&sandbox, &inner, "admin@evil's password: ");

    let output = run_on_terminal(&sandbox, cmd);

    assert_no_picker(&sandbox);
    assert_delegated(&sandbox, &output, "other");
    let stderr = stderr_of(&output);
    assert!(stderr.contains(&not_bound("admin@evil")), "{stderr}");
}

// SC-227
#[test]
fn ssh_under_a_generic_wrapper_does_not_take_another_rules_entry() {
    let forms: [&[&str]; 2] = [&["--ssh", "admin@y"], &["-p", "22", "admin@y"]];
    for inner in forms {
        let sandbox = Sandbox::new();
        sandbox.write_config(
            "[[host]]\nmatch = \"admin@good\"\nentry = \"router\"\n\
             [[host]]\nmatch = \"admin@y\"\nentry = \"y\"\n",
        );
        sandbox.fake_store().configure().entry("y", HELD).save();

        let output = sandbox.run(&mut under_runner(&sandbox, inner, "admin@y's password: "));

        assert_delegated(&sandbox, &output, "y");
        let stderr = stderr_of(&output);
        assert!(
            stderr.contains(&not_bound("admin@y")),
            "{inner:?}: {stderr}"
        );
    }
}

// SC-228
#[test]
fn ssh_under_a_generic_wrapper_gets_the_wrapper_entry_for_its_bound_host() {
    let sandbox = Sandbox::new();
    good_and_pick(&sandbox);
    let inner = ["--ssh", "admin@good"];

    let cmd = under_runner(&sandbox, &inner, "admin@good's password: ");

    let output = run_on_terminal(&sandbox, cmd);

    assert_no_picker(&sandbox);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(answer(&sandbox), CANARY);
    // Passed through: a nyckel that selected the entry itself would add an ssh option.
    assert_eq!(sandbox.record_list("argv"), ["admin@good"]);
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
    assert_eq!(sandbox.fake_store().count("read", "other"), 0);
}

// SC-229
#[test]
fn nyckel_as_the_generic_command_itself_passes_through() {
    let sandbox = Sandbox::new();
    good_and_default(&sandbox);
    let args = [
        "--pass",
        "router",
        "--",
        nyckel_exe(),
        "--ssh",
        "admin@evil",
    ];

    let output = sandbox.run(&mut wrapped(&sandbox, &args, "admin@evil's password: "));

    assert_delegated(&sandbox, &output, "other");
}

// SC-230
#[test]
fn nyckel_started_by_ssh_still_selects_its_own_entry() {
    let outers: [&[&str]; 3] = [
        &["--pass", "router", "admin@good"],
        &["admin@good"],
        &["--pass", "router", "--", "ssh-runner", "admin@good"],
    ];
    for args in outers {
        let sandbox = Sandbox::new();
        sandbox.write_config(
            "[[host]]\nmatch = \"admin@good\"\nentry = \"router\"\n\
             [[host]]\nmatch = \"jump@j\"\nentry = \"jump\"\n",
        );
        sandbox.fake_store().configure().entry("jump", HELD).save();
        let proxy = format!("exec '{}' --ssh jump@j", nyckel_exe());
        sandbox.install_script("proxy", &proxy);
        let mut cmd = wrapped(&sandbox, args, "");
        cmd.env_remove("FAKE_SSH_PROMPT")
            .env("FAKE_SSH_CHILD", sandbox.bin_dir().join("proxy"))
            .env("FAKE_SSH_CHILD_PROMPT", "jump@j's password: ");

        let output = sandbox.run(&mut cmd);

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {stderr}");
        let recorded = String::from_utf8(sandbox.record_in("child", "answer")).unwrap();
        assert_eq!(recorded.trim_end(), HELD, "{args:?}: {stderr}");
    }
}

// SC-231
#[test]
fn stale_wrapper_variables_do_not_change_mapping_mode() {
    let gone = i32::MAX.to_string();
    // This test process is alive and an ancestor of nyckel, but its start time is not "1".
    let reused = std::process::id().to_string();
    for pid in [gone, reused] {
        let sandbox = Sandbox::new();
        sandbox.write_config("[[host]]\nmatch = \"*@h\"\nentry = \"router\"\n");
        let mut cmd = wrapped(&sandbox, &["--ssh", "h"], "u@h's password: ");
        cmd.env("NYCKEL_WRAPPER_PID", &pid)
            .env("NYCKEL_WRAPPER_START", "1");

        let output = sandbox.run(&mut cmd);

        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        let env = sandbox.record_list("env");
        assert_eq!(value_of(&env, "NYCKEL_ENTRY"), Some("router"), "{pid}");
        assert_eq!(answer(&sandbox), CANARY, "{pid}");
    }
}

// SC-232
#[test]
fn dry_run_and_explain_under_a_generic_wrapper_report_pass_through() {
    const REPORT: &str = "rule: none (pass-through)\nentry: none\n";
    for command in ["--dry-run", "explain"] {
        let sandbox = Sandbox::new();
        good_and_default(&sandbox);
        let shown = sandbox.bin_dir().join("ssh").display().to_string();

        let output = sandbox.run(&mut under_runner(&sandbox, &[command, "h"], ""));

        let tail = match command {
            "explain" => String::new(),
            _ => format!("command: {shown} h\n"),
        };
        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        assert_eq!(stdout_of(&output), format!("{REPORT}{tail}"), "{command}");
        assert!(
            !invocations(&sandbox).contains(&"G".to_owned()),
            "{command}"
        );
    }
}

// BR-50: the debug line names the wrapper
#[test]
fn v_under_a_generic_wrapper_names_the_wrapper_it_passes_through_for() {
    let sandbox = Sandbox::new();
    good_and_default(&sandbox);

    let output = sandbox.run(&mut under_runner(&sandbox, &["-v", "--ssh", "h"], ""));

    let env = sandbox.record_list("env");
    let pid = value_of(&env, "NYCKEL_WRAPPER_PID").expect("wrapper pid");
    let line = format!("nyckel: debug: pass-through: command of wrapper {pid}\n");
    let stderr = stderr_of(&output);
    assert!(stderr.contains(&line), "{stderr}");
}
