//! Helpers of the `shell_setup` test crate: the expected code of BR-49, the real shells
//! (NFR-26) and the recording stubs.

pub mod terminal;

use std::env;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output};

use crate::common::{ORIG_ASKPASS_EXE, Sandbox, nyckel_exe, stderr_of, stdout_of};

/// BR-49, copied from `reqs/shell-setup.md`; change it only together with the spec.
pub const FISH_BASE: &str = r#"function ssh; nyckel --ssh $argv; end
function scp; command scp -S nyckel $argv; end
function sftp; command sftp -S nyckel $argv; end
if not set -q RSYNC_RSH
    set -gx RSYNC_RSH "nyckel --ssh"
end
"#;
pub const FISH_GIT: &str = r#"if not set -q GIT_SSH_COMMAND; and not set -q GIT_SSH
    set -gx GIT_SSH_COMMAND "nyckel --ssh"
    set -gx GIT_SSH_VARIANT ssh
end
"#;
pub const SH_BASE: &str = r#"function ssh { nyckel --ssh "$@"; }
function scp { command scp -S nyckel "$@"; }
function sftp { command sftp -S nyckel "$@"; }
[ -n "${RSYNC_RSH+x}" ] || export RSYNC_RSH='nyckel --ssh'
"#;
pub const SH_GIT: &str = r#"if [ -z "${GIT_SSH_COMMAND+x}" ] && [ -z "${GIT_SSH+x}" ]; then
    export GIT_SSH_COMMAND='nyckel --ssh'
    export GIT_SSH_VARIANT=ssh
fi
"#;

pub const SHELL_NAMES: [&str; 3] = ["fish", "bash", "zsh"];

#[derive(Debug, Clone)]
pub struct Shell {
    pub name: &'static str,
    path: PathBuf,
}

/// Searched in the `PATH` of the test process, never put into a sandbox `PATH`: a shell's
/// directory may also hold a real `op`.
fn find(name: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// NFR-26: the shell, or `None` after a `skipped:` line. A shell that
/// `NYCKEL_REQUIRE_SHELLS` names fails the test instead, and so does a missing bash: without
/// any shell the real-shell tests would pass with nothing run.
pub fn shell(name: &'static str) -> Option<Shell> {
    if let Some(path) = find(name) {
        return Some(Shell { name, path });
    }
    let required = env::var("NYCKEL_REQUIRE_SHELLS").unwrap_or_default();
    assert!(
        name != "bash" && !required.split_whitespace().any(|wanted| wanted == name),
        "{name} not found, but it is bash or NYCKEL_REQUIRE_SHELLS names it"
    );
    // Not `eprintln!`: the test harness hides its output when the test passes.
    let line = format!("skipped: {name} not found\n");
    std::io::stderr().write_all(line.as_bytes()).unwrap();
    None
}

pub fn installed_shells() -> Vec<Shell> {
    SHELL_NAMES.into_iter().filter_map(shell).collect()
}

impl Shell {
    /// The line that sources the real output of `nyckel --eval`.
    pub fn setup(&self, no_git: bool) -> String {
        let flag = if no_git { " --no-git" } else { "" };
        match self.name {
            "fish" => format!("$NYCKEL_EXE --eval fish{flag} | source"),
            name => format!(r#"eval "$("$NYCKEL_EXE" --eval {name}{flag})""#),
        }
    }

    /// The shell without user files, running `script` in the sandbox.
    pub fn command(&self, sandbox: &Sandbox, script: &str) -> Command {
        let mut cmd = sandbox.command(&self.path);
        match self.name {
            "fish" => cmd.arg("--no-config"),
            "zsh" => cmd.arg("-f"),
            _ => cmd.args(["--noprofile", "--norc"]),
        };
        cmd.args(["-c", script]).env("NYCKEL_EXE", nyckel_exe());
        cmd
    }
}

/// Runs a script that must succeed without a word on stderr.
pub fn run_clean(sandbox: &Sandbox, cmd: &mut Command, context: &str) -> Output {
    let output = sandbox.run(cmd);
    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(0), "{context}: {stderr}");
    assert_eq!(stderr, "", "{context}");
    output
}

/// Puts recording programs named `nyckel`, `scp` and `sftp` first in `PATH`.
pub fn install_stubs(sandbox: &Sandbox) {
    for name in ["nyckel", "scp", "sftp"] {
        sandbox.install_script(
            name,
            r#"{ printf '%s\n' "${0##*/}" "$@"; echo ---; } >> "$FAKE_SSH_RECORD_DIR/calls""#,
        );
    }
}

/// One `Vec` per stub start: its name, then its arguments.
pub fn stub_calls(sandbox: &Sandbox) -> Vec<Vec<String>> {
    let text = String::from_utf8(sandbox.record("calls")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    lines
        .split(|line| *line == "---")
        .filter(|call| !call.is_empty())
        .map(|call| call.iter().map(|word| (*word).to_owned()).collect())
        .collect()
}

/// The variables that a child process of the shell sees, after `script`.
pub fn child_env(sandbox: &Sandbox, cmd: &mut Command, context: &str) -> Vec<String> {
    let output = run_clean(sandbox, cmd, context);
    stdout_of(&output).lines().map(str::to_owned).collect()
}

pub fn value_of<'a>(env: &'a [String], name: &str) -> Option<&'a str> {
    let prefix = format!("{name}=");
    env.iter().find_map(|line| line.strip_prefix(&prefix))
}

/// `nyckel <outer> <inner...>` with an original askpass and fake-ssh asking `prompt`.
pub fn wrapped(sandbox: &Sandbox, args: &[&str], prompt: &str) -> Command {
    sandbox.install("orig-askpass", ORIG_ASKPASS_EXE);
    let mut cmd = sandbox.nyckel(args);
    cmd.env("SSH_ASKPASS", sandbox.bin_dir().join("orig-askpass"))
        .env("FAKE_SSH_PROMPT", prompt);
    cmd
}

/// `nyckel --pass router -- ssh-runner --exe <nyckel> <inner...>`
pub fn under_runner(sandbox: &Sandbox, inner: &[&str], prompt: &str) -> Command {
    let mut args = vec![
        "--pass",
        "router",
        "--",
        "ssh-runner",
        "--exe",
        nyckel_exe(),
    ];
    args.extend(inner);
    wrapped(sandbox, &args, prompt)
}

pub fn answer(sandbox: &Sandbox) -> String {
    let recorded = String::from_utf8(sandbox.record("answer")).unwrap();
    recorded.trim_end().to_owned()
}

pub const HELD: &str = "held-4e8d1a";

pub fn block(shell: &str, no_git: bool) -> String {
    let (base, git) = match shell {
        "fish" => (FISH_BASE, FISH_GIT),
        _ => (SH_BASE, SH_GIT),
    };
    format!("{base}{}", if no_git { "" } else { git })
}

pub fn eval_output(shell: &str, no_git: bool) -> Output {
    let sandbox = Sandbox::new();
    let mut args = vec!["--eval", shell];
    args.extend(no_git.then_some("--no-git"));
    sandbox.run(&mut sandbox.nyckel(&args))
}

pub fn assert_nothing_started(sandbox: &Sandbox, context: &str) {
    assert!(
        !sandbox.records_dir().join("invocations").exists(),
        "{context}"
    );
    assert!(
        !sandbox.records_dir().join("orig/argv").exists(),
        "{context}"
    );
    assert_eq!(sandbox.fake_store().total_operations(), 0, "{context}");
}

pub const NEEDS_SHELL: &str = "--eval needs a shell: fish, bash or zsh";
pub const TOO_MANY: &str = "--eval takes a shell and at most --no-git";
pub const AFTER_PASS: &str = "--pass cannot be used with --eval";

/// E-82: the arguments, the reason, and the argument that stderr must not repeat.
pub const E_82: [(&[&str], &str, &str); 16] = [
    (&["--eval"], NEEDS_SHELL, ""),
    (&["--eval", "tcsh"], NEEDS_SHELL, "tcsh"),
    (&["--eval", "FISH"], NEEDS_SHELL, "FISH"),
    (&["--eval", ""], NEEDS_SHELL, ""),
    (&["--eval=xx9"], NEEDS_SHELL, "xx9"),
    (&["--eval="], NEEDS_SHELL, ""),
    (&["--eval", "bash", "surplus7"], TOO_MANY, "surplus7"),
    (&["--eval", "bash", "--no-git", "--no-git"], TOO_MANY, ""),
    (&["--eval", "fish", "-v"], TOO_MANY, ""),
    (&["--eval", "zsh", "--dry-run"], TOO_MANY, ""),
    (&["--eval", "zsh", "--pass", "lan5"], TOO_MANY, "lan5"),
    (
        &["-v", "--eval", "bash"],
        "-v cannot be used with --eval",
        "",
    ),
    (
        &["--dry-run", "--eval", "bash"],
        "--dry-run cannot be used with --eval",
        "",
    ),
    (
        &["--dry-run", "-v", "--eval"],
        "--dry-run cannot be used with --eval",
        "",
    ),
    (
        &["--pass", "router", "--eval", "bash"],
        AFTER_PASS,
        "router",
    ),
    (&["--pass=router", "--eval"], AFTER_PASS, "router"),
];

pub fn assert_kept(shell: &Shell, name: &str, given: &str) {
    let sandbox = Sandbox::new();
    let context = format!("{} {name}={given:?}", shell.name);
    let script = format!("{}\n/usr/bin/env\n", shell.setup(false));
    let mut cmd = shell.command(&sandbox, &script);
    cmd.env(name, given);

    let env = child_env(&sandbox, &mut cmd, &context);

    assert_eq!(value_of(&env, name), Some(given), "{context}");
    if name == "RSYNC_RSH" {
        assert_eq!(value_of(&env, "GIT_SSH_VARIANT"), Some("ssh"), "{context}");
        return;
    }
    let other = if name == "GIT_SSH" {
        "GIT_SSH_COMMAND"
    } else {
        "GIT_SSH"
    };
    assert_eq!(value_of(&env, other), None, "{context}");
    assert_eq!(value_of(&env, "GIT_SSH_VARIANT"), None, "{context}");
}

pub fn assert_status_zero(shell: &Shell, preset: Option<&str>, no_git: bool) {
    let sandbox = Sandbox::new();
    let context = format!("{} {preset:?} no_git={no_git}", shell.name);
    let setup = shell.setup(no_git);
    let script = match shell.name {
        "fish" => format!("{setup}\necho status=$status\necho next\n"),
        _ => format!("set -eu\n{setup}\necho \"status=$?\"\necho next\n"),
    };
    let mut cmd = shell.command(&sandbox, &script);
    if let Some(name) = preset {
        cmd.env(name, "x");
    }

    let output = run_clean(&sandbox, &mut cmd, &context);

    assert_eq!(stdout_of(&output), "status=0\nnext\n", "{context}");
}

/// SC-226's config: `router` is bound to `admin@good`, `other` to every other host.
pub fn good_and_default(sandbox: &Sandbox) {
    sandbox.write_config(
        "[[host]]\nmatch = \"admin@good\"\nentry = \"router\"\n\
         [[host]]\nmatch = \"*\"\nentry = \"other\"\n",
    );
    sandbox.fake_store().configure().entry("other", HELD).save();
}

/// SC-226's config with the picker: `router` is bound to `admin@good`, no rule covers another
/// host, and an `fzf` records that it was started.
pub fn good_and_pick(sandbox: &Sandbox) {
    sandbox.write_config(
        "unmatched = \"pick\"\n[[host]]\nmatch = \"admin@good\"\nentry = \"router\"\n",
    );
    sandbox.fake_store().configure().entry("other", HELD).save();
    sandbox.install_script("fzf", r#": > "$FAKE_SSH_RECORD_DIR/fzf_started""#);
}

pub fn assert_no_picker(sandbox: &Sandbox) {
    assert!(!sandbox.records_dir().join("fzf_started").exists());
}

/// The prompt went to the original askpass and the inner nyckel chose no entry.
pub fn assert_delegated(sandbox: &Sandbox, output: &Output, other: &str) {
    let stderr = stderr_of(output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_eq!(answer(sandbox), "orig-answer", "{stderr}");
    for operation in ["exists", "read"] {
        assert_eq!(sandbox.fake_store().count(operation, other), 0, "{stderr}");
    }
    assert_eq!(sandbox.fake_store().count("read", "router"), 0, "{stderr}");
}

pub fn not_bound(destination: &str) -> String {
    format!("nyckel: entry 'router' is not bound to {destination}; prompt delegated")
}
