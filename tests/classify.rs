//! Prompt classification through the whole askpass path, driven by the fixture files in
//! `tests/fixtures/prompts/` (hand-written `spec-examples.txt`, and the recorded
//! `openssh-<version>-*.txt` files once they exist). A password prompt must be answered with
//! the stored secret; every other prompt must reach the original askpass program.
//!
//! The classifier's own table, including prompts that contain a line break, is in the unit
//! tests of `src/classify.rs`; the line break cannot pass through the fake-ssh configuration.
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::path::Path;

use common::{CANARY, Sandbox};

const ORIG_ANSWER: &str = "orig-answer";

#[derive(Debug)]
struct Case {
    expect_password: bool,
    /// `SSH_ASKPASS_PROMPT`, `None` when unset.
    hint: Option<String>,
    prompt: String,
}

impl Case {
    /// What ssh must receive: the secret for a password prompt, else the operator's answer.
    fn expected_answer(&self) -> &'static str {
        if self.expect_password {
            CANARY
        } else {
            ORIG_ANSWER
        }
    }
}

fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('r') => out.push('\r'),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(other) => out.push(other),
            None => panic!("dangling backslash in {text:?}"),
        }
    }
    out
}

/// `<class> <hint> "<prompt>"`; blank lines and `#` comments are skipped.
fn parse(file: &str, contents: &str) -> Vec<Case> {
    contents
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|line| {
            let mut parts = line.splitn(3, ' ');
            let (class, hint, quoted) = (parts.next(), parts.next(), parts.next());
            let (Some(class), Some(hint), Some(quoted)) = (class, hint, quoted) else {
                panic!("{file}: malformed line {line:?}");
            };
            let prompt = quoted
                .strip_prefix('"')
                .and_then(|q| q.strip_suffix('"'))
                .unwrap_or_else(|| panic!("{file}: prompt not quoted in {line:?}"));
            Case {
                expect_password: match class {
                    "password" => true,
                    "other" => false,
                    _ => panic!("{file}: unknown class {class:?}"),
                },
                hint: match hint {
                    "-" => None,
                    "\"\"" => Some(String::new()),
                    value => Some(value.to_owned()),
                },
                prompt: unescape(prompt),
            }
        })
        .collect()
}

fn fixture_cases() -> Vec<(String, Vec<Case>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/prompts");
    let mut files: Vec<_> = fs::read_dir(&dir)
        .expect("fixture directory")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "txt"))
        .collect();
    files.sort();
    files
        .iter()
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let cases = parse(&name, &fs::read_to_string(path).unwrap());
            (name, cases)
        })
        .collect()
}

/// Runs askpass for one prompt (through fake-ssh, like ssh does) and returns the answer ssh saw.
fn answer_for(case: &Case) -> String {
    let sandbox = Sandbox::new();
    sandbox.install("orig-askpass", env!("CARGO_BIN_EXE_orig-askpass"));
    let line = match &case.hint {
        Some(hint) => format!("{}\t{hint}", case.prompt),
        None => case.prompt.clone(),
    };
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "admin@10.0.0.1"]);
    cmd.env("FAKE_SSH_PROMPTS", line).env(
        "SSH_PASS_ORIG_ASKPASS",
        sandbox.bin_dir().join("orig-askpass"),
    );
    sandbox.run(&mut cmd);
    String::from_utf8(sandbox.record("answer")).expect("utf-8 answer")
}

#[test]
fn fixture_files_exist_and_are_not_empty() {
    let files = fixture_cases();

    assert!(
        files
            .iter()
            .any(|(name, _)| name.starts_with("spec-examples")),
        "spec-examples fixture missing"
    );
    for (name, cases) in &files {
        assert!(!cases.is_empty(), "{name} has no cases");
    }
}

#[test]
fn every_fixture_prompt_is_routed_by_its_class() {
    for (file, cases) in fixture_cases() {
        for case in cases.iter().filter(|c| !c.prompt.contains('\n')) {
            assert_eq!(answer_for(case), case.expected_answer(), "{file}: {case:?}");
        }
    }
}
