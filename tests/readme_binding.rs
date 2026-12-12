//! README check (SC-153, FR-165, BR-37): the README holds the generic-mode section of BR-37
//! word for word, and no longer holds the v0.1 section "trusted commands only".

/// BR-37 of REQS.md, copied verbatim; change it only together with the spec.
const BR_37_SECTION: &str = r#"## Generic mode (`--`): bound to hosts

`ssh-pass --pass <entry> -- <command> ...` runs any command that starts OpenSSH `ssh`, for example
`git` over SSH, `scp`, or a script that calls `ssh` several times. An `ssh` process that the
command starts gets the password of `<entry>` only if the first `[[host]]` rule in `config.toml`
that matches its destination names `<entry>`. The destination is the `user@hostname` that
`ssh -G` resolves from that process's own arguments, not the host named in the password prompt.
Any other `ssh` process does not get the password; its prompt goes to your original
`SSH_ASKPASS` or to the terminal. When ssh-pass checks a destination and it is not bound, or
cannot be determined, ssh-pass prints a line that says so. The `ssh` processes that `ProxyJump`
or `ProxyCommand` starts for a hop never get the password, and ssh-pass prints no line for them.
ssh-pass refuses to start (exit 9) when no rule names `<entry>`. The `default` entry is not used
in generic mode; add a rule with `match = "*"` to bind an entry to every host that no earlier rule
matches. `ssh-pass user@host` without `--pass` checks the destination of its `ssh` process in the
same way when a rule, not `default`, selected the entry; if that rule is `match = "*"`, every host
that no earlier rule matches passes the check.

Write exact hostnames, or suffix patterns that start with `*.`, such as `*.corp.example`. A `*`
that is not followed by `.` also matches other domains: `10.0.0.*` matches
`10.0.0.1.attacker.example`, and `*corp.example` matches `evilcorp.example`.

The binding protects against commands that connect to an unintended server. It binds names, not
addresses, and relies on OpenSSH's host-key check: keep `known_hosts` filled and do not set
`StrictHostKeyChecking` to `no` or `accept-new`. It does not notice an OpenSSH configuration whose
`ProxyCommand`, `ProxyJump` or `Match exec` sends a bound name to another machine. It does not
protect against other programs that run under your user account: they can change the
configuration or start `ssh` with ssh-pass themselves.
"#;

const OLD_HEADING: &str = "Generic mode (`--`): trusted commands only";

fn readme() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/README.md");
    std::fs::read_to_string(path)
        .expect("README.md is readable")
        .replace("\r\n", "\n")
}

#[test]
fn readme_contains_the_br_37_section_exactly() {
    let readme = readme();

    assert!(
        readme.contains(BR_37_SECTION),
        "README.md does not contain the text of BR-37 verbatim"
    );
}

#[test]
fn br_37_section_is_a_whole_section_of_the_readme() {
    let readme = readme();

    let start = readme.find(BR_37_SECTION).expect("section present");
    let before = &readme[..start];
    let after = &readme[start + BR_37_SECTION.len()..];

    assert!(
        before.is_empty() || before.ends_with("\n\n"),
        "text glued to the start of the section"
    );
    assert!(
        after.is_empty() || after.starts_with('\n'),
        "text glued to the end of the section"
    );
}

#[test]
fn readme_has_no_trusted_commands_only_heading_and_no_v0_2_promise() {
    let readme = readme();

    assert!(
        !readme
            .lines()
            .any(|l| l.starts_with('#') && l.contains(OLD_HEADING)),
        "the v0.1 heading is still there"
    );
    assert!(!readme.contains("Binding the entry to a host is planned for v0.2"));
}
