//! Documentation check (SC-153, FR-165, BR-37): `docs/usage.md` holds the two sections of BR-37
//! (2.1) word for word, and neither it nor the README holds the v0.1 section "trusted commands
//! only". The README links to the page.

/// BR-37 of REQS.md, copied verbatim; change it only together with the spec.
const BR_37_SECTION: &str = r#"## Mapping mode (`ssh-pass user@host`)

`ssh-pass [ssh arguments]` picks the password entry from the `[[host]]` rules in `config.toml`:
the first rule that matches the `user@hostname` that `ssh -G` resolves from the arguments, or else
the `default` entry. When there is neither, ssh-pass runs `ssh` with your arguments and your
environment unchanged and reads no password: `ssh` then uses your keys, your agent or its own
password prompt, as it does without ssh-pass. `ssh-pass explain <ssh arguments>` shows which rule
applies. To use ssh-pass for every `ssh` command, define a shell function that passes `--ssh`,
for example in fish:

    function ssh; ssh-pass --ssh $argv; end

ssh-pass reads none of the arguments after `--ssh`, so `ssh -v host`, `ssh -V` and a host named
`ls` reach `ssh` unchanged. Without `--ssh`, a first argument such as `-v`, `-V`, `ls`, `rm` or
`explain` is an ssh-pass option or command.

Through the function, ssh-pass stops with its own exit status instead of running `ssh` in these
cases: 6 when `ssh` is not OpenSSH 8.4 or later, 10 when `config.toml` is invalid, and 11 when
`config.toml` has a rule or a `default` and `ssh -G` fails, for example for `ssh -h` or
`ssh -p 22` without a host, or when `Match exec` or hostname canonicalisation takes longer than 5 s.

A `match` value is a pattern such as `root@*.lab.example`, or an address range such as
`root@10.0.5.0/24` or `2001:db8:5::/48`. An address range matches only a numeric address that
`ssh -G` prints, never a name. `ssh -G` prints addresses in a normalised form: `10.0.5.7`, and
IPv6 in lowercase with `::` (`2001:db8:5::7`). An IPv6 address with a zone, such as
`fe80::1%en0`, matches no range, and `::ffff:10.0.5.7` matches IPv6 ranges only.

## Generic mode (`--`): bound to hosts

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
`10.0.0.1.attacker.example`, and `*corp.example` matches `evilcorp.example`. For numeric
addresses write an address range, such as `10.0.0.0/24`.

The binding protects against commands that connect to an unintended server. It binds the names
and addresses that `ssh -G` prints, not the machines behind them, and relies on OpenSSH's host-key
check: keep `known_hosts` filled and do not set `StrictHostKeyChecking` to `no` or `accept-new`.
It does not notice an OpenSSH configuration whose `ProxyCommand`, `ProxyJump` or `Match exec`
sends a bound name to another machine. It does not protect against other programs that run under
your user account: they can change the configuration or start `ssh` with ssh-pass themselves.
"#;

const OLD_HEADING: &str = "Generic mode (`--`): trusted commands only";

fn document(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .replace("\r\n", "\n")
}

fn usage() -> String {
    document("docs/usage.md")
}

#[test]
fn usage_page_contains_the_br_37_section_exactly() {
    let usage = usage();

    assert!(
        usage.contains(BR_37_SECTION),
        "docs/usage.md does not contain the text of BR-37 verbatim"
    );
}

#[test]
fn readme_links_to_the_page_with_the_br_37_section() {
    let link = "](https://github.com/Erik142/ssh-pass/blob/main/docs/usage.md)";

    assert!(document("README.md").contains(link));
}

#[test]
fn br_37_section_is_a_whole_section_of_the_usage_page() {
    let usage = usage();

    let start = usage.find(BR_37_SECTION).expect("section present");
    let before = &usage[..start];
    let after = &usage[start + BR_37_SECTION.len()..];

    assert!(
        before.is_empty() || before.ends_with("\n\n"),
        "text glued to the start of the section"
    );
    // Text added below the section would read as part of it.
    let next = after.trim_start();
    assert!(
        next.is_empty() || next.starts_with("## "),
        "text added to the end of the section"
    );
}

#[test]
fn no_trusted_commands_only_heading_and_no_v0_2_promise() {
    for name in ["README.md", "docs/usage.md"] {
        let text = document(name);

        assert!(
            !text
                .lines()
                .any(|l| l.starts_with('#') && l.contains(OLD_HEADING)),
            "{name}: the v0.1 heading is still there"
        );
        assert!(
            !text.contains("Binding the entry to a host is planned for v0.2"),
            "{name}"
        );
    }
}

/// SC-153: BR-37 names the statuses 6, 10 and 11, and the command line page lists the same
/// meanings.
#[test]
fn the_command_line_page_lists_the_exit_statuses_that_br_37_names() {
    let page = document("docs/command-line.md");

    for (status, cause) in [
        (6, "older than 8.4"),
        (10, "configuration"),
        (11, "`ssh -G`"),
    ] {
        assert!(
            BR_37_SECTION.contains(&format!("{status} when")),
            "BR-37 does not name status {status}"
        );
        let row = format!("| {status} |");
        assert!(
            page.lines()
                .any(|l| l.starts_with(&row) && l.contains(cause)),
            "docs/command-line.md: no row for status {status} with {cause:?}"
        );
    }
}
