//! SC-175 and SC-176 (C-21, BR-27 e, BR-39, A-52): address ranges, the no-destination outcome
//! and pass-through with the real `ssh -G`. They live here, not in `tests/e2e.rs`, to keep that
//! file under the size budget; the E2E job runs them with every other ignored test.
//!
//! The Linux values of SC-175 are expected (glibc), not observed: the first CI run confirms
//! or corrects them here and in REQS.md C-21.

use super::{E2eEnv, Server, World};
use crate::common::{stderr_of, stdout_of};

/// Four rules, three lines each, so the `[[host]]` headers sit at lines 1, 4, 7 and 10.
const RANGE_RULES: &str = "\
[[host]]\nmatch = \"admin@127.0.0.0/8\"\nentry = \"router\"\n\
[[host]]\nmatch = \"admin@::1/128\"\nentry = \"router\"\n\
[[host]]\nmatch = \"admin@10.0.0.0/8\"\nentry = \"router\"\n\
[[host]]\nmatch = \"admin@fe80::/10\"\nentry = \"router\"\n";

const LOOPBACK_V4: (u32, &str) = (1, "admin@127.0.0.0/8");
const LOOPBACK_V6: (u32, &str) = (4, "admin@::1/128");
const TEN_NET: (u32, &str) = (7, "admin@10.0.0.0/8");

/// The client's loopback interface, used as the zone index.
const LOOPBACK_IF: &str = if cfg!(target_os = "macos") {
    "lo0"
} else {
    "lo"
};

/// What `explain` prints first: the destination line and the rule line (`None`: pass-through).
fn expected(config: &str, destination: &str, rule: Option<(u32, &str)>) -> String {
    let rule = match rule {
        Some((line, text)) => format!("{config}:{line} {text}"),
        None => "none (pass-through)".to_owned(),
    };
    format!("destination: {destination}\nrule: {rule}\n")
}

/// Runs `ssh-pass explain <args>` against `RANGE_RULES` and checks exit 0 and the start of
/// stdout; `want` receives the config path (`<P>`).
fn assert_row(args: &[&str], want: impl FnOnce(&str) -> String) {
    let env = E2eEnv::require();
    let world = World::new(&env);
    world.write_config(RANGE_RULES);
    let config = world.config_file();
    let want = want(&config.to_string_lossy());

    let output = world.run(&mut world.explain(None, args));

    let stdout = stdout_of(&output);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(
        stdout.starts_with(&want),
        "row `{}`: expected stdout to start with {want:?}, got:\n{stdout}",
        args.join(" ")
    );
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_1_ipv4_loopback_matches_the_v4_range() {
    assert_row(&["admin@127.0.0.1"], |p| {
        expected(p, "admin@127.0.0.1", Some(LOOPBACK_V4))
    });
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_2_expanded_ipv6_loopback_is_normalised_and_matches() {
    assert_row(&["admin@0:0:0:0:0:0:0:1"], |p| {
        expected(p, "admin@::1", Some(LOOPBACK_V6))
    });
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_3_a_name_never_matches_a_range() {
    assert_row(&["admin@localhost"], |p| {
        expected(p, "admin@localhost", None)
    });
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_4_short_ipv4_is_normalised_and_matches() {
    assert_row(&["admin@10.5"], |p| {
        expected(p, "admin@10.0.0.5", Some(TEN_NET))
    });
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_5_hexadecimal_part_is_normalised_and_matches() {
    assert_row(&["admin@0x0a.0.5.7"], |p| {
        expected(p, "admin@10.0.5.7", Some(TEN_NET))
    });
}

// glibc reads a leading 0 as octal (C-21): 010 is 8, so the address leaves 10.0.0.0/8.
#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_6_leading_zero_is_octal_on_linux() {
    assert_row(&["admin@010.0.5.7"], |p| expected(p, "admin@8.0.5.7", None));
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_6_leading_zero_is_decimal_on_macos() {
    assert_row(&["admin@010.0.5.7"], |p| {
        expected(p, "admin@10.0.5.7", Some(TEN_NET))
    });
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_7_zone_index_is_a_name() {
    let destination = format!("admin@fe80::1%{LOOPBACK_IF}");
    assert_row(&[&destination], |p| expected(p, &destination, None));
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_8_ipv4_mapped_ipv6_is_covered_by_no_rule() {
    assert_row(&["admin@::ffff:10.0.5.7"], |p| {
        expected(p, "admin@::ffff:10.0.5.7", None)
    });
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_9_trailing_dot_is_a_name() {
    assert_row(&["admin@10.0.5.7."], |p| {
        expected(p, "admin@10.0.5.7.", None)
    });
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_10_brackets_are_a_name() {
    assert_row(&["admin@[::1]"], |p| expected(p, "admin@[::1]", None));
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_11_version_query_has_no_destination() {
    assert_row(&["-V"], |_| "rule: none (pass-through)\n".to_owned());
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_175_row_12_cipher_query_has_no_destination() {
    assert_row(&["-Q", "cipher"], |_| {
        "rule: none (pass-through)\n".to_owned()
    });
}

#[test]
#[ignore = "needs the E2E sshd container: SSH_PASS_E2E=1 and `e2e/run.sh up`"]
fn sc_176_pass_through_logs_in_without_the_wrapper_touching_the_backend() {
    let env = E2eEnv::require();
    let world = World::new(&env);
    world.write_config("[[host]]\nmatch = \"admin@localhost\"\nentry = \"router\"\n");
    let askpass = world.script("jump-askpass", "printf 'jump-pw-1\\n'");
    let log = world.log(Server::Jump);
    let mut cmd = world.pass_through(&["-p", "2203", "jumpuser@localhost", "true"]);
    cmd.env("SSH_ASKPASS", askpass)
        .env("SSH_ASKPASS_REQUIRE", "force");

    let output = world.run(&mut cmd);

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(
        !stderr.lines().any(|l| l.starts_with("ssh-pass: ")),
        "pass-through must not write wrapper messages:\n{stderr}"
    );
    log.assert_counts(&[("Accepted password for jumpuser", 1), ("Failed", 0)]);
    assert_eq!(world.store().total_operations(), 0);
}
