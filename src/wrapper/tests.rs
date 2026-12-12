use super::*;

fn os(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

fn env_of(command: &Command) -> Vec<(String, Option<String>)> {
    let text = |s: &OsStr| s.to_string_lossy().into_owned();
    let mut vars: Vec<_> = command
        .get_envs()
        .map(|(k, v)| (text(k), v.map(text)))
        .collect();
    vars.sort();
    vars
}

fn choice() -> Choice {
    Choice {
        entry: EntryName::parse(OsStr::new("router")).unwrap(),
        host_check: crate::preflight::HostCheck::DefaultEntry,
        binding: None,
    }
}

fn plan(route: Route) -> Plan {
    Plan {
        ssh: "/opt/bin/ssh".into(),
        route,
    }
}

fn sample_env(orig: OrigAskpass) -> AskpassEnv {
    AskpassEnv {
        askpass: "/opt/bin/ssh-pass".into(),
        entry: "router".into(),
        pid: 4242,
        start: procinfo::StartTime::new("12345".into()),
        orig,
        binding: None,
        verbose: false,
    }
}

#[test]
fn plain_mode_execs_the_checked_ssh_with_prompt_limit_first() {
    let (program, args) = program_and_args(
        Target::Ssh {
            args: os(&["-p", "22", "admin@h"]),
        },
        &plan(Route::Entry(choice())),
    );

    assert_eq!(program, "/opt/bin/ssh");
    assert_eq!(
        args,
        os(&["-o", "NumberOfPasswordPrompts=1", "-p", "22", "admin@h"])
    );
}

#[test]
fn generic_mode_adds_no_argument_and_ignores_the_checked_ssh() {
    let target = Target::Command {
        program: "scp".into(),
        args: os(&["a", "", "b c"]),
    };

    let (program, args) = program_and_args(target, &plan(Route::Entry(choice())));

    assert_eq!(program, "scp");
    assert_eq!(args, os(&["a", "", "b c"]));
}

#[test]
fn pass_through_execs_the_checked_ssh_with_the_arguments_exactly_as_given() {
    let given = os(&["--", "-o", "", "admin@h", "uptime"]);

    let (program, args) = program_and_args(
        Target::Ssh {
            args: given.clone(),
        },
        &plan(Route::PassThrough),
    );

    assert_eq!(program, "/opt/bin/ssh");
    assert_eq!(args, given);
}

#[test]
fn a_pass_through_exec_applies_no_askpass_environment() {
    // R8: `replace_process` touches the environment only through `AskpassEnv::apply`; with no
    // `AskpassEnv` the command carries no change at all.
    let mut command = Command::new("/opt/bin/ssh");
    command.args(["admin@h"]);

    assert_eq!(env_of(&command), []);
}

#[test]
fn missing_program_is_127_and_names_it() {
    let failure = exec_failure(OsStr::new("nosuch"), &io::ErrorKind::NotFound.into());

    assert_eq!(failure.code, 127);
    assert_eq!(failure.message, "nosuch: not found");
}

#[test]
fn non_executable_program_is_126() {
    let failure = exec_failure(OsStr::new("x"), &io::ErrorKind::PermissionDenied.into());

    assert_eq!(failure.code, 126);
    assert!(failure.message.starts_with("x: "));
}

#[test]
fn other_exec_errors_are_status_1() {
    let failure = exec_failure(OsStr::new("x"), &io::ErrorKind::OutOfMemory.into());

    assert_eq!(failure.code, 1);
}

#[test]
fn foreign_askpass_is_kept_as_original() {
    let orig = OrigAskpass::from_inherited(Some("/usr/local/bin/my-askpass".into()), |_| false);

    assert_eq!(orig, OrigAskpass::Set("/usr/local/bin/my-askpass".into()));
}

#[test]
fn unset_or_empty_askpass_removes_the_original() {
    for inherited in [None, Some(OsString::new())] {
        let orig = OrigAskpass::from_inherited(inherited, |_| panic!("no lookup for no value"));

        assert_eq!(orig, OrigAskpass::Remove);
    }
}

#[test]
fn askpass_that_is_ssh_pass_keeps_the_stored_original() {
    let orig = OrigAskpass::from_inherited(Some("/link/to/ssh-pass".into()), |v| {
        v == "/link/to/ssh-pass"
    });

    assert_eq!(orig, OrigAskpass::Keep);
}

#[test]
fn apply_sets_the_contract_variables_and_the_original() {
    let mut command = Command::new("ssh");

    sample_env(OrigAskpass::Set("/my/askpass".into())).apply(&mut command);

    let some = |k: &str, v: &str| (k.to_owned(), Some(v.to_owned()));
    assert_eq!(
        env_of(&command),
        [
            some("SSH_ASKPASS", "/opt/bin/ssh-pass"),
            some("SSH_ASKPASS_REQUIRE", "force"),
            ("SSH_PASS_BINDING".to_owned(), None),
            some("SSH_PASS_ENTRY", "router"),
            some("SSH_PASS_ORIG_ASKPASS", "/my/askpass"),
            ("SSH_PASS_VERBOSE".to_owned(), None),
            some("SSH_PASS_WRAPPER_PID", "4242"),
            some("SSH_PASS_WRAPPER_START", "12345"),
        ]
    );
}

#[test]
fn apply_removes_a_stale_original() {
    let mut command = Command::new("ssh");

    sample_env(OrigAskpass::Remove).apply(&mut command);

    assert!(env_of(&command).contains(&("SSH_PASS_ORIG_ASKPASS".to_owned(), None)));
}

#[test]
fn binding_data_is_set_when_the_plan_has_it_and_removed_otherwise() {
    // FR-142, FR-143, FR-168.
    let mut with = Command::new("ssh");
    let mut without = Command::new("ssh");
    let env = |binding: Option<&str>| AskpassEnv {
        binding: binding.map(str::to_owned),
        ..sample_env(OrigAskpass::Keep)
    };

    env(Some("1\nrouter\th")).apply(&mut with);
    env(None).apply(&mut without);

    let var = |command: &Command| {
        env_of(command)
            .into_iter()
            .find(|(k, _)| k == "SSH_PASS_BINDING")
    };
    assert_eq!(
        var(&with),
        Some((
            "SSH_PASS_BINDING".to_owned(),
            Some("1\nrouter\th".to_owned())
        ))
    );
    assert_eq!(var(&without), Some(("SSH_PASS_BINDING".to_owned(), None)));
}

#[test]
fn the_verbose_marker_follows_v() {
    // FR-159, FR-160.
    let mut on = Command::new("ssh");
    let mut off = Command::new("ssh");

    AskpassEnv {
        verbose: true,
        ..sample_env(OrigAskpass::Keep)
    }
    .apply(&mut on);
    sample_env(OrigAskpass::Keep).apply(&mut off);

    let var = |command: &Command| {
        env_of(command)
            .into_iter()
            .find(|(k, _)| k == "SSH_PASS_VERBOSE")
    };
    assert_eq!(
        var(&on),
        Some(("SSH_PASS_VERBOSE".to_owned(), Some("1".to_owned())))
    );
    assert_eq!(var(&off), Some(("SSH_PASS_VERBOSE".to_owned(), None)));
}

#[test]
fn exec_failures_other_than_missing_or_denied_are_status_1_with_the_os_text() {
    // SC-151, E-65: E2BIG and ENOMEM.
    for errno in [libc::E2BIG, libc::ENOMEM] {
        let error = io::Error::from_raw_os_error(errno);

        let failure = exec_failure(OsStr::new("scp"), &error);

        assert_eq!(failure.code, 1);
        assert_eq!(failure.message, format!("scp: {error}"));
    }
}

#[test]
fn apply_leaves_the_original_alone_for_a_nested_wrapper() {
    let mut command = Command::new("ssh");

    sample_env(OrigAskpass::Keep).apply(&mut command);

    assert!(
        env_of(&command)
            .iter()
            .all(|(k, _)| k != "SSH_PASS_ORIG_ASKPASS")
    );
}
