//! Invocations that name no destination (FR-193, BR-27 e, E-68, E-69).

use super::*;

const CATCH_ALL: &str = "[[host]]\nmatch = \"*\"\nentry = \"router\"\n";

fn plan_for(
    ssh_args: &[&str],
    purpose: Purpose,
    env: &Env,
    probe: &FakeProbe,
) -> (Result<Plan, Failure>, Trace) {
    let log = DebugLog::new(false);
    let mut run = Run::new(&log, env, probe, OpCheck::Lookup);
    let args: Vec<OsString> = ssh_args.iter().map(OsString::from).collect();
    let planned = Plan::mapping_in(&args, purpose, &Exists::answering(true), &mut run);
    (planned, run.trace)
}

#[test]
fn no_ssh_arguments_pass_through_without_ssh_g_even_with_a_catch_all_rule() {
    let (_dir, env) = env_with_config(CATCH_ALL);
    let probe = FakeProbe::answering();

    let (planned, trace) = plan_for(&[], Purpose::Run, &env, &probe);

    assert!(matches!(planned.unwrap().route, Route::PassThrough));
    assert_eq!(probe.calls(), ["check_ssh"]);
    assert_eq!(trace.lines, ["rule: none (pass-through)", "entry: none"]);
    assert_eq!(trace.checked, None);
}

#[test]
fn a_bad_config_file_fails_before_the_no_arguments_skip() {
    let (_dir, env) = env_with_config("this is not toml");
    let probe = FakeProbe::answering();

    let (planned, trace) = plan_for(&[], Purpose::Run, &env, &probe);

    assert_eq!(planned.unwrap_err().code, code::CONFIG_ERROR);
    assert_eq!(probe.calls(), ["check_ssh"]);
    assert!(trace.lines.is_empty());
}

#[test]
fn ssh_g_without_a_destination_passes_through_in_a_run_and_in_explain() {
    let (_dir, env) = env_with_config(CATCH_ALL);
    let probe = FakeProbe {
        resolve: || Ok(None),
        ..FakeProbe::answering()
    };

    for purpose in [Purpose::Run, Purpose::Explain] {
        let (planned, trace) = plan_for(&["-V"], purpose, &env, &probe);

        assert!(matches!(planned.unwrap().route, Route::PassThrough));
        assert_eq!(trace.lines, ["rule: none (pass-through)", "entry: none"]);
        assert_eq!(trace.checked, None);
    }
    assert_eq!(
        probe.calls(),
        ["check_ssh", "resolve", "check_ssh", "resolve"]
    );
}
