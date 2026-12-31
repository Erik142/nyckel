use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::fs;

use tempfile::TempDir;

use super::*;
use crate::backend::{BackendError, WriteRequest};
use crate::preflight::{SshCheck, Version};
use crate::secret::Secret;

mod no_destination;

const ONE_RULE: &str = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";

/// `Probe` double: fixed answers, and the order in which its two operations were called.
struct FakeProbe {
    check: fn() -> Result<SshCheck, Failure>,
    resolve: fn() -> Result<Option<Destination>, Failure>,
    picker_off: Option<&'static str>,
    calls: RefCell<Vec<&'static str>>,
}

impl FakeProbe {
    fn answering() -> Self {
        Self {
            check: || {
                Ok(SshCheck {
                    path: PathBuf::from("/fake/ssh"),
                    version: Version { major: 9, minor: 9 },
                })
            },
            resolve: || Ok(Some(destination("admin", "h"))),
            picker_off: None,
            calls: RefCell::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.borrow().clone()
    }
}

impl Probe for FakeProbe {
    fn check_ssh(&self, _path_var: Option<&OsStr>) -> Result<SshCheck, Failure> {
        self.calls.borrow_mut().push("check_ssh");
        (self.check)()
    }

    fn resolve(&self, _ssh: &Path, _args: &[OsString]) -> Result<Option<Destination>, Failure> {
        self.calls.borrow_mut().push("resolve");
        (self.resolve)()
    }

    fn outer_wrapper(&self) -> Option<crate::procinfo::Pid> {
        None
    }

    fn picker_off(&self) -> Option<&'static str> {
        self.picker_off
    }

    fn old_store(&self) -> Box<dyn Backend> {
        Box::new(Exists::answering(false))
    }
}

/// Backend double for step 5: `exists` answers fixed and counts its calls.
struct Exists {
    answer: bool,
    asked: Cell<u32>,
}

impl Exists {
    fn answering(answer: bool) -> Self {
        Self {
            answer,
            asked: Cell::new(0),
        }
    }
}

impl Backend for Exists {
    fn exists(&self, _entry: &EntryName) -> Result<bool, BackendError> {
        self.asked.set(self.asked.get() + 1);
        Ok(self.answer)
    }
    fn read(&self, _entry: &EntryName) -> Result<Secret, BackendError> {
        unreachable!("pre-flight must not read a secret")
    }
    fn write(&self, _request: &WriteRequest<'_>) -> Result<(), BackendError> {
        unreachable!("pre-flight must not write")
    }
    fn delete(&self, _entry: &EntryName) -> Result<(), BackendError> {
        unreachable!("pre-flight must not delete")
    }
    fn list(&self) -> Result<Vec<String>, BackendError> {
        unreachable!("pre-flight must not list")
    }
    fn label(&self) -> &'static str {
        "fake"
    }
}

fn destination(user: &str, hostname: &str) -> Destination {
    Destination {
        user: user.to_owned(),
        hostname: hostname.to_owned(),
    }
}

fn router() -> EntryName {
    EntryName::parse(OsStr::new("router")).unwrap()
}

/// A config file holding `text`, and the environment that points at it.
fn env_with_config(text: &str) -> (TempDir, Env) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    fs::write(&path, text).unwrap();
    let env = Env {
        path: None,
        config_location: Some(path),
    };
    (dir, env)
}

fn mapping_for(
    purpose: Purpose,
    env: &Env,
    probe: &FakeProbe,
    backend: &Exists,
) -> (Result<Plan, Failure>, Trace) {
    let log = DebugLog::new(false);
    let mut run = Run::new(&log, env, probe, OpCheck::Lookup);
    let planned = Plan::mapping_in(&["admin@h".into()], purpose, backend, &mut run);
    (planned, run.trace)
}

fn mapping(env: &Env, probe: &FakeProbe, backend: &Exists) -> (Result<Plan, Failure>, Trace) {
    mapping_for(Purpose::Run, env, probe, backend)
}

/// The choice of a plan that selected an entry.
fn chosen(plan: Plan) -> Choice {
    match plan.route {
        Route::Entry(choice) => choice,
        route @ (Route::PassThrough | Route::Pick) => {
            panic!("expected a selected entry, got {route:?}")
        }
    }
}

fn generic(env: &Env, probe: &FakeProbe, backend: &Exists) -> (Result<Plan, Failure>, Trace) {
    let log = DebugLog::new(false);
    let mut run = Run::new(&log, env, probe, OpCheck::Lookup);
    let planned = Plan::generic_in(&router(), backend, &mut run);
    (planned, run.trace)
}

fn config_path(env: &Env) -> String {
    env.config_location.as_ref().unwrap().display().to_string()
}

#[test]
fn host_check_text_follows_the_selection() {
    // BR-36 item 6.
    assert_eq!(HostCheck::EachPrompt.to_string(), "each password prompt");
    assert_eq!(HostCheck::PassOption.to_string(), "none (--pass)");
}

#[test]
fn refusal_names_the_entry_and_the_path() {
    let failure = bound_to_no_host(&router(), Some(Path::new("/c/config.toml")));

    assert_eq!(failure.code, 9);
    assert_eq!(
        failure.message,
        "entry 'router' is bound to no host in /c/config.toml"
    );
}

#[test]
fn refusal_without_a_location_says_so() {
    let failure = bound_to_no_host(&router(), None);

    assert_eq!(failure.code, 9);
    assert_eq!(
        failure.message,
        "entry 'router' is bound to no host: no config file location"
    );
}

#[test]
fn mapping_without_a_matching_rule_passes_through_without_a_backend_call() {
    let (_dir, env) = env_with_config("[[host]]\nmatch = \"root@other\"\nentry = \"x\"\n");
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(true));

    let (planned, trace) = mapping(&env, &probe, &backend);

    let plan = planned.unwrap();
    assert_eq!(plan.ssh, Path::new("/fake/ssh"));
    assert!(matches!(plan.route, Route::PassThrough), "{plan:?}");
    assert_eq!(
        trace.lines,
        [
            "destination: admin@h",
            "rule: none (pass-through)",
            "entry: none"
        ]
    );
    assert_eq!(trace.checked, None);
    assert_eq!(backend.asked.get(), 0);
}

#[test]
fn a_config_without_rules_skips_ssh_g_for_a_run_but_not_for_explain() {
    let (_dir, env) = env_with_config("# no rules\n");
    let backend = Exists::answering(true);
    let (run_probe, explain_probe) = (FakeProbe::answering(), FakeProbe::answering());

    let (run_plan, run_trace) = mapping_for(Purpose::Run, &env, &run_probe, &backend);
    let (explain_plan, explain_trace) =
        mapping_for(Purpose::Explain, &env, &explain_probe, &backend);

    assert!(matches!(run_plan.unwrap().route, Route::PassThrough));
    assert_eq!(run_probe.calls(), ["check_ssh"]);
    assert_eq!(
        run_trace.lines,
        ["rule: none (pass-through)", "entry: none"]
    );
    assert!(matches!(explain_plan.unwrap().route, Route::PassThrough));
    assert_eq!(explain_probe.calls(), ["check_ssh", "resolve"]);
    assert_eq!(
        explain_trace.lines,
        [
            "destination: admin@h",
            "rule: none (pass-through)",
            "entry: none"
        ]
    );
    assert_eq!(backend.asked.get(), 0);
}

// BR-69, BR-74
#[test]
fn pick_without_a_matching_rule_is_a_pick_run_only_with_a_terminal() {
    let picker: &[&str] = &[
        "destination: admin@h",
        "rule: none (picker)",
        "entry: chosen at the prompt",
        "host check: none (chosen at the prompt)",
    ];
    let pass_through: &[&str] = &[
        "destination: admin@h",
        "rule: none (pass-through)",
        "entry: none",
    ];
    let other = "[[host]]\nmatch = \"root@other\"\nentry = \"x\"\n";
    let rows = [
        ("", None, picker),
        (other, None, picker),
        ("", Some("no terminal"), pass_through),
        (other, Some("no terminal"), pass_through),
    ];
    for (rules, picker_off, lines) in rows {
        let (_dir, env) = env_with_config(&format!("unmatched = \"pick\"\n{rules}"));
        let backend = Exists::answering(true);
        let probe = FakeProbe {
            picker_off,
            ..FakeProbe::answering()
        };

        let (planned, trace) = mapping(&env, &probe, &backend);

        let route = planned.unwrap().route;
        let picks = matches!(route, Route::Pick);
        let passes = matches!(route, Route::PassThrough);
        assert_eq!(
            (picks, passes),
            (picker_off.is_none(), picker_off.is_some())
        );
        assert_eq!(trace.lines, lines);
        assert_eq!(probe.calls(), ["check_ssh", "resolve"]);
        assert_eq!((backend.asked.get(), trace.checked), (0, None));
    }
}

#[test]
fn pick_does_not_change_a_destination_with_a_rule() {
    let (_dir, env) = env_with_config(&format!("unmatched = \"pick\"\n{ONE_RULE}"));
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(true));

    let (planned, _trace) = mapping(&env, &probe, &backend);

    let choice = chosen(planned.unwrap());
    assert_eq!(choice.entry, router());
    assert_eq!(choice.binding.as_deref(), Some("1\nrouter\tadmin@h"));
}

#[test]
fn a_missing_config_file_also_passes_through_without_ssh_g() {
    let (dir, mut env) = env_with_config("");
    env.config_location = Some(dir.path().join("absent.toml"));
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(true));

    let (planned, trace) = mapping(&env, &probe, &backend);

    assert!(matches!(planned.unwrap().route, Route::PassThrough));
    assert_eq!(probe.calls(), ["check_ssh"]);
    assert_eq!(trace.lines, ["rule: none (pass-through)", "entry: none"]);
}

#[test]
fn a_last_catch_all_rule_is_selected_checked_and_bound_when_no_other_rule_matches() {
    let (_dir, env) = env_with_config(
        "[[host]]\nmatch = \"root@other\"\nentry = \"x\"\n\
         [[host]]\nmatch = \"*\"\nentry = \"fallback\"\n",
    );
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(true));

    let (planned, _trace) = mapping(&env, &probe, &backend);

    let choice = chosen(planned.unwrap());
    assert_eq!(choice.entry.as_str(), "fallback");
    assert_eq!(choice.host_check, HostCheck::EachPrompt);
    let binding = choice.binding.as_deref();
    assert_eq!(binding, Some("1\nx\troot@other\nfallback\t*"));
    assert_eq!(backend.asked.get(), 1);
}

#[test]
fn generic_mode_for_an_entry_no_rule_names_is_e58_and_names_the_entry_in_the_report() {
    let (_dir, env) = env_with_config("[[host]]\nmatch = \"admin@h\"\nentry = \"other\"\n");
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(true));

    let (planned, trace) = generic(&env, &probe, &backend);

    let failure = planned.unwrap_err();
    assert_eq!(failure.code, code::NO_ENTRY_FOR_DESTINATION);
    assert_eq!(
        failure.message,
        format!(
            "entry 'router' is bound to no host in {}",
            config_path(&env)
        )
    );
    assert_eq!(trace.lines, ["rule: --pass", "entry: router"]);
    assert_eq!(trace.checked, None);
    assert_eq!(backend.asked.get(), 0);
    assert_eq!(
        probe.calls(),
        ["check_ssh"],
        "generic mode never asks ssh -G"
    );
}

#[test]
fn generic_mode_without_a_config_location_says_so_in_e58() {
    let env = Env {
        path: None,
        config_location: None,
    };
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(true));

    let (planned, _trace) = generic(&env, &probe, &backend);

    assert_eq!(
        planned.unwrap_err().message,
        "entry 'router' is bound to no host: no config file location"
    );
}

#[test]
fn mapping_reports_destination_rule_entry_and_host_check_in_that_order() {
    let (_dir, env) = env_with_config(ONE_RULE);
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(true));

    let (planned, trace) = mapping(&env, &probe, &backend);

    let plan = planned.unwrap();
    assert_eq!(plan.ssh, Path::new("/fake/ssh"));
    let choice = chosen(plan);
    assert_eq!(choice.entry, router());
    assert_eq!(choice.host_check, HostCheck::EachPrompt);
    assert_eq!(
        trace.lines,
        [
            "destination: admin@h".to_owned(),
            format!("rule: {}:1 admin@h", config_path(&env)),
            "entry: router".to_owned(),
            "host check: each password prompt".to_owned(),
        ]
    );
    assert_eq!(
        trace.checked,
        Some(Checked {
            label: "fake",
            status: "exists"
        })
    );
    assert_eq!(probe.calls(), ["check_ssh", "resolve"]);
}

#[test]
fn a_wildcard_warning_follows_the_rule_line_and_precedes_the_entry_line() {
    let (_dir, env) = env_with_config("[[host]]\nmatch = \"admin@h*x\"\nentry = \"router\"\n");
    let probe = FakeProbe {
        resolve: || Ok(Some(destination("admin", "hax"))),
        ..FakeProbe::answering()
    };

    let (planned, trace) = mapping(&env, &probe, &Exists::answering(true));

    planned.unwrap();
    let kinds: Vec<&str> = trace
        .lines
        .iter()
        .map(|line| line.split(':').next().unwrap())
        .collect();
    assert_eq!(
        kinds,
        ["destination", "rule", "warning", "entry", "host check"]
    );
}

#[test]
fn the_pass_plan_reports_its_three_lines_without_reading_the_config() {
    let env = Env {
        path: None,
        config_location: Some(PathBuf::from("/nonexistent/config.toml")),
    };
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(true));
    let log = DebugLog::new(false);
    let mut run = Run::new(&log, &env, &probe, OpCheck::Lookup);

    let planned = Plan::pass_in(&router(), &backend, &mut run);

    assert_eq!(chosen(planned.unwrap()).host_check, HostCheck::PassOption);
    assert_eq!(
        run.trace.lines,
        ["rule: --pass", "entry: router", "host check: none (--pass)"]
    );
}

#[test]
fn an_unusable_ssh_stops_every_later_step() {
    let (_dir, env) = env_with_config(ONE_RULE);
    let probe = FakeProbe {
        check: || Err(Failure::new(code::SSH_UNUSABLE, "ssh: not found in PATH")),
        ..FakeProbe::answering()
    };
    let backend = Exists::answering(true);

    let (planned, trace) = mapping(&env, &probe, &backend);

    assert_eq!(planned.unwrap_err().code, code::SSH_UNUSABLE);
    assert_eq!(probe.calls(), ["check_ssh"]);
    assert!(trace.lines.is_empty());
    assert_eq!(backend.asked.get(), 0);
}

#[test]
fn a_bad_config_file_stops_ssh_g_and_the_existence_check() {
    let (_dir, env) = env_with_config("this is not toml");
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(true));

    let (planned, trace) = mapping(&env, &probe, &backend);

    assert_eq!(planned.unwrap_err().code, code::CONFIG_ERROR);
    assert_eq!(probe.calls(), ["check_ssh"]);
    assert!(trace.lines.is_empty());
    assert_eq!(backend.asked.get(), 0);
}

#[test]
fn a_failed_ssh_g_stops_the_selection_and_the_existence_check() {
    let (_dir, env) = env_with_config(ONE_RULE);
    let probe = FakeProbe {
        resolve: || {
            Err(Failure::new(
                code::DESTINATION_FAILED,
                "cannot resolve the destination with ssh -G: timed out",
            ))
        },
        ..FakeProbe::answering()
    };
    let backend = Exists::answering(true);

    let (planned, trace) = mapping(&env, &probe, &backend);

    assert_eq!(planned.unwrap_err().code, code::DESTINATION_FAILED);
    assert_eq!(probe.calls(), ["check_ssh", "resolve"]);
    assert!(trace.lines.is_empty());
    assert_eq!(backend.asked.get(), 0);
}

#[test]
fn a_missing_entry_is_reported_after_the_trace_is_complete() {
    let (_dir, env) = env_with_config(ONE_RULE);
    let (probe, backend) = (FakeProbe::answering(), Exists::answering(false));

    let (planned, trace) = mapping(&env, &probe, &backend);

    assert_eq!(planned.unwrap_err().code, code::ENTRY_NOT_FOUND);
    assert_eq!(trace.lines.len(), 4);
    assert_eq!(
        trace.checked,
        Some(Checked {
            label: "fake",
            status: "not found"
        })
    );
    assert_eq!(backend.asked.get(), 1);
}
