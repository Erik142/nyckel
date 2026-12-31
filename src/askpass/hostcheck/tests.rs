use std::cell::{Cell, RefCell};

use tempfile::TempDir;

use super::*;
use crate::askpass::{Release, ReleaseError};
use crate::backend::{Backend, BackendError, WriteRequest};
use crate::binding::Requester;
use crate::procinfo::BootId;
use crate::secret::Secret;

pub(in crate::askpass) const CANARY: &[u8] = b"canary-7f3a9c";
const ROUTER_FOR_GOOD: &str = "1\nrouter\tadmin@good";

/// `ssh -G` and the process table, replaced: counts the resolutions and keeps what they got.
pub(in crate::askpass) struct Fake {
    args: RefCell<Option<Result<Vec<OsString>, ArgsError>>>,
    resolution: Result<Destination, String>,
    pub(in crate::askpass) resolutions: Cell<u32>,
    pub(in crate::askpass) executable_reads: Cell<u32>,
    resolved: RefCell<Vec<(PathBuf, Vec<OsString>)>>,
}

fn destination(user: &str, hostname: &str) -> Destination {
    Destination {
        user: user.to_owned(),
        hostname: hostname.to_owned(),
    }
}

fn argv(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

impl Fake {
    pub(in crate::askpass) fn resolving_to(user: &str, hostname: &str) -> Self {
        Self {
            args: RefCell::new(Some(Ok(argv(&["ssh", "-p", "2222", "admin@h"])))),
            resolution: Ok(destination(user, hostname)),
            resolutions: Cell::new(0),
            executable_reads: Cell::new(0),
            resolved: RefCell::new(Vec::new()),
        }
    }

    pub(in crate::askpass) fn failing_with(cause: &str) -> Self {
        Self {
            resolution: Err(cause.to_owned()),
            ..Self::resolving_to("x", "y")
        }
    }

    fn with_args(self, args: Result<Vec<OsString>, ArgsError>) -> Self {
        *self.args.borrow_mut() = Some(args);
        self
    }
}

impl Target for Fake {
    fn executable(&self, _: Pid) -> Result<PathBuf, ArgsError> {
        self.executable_reads.set(self.executable_reads.get() + 1);
        Ok(PathBuf::from("/opt/r/ssh"))
    }

    fn args(&self, _: Pid) -> Result<Vec<OsString>, ArgsError> {
        self.args.borrow_mut().take().expect("arguments read once")
    }

    fn resolve(&self, ssh: &Path, args: &[OsString]) -> Result<Destination, String> {
        self.resolutions.set(self.resolutions.get() + 1);
        self.resolved
            .borrow_mut()
            .push((ssh.to_path_buf(), args.to_vec()));
        self.resolution.clone()
    }
}

/// Backend double that only counts reads.
#[derive(Default)]
pub(in crate::askpass) struct Reads(pub(in crate::askpass) Cell<u32>);

impl Backend for Reads {
    fn exists(&self, _: &EntryName) -> Result<bool, BackendError> {
        unreachable!()
    }
    fn read(&self, _: &EntryName) -> Result<Secret, BackendError> {
        self.0.set(self.0.get() + 1);
        Ok(Secret::new(CANARY.to_vec()))
    }
    fn write(&self, _: &WriteRequest<'_>) -> Result<(), BackendError> {
        unreachable!()
    }
    fn delete(&self, _: &EntryName) -> Result<(), BackendError> {
        unreachable!()
    }
    fn list(&self) -> Result<Vec<String>, BackendError> {
        unreachable!()
    }
    fn label(&self) -> &'static str {
        "stub"
    }
}

pub(in crate::askpass) struct World {
    pub(in crate::askpass) _tmp: TempDir,
    pub(in crate::askpass) dir: PathBuf,
    pub(in crate::askpass) store: RecordStore,
    pub(in crate::askpass) requester: Requester,
    pub(in crate::askpass) lines: RefCell<Vec<String>>,
}

pub(in crate::askpass) fn world() -> World {
    let tmp = TempDir::new().unwrap();
    let pid = Pid::try_from(std::process::id()).unwrap();
    let start = procinfo::start_time(pid).unwrap();
    let dir = tmp.path().join("records");
    World {
        store: RecordStore::at(dir.clone(), Some(BootId::new("boot-a".to_owned()))),
        dir,
        requester: Requester::without_handle(pid, start),
        lines: RefCell::new(Vec::new()),
        _tmp: tmp,
    }
}

impl World {
    pub(in crate::askpass) fn check(
        &self,
        fake: &Fake,
        binding: Option<&str>,
        entry: &str,
    ) -> Verdict {
        let log = |text: &str| self.lines.borrow_mut().push(text.to_owned());
        HostCheck {
            target: fake,
            records: &self.store,
            binding: binding.map(OsStr::new),
            log: &log,
        }
        .run(&self.requester, OsStr::new(entry))
    }

    pub(in crate::askpass) fn logged(&self) -> Vec<String> {
        self.lines.borrow().clone()
    }

    pub(in crate::askpass) fn pid(&self) -> Pid {
        self.requester.pid
    }

    pub(in crate::askpass) fn release(
        &self,
        reads: &Reads,
        verdict: &Verdict,
    ) -> Result<(), ReleaseError> {
        let lookup_failure = match verdict {
            Verdict::RecordUnusable(cause) => Some(cause.as_str()),
            _ => None,
        };
        Release {
            requester: &self.requester,
            records: &self.store,
            backend: reads,
            lookup_failure,
            log: &|_| {},
        }
        .run(OsStr::new("router"), &mut Vec::new())
    }
}

fn delegated(verdict: Verdict) -> String {
    match verdict {
        Verdict::Delegate(line) => line,
        other => panic!("expected a delegation, got {other:?}"),
    }
}

#[test]
fn no_check_is_due_for_the_wrapper_itself_without_binding_data() {
    // BR-32 a: plain `--pass` and the default entry (R is W, the variable is removed).
    let (world, fake) = (world(), Fake::resolving_to("admin", "evil"));

    let verdict = world.check(&fake, None, "router");

    assert_eq!(verdict, Verdict::Bound);
    assert_eq!(fake.resolutions.get(), 0);
    assert!(world.logged().is_empty());
    assert!(!world.dir.exists(), "the lookup creates nothing");
}

#[test]
fn a_requester_that_is_not_the_wrapper_is_checked_even_without_binding_data() {
    let (mut world, fake) = (world(), Fake::resolving_to("admin", "good"));
    world.requester.wrapper = world.requester.pid + 1;

    let line = delegated(world.check(&fake, None, "router"));

    assert_eq!(
        line,
        format!(
            "cannot determine the destination of ssh process {}: no binding data; \
             prompt delegated",
            world.pid()
        )
    );
}

#[test]
fn an_empty_binding_value_is_present_and_invalid() {
    let (world, fake) = (world(), Fake::resolving_to("admin", "good"));

    let line = delegated(world.check(&fake, Some(""), "router"));

    assert!(
        line.ends_with("invalid binding data; prompt delegated"),
        "{line}"
    );
}

// SC-174 rows 8-9 and A-54 through the real host check.
#[test]
fn cidr_data_is_invalid_in_version_1_and_an_unknown_version_and_released_in_version_2() {
    let cidr_rule = "router\troot@10.0.5.0/24";
    for (version, released) in [("3", false), ("1", false), ("2", true)] {
        let (world, fake) = (world(), Fake::resolving_to("root", "10.0.5.7"));
        let value = format!("{version}\n{cidr_rule}");

        let verdict = world.check(&fake, Some(&value), "router");

        if released {
            assert_eq!(verdict, Verdict::Bound, "version {version}");
            continue;
        }
        let line = delegated(verdict);
        assert!(
            line.ends_with("invalid binding data; prompt delegated"),
            "version {version}: {line}"
        );
    }
}

#[test]
fn a_bound_destination_passes_and_logs_the_rule_that_names_the_entry() {
    let (world, fake) = (world(), Fake::resolving_to("admin", "good"));

    let verdict = world.check(&fake, Some(ROUTER_FOR_GOOD), "router");

    assert_eq!(verdict, Verdict::Bound);
    assert_eq!(
        world.logged(),
        [
            "release record: none".to_owned(),
            format!(
                "destination of {}: admin@good: rule 1 'admin@good' names 'router'",
                world.pid()
            ),
        ]
    );
}

#[test]
fn ssh_g_gets_the_requesters_executable_and_arguments_without_argv0() {
    let (world, fake) = (world(), Fake::resolving_to("admin", "good"));

    world.check(&fake, Some(ROUTER_FOR_GOOD), "router");

    assert_eq!(
        *fake.resolved.borrow(),
        [(
            PathBuf::from("/opt/r/ssh"),
            argv(&["-p", "2222", "admin@h"])
        )]
    );
}

#[test]
fn an_unbound_destination_is_delegated_with_the_line_of_fr145() {
    let (world, fake) = (world(), Fake::resolving_to("admin", "evil"));

    let line = delegated(world.check(&fake, Some(ROUTER_FOR_GOOD), "router"));

    assert_eq!(
        line,
        "entry 'router' is not bound to admin@evil; prompt delegated"
    );
    assert_eq!(
        world.logged()[1],
        format!(
            "destination of {}: admin@evil: no rule matches",
            world.pid()
        )
    );
}

#[test]
fn the_first_matching_rule_decides_even_when_a_later_one_names_the_entry() {
    let (world, fake) = (world(), Fake::resolving_to("admin", "good"));
    let binding = "1\nother\t*@good\nrouter\tadmin@good";

    let line = delegated(world.check(&fake, Some(binding), "router"));

    assert!(line.contains("is not bound to admin@good"), "{line}");
    assert_eq!(
        world.logged()[1],
        format!(
            "destination of {}: admin@good: rule 1 '*@good' names 'other'",
            world.pid()
        )
    );
}

#[test]
fn the_entry_is_compared_byte_for_byte() {
    let (world, fake) = (world(), Fake::resolving_to("admin", "good"));

    let verdict = world.check(&fake, Some(ROUTER_FOR_GOOD), "Router");

    assert!(matches!(verdict, Verdict::Delegate(_)), "{verdict:?}");
}

#[test]
fn an_invalid_entry_name_is_not_bound_and_shown_in_display_form() {
    // E-59 beats E-18 (SC-147).
    let (world, fake) = (world(), Fake::resolving_to("admin", "good"));

    let line = delegated(world.check(&fake, Some("1\nrouter\t*"), "bad\x1bname"));

    assert_eq!(
        line,
        "entry 'bad^[name' is not bound to admin@good; prompt delegated"
    );
}

#[test]
fn unreadable_arguments_are_undeterminable_with_the_cause_and_run_no_ssh_g() {
    let cases = [
        (
            ArgsError::Read("EPERM".to_owned()),
            "cannot read the arguments: EPERM",
        ),
        (ArgsError::Gone, "ssh process is gone"),
    ];
    for (error, cause) in cases {
        let world = world();
        let fake = Fake::resolving_to("admin", "good").with_args(Err(error));

        let line = delegated(world.check(&fake, Some(ROUTER_FOR_GOOD), "router"));

        assert_eq!(
            line,
            format!(
                "cannot determine the destination of ssh process {}: {cause}; \
                 prompt delegated",
                world.pid()
            )
        );
        assert_eq!(fake.resolutions.get(), 0);
    }
}

#[test]
fn an_empty_argument_list_is_unreadable() {
    let (world, fake) = (world(), Fake::resolving_to("admin", "good"));
    let fake = fake.with_args(Ok(Vec::new()));

    let line = delegated(world.check(&fake, Some(ROUTER_FOR_GOOD), "router"));

    assert!(line.contains("unexpected argument data"), "{line}");
}

#[test]
fn a_requester_of_pid_1_or_less_is_gone_and_its_arguments_are_not_read() {
    for pid in [1, 0] {
        let (mut world, fake) = (world(), Fake::resolving_to("admin", "good"));
        world.requester.pid = pid;

        let line = delegated(world.check(&fake, Some(ROUTER_FOR_GOOD), "router"));

        assert!(
            line.contains(&format!("process {pid}: ssh process is gone")),
            "{line}"
        );
        assert!(fake.args.borrow().is_some(), "arguments of {pid} were read");
        assert_eq!(
            fake.executable_reads.get(),
            0,
            "executable of {pid} was read"
        );
    }
}

#[test]
fn a_failed_ssh_g_is_undeterminable_with_its_cause() {
    let (world, fake) = (world(), Fake::failing_with("timed out"));

    let line = delegated(world.check(&fake, Some(ROUTER_FOR_GOOD), "router"));

    assert!(line.ends_with(": timed out; prompt delegated"), "{line}");
    assert_eq!(
        world.logged()[1],
        format!("destination of {}: undeterminable: timed out", world.pid())
    );
}

#[test]
fn the_cause_of_a_real_failed_ssh_g_has_no_message_prefix() {
    let cause = Live
        .resolve(Path::new("/nonexistent/ssh"), &[])
        .unwrap_err();

    assert!(!cause.starts_with("cannot resolve"), "{cause}");
    assert!(cause.contains("No such file"), "{cause}");
}
