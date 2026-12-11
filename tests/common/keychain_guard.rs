//! Guard for native macOS keychain tests (environment gate EG-2).
//!
//! Native tests act on the operator's default keychain, so the guard first moves the default
//! keychain and the search list to a temporary keychain, and puts both back on drop, also when
//! the test body panicked. It refuses to do anything unless `SSH_PASS_NATIVE_TESTS=1`. All
//! `security` calls go through one injectable program path, so the guard itself is tested
//! against a fake `security` script and never needs a real keychain.
//!
//! Limits: a process killed by SIGKILL cannot restore anything. Meant for CI runners; do not
//! run on a machine whose keychain setup matters.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tempfile::TempDir;

pub const OPT_IN_VAR: &str = "SSH_PASS_NATIVE_TESTS";
const SECURITY: &str = "/usr/bin/security";
/// Password of the throwaway keychain; protects nothing.
const KEYCHAIN_PASSWORD: &str = "ssh-pass-test";

/// The guard changes process-external global state, so guarded tests run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// Whether the operator allowed native tests (`SSH_PASS_NATIVE_TESTS=1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptIn {
    Enabled,
    Disabled,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GuardError {
    /// `SSH_PASS_NATIVE_TESTS=1` is not set; nothing was touched.
    NotEnabled,
    /// The default keychain or search list is empty, so there is nothing safe to restore to;
    /// nothing was changed.
    NothingToRestore,
    /// A `security` call failed.
    Security { command: String, detail: String },
    /// The default keychain is not the temporary one after switching.
    DefaultNotSwitched { expected: PathBuf, actual: PathBuf },
}

/// Holds the temporary default keychain for the lifetime of one test.
pub struct KeychainGuard {
    program: PathBuf,
    keychain: PathBuf,
    saved_default: PathBuf,
    saved_list: Vec<PathBuf>,
    created: bool,
    switched: bool,
    _dir: TempDir,
    _serial: MutexGuard<'static, ()>,
}

impl KeychainGuard {
    /// Uses the system `security` tool; opt-in comes from `SSH_PASS_NATIVE_TESTS`.
    pub fn enter() -> Result<Self, GuardError> {
        let opt_in = if std::env::var(OPT_IN_VAR).as_deref() == Ok("1") {
            OptIn::Enabled
        } else {
            OptIn::Disabled
        };
        Self::enter_with(Path::new(SECURITY), opt_in)
    }

    pub fn enter_with(program: &Path, opt_in: OptIn) -> Result<Self, GuardError> {
        if opt_in == OptIn::Disabled {
            return Err(GuardError::NotEnabled);
        }
        let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let saved_default = first_path(&run(program, &["default-keychain", "-d", "user"])?);
        let saved_list = paths(&run(program, &["list-keychains", "-d", "user"])?);
        if saved_default.as_os_str().is_empty() || saved_list.is_empty() {
            return Err(GuardError::NothingToRestore);
        }
        let dir = tempfile::tempdir().expect("create temp dir for the test keychain");
        let mut guard = Self {
            program: program.to_path_buf(),
            keychain: dir.path().join("ssh-pass-test.keychain-db"),
            saved_default,
            saved_list,
            created: false,
            switched: false,
            _dir: dir,
            _serial: serial,
        };
        // On any error the early return drops `guard`, which undoes the completed steps.
        guard.create_and_switch()?;
        Ok(guard)
    }

    pub fn keychain_path(&self) -> &Path {
        &self.keychain
    }

    /// Runs `security` with the given arguments and returns its stdout.
    pub fn security(&self, args: &[&str]) -> Result<String, GuardError> {
        run(&self.program, args)
    }

    /// Locks the temporary keychain (for locked-keychain tests).
    pub fn lock(&self) -> Result<(), GuardError> {
        self.security_on_keychain("lock-keychain", &[]).map(drop)
    }

    fn security_on_keychain(&self, verb: &str, options: &[&str]) -> Result<String, GuardError> {
        let mut args = vec![verb];
        args.extend_from_slice(options);
        args.push(self.keychain.to_str().expect("utf-8 temp path"));
        self.security(&args)
    }

    fn create_and_switch(&mut self) -> Result<(), GuardError> {
        self.security_on_keychain("create-keychain", &["-p", KEYCHAIN_PASSWORD])?;
        self.created = true;
        // No lock timeout and no lock on sleep: a test must not find its keychain locked.
        self.security_on_keychain("set-keychain-settings", &[])?;
        self.security_on_keychain("unlock-keychain", &["-p", KEYCHAIN_PASSWORD])?;
        let target = self.keychain.to_string_lossy().into_owned();
        self.switched = true;
        self.security(&["list-keychains", "-d", "user", "-s", &target])?;
        self.security(&["default-keychain", "-d", "user", "-s", &target])?;
        let actual = first_path(&self.security(&["default-keychain", "-d", "user"])?);
        if same_file(&actual, &self.keychain) {
            Ok(())
        } else {
            Err(GuardError::DefaultNotSwitched {
                expected: self.keychain.clone(),
                actual,
            })
        }
    }

    /// Puts the previous default keychain and search list back, then removes the temporary one.
    /// The temporary keychain is never the default or in the list when it is deleted.
    fn restore(&self) -> Vec<GuardError> {
        let mut failures = Vec::new();
        if self.switched {
            let mut list_args = vec!["list-keychains", "-d", "user", "-s"];
            list_args.extend(self.saved_list.iter().filter_map(|p| p.to_str()));
            let default = self.saved_default.to_string_lossy().into_owned();
            let default_args = ["default-keychain", "-d", "user", "-s", &default];
            failures.extend(run(&self.program, &list_args).err());
            failures.extend(run(&self.program, &default_args).err());
        }
        // Deleting while the default or list may still point at it could drop the user's
        // configuration, so a failed restore leaves the temporary keychain in place.
        if self.created && failures.is_empty() {
            let target = self.keychain.to_string_lossy().into_owned();
            failures.extend(run(&self.program, &["delete-keychain", &target]).err());
        } else if self.created {
            eprintln!(
                "keychain guard: leaving {} in place",
                self.keychain.display()
            );
        }
        failures
    }
}

impl Drop for KeychainGuard {
    fn drop(&mut self) {
        // A panic in drop during unwinding would abort the test run, so report instead.
        for failure in self.restore() {
            eprintln!("keychain guard: restore step failed: {failure:?}");
        }
    }
}

fn run(program: &Path, args: &[&str]) -> Result<String, GuardError> {
    let command = format!("security {}", args.join(" "));
    let output = Command::new(program)
        .args(args.iter().map(OsStr::new))
        .output()
        .map_err(|e| GuardError::Security {
            command: command.clone(),
            detail: e.to_string(),
        })?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(GuardError::Security {
            command,
            detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

/// Paths printed by `security`: one per line, wrapped in double quotes and indented.
fn paths(output: &str) -> Vec<PathBuf> {
    output
        .lines()
        .map(|line| line.trim().trim_matches('"'))
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn first_path(output: &str) -> PathBuf {
    paths(output).into_iter().next().unwrap_or_default()
}

/// Equal after resolving symlinks such as `/var` -> `/private/var`, when the files exist.
fn same_file(a: &Path, b: &Path) -> bool {
    let resolve = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    resolve(a) == resolve(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const LOGIN: &str = "/Users/op/Library/Keychains/login.keychain-db";
    const SYSTEM: &str = "/Library/Keychains/System.keychain";

    /// A `security` stand-in that keeps its state in files next to the script and logs calls.
    const FAKE_SCRIPT: &str = r#"#!/bin/sh
d="$(dirname "$0")"
echo "$*" >> "$d/calls.log"
case "$1" in
default-keychain)
  if [ "$4" = "-s" ]; then
    [ -e "$d/fail-default" ] || printf '%s\n' "$5" > "$d/default"
  else
    printf '    "%s"\n' "$(cat "$d/default")"
  fi ;;
list-keychains)
  if [ "$4" = "-s" ]; then
    [ -e "$d/fail-restore" ] && { echo "list failed" >&2; exit 1; }
    shift 4; : > "$d/list"
    for k in "$@"; do echo "$k" >> "$d/list"; done
  else
    while read -r k; do printf '    "%s"\n' "$k"; done < "$d/list"
  fi ;;
create-keychain)
  [ -e "$d/fail-create" ] && { echo "create failed" >&2; exit 1; }
  : ;;
esac
"#;

    struct Fake {
        dir: TempDir,
    }

    impl Fake {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let script = dir.path().join("security");
            fs::write(&script, FAKE_SCRIPT).unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(dir.path().join("default"), format!("{LOGIN}\n")).unwrap();
            fs::write(dir.path().join("list"), format!("{LOGIN}\n{SYSTEM}\n")).unwrap();
            Self { dir }
        }

        fn program(&self) -> PathBuf {
            self.dir.path().join("security")
        }

        fn file(&self, name: &str) -> String {
            fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
        }

        fn fail(&self, marker: &str) {
            fs::write(self.dir.path().join(marker), "").unwrap();
        }

        fn assert_login_state_restored(&self) {
            assert_eq!(self.file("default"), format!("{LOGIN}\n"));
            assert_eq!(self.file("list"), format!("{LOGIN}\n{SYSTEM}\n"));
        }
    }

    #[test]
    fn refuses_without_opt_in_and_never_runs_security() {
        let fake = Fake::new();

        let result = KeychainGuard::enter_with(&fake.program(), OptIn::Disabled);

        assert_eq!(result.err(), Some(GuardError::NotEnabled));
        assert_eq!(fake.file("calls.log"), "");
    }

    #[test]
    fn points_default_and_list_at_the_temp_keychain_and_restores_on_drop() {
        let fake = Fake::new();
        {
            let guard = KeychainGuard::enter_with(&fake.program(), OptIn::Enabled).unwrap();
            let temp = guard.keychain_path().to_str().unwrap().to_owned();
            assert_eq!(fake.file("default"), format!("{temp}\n"));
            assert_eq!(fake.file("list"), format!("{temp}\n"));
        }
        fake.assert_login_state_restored();
        assert!(fake.file("calls.log").contains("delete-keychain /"));
    }

    #[test]
    fn restores_when_the_test_body_panics() {
        let fake = Fake::new();

        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let _guard = KeychainGuard::enter_with(&fake.program(), OptIn::Enabled).unwrap();
            panic!("test body failed");
        }));

        let payload = outcome.expect_err("the test body panics");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"test body failed"));
        fake.assert_login_state_restored();
    }

    #[test]
    fn never_modifies_the_login_keychain_itself() {
        let fake = Fake::new();
        drop(KeychainGuard::enter_with(&fake.program(), OptIn::Enabled).unwrap());

        let calls = fake.file("calls.log");
        let acting = [
            "create-keychain",
            "delete-keychain",
            "lock-keychain",
            "unlock-keychain",
        ];
        let acting_on_login = calls
            .lines()
            .filter(|c| acting.iter().any(|verb| c.starts_with(verb)))
            .filter(|c| c.contains("login.keychain"))
            .count();
        assert_eq!(acting_on_login, 0, "calls:\n{calls}");
    }

    #[test]
    fn failed_creation_leaves_default_and_list_untouched() {
        let fake = Fake::new();
        fake.fail("fail-create");

        let result = KeychainGuard::enter_with(&fake.program(), OptIn::Enabled);

        let Err(GuardError::Security { command, detail }) = result else {
            panic!("expected a security failure");
        };
        assert!(
            command.starts_with("security create-keychain -p"),
            "{command}"
        );
        assert_eq!(detail, "create failed");
        fake.assert_login_state_restored();
        assert!(!fake.file("calls.log").contains("delete-keychain"));
    }

    #[test]
    fn detects_a_default_that_did_not_switch_and_restores_the_list() {
        let fake = Fake::new();
        fake.fail("fail-default");

        let result = KeychainGuard::enter_with(&fake.program(), OptIn::Enabled);

        let Err(GuardError::DefaultNotSwitched { actual, .. }) = result else {
            panic!("expected DefaultNotSwitched");
        };
        assert_eq!(actual, PathBuf::from(LOGIN));
        fake.assert_login_state_restored();
    }

    #[test]
    fn empty_saved_search_list_is_refused_before_any_change() {
        let fake = Fake::new();
        fs::write(fake.dir.path().join("list"), "").unwrap();

        let result = KeychainGuard::enter_with(&fake.program(), OptIn::Enabled);

        assert_eq!(result.err(), Some(GuardError::NothingToRestore));
        assert_eq!(fake.file("default"), format!("{LOGIN}\n"));
        assert!(!fake.file("calls.log").contains("create-keychain"));
    }

    #[test]
    fn unreadable_saved_default_is_refused_before_any_change() {
        let fake = Fake::new();
        fs::remove_file(fake.dir.path().join("default")).unwrap();

        let result = KeychainGuard::enter_with(&fake.program(), OptIn::Enabled);

        assert_eq!(result.err(), Some(GuardError::NothingToRestore));
        assert!(!fake.file("calls.log").contains("create-keychain"));
    }

    #[test]
    fn failed_restore_leaves_the_temp_keychain_undeleted() {
        let fake = Fake::new();
        let guard = KeychainGuard::enter_with(&fake.program(), OptIn::Enabled).unwrap();
        fake.fail("fail-restore");

        drop(guard);

        assert!(!fake.file("calls.log").contains("delete-keychain"));
    }

    #[test]
    fn parses_quoted_indented_paths() {
        let out = "    \"/a/login.keychain-db\"\n    \"/b/System.keychain\"\n\n";
        assert_eq!(
            paths(out),
            vec![
                PathBuf::from("/a/login.keychain-db"),
                PathBuf::from("/b/System.keychain")
            ]
        );
    }
}
