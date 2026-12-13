//! Canary guard (SC-66, NFR-03): the secret `canary-7f3a9c` must never leave the process that
//! released it except on the askpass pipe. The guard scans what a test leaves behind:
//! recorded argv and environment, captured stderr, and every file under the test's `HOME`,
//! `TMPDIR` and `XDG_RUNTIME_DIR`. The fake state file is the test's secret store and is
//! excluded, as are the records that legitimately hold the released secret (askpass output and
//! answers).

use std::fs;
use std::path::{Path, PathBuf};

use super::{CANARY, OP_CANARY};

/// Record files that hold the released secret by design.
const SECRET_BEARING_RECORDS: [&str; 2] = ["askpass_stdout", "answer"];

/// Where the guard looks. Paths, not a `Sandbox`, so the scan is testable in isolation.
pub struct ScanTargets<'a> {
    /// Directories scanned in full: `HOME`, `TMPDIR`, `XDG_RUNTIME_DIR`.
    pub dirs: Vec<PathBuf>,
    /// Record directory (scanned recursively, minus secret-bearing records).
    pub records: PathBuf,
    /// Captured stderr of the processes the test ran.
    pub stderr: &'a [Vec<u8>],
    /// The fake state file; it and its `.lock`, `.go`, `.tmp` siblings are skipped.
    pub state_file: PathBuf,
}

/// Either secret: the fake backend's (`CANARY`) or the fake `op`'s (`OP_CANARY`).
fn contains_canary(bytes: &[u8]) -> bool {
    [CANARY, OP_CANARY]
        .iter()
        .any(|canary| bytes.windows(canary.len()).any(|w| w == canary.as_bytes()))
}

/// Regular files under `dir`, recursively. Directories are entered only when they are real
/// directories (no symlink loops); FIFOs, sockets and devices are skipped because opening a
/// FIFO without a writer blocks (SC-116 leaves one in the config directory).
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            files.extend(files_under(&path));
        } else if fs::metadata(&path).is_ok_and(|m| m.is_file()) {
            files.push(path);
        }
    }
    files
}

fn is_state_file(path: &Path, state_file: &Path) -> bool {
    let name = path.to_string_lossy();
    let state = state_file.to_string_lossy();
    name.strip_prefix(state.as_ref())
        .is_some_and(|rest| rest.is_empty() || [".lock", ".go", ".tmp"].contains(&rest))
}

fn is_secret_bearing(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    SECRET_BEARING_RECORDS
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Descriptions of every place where the canary was found (paths and stream names only;
/// never the secret itself).
pub fn findings(targets: &ScanTargets<'_>) -> Vec<String> {
    let mut found = Vec::new();
    let in_dirs = targets.dirs.iter().flat_map(|d| files_under(d));
    let records = files_under(&targets.records)
        .into_iter()
        .filter(|p| !is_secret_bearing(p));
    for path in in_dirs.chain(records) {
        if is_state_file(&path, &targets.state_file) {
            continue;
        }
        if fs::read(&path).is_ok_and(|bytes| contains_canary(&bytes)) {
            found.push(format!("file {}", path.display()));
        }
    }
    for (i, stderr) in targets.stderr.iter().enumerate() {
        if contains_canary(stderr) {
            found.push(format!("stderr of run #{}", i + 1));
        }
    }
    found
}

/// Panics, naming the places, when the canary was found.
pub fn assert_clean(targets: &ScanTargets<'_>) {
    let found = findings(targets);
    assert!(found.is_empty(), "canary leaked into: {}", found.join(", "));
}
