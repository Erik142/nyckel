//! Opening and reading the config file (BR-28 a to c, DN-15).

use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Largest accepted file (BR-28 c).
const MAX_BYTES: usize = 65536;

/// The part of the file status that BR-28 b looks at. A plain value so a unit test can replace
/// the status of the opened file (SC-117).
#[derive(Debug, Clone, Copy)]
pub(super) struct FileStatus {
    pub regular: bool,
    pub uid: u32,
    pub mode: u32,
}

impl FileStatus {
    fn of(metadata: &Metadata) -> Self {
        Self {
            regular: metadata.is_file(),
            uid: metadata.uid(),
            mode: metadata.mode(),
        }
    }
}

/// BR-28 b: a regular file, owned by `real_uid` or root, not writable by group or others.
/// Returns the reason of BR-28 g.
pub(super) fn check_status(status: FileStatus, real_uid: u32) -> Result<(), &'static str> {
    if !status.regular {
        Err("not a regular file")
    } else if status.uid != real_uid && status.uid != 0 {
        Err("not owned by you or root")
    } else if status.mode & 0o022 != 0 {
        Err("writable by group or others")
    } else {
        Ok(())
    }
}

/// Opens `path` without blocking and without refusing symbolic links (DN-15), checks the status
/// of the opened descriptor, and reads at most one byte more than the limit. `Ok(None)` is BR-28 a
/// (the path does not exist); `Err` is the reason text of BR-28 g.
pub(super) fn read_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    // std adds O_CLOEXEC. O_NONBLOCK keeps a FIFO from blocking the open. O_NOCTTY keeps a
    // terminal device named by the path from becoming our controlling terminal.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(cannot_read(&e)),
    };
    let metadata = file.metadata().map_err(|e| cannot_read(&e))?;
    // SAFETY: getuid cannot fail and takes no arguments.
    let real_uid = unsafe { libc::getuid() };
    check_status(FileStatus::of(&metadata), real_uid).map_err(str::to_owned)?;
    read_limited(file).map(Some)
}

fn read_limited(file: File) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| cannot_read(&e))?;
    if bytes.len() > MAX_BYTES {
        return Err(format!("larger than {MAX_BYTES} bytes"));
    }
    Ok(bytes)
}

fn cannot_read(error: &std::io::Error) -> String {
    format!("cannot read: {error}")
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use super::*;

    fn status(uid: u32, mode: u32) -> FileStatus {
        FileStatus {
            regular: true,
            uid,
            mode,
        }
    }

    // SC-117 with the operator's real user ID 501, plus the group and other write bits.
    #[test]
    fn the_status_rule_follows_the_scenario_table() {
        let cases = [
            (501, 0o600, Ok(())),
            (0, 0o444, Ok(())),
            (502, 0o644, Err("not owned by you or root")),
            (0, 0o664, Err("writable by group or others")),
            (501, 0o602, Err("writable by group or others")),
            (501, 0o620, Err("writable by group or others")),
            (501, 0o644, Ok(())),
        ];
        for (uid, mode, expected) in cases {
            assert_eq!(
                check_status(status(uid, mode), 501),
                expected,
                "{uid} {mode:o}"
            );
        }
    }

    #[test]
    fn a_file_that_is_not_regular_is_rejected_before_owner_and_mode() {
        let status = FileStatus {
            regular: false,
            uid: 502,
            mode: 0o777,
        };

        assert_eq!(check_status(status, 501), Err("not a regular file"));
    }

    fn file_with(content: &[u8], mode: u32) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        (dir, path)
    }

    #[test]
    fn a_missing_path_and_a_dangling_symlink_are_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        symlink(dir.path().join("gone"), &link).unwrap();

        assert_eq!(read_file(&dir.path().join("none")), Ok(None));
        assert_eq!(read_file(&link), Ok(None));
    }

    #[test]
    fn a_symlink_to_an_acceptable_file_is_followed() {
        let (dir, target) = file_with(b"x = 1", 0o600);
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();

        assert_eq!(read_file(&link), Ok(Some(b"x = 1".to_vec())));
    }

    #[test]
    fn modes_that_others_can_write_are_rejected_and_read_only_modes_pass() {
        let writable = Err("writable by group or others".to_owned());
        let readable = Ok(Some(Vec::new()));
        let cases = [
            (0o620, &writable),
            (0o602, &writable),
            (0o400, &readable),
            (0o644, &readable),
        ];
        for (mode, expected) in cases {
            let (_dir, path) = file_with(b"", mode);

            assert_eq!(&read_file(&path), expected, "{mode:o}");
        }
    }

    #[test]
    fn a_mode_zero_file_cannot_be_opened() {
        let (_dir, path) = file_with(b"", 0o000);
        // SAFETY: geteuid cannot fail and takes no arguments.
        if unsafe { libc::geteuid() } == 0 {
            // Root opens anything, so the row is not testable; say so instead of passing quietly.
            eprintln!("SKIPPED: running as root, the mode-0000 row needs a non-root user");
            return;
        }

        let reason = read_file(&path).unwrap_err();

        assert!(reason.starts_with("cannot read: "), "{reason}");
    }

    #[test]
    fn a_fifo_without_a_writer_returns_at_once_as_not_regular() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

        assert_eq!(read_file(&path), Err("not a regular file".to_owned()));
    }

    #[test]
    fn the_size_limit_is_65536_bytes_inclusive() {
        let (_a, exact) = file_with(&vec![b'#'; 65536], 0o600);
        let (_b, over) = file_with(&vec![b'#'; 65537], 0o600);

        assert_eq!(read_file(&exact).unwrap().unwrap().len(), 65536);
        assert_eq!(read_file(&over), Err("larger than 65536 bytes".to_owned()));
    }
}
