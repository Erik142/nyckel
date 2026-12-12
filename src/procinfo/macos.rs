//! macOS sources (DN-01, DN-02, DN-03): `proc_pidinfo`, `proc_pidpath`, `sysctl kern.bootsessionuuid`.

use std::ffi::{OsString, c_int, c_void};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use super::args::MAX_ARGS_BYTES;
use super::{BootId, Pid, StartLookup, StartTime, Unreadable, means_gone};

/// `<sec>.<usec as 6 digits>`; a microsecond field of one million or more is not a valid time.
fn format_time(sec: u64, usec: u64) -> Result<String, Unreadable> {
    if usec >= 1_000_000 {
        return Err(Unreadable);
    }
    Ok(format!("{sec}.{usec:06}"))
}

fn bsd_info(pid: Pid) -> Result<libc::proc_bsdinfo, Unreadable> {
    query_bsd_info(pid).map_err(|_| Unreadable)
}

/// The error is the errno of the failed call, `None` when the call set none.
fn query_bsd_info(pid: Pid) -> Result<libc::proc_bsdinfo, Option<i32>> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = c_int::try_from(size_of::<libc::proc_bsdinfo>()).map_err(|_| None)?;
    // SAFETY: `info` is a writable buffer of exactly `size` bytes; the kernel writes at most
    // `size` bytes and returns the byte count, which is checked before the value is used.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast::<c_void>(),
            size,
        )
    };
    if written != size {
        // proc_pidinfo returns 0 and sets errno (ESRCH for a missing process).
        return Err(std::io::Error::last_os_error().raw_os_error());
    }
    // SAFETY: the kernel filled the whole struct (`written == size`); it is plain integers.
    Ok(unsafe { info.assume_init() })
}

pub(super) fn start_time(pid: Pid) -> Result<StartTime, Unreadable> {
    let info = bsd_info(pid)?;
    format_time(info.pbi_start_tvsec, info.pbi_start_tvusec).map(StartTime::new)
}

pub(super) fn start_lookup(pid: Pid) -> StartLookup {
    match query_bsd_info(pid) {
        Ok(info) => format_time(info.pbi_start_tvsec, info.pbi_start_tvusec)
            .map_or(StartLookup::Unknown, |text| {
                StartLookup::Found(StartTime::new(text))
            }),
        Err(errno) if means_gone(errno) => StartLookup::Gone,
        Err(_) => StartLookup::Unknown,
    }
}

pub(super) fn parent_pid(pid: Pid) -> Result<Pid, Unreadable> {
    Pid::try_from(bsd_info(pid)?.pbi_ppid).map_err(|_| Unreadable)
}

pub(super) fn executable_path(pid: Pid) -> Result<PathBuf, Unreadable> {
    let cap = u32::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).map_err(|_| Unreadable)?;
    let mut buf = vec![0u8; usize::try_from(cap).map_err(|_| Unreadable)?];
    // SAFETY: `buf` is writable for `cap` bytes and the kernel writes at most `cap` bytes.
    let len = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), cap) };
    let len = usize::try_from(len).map_err(|_| Unreadable)?;
    if len == 0 || len > buf.len() {
        return Err(Unreadable);
    }
    buf.truncate(len);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

/// `sysctl` `{CTL_KERN, KERN_PROCARGS2, pid}` into a buffer of `KERN_ARGMAX` bytes (DN-11),
/// at most `MAX_ARGS_BYTES`. A process of another user or a missing PID gives `EINVAL`.
pub(super) fn raw_args(pid: Pid) -> std::io::Result<Vec<u8>> {
    let mut max: c_int = 0;
    sysctl_read(
        &mut [libc::CTL_KERN, libc::KERN_ARGMAX],
        (&raw mut max).cast::<c_void>(),
        size_of::<c_int>(),
    )?;
    let cap = usize::try_from(max)
        .map_err(|_| std::io::Error::other("invalid KERN_ARGMAX"))?
        .min(MAX_ARGS_BYTES);
    let mut buf = vec![0u8; cap];
    let len = sysctl_read(
        &mut [libc::CTL_KERN, libc::KERN_PROCARGS2, pid],
        buf.as_mut_ptr().cast::<c_void>(),
        cap,
    )?;
    buf.truncate(len);
    Ok(buf)
}

/// The only `sysctl` call for arguments. Returns the number of bytes written.
fn sysctl_read(mib: &mut [c_int], out: *mut c_void, capacity: usize) -> std::io::Result<usize> {
    let mut len: libc::size_t = capacity;
    let mib_len = libc::c_uint::try_from(mib.len()).map_err(std::io::Error::other)?;
    // SAFETY: `mib` is a valid array of `mib_len` ints; `out` is writable for `capacity` bytes
    // and `len` holds that size, so the kernel writes within it; no new value is set (null, 0).
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib_len,
            out,
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(len.min(capacity))
}

/// `kern.bootsessionuuid`, not `kern.boottime`: the kernel moves `kern.boottime` when the wall
/// clock is stepped (NTP, manual change), which would make every record of this boot look like
/// it belongs to another one. The session UUID is fixed at boot.
pub(super) fn boot_id() -> Result<BootId, Unreadable> {
    let mut buf = [0u8; 64];
    let mut len: libc::size_t = buf.len();
    // SAFETY: the name is NUL-terminated; `buf` is writable for `len` bytes and `len` holds its
    // size, so the kernel writes within it; no new value is set (null, 0).
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 || len > buf.len() {
        return Err(Unreadable);
    }
    parse_session_uuid(&buf[..len])
}

/// The sysctl string without its terminating NUL; empty or non-UTF-8 text is unreadable.
fn parse_session_uuid(raw: &[u8]) -> Result<BootId, Unreadable> {
    let text = raw.strip_suffix(&[0]).unwrap_or(raw);
    let text = std::str::from_utf8(text).map_err(|_| Unreadable)?;
    if text.is_empty() {
        return Err(Unreadable);
    }
    Ok(BootId::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_is_padded_to_six_digits() {
        assert_eq!(
            format_time(1_700_000_000, 42).as_deref(),
            Ok("1700000000.000042")
        );
        assert_eq!(format_time(5, 999_999).as_deref(), Ok("5.999999"));
        assert_eq!(format_time(0, 0).as_deref(), Ok("0.000000"));
    }

    #[test]
    fn time_with_out_of_range_microseconds_is_unreadable() {
        assert_eq!(format_time(5, 1_000_000), Err(Unreadable));
    }

    #[test]
    fn start_text_has_sec_dot_six_digits_form() {
        let start = start_time(Pid::try_from(std::process::id()).expect("pid")).expect("start");
        let (sec, usec) = start.as_str().split_once('.').expect("dot");
        assert!(sec.parse::<u64>().is_ok(), "{start}");
        assert_eq!(usec.len(), 6, "{start}");
        assert!(usec.bytes().all(|b| b.is_ascii_digit()), "{start}");
    }

    #[test]
    fn session_uuid_drops_the_trailing_nul() {
        let id = parse_session_uuid(b"6C2F0F52-0000-4000-8000-0123456789AB\0").expect("uuid");
        assert_eq!(id.as_str(), "6C2F0F52-0000-4000-8000-0123456789AB");
    }

    #[test]
    fn empty_or_non_utf8_session_uuid_is_unreadable() {
        assert_eq!(parse_session_uuid(b"\0"), Err(Unreadable));
        assert_eq!(parse_session_uuid(b""), Err(Unreadable));
        assert_eq!(parse_session_uuid(b"\xff\0"), Err(Unreadable));
    }

    #[test]
    fn boot_id_is_a_uuid_string() {
        let id = boot_id().expect("boot id");
        assert_eq!(id.as_str().len(), 36, "{id}");
    }
}
