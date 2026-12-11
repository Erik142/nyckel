//! macOS sources (DN-01, DN-02, DN-03): `proc_pidinfo`, `proc_pidpath`, `sysctl kern.boottime`.

use std::ffi::{OsString, c_int, c_void};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use super::{BootId, Pid, StartTime, Unreadable};

/// `<sec>.<usec as 6 digits>`; a microsecond field of one million or more is not a valid time.
fn format_time(sec: u64, usec: u64) -> Result<String, Unreadable> {
    if usec >= 1_000_000 {
        return Err(Unreadable);
    }
    Ok(format!("{sec}.{usec:06}"))
}

fn bsd_info(pid: Pid) -> Result<libc::proc_bsdinfo, Unreadable> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = c_int::try_from(size_of::<libc::proc_bsdinfo>()).map_err(|_| Unreadable)?;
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
        return Err(Unreadable);
    }
    // SAFETY: the kernel filled the whole struct (`written == size`); it is plain integers.
    Ok(unsafe { info.assume_init() })
}

pub(super) fn start_time(pid: Pid) -> Result<StartTime, Unreadable> {
    let info = bsd_info(pid)?;
    format_time(info.pbi_start_tvsec, info.pbi_start_tvusec).map(StartTime::new)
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

pub(super) fn boot_id() -> Result<BootId, Unreadable> {
    let mut boot = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut len: libc::size_t = size_of::<libc::timeval>();
    // SAFETY: the name is NUL-terminated; `boot` is writable for `len` bytes and `len` holds
    // its size, so the kernel writes within the struct; no new value is set (null, 0).
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            std::ptr::from_mut(&mut boot).cast::<c_void>(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 || len != size_of::<libc::timeval>() {
        return Err(Unreadable);
    }
    let sec = u64::try_from(boot.tv_sec).map_err(|_| Unreadable)?;
    let usec = u64::try_from(boot.tv_usec).map_err(|_| Unreadable)?;
    format_time(sec, usec).map(BootId::new)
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
    fn start_and_boot_text_have_sec_dot_six_digits_form() {
        let start = start_time(Pid::try_from(std::process::id()).expect("pid")).expect("start");
        for text in [
            start.as_str().to_owned(),
            boot_id().expect("boot").to_string(),
        ] {
            let (sec, usec) = text.split_once('.').expect("dot");
            assert!(sec.parse::<u64>().is_ok(), "{text}");
            assert_eq!(usec.len(), 6, "{text}");
            assert!(usec.bytes().all(|b| b.is_ascii_digit()), "{text}");
        }
    }
}
