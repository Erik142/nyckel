//! FR-225, SC-67: stdout goes straight into the caller's buffer, and no failed read leaves a
//! byte of it there.

use super::tests::{SHORT, fixture, spec};
use super::*;

/// Fills a 1024-byte buffer with 0xAA, runs the read and returns the result and the buffer.
fn read_with(body: &str, timeout: Duration) -> (Result<usize, ReadError>, Vec<u8>) {
    let f = fixture();
    let op = f.op(body);
    let mut buffer = vec![0xAA; 1024];
    let result = read_into(&mut buffer, &spec(&op, timeout), &|_| {});
    (result, buffer)
}

#[test]
fn a_successful_read_leaves_the_secret_at_the_start_of_the_buffer() {
    let (result, buffer) = read_with("printf 'abc\\n'", SHORT);

    assert_eq!(result.unwrap(), 3);
    assert_eq!(&buffer[..3], b"abc");
}

#[test]
fn every_failed_read_leaves_the_whole_buffer_zeroed() {
    let failures = [
        (
            "printf 'secret-bytes'; echo oops >&2; exit 1",
            "non-zero exit",
        ),
        ("printf 'sec\\0ret'", "NUL in the output"),
        ("printf 'sec\\rret'", "CR in the output"),
        ("printf 'secret\\n\\n'", "LF left after one is removed"),
        (
            "head -c 1025 /dev/zero | tr '\\0' a",
            "output over 1024 bytes",
        ),
        ("printf 'secret-bytes'; kill -9 $$", "killed by a signal"),
    ];
    for (body, what) in failures {
        let (result, buffer) = read_with(body, SHORT);

        assert!(result.is_err(), "{what}");
        assert!(buffer.iter().all(|b| *b == 0), "{what}: buffer not zeroed");
    }
}

#[test]
fn a_timed_out_read_leaves_the_whole_buffer_zeroed() {
    let f = fixture();
    let marker = f.dir.path().join("written");
    // 1 MiB of stderr is far more than a pipe holds, so the script reaches the marker only if
    // the read loop went on for long after the secret was in the stdout pipe: the secret has
    // been in the buffer. The limit is generous so that the script gets there.
    let op = f.op(&format!(
        "printf 'secret-bytes'; /usr/bin/head -c 1048576 /dev/zero >&2; : > '{}'; \
         exec /bin/sleep 120",
        marker.display()
    ));
    let mut buffer = vec![0xAA; 1024];

    let result = read_into(&mut buffer, &spec(&op, Duration::from_secs(5)), &|_| {});

    assert!(matches!(result, Err(ReadError::TimedOut)));
    assert!(marker.exists(), "timed out before the secret was read");
    assert!(buffer.iter().all(|b| *b == 0));
}

#[test]
fn a_start_failure_leaves_the_buffer_zeroed_too() {
    let mut buffer = vec![0xAA; 1024];

    let result = read_into(
        &mut buffer,
        &spec(Path::new("/nonexistent/op"), SHORT),
        &|_| {},
    );

    assert!(matches!(result, Err(ReadError::Start(_))));
    assert!(buffer.iter().all(|b| *b == 0));
}
