use super::test_support::{open_pty, set_nonblocking};
use super::*;

/// A pseudo-terminal pair: `Tty` on the slave side, the master to type and to look at.
struct Pair {
    tty: Tty,
    master: File,
}

fn pair() -> Pair {
    let (master, slave) = open_pty();
    Pair {
        tty: Tty::from_file(slave),
        master,
    }
}

impl Pair {
    fn type_ahead(&mut self, input: &[u8]) {
        self.master.write_all(input).expect("type");
    }

    /// Waits until the terminal has taken what was typed. Linux does that after the write has
    /// returned; the echo on the master side shows that it is done.
    fn wait_for_echo(&self) {
        let mut echo = libc::pollfd {
            fd: self.master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `echo` is one valid entry and the descriptor is open.
        assert_eq!(unsafe { libc::poll(&mut echo, 1, 5000) }, 1, "no echo");
    }

    fn echo_on(&self) -> bool {
        let termios = get_attributes(self.tty.file.as_raw_fd()).expect("tcgetattr");
        termios.c_lflag & libc::ECHO != 0
    }

    /// Everything the terminal has produced for the master side so far.
    fn echoed(&mut self) -> Vec<u8> {
        set_nonblocking(&self.master);
        let mut out = Vec::new();
        let _ = self.master.read_to_end(&mut out);
        out
    }
}

#[test]
fn echo_off_hides_the_typed_answer_and_restores_echo_afterwards() {
    let mut pair = pair();
    let mut line = ProtectedLine::new().expect("slot");

    let echo = pair.tty.quiet(Echo::Off).expect("quiet");
    assert!(!pair.echo_on());
    pair.type_ahead(b"pp\n");
    pair.tty.read_line(&mut line).expect("read");
    drop(echo);

    assert_eq!(line.as_bytes(), b"pp");
    assert!(pair.echo_on());
    assert!(!String::from_utf8_lossy(&pair.echoed()).contains("pp"));
}

#[test]
fn the_size_is_that_of_the_terminal() {
    let pair = pair();
    let size = |columns, lines| Size { columns, lines };
    assert_eq!(pair.tty.size().expect("size"), size(0, 0));

    // SAFETY: winsize is a plain C struct; all-zero is valid.
    let mut set: libc::winsize = unsafe { std::mem::zeroed() };
    (set.ws_col, set.ws_row) = (40, 10);
    // SAFETY: the descriptor is open and `set` is a valid in-pointer.
    let rc = unsafe { libc::ioctl(pair.master.as_raw_fd(), libc::TIOCSWINSZ, &set) };
    assert_eq!(rc, 0);

    assert_eq!(pair.tty.size().expect("size"), size(40, 10));
    let no_terminal = Tty::from_file(File::open("/dev/null").expect("open"));
    assert!(no_terminal.size().is_err());
}

/// The flags of the terminal, and whether it holds input that nothing has read.
fn state(pair: &Pair) -> (InputFlags, bool) {
    let flags = get_attributes(pair.tty.file.as_raw_fd()).unwrap().c_lflag;
    let flags = InputFlags {
        canonical: flags & libc::ICANON != 0,
        echo: flags & libc::ECHO != 0,
    };
    (flags, pair.tty.has_typed_input().unwrap())
}

const AS_BEFORE: InputFlags = InputFlags {
    canonical: true,
    echo: true,
};

// FR-304
#[test]
fn nothing_typed_is_no_reason_to_wait() {
    let pair = pair();
    let started_at = Instant::now();

    pair.tty.discard_typing(&|| true).expect("discard");

    assert!(started_at.elapsed() < QUIET_TIME);
    assert_eq!(state(&pair), (AS_BEFORE, false));
}

// FR-304: an incomplete line counts, and the keys that follow within the quiet time go with it
#[test]
fn a_word_that_is_being_typed_is_discarded_to_its_end() {
    let mut pair = pair();
    pair.type_ahead(b"s");
    pair.wait_for_echo();
    let mut typing = pair.master.try_clone().expect("dup");
    let typist = std::thread::spawn(move || {
        let mut last_key = Instant::now();
        for key in [b"e", b"c", b"r", b"e", b"t", b"\n"] {
            sleep(Duration::from_millis(150));
            // Taken before the write: the key can be seen before this thread runs again.
            last_key = Instant::now();
            typing.write_all(key).expect("type");
        }
        last_key
    });

    pair.tty.discard_typing(&|| true).expect("discard");

    let last_key = typist.join().expect("typist");
    assert!(last_key.elapsed() >= QUIET_TIME - POLL_STEP);
    assert_eq!(state(&pair), (AS_BEFORE, false));
    let echoed = String::from_utf8_lossy(&pair.echoed()).into_owned();
    assert!(!echoed.contains('t'), "{echoed:?}");
}

#[test]
fn discarding_ends_when_it_is_no_longer_wanted() {
    let mut pair = pair();
    pair.type_ahead(b"s");
    pair.wait_for_echo();
    let started_at = Instant::now();
    let rounds = std::cell::Cell::new(0);

    let is_wanted = || rounds.replace(rounds.get() + 1) < 3;
    pair.tty.discard_typing(&is_wanted).expect("discard");

    assert!(started_at.elapsed() < QUIET_TIME);
    assert_eq!(state(&pair), (AS_BEFORE, false));
}

#[test]
fn echo_on_shows_the_typed_answer() {
    let mut pair = pair();
    pair.type_ahead(b"yes\n");
    let mut line = ProtectedLine::new().expect("slot");

    assert!(pair.tty.quiet(Echo::On).expect("quiet").is_none());
    pair.tty.read_line(&mut line).expect("read");

    assert_eq!(line.as_bytes(), b"yes");
    assert!(String::from_utf8_lossy(&pair.echoed()).contains("yes"));
}

#[test]
fn typed_ahead_second_line_stays_queued() {
    let mut pair = pair();
    pair.type_ahead(b"one\ntwo\n");
    let (mut first, mut second) = (
        ProtectedLine::new().expect("slot"),
        ProtectedLine::new().expect("slot"),
    );

    pair.tty.read_line(&mut first).expect("first");
    pair.tty.read_line(&mut second).expect("second");

    assert_eq!(
        (first.as_bytes(), second.as_bytes()),
        (&b"one"[..], &b"two"[..])
    );
}

#[test]
fn empty_line_is_an_empty_answer() {
    let mut pair = pair();
    pair.type_ahead(b"\n");
    let mut line = ProtectedLine::new().expect("slot");

    pair.tty.read_line(&mut line).expect("read");

    assert!(line.as_bytes().is_empty());
}

#[test]
fn end_of_input_on_an_empty_line_is_an_error() {
    let mut pair = pair();
    pair.type_ahead(&[0x04]);
    let mut line = ProtectedLine::new().expect("slot");

    let error = pair.tty.read_line(&mut line).unwrap_err();

    assert!(matches!(error, ReadError::EndOfInput), "{error}");
}

// SC-91
#[test]
fn answer_of_1023_bytes_is_accepted_and_gets_its_lf_in_the_same_buffer() {
    let mut input = vec![b'a'; 1023];
    input.push(b'\n');
    let mut line = ProtectedLine::new().expect("slot");

    read_answer(&mut input.as_slice(), &mut line).expect("1023 bytes");

    assert_eq!(line.as_bytes().len(), 1023);
    assert_eq!(line.finish_with_lf().len(), 1024);
}

// SC-91
#[test]
fn answer_of_1024_bytes_is_refused() {
    let mut input = vec![b'a'; 1024];
    input.push(b'\n');
    let mut line = ProtectedLine::new().expect("slot");

    let error = read_answer(&mut input.as_slice(), &mut line).unwrap_err();

    assert!(matches!(error, ReadError::TooLong), "{error}");
}

#[test]
fn echo_is_restored_when_the_read_fails() {
    let mut pair = pair();
    pair.type_ahead(&[0x04]);
    let mut line = ProtectedLine::new().expect("slot");

    let echo = pair.tty.quiet(Echo::Off).expect("quiet");
    let result = pair.tty.read_line(&mut line);
    drop(echo);

    assert!(matches!(result, Err(ReadError::EndOfInput)), "{result:?}");
    assert!(pair.echo_on());
}

#[test]
fn with_end_accepts_a_full_buffer_followed_by_lf() {
    let mut input = vec![b'a'; 1023];
    input.extend_from_slice(b"\r\n");
    let mut line = ProtectedLine::new().expect("slot");

    let end = read_to_lf(&mut input.as_slice(), &mut line).expect("read");

    assert_eq!(end, LineEnd::Lf);
    assert_eq!(line.as_bytes().len(), 1024);
    assert_eq!(line.as_bytes()[1023], b'\r');
}

#[test]
fn with_end_refuses_more_than_the_capacity_before_the_lf() {
    let mut input = vec![b'a'; 1023];
    input.extend_from_slice(b"\r\r\n");
    let mut line = ProtectedLine::new().expect("slot");

    let error = read_to_lf(&mut input.as_slice(), &mut line).unwrap_err();

    assert!(matches!(error, ReadError::TooLong), "{error}");
}

#[test]
fn refused_answer_drops_the_tail_of_the_line_but_not_the_next_line() {
    let mut input = vec![b'a'; 1100];
    input.extend_from_slice(b"\nnext\n");
    let mut reader = input.as_slice();
    let mut line = ProtectedLine::new().expect("slot");

    let error = read_answer(&mut reader, &mut line).unwrap_err();

    assert!(matches!(error, ReadError::TooLong), "{error}");
    assert_eq!(reader, b"next\n");
}

#[test]
fn refused_answer_that_ends_at_end_of_input_stops_the_drain() {
    let mut line = ProtectedLine::new().expect("slot");

    let error = read_answer(&mut vec![b'a'; 1100].as_slice(), &mut line).unwrap_err();

    assert!(matches!(error, ReadError::TooLong), "{error}");
}

/// Linux only: a macOS terminal holds at most 1024 bytes of a canonical line and drops the
/// rest, so a longer line cannot be typed into it at all.
#[cfg(target_os = "linux")]
#[test]
fn typed_line_of_1100_bytes_is_refused_and_nothing_is_left_in_the_terminal_queue() {
    let mut pair = pair();
    let mut typed = vec![b'a'; 1100];
    typed.push(b'\n');
    pair.type_ahead(&typed);
    let mut line = ProtectedLine::new().expect("slot");

    let error = pair.tty.read_line(&mut line).unwrap_err();

    assert!(matches!(error, ReadError::TooLong), "{error}");
    set_nonblocking(&pair.tty.file);
    let leftover = pair.tty.file.read(&mut [0u8; 16]);
    assert_eq!(
        leftover.unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
        "input was left in the queue"
    );
}

#[test]
fn with_end_reports_end_of_input_without_lf() {
    let mut line = ProtectedLine::new().expect("slot");

    let end = read_to_lf(&mut &b"pw\r"[..], &mut line).expect("read");

    assert_eq!(end, LineEnd::EndOfInput);
    assert_eq!(line.as_bytes(), b"pw\r");
}

#[test]
fn the_input_flags_of_another_terminal_are_read() {
    let (_master, slave) = open_pty();
    // SAFETY: ttyname returns a static buffer or null; it is copied before any other call.
    let name = unsafe {
        let name = libc::ttyname(slave.as_raw_fd());
        assert!(!name.is_null());
        std::ffi::CStr::from_ptr(name).to_str().unwrap().to_owned()
    };
    for (canonical, echo) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut termios = get_attributes(slave.as_raw_fd()).unwrap();
        termios.c_lflag &= !(libc::ICANON | libc::ECHO);
        termios.c_lflag |= if canonical { libc::ICANON } else { 0 };
        termios.c_lflag |= if echo { libc::ECHO } else { 0 };
        set_attributes(slave.as_raw_fd(), &termios).unwrap();

        let flags = input_flags(Path::new(&name)).unwrap();

        assert_eq!(flags, InputFlags { canonical, echo });
    }
}

#[test]
fn a_path_that_is_no_terminal_has_no_input_flags() {
    for path in ["/dev/null", "/nonexistent", ""] {
        assert!(input_flags(Path::new(path)).is_err(), "{path:?}");
    }
}
