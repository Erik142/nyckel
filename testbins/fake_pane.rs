//! Test double for a program in a tmux pane: puts its terminal in the asked state and appends
//! every byte that it reads to a file.
//!
//! `fake-pane <record> <icanon: on|off> <echo: on|off>`. The record appears, empty, once the
//! terminal is in that state. A password prompt (`read -s`, `sudo`) is `on off`.
//!
//! No byte is changed or acted on: a CR is recorded as CR and ends a canonical line, and Ctrl-C
//! or DEL are data.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

fn set_terminal(canonical: bool, echo: bool) -> io::Result<()> {
    // SAFETY: all-zero is a valid `termios`; `tcgetattr` fills it in.
    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `termios` is a valid out-pointer.
    if unsafe { libc::tcgetattr(0, &mut termios) } != 0 {
        return Err(io::Error::last_os_error());
    }
    termios.c_iflag &=
        !(libc::ICRNL | libc::INLCR | libc::IGNCR | libc::ISTRIP | libc::IXON | libc::IXOFF);
    termios.c_lflag &= !(libc::ISIG | libc::IEXTEN | libc::ICANON | libc::ECHO);
    if canonical {
        termios.c_lflag |= libc::ICANON;
        for key in [libc::VEOF, libc::VERASE, libc::VKILL, libc::VEOL2] {
            termios.c_cc[key] = libc::_POSIX_VDISABLE;
        }
        termios.c_cc[libc::VEOL] = b'\r';
    } else {
        termios.c_cc[libc::VMIN] = 1;
        termios.c_cc[libc::VTIME] = 0;
    }
    if echo {
        termios.c_lflag |= libc::ECHO;
    }
    // SAFETY: `termios` is a valid in-pointer.
    if unsafe { libc::tcsetattr(0, libc::TCSANOW, &termios) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn record_input(record: &mut File) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    loop {
        let count = io::stdin().lock().read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        record.write_all(&buffer[..count])?;
    }
}

fn is_on(word: &str) -> bool {
    match word {
        "on" => true,
        "off" => false,
        _ => panic!("use on or off, not {word}"),
    }
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [record, canonical, echo] = args.as_slice() else {
        panic!("usage: fake-pane <record> <icanon: on|off> <echo: on|off>");
    };
    set_terminal(is_on(canonical), is_on(echo))?;
    let mut record = OpenOptions::new().create(true).append(true).open(record)?;
    record_input(&mut record)
}
