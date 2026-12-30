//! The key binding that `docs/usage.md` gives for `nyckel fill`, pressed in a real tmux pty.
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::pty::{Pty, WAIT, poll_until};
use common::tmux::{Pane, Pick, Tmux};
use common::{CANARY, Sandbox, nyckel_exe};

/// Prefix and key of the documented binding.
const BINDING_KEYS: &str = "\x02F";
const CTRL_C: &str = "\x03";

/// The one `bind-key` line of the page.
fn documented_binding() -> String {
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/usage.md");
    let text = fs::read_to_string(page).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("bind-key "))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    lines[0].to_owned()
}

/// Loads the binding as a line of a tmux configuration file.
fn load_binding(sandbox: &Sandbox, tmux: &Tmux<'_>) {
    let file = sandbox.home_dir().join("tmux.conf");
    fs::write(&file, format!("{}\n", documented_binding())).unwrap();
    tmux.run(&["source-file", file.to_str().unwrap()]);
}

/// Presses Enter until one arrives in `pane`: the popup takes every key while it is open.
/// Nothing but these may follow `before` in the pane.
fn assert_popup_closed(tmux: &Tmux<'_>, pty: &mut Pty, pane: &Pane, before: &str) {
    let closed = poll_until(WAIT, || {
        pty.send("\r");
        tmux.record_of(pane).len() > before.len()
    });
    assert!(closed, "{:?}", pty.output());
    let record = String::from_utf8(tmux.record_of(pane)).unwrap();
    let after = record.strip_prefix(before);
    assert!(
        after.is_some_and(|keys| keys.chars().all(|key| key == '\r')),
        "{record:?}"
    );
}

/// Closes the popup of a failed command with Ctrl-C. A Ctrl-C that arrives before the command
/// has ended only signals the command and `-EE` then keeps the popup, so it is sent again until
/// an Enter reaches the pane.
fn close_failed_popup(tmux: &Tmux<'_>, pty: &mut Pty, pane: &Pane) {
    let closed = (0..20).any(|_| {
        pty.send(CTRL_C);
        poll_until(Duration::from_millis(500), || {
            pty.send("\r");
            !tmux.record_of(pane).is_empty()
        })
    });
    assert!(closed, "{:?}", pty.output());
}

// SC-317
#[test]
fn the_documented_binding_fills_the_pane_it_was_pressed_in() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    sandbox.install("nyckel", nyckel_exe());
    tmux.pick(Pick::Line(1));
    let first = tmux.password_prompt("first");
    let second = tmux.password_prompt("second");
    load_binding(&sandbox, &tmux);
    let mut pty = tmux.attach();

    pty.send(BINDING_KEYS);

    let typed = format!("{CANARY}\r");
    let arrived = poll_until(WAIT, || tmux.record_of(&second) == typed.as_bytes());
    assert!(arrived, "{:?} {}", pty.output(), tmux.calls());
    assert!(
        tmux.calls().contains(&format!("-t {} ", second.id)),
        "{}",
        tmux.calls()
    );
    assert_popup_closed(&tmux, &mut pty, &second, &typed);
    assert_eq!(tmux.typed_into(&first), "");
}

// SC-317
#[test]
fn the_popup_of_the_documented_binding_stays_open_to_show_a_refusal() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    sandbox.install("nyckel", nyckel_exe());
    tmux.pick(Pick::Line(1));
    let pane = tmux.password_prompt("pane");
    // A pipe of the user makes nyckel end with exit 12.
    tmux.run(&["pipe-pane", "-t", &pane.id, "cat >/dev/null"]);
    load_binding(&sandbox, &tmux);
    let mut pty = tmux.attach();

    pty.send(BINDING_KEYS);

    let refusal = format!(
        "nyckel: cannot type into {}: pane already has a pipe (pipe-pane)",
        pane.id
    );
    assert!(pty.wait_for_output(&refusal, WAIT), "{:?}", pty.output());
    pty.send("swallowed by the popup");
    close_failed_popup(&tmux, &mut pty, &pane);
    assert_popup_closed(&tmux, &mut pty, &pane, "");
    assert_eq!(
        tmux.format(&pane, "#{pane_pipe}"),
        "1",
        "the pipe of the user"
    );
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}
