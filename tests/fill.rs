//! `nyckel fill` types the chosen secret into one tmux pane (FR-270 to FR-272, BR-63), with a
//! real tmux on a private server.
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::path::PathBuf;

use common::pty::{Pty, WAIT};
use common::tmux::{Pick, Tmux};
use common::{CANARY, OP_CANARY, Sandbox, stderr_of};

/// A store with `a`, `b` and `c`; the secret of `b` is the canary.
fn store_abc(sandbox: &Sandbox) {
    let store = sandbox.fake_store();
    let config = store.configure().without_router();
    config
        .entry("c", "secret-of-c")
        .entry("a", "secret-of-a")
        .entry("b", CANARY)
        .save();
}

// SC-278
#[test]
fn fill_types_the_chosen_secret_and_enter() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    store_abc(&sandbox);
    tmux.pick(Pick::Line(2));
    let target = tmux.password_prompt("target");
    let other = tmux.password_prompt("other");

    let output = sandbox.run(&mut tmux.fill(&target, &[]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(output.stdout, b"");
    assert_eq!(tmux.typed_into(&target), format!("{CANARY}\r"));
    assert_eq!(tmux.typed_into(&other), "");
    let store = sandbox.fake_store();
    let reads = ["a", "b", "c"].map(|entry| store.count("read", entry));
    assert_eq!(reads, [0, 1, 0]);
}

// SC-279
#[test]
fn no_enter_types_only_the_secret() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    store_abc(&sandbox);
    tmux.pick(Pick::Line(2));
    let target = tmux.password_prompt("target");

    let output = sandbox.run(&mut tmux.fill(&target, &["--no-enter"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(tmux.typed_into(&target), CANARY);
}

// SC-280
#[test]
fn leaving_the_picker_types_nothing() {
    for status in [130, 1] {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        store_abc(&sandbox);
        tmux.pick(Pick::Exit(status));
        let target = tmux.password_prompt("target");

        let output = sandbox.run(&mut tmux.fill(&target, &[]));

        assert_eq!(output.status.code(), Some(0), "{status}");
        assert_eq!((stderr_of(&output), output.stdout), (String::new(), vec![]));
        assert!(tmux.picker_opened(), "{status}");
        let store = sandbox.fake_store();
        let reads = ["a", "b", "c"].map(|entry| store.count("read", entry));
        assert_eq!(reads, [0, 0, 0], "{status}");
        tmux.assert_nothing_typed(&[&target]);
        assert_eq!(tmux.typed_into(&target), "", "{status}");
    }
}

// SC-283
#[test]
fn a_temporary_path_with_special_characters_works() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    store_abc(&sandbox);
    tmux.pick(Pick::Line(2));
    let target = tmux.password_prompt("target");
    let special = "a b'c\"d$HOME#{pane_id}%H#[x]##[y]\n z";
    let temporary: PathBuf = sandbox.home_dir().join(special);
    fs::create_dir(&temporary).unwrap();

    let mut cmd = tmux.fill(&target, &[]);
    cmd.env_remove("XDG_RUNTIME_DIR").env("TMPDIR", &temporary);
    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(tmux.typed_into(&target), format!("{CANARY}\r"));
    // As the shell and tmux need it: `#`, `%` and `'`, then `\`, `"` and `$` are escaped.
    let escaped = r##"a b'\\''c\"d\$HOME##''{pane_id}%%H##''[x]##''##''[y]\012 z"##;
    let home = sandbox.home_dir().display().to_string();
    let reader = format!("exec /bin/cat '{home}/{escaped}/nyckel-fill-");
    assert!(tmux.calls().contains(&reader), "{}", tmux.calls());
    let left = fs::read_dir(&temporary).unwrap().count();
    assert_eq!(left, 0, "nothing stays in the temporary directory");
}

// SC-284
#[test]
fn fill_types_a_1password_secret() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    store_abc(&sandbox);
    sandbox.op_table(&[
        ("op://Infra/modem/password", "secret-of-the-modem"),
        ("op://Infra/router/password", OP_CANARY),
    ]);
    sandbox.write_config(
        "[[host]]\nmatch = \"*\"\nentry = \"op://Infra/router/password\"\n\
         [[entry]]\nname = \"op://Infra/modem/password\"\n",
    );
    // Behind `a`, `b`, `c` and the modem.
    tmux.pick(Pick::Line(5));
    let target = tmux.password_prompt("target");

    let output = sandbox.run(&mut tmux.fill(&target, &[]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(output.stdout, b"");
    assert_eq!(tmux.typed_into(&target), format!("{OP_CANARY}\r"));
    assert_eq!(sandbox.op_invocations(), ["read"]);
    let argv = ["read", "--no-newline", "op://Infra/router/password"];
    assert_eq!(sandbox.op_record_list("argv_read"), argv);
    let store = sandbox.fake_store();
    let reads = ["a", "b", "c"].map(|entry| store.count("read", entry));
    assert_eq!(reads, [0, 0, 0]);
}

/// Fills a pane with `secret` and returns what was typed. A pane that is not `canonical` counts
/// as one that shows input, so nyckel asks first.
fn type_secret(secret: &str, canonical: bool) -> Option<String> {
    let sandbox = Sandbox::new();
    let tmux = Tmux::start(&sandbox)?;
    let store = sandbox.fake_store();
    let config = store.configure().without_router();
    config.entry("lab", secret).save();
    tmux.pick(Pick::Line(1));
    let target = tmux.open_pane("target", canonical, false);

    let mut pty = Pty::spawn(&mut tmux.fill(&target, &[]));
    if !canonical {
        assert!(pty.wait_for_output("[y/N] ", WAIT), "{:?}", pty.output());
        pty.send("y\n");
    }

    let status = pty.wait_exit(WAIT).and_then(|status| status.code());
    assert_eq!(status, Some(0), "{secret:?}: {:?}", pty.output());
    Some(tmux.typed_into(&target))
}

// SC-281
#[test]
fn fill_types_long_and_non_ascii_secrets_unchanged() {
    let longest = "0123456789".repeat(103)[..1023].to_owned();
    // The line limit of a canonical terminal can be 1024 bytes.
    let rows = [
        ("x", true),
        (longest.as_str(), false),
        ("gr\u{fc}\u{df} \u{1f511} \u{443}", true),
        (r##"'"$#{pane_id}%H\;~ "##, true),
    ];
    for (secret, canonical) in rows {
        let Some(typed) = type_secret(secret, canonical) else {
            return;
        };
        assert_eq!(typed, format!("{secret}\r"));
    }
}

// SC-282. An LF cannot be in an entry of the fake store: the unit test of `typed_bytes` has it.
#[test]
fn a_secret_that_cannot_be_typed_is_refused() {
    let with_control_character =
        ["\0", "\x03", "\x09", "\x0d", "\x1b", "\x7f"].map(|c| format!("ab{c}cd"));
    let wrong_length = [String::new(), "x".repeat(1024)];
    for secret in with_control_character.iter().chain(&wrong_length) {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        let store = sandbox.fake_store();
        let config = store.configure().without_router();
        config.entry("lab", secret).save();
        tmux.pick(Pick::Line(1));
        let target = tmux.password_prompt("target");

        let output = sandbox.run(&mut tmux.fill(&target, &[]));

        assert_eq!(output.status.code(), Some(8), "{secret:?}");
        let message = "nyckel: the secret is empty, too long or has a control character\n";
        assert_eq!(stderr_of(&output), message, "{secret:?}");
        assert_eq!(output.stdout, b"", "{secret:?}");
        assert_eq!(store.count("read", "lab"), 1, "{secret:?}");
        tmux.assert_nothing_typed(&[&target]);
    }
}
