//! What `nyckel fill` offers and shows in `fzf` (BR-59, FR-276 to FR-281, FR-291), with a real
//! tmux on a private server.
#![cfg(feature = "test-backend")]

mod common;

use std::process::{Command, Output};

use common::pty::{Pty, WAIT, poll_until};
use common::tmux::{Pane, Pick, Tmux, TmuxFault};
use common::{CANARY, Sandbox, StoreMode, stderr_of};

/// The arguments of `fzf` with `lines` header lines.
fn fzf_arguments(lines: usize) -> [String; 3] {
    let header = format!("--header-lines={lines}");
    ["--delimiter=\t".into(), "--with-nth=2..".into(), header]
}

/// The lines that `fzf` got: the header without the leading TAB, and the entries.
fn picker_lines(tmux: &Tmux<'_>) -> (Vec<String>, Vec<String>) {
    let input = tmux.picker_record("stdin");
    let lines: Vec<&str> = input.strip_suffix('\n').unwrap().split('\n').collect();
    let is_header = |line: &&&str| line.starts_with('\t');
    let count = lines.iter().take_while(is_header).count();
    assert_eq!(tmux.picker_argv(), fzf_arguments(count), "{input:?}");
    let header = lines[..count].iter().map(|line| line[1..].to_owned());
    let entries = lines[count..].iter().map(|line| (*line).to_owned());
    (header.collect(), entries.collect())
}

/// Runs `fill` on `pane`, which has to end well.
fn fill(sandbox: &Sandbox, tmux: &Tmux<'_>, pane: &Pane) -> Output {
    let output = sandbox.run(&mut tmux.fill(pane, &[]));
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    output
}

/// References in every table that can name one, and one of them twice.
const REFERENCES: &str = r#"
default = "op://Infra/router/password"
[[host]]
match = "a"
entry = "op://Infra/switch/password"
[[host]]
match = "b"
entry = "op://Infra/router/password"
[[host]]
match = "c"
entry = "not-in-the-store"
[[entry]]
name = "op://Home/nas/password"
description = "The NAS"
[[entry]]
name = "lab/boards"
description = "Lab boards, root on serial"
[[entry]]
name = "op://Infra/switch/password"
[[entry]]
name = "also-not-in-the-store"
description = "gone"
"#;

// SC-293
#[test]
fn the_picker_lists_native_entries_and_every_reference() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    let store = sandbox.fake_store();
    let config = store.configure().without_router();
    config
        .entry("lab/boards", "s1")
        .entry("not valid", "s2")
        .entry("Rack", "s3")
        .entry("lab/boards", "s4")
        .entry("op:odd", "s5")
        .save();
    sandbox.write_config(REFERENCES);
    tmux.pick(Pick::Exit(130));
    let target = tmux.password_prompt("target");

    fill(&sandbox, &tmux, &target);

    let (header, entries) = picker_lines(&tmux);
    assert_eq!(header.len(), 3, "{header:?}");
    let expected = [
        "0\tRack",
        "1\tlab/boards  Lab boards, root on serial",
        "2\top://Home/nas/password  The NAS",
        "3\top://Infra/router/password",
        "4\top://Infra/switch/password",
    ];
    assert_eq!(entries, expected);
}

/// A pane that shows `text`, with a program that then hides its input.
fn pane_showing(tmux: &Tmux<'_>, text: &str) -> Pane {
    let script = r#"printf "$3"; exec "$0" "$1" on "$2""#;
    let record = tmux.record_path("target");
    let fake_pane = env!("CARGO_BIN_EXE_fake-pane");
    let program = ["/bin/sh", "-c", script, fake_pane, &record, "off", text];
    let pane = tmux.open_program("target", &program);
    tmux.wait_for_format(&pane, "#{pane_current_command}", "fake-pane");
    pane
}

// SC-294
#[test]
fn the_picker_shows_the_pane_context() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    tmux.pick(Pick::Exit(130));
    let target = pane_showing(&tmux, r"boot ok\nrouter login:\n  \n\n");
    let screen = || tmux.run(&["capture-pane", "-p", "-t", &target.id]);
    assert!(poll_until(WAIT, || screen().contains("login:")));

    fill(&sandbox, &tmux, &target);

    let expected = [
        format!("pane {}, running fake-pane", target.id),
        "last line: router login:".to_owned(),
        "input in the pane: hidden".to_owned(),
    ];
    assert_eq!(picker_lines(&tmux).0, expected);
}

// FR-277: more than a pipe holds, as a program in the pane can make it with combining characters.
#[test]
fn a_very_large_screen_does_not_stop_fill() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    tmux.pick(Pick::Exit(130));
    let target = tmux.password_prompt("target");
    let rows = format!("{}\n", "x".repeat(999)).repeat(1000);
    tmux.inject(&TmuxFault::ReplaceScreen(format!("{rows}the end\n\n")));

    fill(&sandbox, &tmux, &target);

    assert_eq!(picker_lines(&tmux).0[1], "last line: the end");
}

// SC-295
#[test]
fn shown_text_has_no_control_characters() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    sandbox.write_config(
        "[[entry]]\nname = \"router\"\n\
         description = \"a\\u001b[2Jb\\tc\\nd\\u009be\\u202ef\\u2028g\\u007f\"\n\
         [[entry]]\nname = \"op://V/i/f\"\ndescription = \"\\n9\\tx\"\n",
    );
    tmux.pick(Pick::Exit(130));
    // tmux itself drops a command name with a control character, but not one with a bidi character.
    let target = tmux.open_pane_as("a\u{202e}b", true, false);
    let screen = "first\nlogin\u{1b}[2J:\t\u{9b}\u{202e}x\n\n";
    tmux.inject(&TmuxFault::ReplaceScreen(screen.to_owned()));

    fill(&sandbox, &tmux, &target);

    let (header, entries) = picker_lines(&tmux);
    assert_eq!(header[0], format!("pane {}, running a?b", target.id));
    assert_eq!(header[1], "last line: login^[[2J: ??x");
    let expected = ["0\trouter  a^[[2Jb c^Jd?e?f?g^?", "1\top://V/i/f  ^J9 x"];
    assert_eq!(entries, expected);
    // The TAB before each line is the only control character.
    let shown = header.iter().chain(&entries);
    for line in shown {
        let text = line.split_once('\t').map_or(&line[..], |(_, text)| text);
        assert!(!text.chars().any(char::is_control), "{line:?}");
    }
}

// SC-296
#[test]
fn fzf_gets_texts_on_stdin_only() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    sandbox.write_config("[[entry]]\nname = \"router\"\ndescription = \"the description\"\n");
    tmux.pick(Pick::Line(1));
    let target = pane_showing(&tmux, "screen text");
    let mut cmd = tmux.fill(&target, &[]);
    for name in [
        "FZF_DEFAULT_OPTS",
        "FZF_DEFAULT_OPTS_FILE",
        "FZF_DEFAULT_COMMAND",
        "FZF_API_KEY",
        "FZF_",
    ] {
        cmd.env(name, "from-the-user");
    }
    cmd.env("OTHER_FZF_VARIABLE", "stays");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let env = tmux.picker_record("env");
    let of_fzf: Vec<&str> = env.lines().filter(|l| l.starts_with("FZF_")).collect();
    assert_eq!(of_fzf, [""; 0]);
    assert!(!env.contains("from-the-user"));
    assert!(env.contains("OTHER_FZF_VARIABLE=stays"), "{env}");
    // Exactly these, so no text of an entry or of the pane.
    assert_eq!(tmux.picker_argv(), fzf_arguments(3));
    let input = tmux.picker_record("stdin");
    for text in ["router", "the description", "screen text", "fake-pane"] {
        assert!(input.contains(text), "{text}: {input:?}");
        assert!(!env.contains(text), "{text} is in the environment");
    }
}

// SC-297. A valid reference has no character that is shown as `?` (BR-43), so the names differ in
// the case of one letter and the descriptions in the characters shown as `?`.
#[test]
fn equal_looking_lines_select_the_right_entry() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    sandbox.fake_store().configure().without_router().save();
    let (first, second) = ("op://Infra/rI/password", "op://Infra/rl/password");
    sandbox.op_table(&[(first, "secret-of-first"), (second, CANARY)]);
    sandbox.write_config(&format!(
        "[[entry]]\nname = \"{second}\"\ndescription = \"a\\u202eb\"\n\
         [[entry]]\nname = \"{first}\"\ndescription = \"a\\u200bb\"\n"
    ));
    tmux.pick(Pick::Line(2));
    let target = tmux.password_prompt("target");

    fill(&sandbox, &tmux, &target);

    let (_, entries) = picker_lines(&tmux);
    let shown = [format!("0\t{first}  a?b"), format!("1\t{second}  a?b")];
    assert_eq!(entries, shown);
    assert_eq!(tmux.typed_into(&target), format!("{CANARY}\r"));
}

/// `cmd` on a terminal of 200 by 50, as the real `fzf` needs it.
fn on_sized_terminal(sandbox: &Sandbox, cmd: &Command) -> Pty {
    let mut sized = sandbox.command("/bin/sh");
    sized
        .args(["-c", r#"stty rows 50 cols 200; exec "$0" "$@""#])
        .arg(cmd.get_program())
        .args(cmd.get_args())
        .env("TERM", "xterm-256color");
    let tmux = cmd.get_envs().find(|(name, _)| *name == "TMUX");
    sized.env("TMUX", tmux.unwrap().1.unwrap());
    Pty::spawn(&mut sized)
}

// SC-298
#[test]
fn the_real_fzf_searches_name_and_description() {
    for word in ["zebra", "quokka"] {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        if !tmux.use_real_fzf() {
            return;
        }
        let store = sandbox.fake_store();
        let config = store.configure().without_router();
        config
            .entry("alpha", "secret-of-alpha")
            .entry("lab/quokka", if word == "quokka" { CANARY } else { "no" })
            .entry("middle", if word == "zebra" { CANARY } else { "no" })
            .entry("omega", "secret-of-omega")
            .save();
        sandbox.write_config("[[entry]]\nname = \"middle\"\ndescription = \"The zebra rack\"\n");
        let target = tmux.password_prompt("target");
        let mut pty = on_sized_terminal(&sandbox, &tmux.fill(&target, &[]));
        assert!(pty.wait_for_output("4/4", WAIT), "{:?}", pty.output());

        pty.send(word);
        assert!(pty.wait_for_output("1/4", WAIT), "{:?}", pty.output());
        pty.send("\r");

        let status = pty.wait_exit(WAIT).expect("nyckel ends");
        assert_eq!(status.code(), Some(0), "{word}: {:?}", pty.output());
        assert_eq!(tmux.typed_into(&target), format!("{CANARY}\r"), "{word}");
    }
}

const STORE_FAILURES: [(StoreMode, &str, i32); 3] = [
    (StoreMode::Locked, "backend locked", 4),
    (StoreMode::LockedUnlockCancelled, "access denied", 4),
    (
        StoreMode::Unavailable,
        "backend unavailable: fake backend: unavailable",
        5,
    ),
];

// SC-299
#[test]
fn references_are_offered_when_the_store_cannot_be_listed() {
    for (mode, reason, _) in STORE_FAILURES {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        sandbox.fake_store().configure().mode(mode).save();
        let reference = "op://Infra/router/password";
        sandbox.op_table(&[(reference, CANARY)]);
        sandbox.catch_all_config(reference);
        tmux.pick(Pick::Line(1));
        let target = tmux.password_prompt("target");

        fill(&sandbox, &tmux, &target);

        let (header, entries) = picker_lines(&tmux);
        assert_eq!(entries, [format!("0\t{reference}")], "{reason}");
        let shown = format!("the native entries cannot be listed: {reason}");
        assert_eq!((header.len(), header.last()), (4, Some(&shown)));
        assert_eq!(tmux.typed_into(&target), format!("{CANARY}\r"), "{reason}");
    }
}

// SC-299
#[test]
fn a_store_that_cannot_be_listed_is_an_error_without_a_reference() {
    for (mode, reason, status) in STORE_FAILURES {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        sandbox.fake_store().configure().mode(mode).save();
        sandbox.catch_all_config("router");
        let target = tmux.password_prompt("target");

        let output = sandbox.run(&mut tmux.fill(&target, &[]));

        assert_eq!(output.status.code(), Some(status), "{reason}");
        assert_eq!(stderr_of(&output), format!("nyckel: {reason}\n"));
        assert!(!tmux.picker_opened(), "{reason}");
        tmux.assert_nothing_typed(&[&target]);
    }
}

// SC-300
#[test]
fn nothing_to_offer_is_an_error() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    let store = sandbox.fake_store();
    let config = store.configure().without_router();
    config.entry("not valid", "secret").save();
    sandbox.write_config("[[entry]]\nname = \"not-in-the-store\"\n");
    let target = tmux.password_prompt("target");

    let output = sandbox.run(&mut tmux.fill(&target, &[]));

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(stderr_of(&output), "nyckel: no entries to choose from\n");
    assert!(!tmux.picker_opened());
    tmux.assert_nothing_typed(&[&target]);
}

// BR-62: the configuration is read before the pane is checked.
#[test]
fn a_config_file_with_an_error_ends_fill_before_the_picker() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    sandbox.write_config("[[entry]]\nname = \"-hunter2\"\n");
    let target = tmux.password_prompt("target");

    let output = sandbox.run(&mut tmux.fill(&target, &[]));

    assert_eq!(output.status.code(), Some(10));
    let path = sandbox.config_path();
    let message = format!("{}:2: 'name' is not a valid entry name", path.display());
    assert_eq!(stderr_of(&output), format!("nyckel: {message}\n"));
    assert!(!tmux.picker_opened());
    assert!(!tmux.calls().contains("#{pane_id}"), "{}", tmux.calls());
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}
