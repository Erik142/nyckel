//! The password prompt of a pick run: the picker, the release of the chosen entry and the normal
//! prompt (FR-299, FR-302, FR-305, FR-306).
#![cfg(feature = "test-backend")]

mod common;
mod pick_support;

use common::{CANARY, OP_CANARY, Sandbox};
use pick_support::{PASSWORD_PROMPT, PICK_CONFIG, Pick, PickWorld, finish, wait_for_count};

const REFERENCE: &str = "op://Infra/router/password";

// SC-336
#[test]
fn the_chosen_entry_answers_the_prompt() {
    for (entry, secret, op_reads) in [("router", CANARY, 0), (REFERENCE, OP_CANARY, 1)] {
        let world = PickWorld::new(Sandbox::new());
        let tables = format!("[[entry]]\nname = \"{REFERENCE}\"\ndescription = \"The router\"\n");
        world
            .sandbox
            .write_config(&format!("{PICK_CONFIG}{tables}"));
        world.plan(&[Pick::Entry(entry)]);

        finish(&mut world.on_terminal(&world.nyckel(&["admin@h"], PASSWORD_PROMPT)));

        let answer = world.sandbox.record("askpass_stdout");
        assert_eq!(answer, format!("{secret}\n").as_bytes(), "{entry}");
        assert_eq!(world.picker_starts(), 1, "{entry}");
        let input = world.picker_input(1);
        let shown = [
            "\tuser: admin".to_owned(),
            "\thost: h".to_owned(),
            "0\tother".to_owned(),
            "1\trouter".to_owned(),
            format!("2\t{REFERENCE}  The router"),
        ];
        assert_eq!(input, shown, "{entry}");
        let store = world.sandbox.fake_store();
        assert_eq!(store.count("read", "router"), 1 - op_reads, "{entry}");
        assert_eq!(store.count("read", "other"), 0, "{entry}");
        let op = world.sandbox.op_invocations();
        assert_eq!(op, vec!["read"; op_reads as usize], "{entry}");
        let ssh = ["pid", "start"].map(|name| world.sandbox.record(name));
        let record = String::from_utf8(ssh.join(&b'-')).unwrap();
        assert_eq!(world.release_records(), [record], "{entry}");
        world.assert_original_askpass_unused();
    }
}

// SC-341
#[test]
fn leaving_the_picker_leads_to_the_normal_prompt() {
    for status in [130, 1] {
        let world = PickWorld::new(Sandbox::new());
        world.plan(&[Pick::Exit(status), Pick::Exit(status)]);
        let prompts = format!("{PASSWORD_PROMPT}\n{PASSWORD_PROMPT}");
        let mut pty = world.on_terminal(&world.nyckel(&["admin@h"], &prompts));

        wait_for_count(&pty, PASSWORD_PROMPT, 1);
        assert_eq!(world.picker_starts(), 1, "{status}");
        pty.send("one-off\n");
        wait_for_count(&pty, PASSWORD_PROMPT, 2);
        assert_eq!(world.picker_starts(), 2, "{status}");
        pty.send("another\n");
        finish(&mut pty);

        let answers = ["answer", "answer.2"].map(|name| world.sandbox.record(name));
        assert_eq!(answers, [&b"one-off"[..], b"another"], "{status}");
        let output = pty.output();
        assert!(!output.contains("one-off"), "{status}: {output:?}");
        assert!(!output.contains("nyckel:"), "{status}: {output:?}");
        world.assert_no_read();
        world.assert_original_askpass_unused();
    }
}
