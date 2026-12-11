//! SC-85: recording the prompts a real client sends to `SSH_ASKPASS`, and writing them as
//! the fixture files that `tests/classify.rs` reads (format: `tests/fixtures/prompts/`).

use std::fs;
use std::path::PathBuf;

use super::{E2eEnv, Server, World, client_banner, version_of};
use crate::common::CANARY;

/// What the askpass program saw for one prompt.
#[derive(Debug, PartialEq, Eq)]
pub struct RecordedPrompt {
    /// `SSH_ASKPASS_PROMPT`: none when the variable was unset.
    pub hint: Option<String>,
    pub prompt: String,
}

/// Stores the hint state and argv[1] of each run, NUL-terminated, and answers with the
/// correct password. `-` stands for an unset hint (a real hint is never `-`).
const RECORDER: &str = r#"if [ "${SSH_ASKPASS_PROMPT+set}" = set ]; then hint=$SSH_ASKPASS_PROMPT; else hint=-; fi
printf '%s\0%s\0' "$hint" "$1" >>"$E2E_RECORD_FILE"
printf '%s\n' "$E2E_RECORD_PASSWORD""#;

/// Connects the real client to `server` as `admin`, answering through the recorder, and
/// returns every prompt in order. Fails when the login does not succeed.
pub fn record(world: &World, server: Server) -> Vec<RecordedPrompt> {
    let recorder = world.script("recorder", RECORDER);
    let file = world.tmp_dir().join(format!("{}.prompts", server.name()));
    let port = server.port().to_string();
    let (method, accepted) = match server {
        Server::Ki => (
            "keyboard-interactive",
            "Accepted keyboard-interactive/pam for admin",
        ),
        _ => ("password", "Accepted password for admin"),
    };
    let preferred = format!("PreferredAuthentications={method}");
    let log = world.log(server);
    let mut cmd = world.plain_ssh(&["-o", &preferred, "-p", &port, "admin@localhost", "true"]);
    cmd.env("SSH_ASKPASS", recorder)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("E2E_RECORD_FILE", &file)
        .env("E2E_RECORD_PASSWORD", CANARY);

    let output = world.run(&mut cmd);

    assert_eq!(
        output.status.code(),
        Some(0),
        "login to {} failed: {}",
        server.name(),
        String::from_utf8_lossy(&output.stderr)
    );
    // The method is forced, and the server's log proves it was the one that logged in.
    log.assert_counts(&[(accepted, 1)]);
    parse_recording(&fs::read(&file).expect("the recorder wrote no file: no prompt was asked"))
}

fn parse_recording(raw: &[u8]) -> Vec<RecordedPrompt> {
    let mut fields: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
    fields.pop(); // every field is NUL-terminated, so the last piece is empty
    fields
        .chunks(2)
        .map(|pair| {
            let [hint, prompt] = pair else {
                panic!("recording has an odd number of fields")
            };
            RecordedPrompt {
                hint: (*hint != b"-").then(|| String::from_utf8_lossy(hint).into_owned()),
                prompt: String::from_utf8_lossy(prompt).into_owned(),
            }
        })
        .collect()
}

/// `\`, `"` and the control characters CR, LF, TAB escaped as the fixture format requires.
fn escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// The fixture text for `prompts`. Every prompt of a password or keyboard-interactive login
/// to these servers is the password prompt, so its expected class (BR-03) is `password`;
/// `tests/classify.rs` checks that ssh-pass agrees.
pub fn fixture_text(banner: &str, server: Server, prompts: &[RecordedPrompt]) -> String {
    let mut text = format!(
        "# Recorded by the E2E suite (SC-85) from `{banner}` against {}.\n\
         # Format: see spec-examples.txt.\n",
        server.name()
    );
    for p in prompts {
        let hint = match p.hint.as_deref() {
            None => "-",
            Some("") => "\"\"",
            Some(value) => value,
        };
        text.push_str(&format!("password {hint} \"{}\"\n", escape(&p.prompt)));
    }
    text
}

/// Where the fixture of `server` for the running client goes: `openssh-<version>-<server>.txt`.
pub fn fixture_path(env: &E2eEnv, banner: &str, server: Server) -> Option<PathBuf> {
    let version = version_of(banner).unwrap_or_else(|| panic!("not an OpenSSH banner: {banner:?}"));
    let dir = env.record_dir.as_ref()?;
    Some(dir.join(format!("openssh-{version}-{}.txt", server.name())))
}

/// Records `server`, checks that something was recorded and, when `SSH_PASS_E2E_RECORD_DIR`
/// is set, writes the fixture file. Returns the prompts.
pub fn record_fixture(world: &World, server: Server) -> Vec<RecordedPrompt> {
    let banner = client_banner();
    let prompts = record(world, server);
    assert!(!prompts.is_empty(), "{}: no prompt recorded", server.name());
    if server == Server::Ki {
        assert!(
            prompts.iter().all(|p| !p.prompt.contains("'s password:")),
            "sshd-ki recording holds a password-method prompt: {prompts:?}"
        );
    }
    if let Some(path) = fixture_path(&world.env, &banner, server) {
        fs::create_dir_all(path.parent().expect("fixture has a directory")).unwrap();
        fs::write(&path, fixture_text(&banner, server, &prompts)).expect("write fixture");
    }
    prompts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recording_is_split_into_hint_and_prompt_pairs() {
        let raw = b"-\0admin@h's password: \0none\0Password: \0\0x\0";

        let prompts = parse_recording(raw);

        assert_eq!(
            prompts,
            [
                RecordedPrompt {
                    hint: None,
                    prompt: "admin@h's password: ".into()
                },
                RecordedPrompt {
                    hint: Some("none".into()),
                    prompt: "Password: ".into()
                },
                RecordedPrompt {
                    hint: Some(String::new()),
                    prompt: "x".into()
                },
            ]
        );
    }

    #[test]
    fn fixture_lines_use_the_format_of_the_classifier_test() {
        let prompts = [
            RecordedPrompt {
                hint: None,
                prompt: "(admin@localhost) Password: ".into(),
            },
            RecordedPrompt {
                hint: Some(String::new()),
                prompt: "a\"b\\c\r\n".into(),
            },
        ];

        let text = fixture_text("OpenSSH_9.6p1, OpenSSL 3", Server::Ki, &prompts);

        assert_eq!(
            text,
            "# Recorded by the E2E suite (SC-85) from `OpenSSH_9.6p1, OpenSSL 3` against sshd-ki.\n\
             # Format: see spec-examples.txt.\n\
             password - \"(admin@localhost) Password: \"\n\
             password \"\" \"a\\\"b\\\\c\\r\\n\"\n"
        );
    }
}
