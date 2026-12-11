//! Helpers for the native Secret Service tests: a guard, access to the provider that is
//! independent of the backend under test (foreign items, labels, lock) and a prompt dismisser.
//! Runs only inside a session such as `dbus-run-session` with an unlocked gnome-keyring.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use secret_service::EncryptionType;
use secret_service::blocking::{Collection, SecretService};

const GUARD_VAR: &str = "SSH_PASS_NATIVE_TESTS";
const SS_NAME: &str = "org.freedesktop.secrets";
const PROMPT_ROOT: &str = "/org/freedesktop/secrets/prompt";
const POLL: Duration = Duration::from_millis(100);

/// Refuses to touch a real keyring unless the operator opted in.
pub fn require_native_guard() {
    assert_eq!(
        std::env::var(GUARD_VAR).as_deref(),
        Ok("1"),
        "set {GUARD_VAR}=1 to run tests against a real Secret Service session"
    );
}

/// Runs `op` on the default collection through a client that does not use the backend under test.
pub fn with_default_collection<T>(op: impl for<'a> FnOnce(&'a Collection<'a>) -> T) -> T {
    let client = SecretService::connect(EncryptionType::Dh).expect("connect to Secret Service");
    let collection = client.get_default_collection().expect("default collection");
    op(&collection)
}

pub fn create_foreign_item(account: &str) {
    let attributes = HashMap::from([("service", "other"), ("account", account)]);
    with_default_collection(|c| {
        c.create_item("foreign", attributes, b"foreign-pw", true, "text/plain")
            .expect("create foreign item");
    });
}

pub fn foreign_item_exists(account: &str) -> bool {
    let attributes = HashMap::from([("service", "other"), ("account", account)]);
    with_default_collection(|c| !c.search_items(attributes).expect("search").is_empty())
}

pub fn delete_foreign_item(account: &str) {
    let attributes = HashMap::from([("service", "other"), ("account", account)]);
    with_default_collection(|c| {
        for item in c.search_items(attributes).expect("search") {
            item.delete().expect("delete foreign item");
        }
    });
}

/// Labels of every `service=ssh-pass` item with this account.
pub fn ssh_pass_labels(account: &str) -> Vec<String> {
    let attributes = HashMap::from([("service", "ssh-pass"), ("account", account)]);
    with_default_collection(|c| {
        let items = c.search_items(attributes).expect("search");
        items
            .iter()
            .map(|i| i.get_label().expect("label"))
            .collect()
    })
}

/// Locks the default collection through the Secret Service `Lock` method.
pub fn lock_default_collection() {
    with_default_collection(|c| c.lock().expect("lock default collection"));
}

/// Dismisses every pending prompt through the prompt's `Dismiss` method (A-17 fallback) until
/// `stop` is set. Prompt objects live below `PROMPT_ROOT` (UNVERIFIED against gnome-keyring:
/// only CI can confirm the path); a provider that completes the prompt itself leaves nothing
/// to dismiss.
pub fn spawn_prompt_dismisser(stop: Arc<AtomicBool>) -> JoinHandle<()> {
    thread::spawn(move || {
        let conn = zbus::blocking::Connection::session().expect("session bus");
        while !stop.load(Ordering::Relaxed) {
            child_nodes(&conn, PROMPT_ROOT)
                .iter()
                .for_each(|prompt| dismiss(&conn, &format!("{PROMPT_ROOT}/{prompt}")));
            thread::sleep(POLL);
        }
    })
}

fn dismiss(conn: &zbus::blocking::Connection, path: &str) {
    // The prompt may already be gone; a failed dismissal is not a test failure.
    let _ = conn.call_method(
        Some(SS_NAME),
        path,
        Some("org.freedesktop.Secret.Prompt"),
        "Dismiss",
        &(),
    );
}

/// Child object names of `path` from the D-Bus introspection XML; empty when `path` is absent.
fn child_nodes(conn: &zbus::blocking::Connection, path: &str) -> Vec<String> {
    let reply = conn.call_method(
        Some(SS_NAME),
        path,
        Some("org.freedesktop.DBus.Introspectable"),
        "Introspect",
        &(),
    );
    let Ok(reply) = reply else { return Vec::new() };
    let xml: String = reply.body().deserialize().unwrap_or_default();
    xml.split("<node name=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}
