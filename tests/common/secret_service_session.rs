//! Helpers for the native Secret Service tests: a guard, access to the provider that is
//! independent of the backend under test (foreign items, labels, lock) and a prompter that cancels.
//! Runs only inside a session such as `dbus-run-session` with an unlocked gnome-keyring.

use std::collections::HashMap;
use std::thread;

use secret_service::EncryptionType;
use secret_service::blocking::{Collection, SecretService};
use zbus::message::Header;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const GUARD_VAR: &str = "SSH_PASS_NATIVE_TESTS";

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

/// Stands in for the desktop's password dialog and answers every prompt as cancelled (SC-87).
/// gnome-keyring exits when the real prompter cannot open a display, and it lets only the caller
/// of `Unlock` dismiss a prompt, so the test provides the prompter service itself. Prompts are
/// cancelled for as long as this value lives.
pub struct CancellingPrompter {
    _connection: zbus::blocking::Connection,
}

impl CancellingPrompter {
    pub fn start() -> Self {
        let connection = zbus::blocking::connection::Builder::session()
            .and_then(|b| b.name("org.gnome.keyring.SystemPrompter"))
            .and_then(|b| b.serve_at("/org/gnome/keyring/Prompter", PrompterService))
            .and_then(zbus::blocking::connection::Builder::build)
            .expect("provide the prompter service");
        Self {
            _connection: connection,
        }
    }
}

struct PrompterService;

/// gcr's private protocol: the provider calls these methods and is answered on its callback
/// object. The answer "" says that the prompter is ready, "no" that the user cancelled.
#[allow(clippy::too_many_arguments, reason = "gcr defines the signature")]
#[zbus::interface(name = "org.gnome.keyring.internal.Prompter")]
impl PrompterService {
    fn begin_prompting(
        &self,
        callback: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) {
        answer(connection, &header, callback, "");
    }

    fn perform_prompt(
        &self,
        callback: OwnedObjectPath,
        _kind: &str,
        _properties: HashMap<String, OwnedValue>,
        _exchange: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) {
        answer(connection, &header, callback, "no");
    }

    fn stop_prompting(&self, _callback: OwnedObjectPath) {}
}

/// Calls `PromptReady` from another thread, so that the method being served returns first.
fn answer(
    connection: &zbus::Connection,
    header: &Header<'_>,
    callback: OwnedObjectPath,
    reply: &'static str,
) {
    let connection = zbus::blocking::Connection::from(connection.clone());
    let caller = header.sender().expect("caller on a message bus").to_owned();
    thread::spawn(move || {
        let properties = HashMap::<&str, Value<'_>>::new();
        connection
            .call_method(
                Some(caller),
                callback,
                Some("org.gnome.keyring.internal.Prompter.Callback"),
                "PromptReady",
                &(reply, properties, ""),
            )
            .expect("answer the prompt");
    });
}
