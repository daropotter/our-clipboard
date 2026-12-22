//! Linux Secret Service checks. Ignored like the rest of this target: run only
//! through the disposable fixtures.
use our_clipboard::identity::DeviceId;
use ring::signature::{Ed25519KeyPair, KeyPair};
use secret_service::{EncryptionType, blocking::SecretService};
use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Mutex},
};
use zbus::{
    blocking::{Connection, connection::Builder},
    message::Header,
    zvariant::{OwnedObjectPath, OwnedValue, Value},
};

const NAME: &str = "org.freedesktop.secrets";
const PATH: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.daropotter.our-clipboard";

/// A client of the fixture's real service which, like the application, makes a
/// round trip before `OpenSession`, so the test itself cannot hit the daemon race.
fn client() -> SecretService<'static> {
    let connection = Connection::session().unwrap();
    connection
        .call_method(
            Some(NAME),
            PATH,
            Some("org.freedesktop.Secret.Service"),
            "ReadAlias",
            &("default",),
        )
        .unwrap();
    SecretService::connect_with_existing(EncryptionType::Dh, connection).unwrap()
}

fn attributes(user: &str) -> HashMap<&str, &str> {
    HashMap::from([("service", SERVICE), ("username", user)])
}

pub fn delete(user: &str) {
    let service = client();
    if let Ok(found) = service.search_items(attributes(user)) {
        for item in found.unlocked {
            let _ = item.delete();
        }
    }
}

fn cli(action: &str, profile: &str, config: &std::path::Path) -> Command {
    let mut command = Command::new(super::executable());
    command
        .args(["identity", action, "--profile", profile])
        .env("OUR_CLIPBOARD_CONFIG_DIR", config);
    command
}

fn fingerprint(output: &Output) -> String {
    assert!(output.status.success(), "identity command failed");
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    text.lines().next().unwrap().to_owned()
}

/// The layout written by `keyring` 4, which earlier builds used on Linux. Also
/// run with `OUR_CLIPBOARD_TEST_CLI` set to such a build to confirm the values.
#[test]
#[ignore = "writes an ephemeral credential; use disposable OS/Secret Service stores"]
fn stored_item_keeps_the_keyring_layout() {
    let profile = super::unique_profile();
    let user = format!("client-v1:{profile}");
    let _cleanup = super::Cleanup(profile.clone());
    let config = tempfile::tempdir().unwrap();
    fingerprint(&cli("init", &profile, config.path()).output().unwrap());

    let service = client();
    let found = service.search_items(attributes(&user)).unwrap();
    assert!(found.locked.is_empty());
    let [item] = found.unlocked.as_slice() else {
        panic!("expected exactly one item");
    };
    let default = service.get_default_collection().unwrap();
    assert!(
        item.item_path
            .starts_with(&format!("{}/", default.collection_path.as_str()))
            || default
                .search_items(attributes(&user))
                .unwrap()
                .contains(item),
        "item is outside the default collection"
    );
    assert_eq!(
        item.get_label().unwrap(),
        format!("keyring:{user}@{SERVICE}")
    );
    let mut stored = item.get_attributes().unwrap();
    // Added by the service itself to items created without a schema.
    stored.remove("xdg:schema");
    assert_eq!(
        stored,
        HashMap::from([
            ("service".into(), SERVICE.into()),
            ("username".into(), user.clone()),
        ])
    );
    // The content type is not checked: gnome-keyring reports "text/plain" for
    // every item, whatever the client sent.
    let secret = zeroize::Zeroizing::new(item.get_secret().unwrap());
    assert!(secret.len() == 37 && secret.starts_with(b"OCSK\x01"));
}

#[test]
#[ignore = "writes an ephemeral credential; use disposable OS/Secret Service stores"]
fn item_in_the_keyring_layout_opens_without_replacement() {
    let profile = super::unique_profile();
    let user = format!("client-v1:{profile}");
    let _cleanup = super::Cleanup(profile.clone());
    let config = tempfile::tempdir().unwrap();
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).unwrap();
    let mut secret = zeroize::Zeroizing::new(b"OCSK\x01".to_vec());
    secret.extend_from_slice(seed.as_ref());
    let service = client();
    service
        .get_default_collection()
        .unwrap()
        .create_item(
            &format!("keyring:{user}@{SERVICE}"),
            attributes(&user),
            &secret,
            false,
            "application/octet-stream",
        )
        .unwrap();
    let public = Ed25519KeyPair::from_seed_unchecked(seed.as_ref()).unwrap();
    let expected = format!(
        "Client device identity: {}",
        DeviceId::from_public_key(public.public_key().as_ref().try_into().unwrap()).fingerprint()
    );

    // `init` records the pin for an existing credential; `show` then opens it.
    for action in ["init", "show"] {
        let output = cli(action, &profile, config.path()).output().unwrap();
        assert_eq!(fingerprint(&output), expected);
    }
    let found = service.search_items(attributes(&user)).unwrap();
    assert_eq!(found.unlocked.len(), 1);
    assert!(found.unlocked[0].get_secret().unwrap() == *secret);
}

type Calls = Arc<Mutex<Vec<(String, &'static str)>>>;

struct FakeService {
    calls: Calls,
    refuse_read_alias: bool,
}

impl FakeService {
    fn record(&self, header: &Header<'_>, method: &'static str) {
        let sender = header.sender().map(ToString::to_string).unwrap_or_default();
        self.calls.lock().unwrap().push((sender, method));
    }
}

#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl FakeService {
    fn read_alias(
        &self,
        _name: &str,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        self.record(&header, "ReadAlias");
        if self.refuse_read_alias {
            return Err(zbus::fdo::Error::Failed("refused".into()));
        }
        Ok(OwnedObjectPath::try_from("/").unwrap())
    }

    /// Records the call and refuses it: only the order is under test.
    fn open_session(
        &self,
        _algorithm: &str,
        _input: Value<'_>,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<(OwnedValue, OwnedObjectPath)> {
        self.record(&header, "OpenSession");
        Err(zbus::fdo::Error::Failed("refused".into()))
    }
}

struct Bus(Child, String);
impl Bus {
    /// A second private session bus, without the fixture's credential service.
    fn start() -> Self {
        let mut child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon unavailable");
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        Bus(child, address.trim().to_owned())
    }
}
impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_against_fake(action: &str, refuse_read_alias: bool) -> Vec<(String, &'static str)> {
    let bus = Bus::start();
    let calls = Calls::default();
    let fake = FakeService {
        calls: calls.clone(),
        refuse_read_alias,
    };
    let _server = Builder::address(bus.1.as_str())
        .unwrap()
        .serve_at(PATH, fake)
        .unwrap()
        .name(NAME)
        .unwrap()
        .build()
        .unwrap();
    let config = tempfile::tempdir().unwrap();
    let output = cli(action, "fake", config.path())
        .env("DBUS_SESSION_BUS_ADDRESS", &bus.1)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "System credential store unavailable or locked. No replacement identity was created."
    );
    assert!(std::fs::read_dir(config.path()).unwrap().next().is_none());
    calls.lock().unwrap().clone()
}

#[test]
#[ignore = "starts a private D-Bus daemon; use the disposable fixtures"]
fn read_alias_precedes_open_session_on_one_connection() {
    for action in ["init", "show"] {
        let calls = run_against_fake(action, false);
        let methods: Vec<_> = calls.iter().map(|call| call.1).collect();
        assert_eq!(methods, ["ReadAlias", "OpenSession"]);
        assert!(!calls[0].0.is_empty());
        assert_eq!(calls[0].0, calls[1].0, "calls used different connections");
    }
}

#[test]
#[ignore = "starts a private D-Bus daemon; use the disposable fixtures"]
fn refused_read_alias_fails_closed_before_open_session() {
    let calls = run_against_fake("init", true);
    let methods: Vec<_> = calls.iter().map(|call| call.1).collect();
    assert_eq!(methods, ["ReadAlias"]);
}
