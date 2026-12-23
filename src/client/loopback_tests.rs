//! Real client attempts and sessions through a loopback relay. Identities are
//! test keys and both sides hold an Idle marker, so no credential store or
//! clipboard is touched.
use super::{backoff::Backoff, contact};
use crate::transport::{
    outbound::{self, AccessToken},
    pilot::host::TestHost,
};
use std::{
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(30);

struct Relay {
    directory: tempfile::TempDir,
    url: String,
    token: String,
}
impl Relay {
    fn start() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert = directory.path().join("relay.pem");
        let key_path = directory.path().join("relay.key");
        std::fs::write(&cert, certificate.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let address = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let token = "a".repeat(64);
        let shared = AccessToken::from_bytes_for_test(token.as_bytes());
        // Serves until the test process ends.
        thread::spawn(move || outbound::serve(address, &cert, &key_path, shared));
        let until = Instant::now() + WAIT;
        while TcpStream::connect(address).is_err() {
            assert!(Instant::now() < until, "relay did not listen");
            thread::sleep(Duration::from_millis(20));
        }
        Self {
            directory,
            url: format!("wss://{address}/our-clipboard/v1"),
            token,
        }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }
}

/// One `client run` on its own thread.
struct Client {
    status: PathBuf,
    pause: PathBuf,
    thread: Option<thread::JoinHandle<Result<(), &'static str>>>,
}
impl Client {
    fn start(relay: &Relay, name: &str, seed: u8, peer_seed: u8, token: &str) -> Self {
        let idle = relay.path("idle");
        std::fs::write(&idle, []).unwrap();
        let pause = relay.path(&format!("{name}.pause"));
        let status = relay.path(&format!("{name}.jsonl"));
        let mut host = TestHost {
            url: &relay.url,
            token,
            relay_ca: &relay.path("relay.pem"),
            seed,
            peer_seed,
            window: Duration::from_secs(20),
            idle_file: &idle,
            pause_file: &pause,
            status: &status,
        }
        .open();
        let thread = thread::spawn(move || {
            let mut supervision = Backoff::new(host.role());
            match contact::first(&mut host, &mut supervision)? {
                Some(link) => host.run(link, &mut supervision),
                None => Ok(()),
            }
        });
        Self {
            status,
            pause,
            thread: Some(thread),
        }
    }
    fn records(&self) -> Vec<serde_json::Value> {
        read(&self.status)
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    fn count(&self, field: &str, value: &str) -> usize {
        self.records().iter().filter(|r| r[field] == value).count()
    }
    fn wait(&self, step: &str, field: &str, value: &str, times: usize) {
        let until = Instant::now() + WAIT;
        while self.count(field, value) < times {
            assert!(
                Instant::now() < until && !self.thread.as_ref().unwrap().is_finished(),
                "{step}: {:?}",
                self.records()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }
    fn pause(mut self, step: &str) {
        std::fs::write(&self.pause, []).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        let thread = self.thread.take().unwrap();
        while !thread.is_finished() {
            assert!(Instant::now() < until, "{step}: Pause was not honoured");
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(thread.join().unwrap(), Ok(()), "{step}");
    }
}
fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn a_late_peer_is_met_and_its_restart_keeps_the_survivor_running() {
    let relay = Relay::start();
    let a = Client::start(&relay, "a", 1, 2, &relay.token);
    a.wait("waiting alone", "state", "waiting_for_peer", 1);
    thread::sleep(Duration::from_secs(1));
    let b = Client::start(&relay, "b", 2, 1, &relay.token);
    a.wait("first contact", "state", "synchronizing", 1);
    b.wait("first contact", "state", "synchronizing", 1);
    b.pause("stop b");
    a.wait("b gone", "state", "disconnected", 1);
    a.wait("waiting for b again", "state", "waiting_for_peer", 2);
    fs_remove(&relay.path("b.pause"));
    let b = Client::start(&relay, "b", 2, 1, &relay.token);
    a.wait("replacement", "event", "peer_session_replaced", 1);
    a.wait("resynchronizing", "state", "synchronizing", 2);
    b.wait("second contact", "state", "synchronizing", 1);
    b.pause("stop b again");
    a.wait("b gone again", "state", "disconnected", 2);
    a.pause("stop a");
}
fn fs_remove(path: &Path) {
    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_wrong_token_waits_instead_of_hammering_the_relay() {
    let relay = Relay::start();
    let a = Client::start(&relay, "a", 1, 2, &"b".repeat(64));
    a.wait("refused", "state", "relay_access_denied", 1);
    thread::sleep(Duration::from_secs(2));
    assert_eq!(a.count("state", "connecting"), 1, "{:?}", a.records());
    assert_eq!(a.count("state", "relay_access_denied"), 1);
    let delay = a.records().last().unwrap()["retry_in_ms"].as_u64().unwrap();
    assert!((22_500..=30_000).contains(&delay), "{delay}");
    a.pause("stop during the delay");
}

#[test]
fn a_wrong_pin_never_meets_the_peer() {
    let relay = Relay::start();
    // A pins a key which is not B's; B pins A's correctly.
    let a = Client::start(&relay, "a", 1, 3, &relay.token);
    let b = Client::start(&relay, "b", 2, 1, &relay.token);
    a.wait("a alone", "state", "waiting_for_peer", 1);
    b.wait("b alone", "state", "waiting_for_peer", 1);
    thread::sleep(Duration::from_secs(3));
    for client in [&a, &b] {
        assert_eq!(client.count("state", "synchronizing"), 0);
    }
    a.pause("stop a");
    b.pause("stop b");
}
