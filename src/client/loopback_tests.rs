//! Real client attempts and sessions through a loopback relay. Identities are
//! test keys, so no credential store is touched. Both sides hold an Idle marker:
//! a session which leaves Idle finds no clipboard in a unit test and ends.
use super::control::Control;
#[cfg(unix)]
use super::control::{Notice, endpoint::Endpoint};
use crate::{
    membership::{
        Revision,
        store::{MembershipStore, tests as members},
    },
    transport::{
        outbound::{self, AccessToken},
        pilot::host::TestHost,
    },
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
        crate::private::restrict(&key_path).unwrap();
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
    #[cfg(feature = "os-keyring")]
    fn ends(&self) -> crate::membership::farewell::Relay<'_> {
        crate::membership::farewell::Relay {
            url: &self.url,
            token: AccessToken::from_bytes_for_test(self.token.as_bytes()),
            outer: outbound::relay_roots(Some(&self.path("relay.pem"))).unwrap(),
        }
    }
}

/// One `client run` on its own thread.
struct Client {
    status: PathBuf,
    pause: PathBuf,
    /// Stands for the profile directory, with nothing but the control socket.
    #[cfg(unix)]
    profile: PathBuf,
    thread: Option<thread::JoinHandle<Result<(), &'static str>>>,
    /// Whose group it has, and where.
    group: Option<(u8, PathBuf)>,
    #[cfg(unix)]
    control: Control,
}
impl Client {
    fn start(relay: &Relay, name: &str, seed: u8, peer_seed: u8, token: &str) -> Self {
        Self::open(relay, name, seed, peer_seed, token, None)
    }
    /// A device with the group of `profile`.
    fn member(relay: &Relay, name: &str, seed: u8, profile: &Profile) -> Self {
        let peer = if seed == 1 { 2 } else { 1 };
        let profile = (profile.0, profile.1.path().to_owned());
        Self::open(relay, name, seed, peer, &relay.token, Some(profile))
    }
    fn open(
        relay: &Relay,
        name: &str,
        seed: u8,
        peer_seed: u8,
        token: &str,
        group: Option<(u8, PathBuf)>,
    ) -> Self {
        let idle = relay.path("idle");
        std::fs::write(&idle, []).unwrap();
        let pause = relay.path(&format!("{name}.pause"));
        let status = relay.path(&format!("{name}.jsonl"));
        let control = Control::default();
        #[cfg(unix)]
        let (profile, endpoint) = {
            let profile = relay.path(&format!("{name}.profile"));
            if !profile.exists() {
                crate::private::create_directory(&profile).unwrap();
            }
            let endpoint = Endpoint::open(&profile, control.clone()).unwrap();
            (profile, endpoint)
        };
        std::fs::File::create(&status).unwrap();
        #[cfg(unix)]
        let shared = control.clone();
        let (url, token) = (relay.url.clone(), token.to_owned());
        let relay_ca = relay.path("relay.pem");
        let (pause_file, status_file) = (pause.clone(), status.clone());
        let kept = group.clone();
        let open = move |control: &Control| {
            // Like `Host::open`: a store which is still in use fails the start.
            let store = group
                .as_ref()
                .map(|(seed, path)| MembershipStore::open(path, members::key(*seed)))
                .transpose()
                .map_err(|e| e.message())?;
            let host = TestHost {
                url: &url,
                token: &token,
                relay_ca: &relay_ca,
                seed,
                peer_seed,
                window: Duration::from_secs(20),
                idle_file: &idle,
                pause_file: &pause_file,
                status: &status_file,
                control,
                store,
            };
            Ok(Some(host.open()))
        };
        let marker = pause.to_str().unwrap().to_owned();
        let thread = thread::spawn(move || {
            #[cfg(unix)]
            let _endpoint = endpoint;
            super::supervise(&control, Some(&marker), || open(&control)).map(|_| ())
        });
        Self {
            status,
            pause,
            #[cfg(unix)]
            profile,
            thread: Some(thread),
            group: kept,
            #[cfg(unix)]
            control: shared,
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
    fn pause(self, step: &str) {
        std::fs::write(&self.pause, []).unwrap();
        self.ended(step);
    }
    fn ended(mut self, step: &str) {
        let until = Instant::now() + Duration::from_secs(10);
        let thread = self.thread.take().unwrap();
        while !thread.is_finished() {
            assert!(Instant::now() < until, "{step}: the client goes on");
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(thread.join().unwrap(), Ok(()), "{step}");
        // The real client is a process, whose end closes the store. Here an attempt which was cancelled still
        // holds it until its thread has seen that.
        let Some((seed, path)) = self.group.take() else {
            return;
        };
        while matches!(
            MembershipStore::open(&path, members::key(seed)),
            Err(crate::membership::store::StoreError::Busy)
        ) {
            assert!(Instant::now() < until, "{step}: the store stays open");
            thread::sleep(Duration::from_millis(10));
        }
    }
}
#[cfg(unix)]
impl Client {
    fn request(&self, name: &str) -> serde_json::Value {
        super::control::ask(&self.profile, name).expect("no answer")
    }
    fn asked(&self) -> serde_json::Value {
        self.request("status")
    }
    fn wait_status(&self, step: &str, check: impl Fn(&serde_json::Value) -> bool) {
        let until = Instant::now() + WAIT;
        loop {
            let status = self.asked();
            if check(&status) {
                return;
            }
            assert!(Instant::now() < until, "{step}: {status}");
            thread::sleep(Duration::from_millis(20));
        }
    }
}
fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn a_late_peer_is_met_and_its_restart_keeps_the_survivor_running() {
    late_peer_and_restart(|relay, name, seed| {
        Client::start(relay, name, seed, 3 - seed, &relay.token)
    });
}
#[test]
fn a_late_group_member_is_met_and_its_restart_keeps_the_survivor_running() {
    let _serial = members::serial();
    let profiles = [1, 2].map(|seed| Profile::new(seed, &history(&[])));
    late_peer_and_restart(|relay, name, seed| {
        Client::member(relay, name, seed, &profiles[usize::from(seed) - 1])
    });
}
fn late_peer_and_restart(start: impl Fn(&Relay, &str, u8) -> Client) {
    let relay = Relay::start();
    let a = start(&relay, "a", 1);
    a.wait("waiting alone", "state", "waiting_for_peer", 1);
    thread::sleep(Duration::from_secs(1));
    let b = start(&relay, "b", 2);
    a.wait("first contact", "state", "synchronizing", 1);
    b.wait("first contact", "state", "synchronizing", 1);
    b.pause("stop b");
    a.wait("b gone", "state", "disconnected", 1);
    a.wait("waiting for b again", "state", "waiting_for_peer", 2);
    fs_remove(&relay.path("b.pause"));
    let b = start(&relay, "b", 2);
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

/// A group profile of one device, which survives a restart of its client.
struct Profile(u8, tempfile::TempDir);
impl Profile {
    fn new(seed: u8, history: &[Revision]) -> Self {
        let directory = members::profile();
        let key = members::key(seed);
        MembershipStore::initialize(directory.path(), key, members::group(), history).unwrap();
        Self(seed, directory)
    }
    fn open(&self) -> MembershipStore {
        MembershipStore::open(self.1.path(), members::key(self.0)).unwrap()
    }
}
/// The founder and device 2, then whatever `more` adds one after another.
fn history(more: &[&dyn Fn(&Revision) -> Revision]) -> Vec<Revision> {
    let first = members::genesis();
    let mut history = vec![members::join(&first, members::OWNER, 2, true)];
    history.insert(0, first);
    for next in more {
        history.push(next(history.last().unwrap()));
    }
    history
}

/// The survivor learns of the newer membership while its session is running.
#[test]
fn a_member_which_is_behind_is_updated_within_its_session() {
    let _serial = members::serial();
    let relay = Relay::start();
    let old = history(&[]);
    let new = history(&[&|head| members::join(head, 1, 3, false), &|head| {
        members::remove(head, 2, 3)
    }]);
    let (first, second) = (Profile::new(1, &old), Profile::new(2, &old));
    let a = Client::member(&relay, "a", 1, &first);
    let b = Client::member(&relay, "b", 2, &second);
    a.wait("first contact", "state", "synchronizing", 1);
    b.pause("stop b");
    a.wait("b gone", "state", "disconnected", 1);
    fs_remove(&relay.path("b.pause"));
    second.open().append(&new).unwrap();
    let head = second.open().head().unwrap();
    assert_ne!(first_head(&old), head);
    let b = Client::member(&relay, "b", 2, &second);
    a.wait("update", "event", "membership_updated", 1);
    a.wait("replacement", "event", "peer_session_replaced", 1);
    b.wait("second contact", "state", "synchronizing", 1);
    b.pause("stop b again");
    a.pause("stop a");
    assert_eq!(first.open().head().unwrap(), head);
}
fn first_head(history: &[Revision]) -> crate::membership::RevisionId {
    history.last().unwrap().body().id().unwrap()
}

#[test]
fn a_fork_is_reported_on_both_devices_and_starts_no_session() {
    let _serial = members::serial();
    let relay = Relay::start();
    let left = history(&[&|head| members::join(head, 1, 3, false), &|head| {
        members::remove(head, 1, 3)
    }]);
    let right = history(&[&|head| members::join(head, 2, 4, false), &|head| {
        members::remove(head, 2, 4)
    }]);
    let (first, second) = (Profile::new(1, &left), Profile::new(2, &right));
    let a = Client::member(&relay, "a", 1, &first);
    let b = Client::member(&relay, "b", 2, &second);
    for client in [&a, &b] {
        client.wait("conflict", "state", "membership_conflict", 1);
        assert_eq!(client.count("state", "synchronizing"), 0);
        let delay = client.records().last().unwrap()["retry_in_ms"].as_u64();
        assert!((22_500..=30_000).contains(&delay.unwrap()));
    }
    a.pause("stop a");
    b.pause("stop b");
    assert_eq!(first.open().head().unwrap(), first_head(&left));
    assert_eq!(second.open().head().unwrap(), first_head(&right));
}

/// The same two keys, once as a group and once as an approved pair.
#[test]
fn a_group_client_never_meets_an_approved_pair() {
    let _serial = members::serial();
    let relay = Relay::start();
    let profile = Profile::new(1, &history(&[]));
    let a = Client::member(&relay, "a", 1, &profile);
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

/// Device 3 stands on another branch. The two others meet, and only the link to device 3 waits as
/// long as a refused peer has to.
#[test]
fn one_conflicting_member_does_not_stop_the_other_link() {
    let _serial = members::serial();
    let relay = Relay::start();
    let third: &dyn Fn(&Revision) -> Revision = &|head| members::join(head, 1, 3, true);
    let ours = history(&[third, &|head| members::join(head, 1, 4, false), &|head| {
        members::remove(head, 1, 4)
    }]);
    let theirs = history(&[third, &|head| members::join(head, 3, 5, false), &|head| {
        members::remove(head, 3, 5)
    }]);
    let profiles = [(1, &ours), (2, &ours), (3, &theirs)].map(|(seed, h)| Profile::new(seed, h));
    let a = Client::member(&relay, "a", 1, &profiles[0]);
    let b = Client::member(&relay, "b", 2, &profiles[1]);
    // Let the working link become ready before it can encounter the conflicting member.
    for client in [&a, &b] {
        client.wait("the working link", "link_state", "ready", 1);
    }
    let c = Client::member(&relay, "c", 3, &profiles[2]);
    for client in [&a, &b] {
        client.wait("the other link", "link_state", "membership_conflict", 1);
        client.wait("the client", "state", "idle", 1);
        assert_eq!(client.count("state", "membership_conflict"), 0);
    }
    c.wait("alone", "state", "membership_conflict", 1);
    assert_eq!(c.count("state", "synchronizing"), 0);
    for client in [&a, &b, &c] {
        let records = client.records();
        let conflicts = records
            .iter()
            .filter(|r| r["link_state"] == "membership_conflict");
        for record in conflicts {
            let delay = record["retry_in_ms"].as_u64().unwrap();
            assert!((22_500..=30_000).contains(&delay), "{delay}");
        }
    }
    for client in [a, b, c] {
        client.pause("stop");
    }
    for (profile, history) in profiles.iter().zip([&ours, &ours, &theirs]) {
        assert_eq!(profile.open().head().unwrap(), first_head(history));
    }
}

/// Device 3 returns with a removal from another branch. The list of the group stays the same, so only
/// the connections can tell that somebody has something new. Device 2 hears of it from device 1.
#[test]
fn a_removal_on_another_branch_reaches_running_members_and_ends_their_links() {
    let _serial = members::serial();
    let relay = Relay::start();
    let join = |new: u8, manages| move |head: &Revision| members::join(head, 1, new, manages);
    let common = history(&[&join(3, true), &join(4, false)]);
    let mut ours = common.clone();
    ours.push(join(5, false)(common.last().unwrap()));
    ours.push(members::remove(ours.last().unwrap(), 1, 5));
    let removal = members::remove(common.last().unwrap(), 3, 4);
    let profiles = [1, 2, 3, 4].map(|seed| Profile::new(seed, &ours));
    let start =
        |name: &str, seed: u8| Client::member(&relay, name, seed, &profiles[usize::from(seed) - 1]);
    let (a, b, d) = (start("a", 1), start("b", 2), start("d", 4));
    for client in [&a, &b, &d] {
        client.wait("two links", "link_state", "ready", 2);
    }
    profiles[2].open().append(&[removal]).unwrap();
    let c = start("c", 3);
    for client in [&a, &b] {
        client.wait("the link to d", "link_state", "ended", 1);
    }
    c.wait("links to a and b", "link_state", "ready", 2);
    let ready = |client: &Client| {
        let mut links = std::collections::BTreeMap::new();
        for record in client.records() {
            if let (Some(link), Some(state)) =
                (record["link"].as_u64(), record["link_state"].as_str())
            {
                links.insert(link, state.to_owned());
            }
        }
        links.values().filter(|state| *state == "ready").count()
    };
    let until = Instant::now() + WAIT;
    while [&a, &b, &c].iter().any(|client| ready(client) != 2) || ready(&d) != 0 {
        assert!(
            Instant::now() < until,
            "{:?} {:?}",
            a.records(),
            b.records()
        );
        thread::sleep(Duration::from_millis(20));
    }
    for client in [&a, &b] {
        assert_eq!(client.count("event", "membership_updated"), 0);
    }
    for client in [a, b, c, d] {
        client.pause("stop");
    }
    for (profile, knows) in profiles.iter().zip([true, true, true, false]) {
        let store = profile.open();
        assert_eq!(store.head().unwrap(), first_head(&ours));
        let trusts = store.trusted_members().unwrap().contains(&members::key(4));
        assert_eq!(trusts, !knows);
    }
}

/// Device 1 has removed device 4 while that one was away. Device 4 comes back with its old list, which both
/// others are on, and one of them tells it. Then it connects to nobody any more.
#[test]
fn a_removed_device_which_comes_back_is_refused_and_learns_it() {
    let _serial = members::serial();
    let relay = Relay::start();
    let known = history(&[&|head| members::join(head, 1, 3, false), &|head| {
        members::join(head, 1, 4, false)
    }]);
    let head = known.last().unwrap();
    let removal = members::remove(head, 1, 4);
    let later = members::join(&removal, 1, 5, false);
    let ours = [&known[..], &[removal.clone(), later.clone()]].concat();
    // Device 3 has missed one of these, so it cannot store its removal.
    let gone = members::remove(&later, 1, 3);
    let ours = [&ours[..], std::slice::from_ref(&gone)].concat();
    let profiles = [(1, &ours), (2, &ours), (4, &known)];
    let [one, two, lost] = profiles.map(|(seed, history)| Profile::new(seed, history));
    let a = Client::member(&relay, "a", 1, &one);
    let b = Client::member(&relay, "b", 2, &two);
    for client in [&a, &b] {
        client.wait("the others", "link_state", "ready", 1);
    }
    let d = Client::member(&relay, "d", 4, &lost);
    d.wait("the reason", "state", "membership_refused", 1);
    d.pause("stop d");
    let store = lost.open();
    let own = members::key(4);
    assert!(!store.trusted_members().unwrap().contains(&own));
    let ids = |revisions: &[Revision]| -> std::collections::BTreeSet<_> {
        revisions.iter().map(|r| r.body().id().unwrap()).collect()
    };
    let expected = [&known[..], &[removal]].concat();
    assert_eq!(ids(store.revisions().unwrap()), ids(&expected));
    drop(store);
    // It hears it again each time, although the members go on running.
    let behind = Profile::new(3, &known);
    // Each of the two could have told it once.
    for name in ["c", "c again", "c once more"] {
        let c = Client::member(&relay, name, 3, &behind);
        c.wait("the reason", "state", "membership_refused", 1);
        c.pause("stop c");
        assert_eq!(behind.open().revisions().unwrap().len(), known.len());
    }
    for (client, name) in [(a, "stop a"), (b, "stop b")] {
        // Nothing of this is a link of the session.
        assert_eq!(client.count("link_state", "ready"), 1);
        client.pause(name);
    }
}

/// Device 3 leaves while its own client is stopped. Whichever member it meets first tells the other one, and
/// both end their links to it. Both say so to the device, no matter from whom they have heard it first.
/// The list stays, since nobody has changed it.
#[cfg(feature = "os-keyring")]
#[test]
fn a_device_which_has_left_hears_from_each_running_member_that_it_knows() {
    use crate::{identity::DeviceIdentity, membership::farewell};
    use std::sync::Arc;
    let _serial = members::serial();
    let relay = Relay::start();
    let known = history(&[&|head| members::join(head, 1, 3, false)]);
    let profiles = [1, 2, 3].map(|seed| Profile::new(seed, &known));
    let [a, b, c] = [(1, "a"), (2, "b"), (3, "c")]
        .map(|(seed, name)| Client::member(&relay, name, seed, &profiles[usize::from(seed) - 1]));
    for client in [&a, &b, &c] {
        client.wait("both links", "link_state", "ready", 2);
    }
    c.pause("stop c");
    let identity = Arc::new(DeviceIdentity::from_test_seed(3));
    let leaver = &profiles[2];
    let left = farewell::leave(leaver.1.path(), leaver.open(), &identity).unwrap();
    let ends = relay.ends();
    let goodbye = left.goodbye.unwrap();
    let tell = || {
        let mut met = goodbye.tell(&identity, &ends, || false, |_| {});
        met.told.sort();
        let mut both = vec![members::key(1), members::key(2)];
        both.sort();
        assert_eq!((met.told, met.older), (both, vec![]));
    };
    tell();
    for client in [&a, &b] {
        client.wait("the link to c", "link_state", "ended", 1);
        assert_eq!(client.count("event", "membership_updated"), 0);
    }
    a.pause("stop a");
    b.pause("stop b");
    // It is no news to anybody now. A member says so once in each run, and may have done that already in the first
    // one, if the other member was faster.
    let [a, b] = [(1, "a again"), (2, "b again")]
        .map(|(seed, name)| Client::member(&relay, name, seed, &profiles[usize::from(seed) - 1]));
    tell();
    a.pause("stop a again");
    b.pause("stop b again");
    for profile in &profiles[..2] {
        let store = profile.open();
        assert_eq!(store.departed().unwrap().len(), 1);
        assert_eq!(store.revisions().unwrap().len(), known.len());
        let trusted = store.trusted_members().unwrap();
        assert!(!trusted.contains(&members::key(3)) && trusted.len() == 2);
    }
}
/// A member with the second version of the group protocol has no way to hear it. One which hangs up instead
/// of answering may not have stored it, so it is asked again.
#[cfg(feature = "os-keyring")]
#[test]
fn only_a_member_which_says_so_has_been_told_that_a_device_has_left() {
    use crate::{
        identity::DeviceIdentity,
        membership::farewell::{self, Met},
        transport::outbound::{ApprovedPair, connect_pair},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };
    let _serial = members::serial();
    let relay = Relay::start();
    let first = members::genesis();
    let known = [first.clone(), members::join(&first, 1, 3, false)];
    let profile = Profile::new(3, &known);
    let identity = Arc::new(DeviceIdentity::from_test_seed(3));
    let left = farewell::leave(profile.1.path(), profile.open(), &identity).unwrap();
    let goodbye = left.goodbye.unwrap();
    let ends = relay.ends();
    for version in [2, 3] {
        let member = Arc::new(DeviceIdentity::from_test_seed(1));
        let (group, peer) = (members::group(), members::key(3));
        let member = ApprovedPair::in_group_up_to(version, member, group, peer).unwrap();
        let met = AtomicU32::new(0);
        // It hangs up each time, for so long that a second attempt can follow.
        let cancelled = || met.load(Ordering::Relaxed) == 2;
        let told = thread::scope(|scope| {
            scope.spawn(|| {
                let until = Instant::now() + WAIT;
                while !cancelled() && Instant::now() < until {
                    let ends = relay.ends();
                    if connect_pair(&member, ends.url, &ends.token, ends.outer).is_ok() {
                        met.fetch_add(1, Ordering::Relaxed);
                        if version == 2 {
                            return;
                        }
                    }
                }
            });
            goodbye.tell(&identity, &ends, cancelled, |_| {})
        });
        let older = [vec![members::key(1)], vec![]][version as usize - 2].clone();
        let expected = Met {
            older,
            ..Met::default()
        };
        assert_eq!(told, expected);
    }
}

/// Whether the members have removed the device before it left or after that, they do not take its notice. It learns
/// that from them, and does not go on looking for them.
#[cfg(feature = "os-keyring")]
#[test]
fn a_device_which_leaves_learns_that_members_have_removed_it() {
    use crate::{
        identity::DeviceIdentity,
        membership::farewell::{self, Met},
    };
    use std::sync::Arc;
    let _serial = members::serial();
    let relay = Relay::start();
    let known = history(&[&|head| members::join(head, 1, 3, false)]);
    let gone = members::remove(known.last().unwrap(), 1, 3);
    let all = [&known[..], std::slice::from_ref(&gone)].concat();
    let profiles = [1, 2].map(|seed| Profile::new(seed, &all));
    let leaver = Profile::new(3, &known);
    let identity = Arc::new(DeviceIdentity::from_test_seed(3));
    let left = farewell::leave(leaver.1.path(), leaver.open(), &identity).unwrap();
    let a = Client::member(&relay, "a", 1, &profiles[0]);
    let b = Client::member(&relay, "b", 2, &profiles[1]);
    let began = Instant::now();
    let mut met = left
        .goodbye
        .unwrap()
        .tell(&identity, &relay.ends(), || false, |_| {});
    met.removed.sort();
    let mut removed = vec![members::key(1), members::key(2)];
    removed.sort();
    let expected = Met {
        removed,
        ..Met::default()
    };
    assert_eq!(met, expected);
    assert!(began.elapsed() < WAIT, "it went on looking");
    a.pause("stop a");
    b.pause("stop b");
}

/// The command can be ended while it still looks for somebody else. Whoever has answered may not say it again before
/// its client is started again, so the answer has to be in the file by then.
#[cfg(feature = "os-keyring")]
#[test]
fn an_answer_is_kept_while_the_others_are_still_looked_for() {
    use crate::{
        identity::DeviceIdentity,
        membership::{
            cli,
            farewell::{self, Farewell},
        },
    };
    let _serial = members::serial();
    let relay = Relay::start();
    let known = history(&[&|head| members::join(head, 1, 3, false)]);
    let gone = members::remove(known.last().unwrap(), 1, 3);
    let removed = [&known[..], std::slice::from_ref(&gone)].concat();
    // Device 2 never comes. Device 1 takes the notice, or has removed the device already.
    for (at_member, name) in [(&known, "takes it"), (&removed, "has removed it")] {
        let (member, leaver) = (Profile::new(1, at_member), Profile::new(3, &known));
        let (path, own) = (leaver.1.path(), members::key(3));
        let identity = DeviceIdentity::from_test_seed(3);
        let left = farewell::leave(path, leaver.open(), &identity).unwrap();
        let goodbye = left.goodbye.unwrap();
        let client = Client::member(&relay, name, 1, &member);
        let (until, mut in_time) = (Instant::now() + WAIT / 2, false);
        // It is asked again and again as long as the search goes on.
        let cancelled = || {
            let farewell = Farewell::load(path, own).unwrap().unwrap();
            in_time |= farewell.goodbye.unwrap().peers == [members::key(2)];
            in_time || Instant::now() > until
        };
        let (_, rest) = cli::tell(path, identity, &goodbye, &relay.ends(), cancelled).unwrap();
        assert!(in_time, "{name}: the answer was not kept");
        assert!(rest.is_some());
        client.pause(name);
    }
}

/// Otherwise it looks as if only the members were away.
#[cfg(feature = "os-keyring")]
#[test]
fn a_device_which_leaves_learns_that_the_relay_is_the_problem() {
    use crate::{
        identity::DeviceIdentity,
        membership::farewell::{self, Met},
        transport::outbound::RelayError,
    };
    use std::sync::Arc;
    let _serial = members::serial();
    let (relay, other) = (Relay::start(), Relay::start());
    let known = history(&[&|head| members::join(head, 1, 3, false)]);
    let leaver = Profile::new(3, &known);
    let identity = Arc::new(DeviceIdentity::from_test_seed(3));
    let left = farewell::leave(leaver.1.path(), leaver.open(), &identity).unwrap();
    let goodbye = left.goodbye.unwrap();
    let nobody = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let nobody = format!("wss://{nobody}/our-clipboard/v1");

    let mut refused = relay.ends();
    refused.token = AccessToken::from_bytes_for_test("b".repeat(64).as_bytes());
    let mut untrusted = relay.ends();
    untrusted.outer = other.ends().outer;
    let mut absent = relay.ends();
    absent.url = &nobody;
    for (ends, trouble, ends_early) in [
        (refused, Some(RelayError::Authentication), true),
        (untrusted, Some(RelayError::Authentication), true),
        (absent, Some(RelayError::Transport), false),
        // The members are away, which is not the fault of the relay.
        (relay.ends(), None, false),
    ] {
        let began = Instant::now();
        let mut was_cancelled = false;
        let cancelled = || {
            let limit = if ends_early { WAIT / 2 } else { WAIT / 6 };
            was_cancelled = began.elapsed() > limit;
            was_cancelled
        };
        let met = goodbye.tell(&identity, &ends, cancelled, |_| {});
        let expected = Met {
            trouble,
            ..Met::default()
        };
        assert_eq!((met, was_cancelled), (expected, !ends_early));
    }
}

/// Neither keeps the word of the other one, so both have to go on looking for a member.
#[cfg(feature = "os-keyring")]
#[test]
fn two_devices_which_leave_at_the_same_time_have_told_nobody() {
    use crate::{identity::DeviceIdentity, membership::farewell};
    use std::sync::Arc;
    let _serial = members::serial();
    let relay = Relay::start();
    let first = members::genesis();
    let known = [first.clone(), members::join(&first, 1, 3, false)];
    let until = Instant::now() + Duration::from_secs(6);
    thread::scope(|scope| {
        for seed in [1, 3] {
            let (relay, known) = (&relay, &known);
            scope.spawn(move || {
                let profile = Profile::new(seed, known);
                let identity = Arc::new(DeviceIdentity::from_test_seed(seed));
                let left = farewell::leave(profile.1.path(), profile.open(), &identity).unwrap();
                let goodbye = left.goodbye.unwrap();
                let met = goodbye.tell(&identity, &relay.ends(), || Instant::now() > until, |_| {});
                assert_eq!(met, farewell::Met::default());
            });
        }
    });
}

/// The answers follow the session of a pair, and callers which break the rules change nothing.
#[cfg(unix)]
#[test]
fn a_running_client_tells_its_status_whatever_other_callers_do() {
    use std::{io::Write, os::unix::net::UnixStream};
    let relay = Relay::start();
    let start = |name: &str, seed| Client::start(&relay, name, seed, 3 - seed, &relay.token);
    let a = start("a", 1);
    a.wait_status("alone", |s| s["state"] == "waiting_for_peer");
    let b = start("b", 2);
    for client in [&a, &b] {
        client.wait_status("connected", |s| s["state"] == "idle");
        assert_eq!(client.asked()["links"], serde_json::Value::Null);
    }
    let socket = a.profile.join(super::control::endpoint::SOCKET);
    // Some never say anything, others too much. They stay connected until the end.
    let _callers: Vec<_> = (0..12)
        .map(|number| {
            let mut stream = UnixStream::connect(&socket).unwrap();
            if number % 2 == 1 {
                let _ = stream.write_all(&[b'x'; 4096]);
            }
            stream
        })
        .collect();
    let calls = Instant::now();
    b.pause("stop b");
    a.wait("b gone", "state", "disconnected", 1);
    assert!(
        calls.elapsed() < Duration::from_secs(3),
        "callers held it up"
    );
    fs_remove(&relay.path("b.pause"));
    let b = start("b", 2);
    a.wait("replacement", "event", "peer_session_replaced", 1);
    a.wait_status("connected again", |s| s["state"] == "idle");
    b.pause("stop b again");
    a.pause("stop a");
}
#[cfg(unix)]
#[test]
fn a_group_client_tells_the_state_of_each_link() {
    let _serial = members::serial();
    let relay = Relay::start();
    let third: &dyn Fn(&Revision) -> Revision = &|head| members::join(head, 1, 3, true);
    let history = history(&[third]);
    let profiles = [1, 2].map(|seed| Profile::new(seed, &history));
    let a = Client::member(&relay, "a", 1, &profiles[0]);
    let b = Client::member(&relay, "b", 2, &profiles[1]);
    // Device 3 never comes.
    a.wait_status("one of two", |status| {
        let count = |state: &str| {
            let links = status["links"].as_array().into_iter().flatten();
            links.filter(|link| link["link_state"] == state).count()
        };
        status["state"] == "idle" && count("ready") == 1 && count("waiting_for_peer") == 1
    });
    a.pause("stop a");
    b.pause("stop b");
}

#[cfg(unix)]
#[test]
fn a_paused_client_keeps_its_profile_and_resumes_with_a_new_session() {
    let relay = Relay::start();
    let start = |name: &str, seed| Client::start(&relay, name, seed, 3 - seed, &relay.token);
    let (a, b) = (start("a", 1), start("b", 2));
    for client in [&a, &b] {
        client.wait_status("connected", |s| s["state"] == "idle");
    }
    let answer = b.request("pause");
    assert_eq!(answer["requested"], "pause");
    b.wait_status("paused", |s| {
        s["state"] == "paused" && s["pending"].is_null()
    });
    b.wait("paused", "state", "paused", 1);
    a.wait("b gone", "state", "disconnected", 1);
    a.wait("waiting for b", "state", "waiting_for_peer", 1);
    // Still the client of this profile, but without a connection.
    let second = Endpoint::open(&b.profile, Control::default());
    assert!(second.err().unwrap().contains("already uses this profile"));
    thread::sleep(Duration::from_secs(1));
    assert_eq!(b.records().last().unwrap()["state"], "paused");
    assert_eq!(b.request("pause")["state"], "paused");

    assert_eq!(b.request("resume")["requested"], "run");
    a.wait("a new session", "event", "peer_session_replaced", 1);
    b.wait_status("connected again", |s| s["state"] == "idle");
    // Without a pause it changes nothing.
    b.request("resume");
    thread::sleep(Duration::from_millis(300));
    assert_eq!(b.count("state", "paused"), 1);

    assert_eq!(b.request("stop")["requested"], "stop");
    let records = b.status.clone();
    b.ended("stop b");
    assert!(read(&records).ends_with("{\"version\":1,\"state\":\"ended\"}\n"));
    a.pause("the marker still ends the client");
}
#[cfg(unix)]
#[test]
fn a_client_without_a_peer_can_be_paused_and_a_marker_ends_it() {
    let relay = Relay::start();
    let start = |name: &str, seed| Client::start(&relay, name, seed, 5, &relay.token);
    let (a, b) = (start("a", 1), start("b", 2));
    for client in [&a, &b] {
        client.wait_status("alone", |s| s["state"] == "waiting_for_peer");
        client.request("pause");
        client.wait_status("paused", |s| s["state"] == "paused");
    }
    a.request("resume");
    a.wait_status("alone again", |s| {
        s["state"] == "waiting_for_peer" || s["state"] == "backoff"
    });
    a.request("pause");
    a.wait_status("paused again", |s| s["state"] == "paused");
    a.request("stop");
    let records = a.status.clone();
    a.ended("stop while paused");
    let ending = concat!(
        "{\"version\":1,\"state\":\"paused\"}\n",
        "{\"version\":1,\"state\":\"ended\"}\n"
    );
    assert!(read(&records).ends_with(ending), "{}", read(&records));
    // A marker leaves `paused` as the last record.
    let records = b.status.clone();
    b.pause("marker while paused");
    assert!(read(&records).ends_with("{\"version\":1,\"state\":\"paused\"}\n"));
}

/// An Idle pair never says `ready`, but its reasons end when the connection is.
#[cfg(unix)]
#[test]
fn a_ready_connection_ends_the_reasons_of_an_idle_pair() {
    let relay = Relay::start();
    let start = |name: &str, seed| Client::start(&relay, name, seed, 3 - seed, &relay.token);
    let a = start("a", 1);
    a.wait_status("alone", |s| s["state"] == "waiting_for_peer");
    a.control.notice(None, Notice::OwnClockFarAhead);
    assert_eq!(a.asked()["reasons"][0], "own_clock_far_ahead");
    let b = start("b", 2);
    a.wait_status("ready while idle", |s| {
        s["state"] == "idle" && s["reasons"].is_null()
    });
    b.pause("stop b");
    a.pause("stop a");
}

/// A connection attempt runs on its own thread and holds the membership store. The next session
/// needs it, however soon it is wanted.
#[cfg(unix)]
#[test]
fn a_group_client_resumes_at_once() {
    let _serial = members::serial();
    let relay = Relay::start();
    let third: &dyn Fn(&Revision) -> Revision = &|head| members::join(head, 1, 3, true);
    let history = history(&[third]);
    let profiles = [1, 2].map(|seed| Profile::new(seed, &history));
    let a = Client::member(&relay, "a", 1, &profiles[0]);
    let b = Client::member(&relay, "b", 2, &profiles[1]);
    // Device 3 never comes, so an attempt to meet it is running at the first pause. Later ones may
    // be turned away, because the relay still counts the one which was cancelled.
    b.wait_status("an attempt is running", |status| {
        let mut links = status["links"].as_array().into_iter().flatten();
        links.any(|link| link["link_state"] == "waiting_for_peer")
    });
    let connected = |status: &serde_json::Value| status["state"] == "idle";
    for round in 1..=3 {
        b.wait_status("one of two", connected);
        b.request("pause");
        b.request("resume");
        a.wait("a new session", "event", "peer_session_replaced", round);
        assert_eq!(b.count("state", "paused"), round);
    }
    b.wait_status("one of two again", connected);
    b.request("stop");
    b.ended("stop b");
    a.pause("stop a");
}
