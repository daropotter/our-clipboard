//! EXPERIMENT, not to be merged: what ends a wait for a socket, and how surely.
#![allow(dead_code)]
use super::*;
use std::{collections::BTreeMap, sync::Barrier};

/// How long a wait may take here before it counts as missed.
const LIMIT: Duration = Duration::from_millis(700);

#[derive(Clone, Copy)]
struct Polled {
    count: i32,
    revents: i32,
    error: Option<i32>,
}
impl std::fmt::Display for Polled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ret={} revents={:#x}", self.count, self.revents)?;
        self.error.map_or(Ok(()), |e| write!(f, " error={e}"))
    }
}
#[cfg(windows)]
fn poll(socket: &TcpStream, limit: Duration) -> Polled {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{POLLRDNORM, WSAPOLLFD, WSAPoll};
    let mut entry = WSAPOLLFD {
        fd: socket.as_raw_socket() as _,
        events: POLLRDNORM,
        revents: 0,
    };
    // SAFETY: one initialized entry, which outlives the call, for a socket which `socket` owns.
    let count = unsafe { WSAPoll(&mut entry, 1, limit.as_millis() as i32) };
    Polled {
        count,
        revents: i32::from(entry.revents),
        error: (count < 0)
            .then(|| io::Error::last_os_error().raw_os_error())
            .flatten(),
    }
}
#[cfg(unix)]
fn poll(socket: &TcpStream, limit: Duration) -> Polled {
    use rustix::event::{PollFd, PollFlags, Timespec};
    let mut entries = [PollFd::new(socket, PollFlags::IN)];
    let limit = Timespec::try_from(limit).unwrap();
    let result = rustix::event::poll(&mut entries, Some(&limit));
    Polled {
        count: result.map_or(-1, |n| n as i32),
        revents: i32::from(entries[0].revents().bits()),
        error: result.err().map(|e| e.raw_os_error()),
    }
}
fn outcome(result: io::Result<usize>) -> String {
    match result {
        Ok(n) => format!("Ok({n})"),
        Err(e) => format!("{:?}/{:?}", e.kind(), e.raw_os_error()),
    }
}
#[derive(Default)]
struct Tally {
    rounds: usize,
    missed: usize,
    took: Vec<Duration>,
    seen: BTreeMap<String, usize>,
}
impl Tally {
    fn add(&mut self, missed: bool, took: Duration, seen: String) {
        self.rounds += 1;
        self.missed += usize::from(missed);
        if !missed {
            self.took.push(took);
        }
        *self.seen.entry(seen).or_default() += 1;
    }
    fn merge(&mut self, other: Self) {
        self.rounds += other.rounds;
        self.missed += other.missed;
        self.took.extend(other.took);
        for (seen, n) in other.seen {
            *self.seen.entry(seen).or_default() += n;
        }
    }
    fn report(mut self, name: &str) -> String {
        use std::fmt::Write;
        self.took.sort();
        let at = |part: usize| {
            let n = self.took.len();
            self.took
                .get((n * part / 100).min(n.saturating_sub(1)))
                .map_or("-".into(), |d| format!("{:.2}", d.as_secs_f64() * 1e3))
        };
        let mut text = format!(
            "WAKE {name}: rounds={} missed={} woke_ms p0={} p50={} p99={} max={}\n",
            self.rounds,
            self.missed,
            at(0),
            at(50),
            at(99),
            at(100)
        );
        for (seen, n) in &self.seen {
            writeln!(text, "WAKE     {n:5} x {seen}").unwrap();
        }
        print!("{text}");
        text
    }
}
/// What the peer of the waiting socket does.
#[derive(Clone, Copy, PartialEq)]
enum Peer {
    /// Keeps its end open until the round is over.
    Holds,
    ClosesAfterEof(u64),
    SendsAfterEof(u64),
    SendsAndHolds,
    Resets,
}
#[derive(Clone, Copy, PartialEq)]
enum Start {
    /// The wait has begun this many ms before the event.
    Before(u64),
    /// The wait begins this many ms after the event.
    After(u64),
}
fn plain(
    name: &str,
    one_handle: bool,
    own: Option<Shutdown>,
    peer: Peer,
    start: Start,
    budget: Duration,
) -> String {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let mut tally = Tally::default();
    let until = Instant::now() + budget;
    while tally.rounds < 600 && Instant::now() < until {
        let client = Arc::new(TcpStream::connect(address).unwrap());
        let (mut server, _) = listener.accept().unwrap();
        client.set_nodelay(true).unwrap();
        client.set_nonblocking(true).unwrap();
        // As in the product: one handle reads, one waits and one shuts down.
        let handle = || match one_handle {
            true => client.clone(),
            false => Arc::new(client.try_clone().unwrap()),
        };
        let (waits, ends) = (handle(), handle());
        if peer == Peer::Resets {
            (&*client).write_all(b"unread").unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        let (event, happened) = mpsc::sync_channel::<Instant>(1);
        let ready = Arc::new(Barrier::new(2));
        let waiting = {
            let ready = ready.clone();
            thread::spawn(move || {
                let before = outcome((&*client).read(&mut [0]));
                ready.wait();
                let first = match start {
                    Start::Before(_) => None,
                    Start::After(ms) => {
                        let at = happened.recv().unwrap();
                        thread::sleep(Duration::from_millis(ms));
                        Some(at)
                    }
                };
                let began = Instant::now();
                let polled = poll(&waits, LIMIT);
                let ended = Instant::now();
                let missed = polled.count == 0;
                let again = missed.then(|| poll(&waits, Duration::ZERO));
                let after = outcome((&*client).read(&mut [0]));
                let at = first.unwrap_or_else(|| happened.recv().unwrap());
                let mut seen = format!("{polled} then read {after}");
                if let Some(again) = again {
                    seen += &format!(" (second poll {again})");
                }
                if !before.starts_with("WouldBlock") {
                    seen += &format!(" [first read {before}]");
                }
                let since = if first.is_some() { began } else { at };
                (missed, ended.saturating_duration_since(since), seen, waits)
            })
        };
        ready.wait();
        if let Start::Before(ms) = start {
            thread::sleep(Duration::from_millis(ms));
        }
        let _ = event.send(Instant::now());
        if let Some(how) = own {
            ends.shutdown(how).unwrap();
        }
        let mut held = None;
        match peer {
            Peer::Holds => held = Some(server),
            Peer::SendsAndHolds => {
                let _ = server.read(&mut [0]);
                let _ = server.write(b"x");
                held = Some(server);
            }
            Peer::SendsAfterEof(ms) => {
                let _ = server.read(&mut [0]);
                let _ = server.write(b"x");
                if ms > 0 {
                    thread::sleep(Duration::from_millis(ms));
                }
                drop(server);
            }
            Peer::ClosesAfterEof(ms) => {
                let _ = server.read(&mut [0]);
                if ms > 0 {
                    thread::sleep(Duration::from_millis(ms));
                }
                drop(server);
            }
            Peer::Resets => drop(server),
        }
        let (missed, took, mut seen, waits) = waiting.join().unwrap();
        if missed {
            // Does the end of the peer wake a wait which begins only now?
            drop(held);
            thread::sleep(Duration::from_millis(5));
            seen += &format!(" (peer closed, poll {})", poll(&waits, LIMIT));
        }
        tally.add(missed, took, seen);
    }
    tally.report(name)
}
/// As `RelayReader::read` does it, but with the result of the wait.
fn read_and_tell(reader: RelayReader, waits: mpsc::SyncSender<()>) -> (Instant, bool, String) {
    let shared = &reader.0;
    let mut waited = Vec::new();
    loop {
        let result = {
            let mut stream = shared.stream.lock().unwrap();
            match stream.read(&mut [0]) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => stream.flush().and(Err(e)),
                result => result,
            }
        };
        match result {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && waited.len() < 3 => {
                let _ = waits.try_send(());
                waited.push(poll(&shared.socket, LIMIT));
            }
            result => {
                let missed = waited.iter().any(|p| p.count == 0);
                let waited: Vec<_> = waited.iter().map(Polled::to_string).collect();
                let text = format!("waits [{}] then {}", waited.join(", "), outcome(result));
                return (Instant::now(), missed, text);
            }
        }
    }
}
/// A connection to `localhost` takes 2 s on Windows, so many rounds go on side by side.
fn side_by_side(run: impl Fn(&Harness) -> [Tally; 2] + Sync, budget: Duration) -> [Tally; 2] {
    let until = Instant::now() + budget;
    let mut all = [Tally::default(), Tally::default()];
    thread::scope(|scope| {
        let workers: Vec<_> = (0..12)
            .map(|_| {
                scope.spawn(|| {
                    let h = Harness::new();
                    let mut mine = [Tally::default(), Tally::default()];
                    while mine[0].rounds < 100 && Instant::now() < until {
                        for (mine, one) in mine.iter_mut().zip(run(&h)) {
                            mine.merge(one);
                        }
                    }
                    mine
                })
            })
            .collect();
        for worker in workers {
            for (all, one) in all.iter_mut().zip(worker.join().unwrap()) {
                all.merge(one);
            }
        }
    });
    all
}
/// Both halves of the real thing in each round: one end is shut down, both ends have a reader.
/// With `talk` the peer sends a message at the same moment.
fn through_the_relay(name: &str, lead: u64, talk: bool, budget: Duration) -> String {
    let [own, other] = side_by_side(
        |h| {
            let (a, b) = h.pair(false);
            let ((ar, _aw, ag), (br, mut bw, _bg)) = (a.unwrap(), b.unwrap());
            let (a_begins, a_waits) = mpsc::sync_channel(1);
            let (b_begins, b_waits) = mpsc::sync_channel(1);
            let a = thread::spawn(move || read_and_tell(ar, a_begins));
            let b = thread::spawn(move || read_and_tell(br, b_begins));
            let _ = (a_waits.recv(), b_waits.recv());
            thread::sleep(Duration::from_millis(lead));
            if talk {
                let _ = bw.write_all(b"x").and_then(|()| bw.flush());
            }
            let at = Instant::now();
            // What the drop does, but its result is not thrown away.
            let shut = ag.0.shutdown(Shutdown::Both);
            let shut = shut.map_or_else(|e| format!("{:?}", e.raw_os_error()), |()| "ok".into());
            [a, b].map(|reader| {
                let (ended, missed, seen) = reader.join().unwrap();
                let seen = format!("shutdown {shut}: {seen}");
                let mut tally = Tally::default();
                tally.add(missed, ended.saturating_duration_since(at), seen);
                tally
            })
        },
        budget,
    );
    own.report(&format!("{name}, own end")) + &other.report(&format!("{name}, end of the peer"))
}
/// `RelayReader::read` itself, as in the test which failed: until it has returned.
fn product(name: &str, own: bool, lead: u64, rest: Duration, budget: Duration) -> String {
    let [tally, _] = side_by_side(
        |h| {
            let (a, b) = h.pair(false);
            let ((ar, aw, ag), (_br, _bw, bg)) = (a.unwrap(), b.unwrap());
            drop(aw);
            let mut shared = Arc::into_inner(ar.0).unwrap();
            shared.rest = rest;
            let mut ar = RelayReader(Arc::new(shared));
            let reader = thread::spawn(move || {
                let read = outcome(ar.read(&mut [0]));
                (Instant::now(), read)
            });
            thread::sleep(Duration::from_millis(lead));
            let at = Instant::now();
            let kept = if own {
                drop(ag);
                bg
            } else {
                drop(bg);
                ag
            };
            let (ended, read) = reader.join().unwrap();
            drop(kept);
            let took = ended.saturating_duration_since(at);
            let slow = took > Duration::from_millis(500);
            let text = format!(
                "{read}{}",
                if slow { " after more than 500 ms" } else { "" }
            );
            let mut tally = Tally::default();
            tally.add(slow, took, text);
            [tally, Tally::default()]
        },
        budget,
    );
    tally.report(name)
}
#[derive(Clone, Copy, PartialEq)]
enum Made {
    ConnectTimeout,
    Connect,
    Accept,
}
/// The handle which is shut down.
#[derive(Clone, Copy, PartialEq)]
enum Handle {
    /// The first one.
    Original,
    /// One which was duplicated as soon as the connection stood, as in `open_wss_within`.
    Early,
    /// One which was duplicated after bytes went both ways.
    AfterIo,
    /// As `Early`, and then bytes went both ways through the duplicate itself.
    EarlyThenIo,
}
/// Does a shutdown work on each handle of a connection? Missed: the peer has not seen the end.
fn handles(name: &str, made: Made, handle: Handle, settle: u64, budget: Duration) -> String {
    let until = Instant::now() + budget;
    let mut all = Tally::default();
    let code =
        |r: io::Result<()>| r.map_or_else(|e| format!("{:?}", e.raw_os_error()), |()| "ok".into());
    thread::scope(|scope| {
        let workers: Vec<_> = (0..12)
            .map(|_| {
                scope.spawn(|| {
                    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
                    let address = listener.local_addr().unwrap();
                    let mut mine = Tally::default();
                    while mine.rounds < 80 && Instant::now() < until {
                        let limit = Duration::from_secs(5);
                        let client = match made {
                            Made::ConnectTimeout => TcpStream::connect_timeout(&address, limit),
                            _ => TcpStream::connect(address),
                        }
                        .unwrap();
                        let early = client.try_clone().unwrap();
                        let (server, _) = listener.accept().unwrap();
                        let (one, early, mut other) = if made == Made::Accept {
                            let early = server.try_clone().unwrap();
                            (server, early, client)
                        } else {
                            (client, early, server)
                        };
                        other.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
                        let mut echo = |mut through: &TcpStream| {
                            through.write_all(b"x").unwrap();
                            other.read_exact(&mut [0]).unwrap();
                            other.write_all(b"y").unwrap();
                            through.read_exact(&mut [0]).unwrap();
                        };
                        let used = match handle {
                            Handle::Original => None,
                            Handle::Early => Some(early),
                            Handle::AfterIo => {
                                echo(&one);
                                Some(one.try_clone().unwrap())
                            }
                            Handle::EarlyThenIo => {
                                echo(&early);
                                Some(early)
                            }
                        };
                        if settle > 0 {
                            thread::sleep(Duration::from_millis(settle));
                        }
                        let used = used.as_ref().unwrap_or(&one);
                        let at = Instant::now();
                        let result = used.shutdown(Shutdown::Both);
                        let failed = result.is_err();
                        let mut seen = format!("shutdown {}", code(result));
                        let read = other.read(&mut [0]);
                        let took = at.elapsed();
                        let missed = read.is_err();
                        seen += &format!(", peer reads {}", outcome(read));
                        if failed {
                            seen += &format!(
                                ", peer_addr {}, again {}, a duplicate of it {}, a new duplicate of the first {}, the first {}",
                                code(used.peer_addr().map(drop)),
                                code(used.shutdown(Shutdown::Both)),
                                code(used.try_clone().and_then(|s| s.shutdown(Shutdown::Both))),
                                code(one.try_clone().and_then(|s| s.shutdown(Shutdown::Both))),
                                code(one.shutdown(Shutdown::Both)),
                            );
                            seen += &format!(", then peer reads {}", outcome(other.read(&mut [0])));
                        }
                        mine.add(missed, took, seen);
                    }
                    mine
                })
            })
            .collect();
        for worker in workers {
            all.merge(worker.join().unwrap());
        }
    });
    all.report(name)
}
fn everything(load: &str, before: bool, part: u32) -> String {
    use Handle::*;
    use Made::*;
    let mut all = String::new();
    for (name, made, handle, settle) in [
        (
            "connect_timeout, early duplicate, 5 ms later",
            ConnectTimeout,
            Early,
            5,
        ),
        (
            "connect_timeout, early duplicate, at once",
            ConnectTimeout,
            Early,
            0,
        ),
        (
            "connect_timeout, early duplicate which was used",
            ConnectTimeout,
            EarlyThenIo,
            5,
        ),
        (
            "connect_timeout, duplicate after use",
            ConnectTimeout,
            AfterIo,
            5,
        ),
        (
            "connect_timeout, first handle, 5 ms later",
            ConnectTimeout,
            Original,
            5,
        ),
        (
            "connect_timeout, first handle, at once",
            ConnectTimeout,
            Original,
            0,
        ),
        ("connect, early duplicate, 5 ms later", Connect, Early, 5),
        ("accept, early duplicate, 5 ms later", Accept, Early, 5),
    ] {
        let budget = Duration::from_secs(4);
        all += &handles(
            &format!("[{load}] tcp: {name}"),
            made,
            handle,
            settle,
            budget,
        );
    }
    for (name, one_handle, start) in [
        ("handles of their own", false, Start::Before(20)),
        ("one handle", true, Start::Before(20)),
        ("one handle, wait begins after", true, Start::After(5)),
    ] {
        let name = format!("[{load}] tcp: own Both, peer holds, {name}");
        let limit = Duration::from_secs(3);
        all += &plain(
            &name,
            one_handle,
            Some(Shutdown::Both),
            Peer::Holds,
            start,
            limit,
        );
    }
    let some = Duration::from_secs(60) / part;
    if before {
        OWN_HANDLES.store(true, Ordering::Relaxed);
        all += &through_the_relay(&format!("[{load}] BEFORE relay"), 20, false, some);
        OWN_HANDLES.store(false, Ordering::Relaxed);
    }
    all += &through_the_relay(&format!("[{load}] AFTER relay"), 20, false, some);
    all += &through_the_relay(
        &format!("[{load}] AFTER relay, peer talks"),
        20,
        true,
        some / 2,
    );
    for (name, own) in [("own end", true), ("end of the peer", false)] {
        let name = format!("[{load}] AFTER read, rest 10 s: {name}");
        all += &product(&name, own, 200, Duration::from_secs(10), some / 2);
    }
    all
}
/// Next to all the other tests. Fails, as only then its output is shown.
#[test]
fn what_ends_a_wait_next_to_other_tests() {
    panic!("the experiment is over:\n{}", everything("suite", false, 2));
}
/// The CI job of the native Windows session runs what has this path, alone and with its output.
mod windows_session {
    mod native {
        use super::super::*;
        #[test]
        #[ignore = "experiment for a CI runner"]
        fn what_ends_a_wait_alone_and_under_load() {
            everything("alone", true, 1);
            let stop = Arc::new(AtomicBool::new(false));
            let count = thread::available_parallelism().map_or(4, |n| n.get()) * 2;
            let busy: Vec<_> = (0..count)
                .map(|_| {
                    let stop = stop.clone();
                    thread::spawn(move || {
                        while !stop.load(Ordering::Relaxed) {
                            std::hint::spin_loop();
                        }
                    })
                })
                .collect();
            everything("busy", true, 3);
            stop.store(true, Ordering::Relaxed);
            for thread in busy {
                thread.join().unwrap();
            }
        }
    }
}
