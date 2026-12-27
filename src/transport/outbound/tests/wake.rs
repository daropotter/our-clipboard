//! EXPERIMENT, not to be merged: what ends a wait for a socket, and how surely.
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
    /// Reads until the end of the stream, waits this long and closes.
    ClosesAfterEof(u64),
    /// Closes by itself at the moment of the event.
    Closes,
    /// Closes with bytes which it has not read.
    Resets,
}
#[derive(Clone, Copy, PartialEq)]
enum Start {
    /// The wait has begun this many ms before the event.
    Before(u64),
    /// The wait begins this many ms after the event.
    After(u64),
}
fn plain(name: &str, own: Option<Shutdown>, peer: Peer, start: Start, budget: Duration) -> String {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let mut tally = Tally::default();
    let until = Instant::now() + budget;
    while tally.rounds < 600 && Instant::now() < until {
        let mut client = TcpStream::connect(address).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.set_nodelay(true).unwrap();
        client.set_nonblocking(true).unwrap();
        // As in the product: one handle reads, one waits and one shuts down.
        let (waits, ends) = (client.try_clone().unwrap(), client.try_clone().unwrap());
        if peer == Peer::Resets {
            client.write_all(b"unread").unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        let (event, happened) = mpsc::sync_channel::<Instant>(1);
        let ready = Arc::new(Barrier::new(2));
        let waiting = {
            let ready = ready.clone();
            thread::spawn(move || {
                let before = outcome(client.read(&mut [0]));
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
                let after = outcome(client.read(&mut [0]));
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
            Peer::ClosesAfterEof(ms) => {
                let _ = server.read(&mut [0]);
                if ms > 0 {
                    thread::sleep(Duration::from_millis(ms));
                }
                drop(server);
            }
            Peer::Closes | Peer::Resets => drop(server),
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
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && waited.len() < 8 => {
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
/// Both halves of the real thing in each round: one end is shut down, both ends have a reader.
fn through_the_relay(name: &str, lead: u64, budget: Duration) -> String {
    let h = Harness::new();
    let (mut own, mut other) = (Tally::default(), Tally::default());
    let until = Instant::now() + budget;
    while own.rounds < 600 && Instant::now() < until {
        let (a, b) = h.pair(false);
        let ((ar, _aw, ag), (br, _bw, bg)) = (a.unwrap(), b.unwrap());
        let (aw, a_waits) = mpsc::sync_channel(1);
        let (bw, b_waits) = mpsc::sync_channel(1);
        let a = thread::spawn(move || read_and_tell(ar, aw));
        let b = thread::spawn(move || read_and_tell(br, bw));
        let _ = (a_waits.recv(), b_waits.recv());
        thread::sleep(Duration::from_millis(lead));
        let at = Instant::now();
        let (kept, a, b) = if own.rounds % 2 == 0 {
            drop(ag);
            (bg, a, b)
        } else {
            drop(bg);
            (ag, b, a)
        };
        for (tally, reader) in [(&mut own, a), (&mut other, b)] {
            let (ended, missed, seen) = reader.join().unwrap();
            tally.add(missed, ended.saturating_duration_since(at), seen);
        }
        drop(kept);
    }
    own.report(&format!("{name}, own end")) + &other.report(&format!("{name}, end of the peer"))
}
/// The product as it is, with its `READ_REST`: until `read` has returned at the end shut down.
fn product(budget: Duration) -> String {
    let h = Harness::new();
    let mut tally = Tally::default();
    let until = Instant::now() + budget;
    while tally.rounds < 300 && Instant::now() < until {
        let (a, b) = h.pair(false);
        let ((mut ar, _aw, ag), _b) = (a.unwrap(), b.unwrap());
        let reader = thread::spawn(move || {
            let read = outcome(ar.read(&mut [0]));
            (Instant::now(), read)
        });
        thread::sleep(Duration::from_millis(20));
        let at = Instant::now();
        drop(ag);
        let (ended, read) = reader.join().unwrap();
        let took = ended.saturating_duration_since(at);
        tally.add(false, took, read);
    }
    tally.report("product, own end, until read returns")
}
fn everything(load: &str) -> String {
    use Peer::*;
    use Start::*;
    let both = Some(Shutdown::Both);
    let write = Some(Shutdown::Write);
    let read = Some(Shutdown::Read);
    let (short, long) = (Duration::from_secs(5), Duration::from_secs(10));
    let mut all = String::new();
    for (name, own, peer, start, budget) in [
        ("own Both, peer holds", both, Holds, Before(20), short),
        (
            "own Both, peer closes on EOF",
            both,
            ClosesAfterEof(0),
            Before(20),
            long,
        ),
        (
            "own Both, peer closes on EOF, no lead",
            both,
            ClosesAfterEof(0),
            Before(0),
            long,
        ),
        (
            "own Both, peer closes 2 ms after EOF",
            both,
            ClosesAfterEof(2),
            Before(20),
            long,
        ),
        (
            "own Both, peer closes 30 ms after EOF",
            both,
            ClosesAfterEof(30),
            Before(20),
            short,
        ),
        ("own Read, peer holds", read, Holds, Before(20), short),
        ("own Write, peer holds", write, Holds, Before(20), short),
        (
            "own Write, peer closes on EOF",
            write,
            ClosesAfterEof(0),
            Before(20),
            long,
        ),
        (
            "own Both, peer holds, wait begins after",
            both,
            Holds,
            After(5),
            short,
        ),
        (
            "own Both, peer closes on EOF, wait begins after",
            both,
            ClosesAfterEof(0),
            After(5),
            short,
        ),
        (
            "own Both, peer closes on EOF, wait begins at once",
            both,
            ClosesAfterEof(0),
            After(0),
            long,
        ),
        ("peer closes", None, Closes, Before(20), long),
        ("peer closes, no lead", None, Closes, Before(0), long),
        (
            "peer closes, wait begins after",
            None,
            Closes,
            After(5),
            short,
        ),
        ("peer resets", None, Resets, Before(20), short),
    ] {
        all += &plain(&format!("[{load}] tcp: {name}"), own, peer, start, budget);
    }
    let relay = Duration::from_secs(30);
    all += &through_the_relay(&format!("[{load}] relay"), 20, relay);
    all += &through_the_relay(&format!("[{load}] relay, no lead"), 0, relay / 2);
    all += &product(relay / 2);
    all
}
/// Next to all the other tests. Fails, as only then its output is shown.
#[test]
fn what_ends_a_wait_next_to_other_tests() {
    panic!("the experiment is over:\n{}", everything("suite"));
}
/// The CI job of the native Windows session runs what has this path, alone and with its output.
mod windows_session {
    mod native {
        use super::super::*;
        #[test]
        #[ignore = "experiment for a CI runner"]
        fn what_ends_a_wait_alone_and_under_load() {
            everything("alone");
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
            everything("busy");
            stop.store(true, Ordering::Relaxed);
            for thread in busy {
                thread.join().unwrap();
            }
        }
    }
}
