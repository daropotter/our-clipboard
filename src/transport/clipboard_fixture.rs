//! Controlled integration fixture, not a user-facing synchronization daemon or pairing protocol.
use super::*;
use crate::{clipboard::TextClipboard, session::ClipboardSession};
use std::{
    cell::Cell,
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc,
};
const RESPONSE: &str = "Synthetic reply from the second clipboard 🦀\nWith another line";
const TARGET_VERIFIED: &str = "synthetic target independently verified";
use super::peer_protocol as protocol;
use protocol::{Hello, Kind, Protocol, SigningPeer};

/// Fixed step names: the only thing a failed fixture may say about its progress.
macro_rules! stages {
    ($($stage:ident => $name:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Stage { $($stage,)* }
        impl Stage {
            const ALL: &[Stage] = &[$(Stage::$stage,)*];
            fn name(self) -> &'static str {
                match self { $(Stage::$stage => $name,)* }
            }
        }
    };
}
stages! {
    Setup => "setup",
    SpawnReceiver => "spawn-receiver",
    ReceiverOffer => "receiver-offer",
    ControllerOffer => "controller-offer",
    NativeClipboard => "native-clipboard",
    NativeSession => "native-session",
    StartupQuiet => "startup-quiet",
    Connect => "connect",
    TlsHandshake => "tls-handshake",
    AnswerClock => "answer-clock",
    Calibrate => "calibrate-clock",
    QuietPeriod => "quiet-period",
    LocalCopy => "local-copy",
    TamperedEvent => "tampered-event",
    ExpiredEvent => "expired-event",
    FailedWrite => "failed-write",
    RetriedWrite => "retried-write",
    NoEcho => "no-echo",
    TamperedReceipt => "tampered-receipt",
    Receipt => "receipt",
    DuplicateEvent => "duplicate-event",
    InspectTarget => "inspect-target",
    TargetVerified => "target-verified",
    ResponseEvent => "response-event",
    InspectSource => "inspect-source",
    ResponseReceipt => "response-receipt",
    CloseTransport => "close-transport",
    ReceiverExit => "receiver-exit",
    Inspect => "inspect",
    Seed => "seed",
}
const ERRORS: [(Error, &str); 5] = [
    (Error::Setup, "setup"),
    (Error::Io, "io"),
    (Error::Authentication, "authentication"),
    (Error::Frame, "frame"),
    (Error::Worker, "worker"),
];
struct Progress {
    started: Instant,
    stage: Cell<Stage>,
    receiver: Cell<Option<ReceiverEnd>>,
}
impl Progress {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            stage: Cell::new(Stage::Setup),
            receiver: Cell::new(None),
        }
    }
    fn enter(&self, stage: Stage) {
        self.stage.set(stage);
    }
    fn failure(&self, error: Error) -> Failure {
        Failure {
            stage: self.stage.get(),
            error,
            elapsed_ms: self.started.elapsed().as_millis() as u64,
        }
    }
}
const FAILED: &str =
    "Synthetic two-clipboard fixture failed; content and key material are omitted.";
/// Where one process stopped. No field can hold clipboard text, keys or addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Failure {
    stage: Stage,
    error: Error,
    elapsed_ms: u64,
}
impl Failure {
    fn describe(self) -> String {
        let error = ERRORS.iter().find(|(e, _)| *e == self.error);
        format!(
            "stage={} error={} elapsed_ms={}",
            self.stage.name(),
            error.map_or("unknown", |(_, name)| name),
            self.elapsed_ms
        )
    }
    /// Only an exact line of fixed names and one number is ever repeated.
    fn parse(line: &str) -> Option<Self> {
        let mut words = line.strip_prefix(FAILED)?.trim().split(' ');
        let stage = words.next()?.strip_prefix("stage=")?;
        let error = words.next()?.strip_prefix("error=")?;
        let elapsed_ms = words.next()?.strip_prefix("elapsed_ms=")?.parse().ok()?;
        if words.next().is_some() {
            return None;
        }
        Some(Self {
            stage: *Stage::ALL.iter().find(|s| s.name() == stage)?,
            error: ERRORS.iter().find(|(_, name)| *name == error)?.0,
            elapsed_ms,
        })
    }
}
/// How the receiver process ended when the controller failed.
#[derive(Clone, Copy)]
struct ReceiverEnd {
    status: Option<ExitStatus>,
    failure: Option<Failure>,
}
impl ReceiverEnd {
    fn describe(self) -> String {
        #[cfg(unix)]
        let signal = self
            .status
            .and_then(|s| std::os::unix::process::ExitStatusExt::signal(&s));
        #[cfg(not(unix))]
        let signal: Option<i32> = None;
        let status = match (self.status, signal) {
            (None, _) => "still-running".into(),
            (_, Some(signal)) => format!("signal-{signal}"),
            (Some(status), None) => status
                .code()
                .map_or("unknown".into(), |code| format!("exit-{code}")),
        };
        match self.failure {
            Some(failure) => format!("receiver={status} receiver-{}", failure.describe()),
            None => format!("receiver={status}"),
        }
    }
}
/// The receiver process and its bounded, separately drained diagnostics.
struct Receiver {
    child: ChildGuard,
    stderr: Option<thread::JoinHandle<Option<Failure>>>,
}
impl Receiver {
    fn new(mut child: Child) -> Result<Self> {
        let stderr = child.stderr.take();
        let child = ChildGuard(child);
        let stderr = stderr.ok_or(Error::Worker)?;
        let stderr = thread::Builder::new()
            .name("fixture-diagnostics".into())
            .spawn(move || {
                let mut last = None;
                let mut lines = std::io::BufReader::new(stderr);
                loop {
                    let mut line = Vec::new();
                    let limited = &mut std::io::Read::take(&mut lines, 4096);
                    match std::io::BufRead::read_until(limited, b'\n', &mut line) {
                        Ok(0) | Err(_) => return last,
                        Ok(_) => {
                            last = std::str::from_utf8(&line)
                                .ok()
                                .and_then(Failure::parse)
                                .or(last);
                        }
                    }
                }
            })
            .map_err(|_| Error::Worker)?;
        Ok(Self {
            child,
            stderr: Some(stderr),
        })
    }
    /// A receiver which failed first needs a moment to exit; a live one is killed.
    fn end(&mut self) -> ReceiverEnd {
        let until = Instant::now() + Duration::from_millis(500);
        let status = loop {
            match self.child.0.try_wait() {
                Ok(None) if Instant::now() < until => thread::sleep(Duration::from_millis(5)),
                Ok(status) => break status,
                Err(_) => break None,
            }
        };
        let _ = self.child.0.kill();
        let _ = self.child.0.wait();
        ReceiverEnd {
            status,
            failure: self.stderr.take().and_then(|t| t.join().ok()).flatten(),
        }
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn wait(child: &mut Child) -> Result<()> {
    let deadline = Instant::now() + DEADLINE;
    loop {
        if let Some(status) = child.try_wait().map_err(io_error)? {
            return if status.success() {
                Ok(())
            } else {
                Err(Error::Worker)
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Worker);
        }
        thread::sleep(Duration::from_millis(5));
    }
}
fn subprocess(mode: &str, display: &str) -> Result<Command> {
    let mut command = Command::new(std::env::current_exe().map_err(io_error)?);
    command
        .args(["--replace-clipboard", mode])
        .env("DISPLAY", display)
        .env("XDG_SESSION_TYPE", "x11")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET");
    Ok(command)
}
fn inspect(display: &str, response: bool) -> Result<()> {
    let mut child = ChildGuard(
        subprocess(
            if response {
                "inspect-response"
            } else {
                "inspect-request"
            },
            display,
        )?
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(io_error)?,
    );
    wait(&mut child.0)
}
fn send_certificate(out: &mut impl Write, certificate: &CertificateDer<'static>) -> Result<()> {
    out.write_all(&(certificate.len() as u32).to_be_bytes())
        .map_err(io_error)?;
    out.write_all(certificate.as_ref()).map_err(io_error)?;
    out.flush().map_err(io_error)
}
fn receive_certificate(input: &mut impl Read) -> Result<CertificateDer<'static>> {
    let mut length = [0; 4];
    input.read_exact(&mut length).map_err(io_error)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > 32_768 {
        return Err(Error::Frame);
    }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes).map_err(io_error)?;
    Ok(bytes.into())
}
// Public setup for one fresh fixture session.
fn hello(signing: &SigningPeer) -> Hello {
    Hello {
        peer: signing.public(),
        ttl: protocol::TTL,
        watermark: 0,
    }
}
/// The timed clock request may only start once the peer has announced that its
/// setup (durable state included) is done; otherwise setup counts as network RTT.
fn calibrate_ready_peer(
    protocol: &Protocol,
    stream: &mut (impl Read + Write),
) -> Result<crate::freshness::ClockEstimate> {
    if protocol::receive(stream, Kind::Ready)? != [1] {
        return Err(Error::Frame);
    }
    protocol.calibrate(stream)
}
fn answer_when_ready(protocol: &Protocol, stream: &mut (impl Read + Write)) -> Result<()> {
    protocol::send(stream, Kind::Ready, &[1])?;
    protocol.answer_clock(stream)
}
fn receiver(progress: &Progress) -> Result<()> {
    progress.enter(Stage::ControllerOffer);
    // Only public certificates travel through the trusted parent/child test pipes.
    let peer = receive_certificate(&mut std::io::stdin())?;
    let peer_signing = Hello::receive(&mut std::io::stdin())?.peer;
    progress.enter(Stage::Setup);
    let signing = SigningPeer::new()?;
    let identity = Identity::new()?;
    let config = server_config(&identity, &peer)?;
    progress.enter(Stage::NativeClipboard);
    let mut raw = TextClipboard::new().map_err(|_| Error::Worker)?;
    raw.set_text("Preexisting synthetic receiver clipboard")
        .map_err(|_| Error::Worker)?;
    progress.enter(Stage::NativeSession);
    let mut session = ClipboardSession::new().map_err(|_| Error::Worker)?;
    progress.enter(Stage::StartupQuiet);
    if session
        .next_local_text(Duration::from_millis(100))
        .map_err(|_| Error::Worker)?
        .is_some()
    {
        return Err(Error::Frame);
    }
    progress.enter(Stage::ReceiverOffer);
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).map_err(io_error)?;
    std::io::stdout()
        .write_all(
            &listener
                .local_addr()
                .map_err(io_error)?
                .port()
                .to_be_bytes(),
        )
        .map_err(io_error)?;
    send_certificate(&mut std::io::stdout(), &identity.cert)?;
    hello(&signing).send(&mut std::io::stdout())?;
    progress.enter(Stage::Connect);
    let mut socket = DeadlineStream::with_timeout(accept(&listener)?, Duration::from_secs(10))?;
    progress.enter(Stage::TlsHandshake);
    let mut connection = ServerConnection::new(config).map_err(|_| Error::Setup)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut socket).map_err(io_error)?;
    }
    let mut stream = StreamOwned::new(connection, socket);
    progress.enter(Stage::AnswerClock);
    let mut protocol = Protocol::new(signing, peer_signing)?;
    answer_when_ready(&protocol, &mut stream)?;
    progress.enter(Stage::Calibrate);
    let estimate = protocol.calibrate(&mut stream)?;
    progress.enter(Stage::QuietPeriod);
    protocol.wait_ready()?;
    protocol::send(&mut stream, Kind::Ready, &[1])?;
    progress.enter(Stage::TamperedEvent);
    let tampered = protocol::read_event(&mut stream)?;
    if !matches!(
        protocol.apply(&tampered, &estimate, &mut session, false),
        Err(Error::Authentication)
    ) {
        return Err(Error::Frame);
    }
    if raw.get_text().map_err(|_| Error::Worker)? != "Preexisting synthetic receiver clipboard" {
        return Err(Error::Frame);
    }
    protocol::send(&mut stream, Kind::Rejected, &tampered.envelope_hash())?;
    progress.enter(Stage::ExpiredEvent);
    let expired = protocol::read_event(&mut stream)?;
    if !matches!(
        protocol.apply(&expired, &estimate, &mut session, false)?,
        Some(crate::freshness::DeliveryDecision::Skipped(_))
    ) {
        return Err(Error::Frame);
    }
    if raw.get_text().map_err(|_| Error::Worker)? != "Preexisting synthetic receiver clipboard" {
        return Err(Error::Frame);
    }
    protocol::send(&mut stream, Kind::Rejected, &expired.envelope_hash())?;
    progress.enter(Stage::FailedWrite);
    let event = protocol::read_event(&mut stream)?;
    // Inject one failure before invoking the native write; no application receipt may follow.
    if protocol
        .apply(&event, &estimate, &mut session, true)?
        .is_some()
    {
        return Err(Error::Frame);
    }
    protocol::send(&mut stream, Kind::Retry, &event.envelope_hash())?;
    progress.enter(Stage::RetriedWrite);
    let retry = protocol::read_event(&mut stream)?;
    if retry.envelope_hash() != event.envelope_hash() {
        return Err(Error::Frame);
    }
    let decision = protocol
        .apply(&retry, &estimate, &mut session, false)?
        .ok_or(Error::Frame)?;
    if !matches!(decision, crate::freshness::DeliveryDecision::Applied { .. }) {
        return Err(Error::Frame);
    }
    if raw.get_text().map_err(|_| Error::Worker)? != SAMPLE {
        return Err(Error::Frame);
    }
    progress.enter(Stage::NoEcho);
    if session
        .next_local_text(Duration::from_millis(100))
        .map_err(|_| Error::Worker)?
        .is_some()
    {
        return Err(Error::Frame);
    }
    progress.enter(Stage::Receipt);
    protocol.send_receipt(&mut stream, decision, &event, true)?;
    protocol.send_receipt(&mut stream, decision, &event, false)?;
    progress.enter(Stage::DuplicateEvent);
    let duplicate = protocol::read_event(&mut stream)?;
    let decision = protocol
        .apply(&duplicate, &estimate, &mut session, false)?
        .ok_or(Error::Frame)?;
    if !matches!(
        decision,
        crate::freshness::DeliveryDecision::AlreadyApplied { .. }
    ) {
        return Err(Error::Frame);
    }
    protocol.send_receipt(&mut stream, decision, &event, false)?;
    progress.enter(Stage::TargetVerified);
    if receive_text(&mut stream)? != TARGET_VERIFIED {
        return Err(Error::Frame);
    }
    progress.enter(Stage::ResponseEvent);
    raw.set_text(RESPONSE).map_err(|_| Error::Worker)?;
    let response = session
        .next_local_text(Duration::from_secs(1))
        .map_err(|_| Error::Worker)?
        .ok_or(Error::Frame)?;
    if response != RESPONSE {
        return Err(Error::Frame);
    }
    let response = protocol.sign(&response)?;
    protocol::send_event(&mut stream, &response)?;
    progress.enter(Stage::ResponseReceipt);
    let mut tracker = protocol.tracker(&response)?;
    if protocol.expect_applied(&mut stream, &mut tracker)? != crate::receipts::ReceiptDecision::New
        || !tracker.progress().complete()
    {
        return Err(Error::Frame);
    }
    progress.enter(Stage::NoEcho);
    if session
        .next_local_text(Duration::from_millis(100))
        .map_err(|_| Error::Worker)?
        .is_some()
    {
        return Err(Error::Frame);
    }
    progress.enter(Stage::CloseTransport);
    stream.conn.send_close_notify();
    stream.flush().map_err(io_error)?;
    let mut trailing = [0; 1];
    if stream.read(&mut trailing).map_err(io_error)? != 0 {
        return Err(Error::Frame);
    }
    let _ = stream.sock.shutdown(Shutdown::Write);
    Ok(())
}
fn controller(progress: &Progress) -> Result<()> {
    let source = std::env::var("DISPLAY").map_err(|_| Error::Setup)?;
    let destination =
        std::env::var("OUR_CLIPBOARD_TEST_TARGET_DISPLAY").map_err(|_| Error::Setup)?;
    if source.is_empty() || destination.is_empty() || source == destination {
        return Err(Error::Setup);
    }
    let identity = Identity::new()?;
    let signing = SigningPeer::new()?;
    progress.enter(Stage::SpawnReceiver);
    let child = subprocess("receiver", &destination)?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(io_error)?;
    let mut receiver = Receiver::new(child)?;
    let result = exchange(
        progress,
        &mut receiver.child,
        (&source, &destination),
        identity,
        signing,
    );
    if result.is_err() {
        progress.receiver.set(Some(receiver.end()));
    }
    result
}
fn exchange(
    progress: &Progress,
    child: &mut ChildGuard,
    (source, destination): (&str, &str),
    identity: Identity,
    signing: SigningPeer,
) -> Result<()> {
    progress.enter(Stage::ControllerOffer);
    let mut input = child.0.stdin.take().ok_or(Error::Worker)?;
    send_certificate(&mut input, &identity.cert)?;
    hello(&signing).send(&mut input)?;
    progress.enter(Stage::ReceiverOffer);
    let mut output = child.0.stdout.take().ok_or(Error::Worker)?;
    let (send, receive) = mpsc::channel();
    let reader = thread::Builder::new()
        .name("fixture-public-config".into())
        .spawn(move || {
            let mut read = || -> Result<_> {
                let mut port = [0; 2];
                output.read_exact(&mut port).map_err(io_error)?;
                let certificate = receive_certificate(&mut output)?;
                Ok((
                    u16::from_be_bytes(port),
                    certificate,
                    Hello::receive(&mut output)?.peer,
                ))
            };
            let _ = send.send(read());
        })
        .map_err(|_| Error::Worker)?;
    let config = receive.recv_timeout(DEADLINE);
    if config.is_err() {
        // End the pipe so the reader cannot outlive the deadline. Keep the status.
        let _ = child.0.kill();
    }
    reader.join().map_err(|_| Error::Worker)?;
    let (port, certificate, peer_signing) = config.map_err(|_| Error::Worker)??;
    progress.enter(Stage::Connect);
    let config = client_config(&identity, &certificate)?;
    let address = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut socket = DeadlineStream::with_timeout(
        TcpStream::connect_timeout(&address, DEADLINE).map_err(io_error)?,
        Duration::from_secs(10),
    )?;
    progress.enter(Stage::TlsHandshake);
    let mut connection =
        ClientConnection::new(config, "localhost".try_into().map_err(|_| Error::Setup)?)
            .map_err(|_| Error::Setup)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut socket).map_err(io_error)?;
    }
    let mut stream = StreamOwned::new(connection, socket);
    progress.enter(Stage::Calibrate);
    let mut protocol = Protocol::new(signing, peer_signing)?;
    let estimate = calibrate_ready_peer(&protocol, &mut stream)?;
    progress.enter(Stage::AnswerClock);
    protocol.answer_clock(&mut stream)?;
    progress.enter(Stage::QuietPeriod);
    if protocol::receive(&mut stream, Kind::Ready)? != [1] {
        return Err(Error::Frame);
    }
    protocol.wait_ready()?;
    progress.enter(Stage::NativeClipboard);
    let mut raw = TextClipboard::new().map_err(|_| Error::Worker)?;
    raw.set_text("Preexisting synthetic source clipboard")
        .map_err(|_| Error::Worker)?;
    progress.enter(Stage::NativeSession);
    let mut session = ClipboardSession::new().map_err(|_| Error::Worker)?;
    progress.enter(Stage::StartupQuiet);
    if session
        .next_local_text(Duration::from_millis(100))
        .map_err(|_| Error::Worker)?
        .is_some()
    {
        return Err(Error::Frame);
    }
    progress.enter(Stage::LocalCopy);
    raw.set_text(SAMPLE).map_err(|_| Error::Worker)?;
    let text = session
        .next_local_text(Duration::from_secs(1))
        .map_err(|_| Error::Worker)?
        .ok_or(Error::Frame)?;
    if text != SAMPLE {
        return Err(Error::Frame);
    }
    progress.enter(Stage::TamperedEvent);
    let event = protocol.sign(&text)?;
    let mut tampered = event.to_wire();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let tampered =
        crate::events::SignedTextEvent::from_wire(&tampered).map_err(|_| Error::Frame)?;
    protocol::send_event(&mut stream, &tampered)?;
    protocol::expect_control_hash(&mut stream, Kind::Rejected, &tampered)?;
    progress.enter(Stage::ExpiredEvent);
    let expired = protocol.sign_expired(&text)?;
    protocol::send_event(&mut stream, &expired)?;
    protocol::expect_control_hash(&mut stream, Kind::Rejected, &expired)?;

    progress.enter(Stage::FailedWrite);
    protocol::send_event(&mut stream, &event)?;
    protocol::expect_control_hash(&mut stream, Kind::Retry, &event)?;
    progress.enter(Stage::RetriedWrite);
    protocol::send_event(&mut stream, &event)?;
    progress.enter(Stage::TamperedReceipt);
    let mut tracker = protocol.tracker(&event)?;
    let before = tracker.progress();
    if protocol.expect_applied(&mut stream, &mut tracker).is_ok() || tracker.progress() != before {
        return Err(Error::Frame);
    }
    progress.enter(Stage::Receipt);
    if protocol.expect_applied(&mut stream, &mut tracker)? != crate::receipts::ReceiptDecision::New
        || !tracker.progress().complete()
    {
        return Err(Error::Frame);
    }
    progress.enter(Stage::DuplicateEvent);
    protocol::send_event(&mut stream, &event)?;
    if protocol.expect_applied(&mut stream, &mut tracker)?
        != crate::receipts::ReceiptDecision::Duplicate
        || tracker.progress().applied != 1
    {
        return Err(Error::Frame);
    }
    progress.enter(Stage::InspectTarget);
    inspect(destination, false)?;
    progress.enter(Stage::TargetVerified);
    send_text(&mut stream, TARGET_VERIFIED)?;
    progress.enter(Stage::ResponseEvent);
    let response = protocol::read_event(&mut stream)?;
    let decision = protocol
        .apply(&response, &estimate, &mut session, false)?
        .ok_or(Error::Frame)?;
    if !matches!(decision, crate::freshness::DeliveryDecision::Applied { .. }) {
        return Err(Error::Frame);
    }
    progress.enter(Stage::InspectSource);
    inspect(source, true)?;
    progress.enter(Stage::NoEcho);
    if session
        .next_local_text(Duration::from_millis(100))
        .map_err(|_| Error::Worker)?
        .is_some()
    {
        return Err(Error::Frame);
    }
    progress.enter(Stage::ResponseReceipt);
    protocol.send_receipt(&mut stream, decision, &response, false)?;
    progress.enter(Stage::CloseTransport);
    stream.conn.send_close_notify();
    stream.flush().map_err(io_error)?;
    let mut trailing = [0; 1];
    if stream.read(&mut trailing).map_err(io_error)? != 0 {
        return Err(Error::Frame);
    }
    let _ = stream.sock.shutdown(Shutdown::Write);
    progress.enter(Stage::ReceiverExit);
    wait(&mut child.0)
}

/// Fixed synthetic integration roles, invoked only by the explicitly destructive example.
pub fn run(mode: &str) -> std::result::Result<String, String> {
    if !cfg!(target_os = "linux")
        || (matches!(mode, "controller" | "receiver")
            && (std::env::var_os("WAYLAND_DISPLAY").is_some()
                || std::env::var("XDG_SESSION_TYPE").is_ok_and(|s| s == "wayland")))
    {
        return Err(
            "This fixture requires disposable Linux X11 sessions, without Wayland fallback.".into(),
        );
    }
    let progress = Progress::new();
    let action = || -> Result<()> {
        match mode {
            "controller" => controller(&progress),
            "receiver" => receiver(&progress),
            "inspect-request" | "inspect-response" => {
                progress.enter(Stage::Inspect);
                let observed = TextClipboard::new()
                    .map_err(|_| Error::Worker)?
                    .get_text()
                    .map_err(|_| Error::Worker)?;
                if observed
                    == if mode == "inspect-response" {
                        RESPONSE
                    } else {
                        SAMPLE
                    }
                {
                    Ok(())
                } else {
                    Err(Error::Frame)
                }
            }
            "seed-request" | "seed-response" => {
                progress.enter(Stage::Seed);
                let mut clipboard = TextClipboard::new().map_err(|_| Error::Worker)?;
                clipboard
                    .set_text(if mode == "seed-request" {
                        SAMPLE
                    } else {
                        RESPONSE
                    })
                    .map_err(|_| Error::Worker)?;
                // Keep synthetic ownership through a 30-second quiet period and
                // the long-outage reconnect regression; the fixture kills helpers.
                thread::sleep(Duration::from_secs(90));
                Ok(())
            }
            "check-data-control" => {
                progress.enter(Stage::NativeSession);
                ClipboardSession::new_data_control()
                    .map(|_| ())
                    .map_err(|_| Error::Worker)
            }
            "check-display" => {
                progress.enter(Stage::NativeClipboard);
                TextClipboard::new().map(|_| ()).map_err(|_| Error::Worker)
            }
            _ => Err(Error::Setup),
        }
    };
    action().map_err(|error| {
        let own = progress.failure(error).describe();
        match progress.receiver.get() {
            Some(receiver) => format!("{FAILED} {own} {}", receiver.describe()),
            None => format!("{FAILED} {own}"),
        }
    })?;
    Ok(if mode == "controller" {
        "Two isolated X11 clipboards exchanged synthetic text over mutual TLS. Signed admission, durable reservations, tamper/age rejection, failed-write retry, receiver-signed receipts, per-target progress, tampered ACK rejection, independent application checks and no-echo checks passed.".into()
    } else {
        String::new()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_failure_line_survives_the_strict_parser() {
        for stage in Stage::ALL {
            for (error, _) in ERRORS {
                let failure = Failure {
                    stage: *stage,
                    error,
                    elapsed_ms: 7,
                };
                let line = format!("{FAILED} {}\n", failure.describe());
                assert_eq!(Failure::parse(&line), Some(failure));
            }
        }
    }

    #[test]
    fn unexpected_receiver_output_is_never_repeated() {
        let valid = "stage=receipt error=frame elapsed_ms=7";
        for line in [
            String::new(),
            valid.into(),
            FAILED.into(),
            format!("{FAILED} {valid} secret"),
            format!("{FAILED} stage=secret error=frame elapsed_ms=7"),
            format!("{FAILED} stage=receipt error=secret elapsed_ms=7"),
            format!("{FAILED} stage=receipt error=frame elapsed_ms=secret"),
        ] {
            assert_eq!(Failure::parse(&line), None);
        }
    }

    /// Scripted peer input and everything written so far; no clock is involved.
    struct Scripted {
        input: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
    }
    impl Scripted {
        fn new(input: Vec<u8>) -> Self {
            Self {
                input: std::io::Cursor::new(input),
                written: Vec::new(),
            }
        }
    }
    impl Read for Scripted {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(bytes)
        }
    }
    impl Write for Scripted {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn protocol() -> Protocol {
        let peer = SigningPeer::new().unwrap().public();
        Protocol::new(SigningPeer::new().unwrap(), peer).unwrap()
    }
    fn ready() -> Vec<u8> {
        let mut bytes = Vec::new();
        protocol::send(&mut bytes, Kind::Ready, &[1]).unwrap();
        bytes
    }

    #[test]
    fn clock_request_is_not_timed_before_the_peer_is_ready() {
        let protocol = protocol();
        let mut silent = Scripted::new(Vec::new());
        assert!(calibrate_ready_peer(&protocol, &mut silent).is_err());
        assert!(silent.written.is_empty(), "request sent to an unready peer");
        let mut announced = Scripted::new(ready());
        assert!(calibrate_ready_peer(&protocol, &mut announced).is_err());
        assert!(protocol::receive(&mut announced.written.as_slice(), Kind::Request).is_ok());
    }

    #[test]
    fn a_peer_announces_readiness_before_waiting_for_the_request() {
        let mut stream = Scripted::new(Vec::new());
        assert!(answer_when_ready(&protocol(), &mut stream).is_err());
        assert_eq!(stream.written, ready());
    }

    #[test]
    fn elapsed_stage_is_the_last_one_entered() {
        let progress = Progress::new();
        progress.enter(Stage::Connect);
        progress.enter(Stage::Calibrate);
        assert_eq!(progress.failure(Error::Frame).stage, Stage::Calibrate);
    }
}
