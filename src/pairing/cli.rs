//! `pair start` and `pair join`: the pairing dialogue in a terminal.
//!
//! The code is written to standard output only, and both commands refuse to run unless standard
//! input and output are a terminal. So a redirected or captured output never contains a code.
//! Everything else except the connection number and the final result goes to standard error.
use super::{
    hello::Plan,
    limits::{Clock, LimitError, Limiter, Policy, SystemClock},
    pake::PairingCode,
    session::{Ended, Event, Output, Paired, Role, Session},
};
use crate::{
    identity::{self, DeviceId},
    transport::outbound::{
        self, AccessToken,
        enroll::{self, ConnectionNumber, EnrollError, EnrollmentChannel, EnrollmentRelay},
    },
};
use std::{
    collections::HashSet,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
#[cfg(test)]
mod tests;

const HELP: &str = "EXPERIMENTAL: check that two computers belong together, with a six-digit code.

Usage: our-clipboard pair start --relay URL [--relay-ca FILE] [--profile PROFILE]
       our-clipboard pair join NUMBER --relay URL [--relay-ca FILE] [--profile PROFILE]

Run 'pair start' on either computer. It shows a connection number, which is public, for
'pair join' on the other one. Both ask you to accept the other device; then 'start' shows
a code to type at 'join'. The code is valid for 120 seconds and three tries.

Requires a terminal, an existing system-store identity and OUR_CLIPBOARD_RELAY_TOKEN.
Type 'cancel' to stop. Success only prints the fingerprint of the confirmed device: it saves no
approval, changes no group and starts no synchronization.";
const POLL: Duration = Duration::from_millis(50);
/// Longest line looked at; every valid answer is far shorter.
const MAX_LINE: usize = 64;

struct Options {
    /// Typed by the user of `pair join`.
    number: Option<ConnectionNumber>,
    relay: String,
    relay_ca: Option<String>,
    profile: String,
}
fn options(args: &[String]) -> Result<Options, &'static str> {
    let (number, rest) = match args {
        [action, rest @ ..] if action == "start" => (None, rest),
        [action, number, rest @ ..] if action == "join" && !number.starts_with('-') => {
            let number = ConnectionNumber::parse(number).map_err(|e| e.message())?;
            (Some(number), rest)
        }
        _ => return Err("Use pair start or pair join NUMBER; see pair --help."),
    };
    let (mut relay, mut relay_ca, mut profile) = (None, None, "default".to_owned());
    let mut seen = HashSet::new();
    for pair in rest.chunks(2) {
        let [name, value] = pair else {
            return Err("Missing or repeated pair option.");
        };
        if !seen.insert(name.as_str()) {
            return Err("Missing or repeated pair option.");
        }
        match name.as_str() {
            "--relay" => relay = Some(value.clone()),
            "--relay-ca" => relay_ca = Some(value.clone()),
            "--profile" => profile = value.clone(),
            _ => return Err("Unknown pair option."),
        }
    }
    Ok(Options {
        number,
        relay: relay.ok_or("pair requires --relay.")?,
        relay_ca,
        profile,
    })
}

/// A typed line, wiped on drop; `None` once the input has ended.
type Line = Option<Zeroizing<Vec<u8>>>;

/// Reads lines until the input ends or nobody wants them.
fn read_lines(input: &mut impl BufRead, mut take: impl FnMut(Line) -> bool) {
    loop {
        // Allocated once, so that no copy of a typed code stays behind.
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE + 1));
        let read = input
            .by_ref()
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut line);
        match read {
            Ok(0) | Err(_) => {
                take(None);
                return;
            }
            Ok(_) => {}
        }
        // The rest of a line that is too long is read as further, equally useless lines.
        if !take(Some(line)) {
            return;
        }
    }
}
fn is_cancel(line: &Line) -> bool {
    line.as_ref()
        .is_none_or(|line| line.trim_ascii().eq_ignore_ascii_case(b"cancel"))
}

/// What the user is being asked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Question {
    None,
    Approval,
    Code,
}

/// The user in front of this device.
pub(crate) struct Terminal<S: Write, N: Write> {
    /// The only place for a code.
    screen: S,
    notes: N,
    lines: Receiver<Line>,
    question: Question,
}
impl<S: Write, N: Write> Terminal<S, N> {
    pub(crate) fn new(screen: S, notes: N, lines: Receiver<Line>) -> Self {
        Self {
            screen,
            notes,
            lines,
            question: Question::None,
        }
    }
    // The dialogue has its own time limits, so a terminal which is gone only ends its input.
    fn note(&mut self, text: &str) {
        let _ = writeln!(self.notes, "{text}");
        let _ = self.notes.flush();
    }
    fn show(&mut self, output: &Output) {
        match output {
            Output::AskApproval(_) => {
                self.question = Question::Approval;
                self.note("Continue with this device? Type yes or no (60 seconds):");
            }
            Output::ShowCode(code) => {
                let _ = writeln!(self.screen, "Pairing code: {}", code.digits());
                let _ = self.screen.flush();
                self.note(
                    "Type it on the other computer within 120 seconds. If someone else is there, \
                     tell them the code in person or by phone, never through this application.",
                );
            }
            Output::AskCode => {
                self.question = Question::Code;
                self.note("Type the six-digit code shown on the other computer:");
            }
            Output::WrongCode { tries_left } => {
                self.note(&format!("Wrong code. Tries left: {tries_left}."));
            }
            Output::Send(_) | Output::Resumed(_) | Output::Finished(_) => {}
        }
    }
    /// The next answer to the current question. Anything typed before its question is dropped.
    fn event(&mut self) -> Option<Event> {
        while let Ok(line) = self.lines.try_recv() {
            if is_cancel(&line) {
                return Some(Event::Cancel);
            }
            let line = line?;
            let answer = line.trim_ascii();
            match self.question {
                Question::None => {}
                Question::Approval => {
                    let event = if answer.eq_ignore_ascii_case(b"yes") {
                        Event::Approve
                    } else if answer.eq_ignore_ascii_case(b"no") {
                        Event::Refuse
                    } else {
                        self.note("Type yes or no:");
                        continue;
                    };
                    self.question = Question::None;
                    return Some(event);
                }
                // A typing mistake which is no code at all costs no try.
                Question::Code => match PairingCode::from_digits(answer) {
                    Ok(code) => {
                        self.question = Question::None;
                        return Some(Event::Code(code));
                    }
                    Err(error) => self.note(error.message()),
                },
            }
        }
        None
    }
    fn cancelled(&mut self) -> bool {
        matches!(self.event(), Some(Event::Cancel))
    }
}

/// Runs the dialogue on an open channel until it ends.
pub(crate) fn drive<C: Clock>(
    channel: &mut EnrollmentChannel,
    limiter: &mut Limiter<C>,
    role: Role,
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Result<Paired, Ended> {
    let mut session = Session::start(
        limiter,
        role,
        Plan::Confirm,
        (&*channel).into(),
        Instant::now(),
    );
    loop {
        while let Some(output) = session.next_output() {
            terminal.show(&output);
            match output {
                Output::Send(message) => {
                    if let Err(error) = channel.send(&message) {
                        session.handle(Instant::now(), Event::Lost(error));
                    }
                }
                Output::Finished(result) => return result,
                _ => {}
            }
        }
        let event = match terminal.event() {
            Some(event) => event,
            None => match channel.receive_within(POLL) {
                Ok(Some(message)) => Event::Message(message),
                Ok(None) => Event::Tick,
                Err(error) => Event::Lost(error),
            },
        };
        session.handle(Instant::now(), event);
    }
}

/// Waits for the other device; the user can cancel meanwhile.
fn meet(
    identity: &Arc<identity::DeviceIdentity>,
    number: ConnectionNumber,
    relay: EnrollmentRelay<'_>,
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Result<EnrollmentChannel, EnrollError> {
    let cancel = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| {
        let flag = cancel.clone();
        let worker = scope.spawn(move || enroll::connect(identity.clone(), number, relay, flag));
        while !worker.is_finished() {
            if terminal.cancelled() {
                cancel.store(true, Ordering::Relaxed);
            }
            thread::sleep(POLL);
        }
        worker.join().unwrap_or(Err(EnrollError::Transport))
    })
}

fn delay_note(delay: LimitError) -> Option<String> {
    let seconds = delay.retry_after_secs()?;
    Some(format!("{} Retry after {seconds} s.", delay.message()))
}

pub fn run(args: &[String]) -> Result<String, &'static str> {
    if matches!(args, [arg] if arg == "--help" || arg == "-h") {
        return Ok(HELP.into());
    }
    let options = options(args)?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("Pairing requires an interactive terminal; the code must not reach a file.");
    }
    let token = AccessToken::from_env().map_err(|e| e.message())?;
    let outer = outbound::relay_roots(options.relay_ca.as_deref().map(Path::new))
        .map_err(|e| e.message())?;
    let identity = Arc::new(identity::open_existing(&options.profile).map_err(|e| e.message())?);
    let profile = identity::profile_directory(&options.profile).map_err(|e| e.message())?;
    let mut limiter =
        Limiter::open(&profile, Policy::DEFAULT, SystemClock).map_err(|e| e.message())?;

    let (sender, lines) = mpsc::channel();
    thread::spawn(move || {
        read_lines(&mut io::stdin().lock(), |line| sender.send(line).is_ok());
    });
    let mut terminal = Terminal::new(io::stdout(), io::stderr(), lines);
    // The partner is not known yet, but the delay for everybody is. This device never meets
    // itself, so its own key has no other delay.
    if let Err(error) = limiter.check(identity.public_key()) {
        if let Some(note) = delay_note(error) {
            terminal.note(&note);
            return Err("Pairing cannot start now.");
        }
        return Err(error.message());
    }

    terminal.note("EXPERIMENTAL pairing. Type cancel to stop.");
    let (role, number) = match options.number {
        Some(number) => (Role::Typer, number),
        None => {
            let number = ConnectionNumber::generate().map_err(|e| e.message())?;
            println!("Connection number: {}", number.text());
            terminal.note(
                "Run 'pair join' with this number on the other computer within 110 seconds. \
                 The number is public and is not the code.",
            );
            (Role::Displayer, number)
        }
    };
    let relay = EnrollmentRelay {
        url: &options.relay,
        token: &token,
        outer,
    };
    let mut channel = meet(&identity, number, relay, &mut terminal).map_err(|e| e.message())?;
    let fingerprint = |key: &[u8; 32]| DeviceId::from_public_key(key).fingerprint();
    terminal.note(&format!(
        "Connected.\nThis device:               {}\nOther device, NOT VERIFIED: {}",
        fingerprint(&channel.own_key()),
        fingerprint(&channel.unverified_peer_key())
    ));
    match drive(&mut channel, &mut limiter, role, &mut terminal) {
        Ok(paired) => Ok(format!(
            "Pairing code matched.\nVerified peer device: {}\nNothing was saved: no approval, group change or synchronization follows from this yet.",
            fingerprint(&paired.peer_key())
        )),
        Err(ended) => {
            if let Some(note) = ended.delay.and_then(delay_note) {
                terminal.note(&note);
            }
            Err(ended.failure.message())
        }
    }
}
