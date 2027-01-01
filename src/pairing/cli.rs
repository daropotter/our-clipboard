//! `pair start` and `pair join`: add a device to a group, in a terminal.
//!
//! The code is written to standard output only, and both commands refuse to run unless standard
//! input and output are a terminal. So a redirected or captured output never contains a code.
//! Everything else except the connection number and the final result goes to standard error.
use super::{
    commit::{Change, Commit, CommitFailure, Outcome, Step},
    hello::{Partner, Plan},
    limits::{Clock, LimitError, Limiter, Policy, SystemClock},
    pake::PairingCode,
    session::{Ended, Event, Grounds, Output, Resumed, Role, Session},
};
use crate::{
    identity::{self, DeviceId, DeviceIdentity},
    membership::{
        MAX_GROUP_DEVICES,
        change::{JoinOffer, MANAGES_MEMBERS, NO_RIGHTS, valid_label},
        cli::{departures, describe, member_lines},
        pending::{LocalGroup, PendingJoin},
        store::{MembershipStore, StoreError},
    },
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

const HELP: &str = "EXPERIMENTAL: add a computer to a group, with a six-digit code.

Usage: our-clipboard pair start --relay URL [--relay-ca FILE] [--profile PROFILE] [OPTION]
       our-clipboard pair join NUMBER --relay URL [--relay-ca FILE] [--profile PROFILE] [OPTION]

One computer has a group ('our-clipboard group --help'), the other one has none and joins it.
Run 'pair start' on either computer. It shows a connection number, which is public, for
'pair join' on the other one. Both ask you to accept the other device; then 'start' shows
a code to type at 'join'. The code is valid for 120 seconds and three tries. After the right
code both show the exact member list which will result, and both ask you to approve it.

On the computer with the group:
  --manage-members yes|no   Whether the new device may add and remove members (default: yes)
On the computer which joins:
  --label LABEL             Its name in the member list, seen by all members

A group has at most five devices. The other members learn of the new one from the computer which
added it, when that one next runs 'our-clipboard client run --group'; nobody is asked there. Add
devices on one computer at a time, and only while its member list is up to date. If a join was
interrupted after you had approved it, pair the same two computers again: it is finished without
a new code.

Requires a terminal, an existing system-store identity and OUR_CLIPBOARD_RELAY_TOKEN.
Type 'cancel' to stop. Afterwards the experimental 'our-clipboard client run --group' synchronizes
the clipboards of the group.";
const POLL: Duration = Duration::from_millis(50);
/// How long [`Terminal::confirm`] waits.
const CONFIRM_LIMIT: Duration = Duration::from_secs(5 * 60);
/// Before a question, input has to pause this long, so that a line which was typed before it is not
/// still on its way from the terminal.
const QUIET: Duration = Duration::from_millis(50);
/// But a question is not held back longer than this by somebody who keeps typing.
const MAX_QUIET: Duration = Duration::from_secs(1);
/// Longest line looked at; every valid answer is far shorter.
const MAX_LINE: usize = 64;

pub(crate) struct Options {
    /// Typed by the user of `pair join`.
    number: Option<ConnectionNumber>,
    /// The approval which `peer upgrade` uses.
    pub(crate) peer_name: Option<String>,
    pub(crate) relay: String,
    pub(crate) relay_ca: Option<String>,
    pub(crate) profile: String,
    /// Only for a device which joins.
    label: Option<String>,
    /// Only for a member.
    manage_members: Option<bool>,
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
    settings(number, rest, false)
}
/// The options after the action. Only `peer upgrade` is `for_peer` and takes `--name`.
pub(crate) fn settings(
    number: Option<ConnectionNumber>,
    rest: &[String],
    for_peer: bool,
) -> Result<Options, &'static str> {
    let mut peer_name = None;
    let (mut relay, mut relay_ca, mut profile) = (None, None, "default".to_owned());
    let (mut label, mut manage_members) = (None, None);
    let mut seen = HashSet::new();
    for pair in rest.chunks(2) {
        let [name, value] = pair else {
            return Err("Missing or repeated option; see --help.");
        };
        if !seen.insert(name.as_str()) {
            return Err("Missing or repeated option; see --help.");
        }
        match name.as_str() {
            "--relay" => relay = Some(value.clone()),
            "--relay-ca" => relay_ca = Some(value.clone()),
            "--profile" => profile = value.clone(),
            "--name" if for_peer => peer_name = Some(value.clone()),
            "--label" => label = Some(value.clone()),
            "--manage-members" => {
                manage_members = Some(match value.as_str() {
                    "yes" => true,
                    "no" => false,
                    _ => return Err("Use --manage-members yes or no."),
                })
            }
            _ => return Err("Unknown option; see --help."),
        }
    }
    Ok(Options {
        number,
        peer_name,
        relay: relay.ok_or("This command requires --relay.")?,
        relay_ca,
        profile,
        label,
        manage_members,
    })
}

/// A typed line, wiped on drop; `None` once the input has ended.
type Line = Option<Zeroizing<Vec<u8>>>;

/// This process's own terminal; both streams of the user have to be one.
pub(crate) fn own_terminal() -> Terminal<io::Stdout, io::Stderr> {
    let (sender, lines) = mpsc::channel();
    thread::spawn(move || {
        read_lines(&mut io::stdin().lock(), |line| sender.send(line).is_ok());
    });
    Terminal::new(io::stdout(), io::stderr(), lines)
}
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
    /// The user cancelled, or the input ended, before a question.
    cancelled: bool,
}
impl<S: Write, N: Write> Terminal<S, N> {
    pub(crate) fn new(screen: S, notes: N, lines: Receiver<Line>) -> Self {
        Self {
            screen,
            notes,
            lines,
            question: Question::None,
            cancelled: false,
        }
    }
    // The dialogue has its own time limits, so a terminal which is gone only ends its input.
    pub(crate) fn note(&mut self, text: &str) {
        let _ = writeln!(self.notes, "{text}");
        let _ = self.notes.flush();
    }
    /// Asks after everything the answer depends on has been shown. Earlier input is no answer: only
    /// a wish to cancel is kept.
    fn ask(&mut self, question: Question, text: &str) {
        let until = Instant::now() + MAX_QUIET;
        while let Ok(line) = self.lines.recv_timeout(QUIET) {
            self.cancelled |= is_cancel(&line);
            if line.is_none() || Instant::now() >= until {
                break;
            }
        }
        while let Ok(line) = self.lines.try_recv() {
            self.cancelled |= is_cancel(&line);
        }
        self.question = question;
        self.note(text);
    }
    fn show(&mut self, output: &Output) {
        match output {
            Output::AskApproval(partner) => {
                self.note(&introduction(partner));
                self.ask(
                    Question::Approval,
                    "Continue with this device? Type yes or no (60 seconds):",
                );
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
                self.ask(
                    Question::Code,
                    "Type the six-digit code shown on the other computer:",
                );
            }
            Output::WrongCode { tries_left } => {
                self.note(&format!("Wrong code. Tries left: {tries_left}."));
            }
            Output::Send(_) | Output::Resumed(_) | Output::Finished(_) => {}
        }
    }
    fn ask_change(&mut self, change: &Change, own: &[u8; 32]) {
        self.note(&consequences(change, own));
        self.ask(
            Question::Approval,
            "Approve EXACTLY this member list? Type yes or no (5 minutes):",
        );
    }
    /// The next answer to the current question. Anything typed before its question is dropped.
    fn event(&mut self) -> Option<Event> {
        if std::mem::take(&mut self.cancelled) {
            return Some(Event::Cancel);
        }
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
    /// Asks about a change which only this device makes. Everything but a `yes` in time is a no.
    pub(crate) fn confirm(&mut self, shown: &str, question: &str) -> bool {
        self.note(shown);
        self.ask(
            Question::Approval,
            &format!("{question} Type yes or no (5 minutes):"),
        );
        let until = Instant::now() + CONFIRM_LIMIT;
        loop {
            match self.event() {
                Some(event) => return matches!(event, Event::Approve),
                None if Instant::now() >= until => return false,
                None => thread::sleep(POLL),
            }
        }
    }
    pub(crate) fn cancelled(&mut self) -> bool {
        matches!(self.event(), Some(Event::Cancel))
    }
}

/// What the partner says about itself.
fn introduction(partner: &Partner) -> String {
    match partner {
        Partner::Adds { group, name, label } => format!(
            "It offers to add THIS device to its group {name:?}, and calls itself {label:?}.\nGroup fingerprint: {}\nNone of this is verified yet.",
            group.fingerprint()
        ),
        Partner::Joins { label } => format!(
            "It wants to join YOUR group, and calls itself {label:?}. Its name is not verified yet."
        ),
    }
}
/// The exact change with what it means.
fn consequences(change: &Change, own: &[u8; 32]) -> String {
    let Change {
        body,
        joiner,
        earlier,
    } = change;
    let group = body.group.map(|group| group.fingerprint());
    let effect = if joiner == own {
        "This device joins the group. Its members can later exchange clipboard text with this device, and members who manage members will be able to add further devices without asking you."
    } else {
        "The new device joins your group and can later exchange clipboard text with its members."
    };
    format!(
        "\nGroup {:?} after this change (it had {earlier} before):\n{}\n{}\n{effect}",
        body.name,
        group.unwrap_or_default(),
        member_lines(&body.members, own, Some(joiner)),
    )
}

/// How the dialogue can end well.
#[derive(Debug)]
pub(crate) enum Met {
    /// The users may be asked about a new change.
    Agreed(Grounds),
    Resumed(Resumed),
}
impl Met {
    pub(crate) fn peer_key(&self) -> [u8; 32] {
        match self {
            Self::Agreed(grounds) => grounds.peer_key(),
            Self::Resumed(resumed) => resumed.peer_key(),
        }
    }
}

/// The user first, then the other device.
pub(crate) fn next_event(
    channel: &mut EnrollmentChannel,
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Event {
    match terminal.event() {
        Some(event) => event,
        None => match channel.receive_within(POLL) {
            Ok(Some(message)) => Event::Message(message),
            Ok(None) => Event::Tick,
            Err(error) => Event::Lost(error),
        },
    }
}

/// Runs the dialogue on an open channel until it ends.
pub(crate) fn drive<C: Clock>(
    channel: &mut EnrollmentChannel,
    limiter: &mut Limiter<C>,
    role: Role,
    plan: Plan,
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Result<Met, Ended> {
    let facts = (&*channel).into();
    let mut session = Session::start(limiter, role, plan, facts, Instant::now());
    loop {
        while let Some(output) = session.next_output() {
            terminal.show(&output);
            match output {
                Output::Send(message) => {
                    if let Err(error) = channel.send(&message) {
                        session.handle(Instant::now(), Event::Lost(error));
                    }
                }
                Output::Resumed(resumed) => return Ok(Met::Resumed(resumed)),
                Output::Finished(result) => return result.map(|paired| Met::Agreed(paired.into())),
                _ => {}
            }
        }
        let event = next_event(channel, terminal);
        session.handle(Instant::now(), event);
    }
}

fn drive_commit(
    channel: &mut EnrollmentChannel,
    mut commit: Commit<'_>,
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Result<Outcome, CommitFailure> {
    loop {
        while let Some(step) = commit.next_step() {
            match step {
                Step::Send(message) => {
                    if let Err(error) = channel.send(&message) {
                        commit.handle(Instant::now(), Event::Lost(error));
                    }
                }
                Step::AskChange(change) => terminal.ask_change(&change, &channel.own_key()),
                Step::Finished(result) => return result,
            }
        }
        let event = next_event(channel, terminal);
        commit.handle(Instant::now(), event);
    }
}

/// What this device brings: its group, a pending join, or the wish to join.
pub(crate) fn plan(
    group: &LocalGroup,
    own: [u8; 32],
    options: &Options,
) -> Result<Plan, &'static str> {
    match group {
        LocalGroup::Member(store) => {
            if options.label.is_some() {
                return Err("--label is for a device which joins; this one has a group.");
            }
            let rights = if options.manage_members.unwrap_or(true) {
                MANAGES_MEMBERS
            } else {
                NO_RIGHTS
            };
            let mut offer = JoinOffer::new(store, own, rights).map_err(|e| e.message())?;
            offer.limit_members(MAX_GROUP_DEVICES);
            Ok(Plan::Add(offer))
        }
        _ if options.manage_members.is_some() => {
            Err("--manage-members is decided on the device with the group.")
        }
        LocalGroup::Pending(pending) => Ok(Plan::Finish {
            approver: pending.approver(),
            group: pending.group(),
            revision: pending.id(),
        }),
        LocalGroup::None => {
            let label = options.label.clone().unwrap_or_default();
            if !valid_label(&label) {
                return Err("A label has at most 64 bytes and no control characters.");
            }
            Ok(Plan::Join { label })
        }
    }
}

fn is_member(store: &MembershipStore, key: &[u8; 32]) -> Result<bool, StoreError> {
    Ok(store.trusted_members()?.contains(key))
}

/// The membership change which follows the dialogue, on this device's side.
pub(crate) fn commit<'a>(
    (identity, profile): (&'a DeviceIdentity, &'a Path),
    group: &'a mut LocalGroup,
    offer: Option<JoinOffer>,
    met: Met,
    now: Instant,
) -> Result<Commit<'a>, CommitFailure> {
    Ok(match (group, met) {
        (LocalGroup::Member(store), Met::Agreed(grounds)) => {
            let offer = offer.ok_or(CommitFailure::InvalidMessage)?;
            Commit::add(store, identity, offer, grounds, now)
        }
        (LocalGroup::Member(store), Met::Resumed(resumed)) => {
            Commit::deliver(store, identity, resumed, now)
        }
        (LocalGroup::None, Met::Agreed(grounds)) => Commit::join(profile, identity, grounds, now),
        (LocalGroup::Pending(pending), Met::Resumed(resumed)) => {
            Commit::resume(profile, identity, pending.clone(), resumed, now)
        }
        _ => return Err(CommitFailure::InvalidMessage),
    })
}
/// Runs that change on the channel until it ends.
pub(crate) fn change_group(
    channel: &mut EnrollmentChannel,
    device: (&DeviceIdentity, &Path),
    (mut group, offer): (LocalGroup, Option<JoinOffer>),
    met: Met,
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Result<Outcome, CommitFailure> {
    let verified = met.peer_key();
    let known = match (&group, &met) {
        // Until here this key was only proven, not known.
        (LocalGroup::Member(store), Met::Resumed(_)) => is_member(store, &verified)?,
        _ => true,
    };
    if known {
        channel
            .authenticated(verified)
            .map_err(CommitFailure::Channel)?;
    }
    if let (Some(offer), Met::Agreed(_)) = (&offer, &met)
        && !offer.departures.is_empty()
    {
        let left = offer.departures.iter().flat_map(|body| &body.leave_notices);
        terminal.note(&departures(left));
    }
    let commit = commit(device, &mut group, offer, met, Instant::now())?;
    drive_commit(channel, commit, terminal)
}
/// Waits for the other device; the user can cancel meanwhile.
pub(crate) fn meet(
    connect: impl FnOnce(Arc<AtomicBool>) -> Result<EnrollmentChannel, EnrollError> + Send,
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Result<EnrollmentChannel, EnrollError> {
    let cancel = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| {
        let flag = cancel.clone();
        let worker = scope.spawn(move || connect(flag));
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
    // Held until the end, so that nothing else changes this profile's group meanwhile.
    let mut limiter =
        Limiter::open(&profile, Policy::DEFAULT, SystemClock).map_err(|e| e.message())?;
    let own = identity.public_key();
    let group = LocalGroup::open(&profile, own).map_err(|e| e.message())?;
    let plan = plan(&group, own, &options)?;
    let offer = match &plan {
        Plan::Add(offer) => Some(offer.clone()),
        _ => None,
    };

    let mut terminal = own_terminal();
    // The partner is not known yet, but the delay for everybody is. This device never meets
    // itself, so its own key has no other delay.
    if let Err(error) = limiter.check(own) {
        if let Some(note) = delay_note(error) {
            terminal.note(&note);
            return Err("Pairing cannot start now.");
        }
        return Err(error.message());
    }

    terminal.note("EXPERIMENTAL pairing. Type cancel to stop.");
    match &plan {
        Plan::Finish { .. } => terminal.note("A join is pending; this will only finish it."),
        Plan::Add(offer) if offer.is_full() => terminal
            .note("This group takes no further device; this can only finish an interrupted join."),
        _ => {}
    }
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
    let connect = |cancel| enroll::connect(identity.clone(), number, relay, cancel);
    let mut channel = meet(connect, &mut terminal).map_err(|e| e.message())?;
    let fingerprint = |key: &[u8; 32]| DeviceId::from_public_key(key).fingerprint();
    terminal.note(&format!(
        "Connected.\nThis device:               {}\nOther device, NOT VERIFIED: {}",
        fingerprint(&channel.own_key()),
        fingerprint(&channel.unverified_peer_key())
    ));
    let met = match drive(&mut channel, &mut limiter, role, plan, &mut terminal) {
        Ok(met) => met,
        Err(ended) => {
            if let Some(note) = ended.delay.and_then(delay_note) {
                terminal.note(&note);
            }
            return Err(ended.failure.message());
        }
    };
    if matches!(met, Met::Agreed(_)) {
        terminal.note("Pairing code matched. Nothing has changed yet.");
    }
    let device = (&*identity, &*profile);
    let outcome = change_group(&mut channel, device, (group, offer), met, &mut terminal);
    report(&profile, own, outcome, &mut terminal)
}

/// The result, with the group as it is now on this device.
pub(crate) fn report(
    profile: &Path,
    own: [u8; 32],
    outcome: Result<Outcome, CommitFailure>,
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Result<String, &'static str> {
    let head = match outcome {
        Ok(Outcome::Joined) => "This device joined the group.",
        Ok(Outcome::Added { confirmed: true }) => {
            "The other device is a member, and has confirmed it."
        }
        Ok(Outcome::Added { confirmed: false }) => {
            "The other device is in this device's member list, but did NOT confirm it. If its 'group show' says pending, pair the two again."
        }
        Err(failure) => {
            let pending = matches!(PendingJoin::load(profile, own), Ok(Some(_)));
            if pending && failure != CommitFailure::Undecided {
                terminal.note(CommitFailure::Undecided.message());
            }
            return Err(failure.message());
        }
    };
    let group = LocalGroup::open(profile, own).map_err(|e| e.message())?;
    let group = describe(&group, &own).map_err(|e| e.message())?;
    Ok(format!(
        "{head}\n{group}\nTo synchronize the clipboards, run the experimental `our-clipboard client run --group` on both computers."
    ))
}
