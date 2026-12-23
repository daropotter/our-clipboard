//! From an approved pair to a group of the same two devices: `peer upgrade`.
//!
//! Both users have already compared the full fingerprints of both keys, which is stronger than a
//! six-digit code. So the two devices meet in a channel which accepts only the approved key on
//! either side, and no code is asked for. Everything else is the join of [`crate::pairing::commit`]:
//! one device has a group, both users approve the exact member list, both devices sign it, and an
//! interrupted join is finished or discarded by running the command again. The signed change has
//! no pairing request and no pairing binding, which says that there was no code.
//!
//! ```text
//! both    "OCUP" || version (1) || operation || nonce (32) || fields     as in pairing::hello
//! then    the messages of pairing::commit; "stop" may also replace the first message
//! ```
//!
//! **The approval is only read.** It is neither converted nor deleted, gives no membership by
//! itself, and sessions of the approved pair keep working.
//!
//! **One order across the switch.** The sessions of a pair and those of a group keep their counters
//! apart, because their events name different groups. A group which started to count from zero would
//! make its first copies look older than the last ones of the pair. [`continue_clock`] therefore
//! raises the group's logical clock to the pair's before each group session.
use super::{
    GroupId,
    change::JoinOffer,
    pending::{LocalGroup, PendingJoin},
};
use crate::{
    events::SessionId,
    freshness::{PeerState, PeerStateStatus, ReceiverBinding, ReceiverSession, StateError},
    identity::{self, DeviceId},
    pairing::{
        cli::{
            Met, Terminal, change_group, meet, next_event, own_terminal, plan, report, settings,
        },
        commit::{CommitFailure, Outcome, decode_stop, encode_stop},
        hello::{self, Course, Plan},
        limits::{Limiter, Policy, SystemClock},
        session::{Agreed, Event, Failure, Grounds, HELLO_LIMIT, Resumed},
    },
    transport::outbound::{
        self, AccessToken,
        enroll::{self, EnrollError, EnrollmentChannel, EnrollmentRelay},
    },
};
use std::{
    io::{self, IsTerminal, Write},
    path::Path,
    sync::Arc,
    time::Instant,
};
#[cfg(test)]
mod tests;

const HELP: &str = "EXPERIMENTAL: make a group of two devices which have approved each other.

Usage: our-clipboard peer upgrade --name NAME --relay URL [--relay-ca FILE] [--profile PROFILE] [OPTION]

NAME is this device's saved approval of the other one ('our-clipboard peer show'). Found a group on
one of the two computers ('our-clipboard group create'), then run this command on both within about
two minutes. No code is needed, because both users have compared the full fingerprints before. Both
computers show the exact member list which will result, and both ask you to approve it.

On the computer with the group:
  --manage-members yes|no   Whether the other device may add and remove members (default: yes)
On the other one:
  --label LABEL             Its name in the member list, seen by all members

If it was interrupted, run it again on both computers. The approvals are not changed and keep
working. Requires a terminal, an existing system-store identity and OUR_CLIPBOARD_RELAY_TOKEN. Type
'cancel' to stop.";

const MAGIC: &[u8; 4] = b"OCUP";
const VERSION: u8 = 1;
/// The result of an upgrade is a group of exactly the approved pair.
const MEMBERS: usize = 2;

/// The first message: what this device brings.
pub(crate) fn hello(plan: &Plan) -> Result<Vec<u8>, Failure> {
    let mut bytes = MAGIC.to_vec();
    bytes.push(VERSION);
    bytes.extend(hello::encode_operation(plan)?);
    Ok(bytes)
}
/// What follows from the other device's first message. `peer` is the approved key, which TLS has
/// proved.
pub(crate) fn agree(plan: &Plan, peer: [u8; 32], received: &[u8]) -> Result<Met, Failure> {
    let operation = match received {
        [b'O', b'C', b'U', b'P', VERSION, operation @ ..] => operation,
        [b'O', b'C', b'U', b'P', _, ..] => return Err(Failure::Unsupported),
        other => {
            let stopped = decode_stop(other).map(Failure::Stopped);
            return Err(stopped.unwrap_or(Failure::InvalidMessage));
        }
    };
    let (operation, nonce) = hello::decode_operation(operation)?;
    Ok(match hello::course(plan, &operation, &peer)? {
        Course::Code(_) => {
            Met::Agreed(Grounds::approved(peer, Agreed::new(plan, operation, nonce)))
        }
        Course::Finish(group, revision) => Met::Resumed(Resumed {
            peer_key: peer,
            group,
            revision,
        }),
    })
}

/// What this device brings to an upgrade with `peer`, or why it cannot take part. Nobody has been
/// contacted yet.
pub(crate) fn prepare(mut plan: Plan, peer: [u8; 32]) -> Result<Plan, Failure> {
    match &mut plan {
        Plan::Add(offer) => {
            offer.limit_members(MEMBERS);
            // With the peer in the list, an interrupted join may have to be finished.
            if offer.is_full() && !offer.members.contains(&peer) {
                return Err(Failure::GroupFull);
            }
        }
        Plan::Finish { approver, .. } if *approver != peer => {
            return Err(Failure::OtherJoinPending);
        }
        Plan::Join { .. } | Plan::Finish { .. } => {}
    }
    Ok(plan)
}

/// Exchanges the first messages with the approved device.
fn greet(
    channel: &mut EnrollmentChannel,
    plan: &Plan,
    peer: [u8; 32],
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Result<Met, Failure> {
    let until = Instant::now() + HELLO_LIMIT;
    let met = hello(plan).and_then(|own| {
        channel.send(&own).map_err(Failure::Channel)?;
        loop {
            match next_event(channel, terminal) {
                Event::Message(message) => return agree(plan, peer, &message),
                Event::Cancel => return Err(Failure::Cancelled),
                Event::Lost(error) => return Err(Failure::Channel(error)),
                _ if Instant::now() >= until => return Err(Failure::Timeout),
                _ => {}
            }
        }
    });
    if let Err(failure) = &met
        && let Some(reason) = failure.stop()
    {
        // Best effort: without it the other device sees a lost connection.
        let _ = channel.send(&encode_stop(reason));
    }
    met
}

/// All that follows once the two devices have met.
pub(crate) fn upgrade(
    channel: &mut EnrollmentChannel,
    device: (&identity::DeviceIdentity, &Path),
    peer: [u8; 32],
    (group, plan): (LocalGroup, Plan),
    terminal: &mut Terminal<impl Write, impl Write>,
) -> Result<Result<Outcome, CommitFailure>, Failure> {
    let met = greet(channel, &plan, peer, terminal)?;
    let offer: Option<JoinOffer> = match plan {
        Plan::Add(offer) => Some(offer),
        _ => None,
    };
    Ok(change_group(channel, device, (group, offer), met, terminal))
}

fn explain(failure: Failure) -> &'static str {
    match failure {
        Failure::Timeout | Failure::Channel(EnrollError::Timeout) => {
            "The other computer did not answer in time. Run the command on both, and check with 'peer show' that each has approved the other one's key."
        }
        Failure::Channel(EnrollError::PeerSetup) => {
            "The other end is not the approved device, or uses an unsupported version. Nothing changed."
        }
        Failure::Channel(EnrollError::Transport) => {
            "No connection through the relay with the other device. Nothing changed; run the command again on both."
        }
        failure => failure.message(),
    }
}

pub fn run(args: &[String]) -> Result<String, &'static str> {
    if matches!(args, [arg] if arg == "--help" || arg == "-h") {
        return Ok(HELP.into());
    }
    let options = settings(None, args, true)?;
    let name = options
        .peer_name
        .as_deref()
        .ok_or("peer upgrade requires --name and --relay.")?;
    identity::validate_peer_name(name).map_err(|e| e.message())?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("An upgrade requires an interactive terminal, to approve the member list.");
    }
    let token = AccessToken::from_env().map_err(|e| e.message())?;
    let outer = outbound::relay_roots(options.relay_ca.as_deref().map(Path::new))
        .map_err(|e| e.message())?;
    let identity = Arc::new(identity::open_existing(&options.profile).map_err(|e| e.message())?);
    let peer = identity::load_peer(&options.profile, name, &identity).map_err(|e| e.message())?;
    let profile = identity::profile_directory(&options.profile).map_err(|e| e.message())?;
    // No attempt is counted, but `pair` and `group` hold it as well: nothing else changes this
    // profile's group meanwhile.
    let _pairing =
        Limiter::open(&profile, Policy::DEFAULT, SystemClock).map_err(|e| e.message())?;
    let own = identity.public_key();
    let group = LocalGroup::open(&profile, own).map_err(|e| e.message())?;
    let plan = prepare(plan(&group, own, &options)?, peer).map_err(explain)?;
    // The group could not continue these; better to say so before it exists. A session of the pair
    // may be running.
    match PeerState::inspect(&profile, own, peer) {
        Ok(_) | Err(StateError::Busy) => {}
        Err(_) => {
            return Err(
                "The stored counters of this approved pair are unusable; nothing was changed. See docs/PEER-TRUST.md.",
            );
        }
    }

    let mut terminal = own_terminal();
    terminal.note(&format!(
        "EXPERIMENTAL upgrade of an approved pair to a group. Type cancel to stop.\nThis device:     {}\nApproved device: {}",
        identity.id().fingerprint(),
        DeviceId::from_public_key(&peer).fingerprint()
    ));
    if matches!(plan, Plan::Finish { .. }) {
        terminal.note("A join is pending; this will only finish it.");
    }
    terminal.note("Run 'peer upgrade' on the other computer as well. Waiting for it.");
    let relay = EnrollmentRelay {
        url: &options.relay,
        token: &token,
        outer,
    };
    let connect = |cancel| enroll::connect_approved(identity.clone(), peer, relay, cancel);
    let mut channel =
        meet(connect, &mut terminal).map_err(|error| explain(Failure::Channel(error)))?;
    terminal.note("Connected: the other device has the approved key.");
    let device = (&*identity, &*profile);
    let outcome =
        upgrade(&mut channel, device, peer, (group, plan), &mut terminal).map_err(explain)?;
    let unfinished = !matches!(
        outcome,
        Ok(Outcome::Joined | Outcome::Added { confirmed: true })
    ) && (outcome.is_ok()
        || matches!(PendingJoin::load(&profile, own), Ok(Some(_))));
    let result = report(&profile, own, outcome, &mut terminal);
    if unfinished {
        terminal.note("To finish it, you can also run 'peer upgrade' again on both computers.");
    }
    result
}

/// Raises the stored clock of `group` to that of every approved pair this device has formed with
/// one of `members`; it never lowers it. Repeating it is harmless, so an interruption needs no
/// recovery, and copies made with the pair in between are counted as well.
///
/// A clock above `ceiling`, which this computer's date gives, is no count of copies, and the other
/// members would refuse it. It is left out.
///
/// No session of this profile may be running. A pair without stored counters has nothing to
/// continue. Counters which are lost or damaged are an error, as they are for the pair itself.
#[cfg_attr(not(feature = "clipboard"), allow(dead_code))]
pub(crate) fn continue_clock(
    profile: &Path,
    own: [u8; 32],
    group: GroupId,
    members: impl IntoIterator<Item = [u8; 32]>,
    ceiling: u64,
) -> Result<(), StateError> {
    let mut clock = 0;
    for member in members {
        if PeerState::inspect(profile, own, member)? != PeerStateStatus::Absent {
            let pair = PeerState::acquire(profile, own, member)?.watermark();
            if pair <= ceiling {
                clock = clock.max(pair);
            }
        }
    }
    if clock == 0 {
        return Ok(());
    }
    let state = PeerState::acquire_group(profile, own, group.0)?;
    if state.watermark() >= clock {
        return Ok(());
    }
    // The store can only be changed on behalf of a session. This one meets nobody: it ends here,
    // and the next one has to have another identifier.
    let binding = ReceiverBinding {
        group: group.0,
        membership: [0; 32],
        receiver: DeviceId::from_public_key(&own),
        session: SessionId::random().map_err(|_| StateError::Storage)?,
    };
    let receiver = ReceiverSession::after_authenticated_handshake(binding, 0, 1)
        .map_err(|_| StateError::InvalidState)?;
    state.open(receiver)?.observe_watermark(clock)
}
