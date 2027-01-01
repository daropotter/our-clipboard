//! Telling a device which was removed why nobody meets it any more.
//!
//! A removed device which was away goes on waiting for the members which it knows. None of them connects to
//! it, so it could not even learn the reason. Each running member therefore looks for the devices which were
//! removed last, for one at a time, and gives whoever it finds the revision which removes it:
//! see [`crate::membership::exchange::dismiss`]. That is a connection of its own. It never becomes a [`super::link::Link`],
//! no text can pass on it, and the session is not told of it.
//!
//! In the same way it looks for a device which has left by itself. That one may have told another member, and
//! goes on looking for this one until it hears that it knows.
use super::group::Member;
use super::link::{Relay, contents_of};
use super::*;
use crate::{
    identity::DeviceId,
    membership::{LeaveNotice, Revision, RevisionId, exchange::Answer},
};
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};

/// Between two attempts. The relay has room for few connections, and most of these find nobody. It keeps the
/// entry of one which has given up until its two minutes are over. An attempt of a client takes 110 seconds, so
/// that has happened before the next one, and a member never has more than one there.
const PAUSE_MS: u64 = if cfg!(test) { 100 } else { 30_000 };
/// A device which was found answers at once, or not at all.
const TELL_LIMIT: Duration = Duration::from_secs(30);

/// Why a device is no member any more.
#[derive(Clone)]
pub(super) enum End {
    Removed(Revision),
    Left(LeaveNotice),
}
impl End {
    /// A removal and an admission are never the same revision.
    fn id(&self) -> Option<RevisionId> {
        match self {
            Self::Removed(removal) => removal.body().id().ok(),
            Self::Left(notice) => Some(notice.admitted_at),
        }
    }
}
/// Such a device, with its key.
pub(super) type Dismissed = ([u8; 32], End);

struct Search {
    key: [u8; 32],
    end: RevisionId,
    /// What the device has answered, if it was found.
    result: Receiver<Option<Answer>>,
    cancel: Arc<AtomicBool>,
}
impl Drop for Search {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}
#[derive(Default)]
pub(super) struct Dismissal {
    /// Whom to look for, as the store said when it last changed.
    due: Vec<Dismissed>,
    /// The ends which their devices know, as they have said in this run. Once is enough.
    told: BTreeSet<RevisionId>,
    /// Those which a device could not store. It has to hear it again whenever it starts.
    refused: BTreeSet<RevisionId>,
    search: Option<Search>,
    /// How many searches there were, so that each device has its turn.
    turns: usize,
    next: u64,
}
impl Dismissal {
    /// `trusted` are the devices which the session itself may meet, in the same rooms.
    pub fn follow(&mut self, due: Vec<Dismissed>, trusted: &BTreeSet<[u8; 32]>) {
        self.due = due;
        // It stays until its thread has ended, so that the next one keeps the pause and never overlaps it.
        if let Some(search) = &self.search
            && trusted.contains(&search.key)
        {
            search.cancel.store(true, Ordering::Relaxed);
        }
    }
    pub fn go_on(&mut self, member: &Arc<Member>, relay: &Relay, now: u64) {
        self.go_on_with(now, |key, end, id| {
            search(member.clone(), relay.clone(), key, end, id)
        });
    }
    fn go_on_with(&mut self, now: u64, search: impl FnOnce([u8; 32], End, RevisionId) -> Search) {
        if let Some(search) = &self.search {
            let answer = match search.result.try_recv() {
                Err(mpsc::TryRecvError::Empty) => return,
                Ok(answer) => answer,
                Err(mpsc::TryRecvError::Disconnected) => None,
            };
            let first = match answer {
                Some(Answer::Stored) => self.told.insert(search.end),
                Some(Answer::Refused) => self.refused.insert(search.end),
                Some(Answer::NoEffect | Answer::Removed | Answer::Nothing) | None => false,
            };
            // One which has left knows it, so that is no news to the user here.
            let was_removed = (self.due.iter())
                .any(|(_, end)| matches!(end, End::Removed(_)) && end.id() == Some(search.end));
            if first && was_removed {
                let but = match answer {
                    Some(Answer::Refused) => {
                        ", but cannot check it, since it has missed other changes"
                    }
                    _ => "",
                };
                eprintln!(
                    "GROUP MEMBERSHIP: a removed device came back and was told so{but}: {}",
                    DeviceId::from_public_key(&search.key).fingerprint()
                );
            }
            self.search = None;
            self.next = now + PAUSE_MS;
        }
        if now < self.next {
            return;
        }
        let waiting: Vec<_> = (self.due.iter())
            .filter_map(|(key, end)| Some((key, end, end.id()?)))
            .filter(|(_, _, id)| !self.told.contains(id))
            .collect();
        if waiting.is_empty() {
            self.next = now + PAUSE_MS;
            return;
        }
        let (key, end, id) = waiting[self.turns % waiting.len()];
        self.turns += 1;
        self.search = Some(search(*key, end.clone(), id));
    }
}
fn search(member: Arc<Member>, relay: Relay, key: [u8; 32], end: End, id: RevisionId) -> Search {
    let (sender, result) = mpsc::sync_channel(1);
    let cancel = Arc::new(AtomicBool::new(false));
    let control = outbound::SetupControl {
        until: Instant::now() + relay.window,
        cancel: cancel.clone(),
        finished: Arc::new(AtomicBool::new(false)),
    };
    thread::spawn(move || {
        let told = find_and_tell(&member, &relay, key, end, &control);
        let _ = sender.send(told);
    });
    Search {
        key,
        end: id,
        result,
        cancel,
    }
}
fn find_and_tell(
    member: &Arc<Member>,
    relay: &Relay,
    key: [u8; 32],
    end: End,
    control: &outbound::SetupControl,
) -> Option<Answer> {
    let pair = member.pair_with_removed(&key)?;
    let patience = outbound::Patience {
        tcp_wait: relay.tcp_wait,
        joined: Arc::default(),
    };
    let (mut input, mut output, _guard) = outbound::connect_pair_controlled(
        &pair,
        &relay.url,
        &relay.token,
        relay.outer.clone(),
        Some(control),
        Some(&patience),
    )
    .ok()?;
    // From here on it has its own limit, below.
    control.finished.store(true, Ordering::Relaxed);
    let contents = contents_of(outbound::group_version(&input).ok()?);
    // It may have been paired again while this waited.
    member.pair_with_removed(&key)?;
    let teller = member.clone();
    let (sender, told) = mpsc::sync_channel(1);
    // Dropping the guard ends the transport, and with it this thread.
    thread::spawn(move || {
        let result = teller.dismiss(&key, &end, contents, &mut input, &mut output);
        let _ = sender.send(result.ok());
    });
    let until = Instant::now() + TELL_LIMIT;
    while !control.cancel.load(Ordering::Relaxed) && Instant::now() < until {
        match told.recv_timeout(Duration::from_millis(25)) {
            Ok(answer) => return answer,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::store::tests as members;

    /// The search waits in the room in which the session itself would now meet the device.
    #[test]
    fn a_search_ends_when_its_device_is_a_member_again() {
        let key = members::key(3);
        let cancel = Arc::new(AtomicBool::new(false));
        let (sender, result) = mpsc::sync_channel(1);
        let mut dismissal = Dismissal {
            search: Some(Search {
                key,
                end: RevisionId([1; 32]),
                result,
                cancel: cancel.clone(),
            }),
            ..Dismissal::default()
        };
        dismissal.follow(vec![], &BTreeSet::from([members::key(2)]));
        assert!(!cancel.load(Ordering::Relaxed));
        let other = members::remove(&members::join(&members::genesis(), 1, 4, false), 1, 4);
        let trusted = BTreeSet::from([members::key(2), key]);
        dismissal.follow(vec![(members::key(4), End::Removed(other))], &trusted);
        assert!(cancel.load(Ordering::Relaxed));
        // The next one waits for its end, and for the pause.
        let mut at = |now| {
            let mut found = false;
            dismissal.go_on_with(now, |key, _, end| {
                found = true;
                let (_, result) = mpsc::sync_channel(1);
                Search {
                    key,
                    end,
                    result,
                    cancel: Arc::default(),
                }
            });
            found
        };
        let now = 10 * PAUSE_MS;
        assert!(!at(now));
        drop(sender);
        assert!(!at(now) && !at(now + PAUSE_MS - 1));
        assert!(at(now + PAUSE_MS));
    }

    /// One at a time, in turn, with a pause, and until it has said that it has stored it.
    #[test]
    fn each_device_has_its_turn_until_it_knows() {
        let base = members::join(&members::genesis(), 1, 3, false);
        let base = members::join(&base, 1, 4, false);
        // One was removed, and one has left by itself.
        let removal = members::remove(&base, 1, 3);
        let notice = members::leaves(4, &base, &base);
        let due: Vec<Dismissed> = vec![
            (members::key(3), End::Removed(removal)),
            (members::key(4), End::Left(notice)),
        ];
        let mut dismissal = Dismissal::default();
        dismissal.follow(due, &BTreeSet::new());
        let mut now = 0;
        // Whom it looks for next, and what that one answers then.
        for (seed, answer) in [
            (3, None),
            (4, Some(Answer::Stored)),
            (3, Some(Answer::Nothing)),
            (3, Some(Answer::Refused)),
            (3, Some(Answer::Refused)),
            (3, Some(Answer::Stored)),
        ] {
            let (sender, result) = mpsc::sync_channel(1);
            let mut found = None;
            dismissal.go_on_with(now, |key, _, end| {
                found = Some(key);
                Search {
                    key,
                    end,
                    result,
                    cancel: Arc::default(),
                }
            });
            assert_eq!(found, Some(members::key(seed)));
            let nobody = |dismissal: &mut Dismissal, now| {
                dismissal.go_on_with(now, |_, _, _| panic!("looks for two or without a pause"));
            };
            nobody(&mut dismissal, now + 10 * PAUSE_MS);
            sender.send(answer).unwrap();
            now += 20 * PAUSE_MS;
            nobody(&mut dismissal, now);
            nobody(&mut dismissal, now + PAUSE_MS - 1);
            now += PAUSE_MS;
        }
        dismissal.go_on_with(now, |_, _, _| panic!("both know it"));
    }
}
